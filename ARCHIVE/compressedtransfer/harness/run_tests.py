"""Automated telemetry scenarios for ESP32 UNAPI firmware."""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import socket
import struct
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from ssh_session import SshPty, open_ssh
from telnet_session import TelnetSession
from unapi import (
    CMD_RESET,
    DNS_Q_NEW,
    HTTP_CLOSE,
    HTTP_COMPRESS_CODEC_LZ4,
    HTTP_OPEN,
    HTTP_RECEIVE_COMPRESSED,
    SSH_KEY_DELETE,
    SSH_KEY_EXPORT,
    SSH_KEY_GEN,
    SSH_KEY_IMPORT,
    SSH_KEY_INFO,
    SSH_KEY_MAP,
    SSH_RCV,
    SSH_SCP_CLOSE,
    SSH_SCP_OPEN,
    SSH_SCP_READ,
    SSH_SCP_WRITE,
    SSH_SEND,
    SSH_SFTP_CLOSE,
    SSH_SFTP_CLOSEDIR,
    SSH_SFTP_MKDIR,
    SSH_SFTP_OPEN,
    SSH_SFTP_OPENDIR,
    SSH_SFTP_READ,
    SSH_SFTP_READDIR,
    SSH_SFTP_REMOVE,
    SSH_SFTP_RENAME,
    SSH_SFTP_RMDIR,
    SSH_SFTP_SEEK,
    SSH_SFTP_WRITE,
    SSH_STATE,
    TELEMETRY,
    UnapiClient,
    UnapiError,
    bytes_to_ip,
    decode_compressed_stream,
    err_name,
    load_config,
)

ROOT = Path(__file__).resolve().parent


class GuardTripped(RuntimeError):
    pass


class Context:
    def __init__(self, client: UnapiClient, cfg: dict, outdir: Path):
        self.client = client
        self.cfg = cfg
        self.outdir = outdir
        outdir.mkdir(parents=True, exist_ok=True)
        self.samples_path = outdir / "telemetry.jsonl"
        self.events_path = outdir / "events.jsonl"
        self.samples_f = self.samples_path.open("a", encoding="utf-8")
        self.events_f = self.events_path.open("a", encoding="utf-8")
        self._devhealth_saved = False

    def close(self) -> None:
        self.samples_f.close()
        self.events_f.close()

    def event(self, scenario: str, kind: str, **fields) -> dict:
        row = {
            "host_ts": datetime.now(timezone.utc).isoformat(),
            "mono": time.monotonic(),
            "scenario": scenario,
            "kind": kind,
        }
        row.update(fields)
        self.events_f.write(json.dumps(row, ensure_ascii=False) + "\n")
        self.events_f.flush()
        return row

    def sample(
        self,
        scenario: str,
        phase: str,
        extra: dict | None = None,
        check_guard: bool = True,
    ) -> dict:
        tele = self.client.telemetry()
        row = {
            "host_ts": datetime.now(timezone.utc).isoformat(),
            "mono": time.monotonic(),
            "scenario": scenario,
            "phase": phase,
        }
        row.update(tele)
        if extra:
            row.update(extra)
        self.samples_f.write(json.dumps(row, ensure_ascii=False) + "\n")
        self.samples_f.flush()
        if check_guard:
            safety = self.cfg.get("safety", {})
            min_free = int(safety.get("abort_free_heap", 40960))
            min_largest = int(safety.get("abort_largest_block", 24576))
            if tele["free_heap"] < min_free or tele["largest_block"] < min_largest:
                raise GuardTripped(
                    f"guard tripped in {scenario}/{phase}: free={tele['free_heap']} "
                    f"(limit {min_free}), largest={tele['largest_block']} (limit {min_largest})"
                )
        return row


def reset_and_baseline(ctx: Context, scenario: str) -> dict:
    c = ctx.client
    ctx.event(scenario, "reset_start")
    banner = c.reset_and_wait(timeout=30.0)
    ctx.event(scenario, "ready", boot_text=bytes(banner[-200:]).decode("utf-8", "replace"))
    wifi = c.wait_for_wifi(timeout=30.0)
    ctx.event(scenario, "wifi_ready", **wifi)
    ctx.sample(scenario, "wifi_ready")
    # Give DHCP/DNS/SNTP startup traffic time to settle after the link is up.
    time.sleep(float(ctx.cfg["timing"].get("net_settle_seconds", 2.0)))
    base = ctx.sample(scenario, "baseline")
    if not ctx._devhealth_saved:
        try:
            health = c.devhealth_raw(timeout=2.0)
            (ctx.outdir / "devhealth_boot.txt").write_text(health, encoding="utf-8")
            ctx._devhealth_saved = True
        except Exception as exc:
            ctx.event(scenario, "devhealth_error", error=str(exc))
    return base


def soak_sessions(
    ctx: Context,
    scenario: str,
    phase: str,
    duration: float,
    sessions: list,
    extra: dict | None = None,
) -> tuple[int, dict]:
    interval = 1.0 / float(ctx.cfg["timing"].get("sample_hz", 4.0))
    start = time.monotonic()
    end = start + duration
    next_sample = start
    total_before = sum(s.bytes_received for s in sessions)
    last_extra = dict(extra or {})
    while True:
        now = time.monotonic()
        if now >= end:
            break
        for s in sessions:
            s.pump()
        if now >= next_sample:
            bytes_now = sum(s.bytes_received for s in sessions) - total_before
            ex = dict(extra or {})
            ex["bytes_total"] = bytes_now
            ex["active_conns"] = len(sessions)
            if sessions and hasattr(sessions[0], "client") and hasattr(sessions[0], "conn"):
                # SSH or Telnet session
                try:
                    if "ssh_session" in type(sessions[0]).__module__:
                        st = ctx.client.ssh_state(sessions[0].conn, timeout=2.0)
                        ex["ssh_avail"] = st.get("available", 0)
                        ex["ssh_state"] = st.get("state", -1)
                except Exception:
                    pass
            row = ctx.sample(scenario, phase, ex)
            last_extra = ex
            next_sample = now + interval
        sleep_for = min(0.02, max(0.0, end - time.monotonic()))
        if sleep_for > 0:
            time.sleep(sleep_for)
    # final pump to keep byte count accurate
    for s in sessions:
        s.pump()
    bytes_total = sum(s.bytes_received for s in sessions) - total_before
    return bytes_total, last_extra


def _send_chunks(client: UnapiClient, conn: int, data: bytes, chunk: int = 1024) -> None:
    for off in range(0, len(data), chunk):
        client.tcp_send(conn, data[off : off + chunk])


def _http_read(
    ctx: Context,
    scenario: str,
    conn: int,
    phase: str,
    *,
    max_bytes: int,
    timeout: float,
    extra: dict | None = None,
    check_guard: bool = True,
) -> bytes:
    client = ctx.client
    interval = 1.0 / float(ctx.cfg["timing"].get("sample_hz", 4.0))
    data = bytearray()
    start = time.monotonic()
    deadline = start + timeout
    last_data = start
    next_sample = start
    headers_done = False
    while True:
        now = time.monotonic()
        if now >= deadline or len(data) >= max_bytes:
            break
        chunk = client.tcp_rcv(conn, 2048)
        if chunk:
            data.extend(chunk)
            last_data = now
            if b"\r\n\r\n" in data:
                headers_done = True
        else:
            if headers_done and (now - last_data) >= 1.2:
                break
            time.sleep(0.02)
        if time.monotonic() >= next_sample:
            ex = dict(extra or {})
            ex["bytes_total"] = len(data)
            ctx.sample(scenario, phase, ex, check_guard=check_guard)
            next_sample = time.monotonic() + interval
    ex = dict(extra or {})
    ex["bytes_total"] = len(data)
    ctx.sample(scenario, phase + "_done", ex, check_guard=check_guard)
    return bytes(data)


def dns_with_retry(ctx: Context, scenario: str, host: str, cycle: int = 1) -> str:
    last_exc = None
    for attempt in range(1, 6):
        try:
            return ctx.client.dns_query(host, timeout=20.0)
        except Exception as exc:
            last_exc = exc
            ctx.event(scenario, "dns_retry", cycle=cycle, attempt=attempt, host=host, error=str(exc))
            time.sleep(1.5)
    ctx.event(scenario, "dns_failed", cycle=cycle, host=host, error=str(last_exc))
    raise last_exc


def scenario_http_common(
    ctx: Context,
    scenario: str,
    section: str,
    tls: bool,
    cycles: int,
    validate_override: bool | None = None,
) -> None:
    cfg = ctx.cfg[section]
    client = ctx.client
    reset_and_baseline(ctx, scenario)
    host = cfg["host"]
    port = int(cfg["port"])
    path = cfg.get("path", "/")
    request = cfg["request_format"].format(host=host, path=path).encode("utf-8")

    for cycle in range(1, cycles + 1):
        ctx.event(scenario, "cycle_start", cycle=cycle)
        ip = dns_with_retry(ctx, scenario, host, cycle)
        ctx.event(scenario, "dns_ok", cycle=cycle, host=host, ip=ip)
        ctx.sample(scenario, "dns_done", {"cycle": cycle, "resolved_ip": ip})

        conn = None
        try:
            t0 = time.monotonic()
            if tls:
                validate = bool(cfg.get("tls_validate", True)) if validate_override is None else validate_override
                flags = 0x04 | (0x08 if validate else 0)
                conn = client.tcp_open(
                    ip,
                    port,
                    local_port=0xFFFF,
                    flags=flags,
                    hostname=host,
                    timeout=float(ctx.cfg["timing"].get("tls_timeout_seconds", 60.0)),
                )
            else:
                conn = client.tcp_open(
                    ip,
                    port,
                    local_port=0xFFFF,
                    flags=0,
                    timeout=float(ctx.cfg["timing"].get("connect_timeout_seconds", 30.0)),
                )
            open_ms = int((time.monotonic() - t0) * 1000)
            ctx.event(scenario, "open_ok", cycle=cycle, conn=conn, open_ms=open_ms, ip=ip, port=port)
            ctx.sample(scenario, "tls_open" if tls else "tcp_open", {"cycle": cycle, "conn": conn, "open_ms": open_ms})

            _send_chunks(client, conn, request)
            ctx.sample(scenario, "request_sent", {"cycle": cycle, "conn": conn})
            response = _http_read(
                ctx,
                scenario,
                conn,
                "tls_transfer" if tls else "tcp_transfer",
                max_bytes=int(cfg.get("max_response_bytes", 32768)),
                timeout=float(cfg.get("read_timeout_seconds", 15.0)),
                extra={"cycle": cycle, "conn": conn},
            )
            status_line = response.split(b"\r\n", 1)[0].decode("latin1", "replace") if response else ""
            ctx.event(
                scenario,
                "http_response",
                cycle=cycle,
                bytes=len(response),
                status=status_line,
                preview=response[:120].decode("latin1", "replace"),
            )
            if not response.startswith(b"HTTP/"):
                raise UnapiError(f"no HTTP response received (got {len(response)} bytes: {response[:80]!r})")
        finally:
            if conn is not None:
                try:
                    client.tcp_close(conn)
                    ctx.event(scenario, "close_ok", cycle=cycle, conn=conn)
                except Exception as exc:
                    ctx.event(scenario, "close_error", cycle=cycle, conn=conn, error=str(exc))
                    try:
                        client.tcp_abort(conn)
                    except Exception:
                        pass
        ctx.sample(scenario, "after_close", {"cycle": cycle})
        time.sleep(0.4)
        ctx.sample(scenario, "recovery", {"cycle": cycle})
        ctx.event(scenario, "cycle_end", cycle=cycle)


def scenario_baseline(ctx: Context) -> None:
    scenario = "baseline"
    reset_and_baseline(ctx, scenario)
    interval = 1.0 / float(ctx.cfg["timing"].get("sample_hz", 4.0))
    end = time.monotonic() + float(ctx.cfg["timing"].get("idle_seconds", 10.0))
    while time.monotonic() < end:
        ctx.sample(scenario, "idle")
        time.sleep(interval)
    ctx.event(scenario, "idle_done")


def scenario_https_google(ctx: Context) -> None:
    scenario_http_common(ctx, "https_google", "https", tls=True, cycles=1)


def scenario_https_google_cycles(ctx: Context) -> None:
    cycles = int(ctx.cfg["https"].get("cycles", 5))
    scenario_http_common(ctx, "https_google_cycles", "https", tls=True, cycles=cycles)


def scenario_http_plain(ctx: Context) -> None:
    scenario_http_common(ctx, "http_plain", "http_plain", tls=False, cycles=1)


def scenario_tls_multi(
    ctx: Context,
    scenario: str,
    count: int,
    validate: bool,
    allow_reject: bool = False,
) -> None:
    """Sequentially open and service several TLS connections, keeping them active."""
    cfg = ctx.cfg["https"]
    client = ctx.client
    reset_and_baseline(ctx, scenario)
    host = cfg["host"]
    port = int(cfg["port"])
    path = cfg.get("path", "/")
    request = cfg["request_format"].format(host=host, path=path).encode("utf-8")
    ip = dns_with_retry(ctx, scenario, host, 1)
    ctx.event(scenario, "dns_ok", cycle=1, host=host, ip=ip)
    ctx.sample(scenario, "dns_done", {"resolved_ip": ip})
    flags = 0x04 | (0x08 if validate else 0)

    conns: list[int] = []
    try:
        for idx in range(1, count + 1):
            t0 = time.monotonic()
            try:
                conn = client.tcp_open(
                    ip, port, local_port=0xFFFF, flags=flags, hostname=host,
                    timeout=float(ctx.cfg["timing"].get("tls_timeout_seconds", 60.0)),
                )
            except UnapiError as exc:
                if allow_reject and exc.error_code == 9:
                    ctx.event(scenario, "open_rejected", index=idx, error_code=exc.error_code,
                              error=str(exc), validate=validate)
                    ctx.sample(scenario, "open_rejected", {"index": idx,
                                                          "open_count": len(conns),
                                                          "expected_err": 9})
                    break
                raise
            conns.append(conn)
            open_ms = int((time.monotonic() - t0) * 1000)
            ctx.event(scenario, "open_ok", index=idx, conn=conn, open_ms=open_ms,
                      validate=validate)
            ctx.sample(scenario, "tls_open", {"index": idx, "conn": conn, "open_ms": open_ms,
                                              "open_count": len(conns)})
            # Exercise each connection before opening the next one, matching normal
            # UNAPI client use and releasing the post-handshake working set.
            _send_chunks(client, conn, request)
            ctx.sample(scenario, "request_sent", {"index": idx, "conn": conn,
                                                  "open_count": len(conns)})
            response = _http_read(
                ctx, scenario, conn, "tls_transfer",
                max_bytes=int(cfg.get("max_response_bytes", 32768)),
                timeout=float(cfg.get("read_timeout_seconds", 15.0)),
                extra={"index": idx, "conn": conn, "open_count": len(conns)},
            )
            status_line = response.split(b"\r\n", 1)[0].decode("latin1", "replace") if response else ""
            ctx.event(scenario, "http_response", index=idx, conn=conn, bytes=len(response),
                      status=status_line)
            if not response.startswith(b"HTTP/"):
                raise UnapiError(f"conn {conn} no HTTP response (got {len(response)} bytes)")
            ctx.sample(scenario, "conn_ready", {"index": idx, "conn": conn,
                                                "open_count": len(conns)})
        ctx.sample(scenario, "all_active", {"open_count": len(conns)})
    finally:
        for idx, conn in enumerate(conns, 1):
            try:
                client.tcp_close(conn)
                ctx.event(scenario, "close_ok", index=idx, conn=conn)
            except Exception as exc:
                ctx.event(scenario, "close_error", index=idx, conn=conn, error=str(exc))
                try:
                    client.tcp_abort(conn)
                except Exception:
                    pass
    ctx.sample(scenario, "after_close")
    time.sleep(0.4)
    ctx.sample(scenario, "recovery")


def scenario_https_google_two(ctx: Context) -> None:
    if ctx.cfg["https"].get("tls_validate", True):
        scenario_tls_multi(ctx, "https_google_two", 2, validate=True)
    else:
        scenario_tls_multi(ctx, "https_google_two", 2, validate=False)


def scenario_https_google_insecure(ctx: Context) -> None:
    scenario_http_common(ctx, "https_google_insecure", "https", tls=True, cycles=1,
                         validate_override=False)


def scenario_https_google_insecure_four(ctx: Context) -> None:
    scenario_tls_multi(ctx, "https_google_insecure_four", 4, validate=False)


def scenario_https_google_three(ctx: Context) -> None:
    scenario_tls_multi(ctx, "https_google_three", 3, validate=True)


def scenario_https_google_four(ctx: Context) -> None:
    scenario_tls_multi(ctx, "https_google_four", 4, validate=True)


def _https_request_bytes(cfg: dict, host: str) -> bytes:
    return cfg["request_format"].format(host=host, path=cfg.get("path", "/")).encode("utf-8")


def scenario_exclusive_tls_ssh(ctx: Context) -> None:
    """Legacy scenario name: TLS and SSH now coexist.

    Uses the deterministic TLS-first order so the validated TLS connection is
    admitted from the fresh baseline, then verifies an SSH PTY can coexist and
    both remain usable.
    """
    _scenario_mixed(ctx, "exclusive_tls_ssh", 1, 1, True, tls_first=True,
                    expect_ssh=1, expect_tls=1)


def scenario_tls_pressure(ctx: Context) -> None:
    scenario = "tls_pressure"
    cfg = ctx.cfg["https"]
    client = ctx.client
    reset_and_baseline(ctx, scenario)
    host = cfg["host"]
    port = int(cfg["port"])
    request = _https_request_bytes(cfg, host)
    ip = dns_with_retry(ctx, scenario, host, 1)
    ctx.event(scenario, "dns_ok", host=host, ip=ip)
    ctx.sample(scenario, "dns_done", {"resolved_ip": ip})

    conns: list[int] = []
    try:
        c1 = client.tcp_open(
            ip, port, local_port=0xFFFF, flags=0x0C, hostname=host,
            timeout=float(ctx.cfg["timing"].get("tls_timeout_seconds", 60.0)),
        )
        conns.append(c1)
        ctx.event(scenario, "open_ok", index=1, conn=c1)
        ctx.sample(scenario, "tls1_open", {"conn": c1, "open_count": 1})

        # A second validated TLS connection while the first is still unserviced
        # must now be refused by the TLS free-heap/largest-block admission gate.
        try:
            c2 = client.tcp_open(
                ip, port, local_port=0xFFFF, flags=0x0C, hostname=host,
                timeout=float(ctx.cfg["timing"].get("tls_timeout_seconds", 60.0)),
            )
            conns.append(c2)
            raise UnapiError("second unread validated TLS unexpectedly succeeded")
        except UnapiError as exc:
            if exc.error_code != 9:
                raise
            ctx.event(scenario, "tls2_rejected_ok", error_code=exc.error_code)
        rejected = ctx.sample(scenario, "tls2_rejected", {
            "open_count": 1, "expected_err": 9,
        })
        if sum(1 for state in rejected["conn_state"] if state == 4) != 1:
            raise UnapiError(
                f"expected 1 active TLS slot after rejection, got {rejected['conn_state']}"
            )

        # Service the first connection; this releases its post-handshake
        # working set so a second connection can pass the admission gate.
        _send_chunks(client, c1, request)
        r1 = _http_read(
            ctx, scenario, c1, "tls1_transfer",
            max_bytes=int(cfg.get("max_response_bytes", 32768)),
            timeout=float(cfg.get("read_timeout_seconds", 15.0)),
            extra={"conn": c1, "open_count": 1},
        )
        if not r1.startswith(b"HTTP/"):
            raise UnapiError(f"first TLS connection did not return HTTP after pressure: {r1[:80]!r}")
        ctx.event(scenario, "tls1_serviced_ok", bytes=len(r1))
        ctx.sample(scenario, "tls1_serviced", {"conn": c1, "open_count": 1})

        c2 = client.tcp_open(
            ip, port, local_port=0xFFFF, flags=0x0C, hostname=host,
            timeout=float(ctx.cfg["timing"].get("tls_timeout_seconds", 60.0)),
        )
        conns.append(c2)
        ctx.event(scenario, "open_ok", index=2, conn=c2)
        ctx.sample(scenario, "tls2_open", {"conn": c2, "open_count": 2})

        _send_chunks(client, c2, request)
        r2 = _http_read(
            ctx, scenario, c2, "tls2_transfer",
            max_bytes=int(cfg.get("max_response_bytes", 32768)),
            timeout=float(cfg.get("read_timeout_seconds", 15.0)),
            extra={"conn": c2, "open_count": 2},
        )
        if not r2.startswith(b"HTTP/"):
            raise UnapiError(f"second TLS connection did not return HTTP: {r2[:80]!r}")
        ctx.event(scenario, "tls2_serviced_ok", bytes=len(r2))
        ctx.sample(scenario, "both_active", {"open_count": 2})
    finally:
        for idx, conn in enumerate(conns, 1):
            try:
                client.tcp_close(conn)
                ctx.event(scenario, "close_ok", index=idx, conn=conn)
            except Exception as exc:
                ctx.event(scenario, "close_error", index=idx, conn=conn, error=str(exc))
                try:
                    client.tcp_abort(conn)
                except Exception:
                    pass
    ctx.sample(scenario, "after_close")
    time.sleep(0.4)
    ctx.sample(scenario, "recovery")


def scenario_ssh_burst(ctx: Context) -> None:
    scenario = "ssh_burst"
    client = ctx.client
    reset_and_baseline(ctx, scenario)
    conn = None
    pty = None
    try:
        conn = open_ssh(client, ctx.cfg, timeout=60.0)
        ctx.event(scenario, "open_ok", conn=conn)
        ctx.sample(scenario, "ssh_open", {"conn": conn})
        pty = SshPty(client, conn, ctx.cfg)
        pty.drain_quiet(quiet=0.4, max_time=2.0)
        pty.send_text(ctx.cfg["ssh"]["burst_command"])
        ctx.event(scenario, "burst_started", conn=conn)
        ctx.sample(scenario, "burst_started", {"conn": conn, "bytes_total": pty.bytes_received})

        timeout = float(ctx.cfg["timing"].get("ssh_burst_timeout_seconds", 30.0))
        interval = 1.0 / float(ctx.cfg["timing"].get("sample_hz", 4.0))
        deadline = time.monotonic() + timeout
        next_sample = time.monotonic()
        marker = b"UNAPI_3_DONE"
        done = False
        while time.monotonic() < deadline:
            pty.pump()
            if marker in pty.output:
                done = True
                break
            now = time.monotonic()
            if now >= next_sample:
                ctx.sample(scenario, "burst", {"conn": conn, "bytes_total": pty.bytes_received})
                next_sample = now + interval
            time.sleep(0.005)
        if not done:
            raise UnapiError(f"SSH burst marker not received; bytes={pty.bytes_received}")
        ctx.event(scenario, "burst_done", bytes=pty.bytes_received)
        ctx.sample(scenario, "burst_done", {"conn": conn, "bytes_total": pty.bytes_received})
        pty.stop_shell()
        ctx.sample(scenario, "before_close", {"conn": conn, "bytes_total": pty.bytes_received})
    finally:
        if conn is not None:
            try:
                client.ssh_close(conn)
                ctx.event(scenario, "close_ok", conn=conn)
            except Exception as exc:
                ctx.event(scenario, "close_error", conn=conn, error=str(exc))
    ctx.sample(scenario, "after_close", {"bytes_total": pty.bytes_received if pty else 0})
    time.sleep(0.5)
    ctx.sample(scenario, "recovery", {"bytes_total": pty.bytes_received if pty else 0})


def scenario_telnet_htop(ctx: Context) -> None:
    scenario = "telnet_htop"
    tcfg = ctx.cfg["telnet"]
    client = ctx.client
    reset_and_baseline(ctx, scenario)
    conn = None
    sess = None
    try:
        conn = client.tcp_open(tcfg["host"], int(tcfg["port"]), flags=0, timeout=30.0)
        ctx.event(scenario, "open_ok", conn=conn)
        ctx.sample(scenario, "tcp_open", {"conn": conn})
        sess = TelnetSession(client, conn, tcfg)
        sess.negotiate_and_login()
        ctx.event(scenario, "login_ok", conn=conn, rx_bytes=sess.bytes_received,
                  preview=sess.stream.tail_text(200).decode("latin1", "replace"))
        ctx.sample(scenario, "telnet_login", {"conn": conn, "bytes_total": sess.bytes_received})
        sess.start_htop()
        ctx.event(scenario, "htop_started", conn=conn)
        ctx.sample(scenario, "htop_started", {"conn": conn, "bytes_total": sess.bytes_received})
        soak_sessions(
            ctx,
            scenario,
            "htop",
            float(ctx.cfg["timing"].get("htop_soak_seconds", 30.0)),
            [sess],
            {"conn": conn},
        )
        ctx.sample(scenario, "htop_end", {"conn": conn, "bytes_total": sess.bytes_received})
        ctx.event(scenario, "htop_stop_start")
        sess.stop_htop()
        ctx.sample(scenario, "before_close", {"conn": conn, "bytes_total": sess.bytes_received})
    finally:
        if conn is not None:
            try:
                client.tcp_close(conn)
                ctx.event(scenario, "close_ok", conn=conn)
            except Exception as exc:
                ctx.event(scenario, "close_error", conn=conn, error=str(exc))
                try:
                    client.tcp_abort(conn)
                except Exception:
                    pass
    ctx.sample(scenario, "after_close", {"bytes_total": sess.bytes_received if sess else 0})
    time.sleep(0.5)
    ctx.sample(scenario, "recovery", {"bytes_total": sess.bytes_received if sess else 0})


def scenario_telnet_multi(ctx: Context) -> None:
    scenario = "telnet_multi"
    tcfg = ctx.cfg["telnet"]
    client = ctx.client
    n = int(ctx.cfg["timing"].get("telnet_sessions", 4))
    reset_and_baseline(ctx, scenario)
    sessions: list[TelnetSession] = []
    try:
        for i in range(n):
            conn = client.tcp_open(tcfg["host"], int(tcfg["port"]), flags=0, timeout=30.0)
            sess = TelnetSession(client, conn, tcfg)
            sessions.append(sess)
            try:
                sess.negotiate_and_login()
            except Exception as exc:
                ctx.event(scenario, "login_failed", index=i + 1, conn=conn, error=str(exc),
                          preview=sess.stream.tail_text(600).decode("latin1", "replace"))
                raise
            ctx.event(scenario, "login_ok", index=i + 1, conn=conn,
                      preview=sess.stream.tail_text(120).decode("latin1", "replace"))
            ctx.sample(scenario, "session_open", {"index": i + 1, "conn": conn, "open_count": len(sessions)})
        # Run htop on the first session; drain the others as idle sessions.
        sessions[0].start_htop()
        ctx.event(scenario, "htop_started", conn=sessions[0].conn)
        ctx.sample(scenario, "htop_started", {"open_count": len(sessions)})
        soak_sessions(
            ctx,
            scenario,
            "multi_telnet",
            float(ctx.cfg["timing"].get("multi_telnet_soak_seconds", 15.0)),
            sessions,
            {"open_count": len(sessions)},
        )
        ctx.sample(scenario, "htop_end", {"open_count": len(sessions),
                                          "bytes_total": sum(s.bytes_received for s in sessions)})
        sessions[0].stop_htop()
        ctx.sample(scenario, "before_close", {"open_count": len(sessions),
                                              "bytes_total": sum(s.bytes_received for s in sessions)})
    finally:
        for idx, sess in enumerate(sessions, 1):
            try:
                client.tcp_close(sess.conn)
                ctx.event(scenario, "close_ok", index=idx, conn=sess.conn)
            except Exception as exc:
                ctx.event(scenario, "close_error", index=idx, conn=sess.conn, error=str(exc))
                try:
                    client.tcp_abort(sess.conn)
                except Exception:
                    pass
    ctx.sample(scenario, "after_close", {"bytes_total": sum(s.bytes_received for s in sessions)})
    time.sleep(0.5)
    ctx.sample(scenario, "recovery", {"bytes_total": sum(s.bytes_received for s in sessions)})


def scenario_ssh_htop(ctx: Context) -> None:
    scenario = "ssh_htop"
    client = ctx.client
    reset_and_baseline(ctx, scenario)
    conn = None
    pty = None
    try:
        conn = open_ssh(client, ctx.cfg, timeout=60.0)
        ctx.event(scenario, "open_ok", conn=conn)
        ctx.sample(scenario, "ssh_open", {"conn": conn})
        pty = SshPty(client, conn, ctx.cfg)
        pty.start_htop()
        ctx.event(scenario, "htop_started", conn=conn)
        ctx.sample(scenario, "htop_started", {"conn": conn, "bytes_total": pty.bytes_received})
        soak_sessions(
            ctx,
            scenario,
            "htop",
            float(ctx.cfg["timing"].get("htop_soak_seconds", 30.0)),
            [pty],
            {"conn": conn},
        )
        ctx.sample(scenario, "htop_end", {"conn": conn, "bytes_total": pty.bytes_received})
        ctx.event(scenario, "htop_stop_start")
        pty.stop_htop()
        ctx.sample(scenario, "before_close", {"conn": conn, "bytes_total": pty.bytes_received})
    finally:
        if conn is not None:
            try:
                client.ssh_close(conn)
                ctx.event(scenario, "close_ok", conn=conn)
            except Exception as exc:
                ctx.event(scenario, "close_error", conn=conn, error=str(exc))
    ctx.sample(scenario, "after_close", {"bytes_total": pty.bytes_received if pty else 0})
    time.sleep(0.5)
    ctx.sample(scenario, "recovery", {"bytes_total": pty.bytes_received if pty else 0})


def scenario_ssh_cycles(ctx: Context) -> None:
    scenario = "ssh_cycles"
    client = ctx.client
    cycles = int(ctx.cfg["timing"].get("ssh_cycles", 5))
    short_soak = float(ctx.cfg["timing"].get("ssh_cycle_soak_seconds", 5.0))
    reset_and_baseline(ctx, scenario)
    for cycle in range(1, cycles + 1):
        ctx.event(scenario, "cycle_start", cycle=cycle)
        conn = None
        pty = None
        try:
            conn = open_ssh(client, ctx.cfg, timeout=60.0)
            ctx.sample(scenario, "ssh_open", {"cycle": cycle, "conn": conn})
            pty = SshPty(client, conn, ctx.cfg)
            pty.start_htop()
            soak_sessions(ctx, scenario, "htop", short_soak, [pty], {"cycle": cycle, "conn": conn})
            ctx.sample(scenario, "htop_end", {"cycle": cycle, "conn": conn, "bytes_total": pty.bytes_received})
            pty.stop_htop()
            ctx.sample(scenario, "before_close", {"cycle": cycle, "conn": conn, "bytes_total": pty.bytes_received})
        finally:
            if conn is not None:
                try:
                    client.ssh_close(conn)
                    ctx.event(scenario, "close_ok", cycle=cycle, conn=conn)
                except Exception as exc:
                    ctx.event(scenario, "close_error", cycle=cycle, conn=conn, error=str(exc))
        ctx.sample(scenario, "after_close", {"cycle": cycle,
                                             "bytes_total": pty.bytes_received if pty else 0})
        time.sleep(0.25)
        ctx.sample(scenario, "recovery", {"cycle": cycle,
                                          "bytes_total": pty.bytes_received if pty else 0})
        ctx.event(scenario, "cycle_end", cycle=cycle)


def _ssh_open_many(ctx: Context, scenario: str, count: int) -> list[tuple[int, SshPty]]:
    client = ctx.client
    sessions: list[tuple[int, SshPty]] = []
    for idx in range(1, count + 1):
        t0 = time.monotonic()
        try:
            conn = open_ssh(client, ctx.cfg, timeout=60.0)
        except UnapiError as exc:
            if exc.error_code in (9, 127):
                ctx.event(scenario, "open_rejected", index=idx, error_code=exc.error_code,
                          error=str(exc))
                ctx.sample(scenario, "open_rejected", {"index": idx,
                                                      "open_count": len(sessions),
                                                      "expected_err": exc.error_code})
                break
            raise
        open_ms = int((time.monotonic() - t0) * 1000)
        ctx.event(scenario, "open_ok", index=idx, conn=conn, open_ms=open_ms)
        ctx.sample(scenario, "ssh_open", {"index": idx, "conn": conn, "open_ms": open_ms,
                                          "open_count": len(sessions) + 1})
        sessions.append((conn, SshPty(client, conn, ctx.cfg)))
    return sessions


def _ssh_verify_sessions(
    ctx: Context,
    scenario: str,
    sessions: list[tuple[int, SshPty]],
) -> None:
    client = ctx.client
    pending: list[tuple[int, int, SshPty, bytes]] = []
    for idx, (conn, pty) in enumerate(sessions, 1):
        pty.drain_quiet(quiet=0.25, max_time=1.5)
        marker = f"UNAPI_SSH_{idx}_3".encode()
        pty.send_text(f"echo UNAPI_SSH_{idx}_$((1+2))\r")
        pending.append((idx, conn, pty, marker))
    deadline = time.monotonic() + 10.0
    while pending and time.monotonic() < deadline:
        for item in list(pending):
            idx, conn, pty, marker = item
            pty.pump()
            if marker in pty.output:
                pending.remove(item)
                ctx.event(scenario, "ssh_verify_ok", index=idx, conn=conn)
        if pending:
            time.sleep(0.02)
    if pending:
        idx, conn, pty, marker = pending[0]
        raise UnapiError(
            f"SSH session {idx} (conn {conn}) did not answer verify command; "
            f"bytes={pty.bytes_received}"
        )
    ctx.sample(scenario, "ssh_verified", {
        "open_count": len(sessions),
        "bytes_total": sum(p.bytes_received for _, p in sessions),
    })


def _scenario_ssh_multi(
    ctx: Context,
    scenario: str,
    count: int,
    expect_open_count: int | None = None,
) -> None:
    client = ctx.client
    reset_and_baseline(ctx, scenario)
    sessions: list[tuple[int, SshPty]] = []
    try:
        sessions = _ssh_open_many(ctx, scenario, count)
        if expect_open_count is not None and len(sessions) != expect_open_count:
            raise UnapiError(
                f"expected {expect_open_count} SSH sessions, opened {len(sessions)}"
            )
        if sessions:
            _ssh_verify_sessions(ctx, scenario, sessions)
            ctx.sample(scenario, "all_active", {
                "open_count": len(sessions),
                "bytes_total": sum(p.bytes_received for _, p in sessions),
            })
            for idx, (conn, pty) in enumerate(sessions, 1):
                pty.start_htop()
                ctx.event(scenario, "htop_started", index=idx, conn=conn)
            ctx.sample(scenario, "all_htop", {
                "open_count": len(sessions),
                "bytes_total": sum(p.bytes_received for _, p in sessions),
            })
            soak = float(ctx.cfg["timing"].get("multi_ssh_soak_seconds", 8.0))
            soak_sessions(
                ctx, scenario, "htop", soak,
                [pty for _, pty in sessions],
                {"open_count": len(sessions)},
            )
            ctx.sample(scenario, "htop_end", {
                "open_count": len(sessions),
                "bytes_total": sum(p.bytes_received for _, p in sessions),
            })
            ctx.sample(scenario, "before_close", {
                "open_count": len(sessions),
                "bytes_total": sum(p.bytes_received for _, p in sessions),
            })
    finally:
        for idx, (conn, pty) in enumerate(sessions, 1):
            try:
                client.ssh_close(conn)
                ctx.event(scenario, "close_ok", index=idx, conn=conn)
            except Exception as exc:
                ctx.event(scenario, "close_error", index=idx, conn=conn, error=str(exc))
    ctx.sample(scenario, "after_close", {
        "bytes_total": sum(p.bytes_received for _, p in sessions),
    })
    time.sleep(0.4)
    ctx.sample(scenario, "recovery", {
        "bytes_total": sum(p.bytes_received for _, p in sessions),
    })


def scenario_ssh_multi_two(ctx: Context) -> None:
    _scenario_ssh_multi(ctx, "ssh_multi_two", 2, expect_open_count=2)


def scenario_ssh_multi_three(ctx: Context) -> None:
    _scenario_ssh_multi(ctx, "ssh_multi_three", 3, expect_open_count=3)


def scenario_ssh_multi_four(ctx: Context) -> None:
    # With the 120 KiB SSH admission floor, a fresh reset admits three SSH
    # sessions and the fourth must be rejected with SSH_ERR_NO_RSS (127).
    _scenario_ssh_multi(ctx, "ssh_multi_four", 4, expect_open_count=3)


def _scenario_mixed(
    ctx: Context,
    scenario: str,
    ssh_count: int,
    tls_count: int,
    validate_tls: bool,
    *,
    tls_first: bool = False,
    expect_ssh: int | None = None,
    expect_tls: int | None = None,
    expect_rejected: tuple[str, int, int] | None = None,
    acceptable_outcomes: list[tuple[int, int, tuple[str, int, int] | None]] | None = None,
) -> None:
    cfg = ctx.cfg["https"]
    client = ctx.client
    reset_and_baseline(ctx, scenario)
    host = cfg["host"]
    port = int(cfg["port"])
    request = _https_request_bytes(cfg, host)
    ip = dns_with_retry(ctx, scenario, host, 1)
    ctx.event(scenario, "dns_ok", host=host, ip=ip)
    ctx.sample(scenario, "dns_done", {"resolved_ip": ip})
    flags = 0x04 | (0x08 if validate_tls else 0)
    ssh_sessions: list[tuple[int, SshPty]] = []
    tls_conns: list[tuple[int, int]] = []
    rejected: dict | None = None

    def open_ssh_part() -> bool:
        nonlocal rejected
        for idx in range(1, ssh_count + 1):
            t0 = time.monotonic()
            try:
                conn = open_ssh(client, ctx.cfg, timeout=60.0)
            except UnapiError as exc:
                if exc.error_code in (9, 127):
                    rejected = {"type": "ssh", "index": idx, "error_code": exc.error_code,
                                "error": str(exc)}
                    ctx.event(scenario, "open_rejected", **rejected)
                    ctx.sample(scenario, "open_rejected", {
                        "type": "ssh", "index": idx, "expected_err": exc.error_code,
                        "open_count": len(ssh_sessions) + len(tls_conns),
                    })
                    return False
                raise
            open_ms = int((time.monotonic() - t0) * 1000)
            ctx.event(scenario, "open_ok", type="ssh", index=idx, conn=conn, open_ms=open_ms)
            ctx.sample(scenario, "ssh_open", {
                "type": "ssh", "index": idx, "conn": conn, "open_ms": open_ms,
                "open_count": len(ssh_sessions) + len(tls_conns) + 1,
            })
            ssh_sessions.append((conn, SshPty(client, conn, ctx.cfg)))
        return True

    def open_tls_part() -> bool:
        nonlocal rejected
        for idx in range(1, tls_count + 1):
            t0 = time.monotonic()
            try:
                conn = client.tcp_open(
                    ip, port, local_port=0xFFFF, flags=flags, hostname=host,
                    timeout=float(ctx.cfg["timing"].get("tls_timeout_seconds", 60.0)),
                )
            except UnapiError as exc:
                if exc.error_code == 9:
                    rejected = {"type": "tls", "index": idx, "error_code": exc.error_code,
                                "error": str(exc), "validate": validate_tls}
                    ctx.event(scenario, "open_rejected", **rejected)
                    rej_row = ctx.sample(scenario, "open_rejected", {
                        "type": "tls", "index": idx, "expected_err": 9,
                        "open_count": len(ssh_sessions) + len(tls_conns),
                    })
                    if validate_tls and not tls_conns and rej_row.get("ca_cache_size", 0) != 0:
                        raise UnapiError(
                            "validated TLS rejection unexpectedly loaded the CA cache"
                        )
                    return False
                raise
            open_ms = int((time.monotonic() - t0) * 1000)
            tls_conns.append((idx, conn))
            ctx.event(scenario, "open_ok", type="tls", index=idx, conn=conn,
                      open_ms=open_ms, validate=validate_tls)
            ctx.sample(scenario, "tls_open", {
                "type": "tls", "index": idx, "conn": conn, "open_ms": open_ms,
                "open_count": len(ssh_sessions) + len(tls_conns),
            })
            _send_chunks(client, conn, request)
            ctx.sample(scenario, "request_sent", {
                "type": "tls", "index": idx, "conn": conn,
                "open_count": len(ssh_sessions) + len(tls_conns),
            })
            response = _http_read(
                ctx, scenario, conn, "tls_transfer",
                max_bytes=int(cfg.get("max_response_bytes", 32768)),
                timeout=float(cfg.get("read_timeout_seconds", 15.0)),
                extra={"type": "tls", "index": idx, "conn": conn,
                       "open_count": len(ssh_sessions) + len(tls_conns)},
            )
            status_line = response.split(b"\r\n", 1)[0].decode("latin1", "replace") if response else ""
            ctx.event(scenario, "http_response", index=idx, conn=conn, bytes=len(response),
                      status=status_line)
            if not response.startswith(b"HTTP/"):
                raise UnapiError(f"conn {conn} no HTTP response (got {len(response)} bytes)")
            ctx.sample(scenario, "conn_ready", {
                "type": "tls", "index": idx, "conn": conn,
                "open_count": len(ssh_sessions) + len(tls_conns),
            })
        return True

    try:
        if tls_first:
            if open_tls_part():
                open_ssh_part()
        else:
            if open_ssh_part():
                open_tls_part()
        got_rejected = None if rejected is None else (
            rejected.get("type"), rejected.get("index"), rejected.get("error_code")
        )
        if acceptable_outcomes is not None:
            got_outcome = (len(ssh_sessions), len(tls_conns), got_rejected)
            if got_outcome not in acceptable_outcomes:
                raise UnapiError(
                    f"unexpected outcome {got_outcome}; acceptable: {acceptable_outcomes}"
                )
        else:
            if expect_ssh is not None and len(ssh_sessions) != expect_ssh:
                raise UnapiError(
                    f"expected {expect_ssh} active SSH sessions, got {len(ssh_sessions)}"
                )
            if expect_tls is not None and len(tls_conns) != expect_tls:
                raise UnapiError(
                    f"expected {expect_tls} active TLS connections, got {len(tls_conns)}"
                )
            if expect_rejected is not None and got_rejected != expect_rejected:
                raise UnapiError(
                    f"expected rejection {expect_rejected}, got {got_rejected} ({rejected})"
                )
        if ssh_sessions:
            _ssh_verify_sessions(ctx, scenario, ssh_sessions)
        active_ssh = len(ssh_sessions)
        active_tls = len(tls_conns)
        ctx.event(scenario, "mixed_state", ssh_active=active_ssh, tls_active=active_tls,
                  rejected=rejected)
        ctx.sample(scenario, "all_active", {
            "open_count": active_ssh + active_tls,
            "ssh_count_active": active_ssh,
            "tls_count_active": active_tls,
            "mixed_rejected": bool(rejected),
        })
        soak = float(ctx.cfg["timing"].get("mixed_soak_seconds", 2.0))
        interval = 1.0 / float(ctx.cfg["timing"].get("sample_hz", 4.0))
        start = time.monotonic()
        end = start + soak
        next_sample = start
        while time.monotonic() < end:
            for _, pty in ssh_sessions:
                pty.pump()
            now = time.monotonic()
            if now >= next_sample:
                ctx.sample(scenario, "mixed_idle", {
                    "open_count": active_ssh + active_tls,
                    "ssh_count_active": active_ssh,
                    "tls_count_active": active_tls,
                })
                next_sample = now + interval
            time.sleep(0.02)
        ctx.sample(scenario, "before_close", {
            "open_count": active_ssh + active_tls,
            "ssh_count_active": active_ssh,
            "tls_count_active": active_tls,
            "bytes_total": sum(p.bytes_received for _, p in ssh_sessions),
        })
    finally:
        for idx, (conn, pty) in enumerate(ssh_sessions, 1):
            try:
                client.ssh_close(conn)
                ctx.event(scenario, "close_ok", type="ssh", index=idx, conn=conn)
            except Exception as exc:
                ctx.event(scenario, "close_error", type="ssh", index=idx, conn=conn,
                          error=str(exc))
        for idx, conn in tls_conns:
            try:
                client.tcp_close(conn)
                ctx.event(scenario, "close_ok", type="tls", index=idx, conn=conn)
            except Exception as exc:
                ctx.event(scenario, "close_error", type="tls", index=idx, conn=conn,
                          error=str(exc))
                try:
                    client.tcp_abort(conn)
                except Exception:
                    pass
    ctx.sample(scenario, "after_close")
    time.sleep(0.4)
    ctx.sample(scenario, "recovery")


def scenario_mixed_ssh1_tls1_insecure(ctx: Context) -> None:
    _scenario_mixed(ctx, "mixed_ssh1_tls1_insecure", 1, 1, False,
                    expect_ssh=1, expect_tls=1)


def scenario_mixed_ssh1_tls1_validated(ctx: Context) -> None:
    # With one SSH session open, validated TLS sits right at the admission
    # threshold depending on heap layout. It must either be admitted with both
    # active, or be refused with error 9 before loading the CA cache.
    _scenario_mixed(
        ctx, "mixed_ssh1_tls1_validated", 1, 1, True,
        acceptable_outcomes=[(1, 1, None), (1, 0, ("tls", 1, 9))],
    )


def scenario_mixed_tls1_insecure_ssh1(ctx: Context) -> None:
    _scenario_mixed(ctx, "mixed_tls1_insecure_ssh1", 1, 1, False, tls_first=True,
                    expect_ssh=1, expect_tls=1)


def scenario_mixed_tls1_validated_ssh1(ctx: Context) -> None:
    _scenario_mixed(ctx, "mixed_tls1_validated_ssh1", 1, 1, True, tls_first=True,
                    expect_ssh=1, expect_tls=1)


def scenario_mixed_ssh2_tls1_insecure(ctx: Context) -> None:
    _scenario_mixed(ctx, "mixed_ssh2_tls1_insecure", 2, 1, False,
                    expect_ssh=2, expect_tls=1)


def scenario_mixed_ssh2_tls1_validated(ctx: Context) -> None:
    # Validated TLS needs the 58,480 B CA cache; with two SSH sessions open
    # the pre-load memory gate must reject it before touching the CA cache.
    _scenario_mixed(ctx, "mixed_ssh2_tls1_validated", 2, 1, True,
                    expect_ssh=2, expect_tls=0,
                    expect_rejected=("tls", 1, 9))


def scenario_mixed_ssh1_tls2_validated(ctx: Context) -> None:
    # If the SSH-first validated TLS headroom check passes, the first TLS is
    # admitted and the second must be rejected. If the borderline first open
    # is refused due heap layout, it must fail with error 9 before CA loading.
    _scenario_mixed(
        ctx, "mixed_ssh1_tls2_validated", 1, 2, True,
        acceptable_outcomes=[(1, 1, ("tls", 2, 9)), (1, 0, ("tls", 1, 9))],
    )


def _scp_cfg(ctx: Context) -> dict:
    return ctx.cfg.get("scp", {})


def _scp_require_capab(ctx: Context, scenario: str) -> dict:
    cap = ctx.client.ssh_get_capab(timeout=3.0)
    if not (int(cap.get("flags", 0)) & 0x04):
        raise UnapiError(f"SSH_GET_CAPAB does not advertise SCP (bit 2): {cap}")
    ctx.event(scenario, "scp_capab", flags=cap.get("flags"), max_data=cap.get("max_data"))
    return cap


def _scp_open_session(ctx: Context, scenario: str) -> int:
    client = ctx.client
    _scp_require_capab(ctx, scenario)
    conn = open_ssh(client, ctx.cfg, timeout=60.0, subsystem=2)
    st = client.ssh_state(conn)
    if st.get("state") != 3 or st.get("available") != 0:
        raise UnapiError(f"SCP session {conn} not Connected/avail=0: {st}")
    ctx.event(scenario, "scp_session_open", conn=conn)
    return conn


def _scp_assert_connected(ctx: Context, conn: int, label: str) -> dict:
    st = ctx.client.ssh_state(conn)
    if st.get("state") != 3 or st.get("available") != 0:
        raise UnapiError(f"{label}: expected SCP session Connected/avail=0, got {st}")
    return st


def _scp_assert_file_slot(row: dict, conn: int, label: str) -> None:
    idx = int(conn) - 1
    if not (0 <= idx < 4):
        raise UnapiError(f"{label}: invalid conn {conn}")
    if row["conn_state_names"][idx] != "SSH":
        raise UnapiError(f"{label}: slot {idx} state {row['conn_state_names'][idx]}, expected SSH")
    flags = int(row["slot_flags"][idx])
    if (flags & 0x18) != 0x18:
        raise UnapiError(f"{label}: expected SSH session+channel flags, got slot_flags={row['slot_flags']}")
    for i in range(4):
        if i != idx and (row["conn_state_names"][i] != "CLOSED" or row["slot_flags"][i]):
            raise UnapiError(f"{label}: unexpected slot {i} activity: {row['conn_state_names']} {row['slot_flags']}")


def _scp_assert_session_only_slot(row: dict, conn: int, label: str) -> None:
    idx = int(conn) - 1
    if row["conn_state_names"][idx] != "SSH":
        raise UnapiError(f"{label}: slot {idx} state {row['conn_state_names'][idx]}, expected SSH")
    flags = int(row["slot_flags"][idx])
    if (flags & 0x18) != 0x08:
        raise UnapiError(f"{label}: expected SSH session without channel, got slot_flags={row['slot_flags']}")
    for i in range(4):
        if i != idx and (row["conn_state_names"][i] != "CLOSED" or row["slot_flags"][i]):
            raise UnapiError(f"{label}: unexpected slot {i} activity: {row['conn_state_names']} {row['slot_flags']}")


def _scp_assert_all_closed(row: dict, label: str) -> None:
    if any(name != "CLOSED" for name in row["conn_state_names"]) or any(row["slot_flags"]):
        raise UnapiError(
            f"{label}: expected all slots CLOSED/0, got {row['conn_state_names']} {row['slot_flags']}"
        )


def _scp_record_error(
    ctx: Context,
    scenario: str,
    label: str,
    expected: int | tuple[int, ...],
    actual: int,
    **fields,
) -> None:
    expected_tuple = (expected,) if isinstance(expected, int) else expected
    if actual not in expected_tuple:
        raise UnapiError(
            f"{label}: expected error {expected_tuple}, got {actual} ({err_name(actual)})",
            error_code=actual,
        )
    ctx.event(
        scenario,
        "scp_expected_error",
        label=label,
        error_code=actual,
        error=err_name(actual),
        **fields,
    )


def _scp_send_bytes(
    ctx: Context,
    scenario: str,
    conn: int,
    remote_path: str,
    data: bytes,
    *,
    phase: str,
    mode: int = 0o644,
) -> dict:
    client = ctx.client
    scp = _scp_cfg(ctx)
    chunk_size = max(1, min(int(scp.get("chunk_size", 1500)), 2048))
    timeout_s = float(scp.get("transfer_timeout_seconds", 30.0))
    t0 = time.monotonic()
    err, info = client.ssh_scp_open(
        conn, remote_path, receive=False, size=len(data), mode=mode, timeout=20.0
    )
    if err != 0:
        raise UnapiError(
            f"SSH_SCP_OPEN send {remote_path} failed: {err_name(err)} ({err})",
            error_code=err,
        )
    if info.get("size") != len(data):
        raise UnapiError(
            f"SSH_SCP_OPEN send reported size {info.get('size')}, expected {len(data)}"
        )
    open_row = ctx.sample(
        scenario,
        phase + "_file_open",
        {"conn": conn, "direction": "send", "path": remote_path, "size": len(data)},
    )
    _scp_assert_file_slot(open_row, conn, f"{scenario}/{phase}/open")
    ctx.event(
        scenario,
        phase + "_open",
        direction="send",
        path=remote_path,
        size=len(data),
        mode=info.get("mode"),
    )
    offset = 0
    stalls = 0
    deadline = time.monotonic() + timeout_s
    while offset < len(data):
        if time.monotonic() > deadline:
            raise TimeoutError(f"SCP send {remote_path} timed out at {offset}/{len(data)} bytes")
        piece = data[offset : offset + chunk_size]
        err, written = client.ssh_scp_write(conn, piece, timeout=15.0)
        if err in (3, 13):  # NO_DATA / BUFFER: retry
            stalls += 1
            if stalls > 2000:
                raise TimeoutError(f"SCP send {remote_path} stalled at {offset}/{len(data)} bytes")
            time.sleep(0.005)
            continue
        if err != 0:
            raise UnapiError(
                f"SSH_SCP_WRITE {remote_path} failed at {offset}/{len(data)}: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        if written == 0:
            stalls += 1
            if stalls > 2000:
                raise TimeoutError(f"SCP send {remote_path} made no progress at {offset} bytes")
            time.sleep(0.005)
            continue
        offset += written
        stalls = 0
    err = client.ssh_scp_close(conn, timeout=20.0)
    if err != 0:
        raise UnapiError(
            f"SSH_SCP_CLOSE send {remote_path} failed: {err_name(err)} ({err})",
            error_code=err,
        )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    event = {
        "direction": "send",
        "path": remote_path,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "elapsed_ms": elapsed_ms,
    }
    ctx.event(scenario, phase + "_done", **event)
    return event


def _scp_receive_bytes(
    ctx: Context,
    scenario: str,
    conn: int,
    remote_path: str,
    *,
    phase: str,
    out_path: Path | None = None,
) -> tuple[bytes, dict]:
    client = ctx.client
    scp = _scp_cfg(ctx)
    timeout_s = float(scp.get("transfer_timeout_seconds", 30.0))
    t0 = time.monotonic()
    err, info = client.ssh_scp_open(conn, remote_path, receive=True, timeout=20.0)
    if err != 0:
        raise UnapiError(
            f"SSH_SCP_OPEN receive {remote_path} failed: {err_name(err)} ({err})",
            error_code=err,
        )
    expected = int(info["size"])
    open_row = ctx.sample(
        scenario,
        phase + "_file_open",
        {"conn": conn, "direction": "receive", "path": remote_path, "size": expected},
    )
    _scp_assert_file_slot(open_row, conn, f"{scenario}/{phase}/open")
    ctx.event(
        scenario,
        phase + "_open",
        direction="receive",
        path=remote_path,
        size=expected,
        mode=info.get("mode"),
    )
    data = bytearray()
    stalls = 0
    deadline = time.monotonic() + timeout_s
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"SCP receive {remote_path} timed out at {len(data)}/{expected} bytes"
            )
        err, piece = client.ssh_scp_read(conn, 2048, timeout=15.0)
        if err == 3:  # NO_DATA: retry
            stalls += 1
            if stalls > 2000:
                raise TimeoutError(
                    f"SCP receive {remote_path} stalled at {len(data)}/{expected} bytes"
                )
            time.sleep(0.005)
            continue
        if err != 0:
            raise UnapiError(
                f"SSH_SCP_READ {remote_path} failed after {len(data)}/{expected} bytes: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        if not piece:
            break  # ERR_OK with BC=0: end of file
        data.extend(piece)
        if len(data) > expected:
            raise UnapiError(
                f"SSH_SCP_READ {remote_path} exceeded declared size {expected}"
            )
        stalls = 0
    if len(data) != expected:
        raise UnapiError(
            f"SSH_SCP_READ {remote_path} returned {len(data)} bytes, declared {expected}"
        )
    err = client.ssh_scp_close(conn, timeout=20.0)
    if err != 0:
        raise UnapiError(
            f"SSH_SCP_CLOSE receive {remote_path} failed: {err_name(err)} ({err})",
            error_code=err,
        )
    result = bytes(data)
    if out_path is not None:
        Path(out_path).write_bytes(result)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    event = {
        "direction": "receive",
        "path": remote_path,
        "size": len(result),
        "mode": info.get("mode"),
        "sha256": hashlib.sha256(result).hexdigest(),
        "elapsed_ms": elapsed_ms,
    }
    ctx.event(scenario, phase + "_done", **event)
    return result, event


def _scp_close_session_checked(ctx: Context, scenario: str, conn: int) -> None:
    ctx.client.ssh_close(conn)
    ctx.event(scenario, "close_ok", conn=conn)


def scenario_scp_send(ctx: Context) -> None:
    scenario = "scp_send"
    scp = _scp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    send_path = ROOT / scp.get("send_file", "scp_send_test.txt")
    data = send_path.read_bytes()
    remote = scp.get("remote_send_path", "/home/ducasp/unaupi_scp_send_test.txt")
    conn = None
    try:
        conn = _scp_open_session(ctx, scenario)
        open_row = ctx.sample(scenario, "ssh_open", {"conn": conn})
        _scp_assert_session_only_slot(open_row, conn, "scp_send/ssh_open")
        _scp_send_bytes(ctx, scenario, conn, remote, data, phase="send")
        after_send = ctx.sample(scenario, "send_file_closed", {"conn": conn})
        _scp_assert_session_only_slot(after_send, conn, "scp_send/send_file_closed")
        _scp_assert_connected(ctx, conn, "scp_send/readback")
        received, info = _scp_receive_bytes(
            ctx, scenario, conn, remote, phase="readback"
        )
        if received != data:
            raise UnapiError(
                f"SCP readback mismatch for {remote}: got {len(received)} bytes "
                f"sha256={info['sha256']}, expected {len(data)} bytes "
                f"sha256={hashlib.sha256(data).hexdigest()}"
            )
        verified = ctx.sample(scenario, "readback_verified", {
            "conn": conn,
            "size": len(received),
            "sha256": info["sha256"],
        })
        _scp_assert_session_only_slot(verified, conn, "scp_send/readback_verified")
    finally:
        if conn is not None:
            _scp_close_session_checked(ctx, scenario, conn)
    after_close = ctx.sample(scenario, "after_ssh_close", {"conn": conn})
    _scp_assert_all_closed(after_close, "scp_send/after_ssh_close")
    time.sleep(0.5)
    recovery = ctx.sample(scenario, "recovery", {"conn": conn})
    _scp_assert_all_closed(recovery, "scp_send/recovery")
    ctx.event(
        scenario,
        "scp_recovery",
        baseline_free=baseline["free_heap"],
        baseline_largest=baseline["largest_block"],
        recovery_free=recovery["free_heap"],
        recovery_largest=recovery["largest_block"],
        delta_free=recovery["free_heap"] - baseline["free_heap"],
        delta_largest=recovery["largest_block"] - baseline["largest_block"],
    )


def scenario_scp_receive(ctx: Context) -> None:
    scenario = "scp_receive"
    scp = _scp_cfg(ctx)
    baseline = reset_and_baseline(ctx, scenario)
    remote = scp.get("receive_path", "/home/ducasp/telnet_in.pcap")
    exp_size = int(scp.get("receive_size", 5373))
    exp_sha = str(scp.get("receive_sha256", "")).lower()
    conn = None
    try:
        conn = _scp_open_session(ctx, scenario)
        open_row = ctx.sample(scenario, "ssh_open", {"conn": conn})
        _scp_assert_session_only_slot(open_row, conn, "scp_receive/ssh_open")
        data, info = _scp_receive_bytes(
            ctx, scenario, conn, remote, phase="receive",
            out_path=ctx.outdir / "telnet_in.pcap",
        )
        if len(data) != exp_size:
            raise UnapiError(
                f"SCP receive {remote} size {len(data)} != expected {exp_size}"
            )
        if exp_sha and info["sha256"] != exp_sha:
            raise UnapiError(
                f"SCP receive {remote} sha256 {info['sha256']} != expected {exp_sha}"
            )
        verified = ctx.sample(scenario, "receive_verified", {
            "conn": conn,
            "size": len(data),
            "sha256": info["sha256"],
        })
        _scp_assert_session_only_slot(verified, conn, "scp_receive/receive_verified")
    finally:
        if conn is not None:
            _scp_close_session_checked(ctx, scenario, conn)
    after_close = ctx.sample(scenario, "after_ssh_close", {"conn": conn})
    _scp_assert_all_closed(after_close, "scp_receive/after_ssh_close")
    time.sleep(0.5)
    recovery = ctx.sample(scenario, "recovery", {"conn": conn})
    _scp_assert_all_closed(recovery, "scp_receive/recovery")
    ctx.event(
        scenario,
        "scp_recovery",
        baseline_free=baseline["free_heap"],
        baseline_largest=baseline["largest_block"],
        recovery_free=recovery["free_heap"],
        recovery_largest=recovery["largest_block"],
        delta_free=recovery["free_heap"] - baseline["free_heap"],
        delta_largest=recovery["largest_block"] - baseline["largest_block"],
    )


def scenario_scp_multi_files(ctx: Context) -> None:
    scenario = "scp_multi_files"
    scp = _scp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    send_data = (ROOT / scp.get("send_file", "scp_send_test.txt")).read_bytes()
    remote_send = scp.get("remote_send_path", "/home/ducasp/unaupi_scp_send_test.txt")
    remote_second = scp.get("remote_second_path", "/home/ducasp/unaupi_scp_send_second.txt")
    receive_path = scp.get("receive_path", "/home/ducasp/telnet_in.pcap")
    exp_size = int(scp.get("receive_size", 5373))
    exp_sha = str(scp.get("receive_sha256", "")).lower()
    second_data = (b"UNAPI SCP second sequential file test line\n" * 64)
    conn = None
    try:
        conn = _scp_open_session(ctx, scenario)
        open_row = ctx.sample(scenario, "ssh_open", {"conn": conn})
        _scp_assert_session_only_slot(open_row, conn, "scp_multi_files/ssh_open")

        _scp_send_bytes(ctx, scenario, conn, remote_send, send_data, phase="file1_send")
        row = ctx.sample(scenario, "file1_closed", {"conn": conn, "index": 1})
        _scp_assert_session_only_slot(row, conn, "scp_multi_files/file1")
        _scp_assert_connected(ctx, conn, "scp_multi_files/file1")

        data2, info2 = _scp_receive_bytes(
            ctx, scenario, conn, receive_path, phase="file2_receive"
        )
        if len(data2) != exp_size or (exp_sha and info2["sha256"] != exp_sha):
            raise UnapiError(
                f"multi-file receive check failed: size={len(data2)} sha256={info2['sha256']}"
            )
        row = ctx.sample(scenario, "file2_closed", {"conn": conn, "index": 2})
        _scp_assert_session_only_slot(row, conn, "scp_multi_files/file2")
        _scp_assert_connected(ctx, conn, "scp_multi_files/file2")

        _scp_send_bytes(ctx, scenario, conn, remote_second, second_data, phase="file3_send")
        row = ctx.sample(scenario, "file3_closed", {"conn": conn, "index": 3})
        _scp_assert_session_only_slot(row, conn, "scp_multi_files/file3")
        _scp_assert_connected(ctx, conn, "scp_multi_files/file3")

        data4, info4 = _scp_receive_bytes(
            ctx, scenario, conn, remote_second, phase="file4_readback"
        )
        if data4 != second_data:
            raise UnapiError(
                f"multi-file readback mismatch: size={len(data4)} sha256={info4['sha256']}"
            )
        row = ctx.sample(scenario, "file4_closed", {"conn": conn, "index": 4})
        _scp_assert_session_only_slot(row, conn, "scp_multi_files/file4")
        _scp_assert_connected(ctx, conn, "scp_multi_files/file4")
        ctx.event(scenario, "multi_files_ok", files=4, conn=conn)
    finally:
        if conn is not None:
            _scp_close_session_checked(ctx, scenario, conn)
    after_close = ctx.sample(scenario, "after_ssh_close", {"conn": conn})
    _scp_assert_all_closed(after_close, "scp_multi_files/after_ssh_close")
    time.sleep(0.5)
    recovery = ctx.sample(scenario, "recovery", {"conn": conn})
    _scp_assert_all_closed(recovery, "scp_multi_files/recovery")
    ctx.event(
        scenario,
        "scp_recovery",
        baseline_free=baseline["free_heap"],
        baseline_largest=baseline["largest_block"],
        recovery_free=recovery["free_heap"],
        recovery_largest=recovery["largest_block"],
        delta_free=recovery["free_heap"] - baseline["free_heap"],
        delta_largest=recovery["largest_block"] - baseline["largest_block"],
    )


def scenario_scp_errors(ctx: Context) -> None:
    scenario = "scp_errors"
    scp = _scp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    missing = scp.get("missing_path", "/home/ducasp/unaupi_scp_missing_file")
    perm_recv = scp.get("permission_receive_path", "/root/.bashrc")
    perm_send = scp.get("permission_send_path", "/root/unaupi_scp_permission_denied.txt")
    missing_dir = scp.get("missing_send_dir_path", "/home/ducasp/unaupi_scp_missing_dir/out.txt")
    empty_path = scp.get("empty_path", "/home/ducasp/unaupi_scp_empty.txt")
    pcap_path = scp.get("receive_path", "/home/ducasp/telnet_in.pcap")
    conn = None
    try:
        conn = _scp_open_session(ctx, scenario)

        # Reserved flags / empty path / short param block -> ERR_INV_PARAM (4)
        err, _ = client.regular(
            SSH_SCP_OPEN,
            bytes([conn, 0x02]) + struct.pack("<QH", 0, 0) + b"/tmp/x\x00",
        )
        _scp_record_error(ctx, scenario, "reserved_flags", 4, err, path="/tmp/x")
        err, _ = client.regular(
            SSH_SCP_OPEN,
            bytes([conn, 0x01]) + struct.pack("<QH", 0, 0) + b"\x00",
        )
        _scp_record_error(ctx, scenario, "empty_path", 4, err, path="")
        err, _ = client.regular(SSH_SCP_OPEN, bytes([conn, 0x01, 0]))
        _scp_record_error(ctx, scenario, "short_params", 4, err)

        # Missing remote file (receive) -> 136
        err, _ = client.ssh_scp_open(conn, missing, receive=True, timeout=20.0)
        _scp_record_error(ctx, scenario, "missing_receive", 136, err, path=missing)
        _scp_assert_connected(ctx, conn, "scp_errors/missing_receive")

        # Permission denied (receive and send) -> 137
        err, _ = client.ssh_scp_open(conn, perm_recv, receive=True, timeout=20.0)
        _scp_record_error(ctx, scenario, "permission_receive", 137, err, path=perm_recv)
        _scp_assert_connected(ctx, conn, "scp_errors/permission_receive")
        err, _ = client.ssh_scp_open(conn, perm_send, receive=False, size=3, timeout=20.0)
        _scp_record_error(ctx, scenario, "permission_send", 137, err, path=perm_send)
        _scp_assert_connected(ctx, conn, "scp_errors/permission_send")

        # Missing destination directory on send -> 138 (SSH_ERR_FILE_IO per spec)
        err, _ = client.ssh_scp_open(conn, missing_dir, receive=False, size=3, timeout=20.0)
        _scp_record_error(ctx, scenario, "missing_send_dir", 138, err, path=missing_dir)
        _scp_assert_connected(ctx, conn, "scp_errors/missing_send_dir")

        # Second open while a file is active -> 12; wrong direction -> 12;
        # closing incomplete receive -> 138 and session remains connected.
        err, info = client.ssh_scp_open(conn, pcap_path, receive=True, timeout=20.0)
        if err != 0:
            raise UnapiError(f"open receive pcap for error tests failed: {err_name(err)}", error_code=err)
        err, _ = client.ssh_scp_open(conn, pcap_path, receive=True, timeout=20.0)
        _scp_record_error(ctx, scenario, "second_open_active", 12, err, first_path=pcap_path)
        err, written = client.ssh_scp_write(conn, b"x", timeout=10.0)
        _scp_record_error(ctx, scenario, "write_on_receive_file", 12, err, written=written)
        err = client.ssh_scp_close(conn, timeout=20.0)
        _scp_record_error(ctx, scenario, "incomplete_receive_close", 138, err, path=pcap_path)
        _scp_assert_connected(ctx, conn, "scp_errors/incomplete_receive_close")
        err = client.ssh_scp_close(conn, timeout=20.0)
        _scp_record_error(ctx, scenario, "close_without_open_file", 12, err)

        # Read on send file -> 12; write beyond declared size -> 15 (no data written);
        # complete send succeeds; incomplete send close -> 138 and session reusable.
        err, _ = client.ssh_scp_open(conn, empty_path, receive=False, size=4, timeout=20.0)
        if err != 0:
            raise UnapiError(f"open send error-test file failed: {err_name(err)}", error_code=err)
        err, _ = client.ssh_scp_read(conn, 16, timeout=10.0)
        _scp_record_error(ctx, scenario, "read_on_send_file", 12, err, path=empty_path)
        err, written = client.ssh_scp_write(conn, b"abcd", timeout=10.0)
        if err != 0 or written != 4:
            raise UnapiError(f"send 4 bytes failed: err={err_name(err)} written={written}")
        err, written = client.ssh_scp_write(conn, b"x", timeout=10.0)
        _scp_record_error(ctx, scenario, "write_exceeds_size", 15, err, written=written)
        err, written = client.ssh_scp_write(conn, b"", timeout=10.0)
        if err != 0 or written != 0:
            raise UnapiError(f"zero-length write failed: err={err_name(err)} written={written}")
        err = client.ssh_scp_close(conn, timeout=20.0)
        if err != 0:
            raise UnapiError(f"close exact-size send failed: {err_name(err)}", error_code=err)

        err, _ = client.ssh_scp_open(conn, empty_path, receive=False, size=10, timeout=20.0)
        if err != 0:
            raise UnapiError(f"open incomplete send failed: {err_name(err)}", error_code=err)
        err, written = client.ssh_scp_write(conn, b"abc", timeout=10.0)
        if err != 0 or written != 3:
            raise UnapiError(f"partial send failed: err={err_name(err)} written={written}")
        err = client.ssh_scp_close(conn, timeout=20.0)
        _scp_record_error(ctx, scenario, "incomplete_send_close", 138, err, path=empty_path)
        _scp_assert_connected(ctx, conn, "scp_errors/incomplete_send_close")

        # Read/write/close without an open file -> 12.
        err, _ = client.ssh_scp_read(conn, 16, timeout=10.0)
        _scp_record_error(ctx, scenario, "read_without_open_file", 12, err)
        err, written = client.ssh_scp_write(conn, b"", timeout=10.0)
        _scp_record_error(ctx, scenario, "write_without_open_file", 12, err, written=written)
        err = client.ssh_scp_close(conn, timeout=20.0)
        _scp_record_error(ctx, scenario, "close_without_open_file_2", 12, err)

        # Session is reusable after all failed files: empty-file send + receive.
        _scp_send_bytes(ctx, scenario, conn, empty_path, b"", phase="empty_send")
        row = ctx.sample(scenario, "empty_send_closed", {"conn": conn})
        _scp_assert_session_only_slot(row, conn, "scp_errors/empty_send")
        got, info = _scp_receive_bytes(ctx, scenario, conn, empty_path, phase="empty_receive")
        if got != b"" or info["size"] != 0:
            raise UnapiError(f"empty receive mismatch: size={len(got)} info={info}")
        _scp_assert_connected(ctx, conn, "scp_errors/empty_receive")
        ctx.event(scenario, "error_matrix_ok", conn=conn)
    finally:
        if conn is not None:
            _scp_close_session_checked(ctx, scenario, conn)
    after_close = ctx.sample(scenario, "after_ssh_close", {"conn": conn})
    _scp_assert_all_closed(after_close, "scp_errors/after_ssh_close")
    time.sleep(0.5)
    recovery = ctx.sample(scenario, "recovery", {"conn": conn})
    _scp_assert_all_closed(recovery, "scp_errors/recovery")
    ctx.event(
        scenario,
        "scp_recovery",
        baseline_free=baseline["free_heap"],
        baseline_largest=baseline["largest_block"],
        recovery_free=recovery["free_heap"],
        recovery_largest=recovery["largest_block"],
        delta_free=recovery["free_heap"] - baseline["free_heap"],
        delta_largest=recovery["largest_block"] - baseline["largest_block"],
    )


def scenario_scp_cycles(ctx: Context) -> None:
    scenario = "scp_cycles"
    scp = _scp_cfg(ctx)
    client = ctx.client
    cycles = max(1, int(scp.get("cycles", 3)))
    send_data = (ROOT / scp.get("send_file", "scp_send_test.txt")).read_bytes()
    remote_send = scp.get("remote_send_path", "/home/ducasp/unaupi_scp_send_test.txt")
    baseline = reset_and_baseline(ctx, scenario)
    recovery_rows = []
    for cycle in range(1, cycles + 1):
        ctx.event(scenario, "cycle_start", cycle=cycle)
        conn = None
        try:
            conn = _scp_open_session(ctx, scenario)
            _scp_send_bytes(ctx, scenario, conn, remote_send, send_data, phase=f"cycle{cycle}_send")
            received, info = _scp_receive_bytes(
                ctx, scenario, conn, remote_send, phase=f"cycle{cycle}_readback"
            )
            if received != send_data:
                raise UnapiError(
                    f"cycle {cycle} readback mismatch: size={len(received)} sha256={info['sha256']}"
                )
        finally:
            if conn is not None:
                _scp_close_session_checked(ctx, scenario, conn)
        after = ctx.sample(scenario, "after_ssh_close", {"cycle": cycle, "conn": conn})
        _scp_assert_all_closed(after, f"scp_cycles/cycle{cycle}/after_ssh_close")
        time.sleep(0.35)
        recovery = ctx.sample(scenario, "recovery", {"cycle": cycle, "conn": conn})
        _scp_assert_all_closed(recovery, f"scp_cycles/cycle{cycle}/recovery")
        recovery_rows.append(recovery)
        ctx.event(scenario, "cycle_end", cycle=cycle)
    first = recovery_rows[0]
    last = recovery_rows[-1]
    if last["free_heap"] < baseline["free_heap"] - 16384:
        raise UnapiError(
            f"SCP cycles heap recovery too low: baseline={baseline['free_heap']} "
            f"recovery={last['free_heap']}"
        )
    if last["free_heap"] < first["free_heap"] - 4096:
        raise UnapiError(
            f"SCP cycles heap drift: first={first['free_heap']} last={last['free_heap']}"
        )
    ctx.event(
        scenario,
        "scp_cycles_recovery",
        cycles=cycles,
        baseline_free=baseline["free_heap"],
        baseline_largest=baseline["largest_block"],
        first_free=first["free_heap"],
        first_largest=first["largest_block"],
        last_free=last["free_heap"],
        last_largest=last["largest_block"],
    )


def _sftp_cfg(ctx: Context) -> dict:
    return ctx.cfg.get("sftp", {})


def _sftp_require_capab(ctx: Context, scenario: str) -> dict:
    cap = ctx.client.ssh_get_capab(timeout=3.0)
    flags = int(cap.get("flags", 0))
    if not (flags & 0x02):
        raise UnapiError(f"SSH_GET_CAPAB does not advertise SFTP (bit 1): {cap}")
    if int(cap.get("max_data", 0)) != 2048:
        raise UnapiError(f"SSH_GET_CAPAB max_data {cap.get('max_data')} != 2048")
    ctx.event(scenario, "sftp_capab", flags=flags, max_data=cap.get("max_data"))
    return cap


def _sftp_assert_connected(ctx: Context, conn: int, label: str) -> dict:
    st = ctx.client.ssh_state(conn)
    if st.get("state") != 3 or st.get("available") != 0:
        raise UnapiError(f"{label}: expected SFTP session Connected/avail=0, got {st}")
    return st


def _sftp_open_session(ctx: Context, scenario: str) -> int:
    _sftp_require_capab(ctx, scenario)
    conn = open_ssh(ctx.client, ctx.cfg, timeout=60.0, subsystem=1)
    st = _sftp_assert_connected(ctx, conn, f"{scenario}/open")
    ctx.event(scenario, "sftp_session_open", conn=conn, state=st)
    return conn


def _sftp_close_session_checked(ctx: Context, scenario: str, conn: int) -> None:
    ctx.client.ssh_close(conn)
    ctx.event(scenario, "sftp_close_ok", conn=conn)


def _sftp_assert_slot(
    row: dict, conn: int, label: str, *, want_channel: bool
) -> None:
    idx = int(conn) - 1
    if not (0 <= idx < 4):
        raise UnapiError(f"{label}: invalid conn {conn}")
    if row["conn_state_names"][idx] != "SSH":
        raise UnapiError(
            f"{label}: slot {idx} state {row['conn_state_names'][idx]}, expected SSH"
        )
    flags = int(row["slot_flags"][idx])
    expected = 0x18 if want_channel else 0x08
    if (flags & 0x18) != expected:
        raise UnapiError(
            f"{label}: expected slot flags "
            f"{'session+channel' if want_channel else 'session only'}, "
            f"got slot_flags={row['slot_flags']} ({row['slot_flag_names']})"
        )
    for i in range(4):
        if i != idx and (
            row["conn_state_names"][i] != "CLOSED" or int(row["slot_flags"][i])
        ):
            raise UnapiError(
                f"{label}: unexpected slot {i} activity: "
                f"{row['conn_state_names']} {row['slot_flags']}"
            )


def _sftp_assert_session_only_slot(row: dict, conn: int, label: str) -> None:
    _sftp_assert_slot(row, conn, label, want_channel=False)


def _sftp_assert_channel_slot(row: dict, conn: int, label: str) -> None:
    _sftp_assert_slot(row, conn, label, want_channel=True)


def _sftp_assert_all_closed(row: dict, label: str) -> None:
    if any(name != "CLOSED" for name in row["conn_state_names"]) or any(
        int(flags) for flags in row["slot_flags"]
    ):
        raise UnapiError(
            f"{label}: expected all slots CLOSED/0, got "
            f"{row['conn_state_names']} {row['slot_flags']}"
        )


def _sftp_record_error(
    ctx: Context,
    scenario: str,
    label: str,
    expected: int | tuple[int, ...],
    actual: int,
    **fields,
) -> None:
    expected_tuple = (expected,) if isinstance(expected, int) else expected
    if actual not in expected_tuple:
        raise UnapiError(
            f"{label}: expected error {expected_tuple}, got "
            f"{actual} ({err_name(actual)})",
            error_code=actual,
        )
    ctx.event(
        scenario,
        "sftp_expected_error",
        label=label,
        expected_errors=list(expected_tuple),
        error_code=actual,
        error=err_name(actual),
        **fields,
    )


def _sftp_cleanup_file(client: UnapiClient, conn: int, path: str) -> None:
    try:
        client.ssh_sftp_remove(conn, path, timeout=15.0)
    except Exception:
        pass


def _sftp_cleanup_dir(client: UnapiClient, conn: int, path: str) -> None:
    try:
        client.ssh_sftp_rmdir(conn, path, timeout=15.0)
    except Exception:
        pass


def _sftp_decode_entry(data: bytes) -> dict:
    if len(data) < 17:
        raise UnapiError(f"short SFTP directory entry ({len(data)} bytes)")
    flags = data[0]
    if flags & 0xF8:
        raise UnapiError(f"SFTP directory entry has reserved flag bits: 0x{flags:02X}")
    etype = data[1]
    if etype > 4:
        raise UnapiError(f"SFTP directory entry has invalid type {etype}")
    size, mode, mtime = struct.unpack_from("<QHI", data, 2)
    if not (flags & 0x01) and size != 0:
        raise UnapiError(f"SFTP directory entry size set without flag: {size}")
    if not (flags & 0x02) and mode != 0:
        raise UnapiError(f"SFTP directory entry mode set without flag: {mode:o}")
    if not (flags & 0x04) and mtime != 0:
        raise UnapiError(f"SFTP directory entry mtime set without flag: {mtime}")
    name_field = data[16:]
    if name_field[-1] != 0:
        raise UnapiError("SFTP directory entry name is not NUL-terminated")
    raw_name = name_field[:-1]
    if b"\x00" in raw_name:
        raise UnapiError("SFTP directory entry name contains embedded NUL")
    return {
        "flags": flags,
        "type": etype,
        "size": size,
        "mode": mode,
        "mtime": mtime,
        "name_bytes": raw_name,
        "name": raw_name.decode("utf-8", "replace"),
    }


def _sftp_readdir_raw(
    client: UnapiClient,
    conn: int,
    handle: int,
    max_size: int = 2048,
    timeout: float = 10.0,
) -> tuple[int, bytes, int]:
    deadline = time.monotonic() + timeout
    stalls = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"SSH_SFTP_READDIR timed out (max_size={max_size})"
            )
        err, data, required = client.ssh_sftp_readdir(
            conn, handle, max_size, timeout=min(10.0, max(0.1, remaining))
        )
        if err == 3:  # NO_DATA: retry
            stalls += 1
            if stalls > 2000:
                raise TimeoutError(
                    f"SSH_SFTP_READDIR stalled (max_size={max_size})"
                )
            time.sleep(0.005)
            continue
        return err, data, required


def _sftp_next_entry(
    client: UnapiClient,
    conn: int,
    handle: int,
    max_size: int = 2048,
    timeout: float = 10.0,
):
    err, data, required = _sftp_readdir_raw(
        client, conn, handle, max_size=max_size, timeout=timeout
    )
    if err == 0:
        if not data:
            return None
        return _sftp_decode_entry(data)
    if err == 13:
        raise UnapiError(
            f"SSH_SFTP_READDIR returned ERR_BUFFER: required={required}, "
            f"max_size={max_size}",
            error_code=err,
        )
    raise UnapiError(
        f"SSH_SFTP_READDIR failed: {err_name(err)} ({err})", error_code=err
    )


def _sftp_list_dir(
    ctx: Context, scenario: str, conn: int, path: str, *, max_size: int = 2048
) -> list[dict]:
    client = ctx.client
    sftp = _sftp_cfg(ctx)
    err, handle = client.ssh_sftp_opendir(conn, path, timeout=20.0)
    if err != 0:
        raise UnapiError(
            f"SSH_SFTP_OPENDIR {path} failed: {err_name(err)} ({err})",
            error_code=err,
        )
    entries: list[dict] = []
    seen: set[bytes] = set()
    timeout_s = float(sftp.get("transfer_timeout_seconds", 30.0))
    deadline = time.monotonic() + timeout_s
    close_err = None
    try:
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError(f"SFTP listing {path} timed out")
            entry = _sftp_next_entry(
                client, conn, handle, max_size=max_size, timeout=10.0
            )
            if entry is None:
                break
            if entry["name_bytes"] in seen:
                raise UnapiError(
                    f"SFTP listing {path} returned duplicate entry {entry['name']!r}"
                )
            seen.add(entry["name_bytes"])
            entries.append(entry)
            if len(entries) > 10000:
                raise UnapiError(f"SFTP listing {path} returned too many entries")
    finally:
        close_err = client.ssh_sftp_closedir(conn, handle, timeout=15.0)
    if close_err != 0:
        raise UnapiError(
            f"SSH_SFTP_CLOSEDIR {path} failed: {err_name(close_err)} ({close_err})",
            error_code=close_err,
        )
    ctx.event(
        scenario, "sftp_dir_listed", path=path, count=len(entries), max_size=max_size
    )
    return entries


def _sftp_name_map(entries: list[dict]) -> dict[str, dict]:
    return {entry["name"]: entry for entry in entries}


def _sftp_send_bytes(
    ctx: Context,
    scenario: str,
    conn: int,
    remote_path: str,
    data: bytes,
    *,
    phase: str,
    mode: int = 0o644,
    preserve: bool = False,
    declared_size: int | None = None,
) -> dict:
    client = ctx.client
    sftp = _sftp_cfg(ctx)
    if declared_size is None:
        declared_size = len(data)
    chunk_size = max(1, min(int(sftp.get("chunk_size", 1500)), 2048))
    timeout_s = float(sftp.get("transfer_timeout_seconds", 30.0))
    t0 = time.monotonic()
    err, handle, info = client.ssh_sftp_open(
        conn,
        remote_path,
        receive=False,
        preserve=preserve,
        size=declared_size,
        mode=mode,
        timeout=20.0,
    )
    if err != 0:
        raise UnapiError(
            f"SSH_SFTP_OPEN send {remote_path} failed: {err_name(err)} ({err})",
            error_code=err,
        )
    if int(info.get("size", -1)) != declared_size:
        raise UnapiError(
            f"SSH_SFTP_OPEN send {remote_path} reported size {info.get('size')}, "
            f"expected {declared_size}"
        )
    open_row = ctx.sample(
        scenario,
        phase + "_file_open",
        {
            "conn": conn,
            "direction": "send",
            "path": remote_path,
            "size": declared_size,
            "preserve": preserve,
        },
    )
    _sftp_assert_channel_slot(open_row, conn, f"{scenario}/{phase}/open")
    ctx.event(
        scenario,
        phase + "_open",
        direction="send",
        path=remote_path,
        size=declared_size,
        mode=info.get("mode"),
        preserve=preserve,
    )
    offset = 0
    stalls = 0
    deadline = time.monotonic() + timeout_s
    while offset < len(data):
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"SFTP send {remote_path} timed out at {offset}/{len(data)} bytes"
            )
        piece = data[offset : offset + chunk_size]
        err, written = client.ssh_sftp_write(conn, handle, piece, timeout=15.0)
        if err in (3, 13):  # NO_DATA / BUFFER: retry
            stalls += 1
            if stalls > 2000:
                raise TimeoutError(
                    f"SFTP send {remote_path} stalled at {offset}/{len(data)} bytes"
                )
            time.sleep(0.005)
            continue
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_WRITE {remote_path} failed at {offset}/{len(data)}: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        if written == 0:
            stalls += 1
            if stalls > 2000:
                raise TimeoutError(
                    f"SFTP send {remote_path} made no progress at {offset} bytes"
                )
            time.sleep(0.005)
            continue
        if written > len(piece):
            raise UnapiError(
                f"SSH_SFTP_WRITE {remote_path} reported {written} bytes for "
                f"a {len(piece)}-byte chunk"
            )
        offset += written
        stalls = 0
    err = client.ssh_sftp_close(conn, handle, timeout=20.0)
    if err != 0:
        raise UnapiError(
            f"SSH_SFTP_CLOSE send {remote_path} failed: {err_name(err)} ({err})",
            error_code=err,
        )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    event = {
        "direction": "send",
        "path": remote_path,
        "size": len(data),
        "declared_size": declared_size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "elapsed_ms": elapsed_ms,
    }
    ctx.event(scenario, phase + "_done", **event)
    return event


def _sftp_receive_bytes(
    ctx: Context,
    scenario: str,
    conn: int,
    remote_path: str,
    *,
    phase: str,
    out_path: Path | None = None,
) -> tuple[bytes, dict]:
    client = ctx.client
    sftp = _sftp_cfg(ctx)
    timeout_s = float(sftp.get("transfer_timeout_seconds", 30.0))
    t0 = time.monotonic()
    err, handle, info = client.ssh_sftp_open(
        conn, remote_path, receive=True, timeout=20.0
    )
    if err != 0:
        raise UnapiError(
            f"SSH_SFTP_OPEN receive {remote_path} failed: {err_name(err)} ({err})",
            error_code=err,
        )
    expected = int(info.get("size", 0))
    open_row = ctx.sample(
        scenario,
        phase + "_file_open",
        {
            "conn": conn,
            "direction": "receive",
            "path": remote_path,
            "size": expected,
        },
    )
    _sftp_assert_channel_slot(open_row, conn, f"{scenario}/{phase}/open")
    ctx.event(
        scenario,
        phase + "_open",
        direction="receive",
        path=remote_path,
        size=expected,
        mode=info.get("mode"),
    )
    data = bytearray()
    stalls = 0
    deadline = time.monotonic() + timeout_s
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"SFTP receive {remote_path} timed out at "
                f"{len(data)}/{expected} bytes"
            )
        err, piece = client.ssh_sftp_read(conn, handle, 2048, timeout=15.0)
        if err == 3:  # NO_DATA: retry
            stalls += 1
            if stalls > 2000:
                raise TimeoutError(
                    f"SFTP receive {remote_path} stalled at "
                    f"{len(data)}/{expected} bytes"
                )
            time.sleep(0.005)
            continue
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_READ {remote_path} failed after "
                f"{len(data)}/{expected} bytes: {err_name(err)} ({err})",
                error_code=err,
            )
        if not piece:
            break
        data.extend(piece)
        if len(data) > expected:
            raise UnapiError(
                f"SSH_SFTP_READ {remote_path} exceeded declared size {expected}"
            )
        stalls = 0
    if len(data) != expected:
        raise UnapiError(
            f"SSH_SFTP_READ {remote_path} returned {len(data)} bytes, "
            f"declared {expected}"
        )
    err = client.ssh_sftp_close(conn, handle, timeout=20.0)
    if err != 0:
        raise UnapiError(
            f"SSH_SFTP_CLOSE receive {remote_path} failed: "
            f"{err_name(err)} ({err})",
            error_code=err,
        )
    result = bytes(data)
    if out_path is not None:
        Path(out_path).write_bytes(result)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    event = {
        "direction": "receive",
        "path": remote_path,
        "size": len(result),
        "mode": info.get("mode"),
        "sha256": hashlib.sha256(result).hexdigest(),
        "elapsed_ms": elapsed_ms,
    }
    ctx.event(scenario, phase + "_done", **event)
    return result, event


def _sftp_log_recovery(
    ctx: Context,
    scenario: str,
    baseline: dict,
    conn: int | None,
    *,
    phase: str | None = None,
    wait: float = 0.5,
) -> dict:
    after_close = ctx.sample(scenario, "after_ssh_close", {"conn": conn, "phase": phase})
    _sftp_assert_all_closed(after_close, f"{scenario}/after_ssh_close")
    if wait:
        time.sleep(wait)
    recovery = ctx.sample(scenario, "recovery", {"conn": conn, "phase": phase})
    _sftp_assert_all_closed(recovery, f"{scenario}/recovery")
    free_floor = baseline["free_heap"] - 8192
    largest_floor = baseline["largest_block"] - 24576
    if recovery["free_heap"] < free_floor:
        raise UnapiError(
            f"{scenario}/recovery free heap {recovery['free_heap']} below "
            f"baseline {baseline['free_heap']} - 8192 ({free_floor})"
        )
    if recovery["largest_block"] < largest_floor:
        raise UnapiError(
            f"{scenario}/recovery largest block {recovery['largest_block']} below "
            f"baseline {baseline['largest_block']} - 24576 ({largest_floor})"
        )
    fields = {
        "baseline_free": baseline["free_heap"],
        "baseline_largest": baseline["largest_block"],
        "recovery_free": recovery["free_heap"],
        "recovery_largest": recovery["largest_block"],
        "delta_free": recovery["free_heap"] - baseline["free_heap"],
        "delta_largest": recovery["largest_block"] - baseline["largest_block"],
    }
    if phase is not None:
        fields["phase"] = phase
    ctx.event(scenario, "sftp_recovery", **fields)
    return recovery


def scenario_sftp_receive_send(ctx: Context) -> None:
    scenario = "sftp_receive_send"
    sftp = _sftp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    remote_recv = sftp.get("receive_path", "/home/ducasp/telnet_in.pcap")
    exp_size = int(sftp.get("receive_size", 5373))
    exp_sha = str(sftp.get("receive_sha256", "")).lower()
    send_path = ROOT / sftp.get("send_file", "sftp_send_test.txt")
    send_data = send_path.read_bytes()
    remote_send = sftp.get("remote_send_path", "/home/ducasp/sftp_send_test.txt")
    conn = None
    try:
        conn = _sftp_open_session(ctx, scenario)
        open_row = ctx.sample(scenario, "ssh_open", {"conn": conn})
        _sftp_assert_session_only_slot(open_row, conn, "sftp_receive_send/ssh_open")
        data, info = _sftp_receive_bytes(
            ctx,
            scenario,
            conn,
            remote_recv,
            phase="receive",
            out_path=ctx.outdir / "telnet_in.pcap",
        )
        if len(data) != exp_size:
            raise UnapiError(
                f"SFTP receive {remote_recv} size {len(data)} != expected {exp_size}"
            )
        if exp_sha and info["sha256"] != exp_sha:
            raise UnapiError(
                f"SFTP receive {remote_recv} sha256 {info['sha256']} != expected {exp_sha}"
            )
        verified = ctx.sample(
            scenario,
            "receive_verified",
            {"conn": conn, "size": len(data), "sha256": info["sha256"]},
        )
        _sftp_assert_channel_slot(verified, conn, "sftp_receive_send/receive_verified")
        ctx.event(
            scenario,
            "receive_verified",
            path=remote_recv,
            size=len(data),
            sha256=info["sha256"],
        )
        _sftp_assert_connected(ctx, conn, "sftp_receive_send/after_receive")
        sent = _sftp_send_bytes(
            ctx, scenario, conn, remote_send, send_data, phase="send"
        )
        ctx.event(
            scenario,
            "send_verified",
            path=remote_send,
            size=len(send_data),
            sha256=sent["sha256"],
        )
        readback, rb_info = _sftp_receive_bytes(
            ctx, scenario, conn, remote_send, phase="readback"
        )
        if readback != send_data:
            raise UnapiError(
                f"SFTP send readback mismatch for {remote_send}: got "
                f"{len(readback)} bytes sha256={rb_info['sha256']}, expected "
                f"{len(send_data)} bytes sha256={hashlib.sha256(send_data).hexdigest()}"
            )
        rb_row = ctx.sample(
            scenario,
            "readback_verified",
            {"conn": conn, "size": len(readback), "sha256": rb_info["sha256"]},
        )
        _sftp_assert_channel_slot(rb_row, conn, "sftp_receive_send/readback_verified")
        ctx.event(
            scenario,
            "readback_verified",
            path=remote_send,
            size=len(readback),
            sha256=rb_info["sha256"],
        )
    finally:
        if conn is not None:
            _sftp_close_session_checked(ctx, scenario, conn)
    _sftp_log_recovery(ctx, scenario, baseline, conn)


def _sftp_directory_listing_checks(
    home_entries: list[dict],
    sub_entries: list[dict],
    sub_expected: str,
) -> None:
    home = _sftp_name_map(home_entries)
    for required in (".", "..", "telnet_in.pcap", "TESTS"):
        if required not in home:
            raise UnapiError(
                f"home listing missing {required!r}: "
                f"{sorted(entry['name'] for entry in home_entries)}"
            )
    pcap = home["telnet_in.pcap"]
    if pcap["type"] != 1 or pcap["size"] != 5373:
        raise UnapiError(f"unexpected telnet_in.pcap entry: {pcap}")
    if not (pcap["flags"] & 0x01) or not (pcap["flags"] & 0x02):
        raise UnapiError(f"telnet_in.pcap missing attributes: {pcap}")
    if pcap["mode"] != 0o644:
        raise UnapiError(f"unexpected telnet_in.pcap mode: {pcap['mode']:o}")
    tests = home["TESTS"]
    if (
        tests["type"] != 2
        or not (tests["flags"] & 0x02)
        or (tests["mode"] & 0o777) == 0
    ):
        raise UnapiError(f"unexpected TESTS directory entry: {tests}")
    for dot in (".", ".."):
        if dot not in home or home[dot]["type"] != 2:
            raise UnapiError(f"home listing missing directory entry {dot!r}")
    sub = _sftp_name_map(sub_entries)
    for required in (".", "..", sub_expected):
        if required not in sub:
            raise UnapiError(
                f"subdir listing missing {required!r}: "
                f"{sorted(entry['name'] for entry in sub_entries)}"
            )
    expected_entry = sub[sub_expected]
    if expected_entry["type"] != 1:
        raise UnapiError(f"expected {sub_expected} to be a file: {expected_entry}")


def scenario_sftp_directory_navigation(ctx: Context) -> None:
    scenario = "sftp_directory_navigation"
    sftp = _sftp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    home = sftp.get("home_dir", "/home/ducasp")
    subdir = sftp.get("subdir", "/home/ducasp/TESTS")
    sub_expected = sftp.get("subdir_expected_name", "README.MD")
    conn = None
    try:
        conn = _sftp_open_session(ctx, scenario)
        open_row = ctx.sample(scenario, "ssh_open", {"conn": conn})
        _sftp_assert_session_only_slot(
            open_row, conn, "sftp_directory_navigation/ssh_open"
        )

        # Buffer-too-small path: ERR_BUFFER must leave the entry pending.
        err, h_small = client.ssh_sftp_opendir(conn, home, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_OPENDIR home failed: {err_name(err)} ({err})",
                error_code=err,
            )
        try:
            err1, data1, req1 = _sftp_readdir_raw(
                client, conn, h_small, 16, timeout=10.0
            )
            if err1 != 13 or data1 or req1 <= 16:
                raise UnapiError(
                    f"READDIR small buffer: expected ERR_BUFFER with required>16, "
                    f"got err={err_name(err1)} data={len(data1)} required={req1}",
                    error_code=err1,
                )
            err2, data2, req2 = _sftp_readdir_raw(
                client, conn, h_small, 16, timeout=10.0
            )
            if err2 != 13 or data2 or req2 != req1:
                raise UnapiError(
                    f"READDIR pending entry changed after ERR_BUFFER: first={req1}, "
                    f"second err={err_name(err2)} data={len(data2)} required={req2}",
                    error_code=err2,
                )
            err3, data3, _ = _sftp_readdir_raw(
                client, conn, h_small, 2048, timeout=10.0
            )
            if err3 != 0 or not data3:
                raise UnapiError(
                    f"READDIR retry after ERR_BUFFER failed: {err_name(err3)}",
                    error_code=err3,
                )
            first_entry = _sftp_decode_entry(data3)
            ctx.event(
                scenario,
                "readdir_buffer_retry",
                required=req1,
                first_name=first_entry["name"],
            )
        finally:
            close_err = client.ssh_sftp_closedir(conn, h_small, timeout=15.0)
        if close_err != 0:
            raise UnapiError(
                f"SSH_SFTP_CLOSEDIR small-buffer handle failed: "
                f"{err_name(close_err)} ({close_err})",
                error_code=close_err,
            )

        # Interleave two directory handles to exercise independent positions.
        err, h_home = client.ssh_sftp_opendir(conn, home, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_OPENDIR home failed: {err_name(err)} ({err})",
                error_code=err,
            )
        home_entries: list[dict] = []
        err, h_sub = None, None
        try:
            for _ in range(3):
                entry = _sftp_next_entry(client, conn, h_home, 2048, timeout=10.0)
                if entry is None:
                    raise UnapiError("home listing ended before three entries")
                home_entries.append(entry)
            err, h_sub = client.ssh_sftp_opendir(conn, subdir, timeout=20.0)
            if err != 0:
                raise UnapiError(
                    f"SSH_SFTP_OPENDIR {subdir} failed: {err_name(err)} ({err})",
                    error_code=err,
                )
            sub_entries: list[dict] = []
            try:
                deadline = time.monotonic() + float(
                    sftp.get("transfer_timeout_seconds", 30.0)
                )
                while True:
                    if time.monotonic() > deadline:
                        raise TimeoutError(f"SFTP listing {subdir} timed out")
                    entry = _sftp_next_entry(
                        client, conn, h_sub, 2048, timeout=10.0
                    )
                    if entry is None:
                        break
                    sub_entries.append(entry)
                    if len(sub_entries) > 10000:
                        raise UnapiError(f"SFTP listing {subdir} too long")
            finally:
                close_sub = client.ssh_sftp_closedir(conn, h_sub, timeout=15.0)
                h_sub = None
            if close_sub != 0:
                raise UnapiError(
                    f"SSH_SFTP_CLOSEDIR {subdir} failed: "
                    f"{err_name(close_sub)} ({close_sub})",
                    error_code=close_sub,
                )
            ctx.event(
                scenario,
                "subdir_listed",
                path=subdir,
                count=len(sub_entries),
                max_size=2048,
            )
            deadline = time.monotonic() + float(
                sftp.get("transfer_timeout_seconds", 30.0)
            )
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"SFTP listing {home} timed out")
                entry = _sftp_next_entry(client, conn, h_home, 2048, timeout=10.0)
                if entry is None:
                    break
                home_entries.append(entry)
                if len(home_entries) > 10000:
                    raise UnapiError(f"SFTP listing {home} too long")
            eof_err, eof_data, _ = _sftp_readdir_raw(
                client, conn, h_home, 2048, timeout=10.0
            )
            if eof_err != 0 or eof_data:
                raise UnapiError(
                    f"repeated READDIR after EOF: expected OK/empty, got "
                    f"{err_name(eof_err)} data={len(eof_data)}",
                    error_code=eof_err,
                )
            close_home = client.ssh_sftp_closedir(conn, h_home, timeout=15.0)
            h_home = None
            if close_home != 0:
                raise UnapiError(
                    f"SSH_SFTP_CLOSEDIR home failed: "
                    f"{err_name(close_home)} ({close_home})",
                    error_code=close_home,
                )
            home_names = [entry["name_bytes"] for entry in home_entries]
            if len(home_names) != len(set(home_names)):
                raise UnapiError("home listing returned duplicate names")
            sub_names = [entry["name_bytes"] for entry in sub_entries]
            if len(sub_names) != len(set(sub_names)):
                raise UnapiError("subdir listing returned duplicate names")
            _sftp_directory_listing_checks(home_entries, sub_entries, sub_expected)
            row = ctx.sample(
                scenario,
                "directories_listed",
                {"conn": conn, "home_entries": len(home_entries), "sub_entries": len(sub_entries)},
            )
            _sftp_assert_channel_slot(
                row, conn, "sftp_directory_navigation/directories_listed"
            )
            ctx.event(
                scenario,
                "directory_navigation_verified",
                home_count=len(home_entries),
                subdir_count=len(sub_entries),
            )
            _sftp_assert_connected(
                ctx, conn, "sftp_directory_navigation/after_listing"
            )
        finally:
            if h_sub is not None:
                client.ssh_sftp_closedir(conn, h_sub, timeout=15.0)
            if h_home is not None:
                client.ssh_sftp_closedir(conn, h_home, timeout=15.0)
    finally:
        if conn is not None:
            _sftp_close_session_checked(ctx, scenario, conn)
    _sftp_log_recovery(ctx, scenario, baseline, conn)


def scenario_sftp_above_home(ctx: Context) -> None:
    scenario = "sftp_above_home"
    sftp = _sftp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    parent_dir = sftp.get("parent_dir", "/home")
    denied_path = sftp.get(
        "above_home_denied_path", "/home/unaupi_sftp_above_home_denied.txt"
    )
    work_dir = sftp.get("above_home_dir", "/tmp")
    source_path = sftp.get(
        "above_home_source_path", "/tmp/unaupi_sftp_above_home_source.txt"
    )
    new_path = sftp.get(
        "above_home_new_path", "/tmp/unaupi_sftp_above_home_new.txt"
    )
    source_data = (
        b"SFTP above-home source line: folder outside home transfer check.\n"
        * 48
    )
    new_data = (
        b"SFTP new file in the same above-home folder.\n" * 55
    )
    conn = None
    try:
        conn = _sftp_open_session(ctx, scenario)
        source_open = ctx.sample(
            scenario, "ssh_open", {"conn": conn}
        )
        _sftp_assert_session_only_slot(
            source_open, conn, "sftp_above_home/ssh_open"
        )
        _sftp_cleanup_file(client, conn, source_path)
        _sftp_cleanup_file(client, conn, new_path)
        parent_entries = _sftp_list_dir(ctx, scenario, conn, parent_dir)
        parent_map = _sftp_name_map(parent_entries)
        if "ducasp" not in parent_map or parent_map["ducasp"]["type"] != 2:
            raise UnapiError(
                f"{parent_dir} listing missing ducasp directory: "
                f"{sorted(parent_map)}"
            )
        err, _, _ = client.ssh_sftp_open(
            conn, denied_path, receive=False, size=0, timeout=20.0
        )
        _sftp_record_error(
            ctx,
            scenario,
            "parent_not_writable",
            137,
            err,
            path=denied_path,
        )
        ctx.event(
            scenario,
            "above_home_note",
            parent_dir=parent_dir,
            parent_writable=False,
            working_dir=work_dir,
            reason="home user lacks write permission on /home; using writable /tmp",
        )

        _sftp_send_bytes(
            ctx, scenario, conn, source_path, source_data, phase="source_write"
        )
        received_source, source_info = _sftp_receive_bytes(
            ctx, scenario, conn, source_path, phase="source_receive"
        )
        if received_source != source_data:
            raise UnapiError(
                f"SFTP receive {source_path} mismatch: size={len(received_source)} "
                f"sha256={source_info['sha256']}"
            )
        ctx.event(
            scenario,
            "source_transfer_verified",
            path=source_path,
            size=len(received_source),
            sha256=source_info["sha256"],
        )

        _sftp_send_bytes(
            ctx, scenario, conn, new_path, new_data, phase="new_file_send"
        )
        received_new, new_info = _sftp_receive_bytes(
            ctx, scenario, conn, new_path, phase="new_file_readback"
        )
        if received_new != new_data:
            raise UnapiError(
                f"SFTP add file {new_path} mismatch: size={len(received_new)} "
                f"sha256={new_info['sha256']}"
            )
        listing = _sftp_list_dir(ctx, scenario, conn, work_dir)
        listing_map = _sftp_name_map(listing)
        for basename, expected_data in (
            (source_path.rsplit("/", 1)[-1], source_data),
            (new_path.rsplit("/", 1)[-1], new_data),
        ):
            if basename not in listing_map:
                raise UnapiError(
                    f"{work_dir} listing missing {basename!r}: "
                    f"{sorted(listing_map)}"
                )
            entry = listing_map[basename]
            if (
                entry["type"] != 1
                or entry["size"] != len(expected_data)
                or (entry["mode"] & 0o777) != 0o644
            ):
                raise UnapiError(
                    f"unexpected {work_dir}/{basename} entry: {entry}"
                )
        ctx.event(
            scenario,
            "above_home_new_file_verified",
            path=new_path,
            size=len(received_new),
            sha256=new_info["sha256"],
            listing_count=len(listing),
        )

        for path in (source_path, new_path):
            err = client.ssh_sftp_remove(conn, path, timeout=20.0)
            if err != 0:
                raise UnapiError(
                    f"SSH_SFTP_REMOVE cleanup {path} failed: {err_name(err)} ({err})",
                    error_code=err,
                )
            missing, _, _ = client.ssh_sftp_open(
                conn, path, receive=True, timeout=20.0
            )
            _sftp_record_error(
                ctx,
                scenario,
                "cleanup_missing_" + path.rsplit("/", 1)[-1],
                136,
                missing,
                path=path,
            )
        row = ctx.sample(scenario, "above_home_verified", {"conn": conn})
        _sftp_assert_channel_slot(row, conn, "sftp_above_home/above_home_verified")
        _sftp_assert_connected(ctx, conn, "sftp_above_home/after_operations")
    finally:
        if conn is not None:
            _sftp_cleanup_file(client, conn, source_path)
            _sftp_cleanup_file(client, conn, new_path)
            _sftp_close_session_checked(ctx, scenario, conn)
    _sftp_log_recovery(ctx, scenario, baseline, conn)


def scenario_sftp_file_ops(ctx: Context) -> None:
    scenario = "sftp_file_ops"
    sftp = _sftp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    home = sftp.get("home_dir", "/home/ducasp")
    ops_file = sftp.get("ops_file_path", "/home/ducasp/sftp_ops_test.txt")
    ops_renamed = sftp.get(
        "ops_file_renamed_path", "/home/ducasp/sftp_ops_test_renamed.txt"
    )
    preserve_path = sftp.get(
        "preserve_path", "/home/ducasp/unaupi_sftp_preserve_test.txt"
    )
    file_data = b"SFTP file create rename delete test line.\n" * 100
    initial_preserve = (
        b"Initial longer file content for preserve truncation test.\n" * 64
    )
    short_preserve = b"Preserved send final content.\n" * 40
    replacement = b"Default replace shorter content.\n" * 30
    if not (len(initial_preserve) > len(short_preserve) > len(replacement)):
        raise AssertionError("preserve test data sizes are not decreasing")
    conn = None
    try:
        conn = _sftp_open_session(ctx, scenario)
        for path in (ops_file, ops_renamed, preserve_path):
            _sftp_cleanup_file(client, conn, path)

        base_old = ops_file.rsplit("/", 1)[-1]
        base_new = ops_renamed.rsplit("/", 1)[-1]
        _sftp_send_bytes(
            ctx, scenario, conn, ops_file, file_data, phase="create"
        )
        listing = _sftp_name_map(_sftp_list_dir(ctx, scenario, conn, home))
        if base_old not in listing:
            raise UnapiError(f"created file {ops_file} missing from {home} listing")
        created = listing[base_old]
        if (
            created["type"] != 1
            or created["size"] != len(file_data)
            or (created["mode"] & 0o777) != 0o644
        ):
            raise UnapiError(f"unexpected created file entry: {created}")
        ctx.event(
            scenario,
            "file_created",
            path=ops_file,
            size=len(file_data),
            sha256=hashlib.sha256(file_data).hexdigest(),
        )
        got, got_info = _sftp_receive_bytes(
            ctx, scenario, conn, ops_file, phase="create_readback"
        )
        if got != file_data:
            raise UnapiError(
                f"created file readback mismatch: {got_info['sha256']}"
            )

        err = client.ssh_sftp_rename(conn, ops_file, ops_renamed, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_RENAME {ops_file} -> {ops_renamed} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        ctx.event(scenario, "file_renamed", old_path=ops_file, new_path=ops_renamed)
        listing2 = _sftp_name_map(_sftp_list_dir(ctx, scenario, conn, home))
        if base_old in listing2:
            raise UnapiError(f"old file {base_old} still listed after rename")
        if base_new not in listing2:
            raise UnapiError(f"renamed file {base_new} missing from listing")
        renamed_entry = listing2[base_new]
        if renamed_entry["type"] != 1 or renamed_entry["size"] != len(file_data):
            raise UnapiError(f"unexpected renamed entry: {renamed_entry}")
        err, h_missing, _ = client.ssh_sftp_open(
            conn, ops_file, receive=True, timeout=20.0
        )
        _sftp_record_error(
            ctx, scenario, "old_file_missing_after_rename", 136, err, path=ops_file
        )
        if err == 0:
            client.ssh_sftp_close(conn, h_missing, timeout=20.0)
        got2, got2_info = _sftp_receive_bytes(
            ctx, scenario, conn, ops_renamed, phase="rename_readback"
        )
        if got2 != file_data:
            raise UnapiError(
                f"renamed file readback mismatch: {got2_info['sha256']}"
            )

        _sftp_send_bytes(
            ctx,
            scenario,
            conn,
            preserve_path,
            initial_preserve,
            phase="preserve_initial",
        )
        _sftp_send_bytes(
            ctx,
            scenario,
            conn,
            preserve_path,
            short_preserve,
            phase="preserve_shorter",
            preserve=True,
        )
        got3, got3_info = _sftp_receive_bytes(
            ctx, scenario, conn, preserve_path, phase="preserve_readback"
        )
        if (
            got3_info.get("size") != len(short_preserve)
            or len(got3) != len(short_preserve)
            or got3 != short_preserve
        ):
            raise UnapiError(
                f"preserve truncation failed: reported_size={got3_info.get('size')} "
                f"read_size={len(got3)} expected={len(short_preserve)}"
            )
        ctx.event(
            scenario,
            "preserve_truncate_verified",
            path=preserve_path,
            original_size=len(initial_preserve),
            final_size=len(short_preserve),
            sha256=got3_info["sha256"],
        )

        _sftp_send_bytes(
            ctx,
            scenario,
            conn,
            preserve_path,
            replacement,
            phase="replace_shorter",
        )
        got4, got4_info = _sftp_receive_bytes(
            ctx, scenario, conn, preserve_path, phase="replace_readback"
        )
        if (
            got4_info.get("size") != len(replacement)
            or len(got4) != len(replacement)
            or got4 != replacement
        ):
            raise UnapiError(
                f"default truncate replace failed: reported_size="
                f"{got4_info.get('size')} read_size={len(got4)} "
                f"expected={len(replacement)}"
            )
        ctx.event(
            scenario,
            "replace_truncate_verified",
            path=preserve_path,
            previous_size=len(short_preserve),
            final_size=len(replacement),
            sha256=got4_info["sha256"],
        )

        err = client.ssh_sftp_remove(conn, ops_renamed, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_REMOVE {ops_renamed} failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err, h_deleted, _ = client.ssh_sftp_open(
            conn, ops_renamed, receive=True, timeout=20.0
        )
        _sftp_record_error(
            ctx, scenario, "deleted_file_missing", 136, err, path=ops_renamed
        )
        if err == 0:
            client.ssh_sftp_close(conn, h_deleted, timeout=20.0)
        listing3 = _sftp_name_map(_sftp_list_dir(ctx, scenario, conn, home))
        if base_new in listing3:
            raise UnapiError(f"deleted file {base_new} still in listing")
        err = client.ssh_sftp_remove(conn, preserve_path, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_REMOVE {preserve_path} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        ctx.event(
            scenario,
            "file_deleted",
            paths=[ops_renamed, preserve_path],
        )
        row = ctx.sample(scenario, "file_ops_verified", {"conn": conn})
        _sftp_assert_channel_slot(row, conn, "sftp_file_ops/file_ops_verified")
        _sftp_assert_connected(ctx, conn, "sftp_file_ops/after_operations")
    finally:
        if conn is not None:
            for path in (ops_file, ops_renamed, preserve_path):
                _sftp_cleanup_file(client, conn, path)
            _sftp_close_session_checked(ctx, scenario, conn)
    _sftp_log_recovery(ctx, scenario, baseline, conn)


def scenario_sftp_dir_ops(ctx: Context) -> None:
    scenario = "sftp_dir_ops"
    sftp = _sftp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    home = sftp.get("home_dir", "/home/ducasp")
    dir_path = sftp.get("ops_dir_path", "/home/ducasp/sftp_ops_test_dir")
    dir_renamed = sftp.get(
        "ops_dir_renamed_path", "/home/ducasp/sftp_ops_test_dir_renamed"
    )
    inside_name = sftp.get("ops_dir_inside_name", "inside.txt")
    inside_old = dir_path + "/" + inside_name
    inside_renamed = dir_renamed + "/" + inside_name
    inside_data = b"SFTP directory operation nested file content.\n" * 45
    base_dir = dir_path.rsplit("/", 1)[-1]
    base_renamed = dir_renamed.rsplit("/", 1)[-1]
    conn = None
    try:
        conn = _sftp_open_session(ctx, scenario)
        _sftp_cleanup_file(client, conn, inside_old)
        _sftp_cleanup_file(client, conn, inside_renamed)
        _sftp_cleanup_dir(client, conn, dir_path)
        _sftp_cleanup_dir(client, conn, dir_renamed)

        err = client.ssh_sftp_mkdir(conn, dir_path, mode=0o755, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_MKDIR {dir_path} failed: {err_name(err)} ({err})",
                error_code=err,
            )
        ctx.event(scenario, "dir_created", path=dir_path, mode=0o755)
        listing = _sftp_name_map(_sftp_list_dir(ctx, scenario, conn, home))
        if base_dir not in listing:
            raise UnapiError(f"created dir {base_dir} missing from home listing")
        dentry = listing[base_dir]
        if dentry["type"] != 2 or (dentry["mode"] & 0o777) != 0o755:
            raise UnapiError(f"unexpected created dir entry: {dentry}")

        entries = _sftp_list_dir(ctx, scenario, conn, dir_path)
        if {entry["name"] for entry in entries} != {".", ".."}:
            raise UnapiError(
                f"new directory {dir_path} not empty: "
                f"{sorted(entry['name'] for entry in entries)}"
            )

        _sftp_send_bytes(
            ctx, scenario, conn, inside_old, inside_data, phase="inside_send"
        )
        entries = _sftp_name_map(_sftp_list_dir(ctx, scenario, conn, dir_path))
        if inside_name not in entries:
            raise UnapiError(f"{inside_name} missing from {dir_path} listing")
        inside_entry = entries[inside_name]
        if (
            inside_entry["type"] != 1
            or inside_entry["size"] != len(inside_data)
            or (inside_entry["mode"] & 0o777) != 0o644
        ):
            raise UnapiError(f"unexpected inside file entry: {inside_entry}")
        got, got_info = _sftp_receive_bytes(
            ctx, scenario, conn, inside_old, phase="inside_readback"
        )
        if got != inside_data:
            raise UnapiError(f"inside file readback mismatch: {got_info['sha256']}")

        err = client.ssh_sftp_rename(conn, dir_path, dir_renamed, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_RENAME {dir_path} -> {dir_renamed} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        ctx.event(
            scenario,
            "dir_renamed",
            old_path=dir_path,
            new_path=dir_renamed,
        )
        old_err, old_handle = client.ssh_sftp_opendir(conn, dir_path, timeout=20.0)
        _sftp_record_error(
            ctx, scenario, "old_dir_missing_after_rename", 136, old_err, path=dir_path
        )
        if old_err == 0:
            client.ssh_sftp_closedir(conn, old_handle, timeout=15.0)
        renamed_entries = _sftp_name_map(
            _sftp_list_dir(ctx, scenario, conn, dir_renamed)
        )
        if inside_name not in renamed_entries:
            raise UnapiError(
                f"{inside_name} missing from renamed dir listing: "
                f"{sorted(renamed_entries)}"
            )
        got2, got2_info = _sftp_receive_bytes(
            ctx, scenario, conn, inside_renamed, phase="renamed_inside_readback"
        )
        if got2 != inside_data:
            raise UnapiError(
                f"file inside renamed dir mismatch: {got2_info['sha256']}"
            )
        home_after = _sftp_name_map(_sftp_list_dir(ctx, scenario, conn, home))
        if base_dir in home_after:
            raise UnapiError(f"old dir {base_dir} still listed after rename")
        if base_renamed not in home_after:
            raise UnapiError(f"renamed dir {base_renamed} missing from home listing")

        err = client.ssh_sftp_remove(conn, inside_renamed, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_REMOVE {inside_renamed} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        gone_err, gone_handle, _ = client.ssh_sftp_open(
            conn, inside_renamed, receive=True, timeout=20.0
        )
        _sftp_record_error(
            ctx,
            scenario,
            "inside_file_deleted",
            136,
            gone_err,
            path=inside_renamed,
        )
        if gone_err == 0:
            client.ssh_sftp_close(conn, gone_handle, timeout=20.0)
        final_dir_entries = _sftp_list_dir(ctx, scenario, conn, dir_renamed)
        if {entry["name"] for entry in final_dir_entries} != {".", ".."}:
            raise UnapiError(
                f"renamed dir not empty after deleting file: "
                f"{sorted(entry['name'] for entry in final_dir_entries)}"
            )
        err = client.ssh_sftp_rmdir(conn, dir_renamed, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_RMDIR {dir_renamed} failed: {err_name(err)} ({err})",
                error_code=err,
            )
        missing_dir_err, missing_dir_handle = client.ssh_sftp_opendir(
            conn, dir_renamed, timeout=20.0
        )
        _sftp_record_error(
            ctx,
            scenario,
            "dir_missing_after_rmdir",
            136,
            missing_dir_err,
            path=dir_renamed,
        )
        if missing_dir_err == 0:
            client.ssh_sftp_closedir(conn, missing_dir_handle, timeout=15.0)
        final_home = _sftp_name_map(_sftp_list_dir(ctx, scenario, conn, home))
        for removed_name in (base_dir, base_renamed):
            if removed_name in final_home:
                raise UnapiError(
                    f"directory {removed_name} still listed after rmdir"
                )
        ctx.event(
            scenario,
            "dir_deleted",
            path=dir_renamed,
        )
        row = ctx.sample(scenario, "dir_ops_verified", {"conn": conn})
        _sftp_assert_channel_slot(row, conn, "sftp_dir_ops/dir_ops_verified")
        _sftp_assert_connected(ctx, conn, "sftp_dir_ops/after_operations")
    finally:
        if conn is not None:
            _sftp_cleanup_file(client, conn, inside_old)
            _sftp_cleanup_file(client, conn, inside_renamed)
            _sftp_cleanup_dir(client, conn, dir_path)
            _sftp_cleanup_dir(client, conn, dir_renamed)
            _sftp_close_session_checked(ctx, scenario, conn)
    _sftp_log_recovery(ctx, scenario, baseline, conn)


def scenario_sftp_resume(ctx: Context) -> None:
    scenario = "sftp_resume"
    sftp = _sftp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    receive_path = sftp.get("receive_path", "/home/ducasp/telnet_in.pcap")
    exp_size = int(sftp.get("receive_size", 5373))
    exp_sha = str(sftp.get("receive_sha256", "")).lower()
    send_file = ROOT / sftp.get("send_file", "sftp_send_test.txt")
    send_data = send_file.read_bytes()
    remote_send = sftp.get(
        "resume_send_path", "/home/ducasp/sftp_resume_send_test.txt"
    )
    prefix_len = int(sftp.get("resume_prefix", 1500))
    chunk_size = max(1, min(int(sftp.get("chunk_size", 1500)), 2048))
    timeout_s = float(sftp.get("transfer_timeout_seconds", 30.0))
    if not (0 < prefix_len < exp_size):
        raise AssertionError(
            f"resume_prefix {prefix_len} must be between 0 and {exp_size}"
        )
    if not (0 < prefix_len < len(send_data)):
        raise AssertionError(
            f"resume_prefix {prefix_len} must be between 0 and {len(send_data)}"
        )
    conn = None
    try:
        # Receive interruption: read the prefix, then disconnect with the file open.
        conn = _sftp_open_session(ctx, scenario)
        row = ctx.sample(scenario, "ssh_open_1", {"conn": conn})
        _sftp_assert_session_only_slot(row, conn, "sftp_resume/ssh_open_1")
        err, h_recv, info = client.ssh_sftp_open(
            conn, receive_path, receive=True, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_OPEN receive {receive_path} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        if int(info.get("size", -1)) != exp_size:
            raise UnapiError(
                f"receive file size {info.get('size')} != expected {exp_size}"
            )
        open_row = ctx.sample(
            scenario,
            "receive_open_1",
            {"conn": conn, "handle": h_recv, "size": exp_size},
        )
        _sftp_assert_channel_slot(open_row, conn, "sftp_resume/receive_open_1")
        prefix = bytearray()
        stalls = 0
        deadline = time.monotonic() + timeout_s
        while len(prefix) < prefix_len:
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"receive prefix timed out at {len(prefix)}/{prefix_len}"
                )
            want = min(2048, prefix_len - len(prefix))
            err, piece = client.ssh_sftp_read(conn, h_recv, want, timeout=15.0)
            if err == 3:
                stalls += 1
                if stalls > 2000:
                    raise TimeoutError("receive prefix stalled")
                time.sleep(0.005)
                continue
            if err != 0:
                raise UnapiError(
                    f"SSH_SFTP_READ prefix failed after {len(prefix)} bytes: "
                    f"{err_name(err)} ({err})",
                    error_code=err,
                )
            if not piece:
                raise UnapiError(
                    f"SSH_SFTP_READ prefix ended early at {len(prefix)}/{prefix_len}"
                )
            prefix.extend(piece)
            stalls = 0
        if len(prefix) != prefix_len:
            raise UnapiError(
                f"received prefix length {len(prefix)} != {prefix_len}"
            )
        ctx.event(
            scenario,
            "receive_interrupted",
            conn=conn,
            handle=h_recv,
            received=len(prefix),
            size=exp_size,
        )
        _sftp_close_session_checked(ctx, scenario, conn)
        conn = None
        after_disc1 = ctx.sample(scenario, "after_disconnect_1", {})
        _sftp_assert_all_closed(after_disc1, "sftp_resume/after_disconnect_1")

        # Reconnect and resume receive with SEEK.
        conn = _sftp_open_session(ctx, scenario)
        row2 = ctx.sample(scenario, "ssh_open_2", {"conn": conn})
        _sftp_assert_session_only_slot(row2, conn, "sftp_resume/ssh_open_2")
        err, h_recv2, info2 = client.ssh_sftp_open(
            conn, receive_path, receive=True, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_OPEN receive resume {receive_path} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        if int(info2.get("size", -1)) != exp_size:
            raise UnapiError(
                f"resume file size {info2.get('size')} != expected {exp_size}"
            )
        open_row2 = ctx.sample(
            scenario,
            "receive_open_2",
            {"conn": conn, "handle": h_recv2, "size": exp_size},
        )
        _sftp_assert_channel_slot(open_row2, conn, "sftp_resume/receive_open_2")
        err = client.ssh_sftp_seek(conn, h_recv2, len(prefix), timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_SEEK receive resume to {len(prefix)} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        rest = bytearray()
        stalls = 0
        deadline = time.monotonic() + timeout_s
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"receive resume timed out at {len(prefix) + len(rest)}/{exp_size}"
                )
            err, piece = client.ssh_sftp_read(conn, h_recv2, 2048, timeout=15.0)
            if err == 3:
                stalls += 1
                if stalls > 2000:
                    raise TimeoutError("receive resume stalled")
                time.sleep(0.005)
                continue
            if err != 0:
                raise UnapiError(
                    f"SSH_SFTP_READ resume failed after "
                    f"{len(prefix) + len(rest)}/{exp_size} bytes: "
                    f"{err_name(err)} ({err})",
                    error_code=err,
                )
            if not piece:
                break
            rest.extend(piece)
            if len(prefix) + len(rest) > exp_size:
                raise UnapiError("receive resume exceeded declared file size")
            stalls = 0
        if len(prefix) + len(rest) != exp_size:
            raise UnapiError(
                f"receive resume total {len(prefix) + len(rest)} != {exp_size}"
            )
        err = client.ssh_sftp_close(conn, h_recv2, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_CLOSE receive resume failed: {err_name(err)} ({err})",
                error_code=err,
            )
        full = bytes(prefix) + bytes(rest)
        full_sha = hashlib.sha256(full).hexdigest()
        if len(full) != exp_size:
            raise UnapiError(f"receive resume size {len(full)} != {exp_size}")
        if exp_sha and full_sha != exp_sha:
            raise UnapiError(
                f"receive resume sha256 {full_sha} != expected {exp_sha}"
            )
        ctx.event(
            scenario,
            "receive_resume_verified",
            path=receive_path,
            prefix=len(prefix),
            total=len(full),
            sha256=full_sha,
        )

        # Clean any previous partial send target, then interrupt a send midway.
        rem_err = client.ssh_sftp_remove(conn, remote_send, timeout=15.0)
        if rem_err not in (0, 136):
            raise UnapiError(
                f"cleanup SSH_SFTP_REMOVE {remote_send} failed: "
                f"{err_name(rem_err)} ({rem_err})",
                error_code=rem_err,
            )
        err, h_send, send_info = client.ssh_sftp_open(
            conn,
            remote_send,
            receive=False,
            preserve=False,
            size=len(send_data),
            mode=0o644,
            timeout=20.0,
        )
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_OPEN partial send {remote_send} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        partial_row = ctx.sample(
            scenario,
            "send_partial_open",
            {"conn": conn, "handle": h_send, "size": len(send_data)},
        )
        _sftp_assert_channel_slot(partial_row, conn, "sftp_resume/send_partial_open")
        offset = 0
        stalls = 0
        deadline = time.monotonic() + timeout_s
        while offset < prefix_len:
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"send prefix timed out at {offset}/{prefix_len}"
                )
            piece = send_data[offset : min(prefix_len, offset + chunk_size)]
            err, written = client.ssh_sftp_write(
                conn, h_send, piece, timeout=15.0
            )
            if err in (3, 13):
                stalls += 1
                if stalls > 2000:
                    raise TimeoutError("send prefix stalled")
                time.sleep(0.005)
                continue
            if err != 0:
                raise UnapiError(
                    f"SSH_SFTP_WRITE prefix failed at {offset}/{prefix_len}: "
                    f"{err_name(err)} ({err})",
                    error_code=err,
                )
            if written == 0:
                stalls += 1
                if stalls > 2000:
                    raise TimeoutError("send prefix made no progress")
                time.sleep(0.005)
                continue
            if written > len(piece):
                raise UnapiError(
                    f"SSH_SFTP_WRITE prefix reported {written} bytes for "
                    f"a {len(piece)}-byte chunk"
                )
            offset += written
            stalls = 0
        if offset != prefix_len:
            raise UnapiError(
                f"send prefix written {offset} != {prefix_len}"
            )
        ctx.event(
            scenario,
            "send_interrupted",
            conn=conn,
            handle=h_send,
            written=offset,
            size=len(send_data),
        )
        _sftp_close_session_checked(ctx, scenario, conn)
        conn = None
        after_disc2 = ctx.sample(scenario, "after_disconnect_2", {})
        _sftp_assert_all_closed(after_disc2, "sftp_resume/after_disconnect_2")

        # Reconnect, verify the partial remote file, then resume with preserve.
        conn = _sftp_open_session(ctx, scenario)
        row3 = ctx.sample(scenario, "ssh_open_3", {"conn": conn})
        _sftp_assert_session_only_slot(row3, conn, "sftp_resume/ssh_open_3")
        err, h_partial, partial_info = client.ssh_sftp_open(
            conn, remote_send, receive=True, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_OPEN read partial {remote_send} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        if int(partial_info.get("size", -1)) != prefix_len:
            raise UnapiError(
                f"partial remote file size {partial_info.get('size')} != "
                f"written prefix {prefix_len}"
            )
        perr = client.ssh_sftp_close(conn, h_partial, timeout=20.0)
        _sftp_record_error(
            ctx,
            scenario,
            "partial_send_incomplete_close",
            138,
            perr,
            path=remote_send,
            size=prefix_len,
        )
        err, h_send2, resume_info = client.ssh_sftp_open(
            conn,
            remote_send,
            receive=False,
            preserve=True,
            size=len(send_data),
            mode=0o644,
            timeout=20.0,
        )
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_OPEN send resume {remote_send} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        if int(resume_info.get("size", -1)) != len(send_data):
            raise UnapiError(
                f"send resume declared size {resume_info.get('size')} != "
                f"{len(send_data)}"
            )
        resume_row = ctx.sample(
            scenario,
            "send_resume_open",
            {"conn": conn, "handle": h_send2, "size": len(send_data)},
        )
        _sftp_assert_channel_slot(resume_row, conn, "sftp_resume/send_resume_open")
        err = client.ssh_sftp_seek(conn, h_send2, prefix_len, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_SEEK send resume to {prefix_len} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        offset = prefix_len
        stalls = 0
        deadline = time.monotonic() + timeout_s
        while offset < len(send_data):
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"send resume timed out at {offset}/{len(send_data)}"
                )
            piece = send_data[offset : offset + chunk_size]
            err, written = client.ssh_sftp_write(
                conn, h_send2, piece, timeout=15.0
            )
            if err in (3, 13):
                stalls += 1
                if stalls > 2000:
                    raise TimeoutError("send resume stalled")
                time.sleep(0.005)
                continue
            if err != 0:
                raise UnapiError(
                    f"SSH_SFTP_WRITE resume failed at {offset}/{len(send_data)}: "
                    f"{err_name(err)} ({err})",
                    error_code=err,
                )
            if written == 0:
                stalls += 1
                if stalls > 2000:
                    raise TimeoutError("send resume made no progress")
                time.sleep(0.005)
                continue
            if written > len(piece):
                raise UnapiError(
                    f"SSH_SFTP_WRITE resume reported {written} bytes for "
                    f"a {len(piece)}-byte chunk"
                )
            offset += written
            stalls = 0
        if offset != len(send_data):
            raise UnapiError(
                f"send resume total {offset} != {len(send_data)}"
            )
        err = client.ssh_sftp_close(conn, h_send2, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"SSH_SFTP_CLOSE send resume failed: {err_name(err)} ({err})",
                error_code=err,
            )
        readback, rb_info = _sftp_receive_bytes(
            ctx, scenario, conn, remote_send, phase="resume_send_readback"
        )
        if readback != send_data:
            raise UnapiError(
                f"send resume readback mismatch for {remote_send}: got "
                f"{len(readback)} bytes sha256={rb_info['sha256']}, expected "
                f"{len(send_data)} bytes sha256={hashlib.sha256(send_data).hexdigest()}"
            )
        ctx.event(
            scenario,
            "send_resume_verified",
            path=remote_send,
            prefix=prefix_len,
            total=len(readback),
            sha256=rb_info["sha256"],
        )
        err = client.ssh_sftp_remove(conn, remote_send, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"cleanup SSH_SFTP_REMOVE {remote_send} failed: "
                f"{err_name(err)} ({err})",
                error_code=err,
            )
        row_end = ctx.sample(scenario, "resume_verified", {"conn": conn})
        _sftp_assert_channel_slot(row_end, conn, "sftp_resume/resume_verified")
        _sftp_assert_connected(ctx, conn, "sftp_resume/after_operations")
    finally:
        if conn is not None:
            _sftp_cleanup_file(client, conn, remote_send)
            _sftp_close_session_checked(ctx, scenario, conn)
    _sftp_log_recovery(ctx, scenario, baseline, conn)


def scenario_sftp_errors(ctx: Context) -> None:
    scenario = "sftp_errors"
    sftp = _sftp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    home = sftp.get("home_dir", "/home/ducasp")
    receive_path = sftp.get("receive_path", "/home/ducasp/telnet_in.pcap")
    exp_size = int(sftp.get("receive_size", 5373))
    subdir = sftp.get("subdir", "/home/ducasp/TESTS")
    missing = sftp.get("missing_path", "/home/ducasp/unaupi_sftp_missing_file")
    missing_dir = sftp.get(
        "missing_dir_path", "/home/ducasp/unaupi_sftp_missing_dir"
    )
    perm_recv = sftp.get("permission_receive_path", "/root/.bashrc")
    perm_send = sftp.get(
        "permission_send_path", "/root/unaupi_sftp_permission_denied.txt"
    )
    perm_remove = sftp.get("permission_remove_path", "/root/.bashrc")
    perm_dir = sftp.get("permission_dir_path", "/home/teste")
    scratch = home + "/unaupi_sftp_scratch_test.txt"
    rename_src = home + "/unaupi_sftp_rename_src.txt"
    empty_path = home + "/unaupi_sftp_empty_test.txt"
    temp_dir = home + "/unaupi_sftp_errors_dir"
    mode0_file = home + "/unaupi_sftp_mode0_file.txt"
    mode0_dir = home + "/unaupi_sftp_mode0_dir"
    conn = None
    try:
        conn = _sftp_open_session(ctx, scenario)
        open_row = ctx.sample(scenario, "ssh_open", {"conn": conn})
        _sftp_assert_session_only_slot(open_row, conn, "sftp_errors/ssh_open")
        for path in (scratch, rename_src, empty_path, mode0_file):
            _sftp_cleanup_file(client, conn, path)
        _sftp_cleanup_dir(client, conn, temp_dir)
        _sftp_cleanup_dir(client, conn, mode0_dir)

        # Default modes when mode is zero.
        err, h_mode, _ = client.ssh_sftp_open(
            conn, mode0_file, receive=False, size=3, mode=0, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"open mode-0 file failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err, written = client.ssh_sftp_write(conn, h_mode, b"abc", timeout=10.0)
        if err != 0 or written != 3:
            raise UnapiError(
                f"write mode-0 file failed: {err_name(err)} written={written}",
                error_code=err,
            )
        err = client.ssh_sftp_close(conn, h_mode, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"close mode-0 file failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err = client.ssh_sftp_mkdir(conn, mode0_dir, mode=0, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"mkdir mode-0 directory failed: {err_name(err)} ({err})",
                error_code=err,
            )
        mode_listing = _sftp_name_map(
            _sftp_list_dir(ctx, scenario, conn, home)
        )
        mode0_file_name = mode0_file.rsplit("/", 1)[-1]
        mode0_dir_name = mode0_dir.rsplit("/", 1)[-1]
        if mode0_file_name not in mode_listing:
            raise UnapiError(f"mode-0 file missing from listing: {mode0_file}")
        file_entry = mode_listing[mode0_file_name]
        if (
            file_entry["type"] != 1
            or (file_entry["mode"] & 0o777) != 0o644
        ):
            raise UnapiError(f"unexpected mode-0 file entry: {file_entry}")
        if mode0_dir_name not in mode_listing:
            raise UnapiError(f"mode-0 dir missing from listing: {mode0_dir}")
        dir_entry = mode_listing[mode0_dir_name]
        if (
            dir_entry["type"] != 2
            or (dir_entry["mode"] & 0o777) != 0o755
        ):
            raise UnapiError(f"unexpected mode-0 dir entry: {dir_entry}")
        ctx.event(
            scenario,
            "mode0_defaults_verified",
            file_mode=file_entry["mode"] & 0o777,
            dir_mode=dir_entry["mode"] & 0o777,
        )
        err = client.ssh_sftp_remove(conn, mode0_file, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"remove mode-0 file failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err = client.ssh_sftp_rmdir(conn, mode0_dir, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"rmdir mode-0 dir failed: {err_name(err)} ({err})",
                error_code=err,
            )

        # Connection number checks.
        err, _, _ = client.ssh_sftp_open(0, receive_path, receive=True, timeout=10.0)
        _sftp_record_error(ctx, scenario, "open_conn_zero", 11, err)
        err, _, _ = client.ssh_sftp_open(5, receive_path, receive=True, timeout=10.0)
        _sftp_record_error(ctx, scenario, "open_conn_five", 11, err)
        err = client.ssh_sftp_close(0, 1, timeout=10.0)
        _sftp_record_error(ctx, scenario, "close_conn_zero", 11, err)
        err = client.ssh_sftp_rmdir(5, "/tmp", timeout=10.0)
        _sftp_record_error(ctx, scenario, "rmdir_conn_five", 11, err)

        # Short and malformed regular-command payloads.
        for cmd, label in (
            (SSH_SFTP_OPEN, "open_short"),
            (SSH_SFTP_READ, "read_short"),
            (SSH_SFTP_WRITE, "write_short"),
            (SSH_SFTP_CLOSE, "close_short"),
            (SSH_SFTP_SEEK, "seek_short"),
            (SSH_SFTP_OPENDIR, "opendir_short"),
            (SSH_SFTP_READDIR, "readdir_short"),
            (SSH_SFTP_CLOSEDIR, "closedir_short"),
            (SSH_SFTP_MKDIR, "mkdir_short"),
            (SSH_SFTP_RMDIR, "rmdir_short"),
            (SSH_SFTP_REMOVE, "remove_short"),
            (SSH_SFTP_RENAME, "rename_short"),
        ):
            err, _ = client.regular(cmd, b"", timeout=10.0)
            _sftp_record_error(ctx, scenario, label, 4, err)

        block = struct.pack("<QH", 0, 0)
        err, _ = client.regular(
            SSH_SFTP_OPEN, bytes([conn, 0x04]) + block + b"/tmp/x\x00", timeout=10.0
        )
        _sftp_record_error(ctx, scenario, "open_reserved_flags", 4, err)
        err, _ = client.regular(
            SSH_SFTP_OPEN, bytes([conn, 0x01]) + block + b"\x00", timeout=10.0
        )
        _sftp_record_error(ctx, scenario, "open_empty_path", 4, err)
        err, _ = client.regular(
            SSH_SFTP_OPEN, bytes([conn, 0x00]) + b"\x00" * 9, timeout=10.0
        )
        _sftp_record_error(ctx, scenario, "open_truncated_block", 4, err)
        err, _ = client.regular(
            SSH_SFTP_OPEN,
            bytes([conn, 0x00]) + block + b"/home/ducasp/no_nul",
            timeout=10.0,
        )
        _sftp_record_error(
            ctx, scenario, "open_nonempty_path_missing_nul", 4, err
        )
        err, _, _ = client.ssh_sftp_open(
            conn, receive_path, receive=True, preserve=True, timeout=20.0
        )
        _sftp_record_error(ctx, scenario, "open_receive_preserve", 4, err)

        # Receive handle: direction checks, zero read, seek bounds and close.
        err, h_recv, info = client.ssh_sftp_open(
            conn, receive_path, receive=True, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"open receive for error matrix failed: {err_name(err)} ({err})",
                error_code=err,
            )
        row = ctx.sample(
            scenario, "receive_open", {"conn": conn, "handle": h_recv}
        )
        _sftp_assert_channel_slot(row, conn, "sftp_errors/receive_open")
        err, piece = client.ssh_sftp_read(conn, h_recv, 0, timeout=10.0)
        _sftp_record_error(ctx, scenario, "read_max_zero", 3, err, bytes=len(piece))
        err, written = client.ssh_sftp_write(conn, h_recv, b"x", timeout=10.0)
        _sftp_record_error(
            ctx, scenario, "write_on_receive_handle", 12, err, written=written
        )
        err = client.ssh_sftp_seek(conn, h_recv, exp_size + 1, timeout=10.0)
        _sftp_record_error(ctx, scenario, "seek_past_end", 4, err)
        err = client.ssh_sftp_seek(conn, h_recv, (1 << 64) - 1, timeout=10.0)
        _sftp_record_error(ctx, scenario, "seek_max_u64", 4, err)
        err, _ = client.regular(SSH_SFTP_SEEK, bytes([conn, h_recv, 0]), timeout=10.0)
        _sftp_record_error(ctx, scenario, "seek_short_payload", 4, err)
        err, prefix = client.ssh_sftp_read(conn, h_recv, 100, timeout=15.0)
        if err != 0 or not prefix or len(prefix) > 100:
            raise UnapiError(
                f"receive initial read failed: err={err_name(err)} len={len(prefix)}",
                error_code=err,
            )
        err = client.ssh_sftp_seek(conn, h_recv, 0, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"seek back to zero failed: {err_name(err)} ({err})", error_code=err
            )
        err, prefix2 = client.ssh_sftp_read(conn, h_recv, len(prefix), timeout=15.0)
        if err != 0 or prefix2 != prefix:
            raise UnapiError(
                f"seek back read mismatch: err={err_name(err)} "
                f"len={len(prefix2)} expected={len(prefix)}",
                error_code=err,
            )
        err = client.ssh_sftp_seek(conn, h_recv, exp_size, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"seek to EOF failed: {err_name(err)} ({err})", error_code=err
            )
        err, eof_data = client.ssh_sftp_read(conn, h_recv, 16, timeout=10.0)
        if err != 0 or eof_data:
            raise UnapiError(
                f"read at EOF: expected OK/empty, got {err_name(err)} "
                f"data={len(eof_data)}",
                error_code=err,
            )
        err, eof_data2 = client.ssh_sftp_read(conn, h_recv, 16, timeout=10.0)
        if err != 0 or eof_data2:
            raise UnapiError(
                f"repeated read at EOF: expected OK/empty, got {err_name(err)} "
                f"data={len(eof_data2)}",
                error_code=err,
            )
        err = client.ssh_sftp_close(conn, h_recv, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"close at EOF failed: {err_name(err)} ({err})", error_code=err
            )
        err = client.ssh_sftp_close(conn, h_recv, timeout=10.0)
        _sftp_record_error(ctx, scenario, "close_closed_handle", 12, err)
        err, piece = client.ssh_sftp_read(conn, h_recv, 16, timeout=10.0)
        _sftp_record_error(ctx, scenario, "read_closed_handle", 12, err)

        # Send handle: direction checks, zero-length write, overflow, close.
        err, h_send, _ = client.ssh_sftp_open(
            conn, scratch, receive=False, size=5, mode=0o644, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"open send scratch failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err, piece = client.ssh_sftp_read(conn, h_send, 16, timeout=10.0)
        _sftp_record_error(
            ctx, scenario, "read_on_send_handle", 12, err, bytes=len(piece)
        )
        err, written = client.ssh_sftp_write(conn, h_send, b"", timeout=10.0)
        if err != 0 or written != 0:
            raise UnapiError(
                f"zero-length write: expected OK/0, got {err_name(err)} written={written}",
                error_code=err,
            )
        err, written = client.ssh_sftp_write(conn, h_send, b"abcd", timeout=10.0)
        if err != 0 or written != 4:
            raise UnapiError(
                f"write 4 bytes: expected OK/4, got {err_name(err)} written={written}",
                error_code=err,
            )
        err, written = client.ssh_sftp_write(conn, h_send, b"xy", timeout=10.0)
        _sftp_record_error(
            ctx, scenario, "write_exceeds_size", 15, err, written=written
        )
        err, written = client.ssh_sftp_write(conn, h_send, b"e", timeout=10.0)
        if err != 0 or written != 1:
            raise UnapiError(
                f"final send byte failed: {err_name(err)} written={written}",
                error_code=err,
            )
        err = client.ssh_sftp_close(conn, h_send, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"close complete send failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err = client.ssh_sftp_close(conn, h_send, timeout=10.0)
        _sftp_record_error(ctx, scenario, "close_closed_send_handle", 12, err)
        err = client.ssh_sftp_seek(conn, h_send, 0, timeout=10.0)
        _sftp_record_error(ctx, scenario, "seek_closed_handle", 12, err)
        err, _ = client.regular(SSH_SFTP_WRITE, b"", timeout=10.0)
        _sftp_record_error(ctx, scenario, "write_short_payload", 4, err)

        # Write clamping: 2100-byte command writes 2048 first, then enforces size.
        err, h_clamp, _ = client.ssh_sftp_open(
            conn, scratch, receive=False, size=2100, mode=0o644, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"open clamp send failed: {err_name(err)} ({err})", error_code=err
            )
        err, resp = client.regular(
            SSH_SFTP_WRITE,
            bytes([conn, h_clamp]) + b"Z" * 2100,
            timeout=15.0,
        )
        if err == 0:
            if len(resp) != 2:
                raise UnapiError(
                    f"clamped write returned {len(resp)} bytes, expected 2"
                )
            written = struct.unpack("<H", resp)[0]
            if written != 2048:
                raise UnapiError(
                    f"clamped write accepted {written}, expected 2048"
                )
        else:
            raise UnapiError(
                f"clamped write failed: {err_name(err)} ({err})", error_code=err
            )
        err, _ = client.regular(
            SSH_SFTP_WRITE,
            bytes([conn, h_clamp]) + b"Y" * 100,
            timeout=15.0,
        )
        _sftp_record_error(
            ctx, scenario, "write_clamped_overflow", 15, err, written=0
        )
        err, resp = client.regular(
            SSH_SFTP_WRITE,
            bytes([conn, h_clamp]) + b"Y" * 52,
            timeout=15.0,
        )
        if err != 0 or len(resp) != 2:
            raise UnapiError(
                f"clamped remainder write failed: err={err_name(err)} "
                f"resp={len(resp)}",
                error_code=err,
            )
        written = struct.unpack("<H", resp)[0]
        if written != 52:
            raise UnapiError(
                f"clamped remainder accepted {written}, expected 52"
            )
        err = client.ssh_sftp_close(conn, h_clamp, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"close clamp send failed: {err_name(err)} ({err})",
                error_code=err,
            )
        ctx.event(
            scenario,
            "write_clamp_verified",
            first_write=2048,
            remainder=52,
        )

        # Directory handle: wrong-type operations, READDIR buffer handling.
        err, h_dir = client.ssh_sftp_opendir(conn, home, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"opendir for error matrix failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err, piece = client.ssh_sftp_read(conn, h_dir, 16, timeout=10.0)
        _sftp_record_error(
            ctx, scenario, "read_on_dir_handle", 12, err, bytes=len(piece)
        )
        err, written = client.ssh_sftp_write(conn, h_dir, b"x", timeout=10.0)
        _sftp_record_error(
            ctx, scenario, "write_on_dir_handle", 12, err, written=written
        )
        err = client.ssh_sftp_seek(conn, h_dir, 0, timeout=10.0)
        _sftp_record_error(ctx, scenario, "seek_on_dir_handle", 12, err)
        err = client.ssh_sftp_close(conn, h_dir, timeout=10.0)
        _sftp_record_error(ctx, scenario, "file_close_on_dir_handle", 12, err)
        err, data, req = client.ssh_sftp_readdir(conn, h_dir, 0, timeout=10.0)
        _sftp_record_error(
            ctx, scenario, "readdir_max_zero", 4, err, data=len(data), required=req
        )
        err, data, req = client.ssh_sftp_readdir(conn, h_dir, 16, timeout=10.0)
        if err != 13 or data or req <= 16:
            raise UnapiError(
                f"READDIR small buffer on handle: expected ERR_BUFFER/required>16, "
                f"got {err_name(err)} data={len(data)} required={req}",
                error_code=err,
            )
        ctx.event(scenario, "readdir_err_buffer", required=req)
        err, data, req2 = client.ssh_sftp_readdir(conn, h_dir, req, timeout=10.0)
        if err != 0 or not data:
            raise UnapiError(
                f"READDIR retry with required size failed: "
                f"{err_name(err)} data={len(data)}",
                error_code=err,
            )
        first_dir = _sftp_decode_entry(data)
        ctx.event(
            scenario,
            "readdir_pending_verified",
            required=req,
            name=first_dir["name"],
        )
        err = client.ssh_sftp_closedir(conn, h_dir, timeout=15.0)
        if err != 0:
            raise UnapiError(
                f"closedir for error matrix failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err = client.ssh_sftp_closedir(conn, h_dir, timeout=10.0)
        _sftp_record_error(ctx, scenario, "closedir_after_close", 12, err)
        err, data, req = client.ssh_sftp_readdir(conn, h_dir, 64, timeout=10.0)
        _sftp_record_error(
            ctx, scenario, "readdir_closed_handle", 12, err, data=len(data)
        )

        # File handle used with directory operations.
        err, h_file, _ = client.ssh_sftp_open(
            conn, empty_path, receive=False, size=0, mode=0o644, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"open empty file failed: {err_name(err)} ({err})", error_code=err
            )
        err, data, req = client.ssh_sftp_readdir(conn, h_file, 64, timeout=10.0)
        _sftp_record_error(
            ctx, scenario, "readdir_on_file_handle", 12, err, data=len(data)
        )
        err = client.ssh_sftp_closedir(conn, h_file, timeout=10.0)
        _sftp_record_error(ctx, scenario, "closedir_on_file_handle", 12, err)
        err = client.ssh_sftp_close(conn, h_file, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"close empty file failed: {err_name(err)} ({err})",
                error_code=err,
            )

        # Open errors.
        err, _, _ = client.ssh_sftp_open(conn, missing, receive=True, timeout=20.0)
        _sftp_record_error(ctx, scenario, "open_missing_receive", 136, err, path=missing)
        err, _, _ = client.ssh_sftp_open(
            conn, perm_recv, receive=True, timeout=20.0
        )
        _sftp_record_error(
            ctx, scenario, "open_permission_receive", 137, err, path=perm_recv
        )
        err, _, _ = client.ssh_sftp_open(
            conn, perm_send, receive=False, size=1, timeout=20.0
        )
        _sftp_record_error(
            ctx, scenario, "open_permission_send", 137, err, path=perm_send
        )
        err, _, _ = client.ssh_sftp_open(
            conn, missing_dir + "/x", receive=False, size=1, timeout=20.0
        )
        _sftp_record_error(
            ctx, scenario, "open_missing_parent_send", 136, err, path=missing_dir + "/x"
        )
        err, _, _ = client.ssh_sftp_open(conn, "", receive=True, timeout=20.0)
        _sftp_record_error(ctx, scenario, "open_empty_path_method", 4, err)

        # OPENDIR errors.
        err, _ = client.ssh_sftp_opendir(conn, missing, timeout=20.0)
        _sftp_record_error(ctx, scenario, "opendir_missing", 136, err, path=missing)
        err, _ = client.ssh_sftp_opendir(conn, perm_dir, timeout=20.0)
        _sftp_record_error(ctx, scenario, "opendir_permission", 137, err, path=perm_dir)
        err, _ = client.ssh_sftp_opendir(conn, receive_path, timeout=20.0)
        _sftp_record_error(
            ctx, scenario, "opendir_file", 136, err, path=receive_path
        )
        err, _ = client.ssh_sftp_opendir(conn, "", timeout=20.0)
        _sftp_record_error(ctx, scenario, "opendir_empty", 4, err)
        err, _ = client.regular(
            SSH_SFTP_OPENDIR, bytes([conn]) + b"/home/ducasp", timeout=10.0
        )
        _sftp_record_error(ctx, scenario, "opendir_missing_nul", 4, err)

        # MKDIR errors.
        err = client.ssh_sftp_mkdir(conn, "", timeout=20.0)
        _sftp_record_error(ctx, scenario, "mkdir_empty", 4, err)
        err = client.ssh_sftp_mkdir(conn, missing_dir + "/x", timeout=20.0)
        _sftp_record_error(ctx, scenario, "mkdir_missing_parent", 136, err)
        err = client.ssh_sftp_mkdir(conn, subdir, timeout=20.0)
        _sftp_record_error(ctx, scenario, "mkdir_existing", 138, err, path=subdir)
        err = client.ssh_sftp_mkdir(
            conn, "/home/unaupi_sftp_errors_perm_dir", timeout=20.0
        )
        _sftp_record_error(ctx, scenario, "mkdir_permission", 137, err)
        err, _ = client.regular(
            SSH_SFTP_MKDIR,
            bytes([conn, 0, 0]) + b"/home/ducasp/no_nul",
            timeout=10.0,
        )
        _sftp_record_error(ctx, scenario, "mkdir_missing_nul", 4, err)

        # RMDIR errors.
        err = client.ssh_sftp_rmdir(conn, "", timeout=20.0)
        _sftp_record_error(ctx, scenario, "rmdir_empty", 4, err)
        err = client.ssh_sftp_rmdir(conn, missing, timeout=20.0)
        _sftp_record_error(ctx, scenario, "rmdir_missing", 136, err)
        err = client.ssh_sftp_rmdir(conn, subdir, timeout=20.0)
        _sftp_record_error(ctx, scenario, "rmdir_nonempty", 138, err, path=subdir)
        err = client.ssh_sftp_rmdir(conn, perm_dir, timeout=20.0)
        _sftp_record_error(ctx, scenario, "rmdir_permission", 137, err, path=perm_dir)

        # REMOVE errors.
        err = client.ssh_sftp_remove(conn, "", timeout=20.0)
        _sftp_record_error(ctx, scenario, "remove_empty", 4, err)
        err = client.ssh_sftp_remove(conn, missing, timeout=20.0)
        _sftp_record_error(ctx, scenario, "remove_missing", 136, err)
        err = client.ssh_sftp_remove(conn, subdir, timeout=20.0)
        _sftp_record_error(ctx, scenario, "remove_directory", 138, err, path=subdir)
        err = client.ssh_sftp_remove(conn, perm_remove, timeout=20.0)
        _sftp_record_error(
            ctx, scenario, "remove_permission", 137, err, path=perm_remove
        )

        # RENAME errors.
        err = client.ssh_sftp_rename(conn, "", scratch, timeout=20.0)
        _sftp_record_error(ctx, scenario, "rename_empty_old", 4, err)
        err = client.ssh_sftp_rename(conn, scratch, "", timeout=20.0)
        _sftp_record_error(ctx, scenario, "rename_empty_new", 4, err)
        err, _ = client.regular(
            SSH_SFTP_RENAME,
            bytes([conn]) + b"/tmp/old_no_nul",
            timeout=10.0,
        )
        _sftp_record_error(ctx, scenario, "rename_old_missing_nul", 4, err)
        err, _ = client.regular(
            SSH_SFTP_RENAME,
            bytes([conn]) + b"/tmp/old\x00/tmp/new_no_nul",
            timeout=10.0,
        )
        _sftp_record_error(ctx, scenario, "rename_new_missing_nul", 4, err)
        err = client.ssh_sftp_rename(
            conn, missing, home + "/unaupi_sftp_rename_dest.txt", timeout=20.0
        )
        _sftp_record_error(ctx, scenario, "rename_missing_old", 136, err)
        err, h_rs, _ = client.ssh_sftp_open(
            conn, rename_src, receive=False, size=0, mode=0o644, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"open rename source failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err = client.ssh_sftp_close(conn, h_rs, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"close rename source failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err = client.ssh_sftp_rename(
            conn, rename_src, "/root/unaupi_sftp_rename_denied.txt", timeout=20.0
        )
        _sftp_record_error(ctx, scenario, "rename_permission_dest", 137, err)
        err = client.ssh_sftp_rename(
            conn, rename_src, missing_dir + "/renamed.txt", timeout=20.0
        )
        _sftp_record_error(ctx, scenario, "rename_missing_dest_dir", 136, err)

        # Handle table exhaustion and recovery.
        handles: list[int] = []
        for i in range(8):
            err, handle, _ = client.ssh_sftp_open(
                conn, receive_path, receive=True, timeout=20.0
            )
            if err != 0:
                raise UnapiError(
                    f"handle allocation {i + 1}/8 failed: {err_name(err)} ({err})",
                    error_code=err,
                )
            if handle == 0 or handle in handles:
                raise UnapiError(
                    f"invalid/duplicate SFTP handle {handle} in {handles}"
                )
            handles.append(handle)
        err, _, _ = client.ssh_sftp_open(
            conn, receive_path, receive=True, timeout=20.0
        )
        _sftp_record_error(
            ctx, scenario, "handle_exhaustion", 127, err, handles=handles
        )
        for handle in handles:
            err = client.ssh_sftp_seek(conn, handle, exp_size, timeout=10.0)
            if err != 0:
                raise UnapiError(
                    f"seek open handle {handle} to EOF failed: "
                    f"{err_name(err)} ({err})",
                    error_code=err,
                )
            err = client.ssh_sftp_close(conn, handle, timeout=20.0)
            if err != 0:
                raise UnapiError(
                    f"close open handle {handle} failed: {err_name(err)} ({err})",
                    error_code=err,
                )
        ctx.event(scenario, "handle_exhaustion_recovered", handles=handles)

        err, h_inc, _ = client.ssh_sftp_open(
            conn, receive_path, receive=True, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"open after handle recovery failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err = client.ssh_sftp_close(conn, h_inc, timeout=20.0)
        _sftp_record_error(ctx, scenario, "incomplete_receive_close", 138, err)
        err = client.ssh_sftp_close(conn, h_inc, timeout=10.0)
        _sftp_record_error(ctx, scenario, "close_after_incomplete", 12, err)

        # Non-SFTP SSH routine types on an SFTP connection must be rejected.
        wrong_subsystem_calls = (
            (SSH_SEND, bytes([conn]) + b"x", "ssh_send_on_sftp_conn"),
            (
                SSH_RCV,
                bytes([conn]) + struct.pack("<H", 16),
                "ssh_rcv_on_sftp_conn",
            ),
            (
                SSH_SCP_OPEN,
                bytes([conn, 0])
                + struct.pack("<QH", 0, 0)
                + b"/tmp/unaupi_sftp_scp_probe\x00",
                "scp_open_on_sftp_conn",
            ),
            (
                SSH_SCP_READ,
                bytes([conn]) + struct.pack("<H", 16),
                "scp_read_on_sftp_conn",
            ),
            (
                SSH_SCP_WRITE,
                bytes([conn]) + b"x",
                "scp_write_on_sftp_conn",
            ),
            (SSH_SCP_CLOSE, bytes([conn]), "scp_close_on_sftp_conn"),
        )
        for cmd, payload, label in wrong_subsystem_calls:
            err, _ = client.regular(cmd, payload, timeout=10.0)
            _sftp_record_error(ctx, scenario, label, 12, err)

        # SFTP routines on a non-SFTP SSH subsystem return CONN_STATE.
        scp_conn = open_ssh(client, ctx.cfg, timeout=60.0, subsystem=2)
        try:
            err, _ = client.ssh_sftp_opendir(scp_conn, "/", timeout=20.0)
            _sftp_record_error(
                ctx,
                scenario,
                "sftp_opendir_on_scp_conn",
                12,
                err,
                scp_conn=scp_conn,
            )
            err, _, _ = client.ssh_sftp_open(
                scp_conn, receive_path, receive=True, timeout=20.0
            )
            _sftp_record_error(
                ctx,
                scenario,
                "sftp_open_on_scp_conn",
                12,
                err,
                scp_conn=scp_conn,
            )
        finally:
            client.ssh_close(scp_conn)
        ctx.event(scenario, "error_matrix_ok", conn=conn)
        row_end = ctx.sample(scenario, "errors_verified", {"conn": conn})
        _sftp_assert_channel_slot(row_end, conn, "sftp_errors/errors_verified")
        _sftp_assert_connected(ctx, conn, "sftp_errors/after_errors")
    finally:
        if conn is not None:
            for path in (scratch, rename_src, empty_path, mode0_file):
                _sftp_cleanup_file(client, conn, path)
            _sftp_cleanup_dir(client, conn, temp_dir)
            _sftp_cleanup_dir(client, conn, mode0_dir)
            _sftp_close_session_checked(ctx, scenario, conn)
    _sftp_log_recovery(ctx, scenario, baseline, conn)


def scenario_sftp_cycles(ctx: Context) -> None:
    scenario = "sftp_cycles"
    sftp = _sftp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    cycles = max(1, int(sftp.get("cycles", 3)))
    home = sftp.get("home_dir", "/home/ducasp")
    send_file = ROOT / sftp.get("send_file", "sftp_send_test.txt")
    send_data = send_file.read_bytes()
    remote_send = sftp.get("remote_send_path", "/home/ducasp/sftp_send_test.txt")
    recovery_rows: list[dict] = []
    for cycle in range(1, cycles + 1):
        ctx.event(scenario, "cycle_start", cycle=cycle)
        conn = None
        try:
            conn = _sftp_open_session(ctx, scenario)
            entries = _sftp_list_dir(ctx, scenario, conn, home, max_size=2048)
            listing = _sftp_name_map(entries)
            if "telnet_in.pcap" not in listing:
                raise UnapiError(
                    f"cycle {cycle}: telnet_in.pcap missing from {home}"
                )
            _sftp_send_bytes(
                ctx,
                scenario,
                conn,
                remote_send,
                send_data,
                phase=f"cycle{cycle}_send",
            )
            received, info = _sftp_receive_bytes(
                ctx,
                scenario,
                conn,
                remote_send,
                phase=f"cycle{cycle}_readback",
            )
            if received != send_data:
                raise UnapiError(
                    f"cycle {cycle} readback mismatch: size={len(received)} "
                    f"sha256={info['sha256']}"
                )
            active = ctx.sample(
                scenario, "cycle_active", {"cycle": cycle, "conn": conn}
            )
            _sftp_assert_channel_slot(
                active, conn, f"sftp_cycles/cycle{cycle}/active"
            )
        finally:
            if conn is not None:
                _sftp_close_session_checked(ctx, scenario, conn)
        after = ctx.sample(
            scenario, "after_ssh_close", {"cycle": cycle, "conn": conn}
        )
        _sftp_assert_all_closed(after, f"sftp_cycles/cycle{cycle}/after_ssh_close")
        time.sleep(0.35)
        recovery = ctx.sample(
            scenario, "recovery", {"cycle": cycle, "conn": conn}
        )
        _sftp_assert_all_closed(recovery, f"sftp_cycles/cycle{cycle}/recovery")
        recovery_rows.append(recovery)
        ctx.event(scenario, "cycle_end", cycle=cycle)
    first = recovery_rows[0]
    last = recovery_rows[-1]
    if last["free_heap"] < baseline["free_heap"] - 16384:
        raise UnapiError(
            f"SFTP cycles heap recovery too low: baseline={baseline['free_heap']} "
            f"recovery={last['free_heap']}"
        )
    if last["free_heap"] < first["free_heap"] - 4096:
        raise UnapiError(
            f"SFTP cycles heap drift: first={first['free_heap']} "
            f"last={last['free_heap']}"
        )
    if last["largest_block"] < baseline["largest_block"] - 32768:
        raise UnapiError(
            f"SFTP cycles largest-block recovery too low: "
            f"baseline={baseline['largest_block']} "
            f"last={last['largest_block']}"
        )
    ctx.event(
        scenario,
        "sftp_cycles_recovery",
        cycles=cycles,
        baseline_free=baseline["free_heap"],
        baseline_largest=baseline["largest_block"],
        first_free=first["free_heap"],
        first_largest=first["largest_block"],
        last_free=last["free_heap"],
        last_largest=last["largest_block"],
        min_free=min(row["free_heap"] for row in recovery_rows),
        min_largest=min(row["largest_block"] for row in recovery_rows),
    )


def scenario_sftp_warmboot(ctx: Context) -> None:
    scenario = "sftp_warmboot"
    sftp = _sftp_cfg(ctx)
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    home = sftp.get("home_dir", "/home/ducasp")
    receive_path = sftp.get("receive_path", "/home/ducasp/telnet_in.pcap")
    exp_size = int(sftp.get("receive_size", 5373))
    exp_sha = str(sftp.get("receive_sha256", "")).lower()
    warm_path = sftp.get(
        "warmboot_send_path", "/home/ducasp/unaupi_sftp_warmboot_test.txt"
    )
    partial = b"warm boot interrupted SFTP transfer test\n" * 20
    declared_size = len(partial) + 256
    conn = None
    old_conn = None
    try:
        conn = _sftp_open_session(ctx, scenario)
        old_conn = conn
        open_row = ctx.sample(scenario, "ssh_open", {"conn": conn})
        _sftp_assert_session_only_slot(
            open_row, conn, "sftp_warmboot/ssh_open"
        )
        _sftp_cleanup_file(client, conn, warm_path)

        err, h_send, _ = client.ssh_sftp_open(
            conn,
            warm_path,
            receive=False,
            preserve=False,
            size=declared_size,
            mode=0o644,
            timeout=20.0,
        )
        if err != 0:
            raise UnapiError(
                f"open warmboot send file failed: {err_name(err)} ({err})",
                error_code=err,
            )
        offset = 0
        deadline = time.monotonic() + 30.0
        while offset < len(partial):
            if time.monotonic() > deadline:
                raise TimeoutError(
                    f"warmboot partial send timed out at {offset}/{len(partial)}"
                )
            piece = partial[offset : offset + 1500]
            err, written = client.ssh_sftp_write(
                conn, h_send, piece, timeout=15.0
            )
            if err in (3, 13):
                time.sleep(0.005)
                continue
            if err != 0:
                raise UnapiError(
                    f"warmboot partial write failed at {offset}/{len(partial)}: "
                    f"{err_name(err)} ({err})",
                    error_code=err,
                )
            if written == 0:
                time.sleep(0.005)
                continue
            if written > len(piece):
                raise UnapiError(
                    f"warmboot partial write reported {written} bytes for "
                    f"a {len(piece)}-byte chunk"
                )
            offset += written

        err, h_recv, _ = client.ssh_sftp_open(
            conn, receive_path, receive=True, timeout=20.0
        )
        if err != 0:
            raise UnapiError(
                f"open warmboot receive file failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err, prefix = client.ssh_sftp_read(conn, h_recv, 128, timeout=15.0)
        if err != 0 or not prefix:
            raise UnapiError(
                f"warmboot receive prefix failed: err={err_name(err)} "
                f"len={len(prefix)}",
                error_code=err,
            )

        err, h_dir = client.ssh_sftp_opendir(conn, home, timeout=20.0)
        if err != 0:
            raise UnapiError(
                f"open warmboot directory failed: {err_name(err)} ({err})",
                error_code=err,
            )
        first_dir = _sftp_next_entry(client, conn, h_dir, 2048, timeout=10.0)
        if first_dir is None:
            raise UnapiError("warmboot directory listing ended unexpectedly")

        active_row = ctx.sample(
            scenario,
            "handles_open",
            {
                "conn": conn,
                "send_handle": h_send,
                "receive_handle": h_recv,
                "dir_handle": h_dir,
                "send_bytes": offset,
                "receive_prefix": len(prefix),
            },
        )
        _sftp_assert_channel_slot(
            active_row, conn, "sftp_warmboot/handles_open"
        )
        ctx.event(
            scenario,
            "warmboot_with_open_handles",
            conn=conn,
            send_handle=h_send,
            receive_handle=h_recv,
            dir_handle=h_dir,
            send_bytes=offset,
            receive_prefix=len(prefix),
        )

        conn = None
        banner = client.warm_boot_and_wait(timeout=30.0)
        ctx.event(
            scenario,
            "warm_boot_ready",
            old_conn=old_conn,
            banner_tail=bytes(banner[-120:]).decode("utf-8", "replace"),
        )
        wifi = client.wait_for_wifi(timeout=30.0)
        ctx.event(scenario, "wifi_ready_after_warmboot", **wifi)
        after_boot = ctx.sample(
            scenario, "after_warmboot", {"old_conn": old_conn}
        )
        _sftp_assert_all_closed(after_boot, "sftp_warmboot/after_warmboot")
        err, _ = client.regular(SSH_STATE, bytes([old_conn]), timeout=10.0)
        _sftp_record_error(
            ctx,
            scenario,
            "old_conn_state_after_warmboot",
            11,
            err,
            old_conn=old_conn,
        )

        conn = _sftp_open_session(ctx, scenario)
        new_row = ctx.sample(
            scenario, "ssh_open_after_warmboot", {"conn": conn}
        )
        _sftp_assert_session_only_slot(
            new_row, conn, "sftp_warmboot/ssh_open_after_warmboot"
        )
        _sftp_cleanup_file(client, conn, warm_path)
        data, info = _sftp_receive_bytes(
            ctx, scenario, conn, receive_path, phase="post_warmboot_receive"
        )
        if len(data) != exp_size:
            raise UnapiError(
                f"post-warmboot receive {receive_path} size {len(data)} != "
                f"expected {exp_size}"
            )
        if exp_sha and info["sha256"] != exp_sha:
            raise UnapiError(
                f"post-warmboot receive {receive_path} sha256 "
                f"{info['sha256']} != expected {exp_sha}"
            )
        ctx.event(
            scenario,
            "post_warmboot_verified",
            conn=conn,
            path=receive_path,
            size=len(data),
            sha256=info["sha256"],
        )
        row_end = ctx.sample(
            scenario, "warmboot_verified", {"conn": conn}
        )
        _sftp_assert_channel_slot(
            row_end, conn, "sftp_warmboot/warmboot_verified"
        )
        _sftp_assert_connected(ctx, conn, "sftp_warmboot/after_transfer")
    finally:
        if conn is not None:
            _sftp_cleanup_file(client, conn, warm_path)
            _sftp_close_session_checked(ctx, scenario, conn)
    _sftp_log_recovery(ctx, scenario, baseline, conn)


def _ssh_key_map_bit(map_bytes: bytes, key_id: int) -> bool:
    return bool(map_bytes[key_id >> 3] & (1 << (key_id & 7)))


def _ssh_key_record_error(
    ctx: Context,
    scenario: str,
    label: str,
    expected: int,
    actual: int,
    **fields,
) -> None:
    if actual != expected:
        raise UnapiError(
            f"{label}: expected error {expected}, got {actual} ({err_name(actual)})",
            error_code=actual,
        )
    ctx.event(
        scenario,
        "ssh_key_expected_error",
        label=label,
        expected_error=expected,
        error_code=actual,
        error=err_name(actual),
        **fields,
    )


def _devhealth_dns_state(client: UnapiClient) -> dict:
    text = client.devhealth_raw(timeout=2.0)
    counters = re.search(
        r"DNS failures: (\d+) \| DNS timeouts: (\d+) \| WiFi recoveries: (\d+)",
        text,
    )
    last = re.search(r"Last DNS error: (-?\d+) after (\d+) ms", text)
    if not counters or not last:
        raise UnapiError(f"device health missing DNS counters:\n{text}")
    return {
        "failures": int(counters.group(1)),
        "timeouts": int(counters.group(2)),
        "recoveries": int(counters.group(3)),
        "last_error": int(last.group(1)),
        "last_ms": int(last.group(2)),
    }


def scenario_dns_q_new(ctx: Context) -> None:
    scenario = "dns_q_new"
    reset_and_baseline(ctx, scenario)
    client = ctx.client

    def query(flags: int, text: bytes) -> tuple[int, bytes, float]:
        started = time.monotonic()
        err, data = client.regular(DNS_Q_NEW, bytes([flags]) + text, timeout=15.0)
        return err, data, time.monotonic() - started

    for label, flags, text, expected in [
        ("literal", 0, b"1.2.3.4", b"\x01\x02\x03\x04"),
        ("zero_literal", 0, b"0.0.0.0", b"\x00\x00\x00\x00"),
        ("broadcast_literal", 0, b"255.255.255.255", b"\xff\xff\xff\xff"),
        ("ip_only_literal", 2, b"1.2.3.4", b"\x01\x02\x03\x04"),
    ]:
        err, data, _ = query(flags, text)
        if err != 0 or data != expected:
            raise UnapiError(
                f"{label}: expected OK {expected.hex(' ')}, got err={err_name(err)} data={data.hex(' ')}",
                error_code=err,
            )
        ctx.event(scenario, "literal_ok", label=label, data=data.hex())

    err, _, _ = query(2, b"example.com")
    _ssh_key_record_error(ctx, scenario, "ip_only_hostname", 6, err)
    err, data, _ = query(0, b"example.com")
    if err != 0 or len(data) != 4:
        raise UnapiError(
            f"hostname resolution failed: err={err_name(err)} data={data.hex(' ')}",
            error_code=err,
        )
    ctx.event(scenario, "hostname_ok", data=bytes_to_ip(data[:4]))

    err, _, _ = query(8, b"example.com")
    _ssh_key_record_error(ctx, scenario, "reserved_flags", 4, err)
    err, _, _ = query(0, b"")
    _ssh_key_record_error(ctx, scenario, "short_payload", 4, err)

    before = _devhealth_dns_state(client)
    err, _, elapsed = query(0, b"bbs.hispamsx.or")
    _ssh_key_record_error(ctx, scenario, "typo_fast_failure", 8, err)
    if elapsed >= 1.0:
        raise UnapiError(f"typo failure took {elapsed:.2f}s, expected fast failure")
    after = _devhealth_dns_state(client)
    if after["failures"] != before["failures"] + 1:
        raise UnapiError(f"fast failure did not increment count: {before} -> {after}")
    if after["timeouts"] != before["timeouts"]:
        raise UnapiError(f"fast failure counted as timeout: {before} -> {after}")
    if after["recoveries"] != before["recoveries"]:
        raise UnapiError(f"fast failure triggered recovery: {before} -> {after}")
    if after["last_error"] != -54 or after["last_ms"] >= 1000:
        raise UnapiError(f"unexpected last error state: {after}")
    ctx.event(
        scenario,
        "typo_failure_classified",
        elapsed_s=round(elapsed, 3),
        before=before,
        after=after,
    )


def scenario_radio_settings(ctx: Context) -> None:
    scenario = "radio_settings"
    reset_and_baseline(ctx, scenario)
    client = ctx.client

    def query_settings() -> str:
        err, data = client.regular(ord("Q"), b"", timeout=5.0)
        if err != 0:
            raise UnapiError(
                f"Q failed: {err_name(err)} ({err})", error_code=err
            )
        return data.decode("ascii", "replace")

    def send_timer(payload: bytes) -> int:
        frame = bytes([ord("T")]) + struct.pack(">H", len(payload)) + payload
        client._write(frame)
        resp = client.read_exact(2, timeout=5.0)
        if resp[0] != ord("T"):
            raise UnapiError(f"unexpected T response: {resp.hex(' ')}")
        return resp[1]

    def set_timeout(value: int) -> None:
        err = send_timer(bytes([(value >> 8) & 0xFF, value & 0xFF]))
        if err != 0:
            raise UnapiError(
                f"T={value} failed: {err_name(err)} ({err})",
                error_code=err,
            )

    initial = query_settings()
    if ":" not in initial or not initial.split(":", 1)[1].isdigit():
        raise UnapiError(f"unexpected Q response: {initial!r}")
    initial_timeout = int(initial.split(":", 1)[1])
    ctx.event(scenario, "initial_settings", response=initial)

    try:
        set_timeout(0)
        response0 = query_settings()
        if int(response0.split(":", 1)[1]) != 0:
            raise UnapiError(f"T=0 did not normalize to 0: {response0!r}")
        ctx.event(scenario, "always_on_verified", response=response0)

        for value, expected in [(1, 30), (29, 30), (30, 30), (120, 120), (600, 600), (601, 600), (65535, 600)]:
            set_timeout(value)
            actual = int(query_settings().split(":", 1)[1])
            if actual != expected:
                raise UnapiError(
                    f"T={value}: expected timeout {expected}, got {actual}"
                )
            ctx.event(scenario, "timeout_clamp", requested=value, actual=actual)

        # Restore always-on immediately so the pending ticker cannot shut the radio.
        set_timeout(0)
        if int(query_settings().split(":", 1)[1]) != 0:
            raise UnapiError("failed to restore always-on after timeout tests")

        err = send_timer(b"\x00")
        _ssh_key_record_error(ctx, scenario, "timer_short_payload", 4, err)
        err = send_timer(b"\x00\x00\x00")
        _ssh_key_record_error(ctx, scenario, "timer_extra_payload", 4, err)

        health = client.devhealth_raw(timeout=2.0)
        if "On: 1" not in health:
            raise UnapiError(f"radio not on after radio settings test:\n{health}")
        ctx.event(scenario, "radio_on_verified")
    finally:
        # Restore the original stored timeout, including Always On = 0.
        set_timeout(initial_timeout)
        ctx.event(
            scenario,
            "settings_restored",
            restored_timeout=initial_timeout,
            response=query_settings(),
        )


def _http_vendor_cfg(ctx: Context) -> dict:
    return ctx.cfg.get("http_vendor", {})


def _http_vendor_expect_error(
    ctx: Context,
    scenario: str,
    label: str,
    expected: int,
    actual: int,
    **fields,
) -> None:
    if actual != expected:
        raise UnapiError(
            f"{label}: expected error {expected}, got {actual} ({err_name(actual)})",
            error_code=actual,
        )
    ctx.event(
        scenario,
        "http_vendor_expected_error",
        label=label,
        expected_error=expected,
        error_code=actual,
        error=err_name(actual),
        **fields,
    )


def scenario_http_vendor_errors(ctx: Context) -> None:
    scenario = "http_vendor_errors"
    reset_and_baseline(ctx, scenario)
    client = ctx.client

    err, _ = client.regular(HTTP_OPEN, b"", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "open_empty_url", 4, err)
    err, _ = client.regular(201, b"", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "receive_empty_payload", 4, err)
    err, _ = client.regular(201, b"\x00\x00", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "receive_extra_payload", 4, err)
    err, _ = client.regular(HTTP_CLOSE, b"\x00", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "close_extra_payload", 4, err)
    err, _ = client.regular(HTTP_CLOSE, b"", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "close_without_open", 0, err)
    err, _ = client.regular(HTTP_CLOSE, b"", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "close_idempotent", 0, err)
    err, data = client.regular(201, b"\x00", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "receive_after_close", 11, err)
    if data:
        raise UnapiError(f"receive_after_close returned data: {data[:32].hex()}")
    err, _ = client.regular(HTTP_OPEN, b"https:/bad", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "open_bad_https_scheme", 4, err)
    err, _ = client.regular(HTTP_OPEN, b"ftp://example.com/", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "open_ftp_rejected", 4, err)
    err, _ = client.regular(HTTP_OPEN, b"http://example.com/\x00\x01", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "open_http_with_tls_flag", 4, err)
    err, _ = client.regular(HTTP_OPEN, b"https://example.com/\x00\x02", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "open_reserved_tls_flag", 4, err)
    err, _ = client.regular(HTTP_RECEIVE_COMPRESSED, b"", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "compressed_empty_payload", 4, err)
    err, _ = client.regular(HTTP_RECEIVE_COMPRESSED, b"\x01\x01", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "compressed_extra_payload", 4, err)
    err, _ = client.regular(HTTP_RECEIVE_COMPRESSED, b"\x01", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "compressed_without_open", 11, err)
    cap = client.http_get_vendor_capab()
    if (cap is None or cap["version"] != 1 or not cap["compressed_receive"] or
            not cap["https"] or not cap["stored_blocks"] or not cap["lz4"] or
            cap["block_log2"] != 13 or cap["max_payload"] != 2048 or
            cap["stream_version"] != 1 or cap["reserved"] != 0):
        raise UnapiError(f"unexpected HTTP vendor capability: {cap}")
    ctx.event(scenario, "http_vendor_capability_ok", capability=cap)

    # Adjacent command IDs must still dispatch independently.
    err, data = client.regular(DNS_Q_NEW, b"\x001.2.3.4", timeout=5.0)
    if err != 0 or data != b"\x01\x02\x03\x04":
        raise UnapiError(
            f"DNS_Q_NEW 206 collision check failed: err={err_name(err)} data={data.hex(' ')}"
        )
    err, _ = client.regular(210, b"\x01", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "udp_statex_210_dispatch", 11, err)
    ctx.event(
        scenario,
        "http_vendor_command_validation_ok",
        ids=[HTTP_OPEN, 201, HTTP_CLOSE, DNS_Q_NEW, 210],
    )


def _http_vendor_download(ctx: Context, scenario: str, url: str, index: int, cycle: int) -> dict:
    cfg = _http_vendor_cfg(ctx)
    client = ctx.client
    open_timeout = float(cfg.get("open_timeout_seconds", 30.0))
    receive_timeout = float(cfg.get("receive_timeout_seconds", 15.0))
    max_bytes = int(cfg.get("max_download_bytes", 4 * 1024 * 1024))
    total_timeout = float(cfg.get("download_timeout_seconds", 180.0))
    min_bytes = int(cfg.get("min_download_bytes", 1))

    result = {
        "url": url,
        "index": index,
        "cycle": cycle,
        "open_ms": None,
        "bytes": 0,
        "chunks": 0,
        "sha256": "",
        "first_hex": "",
        "end_error": None,
        "truncated": False,
        "errors": [],
    }
    t0 = time.monotonic()
    err, _ = client.regular(HTTP_OPEN, url.encode("ascii"), timeout=open_timeout)
    result["open_ms"] = int((time.monotonic() - t0) * 1000)
    if err != 0:
        result["errors"].append(f"HTTP_OPEN {err_name(err)} ({err})")
        try:
            client.http_close_raw(timeout=5.0)
        except Exception:
            pass
        return result
    ctx.event(
        scenario,
        "http_open_ok",
        index=index,
        cycle=cycle,
        open_ms=result["open_ms"],
    )

    body = bytearray()
    last_sample = time.monotonic()
    deadline = time.monotonic() + total_timeout
    try:
        open_row = ctx.sample(
            scenario, "http_open", {"index": index, "cycle": cycle,
                                   "open_ms": result["open_ms"]}
        )
        if not open_row.get("flag_http_connected"):
            result["errors"].append("telemetry flag_http_connected false after open")
        while time.monotonic() < deadline:
            if len(body) >= max_bytes:
                result["truncated"] = True
                break
            try:
                err, payload = client.http_receive_raw(False, timeout=receive_timeout)
            except Exception as exc:
                result["errors"].append(f"HTTP_RECEIVE exception: {exc}")
                break
            if payload:
                body.extend(payload)
                result["chunks"] += 1
            if err in (3, 11):
                result["end_error"] = err
                break
            if err != 0:
                result["errors"].append(
                    f"HTTP_RECEIVE {err_name(err)} ({err}) data={payload[:32].hex()}"
                )
                break
            if not payload:
                result["errors"].append("HTTP_RECEIVE returned empty OK")
                break
            now = time.monotonic()
            if now - last_sample >= 1.0:
                ctx.sample(
                    scenario,
                    "http_transfer",
                    {"index": index, "cycle": cycle, "bytes_total": len(body),
                     "chunks": result["chunks"]},
                )
                last_sample = now
        else:
            result["errors"].append("HTTP transfer deadline exceeded")
    finally:
        close_err, _ = client.http_close_raw(timeout=5.0)
        if close_err != 0:
            result["errors"].append(f"HTTP_CLOSE {err_name(close_err)} ({close_err})")
        try:
            close_row = ctx.sample(
                scenario, "http_close", {"index": index, "cycle": cycle,
                                         "bytes_total": len(body)}
            )
            if close_row.get("flag_http_connected"):
                result["errors"].append("telemetry flag_http_connected true after close")
        except Exception as exc:
            result["errors"].append(f"telemetry sample after close failed: {exc}")

    result["bytes"] = len(body)
    result["sha256"] = hashlib.sha256(body).hexdigest()
    result["first_hex"] = body[:16].hex(" ")
    if len(body) < min_bytes:
        result["errors"].append(f"download too small: {len(body)} < {min_bytes}")
    ctx.event(
        scenario,
        "http_download_result",
        **{k: result[k] for k in
           ("index", "cycle", "open_ms", "bytes", "chunks", "sha256",
            "first_hex", "end_error", "truncated", "errors")},
    )
    return result


def scenario_http_vendor_filehunter(ctx: Context) -> None:
    scenario = "http_vendor_filehunter"
    reset_and_baseline(ctx, scenario)
    cfg = _http_vendor_cfg(ctx)
    urls = list(cfg.get("urls", []))
    cycles = max(1, int(cfg.get("cycles_per_url", 1)))
    if not urls:
        raise UnapiError("http_vendor.urls is empty")
    results = []
    for cycle in range(1, cycles + 1):
        for index, url in enumerate(urls):
            ctx.event(scenario, "cycle_start", cycle=cycle, url_index=index)
            results.append(_http_vendor_download(ctx, scenario, url, index, cycle))
    failures = [r for r in results if r["errors"]]
    if failures:
        detail = "; ".join(
            f"url[{r['index']}] {r['errors']}" for r in failures
        )
        raise UnapiError(f"HTTP vendor download failures: {detail}")
    ctx.event(
        scenario,
        "http_filehunter_complete",
        results=[{k: r[k] for k in ("index", "cycle", "bytes", "sha256")} for r in results],
    )


def _http_vendor_text_download(ctx: Context, scenario: str, url: str,
                               read_text: bool, max_bytes: int) -> bytes:
    client = ctx.client
    cfg = _http_vendor_cfg(ctx)
    open_timeout = float(cfg.get("open_timeout_seconds", 30.0))
    receive_timeout = float(cfg.get("receive_timeout_seconds", 15.0))
    err, _ = client.regular(HTTP_OPEN, url.encode("ascii"), timeout=open_timeout)
    if err != 0:
        raise UnapiError(f"HTTP_OPEN {url} failed: {err_name(err)} ({err})", error_code=err)
    body = bytearray()
    try:
        deadline = time.monotonic() + float(cfg.get("download_timeout_seconds", 180.0))
        while len(body) < max_bytes and time.monotonic() < deadline:
            err, payload = client.http_receive_raw(read_text, timeout=receive_timeout)
            if payload:
                body.extend(payload)
            if err in (3, 11):
                break
            if err != 0:
                raise UnapiError(
                    f"HTTP_RECEIVE {url} failed: {err_name(err)} ({err}) "
                    f"data={payload[:32].hex()}",
                    error_code=err,
                )
            if not payload:
                raise UnapiError("HTTP_RECEIVE returned empty OK")
        else:
            raise UnapiError(f"HTTP_RECEIVE deadline/size exceeded for {url}")
    finally:
        err, _ = client.http_close_raw(timeout=5.0)
        if err != 0:
            raise UnapiError(f"HTTP_CLOSE after text/abort failed: {err_name(err)} ({err})")
    return bytes(body)


def scenario_http_vendor_text_and_abort(ctx: Context) -> None:
    scenario = "http_vendor_text_and_abort"
    reset_and_baseline(ctx, scenario)
    cfg = _http_vendor_cfg(ctx)
    client = ctx.client
    text_url = cfg.get("text_url", "http://example.com/")
    max_text = int(cfg.get("max_text_bytes", 262144))
    errors = []

    text_body = _http_vendor_text_download(ctx, scenario, text_url, True, max_text)
    text_flat = text_body.replace(b"\x00", b"\n").lower()
    if b"<html" not in text_flat:
        errors.append(f"text mode response did not contain HTML: {text_body[:80]!r}")
    if not text_body.endswith(b"\x00"):
        errors.append("text mode final packet was not NUL-terminated")
    ctx.event(
        scenario,
        "text_mode_result",
        url=text_url,
        bytes=len(text_body),
        lines=text_body.count(b"\x00"),
        first_hex=text_body[:32].hex(" "),
    )

    binary_body = _http_vendor_text_download(ctx, scenario, text_url, False, max_text)
    if b"<html" not in binary_body.lower():
        errors.append(f"binary mode response did not contain HTML: {binary_body[:80]!r}")
    ctx.event(
        scenario,
        "binary_text_url_result",
        url=text_url,
        bytes=len(binary_body),
        first_hex=binary_body[:32].hex(" "),
    )

    urls = list(cfg.get("urls", []))
    if urls:
        try:
            err, _ = client.regular(HTTP_OPEN, urls[0].encode("ascii"),
                                    timeout=float(cfg.get("open_timeout_seconds", 30.0)))
            if err != 0:
                errors.append(f"abort test open failed: {err_name(err)} ({err})")
            else:
                err, first = client.http_receive_raw(False, timeout=float(cfg.get("receive_timeout_seconds", 15.0)))
                if err != 0 or not first:
                    errors.append(
                        f"abort test initial receive failed: err={err_name(err)} len={len(first)}"
                    )
                err, _ = client.http_close_raw(timeout=5.0)
                if err != 0:
                    errors.append(f"abort test close failed: {err_name(err)} ({err})")
                err, data = client.http_receive_raw(False, timeout=5.0)
                if err != 11 or data:
                    errors.append(
                        f"receive after abort expected 11/no-data, got "
                        f"err={err_name(err)} data={data[:16].hex()}"
                    )
                row = ctx.sample(scenario, "http_abort", {})
                if row.get("flag_http_connected"):
                    errors.append("telemetry flag_http_connected true after abort")
                ctx.event(
                    scenario,
                    "abort_result",
                    url=urls[0],
                    first_chunk_len=len(first),
                    post_close_error=err,
                )

                # HTTP is outside the four-slot UNAPI pool, so it must not
                # reduce reported free TCP/UDP/SSH slots while active.
                err, _ = client.regular(HTTP_OPEN, urls[0].encode("ascii"),
                                        timeout=float(cfg.get("open_timeout_seconds", 30.0)))
                if err != 0:
                    errors.append(f"pool test open failed: {err_name(err)} ({err})")
                else:
                    cap_err, cap = client.regular(1, b"\x02", timeout=5.0)
                    if cap_err != 0 or len(cap) != 6 or cap[2] != 4 or cap[3] != 4:
                        errors.append(f"pool free TCP/UDP wrong while HTTP active: "
                                      f"err={cap_err} data={cap.hex()}")
                    cap = client.ssh_get_capab(timeout=3.0)
                    if cap.get("free_conns") != 4:
                        errors.append(f"pool free SSH wrong while HTTP active: {cap}")
                    client.http_close_raw(timeout=5.0)

                # WarmBoot without HTTP_CLOSE must close and reset HTTP state.
                err, _ = client.regular(HTTP_OPEN, urls[0].encode("ascii"),
                                        timeout=float(cfg.get("open_timeout_seconds", 30.0)))
                if err != 0:
                    errors.append(f"warmboot test open failed: {err_name(err)} ({err})")
                else:
                    err, first = client.http_receive_raw(
                        False, timeout=float(cfg.get("receive_timeout_seconds", 15.0))
                    )
                    if err != 0 or not first:
                        errors.append(f"warmboot test first receive failed: err={err_name(err)}")
                    client.warm_boot_and_wait(timeout=30.0)
                    err, data = client.http_receive_raw(False, timeout=5.0)
                    if err != 11 or data:
                        errors.append(
                            f"receive after WarmBoot expected 11/no-data, got "
                            f"err={err_name(err)} data={data[:16].hex()}"
                        )
                    row = ctx.sample(scenario, "http_warmboot", {})
                    if row.get("flag_http_connected"):
                        errors.append("telemetry flag_http_connected true after WarmBoot")
                    ctx.event(scenario, "http_warmboot_result", post_boot_error=err)
        except Exception as exc:
            errors.append(f"abort test exception: {exc}")
        finally:
            try:
                client.http_close_raw(timeout=5.0)
            except Exception:
                pass

    if errors:
        raise UnapiError("; ".join(errors))
    ctx.event(scenario, "http_text_and_abort_ok")


def _http_vendor_compressed_download(
    ctx: Context,
    scenario: str,
    url: str,
    index: int,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    open_flags: bytes | None = None,
    full: bool = True,
    timeout_override: float | None = None,
) -> dict:
    cfg = _http_vendor_cfg(ctx)
    client = ctx.client
    open_timeout = float(cfg.get("open_timeout_seconds", 30.0))
    receive_timeout = timeout_override or float(
        cfg.get("compressed_receive_timeout_seconds", 45.0)
    )
    total_timeout = float(cfg.get("download_timeout_seconds", 180.0))
    payload = url.encode("ascii")
    if open_flags is not None:
        payload += b"\x00" + open_flags

    result = {
        "url": url,
        "index": index,
        "open_ms": None,
        "stream_bytes": 0,
        "decoded_bytes": 0,
        "chunks": 0,
        "sha256": "",
        "first_hex": "",
        "end_error": None,
        "aborted": False,
        "errors": [],
    }
    t0 = time.monotonic()
    err, _ = client.regular(HTTP_OPEN, payload, timeout=open_timeout)
    result["open_ms"] = int((time.monotonic() - t0) * 1000)
    if err != 0:
        result["errors"].append(f"HTTP_OPEN {err_name(err)} ({err})")
        try:
            client.http_close_raw(timeout=5.0)
        except Exception:
            pass
        return result
    ctx.event(scenario, "http_open_ok", index=index, open_ms=result["open_ms"])

    stream = bytearray()
    deadline = time.monotonic() + total_timeout
    try:
        while time.monotonic() < deadline:
            if not full and result["chunks"] >= 1:
                result["aborted"] = True
                break
            try:
                err, payload = client.http_receive_compressed_raw(timeout=receive_timeout)
            except Exception as exc:
                result["errors"].append(f"HTTP_RECEIVE_COMPRESSED exception: {exc}")
                break
            if payload:
                stream.extend(payload)
                result["chunks"] += 1
            if err in (3, 11):
                result["end_error"] = err
                break
            if err != 0:
                result["errors"].append(
                    f"HTTP_RECEIVE_COMPRESSED {err_name(err)} ({err}) data={payload[:32].hex()}"
                )
                break
            if not payload:
                result["errors"].append("HTTP_RECEIVE_COMPRESSED returned empty OK")
                break
        else:
            result["errors"].append("compressed HTTP deadline exceeded")
    finally:
        close_err, _ = client.http_close_raw(timeout=5.0)
        if close_err != 0:
            result["errors"].append(f"HTTP_CLOSE {err_name(close_err)} ({close_err})")
        try:
            row = ctx.sample(scenario, "http_compressed_close",
                             {"index": index, "chunks": result["chunks"]})
            if row.get("flag_http_connected"):
                result["errors"].append("telemetry flag_http_connected true after close")
        except Exception as exc:
            result["errors"].append(f"telemetry sample after close failed: {exc}")

    result["stream_bytes"] = len(stream)
    result["stream_data"] = bytes(stream)
    result["first_hex"] = bytes(stream[:16]).hex(" ")
    if full and not result["errors"]:
        if result["end_error"] != 3:
            result["errors"].append(
                f"compressed stream ended with {err_name(result['end_error'])}"
            )
        else:
            try:
                decoded = decode_compressed_stream(bytes(stream))
            except Exception as exc:
                result["errors"].append(f"compressed stream decode failed: {exc}")
            else:
                result["decoded_bytes"] = len(decoded)
                result["sha256"] = hashlib.sha256(decoded).hexdigest()
                if expected_size is not None and len(decoded) != expected_size:
                    result["errors"].append(
                        f"decoded size {len(decoded)} != expected {expected_size}"
                    )
                if expected_sha256 is not None and result["sha256"] != expected_sha256:
                    result["errors"].append(
                        f"decoded sha256 {result['sha256']} != expected {expected_sha256}"
                    )
    ctx.event(
        scenario,
        "http_compressed_result",
        **{k: result[k] for k in (
            "index", "open_ms", "stream_bytes", "decoded_bytes", "chunks",
            "sha256", "first_hex", "end_error", "aborted", "errors"
        )},
    )
    return result


def _http_vendor_local_host(client: UnapiClient) -> str:
    err, data = client.regular(2, b"\x01", timeout=2.0)  # TCPIP_GET_IPINFO LOCALIP
    if err != 0 or len(data) < 4:
        raise UnapiError(f"could not read device local IP: {err_name(err)} ({err})")
    device_ip = ".".join(str(b) for b in data[:4])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((device_ip, 80))
        return sock.getsockname()[0]
    finally:
        sock.close()


def _http_vendor_local_server(datasets: dict[str, bytes]):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            path = urlparse(self.path).path
            data = datasets.get(path)
            if data is None:
                self.wfile.write(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                self.close_connection = True
                return
            if path == "/zeros":
                chunked = bytearray()
                pos = 0
                while pos < len(data):
                    part = data[pos:pos + 777]
                    chunked.extend(f"{len(part):x}\r\n".encode())
                    chunked.extend(part)
                    chunked.extend(b"\r\n")
                    pos += len(part)
                chunked.extend(b"0\r\n\r\n")
                self.wfile.write(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n" + bytes(chunked)
                )
            elif path == "/pattern":
                self.wfile.write(
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + data
                )
            else:
                self.wfile.write(
                    f"HTTP/1.1 200 OK\r\nContent-Length: {len(data)}\r\n"
                    f"Connection: close\r\n\r\n".encode() + data
                )
            self.wfile.flush()
            self.close_connection = True

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    return Server(("0.0.0.0", 0), Handler)


def _http_vendor_stream_blocks(stream: bytes) -> list[tuple[int, int]]:
    blocks = []
    pos = 5
    while pos + 4 <= len(stream):
        raw_len, flags = struct.unpack_from("<HH", stream, pos)
        pos += 4
        if raw_len == 0:
            break
        stored_len = flags & 0x7FFF
        blocks.append((raw_len, flags))
        pos += stored_len
    return blocks


def scenario_http_vendor_compressed(ctx: Context) -> None:
    scenario = "http_vendor_compressed"
    reset_and_baseline(ctx, scenario)
    cfg = _http_vendor_cfg(ctx)
    client = ctx.client
    cap = client.http_get_vendor_capab()
    if cap is None or not cap["compressed_receive"] or not cap["lz4"]:
        raise UnapiError(f"compressed HTTP not advertised: {cap}")
    urls = list(cfg.get("urls", []))
    expected_list = list(cfg.get("url_expected", []))
    if not urls or len(expected_list) < len(urls):
        raise UnapiError("http_vendor.urls/url_expected configuration incomplete")

    # Invalid codec leaves the session usable by the legacy raw receive.
    mode_url = cfg.get("text_url", urls[0])
    client.http_open(mode_url, timeout=float(cfg.get("open_timeout_seconds", 30.0)))
    err, _ = client.regular(HTTP_RECEIVE_COMPRESSED, b"\x02", timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "compressed_bad_codec", 4, err)
    err, first = client.http_receive_raw(False, timeout=10.0)
    if err != 0 or not first:
        raise UnapiError(f"raw fallback after bad codec failed: {err_name(err)}")
    err, _ = client.http_receive_compressed_raw(timeout=5.0)
    _http_vendor_expect_error(ctx, scenario, "compressed_after_raw", 12, err)
    client.http_close_raw(timeout=5.0)

    # Compressed mode is also exclusive in the other direction.
    client.http_open(mode_url, timeout=float(cfg.get("open_timeout_seconds", 30.0)))
    err, chunk = client.http_receive_compressed_raw(timeout=10.0)
    if err != 0 or not chunk:
        raise UnapiError(f"compressed first chunk failed: {err_name(err)}")
    err, data = client.http_receive_raw(False, timeout=5.0)
    if err != 12 or data:
        raise UnapiError(f"raw after compressed expected 12/no-data, got {err_name(err)}")
    client.http_close_raw(timeout=5.0)

    results = []
    for index, url in enumerate(urls):
        expected = expected_list[index]
        result = _http_vendor_compressed_download(
            ctx, scenario, url, index,
            expected_size=int(expected["size"]),
            expected_sha256=str(expected["sha256"]),
        )
        results.append(result)
    failures = [r for r in results if r["errors"]]
    if failures:
        detail = "; ".join(f"url[{r['index']}] {r['errors']}" for r in failures)
        raise UnapiError(f"compressed HTTP failures: {detail}")
    ctx.event(
        scenario,
        "http_compressed_complete",
        results=[{k: r[k] for k in ("index", "stream_bytes", "decoded_bytes", "chunks", "sha256")}
                 for r in results],
    )


def scenario_http_vendor_compressed_edges(ctx: Context) -> None:
    scenario = "http_vendor_compressed_edges"
    reset_and_baseline(ctx, scenario)
    client = ctx.client
    rng = random.Random(1234)
    dsk = bytearray(737280)
    head = b"MSX local LZ4 compressed test disk\n" + bytes(range(256)) * 8
    dsk[:len(head)] = head
    for off in range(65536, len(dsk), 65536):
        dsk[off:off + 512] = bytes(((off // 65536) + i * 7) & 0xFF for i in range(512))
    datasets = {
        "/dsk": bytes(dsk),
        "/rom": (b"MSX-ROM-TEST-" * 2048)[:32768],
        "/random": rng.randbytes(30000),
        "/empty": b"",
        "/zeros": b"\x00" * 25000,
        "/pattern": (b"MSX-LZ4-" * 4000)[:30000],
    }
    srv = _http_vendor_local_server(datasets)
    server_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    server_thread.start()
    try:
        host = _http_vendor_local_host(client)
        port = srv.server_address[1]
        base = f"http://{host}:{port}"
        results = []
        for index, (path, expected_data) in enumerate(datasets.items()):
            result = _http_vendor_compressed_download(
                ctx, scenario, base + path, index,
                expected_size=len(expected_data),
                expected_sha256=hashlib.sha256(expected_data).hexdigest(),
                timeout_override=20.0,
            )
            results.append(result)
            if result["errors"]:
                raise UnapiError(f"local {path} failed: {result['errors']}")
            if path == "/random":
                blocks = _http_vendor_stream_blocks(result["stream_data"])
                if not blocks or not all(flags & 0x8000 for _, flags in blocks):
                    raise UnapiError(f"random data did not use stored raw blocks: {blocks}")
                overhead = result["stream_bytes"] - len(expected_data)
                max_overhead = 5 + 4 * ((len(expected_data) + 8191) // 8192) + 4
                if overhead > max_overhead:
                    raise UnapiError(f"raw fallback overhead {overhead} > {max_overhead}")
                ctx.event(scenario, "http_local_raw_fallback_ok",
                          blocks=len(blocks), overhead=overhead)

        ctx.event(scenario, "http_local_compressed_edges_ok",
                  host=host, port=port, paths=list(datasets))
    finally:
        srv.shutdown()
        srv.server_close()


def scenario_http_vendor_https(ctx: Context) -> None:
    scenario = "http_vendor_https"
    reset_and_baseline(ctx, scenario)
    cfg = _http_vendor_cfg(ctx)
    client = ctx.client
    cap = client.http_get_vendor_capab()
    if cap is None or not cap["https"]:
        raise UnapiError(f"HTTPS not advertised: {cap}")
    rom_url = str(cfg["https_rom_url"])
    rom_size = int(cfg["https_rom_size"])
    rom_sha = str(cfg["https_rom_sha256"])
    zip_url = str(cfg["https_zip_url"])
    open_timeout = float(cfg.get("open_timeout_seconds", 30.0))

    # Validated first chunk, then insecure flag, then validated again to
    # verify the reusable TLS clients do not keep stale validation state.
    for label, flags in (("validated_first", None), ("insecure", b"\x01"),
                         ("validated_again", None)):
        result = _http_vendor_compressed_download(
            ctx, scenario, rom_url, 10, open_flags=flags, full=False,
            timeout_override=float(cfg.get("compressed_receive_timeout_seconds", 45.0)),
        )
        if result["errors"]:
            raise UnapiError(f"HTTPS {label} failed: {result['errors']}")
        if result["stream_data"][:5] != b"LZ\x01\x01\r":
            raise UnapiError(f"HTTPS {label} bad stream header {result['first_hex']}")
        client.http_close_raw(timeout=5.0)

    # ZIP is 33 MB; read one compressed response to verify HTTPS plus the
    # stored-raw block fallback without transferring the whole archive.
    zip_result = _http_vendor_compressed_download(
        ctx, scenario, zip_url, 20, full=False,
        timeout_override=float(cfg.get("compressed_receive_timeout_seconds", 45.0)),
    )
    if zip_result["errors"]:
        raise UnapiError(f"HTTPS ZIP first chunk failed: {zip_result['errors']}")
    if zip_result["stream_data"][:5] != b"LZ\x01\x01\r":
        raise UnapiError(f"HTTPS ZIP bad stream header: {zip_result['first_hex']}")
    zip_blocks = _http_vendor_stream_blocks(zip_result["stream_data"])
    if not zip_blocks or not (zip_blocks[0][1] & 0x8000):
        raise UnapiError(f"HTTPS ZIP first block not stored raw: {zip_blocks[:4]}")
    client.http_close_raw(timeout=5.0)

    # Full validated HTTPS raw transfer.
    raw = _http_vendor_download(ctx, scenario, rom_url, 0, 1)
    if raw["errors"]:
        raise UnapiError(f"HTTPS raw ROM failed: {raw['errors']}")
    if raw["bytes"] != rom_size or raw["sha256"] != rom_sha:
        raise UnapiError(
            f"HTTPS raw ROM mismatch: {raw['bytes']}/{raw['sha256']}"
        )

    # Full validated HTTPS compressed transfer.
    comp = _http_vendor_compressed_download(
        ctx, scenario, rom_url, 1,
        expected_size=rom_size, expected_sha256=rom_sha,
        timeout_override=float(cfg.get("compressed_receive_timeout_seconds", 45.0)),
    )
    if comp["errors"]:
        raise UnapiError(f"HTTPS compressed ROM failed: {comp['errors']}")
    # Immediate validated reopen after a full compressed HTTPS session must
    # still pass the TLS admission gate.
    after = _http_vendor_compressed_download(
        ctx, scenario, rom_url, 2, full=False,
        timeout_override=float(cfg.get("compressed_receive_timeout_seconds", 45.0)),
    )
    if after["errors"]:
        raise UnapiError(f"HTTPS reopen after compressed transfer failed: {after['errors']}")
    client.http_close_raw(timeout=5.0)
    ctx.event(scenario, "http_https_complete",
              raw_bytes=raw["bytes"], compressed_stream_bytes=comp["stream_bytes"],
              compressed_sha256=comp["sha256"])


def scenario_ssh_keys(ctx: Context) -> None:
    scenario = "ssh_keys"
    client = ctx.client
    baseline = reset_and_baseline(ctx, scenario)
    temp_ids = [120, 121, 122, 123, 124, 125, 126, 127]
    key_map_initial: bytes | None = None
    conn = None

    def cleanup_temp_keys() -> None:
        for key_id in temp_ids:
            err = client.ssh_key_delete(key_id, timeout=10.0)
            if err not in (0, 133):
                raise UnapiError(
                    f"cleanup SSH_KEY_DELETE {key_id} failed: "
                    f"{err_name(err)} ({err})",
                    error_code=err,
                )

    try:
        cleanup_temp_keys()
        key_map_initial = client.ssh_key_map()
        if len(key_map_initial) != 16:
            raise UnapiError(
                f"SSH_KEY_MAP returned {len(key_map_initial)} bytes, expected 16"
            )
        if not _ssh_key_map_bit(key_map_initial, 0):
            raise UnapiError("SSH_KEY_MAP does not show Key 0; migration missing")
        for key_id in temp_ids:
            if _ssh_key_map_bit(key_map_initial, key_id):
                raise UnapiError(f"temp Key {key_id} still present after cleanup")
        ctx.event(
            scenario,
            "initial_key_map",
            map_hex=key_map_initial.hex(),
            key0_present=True,
        )

        info0 = client.ssh_key_info(0, want_fingerprint=True)
        if not info0.get("key_present") or not info0.get("fingerprint"):
            raise UnapiError(f"Key 0 missing or no fingerprint: {info0}")
        fp0 = str(info0["fingerprint"])
        if len(fp0) != 43 or "=" in fp0:
            raise UnapiError(f"unexpected Key 0 fingerprint format: {fp0!r}")
        backup_meta_path = ROOT / "backups" / "legacy_key" / "meta.json"
        backup_fp = ""
        if backup_meta_path.exists():
            backup_fp = str(
                json.loads(backup_meta_path.read_text(encoding="utf-8")).get(
                    "fingerprint", ""
                )
            )
        if backup_fp and fp0 != backup_fp:
            raise UnapiError(
                f"Key 0 fingerprint {fp0} != backup fingerprint {backup_fp}"
            )
        ctx.event(
            scenario,
            "key0_verified",
            fingerprint=fp0,
            backup_fingerprint_match=bool(backup_fp),
        )
        if not client.ssh_key_info(0, want_fingerprint=False).get("key_present"):
            raise UnapiError("SSH_KEY_INFO Key 0 presence check failed")
        if client.ssh_key_info(120, want_fingerprint=False).get("key_present"):
            raise UnapiError("empty Key 120 reported present")

        err, _ = client.regular(SSH_KEY_INFO, bytes([120, 1]), timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "info_empty_fingerprint", 133, err)
        for bad_id in (128, 255):
            err, _ = client.regular(SSH_KEY_INFO, bytes([bad_id, 0]), timeout=10.0)
            _ssh_key_record_error(
                ctx, scenario, f"info_invalid_id_{bad_id}_query", 4, err
            )
            err, _ = client.regular(SSH_KEY_INFO, bytes([bad_id, 1]), timeout=10.0)
            _ssh_key_record_error(
                ctx, scenario, f"info_invalid_id_{bad_id}_fp", 4, err
            )
        err, _ = client.regular(SSH_KEY_INFO, b"\x00", timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "info_short_payload", 4, err)
        err, _ = client.regular(SSH_KEY_INFO, bytes([0, 0, 0]), timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "info_extra_payload", 4, err)
        err, _ = client.regular(SSH_KEY_INFO, bytes([0, 0x02]), timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "info_reserved_flags", 4, err)
        err, _ = client.regular(SSH_KEY_MAP, b"\x00", timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "map_extra_payload", 4, err)

        # Key generation and replacement without warning.
        err = client.ssh_key_gen(120)
        if err != 0:
            raise UnapiError(
                f"SSH_KEY_GEN 120 failed: {err_name(err)} ({err})", error_code=err
            )
        map_gen = client.ssh_key_map()
        if not _ssh_key_map_bit(map_gen, 120):
            raise UnapiError("SSH_KEY_GEN 120 did not set map bit")
        info120 = client.ssh_key_info(120, want_fingerprint=True)
        if not info120.get("key_present") or not info120.get("fingerprint"):
            raise UnapiError(f"generated Key 120 missing: {info120}")
        fp120 = str(info120["fingerprint"])
        priv120 = client.ssh_key_export(120, 0, chunk_size=64)
        pub120 = client.ssh_key_export(120, 1, chunk_size=128)
        both120 = client.ssh_key_export(120, 2, chunk_size=64)
        if not priv120.startswith(b"-----BEGIN") or b"PRIVATE KEY" not in priv120[:200]:
            raise UnapiError("generated private key export is not PEM")
        if not pub120.startswith(b"ecdsa-sha2-nistp256 "):
            raise UnapiError(f"generated public key export invalid: {pub120[:40]!r}")
        if both120 != priv120 + b"\x00" + pub120:
            raise UnapiError("what=2 export != private + NUL + public")
        ctx.event(
            scenario,
            "key_generated",
            key_id=120,
            fingerprint=fp120,
            priv_size=len(priv120),
            pub_size=len(pub120),
        )

        err = client.ssh_key_gen(120)
        if err != 0:
            raise UnapiError(
                f"SSH_KEY_GEN 120 replace failed: {err_name(err)} ({err})",
                error_code=err,
            )
        fp120_old = fp120
        fp120 = str(client.ssh_key_info(120, want_fingerprint=True)["fingerprint"])
        if fp120 == fp120_old:
            raise UnapiError("SSH_KEY_GEN did not replace existing Key 120")
        priv120 = client.ssh_key_export(120, 0, chunk_size=256)
        pub120 = client.ssh_key_export(120, 1, chunk_size=256)
        ctx.event(
            scenario,
            "key_replaced_by_gen",
            key_id=120,
            old_fingerprint=fp120_old,
            new_fingerprint=fp120,
        )

        err = client.ssh_key_gen(127)
        if err != 0:
            raise UnapiError(
                f"SSH_KEY_GEN 127 failed: {err_name(err)} ({err})", error_code=err
            )
        if not _ssh_key_map_bit(client.ssh_key_map(), 127):
            raise UnapiError("SSH_KEY_GEN 127 did not set map bit")
        fp127 = str(client.ssh_key_info(127, want_fingerprint=True)["fingerprint"])
        err, _ = client.regular(SSH_KEY_GEN, bytes([128]), timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "gen_invalid_id_128", 4, err)
        err, _ = client.regular(SSH_KEY_GEN, bytes([255]), timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "gen_invalid_id_255", 4, err)
        err, _ = client.regular(SSH_KEY_GEN, b"", timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "gen_short_payload", 4, err)
        err, _ = client.regular(SSH_KEY_GEN, bytes([120, 0]), timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "gen_extra_payload", 4, err)

        # Import chunking, destructive overwrite, failed import and state reset.
        key0_priv = client.ssh_key_export(0, 0, chunk_size=128)
        key0_pub = client.ssh_key_export(0, 1, chunk_size=128)
        if b"PRIVATE KEY" not in key0_priv[:200]:
            raise UnapiError("Key 0 private export is not PEM")
        err = client.ssh_key_import(121, key0_priv, chunk_size=128)
        if err != 0:
            raise UnapiError(
                f"SSH_KEY_IMPORT Key 0 into 121 failed: {err_name(err)} ({err})",
                error_code=err,
            )
        if not _ssh_key_map_bit(client.ssh_key_map(), 121):
            raise UnapiError("SSH_KEY_IMPORT 121 did not set map bit")
        info121 = client.ssh_key_info(121, want_fingerprint=True)
        if info121.get("fingerprint") != fp0:
            raise UnapiError(f"imported Key 121 fingerprint mismatch: {info121}")
        if client.ssh_key_export(121, 1, chunk_size=100) != key0_pub:
            raise UnapiError("imported Key 121 public export != Key 0 public")
        ctx.event(
            scenario,
            "key_imported",
            key_id=121,
            source_key=0,
            fingerprint=fp0,
            chunk_size=128,
        )

        err = client.ssh_key_import(121, priv120, chunk_size=200)
        if err != 0:
            raise UnapiError(
                f"SSH_KEY_IMPORT overwrite 121 failed: {err_name(err)} ({err})",
                error_code=err,
            )
        if client.ssh_key_info(121, want_fingerprint=True)["fingerprint"] != fp120:
            raise UnapiError("SSH_KEY_IMPORT overwrite did not replace Key 121")
        err = client.ssh_key_import(121, b"not a private key", chunk_size=16)
        _ssh_key_record_error(
            ctx, scenario, "import_invalid_private_key", 134, err, key_id=121
        )
        if _ssh_key_map_bit(client.ssh_key_map(), 121):
            raise UnapiError("failed import left Key 121 map bit set")
        if client.ssh_key_info(121, want_fingerprint=False).get("key_present"):
            raise UnapiError("failed import left Key 121 present")
        ctx.event(
            scenario,
            "failed_import_cleared_key",
            key_id=121,
            replaced_key_id=121,
        )
        err = client.ssh_key_import(121, priv120, chunk_size=64)
        if err != 0:
            raise UnapiError(
                f"import after failure failed: {err_name(err)} ({err})",
                error_code=err,
            )
        ctx.event(
            scenario,
            "key_import_overwrite_verified",
            key_id=121,
            fingerprint=fp120,
        )

        err = client.ssh_key_import_chunk(122, key0_priv[:100], False, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"start import 122 failed: {err_name(err)} ({err})", error_code=err
            )
        err = client.ssh_key_import_chunk(123, key0_priv[100:200], False, timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "import_key_id_changed_mid_stream", 4, err
        )
        map_mid = client.ssh_key_map()
        if _ssh_key_map_bit(map_mid, 122) or _ssh_key_map_bit(map_mid, 123):
            raise UnapiError("failed mid-stream import set map bits")
        err = client.ssh_key_import_chunk(123, key0_priv[:100], False, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"start import 123 failed: {err_name(err)} ({err})", error_code=err
            )
        err, _ = client.regular(
            SSH_KEY_IMPORT,
            bytes([128, 0]) + struct.pack("<H", 4) + b"ABCD",
            timeout=10.0,
        )
        _ssh_key_record_error(
            ctx, scenario, "import_invalid_id_mid_stream", 4, err
        )
        if _ssh_key_map_bit(client.ssh_key_map(), 123):
            raise UnapiError("failed invalid-id mid-stream import set map bit 123")
        err = client.ssh_key_import(122, key0_priv, chunk_size=100)
        if err != 0:
            raise UnapiError(
                f"import 122 after abort failed: {err_name(err)} ({err})",
                error_code=err,
            )
        if client.ssh_key_info(122, want_fingerprint=True)["fingerprint"] != fp0:
            raise UnapiError("imported Key 122 fingerprint mismatch")
        ctx.event(
            scenario,
            "import_state_reset_verified",
            aborted_key_ids=[122, 123],
            imported_key=122,
        )

        err, _ = client.regular(
            SSH_KEY_IMPORT,
            bytes([124, 0x02]) + struct.pack("<H", 0),
            timeout=10.0,
        )
        _ssh_key_record_error(ctx, scenario, "import_reserved_flags", 4, err)
        err, _ = client.regular(SSH_KEY_IMPORT, b"", timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "import_short_payload", 4, err)
        err, _ = client.regular(
            SSH_KEY_IMPORT,
            bytes([124, 0]) + struct.pack("<H", 4) + b"ABCD" + b"X",
            timeout=10.0,
        )
        _ssh_key_record_error(ctx, scenario, "import_trailing_payload", 4, err)
        err, _ = client.regular(
            SSH_KEY_IMPORT,
            bytes([124, 0]) + struct.pack("<H", 2049) + b"A" * 2049,
            timeout=10.0,
        )
        _ssh_key_record_error(ctx, scenario, "import_declared_too_large", 4, err)
        err, _ = client.regular(
            SSH_KEY_IMPORT,
            bytes([128, 0x01]) + struct.pack("<H", 0),
            timeout=10.0,
        )
        _ssh_key_record_error(ctx, scenario, "import_invalid_id_128", 4, err)
        oversize_err = 0
        for _ in range(8):
            err = client.ssh_key_import_chunk(124, b"A" * 2048, False, timeout=15.0)
            if err != 0:
                oversize_err = err
                break
        _ssh_key_record_error(ctx, scenario, "import_oversize_buffer", 13, oversize_err)
        if _ssh_key_map_bit(client.ssh_key_map(), 124):
            raise UnapiError("oversize import set map bit 124")

        # Export chunk boundaries, selectors and state reset.
        priv0_64 = client.ssh_key_export(0, 0, chunk_size=64)
        priv0_2045 = client.ssh_key_export(0, 0, chunk_size=2045)
        if priv0_64 != priv0_2045 or priv0_64 != key0_priv:
            raise UnapiError("Key 0 private export differs by chunk size")
        pub0_64 = client.ssh_key_export(0, 1, chunk_size=64)
        if pub0_64 != key0_pub:
            raise UnapiError("Key 0 public export differs by chunk size")
        both0_64 = client.ssh_key_export(0, 2, chunk_size=64)
        if both0_64 != priv0_64 + b"\x00" + pub0_64:
            raise UnapiError("Key 0 what=2 export mismatch")
        if client.ssh_key_export(120, 2, chunk_size=128) != priv120 + b"\x00" + pub120:
            raise UnapiError("Key 120 what=2 export mismatch")
        ctx.event(
            scenario,
            "key_export_verified",
            key_ids=[0, 120],
            chunk_sizes=[64, 128, 2045],
        )

        err, piece, last = client.ssh_key_export_chunk(120, 0, 64, timeout=10.0)
        if err != 0 or len(piece) != 64 or last != 0:
            raise UnapiError(
                f"start export chunk unexpected: err={err} len={len(piece)} last={last}"
            )
        err, _, _ = client.ssh_key_export_chunk(121, 0, 64, timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "export_key_id_changed_mid_stream", 4, err
        )
        if client.ssh_key_export(120, 0, chunk_size=64) != priv120:
            raise UnapiError("export after key-id mismatch failed")
        err, _, _ = client.ssh_key_export_chunk(120, 0, 64, timeout=10.0)
        if err != 0:
            raise UnapiError(f"start export for selector test: {err}")
        err, _, _ = client.ssh_key_export_chunk(120, 1, 64, timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "export_selector_changed_mid_stream", 4, err
        )
        err, _, _ = client.ssh_key_export_chunk(120, 3, 64, timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "export_invalid_selector", 4, err)
        err, piece, last = client.ssh_key_export_chunk(120, 0, 64, timeout=10.0)
        if err != 0 or len(piece) != 64 or last != 0:
            raise UnapiError("failed to start export before invalid selector cancel")
        err, _, _ = client.ssh_key_export_chunk(120, 3, 64, timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "export_invalid_selector_mid_stream", 4, err
        )
        if client.ssh_key_export(120, 0, chunk_size=64) != priv120:
            raise UnapiError("export after invalid selector did not restart")
        err, _, _ = client.ssh_key_export_chunk(128, 0, 64, timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "export_invalid_id_128", 4, err)
        err, _, _ = client.ssh_key_export_chunk(125, 0, 64, timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "export_missing_key", 133, err, key_id=125)
        err, _, _ = client.ssh_key_export_chunk(120, 0, 0, timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "export_max_zero", 4, err)
        err, _ = client.regular(SSH_KEY_EXPORT, b"", timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "export_short_payload", 4, err)
        err, _ = client.regular(
            SSH_KEY_EXPORT,
            bytes([120, 0]) + struct.pack("<H", 64) + b"\x00",
            timeout=10.0,
        )
        _ssh_key_record_error(ctx, scenario, "export_extra_payload", 4, err)

        # WarmBoot preserves keys and map; no auth slots are left open.
        before_warm_map = client.ssh_key_map()
        banner = client.warm_boot_and_wait(timeout=30.0)
        wifi = client.wait_for_wifi(timeout=30.0)
        if client.ssh_key_map() != before_warm_map:
            raise UnapiError("SSH_KEY_MAP changed across WarmBoot")
        if client.ssh_key_info(121, want_fingerprint=True)["fingerprint"] != fp120:
            raise UnapiError("Key 121 fingerprint changed across WarmBoot")
        warm_row = ctx.sample(scenario, "after_warmboot", {})
        _sftp_assert_all_closed(warm_row, "ssh_keys/after_warmboot")
        ctx.event(
            scenario,
            "warmboot_keys_verified",
            banner_tail=bytes(banner[-80:]).decode("utf-8", "replace"),
            wifi=wifi,
            map_hex=before_warm_map.hex(),
        )

        # Key selection in SSH_OPEN.
        ssh_cfg = ctx.cfg["ssh"]
        host = ssh_cfg["host"]
        port = int(ssh_cfg["port"])
        username = ssh_cfg["username"]
        conn_bad, err, _ = client.ssh_open(
            host,
            port,
            username,
            subsystem=1,
            flags=0x11,
            key_id=125,
            timeout=20.0,
        )
        if conn_bad is not None:
            client.ssh_close(conn_bad)
        _ssh_key_record_error(
            ctx, scenario, "open_missing_key", 133, err, key_id=125
        )
        conn_bad, err, _ = client.ssh_open(
            host,
            port,
            username,
            subsystem=1,
            flags=0x11,
            key_id=128,
            timeout=10.0,
        )
        if conn_bad is not None:
            client.ssh_close(conn_bad)
        _ssh_key_record_error(
            ctx, scenario, "open_invalid_key_id", 4, err, key_id=128
        )
        conn_bad, err, _ = client.ssh_open(
            host,
            port,
            username,
            subsystem=1,
            flags=0x11,
            key_id=127,
            timeout=30.0,
        )
        if conn_bad is not None:
            client.ssh_close(conn_bad)
        _ssh_key_record_error(
            ctx,
            scenario,
            "open_unauthorized_key",
            129,
            err,
            key_id=127,
            fingerprint=fp127,
        )
        conn, err, _ = client.ssh_open(
            host,
            port,
            username,
            subsystem=1,
            flags=0x11,
            key_id=0,
            timeout=60.0,
        )
        if err != 0 or conn is None:
            raise UnapiError(
                f"SSH_OPEN with Key 0 failed: {err_name(err)} ({err})", error_code=err
            )
        state = client.ssh_state(conn)
        if state.get("state") != 3 or state.get("available") != 0:
            raise UnapiError(f"SSH_OPEN Key 0 unexpected state: {state}")
        client.ssh_close(conn)
        conn = None
        ctx.event(
            scenario,
            "open_key_selection_verified",
            key0_connected=True,
            unauthorized_key_error=129,
            missing_key_error=133,
            invalid_key_id_error=4,
        )

        # Deleting a key does not affect an already-authenticated session.
        if client.ssh_key_info(122, want_fingerprint=True)["fingerprint"] != fp0:
            raise UnapiError("Key 122 is not a Key 0 copy before delete test")
        conn, err, _ = client.ssh_open(
            host,
            port,
            username,
            subsystem=1,
            flags=0x11,
            key_id=122,
            timeout=60.0,
        )
        if err != 0 or conn is None:
            raise UnapiError(
                f"SSH_OPEN with copied Key 122 failed: {err_name(err)} ({err})",
                error_code=err,
            )
        state = client.ssh_state(conn)
        if state.get("state") != 3:
            raise UnapiError(f"SSH_OPEN copied Key 122 unexpected state: {state}")
        err = client.ssh_key_delete(122, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"delete active Key 122 failed: {err_name(err)} ({err})",
                error_code=err,
            )
        if _ssh_key_map_bit(client.ssh_key_map(), 122):
            raise UnapiError("delete active Key 122 did not clear map bit")
        state = client.ssh_state(conn)
        if state.get("state") != 3:
            raise UnapiError(f"authenticated session changed state after delete: {state}")
        client.ssh_close(conn)
        conn = None
        conn_bad, err, _ = client.ssh_open(
            host,
            port,
            username,
            subsystem=1,
            flags=0x11,
            key_id=122,
            timeout=20.0,
        )
        if conn_bad is not None:
            client.ssh_close(conn_bad)
        _ssh_key_record_error(
            ctx, scenario, "open_deleted_key_after_session", 133, err, key_id=122
        )
        ctx.event(
            scenario,
            "delete_active_session_unaffected",
            key_id=122,
            fingerprint=fp0,
        )

        # Delete behavior and incomplete state cancellation.
        err = client.ssh_key_delete(126, timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "delete_empty_key", 133, err, key_id=126)
        err, _ = client.regular(SSH_KEY_DELETE, bytes([128]), timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "delete_invalid_id_128", 4, err)
        err, _ = client.regular(SSH_KEY_DELETE, b"", timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "delete_short_payload", 4, err)
        err, _ = client.regular(SSH_KEY_DELETE, bytes([126, 0]), timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "delete_extra_payload", 4, err)

        err = client.ssh_key_delete(127, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"SSH_KEY_DELETE 127 failed: {err_name(err)} ({err})", error_code=err
            )
        if _ssh_key_map_bit(client.ssh_key_map(), 127):
            raise UnapiError("delete 127 did not clear map bit")
        if client.ssh_key_info(127, want_fingerprint=False).get("key_present"):
            raise UnapiError("delete 127 still reports present")
        err, _, _ = client.ssh_key_export_chunk(127, 0, 64, timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "export_deleted_key", 133, err, key_id=127)
        err = client.ssh_key_delete(127, timeout=10.0)
        _ssh_key_record_error(ctx, scenario, "delete_already_deleted", 133, err, key_id=127)

        # Failed delete of an absent ID must not cancel an active export.
        err, piece, last = client.ssh_key_export_chunk(120, 0, 64, timeout=10.0)
        if err != 0 or len(piece) != 64 or last != 0:
            raise UnapiError("failed to start export before failed-delete test")
        err = client.ssh_key_delete(126, timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "delete_absent_during_export", 133, err, key_id=126
        )
        collected = bytearray(piece)
        while not last:
            err, piece, last = client.ssh_key_export_chunk(120, 0, 64, timeout=10.0)
            if err != 0:
                raise UnapiError(
                    f"export continued after failed delete: {err_name(err)} ({err})",
                    error_code=err,
                )
            collected.extend(piece)
        if bytes(collected) != priv120:
            raise UnapiError("failed delete corrupted active export state")
        ctx.event(
            scenario,
            "failed_delete_preserved_export",
            key_id=120,
            absent_key_id=126,
        )

        err, piece, last = client.ssh_key_export_chunk(120, 0, 64, timeout=10.0)
        if err != 0 or len(piece) != 64 or last != 0:
            raise UnapiError("failed to start export before delete cancel test")
        err = client.ssh_key_delete(120, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"delete 120 during export failed: {err_name(err)} ({err})",
                error_code=err,
            )
        err, _, _ = client.ssh_key_export_chunk(120, 0, 64, timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "export_after_delete_cancel", 133, err, key_id=120
        )

        # Starting an import clears the existing key and owns that ID until the
        # final chunk. Other operations on that ID see it as empty; other IDs work.
        if client.ssh_key_info(121, want_fingerprint=True).get("fingerprint") != fp120:
            raise UnapiError("Key 121 is not the expected pre-import key")
        err = client.ssh_key_import_chunk(121, key0_priv[:64], False, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"start import 121 failed: {err_name(err)} ({err})", error_code=err
            )
        if _ssh_key_map_bit(client.ssh_key_map(), 121):
            raise UnapiError("active import left Key 121 map bit set")
        if client.ssh_key_info(121, want_fingerprint=False).get("key_present"):
            raise UnapiError("active import left Key 121 reported present")
        err, _ = client.regular(SSH_KEY_INFO, bytes([121, 1]), timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "info_active_import_fingerprint", 133, err, key_id=121
        )
        err = client.ssh_key_delete(121, timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "delete_active_import_absent", 133, err, key_id=121
        )
        err, _, _ = client.ssh_key_export_chunk(121, 0, 64, timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "export_active_import_absent", 133, err, key_id=121
        )
        err = client.ssh_key_gen(121, timeout=10.0)
        _ssh_key_record_error(
            ctx, scenario, "gen_active_import_busy", 135, err, key_id=121
        )
        if _ssh_key_map_bit(client.ssh_key_map(), 121):
            raise UnapiError("busy gen set map bit during active import")
        err = client.ssh_key_gen(126, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"gen other ID during active import failed: {err_name(err)} ({err})",
                error_code=err,
            )
        if not _ssh_key_map_bit(client.ssh_key_map(), 126):
            raise UnapiError("gen other ID during active import did not set bit")
        err = client.ssh_key_delete(126, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"delete other ID during active import failed: {err_name(err)} ({err})",
                error_code=err,
            )
        ctx.event(
            scenario,
            "import_owner_verified",
            key_id=121,
            delete_error=133,
            gen_error=135,
            other_key_id=126,
        )

        remaining = key0_priv[64:]
        offset = 0
        while offset < len(remaining):
            chunk = remaining[offset:offset + 64]
            offset += len(chunk)
            err = client.ssh_key_import_chunk(
                121, chunk, offset >= len(remaining), timeout=10.0
            )
            if err != 0:
                raise UnapiError(
                    f"continue import 121 failed: {err_name(err)} ({err})",
                    error_code=err,
                )
        if client.ssh_key_info(121, want_fingerprint=True)["fingerprint"] != fp0:
            raise UnapiError("import 121 after ownership test fingerprint mismatch")
        err = client.ssh_key_delete(121, timeout=10.0)
        if err != 0:
            raise UnapiError(
                f"final delete 121 failed: {err_name(err)} ({err})", error_code=err
            )
        ctx.event(
            scenario,
            "delete_cancel_states_verified",
            deleted_key_ids=[127, 120, 121],
        )

        final_map = client.ssh_key_map()
        if final_map != key_map_initial:
            raise UnapiError(
                f"key map after cleanup {final_map.hex()} != initial "
                f"{key_map_initial.hex()}"
            )
        row = ctx.sample(scenario, "keys_verified", {})
        _sftp_assert_all_closed(row, "ssh_keys/keys_verified")
        time.sleep(0.5)
        recovery = ctx.sample(scenario, "recovery", {})
        _sftp_assert_all_closed(recovery, "ssh_keys/recovery")
        if recovery["free_heap"] < baseline["free_heap"] - 8192:
            raise UnapiError(
                f"ssh_keys recovery free heap {recovery['free_heap']} below "
                f"baseline {baseline['free_heap']} - 8192"
            )
        if recovery["largest_block"] < baseline["largest_block"] - 24576:
            raise UnapiError(
                f"ssh_keys recovery largest block {recovery['largest_block']} below "
                f"baseline {baseline['largest_block']} - 24576"
            )
        ctx.event(
            scenario,
            "ssh_keys_recovery",
            baseline_free=baseline["free_heap"],
            baseline_largest=baseline["largest_block"],
            recovery_free=recovery["free_heap"],
            recovery_largest=recovery["largest_block"],
            delta_free=recovery["free_heap"] - baseline["free_heap"],
            delta_largest=recovery["largest_block"] - baseline["largest_block"],
            final_map_hex=final_map.hex(),
        )
    finally:
        if conn is not None:
            try:
                client.ssh_close(conn)
            except Exception:
                pass
        for key_id in temp_ids:
            try:
                client.ssh_key_delete(key_id, timeout=10.0)
            except Exception:
                pass


SCENARIOS = {
    "baseline": scenario_baseline,
    "https_google": scenario_https_google,
    "https_google_cycles": scenario_https_google_cycles,
    "https_google_two": scenario_https_google_two,
    "https_google_three": scenario_https_google_three,
    "https_google_four": scenario_https_google_four,
    "https_google_insecure": scenario_https_google_insecure,
    "https_google_insecure_four": scenario_https_google_insecure_four,
    "http_plain": scenario_http_plain,
    "telnet_htop": scenario_telnet_htop,
    "telnet_multi": scenario_telnet_multi,
    "ssh_htop": scenario_ssh_htop,
    "ssh_cycles": scenario_ssh_cycles,
    "ssh_burst": scenario_ssh_burst,
    "ssh_multi_two": scenario_ssh_multi_two,
    "ssh_multi_three": scenario_ssh_multi_three,
    "ssh_multi_four": scenario_ssh_multi_four,
    "exclusive_tls_ssh": scenario_exclusive_tls_ssh,
    "tls_pressure": scenario_tls_pressure,
    "mixed_ssh1_tls1_insecure": scenario_mixed_ssh1_tls1_insecure,
    "mixed_ssh1_tls1_validated": scenario_mixed_ssh1_tls1_validated,
    "mixed_tls1_insecure_ssh1": scenario_mixed_tls1_insecure_ssh1,
    "mixed_tls1_validated_ssh1": scenario_mixed_tls1_validated_ssh1,
    "mixed_ssh2_tls1_insecure": scenario_mixed_ssh2_tls1_insecure,
    "mixed_ssh2_tls1_validated": scenario_mixed_ssh2_tls1_validated,
    "mixed_ssh1_tls2_validated": scenario_mixed_ssh1_tls2_validated,
    "scp_send": scenario_scp_send,
    "scp_receive": scenario_scp_receive,
    "scp_multi_files": scenario_scp_multi_files,
    "scp_errors": scenario_scp_errors,
    "scp_cycles": scenario_scp_cycles,
    "sftp_receive_send": scenario_sftp_receive_send,
    "sftp_directory_navigation": scenario_sftp_directory_navigation,
    "sftp_above_home": scenario_sftp_above_home,
    "sftp_file_ops": scenario_sftp_file_ops,
    "sftp_dir_ops": scenario_sftp_dir_ops,
    "sftp_resume": scenario_sftp_resume,
    "sftp_errors": scenario_sftp_errors,
    "sftp_warmboot": scenario_sftp_warmboot,
    "sftp_cycles": scenario_sftp_cycles,
    "dns_q_new": scenario_dns_q_new,
    "radio_settings": scenario_radio_settings,
    "http_vendor_errors": scenario_http_vendor_errors,
    "http_vendor_filehunter": scenario_http_vendor_filehunter,
    "http_vendor_text_and_abort": scenario_http_vendor_text_and_abort,
    "http_vendor_compressed": scenario_http_vendor_compressed,
    "http_vendor_compressed_edges": scenario_http_vendor_compressed_edges,
    "http_vendor_https": scenario_http_vendor_https,
    "ssh_keys": scenario_ssh_keys,
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run ESP32 UNAPI telemetry scenarios")
    parser.add_argument("--config", default=None)
    parser.add_argument("--port", default=None)
    parser.add_argument("--scenario", action="append", default=None,
                        help="scenario name (repeatable); default from config")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()

    cfg = load_config(args.config)
    if args.list:
        print("Available scenarios:", ", ".join(SCENARIOS))
        print("Default scenarios:", ", ".join(cfg.get("default_scenarios", [])))
        return 0

    selected = args.scenario or cfg.get("default_scenarios", [])
    for s in selected:
        if s not in SCENARIOS:
            parser.error(f"unknown scenario {s!r}; choices: {', '.join(SCENARIOS)}")

    port = args.port or cfg["serial_port"]
    if args.results_dir:
        outdir = Path(args.results_dir)
    else:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        outdir = ROOT / "results" / stamp
    outdir.mkdir(parents=True, exist_ok=True)

    client = UnapiClient(port, int(cfg["baud"]))
    ctx = None
    overall_ok = True
    try:
        client.sync(timeout=15.0)
        meta = {
            "started": datetime.now(timezone.utc).isoformat(),
            "port": port,
            "baud": int(cfg["baud"]),
            "version": list(client.get_version()),
            "board": client.get_board(),
            "ssh_capab": client.ssh_get_capab(),
            "ssh_key_info": client.ssh_key_info(want_fingerprint=False),
            "ssh_key_map": client.ssh_key_map().hex(),
            "selected_scenarios": selected,
            "config_summary": {
                "serial_port": cfg.get("serial_port"),
                "flash_port": cfg.get("flash_port"),
                "timing": cfg.get("timing"),
                "safety": cfg.get("safety"),
                "ssh": {k: v for k, v in cfg.get("ssh", {}).items() if k != "password"},
                "telnet": {k: v for k, v in cfg.get("telnet", {}).items() if k != "password"},
                "https": cfg.get("https"),
                "http_plain": cfg.get("http_plain"),
            },
        }
        (outdir / "run_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        print(f"Results: {outdir}")
        print(f"Device: board={meta['board']} version={meta['version']} ssh_key={meta['ssh_key_info']}")
        ctx = Context(client, cfg, outdir)
        for scenario in selected:
            ctx.event(scenario, "scenario_start")
            print(f"[{datetime.now().strftime('%H:%M:%S')}] START {scenario}")
            t0 = time.monotonic()
            try:
                SCENARIOS[scenario](ctx)
                elapsed = time.monotonic() - t0
                ctx.event(scenario, "scenario_end", status="ok", elapsed_s=round(elapsed, 2))
                print(f"[{datetime.now().strftime('%H:%M:%S')}] DONE  {scenario} ({elapsed:.1f}s)")
            except Exception as exc:
                overall_ok = False
                elapsed = time.monotonic() - t0
                ctx.event(
                    scenario,
                    "scenario_end",
                    status="error",
                    elapsed_s=round(elapsed, 2),
                    error=str(exc),
                    traceback=traceback.format_exc(),
                )
                print(f"[{datetime.now().strftime('%H:%M:%S')}] FAIL  {scenario}: {exc}", file=sys.stderr)
                # Best-effort recovery/reset before the next scenario.
                try:
                    client.sync(timeout=5.0)
                except Exception:
                    pass
    except Exception as exc:
        overall_ok = False
        print(f"Fatal runner error: {exc}", file=sys.stderr)
        traceback.print_exc()
    finally:
        if ctx is not None:
            ctx.event("runner", "run_end", status="ok" if overall_ok else "error")
            ctx.close()
        client.close()
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
