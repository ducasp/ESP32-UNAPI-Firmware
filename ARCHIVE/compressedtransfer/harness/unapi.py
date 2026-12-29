"""Serial transport and UNAPI protocol helpers for ESP32 UNAPI firmware tests."""
from __future__ import annotations

import json
import socket
import struct
import sys
import time
from pathlib import Path

import serial

ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = ROOT / "config.json"

# Quick custom commands
CMD_RESET = ord("R")
CMD_WARMBOOT = ord("W")
CMD_QUERY = ord("?")
CMD_GETBOARD = ord("b")
CMD_DEVHEALTH = ord("w")
CMD_GET_VER = ord("V")

# TCP/IP UNAPI regular commands
DNS_Q = 6
UDP_OPEN = 8
UDP_CLOSE = 9
UDP_STATE = 10
UDP_SEND = 11
UDP_RCV = 12
TCP_OPEN = 13
TCP_CLOSE = 14
TCP_ABORT = 15
TCP_STATE = 16
TCP_SEND = 17
TCP_RCV = 18
HTTP_OPEN = 200
HTTP_RECEIVE = 201
HTTP_CLOSE = 202
HTTP_RECEIVE_COMPRESSED = 203
DNS_Q_NEW = 206
TCPIP_GET_CAPAB = 1
TCPIP_GET_CAPAB_HTTP_VENDOR = 0x80
HTTP_COMPRESS_CODEC_LZ4 = 1
HTTP_COMPRESS_BLOCK_LOG2 = 13
HTTP_COMPRESS_BLOCK_SIZE = 1 << HTTP_COMPRESS_BLOCK_LOG2
HTTP_COMPRESS_STREAM_VERSION = 1
HTTP_OPEN_FLAG_TLS_INSECURE = 0x01

# SSH UNAPI commands (already have the 0x80 bit set in the wire command byte)
SSH_GET_CAPAB = 129
SSH_OPEN = 130
SSH_CLOSE = 131
SSH_STATE = 132
SSH_SEND = 133
SSH_RCV = 134
SSH_TERM_TYPE = 135
SSH_WIN_SIZE = 136
SSH_ADD_KNOWN_HOST = 139
SSH_KEY_GEN = 140
SSH_KEY_EXPORT = 141
SSH_KEY_IMPORT = 142
SSH_KEY_INFO = 143
SSH_SCP_OPEN = 144
SSH_SCP_READ = 145
SSH_SCP_WRITE = 146
SSH_SCP_CLOSE = 147
SSH_SFTP_OPEN = 148
SSH_SFTP_READ = 149
SSH_SFTP_WRITE = 150
SSH_SFTP_CLOSE = 151
SSH_SFTP_SEEK = 152
SSH_SFTP_OPENDIR = 153
SSH_SFTP_READDIR = 154
SSH_SFTP_CLOSEDIR = 155
SSH_SFTP_MKDIR = 156
SSH_SFTP_RMDIR = 157
SSH_SFTP_REMOVE = 158
SSH_SFTP_RENAME = 159
SSH_KEY_MAP = 160
SSH_KEY_DELETE = 161

# Vendor commands
UDP_STATEX = 210
TELEMETRY = 211

UNAPI_ERRORS = {
    0: "OK",
    1: "NOT_IMP",
    2: "NO_NETWORK",
    3: "NO_DATA",
    4: "INV_PARAM",
    5: "QUERY_EXISTS",
    6: "INV_IP",
    7: "NO_DNS",
    8: "DNS",
    9: "NO_FREE_CONN",
    10: "CONN_EXISTS",
    11: "NO_CONN",
    12: "CONN_STATE",
    13: "BUFFER",
    14: "LARGE_DGRAM",
    15: "INV_OPER",
    127: "SSH_NO_RSS",
    128: "SSH_INV_KEY",
    129: "SSH_PWD",
    130: "SSH_PTY_REQ",
    131: "SSH_AUTH_TRY_OTHER",
    132: "SSH_UNKNOWN_HOST",
    133: "SSH_NO_KEY",
    134: "SSH_KEY_INV_DATA",
    135: "SSH_BUSY",
    136: "SSH_FILE_NOT_FOUND",
    137: "SSH_FILE_PERM",
    138: "SSH_FILE_IO",
}

RESET_REASONS = {
    0: "UNKNOWN",
    1: "POWERON",
    2: "EXT",
    3: "SW",
    4: "PANIC",
    5: "INT_WDT",
    6: "TASK_WDT",
    7: "WDT",
    8: "DEEPSLEEP",
    9: "BROWNOUT",
    10: "SDIO",
    11: "USB",
    12: "JTAG",
    13: "EFUSE",
    14: "PWR_GLITCH",
    15: "CPU_LOCKUP",
    16: "PVD",
    17: "VBAT",
}

TELEMETRY_STRUCT = struct.Struct("<BBBB10I8B2I")
TELEMETRY_LEN = 60

WIFI_STATUS = {
    0: "IDLE",
    1: "NO_SSID_AVAIL",
    2: "SCAN_COMPLETED",
    3: "CONNECTED",
    4: "CONNECT_FAILED",
    5: "CONNECTION_LOST",
    6: "DISCONNECTED",
}

CONN_STATES = {
    0: "CLOSED",
    1: "UDP",
    2: "TCP_ACTIVE",
    3: "TCP_PASSIVE",
    4: "TCP_TLS_ACTIVE",
    5: "SSH",
}


def load_config(path: str | Path | None = None) -> dict:
    p = Path(path) if path else DEFAULT_CONFIG_PATH
    with p.open("r", encoding="utf-8") as f:
        return json.load(f)


def ip_to_bytes(ip: str) -> bytes:
    return socket.inet_aton(ip)


def bytes_to_ip(b: bytes) -> str:
    return socket.inet_ntoa(bytes(b[:4]))


def err_name(code: int) -> str:
    return UNAPI_ERRORS.get(int(code), f"ERR_{code}")


def _lz4_write_length(out: bytearray, length: int) -> None:
    while length >= 255:
        out.append(255)
        length -= 255
    out.append(length)


def lz4_compress_block(src: bytes) -> bytes:
    """Encode one independent standard LZ4 block."""
    n = len(src)
    out = bytearray()
    if n == 0:
        return bytes(out)
    if n < 13:
        out.append(min(n, 15) << 4)
        if n >= 15:
            _lz4_write_length(out, n - 15)
        out.extend(src)
        return bytes(out)

    table: dict[bytes, int] = {}
    anchor = 0
    ip = 0
    limit = n - 12
    max_end = n - 5
    while ip < limit:
        key = src[ip:ip + 4]
        ref = table.get(key)
        table[key] = ip
        if ref is None or ip - ref > 65535 or src[ref:ref + 4] != key:
            ip += 1
            continue
        match_len = 4
        while ip + match_len < max_end and src[ref + match_len] == src[ip + match_len]:
            match_len += 1
        lit_len = ip - anchor
        extra_match = match_len - 4
        out.append((min(lit_len, 15) << 4) | min(extra_match, 15))
        if lit_len >= 15:
            _lz4_write_length(out, lit_len - 15)
        out.extend(src[anchor:ip])
        offset = ip - ref
        out.append(offset & 0xFF)
        out.append((offset >> 8) & 0xFF)
        if extra_match >= 15:
            _lz4_write_length(out, extra_match - 15)
        end = ip + match_len
        for j in range(ip + 1, end):
            if j >= limit:
                break
            table[src[j:j + 4]] = j
        ip = end
        anchor = ip
    lit_len = n - anchor
    out.append(min(lit_len, 15) << 4)
    if lit_len >= 15:
        _lz4_write_length(out, lit_len - 15)
    out.extend(src[anchor:])
    return bytes(out)


def lz4_decompress_block(src: bytes, raw_len: int) -> bytes:
    """Decode one independent standard LZ4 block and verify its raw length."""
    out = bytearray()
    pos = 0
    src_len = len(src)
    while pos < src_len:
        token = src[pos]
        pos += 1
        lit_len = token >> 4
        if lit_len == 15:
            while True:
                if pos >= src_len:
                    raise ValueError("truncated LZ4 literal length")
                extra = src[pos]
                pos += 1
                lit_len += extra
                if extra != 255:
                    break
        if pos + lit_len > src_len:
            raise ValueError("truncated LZ4 literals")
        out.extend(src[pos:pos + lit_len])
        pos += lit_len
        if pos >= src_len:
            break
        if pos + 2 > src_len:
            raise ValueError("truncated LZ4 offset")
        offset = src[pos] | (src[pos + 1] << 8)
        pos += 2
        if offset == 0 or offset > len(out):
            raise ValueError(f"invalid LZ4 offset {offset} at output {len(out)}")
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while True:
                if pos >= src_len:
                    raise ValueError("truncated LZ4 match length")
                extra = src[pos]
                pos += 1
                match_len += extra
                if extra != 255:
                    break
        if len(out) + match_len > raw_len:
            raise ValueError("LZ4 output exceeds declared block size")
        for _ in range(match_len):
            out.append(out[-offset])
    if len(out) != raw_len:
        raise ValueError(f"LZ4 output length {len(out)} != {raw_len}")
    return bytes(out)


def encode_compressed_stream(data: bytes, block_size: int = HTTP_COMPRESS_BLOCK_SIZE) -> bytes:
    if block_size != HTTP_COMPRESS_BLOCK_SIZE:
        raise ValueError("only the 8192-byte block size is supported")
    out = bytearray(b"LZ")
    out.extend((HTTP_COMPRESS_STREAM_VERSION, HTTP_COMPRESS_CODEC_LZ4, HTTP_COMPRESS_BLOCK_LOG2))
    for offset in range(0, len(data), HTTP_COMPRESS_BLOCK_SIZE):
        raw = data[offset:offset + HTTP_COMPRESS_BLOCK_SIZE]
        comp = lz4_compress_block(raw)
        if comp and len(comp) < len(raw):
            out.extend(struct.pack("<HH", len(raw), len(comp)))
            out.extend(comp)
        else:
            out.extend(struct.pack("<HH", len(raw), 0x8000 | len(raw)))
            out.extend(raw)
    out.extend(b"\x00\x00\x00\x00")
    return bytes(out)


def decode_compressed_stream(data: bytes) -> bytes:
    if len(data) < 9:
        raise ValueError("compressed HTTP stream too short")
    if data[0:2] != b"LZ":
        raise ValueError(f"bad compressed stream magic {data[0:2].hex()}")
    if data[2] != HTTP_COMPRESS_STREAM_VERSION:
        raise ValueError(f"unsupported stream version {data[2]}")
    if data[3] != HTTP_COMPRESS_CODEC_LZ4:
        raise ValueError(f"unsupported codec {data[3]}")
    if data[4] != HTTP_COMPRESS_BLOCK_LOG2:
        raise ValueError(f"unsupported block size log2 {data[4]}")
    block_size = 1 << data[4]
    pos = 5
    out = bytearray()
    ended = False
    while pos + 4 <= len(data):
        raw_len, flags = struct.unpack_from("<HH", data, pos)
        pos += 4
        if raw_len == 0:
            if flags != 0:
                raise ValueError("non-zero fields in end marker")
            if pos != len(data):
                raise ValueError("trailing bytes after compressed stream end marker")
            ended = True
            break
        stored_len = flags & 0x7FFF
        stored_raw = bool(flags & 0x8000)
        if raw_len > block_size:
            raise ValueError(f"block raw length {raw_len} exceeds {block_size}")
        if stored_len == 0 or pos + stored_len > len(data):
            raise ValueError("truncated compressed block")
        block = data[pos:pos + stored_len]
        pos += stored_len
        if stored_raw:
            if stored_len != raw_len:
                raise ValueError("stored block length mismatch")
            out.extend(block)
        else:
            out.extend(lz4_decompress_block(block, raw_len))
    if not ended:
        raise ValueError("compressed stream missing end marker")
    return bytes(out)


class UnapiError(RuntimeError):
    def __init__(self, message: str, error_code: int | None = None, data: bytes = b""):
        super().__init__(message)
        self.error_code = error_code
        self.data = data


class UnapiClient:
    def __init__(self, port: str, baud: int, timeout: float = 0.05):
        self.port = port
        self.baud = int(baud)
        # Configure control lines before opening so Windows does not assert
        # DTR/RTS and trigger the board's auto-reset circuit.
        self.ser = serial.Serial()
        self.ser.port = port
        self.ser.baudrate = self.baud
        self.ser.bytesize = serial.EIGHTBITS
        self.ser.parity = serial.PARITY_NONE
        self.ser.stopbits = serial.STOPBITS_ONE
        self.ser.timeout = timeout
        self.ser.write_timeout = 2.0
        self.ser.xonxoff = False
        self.ser.rtscts = False
        self.ser.dsrdtr = False
        self.ser.dtr = False
        self.ser.rts = False
        self.ser.open()
        self._raw_history = bytearray()

    def close(self) -> None:
        try:
            self.ser.close()
        except Exception:
            pass

    def __enter__(self) -> "UnapiClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # ---------- low-level serial helpers ----------

    def _record(self, data: bytes) -> None:
        if not data:
            return
        self._raw_history.extend(data)
        if len(self._raw_history) > 8192:
            del self._raw_history[:-8192]

    def last_rx_hex(self, limit: int = 256) -> str:
        return bytes(self._raw_history[-limit:]).hex(" ")

    def pending(self) -> int:
        return int(self.ser.in_waiting)

    def drain_input(self, quiet: float = 0.03, max_time: float = 0.5) -> bytes:
        out = bytearray()
        deadline = time.monotonic() + max_time
        last = time.monotonic()
        while time.monotonic() < deadline:
            n = self.ser.in_waiting
            if n:
                chunk = self.ser.read(n)
                if chunk:
                    out.extend(chunk)
                    self._record(chunk)
                    last = time.monotonic()
                    continue
            if time.monotonic() - last >= quiet:
                break
            time.sleep(0.005)
        return bytes(out)

    def read_exact(self, size: int, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        buf = bytearray()
        while len(buf) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"timeout waiting for {size} bytes, got {len(buf)} "
                    f"(last rx: {self.last_rx_hex()})"
                )
            chunk = self.ser.read(size - len(buf))
            if chunk:
                buf.extend(chunk)
                self._record(chunk)
        return bytes(buf)

    def read_until(self, needles: list[bytes], timeout: float, quiet: float | None = None) -> bytes:
        """Read until one of needles appears or timeout expires."""
        deadline = time.monotonic() + timeout
        buf = bytearray()
        last = time.monotonic()
        while time.monotonic() < deadline:
            n = self.ser.in_waiting
            if n:
                chunk = self.ser.read(n)
                if chunk:
                    buf.extend(chunk)
                    self._record(chunk)
                    last = time.monotonic()
                    low = bytes(buf)
                    for needle in needles:
                        if needle in low:
                            return bytes(buf)
                    continue
            if quiet is not None and (time.monotonic() - last) >= quiet:
                break
            time.sleep(0.005)
        return bytes(buf)

    # ---------- framing / control ----------

    def _write(self, data: bytes) -> None:
        self.ser.write(data)
        self.ser.flush()

    def ping(self, timeout: float = 2.0) -> bool:
        self.drain_input()
        for _ in range(4):
            self._write(bytes([CMD_QUERY]))
            got = self.read_until([b"OK"], timeout=min(timeout, 1.0))
            if b"OK" in got:
                return True
            time.sleep(0.1)
        return False

    def sync(self, timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.ping(timeout=1.5):
                return
            time.sleep(0.2)
        raise TimeoutError(f"could not sync with device on {self.port} (rx: {self.last_rx_hex()})")

    def wait_for_ready_banner(self, timeout: float = 30.0) -> bytes:
        return self.read_until([b"Ready"], timeout=timeout)

    def reset_and_wait(self, timeout: float = 30.0) -> bytes:
        self.drain_input()
        self._write(bytes([CMD_RESET]))
        # Consume optional R0, then boot banner until Ready.
        deadline = time.monotonic() + timeout
        buf = bytearray()
        saw_r0 = False
        started = time.monotonic()
        while time.monotonic() < deadline:
            n = self.ser.in_waiting
            if n:
                chunk = self.ser.read(n)
                if chunk:
                    buf.extend(chunk)
                    self._record(chunk)
                    if not saw_r0 and b"R0" in buf:
                        saw_r0 = True
                        # Only accept Ready that arrives after reset output.
                    if b"Ready" in buf:
                        # Guard against Ready appearing before the reset took effect.
                        if time.monotonic() - started > 0.3 or saw_r0:
                            break
            time.sleep(0.01)
        if b"Ready" not in buf:
            raise TimeoutError(
                f"device did not print Ready after reset (rx: {bytes(buf[-256:]).hex(' ')})"
            )
        # Stop the periodic Ready loop and make sure command parser responds.
        if not self.ping(timeout=2.0):
            raise TimeoutError("device did not answer query after reset")
        return bytes(buf)

    def warm_boot_and_wait(self, timeout: float = 30.0) -> bytes:
        self.drain_input()
        self._write(bytes([CMD_WARMBOOT]))
        banner = self.read_until([b"Ready"], timeout=timeout)
        if b"Ready" not in banner:
            raise TimeoutError(
                f"device did not print Ready after warm boot "
                f"(rx: {banner[-256:].hex(' ')})"
            )
        if not self.ping(timeout=2.0):
            raise TimeoutError("device did not answer query after warm boot")
        return bytes(banner)

    def wait_for_wifi(self, timeout: float = 30.0, poll: float = 0.5) -> dict:
        deadline = time.monotonic() + timeout
        last_state = None
        while time.monotonic() < deadline:
            err, data = self.regular(3, b"", timeout=2.0)  # TCPIP_NET_STATE
            if err == 0 and len(data) >= 1:
                last_state = data[0]
                if data[0] == 2:  # connection open
                    err_ip, ipdata = self.regular(2, b"\x01", timeout=2.0)  # local IP
                    ip = bytes_to_ip(ipdata[:4]) if err_ip == 0 and len(ipdata) >= 4 else None
                    if ip and ip != "0.0.0.0":
                        return {"state": 2, "ip": ip}
            time.sleep(poll)
        raise TimeoutError(f"Wi-Fi did not become connected (last net state: {last_state})")

    def regular(self, cmd: int, data: bytes = b"", timeout: float = 5.0) -> tuple[int, bytes]:
        if len(data) > 2147:
            raise ValueError("command payload exceeds firmware limit")
        frame = bytes([cmd]) + struct.pack(">H", len(data)) + data
        self._write(frame)
        return self._read_framed(cmd, timeout)

    def _read_framed(self, cmd: int, timeout: float) -> tuple[int, bytes]:
        deadline = time.monotonic() + timeout
        target = bytes([cmd])
        # Scan for the response command byte, tolerating stray text if any.
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"timeout waiting for response cmd 0x{cmd:02X} (last rx: {self.last_rx_hex()})"
                )
            b = self.ser.read(1)
            if not b:
                continue
            self._record(b)
            if b == target:
                break
        hdr = self.read_exact(3, timeout=max(0.1, deadline - time.monotonic()))
        err = hdr[0]
        size = (hdr[1] << 8) | hdr[2]
        if size > 4096:
            raise UnapiError(
                f"invalid response size {size} for cmd 0x{cmd:02X}",
                error_code=err,
                data=hdr,
            )
        payload = self.read_exact(size, timeout=max(0.2, deadline - time.monotonic())) if size else b""
        return err, payload

    def regular_ok(self, cmd: int, data: bytes = b"", timeout: float = 5.0) -> bytes:
        err, payload = self.regular(cmd, data, timeout=timeout)
        if err != 0:
            raise UnapiError(
                f"cmd 0x{cmd:02X} failed: {err_name(err)} ({err})", error_code=err, data=payload
            )
        return payload

    def quick_framed(self, cmd: int, timeout: float = 2.0) -> tuple[int, bytes]:
        self._write(bytes([cmd]))
        return self._read_framed(cmd, timeout)

    def get_version(self, timeout: float = 2.0) -> tuple[int, int]:
        self._write(bytes([CMD_GET_VER]))
        raw = self.read_exact(3, timeout=timeout)
        if raw[0] != CMD_GET_VER:
            raise UnapiError(f"unexpected GET_VER response {raw.hex(' ')}")
        return raw[1], raw[2]

    def get_board(self) -> str:
        err, data = self.quick_framed(CMD_GETBOARD)
        if err != 0:
            raise UnapiError(f"GETBOARD failed: {err_name(err)}", error_code=err)
        return data.split(b"\0", 1)[0].decode("ascii", "replace")

    def devhealth_raw(self, timeout: float = 2.0) -> str:
        self.drain_input()
        self._write(bytes([CMD_DEVHEALTH]))
        # deviceHealth prints lines; wait for quiet period.
        buf = bytearray()
        deadline = time.monotonic() + timeout
        last = time.monotonic()
        while time.monotonic() < deadline:
            n = self.ser.in_waiting
            if n:
                chunk = self.ser.read(n)
                buf.extend(chunk)
                self._record(chunk)
                last = time.monotonic()
            elif time.monotonic() - last > 0.15:
                break
            time.sleep(0.01)
        return bytes(buf).decode("utf-8", "replace")

    # ---------- DNS / TCP / UDP / HTTP ----------

    def dns_query(self, host: str, timeout: float = 20.0) -> str:
        payload = b"\x00" + host.encode("ascii") + b"\x00"
        err, data = self.regular(DNS_Q_NEW, payload, timeout=timeout)
        if err != 0:
            raise UnapiError(f"DNS query for {host} failed: {err_name(err)}", error_code=err)
        if len(data) < 4:
            raise UnapiError(f"DNS response too short: {data.hex(' ')}")
        return bytes_to_ip(data[:4])

    def tcp_open(
        self,
        ip: str,
        remote_port: int,
        *,
        local_port: int = 0xFFFF,
        flags: int = 0,
        hostname: str | None = None,
        timeout: float = 30.0,
    ) -> int:
        payload = (
            ip_to_bytes(ip)
            + struct.pack("<HH", int(remote_port), int(local_port))
            + b"\x00\x00"  # user timeout suggestion, ignored by firmware
            + bytes([flags])
        )
        if flags & 0x04:
            if hostname:
                payload += hostname.encode("ascii") + b"\x00"
            else:
                payload += b"\x00"
        err, data = self.regular(TCP_OPEN, payload, timeout=timeout)
        if err != 0:
            reason = data.hex(" ") if data else ""
            raise UnapiError(
                f"TCP_OPEN {ip}:{remote_port} flags=0x{flags:02X} failed: "
                f"{err_name(err)} ({err}) {reason}".strip(),
                error_code=err,
                data=data,
            )
        if not data:
            raise UnapiError("TCP_OPEN returned OK without connection number")
        return data[0]

    def tcp_close(self, conn: int, timeout: float = 5.0) -> None:
        self.regular_ok(TCP_CLOSE, bytes([conn]), timeout=timeout)

    def tcp_abort(self, conn: int, timeout: float = 5.0) -> None:
        self.regular_ok(TCP_ABORT, bytes([conn]), timeout=timeout)

    def tcp_send(self, conn: int, data: bytes, timeout: float = 10.0) -> None:
        if len(data) > 2048:
            raise ValueError("tcp_send chunk too large; use <=2048 bytes")
        payload = bytes([conn, 0]) + data
        self.regular_ok(TCP_SEND, payload, timeout=timeout)

    def tcp_rcv(self, conn: int, max_size: int = 2048, timeout: float = 10.0) -> bytes:
        max_size = max(0, min(int(max_size), 2048))
        payload = bytes([conn]) + struct.pack("<H", max_size)
        err, data = self.regular(TCP_RCV, payload, timeout=timeout)
        if err != 0:
            raise UnapiError(f"TCP_RCV conn {conn} failed: {err_name(err)}", error_code=err, data=data)
        if len(data) <= 2:
            return b""
        return data[2:]  # skip 2-byte urgent-bytes field

    def tcp_state(self, conn: int, timeout: float = 5.0) -> dict:
        data = self.regular_ok(TCP_STATE, bytes([conn]), timeout=timeout)
        if len(data) < 16:
            return {"raw": data.hex(" ")}
        return {
            "tls": data[0],
            "lwip_state": data[1],
            "rx_available": struct.unpack_from("<H", data, 2)[0],
            "tx_space": struct.unpack_from("<H", data, 6)[0],
            "remote_ip": bytes_to_ip(data[8:12]),
            "remote_port": struct.unpack_from("<H", data, 12)[0],
            "local_port": struct.unpack_from("<H", data, 14)[0],
        }

    def udp_open(self, local_port: int, transient: int = 0, timeout: float = 5.0) -> int:
        data = self.regular_ok(UDP_OPEN, struct.pack("<HB", int(local_port), int(transient)), timeout=timeout)
        return data[0]

    def udp_close(self, conn: int, timeout: float = 5.0) -> None:
        self.regular_ok(UDP_CLOSE, bytes([conn]), timeout=timeout)

    def http_open(self, url: str, timeout: float = 20.0) -> None:
        self.regular_ok(HTTP_OPEN, url.encode("ascii"), timeout=timeout)

    def http_open_ex(self, url: str, tls_insecure: bool = False,
                     timeout: float = 20.0) -> None:
        payload = url.encode("ascii")
        if tls_insecure:
            payload += b"\x00" + bytes([HTTP_OPEN_FLAG_TLS_INSECURE])
        self.regular_ok(HTTP_OPEN, payload, timeout=timeout)

    def http_get_vendor_capab(self, timeout: float = 3.0) -> dict | None:
        err, data = self.regular(TCPIP_GET_CAPAB, bytes([TCPIP_GET_CAPAB_HTTP_VENDOR]),
                                 timeout=timeout)
        if err == 4:
            return None
        if err != 0:
            raise UnapiError(f"HTTP vendor capability query failed: {err_name(err)} ({err})",
                             error_code=err, data=data)
        if len(data) < 8:
            raise UnapiError(f"HTTP vendor capability query returned {len(data)} bytes",
                             data=data)
        return {
            "version": data[0],
            "flags": data[1],
            "compressed_receive": bool(data[1] & 0x01),
            "https": bool(data[1] & 0x02),
            "stored_blocks": bool(data[1] & 0x04),
            "codecs": data[2],
            "lz4": bool(data[2] & 0x01),
            "block_log2": data[3],
            "max_payload": data[4] | (data[5] << 8),
            "stream_version": data[6],
            "reserved": data[7],
        }

    def http_receive_raw(self, read_text: bool = False, timeout: float = 10.0) -> tuple[int, bytes]:
        return self.regular(HTTP_RECEIVE, bytes([1 if read_text else 0]), timeout=timeout)

    def http_receive_compressed_raw(self, codec: int = HTTP_COMPRESS_CODEC_LZ4,
                                    timeout: float = 10.0) -> tuple[int, bytes]:
        return self.regular(HTTP_RECEIVE_COMPRESSED, bytes([codec]), timeout=timeout)

    def http_receive(self, read_text: bool = False, timeout: float = 10.0) -> bytes:
        err, data = self.http_receive_raw(read_text=read_text, timeout=timeout)
        if err == 3:  # NO_DATA / end of transfer
            return b""
        if err != 0:
            raise UnapiError(f"HTTP_RECEIVE failed: {err_name(err)}", error_code=err, data=data)
        return data

    def http_close_raw(self, timeout: float = 5.0) -> tuple[int, bytes]:
        return self.regular(HTTP_CLOSE, b"", timeout=timeout)

    def http_close(self, timeout: float = 5.0) -> None:
        self.regular_ok(HTTP_CLOSE, b"", timeout=timeout)

    # ---------- SSH ----------

    def ssh_get_capab(self, timeout: float = 3.0) -> dict:
        data = self.regular_ok(SSH_GET_CAPAB, b"\x01", timeout=timeout)
        if len(data) < 6:
            return {"raw": data.hex(" ")}
        flags = data[0] | (data[1] << 8)
        return {
            "flags": flags,
            "max_conns": data[2],
            "free_conns": data[3],
            "max_data": data[4] | (data[5] << 8),
        }

    def ssh_set_term_type(self, term_type: int = 2, timeout: float = 3.0) -> None:
        self.regular_ok(SSH_TERM_TYPE, bytes([1, term_type]), timeout=timeout)

    def ssh_get_term_type(self, timeout: float = 3.0) -> int:
        data = self.regular_ok(SSH_TERM_TYPE, b"\x00", timeout=timeout)
        return data[0]

    def ssh_set_win_size(self, rows: int, cols: int, timeout: float = 3.0) -> None:
        self.regular_ok(SSH_WIN_SIZE, bytes([1, rows, cols]), timeout=timeout)

    def ssh_get_win_size(self, timeout: float = 3.0) -> tuple[int, int]:
        data = self.regular_ok(SSH_WIN_SIZE, b"\x00", timeout=timeout)
        return data[0], data[1]

    def ssh_open(
        self,
        ip: str,
        port: int,
        username: str,
        *,
        password: str | None = None,
        subsystem: int = 0,
        flags: int = 0,
        key_id: int = 0,
        timeout: float = 60.0,
    ) -> tuple[int | None, int, bytes]:
        """Returns (conn_or_None, err, data). err 132 leaves a pending host-key conn."""
        if not 0 <= int(key_id) <= 255:
            raise ValueError("key_id must fit in one byte")
        payload = (
            bytes([int(key_id)])
            + ip_to_bytes(ip)
            + struct.pack("<H", int(port))
            + bytes([subsystem, flags])
            + username.encode("utf-8")
            + b"\x00"
        )
        if password is not None:
            payload += password.encode("utf-8") + b"\x00"
        err, data = self.regular(SSH_OPEN, payload, timeout=timeout)
        if err == 0:
            if not data:
                raise UnapiError("SSH_OPEN returned OK without connection number")
            return data[0], err, data
        if err == 132 and data:
            return data[0], err, data
        return None, err, data

    def ssh_close(self, conn: int, timeout: float = 10.0) -> None:
        self.regular_ok(SSH_CLOSE, bytes([conn]), timeout=timeout)

    def ssh_state(self, conn: int, timeout: float = 5.0) -> dict:
        data = self.regular_ok(SSH_STATE, bytes([conn]), timeout=timeout)
        if len(data) < 3:
            return {"raw": data.hex(" ")}
        return {"state": data[0], "available": struct.unpack_from("<H", data, 1)[0]}

    def ssh_send(self, conn: int, data: bytes, timeout: float = 10.0) -> None:
        if len(data) > 1024:
            raise ValueError("ssh_send chunk too large; use <=1024 bytes")
        self.regular_ok(SSH_SEND, bytes([conn]) + data, timeout=timeout)

    def ssh_rcv(self, conn: int, max_size: int = 2048, timeout: float = 10.0) -> bytes:
        max_size = max(0, min(int(max_size), 2048))
        payload = bytes([conn]) + struct.pack("<H", max_size)
        err, data = self.regular(SSH_RCV, payload, timeout=timeout)
        if err == 3:  # NO_DATA
            return b""
        if err != 0:
            raise UnapiError(f"SSH_RCV conn {conn} failed: {err_name(err)}", error_code=err, data=data)
        return data

    def ssh_add_known_host(self, conn: int, timeout: float = 30.0) -> None:
        self.regular_ok(SSH_ADD_KNOWN_HOST, bytes([conn]), timeout=timeout)

    def ssh_key_info(
        self, key_id: int = 0, want_fingerprint: bool = False, timeout: float = 5.0
    ) -> dict:
        if not 0 <= int(key_id) <= 255:
            raise ValueError("key_id must fit in one byte")
        payload = bytes([int(key_id), 1 if want_fingerprint else 0])
        err, data = self.regular(SSH_KEY_INFO, payload, timeout=timeout)
        if err != 0:
            raise UnapiError(
                f"SSH_KEY_INFO key {key_id} failed: {err_name(err)} ({err})",
                error_code=err,
                data=data,
            )
        if not data:
            return {"key_id": key_id, "key_present": False, "flags": 0}
        out = {
            "key_id": key_id,
            "key_present": bool(data[0] & 0x01),
            "flags": data[0],
        }
        if want_fingerprint and len(data) > 1:
            out["fingerprint"] = data[1:].split(b"\x00", 1)[0].decode(
                "ascii", "replace"
            )
        return out

    def ssh_key_gen(self, key_id: int, timeout: float = 20.0) -> int:
        if not 0 <= int(key_id) <= 255:
            raise ValueError("key_id must fit in one byte")
        err, _ = self.regular(SSH_KEY_GEN, bytes([int(key_id)]), timeout=timeout)
        return err

    def ssh_key_export_chunk(
        self,
        key_id: int,
        what: int = 0,
        max_size: int = 2045,
        timeout: float = 15.0,
    ) -> tuple[int, bytes, int]:
        """Returns (err, data, last_block)."""
        if not (0 <= int(key_id) <= 255 and 0 <= int(what) <= 255):
            raise ValueError("key_id and what must fit in one byte")
        payload = bytes([int(key_id), int(what)]) + struct.pack(
            "<H", max(0, min(int(max_size), 65535))
        )
        err, resp = self.regular(SSH_KEY_EXPORT, payload, timeout=timeout)
        if err != 0:
            return err, b"", 0
        if len(resp) < 3:
            raise UnapiError(
                f"SSH_KEY_EXPORT returned short response ({len(resp)} bytes)",
                data=resp,
            )
        written = struct.unpack_from("<H", resp, 0)[0]
        if len(resp) != 3 + written:
            raise UnapiError(
                f"SSH_KEY_EXPORT response size {len(resp)} != 3 + {written}",
                data=resp,
            )
        return 0, resp[3:], resp[2] & 0x01

    def ssh_key_export(
        self,
        key_id: int,
        what: int = 0,
        chunk_size: int = 2045,
        timeout: float = 15.0,
    ) -> bytes:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        chunk_size = min(int(chunk_size), 2045)
        out = bytearray()
        chunks = 0
        while True:
            err, piece, last = self.ssh_key_export_chunk(
                key_id, what, chunk_size, timeout=timeout
            )
            if err != 0:
                raise UnapiError(
                    f"SSH_KEY_EXPORT key {key_id} what {what} failed: "
                    f"{err_name(err)} ({err})",
                    error_code=err,
                )
            out.extend(piece)
            chunks += 1
            if last:
                break
            if chunks > 10000:
                raise UnapiError("SSH_KEY_EXPORT did not terminate")
        return bytes(out)

    def ssh_key_import_chunk(
        self,
        key_id: int,
        data: bytes,
        last: bool,
        timeout: float = 15.0,
    ) -> int:
        if not 0 <= int(key_id) <= 255:
            raise ValueError("key_id must fit in one byte")
        if len(data) > 2048:
            raise ValueError("SSH_KEY_IMPORT chunk must be <= 2048 bytes")
        payload = (
            bytes([int(key_id), 1 if last else 0])
            + struct.pack("<H", len(data))
            + data
        )
        err, _ = self.regular(SSH_KEY_IMPORT, payload, timeout=timeout)
        return err

    def ssh_key_import(
        self,
        key_id: int,
        data: bytes,
        chunk_size: int = 2048,
        timeout: float = 15.0,
    ) -> int:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        chunk_size = min(int(chunk_size), 2048)
        if not data:
            return self.ssh_key_import_chunk(key_id, b"", True, timeout=timeout)
        offset = 0
        while offset < len(data):
            piece = data[offset : offset + chunk_size]
            offset += len(piece)
            err = self.ssh_key_import_chunk(
                key_id, piece, offset >= len(data), timeout=timeout
            )
            if err != 0:
                return err
        return 0

    def ssh_key_map(self, timeout: float = 5.0) -> bytes:
        err, data = self.regular(SSH_KEY_MAP, b"", timeout=timeout)
        if err != 0:
            raise UnapiError(
                f"SSH_KEY_MAP failed: {err_name(err)} ({err})",
                error_code=err,
                data=data,
            )
        if len(data) != 16:
            raise UnapiError(
                f"SSH_KEY_MAP returned {len(data)} bytes, expected 16",
                data=data,
            )
        return bytes(data)

    def ssh_key_delete(self, key_id: int, timeout: float = 15.0) -> int:
        if not 0 <= int(key_id) <= 255:
            raise ValueError("key_id must fit in one byte")
        err, _ = self.regular(SSH_KEY_DELETE, bytes([int(key_id)]), timeout=timeout)
        return err

    # ---------- SSH SCP ----------

    def ssh_scp_open(
        self,
        conn: int,
        path: str,
        *,
        receive: bool = False,
        size: int = 0,
        mode: int = 0,
        timeout: float = 20.0,
    ) -> tuple[int, dict]:
        """Open an SCP file. Returns (err, info) where info has size/mode on success."""
        payload = (
            bytes([conn, 1 if receive else 0])
            + struct.pack("<QH", int(size), int(mode))
            + path.encode("utf-8")
            + b"\x00"
        )
        err, data = self.regular(SSH_SCP_OPEN, payload, timeout=timeout)
        info: dict = {}
        if err == 0:
            if len(data) != 10:
                raise UnapiError(
                    f"SSH_SCP_OPEN returned OK with {len(data)} response bytes, expected 10",
                    error_code=err,
                    data=data,
                )
            file_size, file_mode = struct.unpack("<QH", data)
            info = {"size": file_size, "mode": file_mode}
        return err, info

    def ssh_scp_read(
        self, conn: int, max_size: int = 2048, timeout: float = 10.0
    ) -> tuple[int, bytes]:
        """Read from the open receive file. Returns (err, data). err 3 is NO_DATA."""
        max_size = max(0, min(int(max_size), 2048))
        err, data = self.regular(
            SSH_SCP_READ, bytes([conn]) + struct.pack("<H", max_size), timeout=timeout
        )
        return err, data

    def ssh_scp_write(self, conn: int, data: bytes, timeout: float = 10.0) -> tuple[int, int]:
        """Write to the open send file. Returns (err, bytes_written)."""
        if len(data) > 2147:
            raise ValueError("ssh_scp_write payload exceeds firmware limit")
        err, resp = self.regular(SSH_SCP_WRITE, bytes([conn]) + data, timeout=timeout)
        written = 0
        if err == 0:
            if len(resp) != 2:
                raise UnapiError(
                    f"SSH_SCP_WRITE returned OK with {len(resp)} response bytes, expected 2",
                    error_code=err,
                    data=resp,
                )
            written = struct.unpack("<H", resp)[0]
        return err, written

    def ssh_scp_close(self, conn: int, timeout: float = 15.0) -> int:
        err, _ = self.regular(SSH_SCP_CLOSE, bytes([conn]), timeout=timeout)
        return err

    # ---------- SSH SFTP ----------

    def ssh_sftp_open(
        self,
        conn: int,
        path: str,
        *,
        receive: bool = False,
        preserve: bool = False,
        size: int = 0,
        mode: int = 0,
        timeout: float = 20.0,
    ) -> tuple[int, int, dict]:
        """Open an SFTP file. Returns (err, handle, info)."""
        flags = (1 if receive else 0) | (2 if preserve else 0)
        payload = (
            bytes([conn, flags])
            + struct.pack("<QH", int(size), int(mode))
            + path.encode("utf-8")
            + b"\x00"
        )
        err, data = self.regular(SSH_SFTP_OPEN, payload, timeout=timeout)
        info: dict = {}
        handle = 0
        if err == 0:
            if len(data) != 11:
                raise UnapiError(
                    f"SSH_SFTP_OPEN returned OK with {len(data)} response bytes, expected 11",
                    error_code=err,
                    data=data,
                )
            handle = data[0]
            fsize, fmode = struct.unpack_from("<QH", data, 1)
            info = {"size": fsize, "mode": fmode}
        return err, handle, info

    def ssh_sftp_read(
        self, conn: int, handle: int, max_size: int = 2048, timeout: float = 10.0
    ) -> tuple[int, bytes]:
        max_size = max(0, min(int(max_size), 2048))
        payload = bytes([conn, handle]) + struct.pack("<H", max_size)
        return self.regular(SSH_SFTP_READ, payload, timeout=timeout)

    def ssh_sftp_write(
        self, conn: int, handle: int, data: bytes, timeout: float = 10.0
    ) -> tuple[int, int]:
        if len(data) > 2048:
            raise ValueError("ssh_sftp_write chunk too large; use <=2048 bytes")
        err, resp = self.regular(SSH_SFTP_WRITE, bytes([conn, handle]) + data, timeout=timeout)
        written = 0
        if err == 0:
            if len(resp) != 2:
                raise UnapiError(
                    f"SSH_SFTP_WRITE returned OK with {len(resp)} response bytes, expected 2",
                    error_code=err,
                    data=resp,
                )
            written = struct.unpack("<H", resp)[0]
        return err, written

    def ssh_sftp_close(self, conn: int, handle: int, timeout: float = 15.0) -> int:
        err, _ = self.regular(SSH_SFTP_CLOSE, bytes([conn, handle]), timeout=timeout)
        return err

    def ssh_sftp_seek(
        self, conn: int, handle: int, offset: int, timeout: float = 10.0
    ) -> int:
        payload = bytes([conn, handle]) + struct.pack("<Q", int(offset))
        err, _ = self.regular(SSH_SFTP_SEEK, payload, timeout=timeout)
        return err

    def ssh_sftp_opendir(
        self, conn: int, path: str, timeout: float = 20.0
    ) -> tuple[int, int]:
        payload = bytes([conn]) + path.encode("utf-8") + b"\x00"
        err, data = self.regular(SSH_SFTP_OPENDIR, payload, timeout=timeout)
        handle = 0
        if err == 0:
            if len(data) != 1:
                raise UnapiError(
                    f"SSH_SFTP_OPENDIR returned OK with {len(data)} response bytes, expected 1",
                    error_code=err,
                    data=data,
                )
            handle = data[0]
        return err, handle

    def ssh_sftp_readdir(
        self, conn: int, handle: int, max_size: int = 2048, timeout: float = 10.0
    ) -> tuple[int, bytes, int]:
        """Returns (err, entry_data, required_size_for_ERR_BUFFER)."""
        max_size = max(0, min(int(max_size), 2048))
        payload = bytes([conn, handle]) + struct.pack("<H", max_size)
        err, data = self.regular(SSH_SFTP_READDIR, payload, timeout=timeout)
        required = 0
        if err == 13 and len(data) >= 2:
            required = struct.unpack_from("<H", data, 0)[0]
            data = b""
        return err, data, required

    def ssh_sftp_closedir(self, conn: int, handle: int, timeout: float = 15.0) -> int:
        err, _ = self.regular(SSH_SFTP_CLOSEDIR, bytes([conn, handle]), timeout=timeout)
        return err

    def ssh_sftp_mkdir(
        self, conn: int, path: str, mode: int = 0, timeout: float = 20.0
    ) -> int:
        payload = (
            bytes([conn])
            + struct.pack("<H", int(mode))
            + path.encode("utf-8")
            + b"\x00"
        )
        err, _ = self.regular(SSH_SFTP_MKDIR, payload, timeout=timeout)
        return err

    def ssh_sftp_rmdir(self, conn: int, path: str, timeout: float = 20.0) -> int:
        payload = bytes([conn]) + path.encode("utf-8") + b"\x00"
        err, _ = self.regular(SSH_SFTP_RMDIR, payload, timeout=timeout)
        return err

    def ssh_sftp_remove(self, conn: int, path: str, timeout: float = 20.0) -> int:
        payload = bytes([conn]) + path.encode("utf-8") + b"\x00"
        err, _ = self.regular(SSH_SFTP_REMOVE, payload, timeout=timeout)
        return err

    def ssh_sftp_rename(
        self, conn: int, old_path: str, new_path: str, timeout: float = 20.0
    ) -> int:
        payload = (
            bytes([conn])
            + old_path.encode("utf-8")
            + b"\x00"
            + new_path.encode("utf-8")
            + b"\x00"
        )
        err, _ = self.regular(SSH_SFTP_RENAME, payload, timeout=timeout)
        return err

    # ---------- telemetry ----------

    def telemetry(self, timeout: float = 3.0) -> dict:
        err, data = self.regular(TELEMETRY, b"", timeout=timeout)
        if err != 0:
            raise UnapiError(f"TELEMETRY failed: {err_name(err)}", error_code=err, data=data)
        if len(data) != TELEMETRY_LEN:
            raise UnapiError(f"TELEMETRY payload size {len(data)}, expected {TELEMETRY_LEN}")
        return parse_telemetry(data)


def parse_telemetry(raw: bytes) -> dict:
    values = TELEMETRY_STRUCT.unpack(raw)
    schema, flags, wifi_status, reset_reason = values[0:4]
    (
        uptime_ms,
        free_heap,
        largest_block,
        min_free_heap,
        allocated_bytes,
        allocated_blocks,
        free_blocks,
        total_blocks,
        ca_cache_size,
        loop_stack_hwm,
    ) = values[4:14]
    state_bytes = values[14:18]
    slot_bytes = values[18:22]
    free_dma, largest_dma = values[22:24]

    def decode_slot(flags_byte: int) -> list[str]:
        names = [
            (0x01, "open"),
            (0x02, "client"),
            (0x04, "server"),
            (0x08, "ssh_session"),
            (0x10, "ssh_channel"),
            (0x20, "ssh_pending_approval"),
            (0x40, "ssh_pending_hash"),
            (0x80, "transient"),
        ]
        return [name for bit, name in names if flags_byte & bit]

    scatter = (1.0 - (largest_block / free_heap)) if free_heap else 0.0
    return {
        "schema": schema,
        "flags": flags,
        "flag_ca_cached": bool(flags & 0x01),
        "flag_ca_bundle": bool(flags & 0x02),
        "flag_http_connected": bool(flags & 0x04),
        "flag_http_transfer": bool(flags & 0x08),
        "flag_wifi_on": bool(flags & 0x10),
        "flag_sntp_ok": bool(flags & 0x20),
        "wifi_status": wifi_status,
        "wifi_status_name": WIFI_STATUS.get(wifi_status, f"UNKNOWN_{wifi_status}"),
        "reset_reason": reset_reason,
        "reset_reason_name": RESET_REASONS.get(reset_reason, f"UNKNOWN_{reset_reason}"),
        "uptime_ms": uptime_ms,
        "free_heap": free_heap,
        "largest_block": largest_block,
        "min_free_heap": min_free_heap,
        "allocated_bytes": allocated_bytes,
        "allocated_blocks": allocated_blocks,
        "free_blocks": free_blocks,
        "total_blocks": total_blocks,
        "ca_cache_size": ca_cache_size,
        "loop_stack_hwm": loop_stack_hwm,
        "conn_state": list(state_bytes),
        "conn_state_names": [CONN_STATES.get(x, f"UNKNOWN_{x}") for x in state_bytes],
        "slot_flags": list(slot_bytes),
        "slot_flag_names": [decode_slot(x) for x in slot_bytes],
        "free_dma": free_dma,
        "largest_dma": largest_dma,
        "scatter": scatter,
        "gate_margin": free_heap - 48 * 1024,
        "tls_headroom": largest_block - 36 * 1024,
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Query ESP32 UNAPI telemetry over serial")
    parser.add_argument("--config", default=None)
    parser.add_argument("--port", default=None)
    parser.add_argument("--json", action="store_true", help="print full JSON")
    parser.add_argument("--reset", action="store_true", help="reset and wait for Wi-Fi first")
    parser.add_argument("--devhealth", action="store_true")
    args = parser.parse_args()

    cfg = load_config(args.config)
    port = args.port or cfg["serial_port"]
    with UnapiClient(port, cfg["baud"]) as client:
        if args.reset:
            client.reset_and_wait()
            wifi = client.wait_for_wifi()
            print(f"Wi-Fi: {wifi}")
        else:
            client.sync(timeout=5.0)
        print(f"Version: {client.get_version()} Board: {client.get_board()}")
        if args.devhealth:
            print(client.devhealth_raw())
        tele = client.telemetry()
        if args.json:
            print(json.dumps(tele, indent=2))
        else:
            print(
                f"uptime={tele['uptime_ms']}ms wifi={tele['wifi_status_name']} "
                f"free={tele['free_heap']} largest={tele['largest_block']} "
                f"min={tele['min_free_heap']} scatter={tele['scatter']*100:.1f}% "
                f"ca_cache={tele['ca_cache_size']} stack_hwm={tele['loop_stack_hwm']} "
                f"states={tele['conn_state_names']} flags={tele['flag_ca_cached']}/"
                f"{tele['flag_ca_bundle']}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
