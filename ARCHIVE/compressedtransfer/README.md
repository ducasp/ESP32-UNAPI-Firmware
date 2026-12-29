# Archived: LZ4 compressed HTTP transfer and HTTPS options

This folder holds the ESP32 UNAPI firmware version that implemented the optional
LZ4 compressed HTTP receive command and the selectable HTTPS validation mode.
The active firmware keeps silent insecure HTTPS in `HTTP_OPEN`, but removes
command 203, capability block `0x80`, the compression workspace, and the custom
HTTP vendor manual.

## Files

- `ESP32-UNAPI-Firmware.ino`: full firmware snapshot with command 203,
  capability block `0x80`, LZ4 block encoding, double-client validated/insecure
  HTTPS handling, and HTTPS TLS admission retry.
- `UNAPIESP.h`: matching command and capability enums.
- `HTTP_VENDOR_COMMANDS.md`: HTTP vendor manual covering commands 200-203,
  capability probing, LZ4 stream format, HTTPS flags, Python/C examples, and
  the `R` reset recommendation.
- `DIRECTCOMMANDTEST.TXT`: manual command test notes from that version.
- `harness/unapi.py`, `harness/run_tests.py`, `harness/config.json`: harness
  snapshots with compressed HTTP helpers, LZ4 encode/decode, compressed test
  scenarios, and HTTPS test cases.

## What the archived version supports

- Capability query through `TCPIP_GET_CAPAB` block `0x80`.
- Command 203 `TCPIP_HTTP_RECEIVE_COMPRESSED`, codec 1:
  - 8 KB independent LZ4 blocks.
  - 5-byte `LZ` stream header, version 1, codec 1, block size log2 13.
  - 4-byte block headers with raw/stored fallback bit 15.
  - 4-byte zero end marker.
  - Maximum response payload 2048 bytes.
  - Mutually exclusive with legacy `HTTP_RECEIVE` (201) per open session.
- HTTPS `HTTP_OPEN` URLs with validated certificate mode by default and optional
  trailing `NUL + flags` byte for `TLS_INSECURE`.
- Fixed ~24 KB compression workspace allocated on the first compressed receive
  and released on close/error. Error 9 leaves the body untouched so legacy 201
  can be used on the same open session.

## Verified results before archiving

The compressed version passed the File-Hunter DSK tests and HTTPS tests:

- `http_lz4_filehunter1`: all three File-Hunter bodies decoded to the exact PC
  baseline size and SHA-256. Compressed streams were 36,186 / 307,677 / 11,054
  bytes versus raw bodies of 737,353 / 737,356 / 737,338 bytes.
- `http_lz4_https3`: validated/insecure HTTPS switching, OpenMSX ZIP first
  stored-raw block, full MSXDOS2E.ROM raw and compressed transfers with exact
  size/SHA-256, and reopen after a full compressed HTTPS session.
- `http_lz4_basic2`: command validation, mode conflicts, local fixed/chunked/
  close-delimited/empty/random framing, and stored-raw fallback overhead.
- `http_lz4_regress1`: baseline, plain HTTP, validated HTTPS cycles, Telnet,
  SFTP WarmBoot, SSH, TLS pressure, and mixed SSH/TLS gates.
- Old pre-LZ4 firmware fallback was checked: capability probe returned error 4
  and legacy HTTP 200/201 download worked without sending command 203.

Observed FileHunter network rate stayed around 24 KB/s during compressed tests
because the ESP32 TCP receive window is compiled at 5760 bytes
(`CONFIG_LWIP_TCP_WND_DEFAULT`) and limited by WAN RTT. Compression reduced
UART bytes and calls by 84% across the three sample files, but did not enlarge
the TCP window.

## Active firmware after archiving

- `HTTP_OPEN` (200), `HTTP_RECEIVE` (201), and `HTTP_CLOSE` (202) remain.
- `https://` URLs are accepted silently by `HTTP_OPEN` using an insecure
  `WiFiClientSecure` client. Certificate validation and CA-cache loading are
  not used for these HTTP vendor requests.
- Capability block `0x80` and command 203 are removed.
- There is no active HTTP vendor manual; this archived document is reference
  only.
- The TCP TLS connection-pool API keeps its existing validated and insecure
  certificate behavior.
- After archiving, active HTTP tests passed in `results/http_archive_http1`
  (errors, text/abort, raw HTTPS including full MSXDOS2E.ROM hash and ZIP first
  response, File-Hunter raw downloads) and `results/http_archive_regress1`
  (baseline, HTTP, HTTPS cycles, Telnet, SFTP WarmBoot, SSH, TLS pressure,
  mixed SSH/TLS). Final non-telemetry build: sketch 1,594,734 bytes, globals
  55,308 bytes.

## If this work is revived

1. Compare `ESP32-UNAPI-Firmware.ino` and `UNAPIESP.h` with the active files.
   Do not blindly overwrite newer HTTP or TLS changes.
2. Restore the command 203 handler, parser whitelist entry, LZ4 helpers,
   compression workspace, capability block `0x80`, and `UNAPIESP.h` enum
   entries. Note that the archived version also has selectable HTTPS validation;
   the active version is insecure-only.
3. Restore `documentation/HTTP_VENDOR_COMMANDS.md` and the harness helpers and
   scenarios from `harness/`.
4. Re-run the HTTP vendor scenarios, TLS/SSH gate regressions, and firmware
   compile/flash checks.
