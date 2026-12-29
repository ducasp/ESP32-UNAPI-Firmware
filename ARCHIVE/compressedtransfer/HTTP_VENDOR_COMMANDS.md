# ESP32 HTTP vendor commands

This document describes the HTTP commands implemented by the ESP32 UNAPI
firmware: the original transfer commands, the compressed receive command, the
HTTPS URL option, the LZ4 stream format, and C and Python client examples.

The commands are vendor extensions, not part of the TCP/IP UNAPI
specification. They are meant for a host microcontroller that talks to the ESP32
over the serial protocol. The MSX is not involved directly in these HTTP
conversations.

## Command summary

| Command | ID | Request payload | Purpose |
|---|---:|---|---|
| `TCPIP_HTTP_OPEN` | 200 | URL string, optional flags | Open HTTP or HTTPS URL |
| `TCPIP_HTTP_RECEIVE` | 201 | 1 byte (`0` binary, `1` text) | Legacy raw receive |
| `TCPIP_HTTP_CLOSE` | 202 | empty | Close session and discard pending data |
| `TCPIP_HTTP_RECEIVE_COMPRESSED` | 203 | 1 byte codec (`1` = LZ4) | Compressed receive |

All commands use the regular command framing described in
`documentation/README.md`. Responses are:

`[cmd][error][size_hi][size_lo][data...]`

The quick command `'r'` (RETRY_TX) resends the last regular response for
commands whose response payload fits the normal response staging buffer,
including these HTTP commands.

## Capability discovery

Old firmware does not know command 203. Sending an unknown regular command is
not safe for compatibility because its payload bytes can be parsed as later
commands. Probe capabilities first with the standard command
`TCPIP_GET_CAPAB` (command `1`) using vendor block `0x80`.

### Request

| Position | Function | Value |
|---|---|---|
| 0 | Block | `0x80` |

### Old firmware response

Old firmware rejects block values above 4 with `ERR_INV_PARAM` (`4`) and no
data. The parser stays synchronized because command 1 is already known.

### New firmware response

Error `0`, response size `8`:

| Offset | Size | Field | Value |
|---:|---:|---|---|
| 0 | 1 | HTTP vendor API version | `1` |
| 1 | 1 | Capability flags | bit 0: command 203; bit 1: HTTPS; bit 2: stored raw blocks; bits 3-7 reserved |
| 2 | 1 | Codec bitmap | bit 0: LZ4 independent blocks |
| 3 | 1 | Block size log2 | `13` = 8192 bytes |
| 4 | 2 | Max compressed response payload | LE16 `2048` |
| 6 | 1 | Stream format version | `1` |
| 7 | 1 | Reserved | `0` |

Client rules:

- Probe before sending command 203 or using HTTPS flags.
- If the probe returns error 4 or does not advertise bit 0, use only the legacy
  `http://` URL and `TCPIP_HTTP_RECEIVE` (201) path.
- An HTTPS URL can only be attempted after the capability flags advertise
  HTTPS (bit 1).

## HTTP_OPEN (200)

### Request

Legacy form:

`URL` ASCII string, with or without a trailing NUL byte.

Extended form for HTTPS options:

`URL` + `0x00` + `flags`

The URL is the first NUL-terminated string. The optional byte after the NUL is
accepted only when exactly one extra byte is present.

| Flag bit | Name | Meaning |
|---:|---|---|
| 0 | `TLS_INSECURE` | Skip server certificate verification for `https://` |
| 1-7 | Reserved | Must be zero |

- Supported schemes: `http://` and `https://`. Other schemes return
  `ERR_INV_PARAM` (4).
- Flags on an `http://` URL return `ERR_INV_PARAM` (4).
- With no flags byte, `https://` validates the server certificate against the
  firmware CA store.
- Old firmware ignores bytes after the first NUL, but old firmware already
  rejects `https://` URLs. New clients must probe HTTPS support first.

The URL string remains bounded by the regular command payload limit
(`MAX_CMD_DATA_LEN - 1`, 2147 bytes).

### Errors

| Error | Meaning |
|---:|---|
| 0 | HTTP 200 response received, session open |
| 2 | Network not connected or no valid local IP |
| 3 | HTTP status was not 200 or request failed |
| 4 | Invalid scheme, flags, reserved flag bits, or malformed payload |
| 9 | HTTPS TLS admission failed (insufficient heap or largest free block, or CA store unavailable when validating) |
| 11 | `http.begin()` failed |

For HTTPS, the TLS admission check uses the same limits and resident CA cache
as the TCP TLS connection pool. Validated HTTPS reserves and loads the resident
CA cache before connecting; insecure HTTPS skips the CA cache. The check retries
briefly when a recent connection close is still releasing lwIP buffers.

HTTP sessions do not consume one of the four UNAPI TCP/UDP/SSH pool slots.
They do keep the radio guard active, and HTTPS still counts against heap
headroom through the TLS admission gate.

## HTTP_RECEIVE (201)

Legacy raw receive. Request payload is exactly one byte:

| Byte | Mode |
|---:|---|
| 0 | Binary: up to 2048 body bytes per call |
| Non-zero | Text: stops after LF, NUL-terminates each returned packet, and splits lines longer than 2047 bytes with a NUL terminator |

Response data is `1..2048` bytes on success. When the body ends, the next call
returns `ERR_NO_DATA` (3). Transport errors return `ERR_NO_NETWORK` (2) or
`ERR_NO_CONN` (11). Error 12 means the session is already using compressed mode.

This mode stays unchanged for existing clients.

## HTTP_RECEIVE_COMPRESSED (203)

Binary compressed receive for the currently open HTTP or HTTPS session.

### Request

Payload length exactly 1 byte:

| Byte | Field | Value |
|---:|---|---|
| 0 | Codec | `1` = LZ4 independent blocks |

Invalid length or codec returns `ERR_INV_PARAM` (4).

### Response

On success, response data is `1..2048` bytes of the compressed stream. Stream
headers, block headers, and block payloads can split across response calls;
clients must parse a continuous byte stream.

The stream ends with an explicit end marker. After the end marker has been
delivered in an earlier successful response, the next command response is
`ERR_NO_DATA` (3) with zero data.

An empty HTTP body produces a valid compressed stream containing the 5-byte
stream header and the 4-byte end marker; the next call returns `ERR_NO_DATA`.

### Errors

| Error | Meaning |
|---:|---|
| 0 | OK, compressed stream bytes follow |
| 2 | Network lost; session closed |
| 3 | Clean end of compressed stream; no data |
| 4 | Invalid request length or unsupported codec |
| 9 | Compression workspace allocation or heap admission failed; body is untouched, receive mode is not locked, and the client may call HTTP_RECEIVE (201) on the same open session |
| 11 | No open HTTP session, connection lost/truncated, or transport failure; discard the partial transfer |
| 12 | Session is already locked to HTTP_RECEIVE (201); close and reopen to switch modes |
| 1 | `NOT_IMP` only from old firmware when probing capabilities |

### Session exclusivity

Each HTTP session locks its receive mode on the first receive command:

- First successful 201 locks raw mode; later 203 calls return error 12.
- First successful 203 locks compressed mode; later 201 calls return error 12.
- Invalid 203 parameters or error 9 before body consumption do not lock the
  mode, so the client can fall back to 201 on the same open session.
- `HTTP_CLOSE`, a new `HTTP_OPEN`, fatal transport errors, and device reset
  clear the mode and all compression state.

Text mode is available only through the legacy 201 command.

## Compressed stream format

### Stream header

| Offset | Size | Field | Value |
|---:|---:|---|---|
| 0 | 2 | Magic | `0x4C 0x5A` (`LZ`) |
| 2 | 1 | Stream format version | `1` |
| 3 | 1 | Codec | `1` = LZ4 blocks |
| 4 | 1 | Block size log2 | `13` = 8192 bytes |

### Block format

Repeated until the end marker:

| Field | Size | Description |
|---|---:|---|
| `raw_len` | 2 | LE16 uncompressed length, 1..8192; `0` marks the end |
| `stored_len_flags` | 2 | LE16; bits 0-14 = stored length, bit 15 = `1` stored raw, `0` LZ4 block |
| data | `stored_len` | Raw bytes when bit 15 is set, otherwise one independent LZ4 block |

End marker:

`raw_len = 0`, `stored_len_flags = 0`

No bytes follow the end marker.

### Rules

- Each block is independent. There is no dictionary or match history across
  blocks.
- Blocks are compressed only when the LZ4 result is smaller than the raw
  block. Otherwise the encoder sets bit 15 and stores the original bytes.
- Incompressible data (ZIP, compressed images, encrypted data) costs only
  framing: 5-byte stream header, 4 bytes per 8 KB block, 4-byte end marker.
  For a 737,280-byte file that is 369 bytes over 90 blocks.
- The full HTTP response body is compressed, including text headers such as
  `size:...,name:...dsk\n` from File-Hunter.
- Clients reject a missing end marker as an incomplete transfer. The absence of
  the end marker also catches network errors before the final block.
- LZ4 blocks use the standard LZ4 block syntax: token, literal length
  extensions, literals, 16-bit little-endian offset, and match length
  extensions. Match copies must handle overlapping ranges byte by byte
  (`out[i] = out[i - offset]`), which is required for long repeated runs such
  as zero-filled disk sectors.
- Decoders validate offsets, lengths, and final output size against `raw_len`.
- The stream header has version and codec bytes so a future stream version or
  codec can be added through the capability bitmap without changing the HTTP
  command framing.

### Compression ratios observed on File-Hunter samples

The three 737,280-byte DSK bodies in the File-Hunter tests compress as follows
with 8 KB independent blocks (framing included):

| Sample | Raw body | LZ4 stream |
|---|---:|---:|
| A-Team | 737,353 | 36,186 |
| A.R. Crazysoft | 737,356 | 307,677 |
| Aardrijkskunde | 737,338 | 11,054 |
| Total | 2,212,047 | 354,917 |

That is an 84% reduction in UART bytes and receive calls. Compressed sizes vary
slightly with encoder hash behavior; clients use only the stream framing and
decoded length, never a fixed compressed size.

## HTTPS details

- `https://` defaults to certificate validation using the same resident CA
  cache as the TCP TLS pool: `/ca.pem`, `/cacert.pem`, or `/certs.bin`.
- A validated HTTPS open needs the existing TLS heap floor
  (`TLS_MIN_FREE_HEAP` and `TLS_MIN_LARGEST_BLOCK`) after reserving/loading the
  CA cache. Failure returns error 9 before connecting.
- Flag bit 0 (`TLS_INSECURE`) skips certificate verification and skips loading
  the CA cache. Use it only for known test endpoints or self-signed servers.
- Both HTTP_RECEIVE (201) and HTTP_RECEIVE_COMPRESSED (203) work on an HTTPS
  session; the receive command only sees the HTTP body stream.
- Certificate updates keep the existing rule: do not replace or free the
  resident CA cache while TLS or HTTPS transfers are active.
- The validated TLS client and insecure TLS client are separate reusable
  clients, so alternating validated and insecure opens does not leave the
  insecure flag set.

## Memory and lifecycle

The compressed path uses one fixed-size heap workspace, allocated lazily on
the first valid compressed receive of a session and freed on close, error, or
new open:

- 8,192-byte input block
- 8,260-byte output block (frame header plus worst-case LZ4 block)
- 4,096-entry `uint16_t` hash table
- total approximately 24 KB

There are no per-block allocations, no variable-size buffers in the hot path,
and no allocation when only the legacy 201 path is used. If allocation or the
heap admission check fails, command 203 returns error 9 before consuming data
and the client can use 201 on the same session.

## Reset the ESP32 after heavy HTTP use

HTTP, HTTPS, and compressed transfers allocate network buffers, TLS contexts,
and the compression workspace. A full device reset restores a fresh heap and
largest free block. This matters when the ESP32 is shared between HTTP file
downloads and MSX SSH/TLS sessions:

1. Finish and close the HTTP transfer normally with `HTTP_CLOSE` (or let the
   compressed stream reach its end marker).
2. Send the quick command `'R'` to reset the ESP32.
3. Wait for the `Ready` banner and network reconnection before opening MSX SSH
   or TLS connections.

`R` resets the ESP32 state and Wi-Fi connection; stored configuration, SSH
keys, and FFat files are preserved. Do not send `R` while an HTTP, SSH, or TLS
transfer is still in progress. Resetting before MSX SSH/TLS work gives those
connections the full baseline heap and largest block instead of a heap
fragmented by earlier HTTP and TLS activity.

## Python example

The example uses only the Python standard library. It probes capabilities,
opens a URL, reads the compressed stream, decodes blocks, and falls back to the
legacy command when compression is not available.

```python
import struct

HTTP_OPEN = 200
HTTP_RECEIVE = 201
HTTP_CLOSE = 202
HTTP_RECEIVE_COMPRESSED = 203
GET_CAPAB = 1
CAPAB_HTTP = 0x80
CODEC_LZ4 = 1
BLOCK_SIZE = 8192


def lz4_decode_block(src, raw_len):
    out = bytearray()
    pos = 0
    n = len(src)
    while pos < n:
        token = src[pos]
        pos += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = src[pos]
                pos += 1
                lit += b
                if b != 255:
                    break
        if pos + lit > n:
            raise ValueError("truncated LZ4 literals")
        out.extend(src[pos:pos + lit])
        pos += lit
        if pos == n:
            break
        if pos + 2 > n:
            raise ValueError("truncated LZ4 offset")
        offset = src[pos] | (src[pos + 1] << 8)
        pos += 2
        if offset == 0 or offset > len(out):
            raise ValueError("bad LZ4 offset")
        match = (token & 15) + 4
        if (token & 15) == 15:
            while True:
                b = src[pos]
                pos += 1
                match += b
                if b != 255:
                    break
        if len(out) + match > raw_len:
            raise ValueError("LZ4 output too long")
        for _ in range(match):
            out.append(out[-offset])
    if len(out) != raw_len:
        raise ValueError("LZ4 output size mismatch")
    return bytes(out)


def decode_stream(stream):
    if len(stream) < 9 or stream[0:2] != b"LZ":
        raise ValueError("bad compressed stream header")
    if stream[2] != 1 or stream[3] != 1 or stream[4] != 13:
        raise ValueError("unsupported compressed stream format")
    block_size = 1 << stream[4]
    pos = 5
    out = bytearray()
    while True:
        if pos + 4 > len(stream):
            raise ValueError("missing end marker")
        raw_len, flags = struct.unpack_from("<HH", stream, pos)
        pos += 4
        if raw_len == 0:
            if flags != 0 or pos != len(stream):
                raise ValueError("bad end marker")
            return bytes(out)
        stored_len = flags & 0x7FFF
        if raw_len > block_size or stored_len == 0 or pos + stored_len > len(stream):
            raise ValueError("bad block header")
        block = stream[pos:pos + stored_len]
        pos += stored_len
        if flags & 0x8000:
            if stored_len != raw_len:
                raise ValueError("stored block length mismatch")
            out.extend(block)
        else:
            out.extend(lz4_decode_block(block, raw_len))


def http_get_capab(unapi):
    err, data = unapi.regular(GET_CAPAB, bytes([CAPAB_HTTP]), timeout=3.0)
    if err == 4:
        return None
    if err != 0 or len(data) < 8:
        raise RuntimeError(f"HTTP capability query failed: {err}")
    return {
        "compressed": bool(data[1] & 1),
        "https": bool(data[1] & 2),
        "lz4": bool(data[2] & 1),
        "block_log2": data[3],
        "payload": data[4] | (data[5] << 8),
    }


def http_open(unapi, url, tls_insecure=False):
    payload = url.encode("ascii")
    if tls_insecure:
        payload += b"\x00\x01"
    err, _ = unapi.regular(HTTP_OPEN, payload, timeout=30.0)
    if err != 0:
        raise RuntimeError(f"HTTP_OPEN failed: {err}")


def http_receive_compressed(unapi, timeout=45.0):
    stream = bytearray()
    while True:
        err, data = unapi.regular(HTTP_RECEIVE_COMPRESSED,
                                  bytes([CODEC_LZ4]), timeout=timeout)
        if err == 0:
            if not data:
                raise RuntimeError("empty compressed response")
            stream.extend(data)
            continue
        if err == 3:
            return decode_stream(bytes(stream))
        if err == 9:
            # Workspace or heap not available; body is untouched.
            return None
        raise RuntimeError(f"HTTP_RECEIVE_COMPRESSED failed: {err}")


def download(unapi, url, tls_insecure=False):
    cap = http_get_capab(unapi)
    http_open(unapi, url, tls_insecure=tls_insecure)
    try:
        if cap and cap["compressed"] and cap["lz4"]:
            body = http_receive_compressed(unapi)
            if body is not None:
                return body, "lz4"
        body = bytearray()
        while True:
            err, data = unapi.regular(HTTP_RECEIVE, b"\x00", timeout=30.0)
            if data:
                body.extend(data)
            if err == 3:
                return bytes(body), "raw"
            if err != 0:
                raise RuntimeError(f"HTTP_RECEIVE failed: {err}")
    finally:
        unapi.regular(HTTP_CLOSE, b"", timeout=5.0)
```

Use `download` only after the serial transport helpers `regular` and
`timeout` have the same framing behavior as the main protocol.

## C example

The C example is a portable streaming decoder with one 8 KB output buffer. It
does not depend on an LZ4 library. The write callback receives decompressed
bytes in order.

```c
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define HTTP_BLOCK_SIZE 8192u
#define HTTP_STORED_MAX (HTTP_BLOCK_SIZE + HTTP_BLOCK_SIZE / 255u + 32u)

struct http_decoder {
    uint8_t header[5];
    unsigned header_pos;
    uint8_t block_hdr[4];
    unsigned block_hdr_pos;
    uint16_t raw_len;
    uint16_t stored_len;
    uint16_t block_pos;
    uint8_t stored_raw;
    uint8_t block[HTTP_STORED_MAX];
    uint8_t out[HTTP_BLOCK_SIZE];
};

typedef int (*http_write_fn)(const uint8_t *data, size_t len, void *user);

static int lz4_decode_block(const uint8_t *src, size_t src_len,
                            uint8_t *dst, unsigned raw_len)
{
    size_t ip = 0;
    unsigned op = 0;

    while (ip < src_len) {
        uint8_t token = src[ip++];
        unsigned lit = token >> 4;
        if (lit == 15) {
            uint8_t b;
            do {
                if (ip >= src_len) return -1;
                b = src[ip++];
                lit += b;
            } while (b == 255);
        }
        if (ip + lit > src_len || op + lit > raw_len) return -1;
        memcpy(dst + op, src + ip, lit);
        ip += lit;
        op += lit;
        if (ip == src_len) break;

        if (ip + 2 > src_len) return -1;
        unsigned offset = (unsigned)src[ip] | ((unsigned)src[ip + 1] << 8);
        ip += 2;
        if (offset == 0 || offset > op) return -1;

        unsigned match = (token & 15u) + 4u;
        if ((token & 15u) == 15) {
            uint8_t b;
            do {
                if (ip >= src_len) return -1;
                b = src[ip++];
                match += b;
            } while (b == 255);
        }
        if (op + match > raw_len) return -1;
        while (match > 0) {
            dst[op] = dst[op - offset];
            op++;
            match--;
        }
    }
    return op == raw_len ? 0 : -1;
}

// Returns 1 on end marker, 0 when more bytes are needed, -1 on bad stream.
int http_decoder_feed(struct http_decoder *d, const uint8_t *data, size_t len,
                      http_write_fn write_out, void *user)
{
    size_t i = 0;
    while (i < len) {
        if (d->header_pos < 5) {
            d->header[d->header_pos++] = data[i++];
            if (d->header_pos == 5) {
                if (d->header[0] != 'L' || d->header[1] != 'Z' ||
                    d->header[2] != 1 || d->header[3] != 1 ||
                    d->header[4] != 13)
                    return -1;
            }
            continue;
        }
        if (d->block_hdr_pos < 4) {
            d->block_hdr[d->block_hdr_pos++] = data[i++];
            if (d->block_hdr_pos == 4) {
                d->raw_len = (uint16_t)d->block_hdr[0] |
                             ((uint16_t)d->block_hdr[1] << 8);
                unsigned flags = (unsigned)d->block_hdr[2] |
                                 ((unsigned)d->block_hdr[3] << 8);
                if (d->raw_len == 0) {
                    if (flags != 0) return -1;
                    return 1;
                }
                d->stored_len = (uint16_t)(flags & 0x7FFFu);
                d->stored_raw = (uint8_t)((flags & 0x8000u) != 0);
                if (d->raw_len > HTTP_BLOCK_SIZE || d->stored_len == 0 ||
                    d->stored_len > HTTP_STORED_MAX ||
                    (d->stored_raw && d->stored_len != d->raw_len))
                    return -1;
                d->block_pos = 0;
            }
            continue;
        }
        if (d->block_pos < d->stored_len) {
            d->block[d->block_pos++] = data[i++];
            if (d->block_pos == d->stored_len) {
                int rc;
                if (d->stored_raw) {
                    memcpy(d->out, d->block, d->raw_len);
                    rc = 0;
                } else {
                    rc = lz4_decode_block(d->block, d->stored_len,
                                          d->out, d->raw_len);
                }
                if (rc != 0) return -1;
                if (write_out(d->out, d->raw_len, user) != 0) return -1;
                d->block_hdr_pos = 0;
            }
            continue;
        }
        return -1;
    }
    return 0;
}
```

A complete block is decoded only after it has been received, so a transport
error in the middle of a block produces no partial output for that block. The
caller still discards the whole transfer if `HTTP_RECEIVE_COMPRESSED` reports an
error before the end marker or if the stream ends without `http_decoder_feed`
returning `1`.

Command loop sketch:

```c
// After capability probe confirms command 203 and codec 1:
// send [203][0][1][1]
// loop:
//   read response [cmd][err][size_hi][size_lo]
//   if err == 0:
//       feed data to http_decoder_feed(...)
//       continue
//   if err == 3:
//       require decoder returned end marker, then finish
//   if err == 9:
//       fall back to HTTP_RECEIVE (201) on the same open session
//   if err == 12:
//       session already used 201; close and reopen to switch modes
//   else:
//       discard the partial output and close
```

The same response loop works for HTTP and HTTPS URLs. HTTPS validation is
controlled only by `HTTP_OPEN` (default validated, optional `TLS_INSECURE`
flag); command 203 sees the same HTTP body stream in both cases.
