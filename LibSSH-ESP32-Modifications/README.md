# ESP32 UNAPI Firmware LibSSH-ESP32-Modifications

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/R6R2BRGX6)

These changes reduce heap fragmentation caused by buffer reallocations and
resizing in LibSSH-ESP32.

The files in this folder are patched for LibSSH-ESP32 5.10.0. The 5.8.0
versions are kept in `ARCHIVE/5.8.0/`.

## Files

- `buffer.c`: preallocates 8192 bytes instead of 64 in `ssh_buffer_new()`,
  avoiding repeated realloc growth on small heaps.
- `packet_crypt.c`: encrypts in place and removes the per-packet
  `calloc()`/`free()` buffer.
- `socket.c`: reads into a stack buffer and appends with
  `ssh_buffer_add_data()` instead of allocating and rolling back space in the
  input buffer.

## Install

1. Install LibSSH-ESP32 5.10.0 in Arduino IDE.
2. Copy `buffer.c`, `packet_crypt.c`, and `socket.c` to
   `Arduino\libraries\LibSSH-ESP32\src`.
3. Do a clean rebuild. In Arduino IDE use Sketch > Clean Build Folder, or close
   and reopen the IDE. The first build after this may take a while.

Arduino IDE library updates and reinstalls restore the upstream files. Re-copy
the three files after every LibSSH-ESP32 update.

The firmware was built with ESP32 core 3.3.12. LibSSH-ESP32 5.10.0 does not build
with ESP32 core 4.0.0 because ESP-IDF 6 / Mbed TLS 4 moved `mbedtls/cipher.h`
and `mbedtls/gcm.h` out of the public include path.

## Versions

### 5.10.0 (current)

SHA-256:

```text
020bb8d96dff949ac19fa0ab6dae00968bb49a99dbf34f469aabcb53cbccf565  buffer.c
c84c12a7fb93836c1d138f0dc7a062ab2a284f90e20724b042780010a0f538c2  packet_crypt.c
c099c0444705b46fa85e72817d0c608a21afaa1285869e6e6e130f5514a99949  socket.c
```

Notes for 5.10.0:

- `buffer.c` keeps upstream's `#ifndef BUFFER_SIZE_MAX` wrapper and changes the
  initial allocation from 64 to 8192 bytes.
- `packet_crypt.c` is unchanged upstream; the patched file applies directly.
- `socket.c` also has upstream's fork error handling in
  `ssh_socket_connect_proxycommand()`. The fragmentation patch only changes
  `ssh_socket_pollcallback()`, so the fork handling is preserved.

### 5.8.0 (archive)

The 5.8.0 patched files are in `ARCHIVE/5.8.0/`. Use them only with LibSSH-ESP32
5.8.0.

SHA-256:

```text
bee2d103478e7eb6b4f8697ef9ff269686beb80dbb66eb865ebb1aea82a1a9f3  buffer.c
c84c12a7fb93836c1d138f0dc7a062ab2a284f90e20724b042780010a0f538c2  packet_crypt.c
6699e2e421dc972de19fac73c1b03ced42ddef87e3c8e239e93673b1482c0ac8  socket.c
```
