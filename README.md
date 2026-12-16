# ESP32 UNAPI Firmware

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/R6R2BRGX6)

A sample TCP IP and SSH UNAPI driver that work along with this firmware
is available at:

(ROM Version)
https://github.com/ducasp/MSX-Development/tree/master/UNAPI_BIOS_CUSTOM_ESP_V2

This application is an example of how to set configurations, scan and join networks or update firmware or certificates on IO interface:
https://github.com/ducasp/MSX-Development/tree/master/CFGESP

Memory mapped IO interface version:
https://github.com/ducasp/MSX-Development/tree/master/UPDTESP

# How to build it

You will need Arduino IDE with ESP32 Arduino core 3.3.12 and LibSSH-ESP32 5.10.0 installed.
ESP32 core 4.0.0 does not build with LibSSH-ESP32 5.10.0 yet.

The UDP_STATE/UDP_STATEX routines need a small addition to the ESP32 Arduino core
Network library (a socket descriptor accessor in NetworkUdp.h) so the firmware can
peek datagrams without consuming them. Apply the changes documented in the
Arduino-ESP32-Core-Modifications folder before building: NetworkUdp.h is required
for compilation (the build fails at UdpX.fd() by design otherwise), and
NetworkManager.cpp adds the TCPIP core lock around the DNS cache clear that
prevents an intermittent panic on the first DNS lookup after boot.

I STRONGLY RECOMMEND that you stick to LibSSH-ESP32 5.10.0 and update it with the changed files in the LibSSH-ESP32-Modifications folder. Those changes reduce memory heap fragmentation and allow stable SSH connections for really long periods. The patched files in that folder are for 5.10.0; the older 5.8.0 patches are kept under ARCHIVE.

Choose the proper ESP32 module/board you are targeting.

To generate certificates file, first get the most up to date certificate list in PEM format:

https://curl.se/docs/caextract.html

Then use the script available at:

https://github.com/espressif/esp-idf/blob/master/components/mbedtls/esp_crt_bundle/gen_crt_bundle.py

To get the certificates in a single bundle file. That file you can rename to certs.bin and then upload
it to ESP using a tool like CFGESP / UPDTESP locally or through a web server.

*** NOTE ***
Google and some other hosts have certificates cross-signed with old and considered unreliable certificates from globalsign, they do this
for legacy devices that have not been updated, and most modern stuff understand the cross-signing and bypass the old cert and go to the
new cert, unfortunately mBED TLS, that is the base for this development, doesn't work well. To work around this until mBED TLS and Arduino
IDE core builds get an update, you can either use unsecure https connection OR download GlobalSign Root R1 certificate from
https://www.globalsign.com/pt-br/repository, convert it from CRT to PEM using openssl x509 -in Root-R1.crt -inform DER -out Root-R1.pem -outform PEM
and then you can just open the Root-R1.pem and add to the certificate list you got from curl.se...

# Concurrent TLS and SSH

TLS and SSH connections can be used together. They share the four connection slots, but how many fit depends on how much free memory is left and how fragmented it is at that moment. Validated TLS uses more memory than insecure TLS, and its CA certificate cache stays resident until the next reset, so later connections have less room.

On a freshly reset ESP32, these were the limits we measured:

- Up to 4 TLS connections, validated or insecure, opened and served one at a time.
- Up to 3 SSH sessions. A fourth is refused.
- 1 SSH session with 1 insecure TLS connection.
- 1 SSH session with 1 validated TLS connection. Opening the validated TLS first is the reliable order; with SSH first it may be accepted or refused depending on the remaining free memory.
- 2 SSH sessions with 1 insecure TLS connection.

Connections that do not fit in the available memory are refused; close connections or reset the ESP32 to recover. With 1 SSH session and 2 validated TLS connections, the SSH session and the first validated TLS connection were accepted and the second was refused. 2 SSH sessions with a validated TLS connection were refused in testing.

# Project Design Constraints

This firmware was designed taking into consideration that the other end connected to it either has
a large 2KB reception buffer OR is fast enough to pick-up data at the desired baud rate without the
help of such large buffer.

Copyright (c) 2019 - 2026 Oduvaldo Pavan Junior ( ducasp@ gmail.com )
All rights reserved.

If you integrate this on your hardware, please consider the possibility of sending one piece of it
as a thank you to the author :) Of course this is not mandatory, if you like the idea, contact the
author in the e-mail address above.

This software uses ESP32 for Arduino IDE library, from ESPRESSIF.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Lesser General Public License as 
published by the Free Software Foundation, either version 2.1 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>
