# SSH UNAPI specification

## Index

[1. Introduction](#1-introduction)

[1.1. Design goals](#11-design-goals)

[1.2. Specification scope](#12-specification-scope)

[1.3. Modularity](#13-modularity)

[2. API identifier and version](#2-api-identifier-and-version)

[3. Error codes](#3-error-codes)

[4. API routines](#4-api-routines)

[4.1. Information gathering routines](#41-information-gathering-routines)

[4.1.1. UNAPI_GET_INFO: Obtain the implementation name and version](#411-unapi_get_info-obtain-the-implementation-name-and-version)

[4.1.2. SSH_GET_CAPAB: Get information about the SSH capabilities and features](#412-ssh_get_capab-get-information-about-the-ssh-capabilities-and-features)

[4.2. SSH common routines](#42-ssh-common-routines)

[4.2.1. SSH_OPEN: Open an SSH client connection](#421-ssh_open-open-an-ssh-client-connection)

[4.2.2. SSH_CLOSE: Close an SSH connection](#422-ssh_close-close-an-ssh-connection)

[4.2.3. SSH_STATE: Get the state of an SSH connection](#423-ssh_state-get-the-state-of-an-ssh-connection)

[4.2.4. SSH_SEND: Send data to an SSH connection](#424-ssh_send-send-data-to-an-ssh-connection)

[4.2.5. SSH_RCV: Receive data from an SSH connection](#425-ssh_rcv-receive-data-from-an-ssh-connection)

[4.2.6. SSH_AUTH_GET_CHALLENGE: Get the current keyboard-interactive authentication challenge](#426-ssh_auth_get_challenge-get-the-current-keyboard-interactive-authentication-challenge)

[4.2.7. SSH_AUTH_RESPOND: Respond to a keyboard-interactive authentication challenge](#427-ssh_auth_respond-respond-to-a-keyboard-interactive-authentication-challenge)

[4.2.8. SSH_ADD_KNOWN_HOST: Accept an unknown host key and resume connection](#428-ssh_add_known_host-accept-an-unknown-host-key-and-resume-connection)

[4.3. SSH Key Management routines](#43-ssh-key-management-routines)

[4.3.1. SSH_KEY_GEN: Generate a key pair](#431-ssh_key_gen-generate-a-key-pair)

[4.3.2. SSH_KEY_EXPORT: Export a key pair](#432-ssh_key_export-export-a-key-pair)

[4.3.3. SSH_KEY_IMPORT: Import a key pair](#433-ssh_key_import-import-a-key-pair)

[4.3.4. SSH_KEY_INFO: Get key pair information](#434-ssh_key_info-get-key-pair-information)

[4.3.5. SSH_KEY_MAP: Get installed key bitmap](#435-ssh_key_map-get-installed-key-bitmap)

[4.3.6. SSH_KEY_DELETE: Delete a stored key pair](#436-ssh_key_delete-delete-a-stored-key-pair)

[4.4. SSH PTY specific routines](#44-ssh-pty-specific-routines)

[4.4.1. SSH_TERM_TYPE: Get/set the SSH terminal type](#441-ssh_term_type-getset-the-ssh-terminal-type)

[4.4.2. SSH_WIN_SIZE: Get/set the SSH window size](#442-ssh_win_size-getset-the-ssh-window-size)

[4.5. SSH SFTP specific routines](#45-ssh-sftp-specific-routines)

[4.5.1. SSH_SFTP_OPEN: Open a remote file for SFTP transfer](#451-ssh_sftp_open-open-a-remote-file-for-sftp-transfer)

[4.5.2. SSH_SFTP_READ: Read data from an open SFTP file](#452-ssh_sftp_read-read-data-from-an-open-sftp-file)

[4.5.3. SSH_SFTP_WRITE: Write data to an open SFTP file](#453-ssh_sftp_write-write-data-to-an-open-sftp-file)

[4.5.4. SSH_SFTP_CLOSE: Close an SFTP file](#454-ssh_sftp_close-close-an-sftp-file)

[4.5.5. SSH_SFTP_SEEK: Set the file position](#455-ssh_sftp_seek-set-the-file-position)

[4.5.6. SSH_SFTP_OPENDIR: Open a remote directory for enumeration](#456-ssh_sftp_opendir-open-a-remote-directory-for-enumeration)

[4.5.7. SSH_SFTP_READDIR: Read the next directory entry](#457-ssh_sftp_readdir-read-the-next-directory-entry)

[4.5.8. SSH_SFTP_CLOSEDIR: Close a directory enumeration](#458-ssh_sftp_closedir-close-a-directory-enumeration)

[4.5.9. SSH_SFTP_MKDIR: Create a remote directory](#459-ssh_sftp_mkdir-create-a-remote-directory)

[4.5.10. SSH_SFTP_RMDIR: Remove a remote directory](#4510-ssh_sftp_rmdir-remove-a-remote-directory)

[4.5.11. SSH_SFTP_REMOVE: Delete a remote file](#4511-ssh_sftp_remove-delete-a-remote-file)

[4.5.12. SSH_SFTP_RENAME: Rename or move a remote file or directory](#4512-ssh_sftp_rename-rename-or-move-a-remote-file-or-directory)

[4.6. SSH SCP specific routines](#46-ssh-scp-specific-routines)

[4.6.1. SSH_SCP_OPEN: Open a remote file for SCP transfer](#461-ssh_scp_open-open-a-remote-file-for-scp-transfer)

[4.6.2. SSH_SCP_READ: Read data from an open SCP file](#462-ssh_scp_read-read-data-from-an-open-scp-file)

[4.6.3. SSH_SCP_WRITE: Write data to an open SCP file](#463-ssh_scp_write-write-data-to-an-open-scp-file)

[4.6.4. SSH_SCP_CLOSE: Close the current SCP file](#464-ssh_scp_close-close-the-current-scp-file)

[4.7. Usage examples](#47-usage-examples)

[4.7.1. Keyboard-interactive authentication example](#471-keyboard-interactive-authentication-example)

[4.7.2. SCP receive, single file](#472-scp-receive-single-file)

[4.7.3. SCP receive, multiple files](#473-scp-receive-multiple-files)

[4.7.4. SCP send, single file](#474-scp-send-single-file)

[4.7.5. SCP send, multiple files](#475-scp-send-multiple-files)

[4.7.6. SFTP file handles and file transfer](#476-sftp-file-handles-and-file-transfer)

[4.7.7. Directory listing while a file is open](#477-directory-listing-while-a-file-is-open)

[4.7.8. SFTP resume with seek](#478-sftp-resume-with-seek)

## 1. Introduction

MSX-UNAPI is a standard procedure for defining, discovering and using new APIs
(Application Program Interfaces) for MSX computers. The MSX-UNAPI specification is
described [MSX%20UNAPI%20specification%201.1.md](./MSX%20UNAPI%20specification%201.1.md).

This document describes an UNAPI-compliant API for software that implements the SSH
protocol and its subsystems; that is, software that provides a secure network protocol.
The API focuses mainly on communicating with other computers through the PTY subsystem.
SCP is defined in section 4.6; SFTP is defined in section 4.5.

The main client applications for this API are networking tools such as an SSH PTY
terminal. This document is aimed at both developers of SSH UNAPI implementations and
developers of client applications that use them.

### 1.1. Design goals

There were two main goals when designing this specification:

- *Simplicity*. The goal is the simplest API that still allows useful SSH applications
on MSX computers.

- *Modularity*. Most capabilities in this API are optional, and implementations can
report which ones they support. Implementations can range from minimal to complete and
can be built up incrementally.

### 1.2. Specification scope

To keep the API simple, this specification covers the basic capabilities needed for SSH
networking applications:

- Opening an SSH connection.
- Communicating through implemented subsystems.
- RAW communication without a subsystem.

### 1.3. Modularity

Most capabilities defined in this specification are optional; implementations may cover
the full specification or only part of it. The fewer capabilities an implementation
provides, the more likely a client application is to fail, especially when a basic
capability is missing. An implementation without PTY support will not be very useful;
one that supports PTY but not keyboard-interactive authentication will probably still
work with most clients.

Modularity works in two ways:

1. The routine [SSH_GET_CAPAB](#412-ssh_get_capab-get-information-about-the-ssh-capabilities-and-features) returns a
"capabilities vector" with one bit for each capability defined in this specification.
A set bit means the capability is implemented.
2. All routines defined in this specification return an error code in register A. One
of these codes is `ERR_NOT_IMP`, returned when a routine for an unimplemented capability
is invoked (some routines return it only for certain input parameters).

Each routine description gives more details on which routines can be invoked, and how,
depending on the supported capabilities.

## 2. API identifier and version

The API identifier for the specification described in this document is "SSH" (without
the quotes). Per the UNAPI specification, API identifiers are case-insensitive.
The SSH API version described in this document is 1.0. The mandatory implementation
information routine must return this version in DE (see
[UNAPI_GET_INFO](#411-unapi_get_info-obtain-the-implementation-name-and-version)).

## 3. Error codes

All routines defined in this specification return an error code in register A. This
section lists all error codes with their numeric value, mnemonic, and a short
description. Each routine description lists the error codes that routine can return
and when. Return codes are shared with the TCP/IP UNAPI specification because SSH runs
on top of TCP/IP. Future SSH-specific error codes use the range 127 to 255.

| Code | Mnemonic               | Description                                                                     |
| ---- | ---------------------- | ------------------------------------------------------------------------------- |
| 0    | ERR_OK                 | Operation completed successfully                                                |
| 1    | ERR_NOT_IMP            | Capability not implemented                                                      |
| 2    | ERR_NO_NETWORK         | No network connection available                                                 |
| 3    | ERR_NO_DATA            | No incoming data available                                                      |
| 4    | ERR_INV_PARAM          | Invalid input parameter                                                         |
| 6    | ERR_INV_IP             | Invalid IP address                                                              |
| 9    | ERR_NO_FREE_CONN       | No free connections available                                                   |
| 10   | ERR_CONN_EXISTS        | Connection already exists                                                       |
| 11   | ERR_NO_CONN            | Connection does not exist                                                       |
| 12   | ERR_CONN_STATE         | Invalid connection state                                                        |
| 13   | ERR_BUFFER             | Insufficient output buffer space                                                |
| 15   | ERR_INV_OPER           | Invalid operation                                                               |
| 127  | SSH_ERR_NO_RSS         | Not enough memory, persistent storage or free key slots to complete the operation |
| 128  | SSH_ERR_INV_KEY        | The key used as a password has an invalid format                               |
| 129  | SSH_ERR_PWD            | The key or password used to authenticate the session was not accepted          |
| 130  | SSH_ERR_PTY_REQ        | An error occurred while requesting a shell for PTY                              |
| 131  | SSH_ERR_AUTH_TRY_OTHER | The remote server denied the requested authentication mode                      |
| 132  | SSH_ERR_UNKNOWN_HOST   | The remote server's host key could not be verified against the known hosts list |
| 133  | SSH_ERR_NO_KEY         | No key pair is stored at the selected key ID                                    |
| 134  | SSH_ERR_KEY_INV_DATA   | The imported key data is invalid or in an unsupported format                 |
| 135  | SSH_ERR_BUSY           | The implementation cannot accept the operation while a conflicting operation is in progress (for example SSH_OPEN while another connection is pending host key approval, or SSH_KEY_GEN while an import is in progress for the selected key ID). |
| 136  | SSH_ERR_FILE_NOT_FOUND | The remote file does not exist                                                   |
| 137  | SSH_ERR_FILE_PERM      | Access to the remote file is denied                                              |
| 138  | SSH_ERR_FILE_IO        | Remote file transfer or SCP/SFTP protocol error                                 |

## 4. API routines

This version of the SSH API defines routines for the PTY, RAW, SCP, and SFTP
subsystems. API implementations may define
their own additional implementation-specific routines, as described in the MSX-UNAPI
specification.

Routines are grouped into subsections by related behavior. Each subsection begins with
useful information about its routines. Some routines exchange data with the client
application through a memory buffer. The UNAPI specification allows implementations to
reject buffers in page 1 (4000h-7FFFh), so client software should not use that range
for destination buffers.

### 4.1. Information gathering routines

These routines provide information about the implementation's capabilities, working
parameters, and current state.

### 4.1.1. UNAPI_GET_INFO: Obtain the implementation name and version

- Input:
  - A = 0

- Output:
  - A = Error code
  - HL = Address of the implementation name string
  - DE = API specification version supported. D=primary, E=secondary.
  - BC = API implementation version. B=primary, C=secondary.

This routine is mandatory for all implementations of all UNAPI compliant APIs. It returns
basic information about the implementation itself: the implementation version, the
supported API version, and a pointer to the implementation description string.

The implementation name string must be placed in the same slot or segment of the
implementation code (or in page 3), must be zero terminated, must consist of printable
characters, and must be at most 63 characters long (not including the terminating zero).
Refer to the MSX-UNAPI specification for more details.

**ERROR CODES**

This routine never fails. ERR_OK is always returned.

### 4.1.2. SSH_GET_CAPAB: Get information about the SSH capabilities and features

- Input:
  - A = 1
  - B = Index of information block to retrieve:
    - 1: Capabilities information block 1

- Output:
    -  A = Error code

    When information block 1 is requested:

    - HL = Capabilities flags
    - B = Maximum simultaneous SSH connections supported
    - C = Free SSH connections currently available
    - DE = Maximum data size for command data in SSH functions (SSH_SEND, SSH_RCV, SSH_SCP_READ, SSH_SCP_WRITE, SSH_SFTP_READ, SSH_SFTP_WRITE, SSH_SFTP_READDIR, SSH_KEY_EXPORT, SSH_KEY_IMPORT, and any future data-transfer function). When a caller specifies a larger size in HL, the implementation uses the lower of the two values. (0 = no documented limit)

    No other information blocks are defined yet; the block index leaves room for adding
    them later.

As explained in ["Modularity"](#13-modularity), the SSH UNAPI specification is modular:
implementations may provide only a subset of its functionality. This routine reports the
capabilities actually available in a given implementation, along with working parameters
that may be useful to client applications.

Client applications should retrieve the capabilities flags at startup, before doing any
SSH operation. The flags form a bitfield with one bit for each capability defined by this
specification. A set bit means the capability is available and the client can invoke the
routines that provide it. A clear bit means the capability is not implemented, and
calling an associated routine returns ERR_NOT_IMP. Some routines depend on a capability
only for certain input parameters; each routine description gives the details.

The set of capabilities flags returned when information block 1 is requested is as follows.
Bit 0 is LSB of register L, bit 8 is LSB of register H.

- Bit 0: Supports PTY subsystem
- Bit 1: Supports SFTP subsystem
- Bit 2: Supports SCP subsystem
- Bit 3: Supports RAW connection
- Bit 4: Always set to 0
- Bit 5: Always set to 0
- Bit 6: Always set to 0
- Bit 7: Always set to 0
- Bit 8: Built-in TCP/IP
- Bit 9: Connection pool shared with built-in TCP/IP
- Bit 10: Supports Public Key Authentication (when set, SSH_KEY_GEN, SSH_KEY_INFO, SSH_KEY_DELETE and SSH_KEY_MAP are mandatory)
- Bit 11: Supports Keyboard-Interactive Authentication
- Bit 12: Always set to 0
- Bit 13: Supports host key verification
- Bit 14: Supports Key Import/Export (SSH_KEY_IMPORT and SSH_KEY_EXPORT)
- Bit 15: Always set to 0

SSH can be implemented on a device that already provides TCP/IP UNAPI; in that case
capability bit 8 is set. When bit 8 is clear, the SSH implementation needs a separate
TCP/IP UNAPI device to communicate over the network. If bit 8 is set and bit 9 is also
set, opening an SSH connection reduces the number of free TCP/IP connections, and
opening a TCP/IP connection reduces the number of free SSH connections. Using the
built-in TCP/IP stack internally improves performance.

For most users, PTY is the main reason to want SSH on an MSX. Implementations should
support PTY.

It is also *strongly advised* to implement host key verification. After all, SSH is about
security, and for maximum security you *should* check the public key fingerprint of the
other end to avoid Man In The Middle attacks.

SSH is not feasible using only MSX host capabilities (i.e., a Z80 or R800 processor), so
it is expected that ALL SSH implementations use some form of hardware acceleration.
Ideally, all of it should be offloaded to hardware.

**ERROR CODES**

- ERR_OK

The requested information block has been returned.

- ERR_INV_PARAM

Invalid information block index specified.

### 4.2. SSH common routines

The routines in this section are used by all subsystems (OPEN, CLOSE, ADD_KNOWN_HOST,
AUTH_GET_CHALLENGE, AUTH_RESPOND) or by more than one subsystem (STATE, SEND, RCV).

#### 4.2.1. SSH_OPEN: Open an SSH client connection

- Input:
  - A = 2
  - B = Key ID (0-127) used for public-key authentication; ignored for other authentication methods
  - HL = Address of the parameters block *(a block of at least 44 bytes is recommended)*

- Output:
  - A = Error code
  - B = Connection number

This routine opens a new SSH client connection to a remote server using the information
specified in the parameters block. The format of this block is:

- +0 (4): Remote IP address
- +4 (2): Remote port
- +6 (1): Subsystem:
  - 0: PTY
  - 1: SFTP
  - 2: SCP
  - 4: RAW
- +7 (1): Flags:
  - bit 0: Authentication method (0 = password, 1 = public key). Ignored when bit 2 is set.
  - bit 1: Anonymous Authentication. Cannot be combined with bit 0 (public key)
    or bit 2 (keyboard-interactive).
  - bit 2: Keyboard-Interactive Authentication. When set, the connection enters the
    AuthChallenge state after the SSH handshake, and the application must complete
    authentication using SSH_AUTH_GET_CHALLENGE and SSH_AUTH_RESPOND.
  - bit 3: Reserved for future use. Implementations ignore it.
  - bit 4: Host key verification. When set, the implementation checks the remote
    server's host key against the known hosts list after the SSH handshake. If the
    host key is unknown, SSH_ERR_UNKNOWN_HOST is returned along with a valid
    connection number, and the connection enters state 6 (HostUnknown). See the
    SSH_ERR_UNKNOWN_HOST error description below for more details.
  - bits 5-7: Reserved, must be zero

  The parameters block layout after the flags byte depends on the authentication method:

  For password (bits 0-2 = 000) method:
    +8 (variable):
      - 0 to X: username, zero terminated
      - X to end: password, zero terminated

  For public key (bits 0-2 = 001):
    +8 (variable):
      - 0 to X: username, zero terminated
      - X to end: no credentials follow (the implementation uses the key pair stored at key ID B)

  For keyboard-interactive (bit 2 = 1):
    +8 (variable):
      - 0 to X: username, zero terminated
      - X to end: no password or key follows (only the username is provided)

  When flag bit 4 (host key verification) is set, make sure the parameters block has
  *AT LEAST* 44 bytes available, as the implementation may write the host key fingerprint
  into it.

This routine initiates the SSH connection process. The implementation must establish a
TCP connection to the specified remote IP address and port, perform the SSH handshake,
and authenticate using the provided credentials.
Once the SSH session is established, all operations needed for the requested subsystem
are performed. For PTY, a channel is opened, a pseudo-terminal (PTY) is requested with the
terminal type and window size previously set via SSH_TERM_TYPE and SSH_WIN_SIZE (or the
defaults), and then a remote shell is started. Data can then be exchanged using SSH_SEND
and SSH_RCV for PTY and RAW connections.
For SFTP and SCP subsystems, use the dedicated functions described in their respective
sections. For SFTP and SCP connections, SSH_OPEN performs the connection, handshake, and
authentication only; the first routine for the subsystem starts its operations. SSH_SEND
and SSH_RCV cannot be used on SFTP or SCP connections.

When keyboard-interactive authentication is selected (flag bit 2 set), the authentication
process does not complete within SSH_OPEN. Instead, after the SSH handshake the connection
enters the AuthChallenge (state 5) state. The implementation does not open the SSH channel
or perform any subsystem-specific operations until authentication is completed via the
SSH_AUTH_GET_CHALLENGE and SSH_AUTH_RESPOND routines. The application must poll SSH_STATE
to detect when authentication succeeds (state transitions to Connected) or fails (state
transitions to Error).

When host key verification is selected (flag bit 4 set) the caller *MUST* ensure the
parameters block has at least 44 usable bytes. If SSH_ERR_UNKNOWN_HOST is returned, the
implementation writes the Base64-encoded SHA-256 hash of the remote server's public key
into the parameter block from its start, overwriting any parameters. It calculates the
hash, Base64-encodes it, removes the padding, and writes the result as a NUL-terminated
string.

When host-key verification returns SSH_ERR_UNKNOWN_HOST, the implementation retains the
key ID supplied to SSH_OPEN for the pending connection. If the host key is accepted with
SSH_ADD_KNOWN_HOST, authentication resumes using the key pair stored at that key ID.

When public key authentication is requested (flag bit 0 = 1), the implementation
authenticates using the key pair stored at the key ID supplied in B. If no key pair is
stored at that key ID, SSH_ERR_NO_KEY is returned. For password, anonymous and
keyboard-interactive authentication, B is ignored.

Only one SSH connection can exist per connection number. If the connection is opened
successfully, the returned connection number must be used in all subsequent SSH-related
routine calls.

**ERROR CODES**

- ERR_OK

The SSH connection has been initiated. The returned connection number is valid.

- ERR_NOT_IMP

The implementation does not support the requested subsystem, or public key or
keyboard-interactive authentication was requested but is not supported (see the
corresponding capability flag).

- ERR_INV_PARAM

  - An invalid parameter was specified.
  - A reserved flag was set (bits 5-7).
  - Zero was specified as the remote IP address.
  - A key ID greater than 127 was specified with public-key authentication.

- ERR_NO_NETWORK

No network connectivity is currently available.

- ERR_NO_FREE_CONN

There are no free connections available.

- ERR_NO_CONN

The TCP connection to the remote server could not be established, or the SSH handshake
or authentication failed.

- SSH_ERR_NO_RSS

There is not enough memory on the device handling SSH connections to create a new session.

- SSH_ERR_NO_KEY

Public-key authentication was requested, but no key pair is stored at key ID B.

- SSH_ERR_INV_KEY

The key to be used as password is not in a valid format.

- SSH_ERR_PWD

The key or password used to authenticate the session was not accepted.

- SSH_ERR_PTY_REQ

An error occurred while requesting a shell for PTY.

- SSH_ERR_AUTH_TRY_OTHER

The remote server requires keyboard-interactive authentication but a different
authentication method was requested via the flags field.

- SSH_ERR_BUSY

  Another SSH connection is in the pending-host-key-approval state
  (SSH_ERR_UNKNOWN_HOST was returned and SSH_ADD_KNOWN_HOST has not been called
  yet). Only one connection can be in this state at a time. Close the pending
  connection first.

- SSH_ERR_UNKNOWN_HOST

  Host key verification was requested (flag bit 4 set) and the remote server's host
  key could not be verified against the known hosts list. The connection enters the
  HostUnknown (state 6) state.

  A valid connection number is returned in B. The SSH handshake is kept alive and
  the implementation caches the server's public key hash and the authentication
  credentials provided in the SSH_OPEN call.

The application must retrieve the SHA-256 hash fingerprint null terminated string
of the host public key from the parameters block (see above), and then choose one
of the following actions:

- **Accept the host**: Call SSH_ADD_KNOWN_HOST with the connection number.
  The implementation persists the cached hash to the known hosts list, then resumes
  the connection: authentication, channel opening, and subsystem setup are carried
  out using the credentials from the original SSH_OPEN call. The connection
  transitions to Connected (state 3) on success, or to Error (state 4) on failure.

- **Reject the host**: Call SSH_CLOSE with the connection number. The connection
  is terminated normally.

---

#### 4.2.2. SSH_CLOSE: Close an SSH connection

- Input:
  - A = 3
  - B = Connection number

- Output:
  - A = Error code

This routine closes the specified SSH connection. The SSH session is terminated, and
the connection number is freed. If an SCP file or SFTP file or directory handle is open
on the connection, it is aborted and cleaned up. This routine is valid in any connection
state, including AuthChallenge (state 5) and HostUnknown (state 6).

**ERROR CODES**

- ERR_OK

The SSH connection has been closed.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

---

#### 4.2.3. SSH_STATE: Get the state of an SSH connection

- Input:
  - A = 4
  - B = Connection number

- Output:
  - A = Error code
  - B = Connection state
  - HL = State-dependent value (see description below)

This routine returns information about the current state of an open SSH connection.

The **connection state** value encodes the current state of the SSH session. It will be
one of the following values:

- 0: Closed. No SSH session exists for this connection number
- 1: Connecting. The underlying TCP connection is being established
- 2: Authenticating. TCP connected, SSH handshake and authentication in progress
- 3: Connected. SSH session established, channel open, data can be exchanged
- 4: Error. An error occurred during connection, authentication, or data exchange
- 5: AuthChallenge. SSH session handshake completed. The remote server has sent a
  keyboard-interactive authentication challenge. The application must retrieve it via
  SSH_AUTH_GET_CHALLENGE and respond via SSH_AUTH_RESPOND.
- 6: HostUnknown. SSH handshake completed but the remote server's host key was not
  found in the known hosts list. The application must either accept the host key via
  SSH_ADD_KNOWN_HOST (which resumes the connection) or close the connection via
  SSH_CLOSE.

The meaning of the **HL** register depends on the connection state:

- States 0-2, 4 (Closed, Connecting, Authenticating, Error): Ignore
- State 3 (Connected): For PTY and RAW connections, HL = Number of total available
  incoming bytes that can be retrieved by using the SSH_RCV routine. For SCP and SFTP,
  HL = 0.
- State 5 (AuthChallenge): HL = Buffer size required to call SSH_AUTH_GET_CHALLENGE.
  The application should allocate a buffer of at least this size before calling
  SSH_AUTH_GET_CHALLENGE.
- State 6 (HostUnknown): Ignore

**ERROR CODES**

- ERR_OK

The requested information has been retrieved.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

---

#### 4.2.4. SSH_SEND: Send data to an SSH connection

- Input:
  - A = 5
  - B = Connection number
  - DE = Address of the data to send
  - HL = Data length

- Output:
  - A = Error code

This routine sends data to the SSH channel associated with the specified connection.
This works for PTY and RAW subsystems. For SFTP and SCP connections, use only the
functions designated for the subsystem; this routine returns ERR_CONN_STATE.

The implementation will use the lowest value between the maximum data size (returned
by SSH_GET_CAPAB in DE) and the data length provided by the caller in HL.

**ERROR CODES**

- ERR_OK

The data has been sent to the SSH channel.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The SSH connection is not in the "Connected" state (e.g., it is in AuthChallenge state)
or a failure occurred while sending.

- ERR_BUFFER

Insufficient buffer space to queue the data for sending.

---

#### 4.2.5. SSH_RCV: Receive data from an SSH connection

- Input:
  - A = 6
  - B = Connection number
  - DE = Address for the received data
  - HL = Maximum data size to retrieve

- Output:
  - A = Error code
  - BC = Number of bytes actually retrieved

This routine retrieves incoming data from the SSH channel associated with the specified
connection. This works for PTY and RAW subsystems. For SFTP and SCP connections, use only
the functions designated for the subsystem; this routine returns ERR_CONN_STATE.

The maximum number of bytes that can be retrieved is specified in HL. The actual number
of bytes retrieved is returned in BC. The implementation will use the lowest value between
the maximum data size (returned by SSH_GET_CAPAB in DE) and the buffer length provided
by the caller in HL. If no data is available, ERR_NO_DATA is returned.

**ERROR CODES**

- ERR_OK

Data has been retrieved and copied to the specified address.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The SSH connection is not in the "Connected" state (e.g., it is in AuthChallenge state)
or a failure occurred while reading.

- ERR_NO_DATA

No incoming data is available.

---

#### 4.2.6. SSH_AUTH_GET_CHALLENGE: Get the current keyboard-interactive authentication challenge

- Input:
  - A = 9
  - B = Connection number
  - DE = Address of the caller-provided buffer
  - HL = Maximum buffer size

- Output:
  - A = Error code
  - B = Number of prompts
  - C = Echo flags (bit N set = echo the response for prompt N)
  - BC = Number of bytes written to the buffer (or required size if ERR_BUFFER)

This routine retrieves the current keyboard-interactive authentication challenge from
the remote server for the specified connection. The connection must be in the
AuthChallenge (state 5) state; otherwise, ERR_CONN_STATE is returned.

The challenge data is written to the caller-provided buffer as a sequence of
zero-terminated strings in the following order:

  Name\0Instruction\0Prompt1\0Prompt2\0\0

- **Name**: A short name identifying the challenge (may be empty, i.e., starts with 00h).
- **Instruction**: A longer instruction or banner text (may be empty).
- **Prompt1, Prompt2, ...**: One zero-terminated string for each prompt, in order.
  The number of prompts is returned in register B.
- **Final terminator**: An additional zero byte after the last prompt string.

The **echo flags** in register C indicate, for each prompt, whether the user's response
should be displayed (echoed) as it is typed. If bit N is set, the response to prompt N
should be echoed; if cleared, the response should not be echoed (e.g., for passwords).

If the supplied buffer is too small to hold the complete challenge data, ERR_BUFFER is
returned, no data is consumed from the implementation's internal state, and BC returns
the required buffer size. The caller may retry with a larger buffer. The application can
determine the required size in advance by calling SSH_STATE while the connection is in
AuthChallenge state, which returns the required buffer size in HL.

**ERROR CODES**

- ERR_OK

The challenge data has been written to the buffer.

- ERR_NOT_IMP

Keyboard-interactive authentication is not supported.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the AuthChallenge state.

- ERR_BUFFER

The supplied buffer is too small. BC returns the required size. No data is consumed;
the caller may retry with a larger buffer.

---

#### 4.2.7. SSH_AUTH_RESPOND: Respond to a keyboard-interactive authentication challenge

- Input:
  - A = 10
  - B = Connection number
  - DE = Address of the response block
  - HL = Length of the response block

- Output:
  - A = Error code

This routine sends responses to the current keyboard-interactive authentication
challenge for the specified connection. The connection must be in the AuthChallenge
(state 5) state; otherwise, ERR_CONN_STATE is returned.

The response block format is:

  +0 (1): Number of responses (must match the number of prompts from the challenge)
  +1 (variable): Response string for prompt 1, zero terminated
  ... (variable): Response string for prompt 2, zero terminated
  ... ...
  ... (1): Additional zero terminator (final 00h)

The number of responses must match the number of prompts returned by the last
SSH_AUTH_GET_CHALLENGE call. Each response is provided as a zero-terminated string in
the same order as the prompts.

After sending the responses, the connection state transitions as follows:

- **Connected** (state 3): Authentication succeeded. The implementation completes the
  SSH channel opening and performs the subsystem operations appropriate for the
  subsystem requested in SSH_OPEN (e.g., for PTY, request a pseudo-terminal and start
  the remote shell).
- **AuthChallenge** (state 5): The server has sent another challenge. The application
  should call SSH_AUTH_GET_CHALLENGE again and repeat the process (multi-round
  authentication).
- **Error** (state 4): Authentication failed.

**ERROR CODES**

- ERR_OK

The response has been sent to the server.

- ERR_NOT_IMP

Keyboard-interactive authentication is not supported.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the AuthChallenge state.

- SSH_ERR_PWD

The remote server did not accept the provided responses.

---

#### 4.2.8. SSH_ADD_KNOWN_HOST: Accept an unknown host key and resume connection

- Input:
  - A = 11
  - B = Connection number (returned by SSH_OPEN when SSH_ERR_UNKNOWN_HOST was produced)

- Output:
  - A = Error code

This routine accepts the remote server's host key that was found unknown during
a prior SSH_OPEN call with flag bit 4 set. The implementation persists the
cached host key hash to its known hosts list, then **resumes** the connection
from where it was suspended:

1. The host key hash is added to the persistent known hosts list.
2. Authentication proceeds using the credentials originally provided in SSH_OPEN.
   If public-key authentication was selected, the implementation uses the key ID
   retained from SSH_OPEN and the key pair stored at that key ID.
3. If authentication succeeds, the SSH channel is opened.
4. If a subsystem was requested (PTY, RAW, etc.), the subsystem setup is performed.

After a successful call, the connection transitions to **Connected** (state 3)
and is ready for use as described for the selected subsystem, exactly as if
SSH_OPEN had returned ERR_OK directly.

If any step fails, an appropriate error code is returned and the connection
transitions to **Error** (state 4).

**ERROR CODES**

- ERR_OK

The host key has been accepted, stored in the known hosts list, and the
connection has been fully established. The connection is in Connected state.

- ERR_NOT_IMP

Host key verification is not supported (capability bit 13 not set).

- ERR_NO_CONN

There is no SSH connection open with the specified number, or the connection
is not in the HostUnknown (state 6) state.

- ERR_BUFFER

Implementations with a fixed known-hosts list limit may return this error when
the list is full. Implementations with an unbounded list do not return it.

- ERR_NO_DATA

The host key hash could not be persisted to storage (e.g., filesystem error).

- SSH_ERR_NO_KEY

Public-key authentication was selected by the pending SSH_OPEN, but no key pair is
stored at the retained key ID.

- SSH_ERR_PWD

The key or password used to authenticate the session was not accepted.

- SSH_ERR_PTY_REQ

An error occurred while requesting a shell for PTY.

---

### 4.3. SSH Key Management routines

These routines manage the persistent key store used for public-key authentication.
Key IDs range from 0 to 127. Each key ID is independent: storing, replacing,
exporting, deleting or querying one key does not change the others. Key pairs are
stored persistently by the implementation.

A valid key ID is 0 to 127. Values 128 to 255 are invalid and return ERR_INV_PARAM.

The key ID range does not mean an implementation can store all 128 key pairs at the
same time. The number of key pairs an implementation can store is implementation-
defined and may be smaller than 128. SSH_KEY_MAP reports only populated key IDs;
clear bits include empty and unsupported key IDs.

Storing a key pair at an occupied key ID discards the previous key pair without
warning. This applies when SSH_KEY_GEN is called and when an SSH_KEY_IMPORT starts.
The implementation clears the key ID first, removing the old key pair before it
generates or imports the replacement. Replacing an existing key pair does not require
a free key slot. If generation or import fails after the old key pair was discarded,
the key ID is left empty.

While an import is in progress for a key ID, that key ID is empty. Other operations
selecting it behave as if no key pair were stored, and SSH_KEY_GEN returns
SSH_ERR_BUSY. Only more import chunks can finish that import. Operations on other key
IDs are not affected.

If capability bit 10 (Public Key Authentication) is set in the SSH_GET_CAPAB
capabilities flags, SSH_KEY_GEN, SSH_KEY_INFO, SSH_KEY_DELETE and SSH_KEY_MAP are
mandatory. SSH_KEY_IMPORT and SSH_KEY_EXPORT are optional, indicated by capability
bit 14 (Key Import/Export).

#### 4.3.1. SSH_KEY_GEN: Generate a key pair

- Input:
  - A = 12
  - B = Key ID (0-127)

- Output:
  - A = Error code

This routine generates a new key pair and stores it persistently at the key ID
supplied in B. If a key pair is already stored at that key ID, it is discarded before
generation starts.

It is up to each implementation to determine the key type (e.g., RSA, Ed25519) and
key size that best fits its capabilities.

**ERROR CODES**

- ERR_OK

The key pair has been generated and stored.

- ERR_NOT_IMP

Key generation is not implemented (capability bit 10 not set).

- ERR_INV_PARAM

The key ID is greater than 127.

- SSH_ERR_NO_RSS

There is not enough memory, persistent storage or free key slots to generate and
store the key pair. Any key pair previously stored at the selected key ID was already
discarded, so the key ID is left empty.

- SSH_ERR_BUSY

An import is in progress for the selected key ID.

---

#### 4.3.2. SSH_KEY_EXPORT: Export a key pair

- Input:
  - A = 13
  - B = Key ID (0-127)
  - C = What to export:
    - 0: Private key only
    - 1: Public key only
    - 2: Both (private + public, separated by a zero byte)
  - DE = Address of the output buffer
  - HL = Maximum data size for this chunk

- Output:
  - A = Error code
  - BC = Number of bytes written to the buffer
  - H = Status flags:
    - bit 0: 1 = last block (export complete, no more data available)

This routine exports the selected portion of the key pair stored at key ID B to a
caller-provided buffer. Because keys can be larger than the maximum data per call
(returned by SSH_GET_CAPAB in DE), the export uses an internal cursor and supports
chunked transfer.

The private key is exported exactly as stored internally by the implementation (PEM
format). The public key is exported in OpenSSH Base64 format, extracted from the
stored private key.

On the first call, the implementation initializes the internal export cursor. All
chunks of one export must use the same key ID in B and the same export selection in
C. Changing either before the export completes returns ERR_INV_PARAM. To export
another key or portion, the caller must complete the current export first. Because
BC returns the byte count, the caller must supply B and C again on each chunk call.

The implementation will use the lowest value between the maximum data size (returned
by SSH_GET_CAPAB in DE) and the buffer length provided by the caller in HL.

**ERROR CODES**

- ERR_OK

The data has been written to the buffer.

- ERR_NOT_IMP

Key export is not implemented (capability bit 14 not set).

- SSH_ERR_NO_KEY

No key pair is stored at the selected key ID.

- ERR_BUFFER

Insufficient output buffer space.

- ERR_INV_PARAM

An invalid value was specified for B or C, or B/C changed during an incomplete
export.

---

#### 4.3.3. SSH_KEY_IMPORT: Import a key pair

- Input:
  - A = 14
  - B = Key ID (0-127)
  - C = Control flags:
    - bit 0: 1 = this is the last block (final chunk)
    - bits 1-7: Reserved, must be zero
  - DE = Address of the input buffer with key data
  - HL = Data length of this chunk

- Output:
  - A = Error code

This routine imports a private key file into the key ID selected by B in one or more
chunks. Starting an import discards any key pair already stored at that key ID. The
implementation validates the private key, extracts the public key from it, and stores
both persistently when the final chunk is received. All chunks of one import must use
the same key ID in B. While the import is in progress, the key ID is treated as empty
and only more import chunks can finish it.

If validation or storage fails, the key ID is left empty.

When C bit 0 is 0, the implementation accumulates the data and waits for the next chunk.
When C bit 0 is 1, the implementation finalizes the import, validates the complete
private key, and stores the key pair.

The input data is the raw content of a private key file in a format supported by the
implementation (for example, PEM format with "BEGIN EC PRIVATE KEY",
"BEGIN RSA PRIVATE KEY", or "BEGIN OPENSSH PRIVATE KEY" headers). It is up to each
implementation to document what key types, formats, and sizes it accepts.

The implementation will use the lowest value between the maximum data size (returned
by SSH_GET_CAPAB in DE) and the data length provided by the caller in HL.

**ERROR CODES**

- ERR_OK

The key pair has been imported and stored.

- ERR_NOT_IMP

Key import is not implemented (capability bit 14 not set).

- SSH_ERR_KEY_INV_DATA

The provided private key data is invalid, corrupt, or in an unsupported format.

- ERR_INV_PARAM

An invalid parameter was specified, the key ID is greater than 127, or the key ID
changed during an incomplete import. Changing the key ID discards the incomplete
import.

- ERR_BUFFER

Insufficient buffer space to accumulate the key data.

- SSH_ERR_NO_RSS

There is not enough memory, persistent storage or free key slots to store the key
pair. Any key pair previously stored at the selected key ID was already discarded, so
the key ID is left empty.

---

#### 4.3.4. SSH_KEY_INFO: Get key pair information

- Input:
  - A = 15
  - B = Key ID (0-127)
  - C = Flags byte:
    - bit 0: 1 = include the fingerprint string in the response
    - bits 1-7: reserved, must be zero
  - DE = Address of the fingerprint buffer (must have at least 44 bytes).
    Set to 0 if only checking key presence (flags bit 0 clear).

- Output:
  - A = Error code
  - B = Key status flags:
    - bit 0: 1 = a key pair is currently stored at the selected key ID

This routine returns information about the key pair stored at key ID B. B is
overwritten by the output status flags.

If DE = 0, the routine only checks whether a key pair is stored at that key ID:
ERR_OK is returned and bit 0 of B indicates the result. A valid but empty key ID
returns ERR_OK with bit 0 clear.

If DE is not zero and a key pair is stored, the routine writes the unpadded Base64
SHA-256 public key fingerprint as a null-terminated string to the buffer. The buffer
must have at least 44 bytes.

If DE is not zero and no key pair is stored at that key ID, SSH_ERR_NO_KEY is
returned.

**ERROR CODES**

- ERR_OK

The requested information has been returned.

- ERR_NOT_IMP

Key information is not implemented (capability bit 10 not set).

- ERR_INV_PARAM

The key ID is greater than 127, or reserved bits are set in C.

- SSH_ERR_NO_KEY

DE is not zero and no key pair is stored at the selected key ID.

---

#### 4.3.5. SSH_KEY_MAP: Get installed key bitmap

- Input:
  - A = 32
  - HL = Address of a 16-byte output buffer

- Output:
  - A = Error code

This routine writes a 16-byte bitmap of installed key pairs to the buffer at HL.
All 16 bytes are written. B is not used.

Each bit maps to one key ID. Byte 0 bit 0 is key ID 0, byte 0 bit 7 is key ID 7,
byte 1 bit 0 is key ID 8, and so on up to byte 15 bit 7 for key ID 127. Within each
byte, the least significant bit is the lower key ID and the most significant bit is
the higher key ID.

A set bit means a key pair is stored at that key ID. A clear bit means no key pair
is stored at that key ID.

**ERROR CODES**

- ERR_OK

The key bitmap has been written.

- ERR_NOT_IMP

Public key authentication is not supported (capability bit 10 not set).

---

#### 4.3.6. SSH_KEY_DELETE: Delete a stored key pair

- Input:
  - A = 33
  - B = Key ID (0-127)

- Output:
  - A = Error code

This routine removes the key pair stored at key ID B from persistent storage. After
success, the corresponding bit in SSH_KEY_MAP is clear and operations selecting
that key ID return SSH_ERR_NO_KEY.

SSH connections that have already authenticated are not affected. If key ID B was
retained by a connection waiting for host-key approval, SSH_ADD_KNOWN_HOST returns
SSH_ERR_NO_KEY when it tries to resume authentication.

Deleting a stored key also discards any incomplete export state for that key ID. An
incomplete import has already cleared its key ID, so deleting that ID returns
SSH_ERR_NO_KEY and leaves the import in progress.

If no key pair is stored at key ID B, SSH_ERR_NO_KEY is returned and the key store
is unchanged.

**ERROR CODES**

- ERR_OK

The key pair has been removed.

- ERR_NOT_IMP

Public key authentication is not supported (capability bit 10 not set).

- ERR_INV_PARAM

The key ID is greater than 127.

- SSH_ERR_NO_KEY

No key pair is stored at the selected key ID.

- SSH_ERR_NO_RSS

There is not enough memory or persistent storage to update the key store. The key
pair remains stored.

---

### 4.4. SSH PTY specific routines

#### 4.4.1. SSH_TERM_TYPE: Get/set the SSH terminal type

- Input:
  - A = 7
  - C = Operation:
    - 0: Get the current terminal type
    - 1: Set the terminal type
  - D = Terminal type (only when C=1)

- Output (when C=0):
  - A = Error code
  - D = Terminal type

- Output (when C=1):
  - A = Error code

This routine gets or sets the terminal type string that is sent to the remote SSH server
when requesting a pseudo-terminal (PTY). The terminal type tells the remote server how
to format the output and which control sequences the client terminal understands. The
application calling this function is responsible for actually emulating this terminal type;
the implementation only stores the value and sends it to the remote server.

The following terminal types are defined:

| Value | Description                        |
| ----- | ---------------------------------- |
| 0     | VT-52                              |
| 1     | ANSI (16 colors)                   |
| 2     | xterm                              |
| 3–255 | Reserved for future terminal types |

When a new SSH connection is opened, the terminal type is set to VT-52 (0) by default,
unless it has been explicitly changed before opening the connection. This setting DOES NOT
apply to currently open PTY sessions, only for connections created after setting it. Get
DOES NOT read the currently open PTY session value, but the value set to be used for the
next connection created.

**ERROR CODES**

- ERR_OK

The operation completed successfully.

- ERR_NOT_IMP

There is no PTY subsystem capability.

- ERR_INV_PARAM

  - An invalid value was specified for the operation (C).
  - An invalid terminal type was specified.

---

#### 4.4.2. SSH_WIN_SIZE: Get/set the SSH window size

- Input:
  - A = 8
  - C = Operation:
    - 0: Get the current window size
    - 1: Set the window size
  - H = Number of rows (only when C=1)
  - L = Number of columns (only when C=1)

- Output (when C=0):
  - A = Error code
  - H = Number of rows
  - L = Number of columns

- Output (when C=1):
  - A = Error code

This routine gets or sets the terminal window size (number of rows and columns) that is
sent to the remote SSH server. The server may use this information to format its output
(for example, pagination or line wrapping).

When a new SSH connection is opened, the window size is set to 24 rows and 40 columns
by default, unless it has been explicitly changed before opening the connection. This
setting DOES NOT apply to currently open PTY sessions, only for connections created
after setting it. Get DOES NOT read the currently open PTY session value, but the value
set to be used for the next connection created.

**ERROR CODES**

- ERR_OK

The operation completed successfully.

- ERR_NOT_IMP

There is no PTY subsystem capability.

- ERR_INV_PARAM

  - An invalid value was specified for the operation (C).
  - Zero was specified for rows or columns.

---

### 4.5. SSH SFTP specific routines

SFTP uses one persistent SFTP subsystem channel per SSH connection. SSH_OPEN with
subsystem 1 establishes and authenticates the SSH session; the implementation
initializes the SFTP subsystem before the first SFTP routine is used. If the subsystem
cannot be initialized, the routine that needs it returns SSH_ERR_FILE_IO. SSH_CLOSE
ends the session and closes all SFTP handles on the connection.

The SFTP routines expose the operations needed for common client use cases: opening
and transferring files, seeking within a file for resume, browsing directories, and
basic namespace changes. SFTP packet framing, request correlation, handle encoding and
transfer chunking remain inside the implementation. Clients use connection numbers and
opaque handles only. This keeps client code smaller and leaves internal buffering and
protocol handling to each implementation.

The implementation may keep more than one file and more than one directory open on a
connection. Each successful SSH_SFTP_OPEN or SSH_SFTP_OPENDIR returns an opaque handle
that the client stores and passes to later calls. A handle is a non-zero byte value;
valid handles are assigned by the implementation and remain valid until closed or until
SSH_CLOSE ends the connection. The client is responsible for closing handles it no
longer needs. If the implementation cannot allocate another handle or handle state, it
returns SSH_ERR_NO_RSS.

The implementation does not cache file contents or directory entries. Each READ, WRITE
and READDIR call performs the corresponding remote operation and returns only its
result. Each open file handle keeps its own file position. Each open directory handle
keeps its own enumeration position.

Capability bit 1 in SSH_GET_CAPAB must be set only when all routines in this section
are available. If bit 1 is clear, these routines return ERR_NOT_IMP.

The remote path is passed unchanged to the remote SFTP subsystem as a zero-terminated
string using the syntax accepted by that host. MSX-DOS paths and character sets are
not translated. Directory entry names are returned as raw zero-terminated byte strings
reported by the remote host.

#### 4.5.1. SSH_SFTP_OPEN: Open a remote file for SFTP transfer

- Input:
  - A = 20
  - B = Connection number
  - C = Transfer flags:
    - bit 0: 0 = send file from the MSX to the remote host, 1 = receive file from the remote host
    - bit 1 (send only): 0 = create or replace the remote file (truncate if it exists), 1 = open an existing remote file for writing without truncating it; create it if it does not exist
    - bits 2-7: Reserved, must be zero
  - HL = Address of the SFTP parameter block

- Output:
  - A = Error code
  - B = File handle on success

The parameter block is laid out as follows:

- +0 (8): File size, 64-bit unsigned value, least significant byte first
  - Send: input. Final size of the remote file.
  - Receive: output. File size reported by the remote host.
- +8 (2): Unix permission mode, 16-bit value, least significant byte first
  - Send: input. Permission mode requested for the remote file. If zero, the implementation uses its default mode.
  - Receive: output. Mode reported by the remote host.
- +10 (variable): Remote path, zero-terminated string
  - Send: input. Complete remote destination path.
  - Receive: input. Complete remote source path.

For a send operation, the declared file size is the final file size. The file starts at
position 0. The client may use SSH_SFTP_SEEK to change the position, for example to
resume an existing remote file opened with bit 1 set. On a successful SSH_SFTP_CLOSE,
the remote file is made exactly the declared file size; if an existing file opened
with bit 1 is longer, it is truncated to that size.

For a receive operation, the file size and mode fields are filled from the remote host
before the routine returns. The file starts at position 0. The client may use
SSH_SFTP_SEEK to continue from a nonzero position.

On success, one SFTP file handle is open on the connection. The remote path is passed
unchanged using the syntax accepted by the remote host.

**ERROR CODES**

- ERR_OK

The file has been opened. B contains the file handle.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3).

- ERR_INV_PARAM

Reserved flag bits are set, bit 1 is set for a receive operation, the remote path is
empty, or the parameter block is invalid.

- SSH_ERR_NO_RSS

There is not enough memory or handle state to open the file.

- SSH_ERR_FILE_NOT_FOUND

The remote file does not exist (receive operation).

- SSH_ERR_FILE_PERM

Access to the remote file was denied.

- SSH_ERR_FILE_IO

The remote SFTP operation, SFTP subsystem initialization, or file protocol failed.

#### 4.5.2. SSH_SFTP_READ: Read data from an open SFTP file

- Input:
  - A = 21
  - B = Connection number
  - C = File handle
  - DE = Address of the destination buffer
  - HL = Maximum number of bytes to read

- Output:
  - A = Error code
  - BC = Number of bytes read

This routine reads from the current file position of a file opened for receive and
advances the position by the number of bytes read. The current position starts at zero
and can be changed with SSH_SFTP_SEEK. It is valid only while a receive SFTP file is
open on the specified handle.

The implementation uses the lower of HL and the maximum data size returned by
SSH_GET_CAPAB in DE. It also limits the read to the remaining declared file size. A
call may return fewer bytes than requested. Once the current position reaches the
declared file size, the routine returns ERR_OK with BC = 0. As noted in section 4, the
destination buffer must not be in page 1.

**ERROR CODES**

- ERR_OK

Data has been read and copied to the destination buffer. BC = 0 means the declared end
of file has been reached.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3), the file handle is not open, or
the handle is not a receive file.

- ERR_NO_DATA

No data is available yet and the end of the file has not been reached. The client may
retry.

- SSH_ERR_FILE_IO

The remote SFTP operation or file protocol failed.

#### 4.5.3. SSH_SFTP_WRITE: Write data to an open SFTP file

- Input:
  - A = 22
  - B = Connection number
  - C = File handle
  - DE = Address of the source data
  - HL = Number of bytes to write

- Output:
  - A = Error code
  - BC = Number of bytes written

This routine writes at the current file position of a file opened for send and advances
the position by the number of bytes written. The current position starts at zero and
can be changed with SSH_SFTP_SEEK. It is valid only while a send SFTP file is open on
the specified handle.

The implementation uses the lower of HL and the maximum data size returned by
SSH_GET_CAPAB in DE. A call may accept fewer bytes than provided; BC reports how many
bytes were accepted. The client advances its source buffer by BC and retries the rest.
A write that would extend beyond the declared file size returns ERR_INV_OPER and writes
no data. If HL is zero, the routine returns ERR_OK with BC = 0.

**ERROR CODES**

- ERR_OK

One or more bytes have been written, or HL was zero.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3), the file handle is not open, or
the handle is not a send file.

- ERR_NO_DATA

No bytes were accepted yet. BC = 0 and the client may retry.

- ERR_BUFFER

The implementation cannot queue data at this time. BC = 0 and the client may retry.

- ERR_INV_OPER

The write would extend beyond the declared file size.

- SSH_ERR_FILE_IO

The remote SFTP operation or file protocol failed.

#### 4.5.4. SSH_SFTP_CLOSE: Close an SFTP file

- Input:
  - A = 23
  - B = Connection number
  - C = File handle

- Output:
  - A = Error code

This routine finishes the file transfer and releases the handle. It is valid only while
the specified SFTP file handle is open.

For both send and receive operations, the transfer is complete when the current file
position equals the declared file size. For a send operation, the client may seek over
bytes that already exist in an existing remote file; the client is responsible for
ensuring those bytes match the intended final content. For a receive operation, the
client is responsible for the local file prefix when reading from a nonzero position.
If the current position is not equal to the declared file size, the transfer is
aborted and SSH_ERR_FILE_IO is returned.

After this routine returns, whether it succeeded or failed, the file handle is no
longer open. The connection stays open in the Connected state; other handles and
directory enumerations are not affected.

**ERROR CODES**

- ERR_OK

The file transfer completed and the file has been closed.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3), or the file handle is not open.

- SSH_ERR_FILE_IO

The transfer was incomplete, or the remote SFTP operation failed.

#### 4.5.5. SSH_SFTP_SEEK: Set the file position

- Input:
  - A = 24
  - B = Connection number
  - C = File handle
  - HL = Address of the 8-byte unsigned file position, least significant byte first

- Output:
  - A = Error code

This routine sets the current position of an open SFTP file. The position is absolute
from the start of the file. It does not transfer data and does not verify the content
of the remote file or local file.

The position must be in the range zero to the declared file size. For a send file,
the client is responsible for ensuring that any bytes before a forward seek position
already exist in the remote file and match the intended final content. It is valid
only while an SFTP file handle is open.

**ERROR CODES**

- ERR_OK

The file position has been changed.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3), or the file handle is not open.

- ERR_INV_PARAM

The requested position is greater than the declared file size, or the position block is
invalid.

#### 4.5.6. SSH_SFTP_OPENDIR: Open a remote directory for enumeration

- Input:
  - A = 25
  - B = Connection number
  - HL = Address of the zero-terminated remote directory path

- Output:
  - A = Error code
  - B = Directory handle on success

This routine opens a directory enumeration and returns an opaque directory handle. The
connection may have several file and directory handles open at the same time. Directory
handles are independent of file handles. The implementation does not read or cache the
directory contents when this routine is called. The remote path is passed unchanged
using the syntax accepted by the remote host.

**ERROR CODES**

- ERR_OK

The directory has been opened. B contains the directory handle.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3).

- ERR_INV_PARAM

The remote directory path is empty.

- SSH_ERR_NO_RSS

There is not enough memory or handle state to open the directory enumeration.

- SSH_ERR_FILE_NOT_FOUND

The remote directory does not exist.

- SSH_ERR_FILE_PERM

Access to the remote directory was denied.

- SSH_ERR_FILE_IO

The remote SFTP operation or directory protocol failed.

#### 4.5.7. SSH_SFTP_READDIR: Read the next directory entry

- Input:
  - A = 26
  - B = Connection number
  - C = Directory handle
  - DE = Address of the destination buffer
  - HL = Maximum number of bytes to write to the destination buffer

- Output:
  - A = Error code
  - BC = Number of bytes written, or required buffer size on ERR_BUFFER

This routine returns the next entry from the directory handle. Each successful call
returns one entry; BC = 0 with ERR_OK means there are no more entries. Directory entries
may include `.` and `..`; the client must skip them if desired. The implementation does
not cache a list of directory entries.

An entry starts with a 16-byte fixed header, followed by a zero-terminated name:

- +0 (1): Attribute flags:
  - bit 0: file size field is valid
  - bit 1: permission mode field is valid
  - bit 2: modification time field is valid
  - bits 3-7: Reserved, zero
- +1 (1): Entry type:
  - 0 = unknown
  - 1 = regular file
  - 2 = directory
  - 3 = symbolic link
  - 4 = other
- +2 (8): File size, 64-bit unsigned value, least significant byte first. Zero if unavailable.
- +10 (2): Unix permission mode, 16-bit value, least significant byte first. Zero if unavailable.
- +12 (4): Last modification time, 32-bit unsigned value, least significant byte first,
  in seconds since the Unix epoch. Zero if unavailable.
- +16 (variable): Entry name, zero-terminated raw byte string.

BC includes the fixed header and the terminating NUL. Names are returned as raw byte
strings reported by the remote host and are not translated. The destination buffer must
not be in page 1.

If HL is zero, the routine returns ERR_INV_PARAM. If the next entry does not fit in HL
bytes, the routine returns ERR_BUFFER, copies no data, leaves the entry pending, and
sets BC to the number of bytes required for that entry. The client may retry with a
larger buffer.

**ERROR CODES**

- ERR_OK

One entry has been copied to the destination buffer, or BC = 0 means the end of the
directory has been reached.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3), or the directory handle is not
open.

- ERR_INV_PARAM

The maximum buffer size in HL is zero.

- ERR_NO_DATA

No directory entry is available yet. The client may retry.

- ERR_BUFFER

The buffer is too small for the next entry. The entry remains pending and BC contains
the required number of bytes.

- SSH_ERR_FILE_IO

The remote SFTP operation or directory protocol failed.

#### 4.5.8. SSH_SFTP_CLOSEDIR: Close a directory enumeration

- Input:
  - A = 27
  - B = Connection number
  - C = Directory handle

- Output:
  - A = Error code

This routine closes the specified directory enumeration and releases its handle. It
does not affect any open file handle. After this routine returns, whether it succeeded
or failed, the directory handle is no longer open.

**ERROR CODES**

- ERR_OK

The directory enumeration has been closed.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3), or the directory handle is not
open.

- SSH_ERR_FILE_IO

The remote SFTP operation or directory protocol failed.

#### 4.5.9. SSH_SFTP_MKDIR: Create a remote directory

- Input:
  - A = 28
  - B = Connection number
  - HL = Address of the SFTP directory parameter block

The parameter block is laid out as follows:

- +0 (2): Unix permission mode, 16-bit value, least significant byte first.
  If zero, the implementation uses its default mode.
- +2 (variable): Remote directory path, zero-terminated string.

- Output:
  - A = Error code

This routine creates a directory at the remote path. Parent directories are not created
automatically. The remote path is passed unchanged using the syntax accepted by the
remote host.

**ERROR CODES**

- ERR_OK

The directory has been created.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3).

- ERR_INV_PARAM

The remote directory path is empty or the parameter block is invalid.

- SSH_ERR_FILE_NOT_FOUND

A parent directory does not exist.

- SSH_ERR_FILE_PERM

Access to the remote directory was denied.

- SSH_ERR_FILE_IO

The remote SFTP operation or directory protocol failed.

#### 4.5.10. SSH_SFTP_RMDIR: Remove a remote directory

- Input:
  - A = 29
  - B = Connection number
  - HL = Address of the zero-terminated remote directory path

- Output:
  - A = Error code

This routine removes an empty remote directory. The remote path is passed unchanged
using the syntax accepted by the remote host.

**ERROR CODES**

- ERR_OK

The directory has been removed.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3).

- ERR_INV_PARAM

The remote directory path is empty.

- SSH_ERR_FILE_NOT_FOUND

The remote directory does not exist.

- SSH_ERR_FILE_PERM

Access to the remote directory was denied.

- SSH_ERR_FILE_IO

The remote SFTP operation or directory protocol failed.

#### 4.5.11. SSH_SFTP_REMOVE: Delete a remote file

- Input:
  - A = 30
  - B = Connection number
  - HL = Address of the zero-terminated remote file path

- Output:
  - A = Error code

This routine deletes a remote file. The remote path is passed unchanged using the syntax
accepted by the remote host.

**ERROR CODES**

- ERR_OK

The file has been removed.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3).

- ERR_INV_PARAM

The remote file path is empty.

- SSH_ERR_FILE_NOT_FOUND

The remote file does not exist.

- SSH_ERR_FILE_PERM

Access to the remote file was denied.

- SSH_ERR_FILE_IO

The remote SFTP operation or file protocol failed.

#### 4.5.12. SSH_SFTP_RENAME: Rename or move a remote file or directory

- Input:
  - A = 31
  - B = Connection number
  - HL = Address of the zero-terminated old remote path
  - DE = Address of the zero-terminated new remote path

- Output:
  - A = Error code

This routine renames or moves the old remote path to the new remote path. Both paths are
passed unchanged using the syntax accepted by the remote host. Whether an existing
destination is replaced depends on the remote host.

**ERROR CODES**

- ERR_OK

The entry has been renamed or moved.

- ERR_NOT_IMP

The SFTP capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3).

- ERR_INV_PARAM

Either remote path is empty.

- SSH_ERR_FILE_NOT_FOUND

The old path does not exist.

- SSH_ERR_FILE_PERM

Access to a remote path was denied.

- SSH_ERR_FILE_IO

The remote SFTP operation or file protocol failed.

### 4.6. SSH SCP specific routines

These routines move one remote file at a time over an SSH connection opened with
subsystem 2 (SCP). SSH_OPEN establishes and authenticates the SSH session; SSH_CLOSE
ends it. SSH_SCP_OPEN and SSH_SCP_CLOSE open and close one remote file. After
SSH_SCP_CLOSE, the SSH connection stays open and may sit idle until the next file is
opened or the connection is closed.

SCP has no directory listing, attribute query, seek, or resume support. The path passed
to SSH_SCP_OPEN names one remote file. A client that needs several files repeats the
open, transfer, and close sequence over the same SSH connection. Wildcard expansion and
recursive directory transfer are outside this version of the API.

Capability bit 2 in SSH_GET_CAPAB must be set only when all routines in this section are
available. If the bit is clear, these routines return ERR_NOT_IMP.

#### 4.6.1. SSH_SCP_OPEN: Open a remote file for SCP transfer

- Input:
  - A = 16
  - B = Connection number
  - C = Transfer flags:
    - bit 0: 0 = send file from the MSX to the remote host, 1 = receive file from the remote host
    - bits 1-7: Reserved, must be zero
  - HL = Address of the SCP parameter block

The parameter block is laid out as follows:

- +0 (8): File size, 64-bit unsigned value, least significant byte first
  - Send: input. Exact number of bytes the client will send.
  - Receive: output. Filled by the implementation with the size reported by the remote host.
- +8 (2): Unix permission mode, 16-bit value, least significant byte first
  - Send: input. Permission mode requested for the remote file. If zero, the implementation uses its default mode.
  - Receive: output. Filled by the implementation with the mode reported by the remote host.
- +10 (variable): Remote path, zero-terminated string
  - Send: input. Complete remote destination path.
  - Receive: input. Complete remote source path.

The remote path is passed to the SCP side on the remote host. It must use the syntax
accepted by that host and its SCP implementation; MSX-DOS file names and paths are not
translated. The routine does not modify the path string.

On success, one SCP file is open on the connection in the selected direction. A
connection can have only one SCP file open at a time. For a send operation, the client
must write exactly the number of bytes declared in the file size field. For a receive
operation, the size and mode fields are filled before the routine returns.

**ERROR CODES**

- ERR_OK

The file has been opened.

- ERR_NOT_IMP

The SCP subsystem capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3), or an SCP file is already open
on this connection.

- ERR_INV_PARAM

Reserved flag bits are set, or the remote path is empty.

- SSH_ERR_NO_RSS

There is not enough memory to open the file transfer.

- SSH_ERR_FILE_NOT_FOUND

The remote file does not exist (receive operation).

- SSH_ERR_FILE_PERM

Access to the remote file was denied.

- SSH_ERR_FILE_IO

The remote SCP operation failed.

#### 4.6.2. SSH_SCP_READ: Read data from an open SCP file

- Input:
  - A = 17
  - B = Connection number
  - DE = Address of the destination buffer
  - HL = Maximum number of bytes to read

- Output:
  - A = Error code
  - BC = Number of bytes read

This routine reads sequentially from the current file opened for receive. It is valid
only while a receive SCP file is open on the connection.

The implementation uses the lower of the value in HL and the maximum data size returned
by SSH_GET_CAPAB in DE. A call may return fewer bytes than requested. Once all bytes of
the file have been read, the routine returns ERR_OK with BC = 0. As noted in section 4,
the destination buffer must not be in page 1.

**ERROR CODES**

- ERR_OK

Data has been read and copied to the destination buffer. BC = 0 means the end of the file
has been reached.

- ERR_NOT_IMP

The SCP subsystem capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3), no SCP file is open, or the open
file is a send file.

- ERR_NO_DATA

No data was available before the implementation timeout and the end of the file has not
been reached. The client may retry the call.

- SSH_ERR_FILE_IO

The remote file transfer or SCP protocol failed.

#### 4.6.3. SSH_SCP_WRITE: Write data to an open SCP file

- Input:
  - A = 18
  - B = Connection number
  - DE = Address of the source data
  - HL = Number of bytes to write

- Output:
  - A = Error code
  - BC = Number of bytes written

This routine writes sequentially to the current file opened for send. It is valid only
while a send SCP file is open on the connection.

The implementation uses the lower of the value in HL and the maximum data size returned
by SSH_GET_CAPAB in DE. A call may accept fewer bytes than provided; BC reports how many
bytes were accepted. The client advances the source buffer by BC and retries the rest.
The total number of bytes written must not exceed the file size declared in SSH_SCP_OPEN;
a write that would exceed that size returns ERR_INV_OPER and writes no data. If HL is
zero, the routine returns ERR_OK with BC = 0.

**ERROR CODES**

- ERR_OK

One or more bytes have been written, or HL was zero.

- ERR_NOT_IMP

The SCP subsystem capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

The connection is not in the Connected state (state 3), no SCP file is open, or the open
file is a receive file.

- ERR_NO_DATA

No bytes were accepted before the implementation timeout. BC = 0 and the client may
retry.

- ERR_BUFFER

The implementation cannot queue data at this time. BC = 0 and the client may retry.

- ERR_INV_OPER

The write would exceed the declared file size.

- SSH_ERR_FILE_IO

The remote file transfer or SCP protocol failed.

#### 4.6.4. SSH_SCP_CLOSE: Close the current SCP file

- Input:
  - A = 19
  - B = Connection number

- Output:
  - A = Error code

This routine finishes the current SCP file transfer and releases its state. It is valid
only while an SCP file is open on the connection.

For a send operation, the client must have written exactly the declared number of bytes.
If fewer bytes were sent, the transfer is aborted and SSH_ERR_FILE_IO is returned. For a
receive operation, the transfer is complete once all declared bytes have been read;
closing the file before that aborts the transfer and returns SSH_ERR_FILE_IO.

After this routine returns, whether it succeeded or failed, no SCP file is open on the
connection. If the SSH connection is still in the Connected state (state 3), it stays
open for another SSH_SCP_OPEN call or SSH_CLOSE. The implementation manages any
underlying SCP channel; SSH_SCP_CLOSE does not close the SSH connection itself.

**ERROR CODES**

- ERR_OK

The file transfer completed and the file has been closed.

- ERR_NOT_IMP

The SCP subsystem capability is not available.

- ERR_NO_CONN

There is no SSH connection open with the specified number.

- ERR_CONN_STATE

No SCP file is open on the connection.

- SSH_ERR_FILE_IO

The transfer was incomplete, or the remote SCP operation failed.

### 4.7. Usage examples

#### 4.7.1. Keyboard-interactive authentication example

The sequence diagram below shows a keyboard-interactive authentication session:

```mermaid
sequenceDiagram
    participant App as Application
    participant Impl as SSH Implementation
    participant Server as Remote Server

    App->>Impl: SSH_OPEN(bit2=1, user)
    Impl-->>App: ERR_OK, conn=B
    Impl->>Server: TCP connect
    Server-->>Impl: TCP established
    Impl->>Server: SSH handshake
    Server-->>Impl: handshake done
    Impl->>Server: "none" auth probe
    Server-->>Impl: keyboard-interactive challenge
    App->>Impl: SSH_STATE(conn)
    Impl-->>App: B=5 (AuthChallenge), HL=n
    App->>Impl: SSH_AUTH_GET_CHALLENGE(conn)
    Impl-->>App: prompts, echo_flags, data
    Note over App: Display: Name, Instruction<br/>For each prompt: print prompt string, read user input<br/>Build response block
    App->>Impl: SSH_AUTH_RESPOND(conn, resp)
    Impl->>Server: responses
    Server-->>Impl: auth result
    App->>Impl: SSH_STATE(conn)
    Impl-->>App: state
    Note over App: If state == AuthChallenge: goto GET_CHALLENGE<br/>If state == Connected: use SSH_SEND/SSH_RCV<br/>If state == Error: abort
```

The C code below shows the same flow. Routines are written as function calls for
clarity; real UNAPI calls use registers.

```c
/*
 * Example: keyboard-interactive SSH login.
 * Assumes SSH_OPEN was called with bit 2 set and returned conn.
 * Assumes terminal type and window size were configured beforehand.
 */

struct ssh_open_params {
    uint32_t ip;          // +0: remote IP address
    uint16_t port;        // +4: remote port
    uint8_t  subsystem;   // +6: subsystem (0 = PTY)
    uint8_t  flags;       // +7: flags (bit 2 = keyboard-interactive)
    char     username[];  // +8: zero-terminated username
};

uint8_t ssh_login_keyboard_interactive(uint8_t conn)
{
    uint8_t  challenge_buf[512];
    uint8_t  response_buf[256];
    uint8_t  state, num_prompts, echo_flags;
    uint16_t size;

    while (1) {
        // Check connection state
        state = ssh_state(conn);  // A = 4

        if (state == STATE_CONNECTED) {
            // PTY + shell ready, proceed with data exchange
            return ERR_OK;
        }

        if (state == STATE_ERROR) {
            return SSH_ERR_PWD;
        }

        if (state != STATE_AUTH_CHALLENGE) {
            // Still connecting or authenticating, wait
            continue;
        }

        // Retrieve the challenge
        num_prompts = ssh_auth_get_challenge(
            conn,
            challenge_buf,
            sizeof(challenge_buf),
            &echo_flags,
            &size
        );

        if (num_prompts == 0) {
            return ERR_CONN_STATE;
        }

        // Parse: Name\0 Instruction\0 Prompt1\0 Prompt2\0 \0
        char *name        = (char *)challenge_buf;
        char *instruction = name + strlen(name) + 1;
        char *prompt_ptr  = instruction + strlen(instruction) + 1;

        // Display challenge info
        if (name[0] != '\0')
            printf("%s\n", name);
        if (instruction[0] != '\0')
            printf("%s\n", instruction);

        // Build response block
        response_buf[0] = num_prompts;   // count byte
        uint8_t *resp_ptr = response_buf + 1;

        for (uint8_t i = 0; i < num_prompts; i++) {
            uint8_t echo = (echo_flags >> i) & 1;

            printf("%s: ", prompt_ptr);

            if (echo) {
                // Echo input (e.g., username)
                gets((char *)resp_ptr);
            } else {
                // No echo (e.g., password)
                get_password_no_echo((char *)resp_ptr);
                printf("\n");
            }

            resp_ptr += strlen((char *)resp_ptr) + 1;
            prompt_ptr += strlen(prompt_ptr) + 1; // next prompt string
        }

        *resp_ptr++ = '\0';  // final terminator

        // Send responses
        uint8_t err = ssh_auth_respond(conn, response_buf);
        if (err != ERR_OK)
            return err;

        // Loop: check state again (Connected, AuthChallenge, or Error)
    }
}
```

#### 4.7.2. SCP receive, single file

This chart uses the regular SSH routines for the session and the SCP file routines to
receive one remote file. The remote path is a zero-terminated string; for example
`/home/ducasp/file.txt` on a Unix-like host or `C:/temp/file.txt` on a Windows host.

```mermaid
flowchart TD
    A([Start]) --> B["SSH_OPEN<br/>subsystem = 2 (SCP)<br/>connect and authenticate"]
    B --> BQ{"ERR_OK?"}
    BQ -->|no| BX([Handle SSH error])
    BQ -->|yes| C["SSH_SCP_OPEN<br/>C bit 0 = 1 (receive)<br/>parameter block path = remote file"]
    C --> CQ{"ERR_OK?"}
    CQ -->|no| Z["SSH_CLOSE"]
    CQ -->|yes| D["Open local MSX file for writing"]
    D --> E["SSH_SCP_READ<br/>DE = buffer, HL = max chunk"]
    E --> EQ{"ERR_NO_DATA?"}
    EQ -->|yes| E
    EQ -->|no| EQ2{"ERR_OK and BC > 0?"}
    EQ2 -->|yes| F["Write BC bytes to local MSX file"]
    F --> E
    EQ2 -->|no| EQ3{"ERR_OK and BC = 0 (EOF)?"}
    EQ3 -->|yes| G["Close local MSX file"]
    EQ3 -->|no| ERR["Close local MSX file<br/>SSH_SCP_CLOSE (cleanup)<br/>SSH_CLOSE"]
    G --> H["SSH_SCP_CLOSE<br/>finish current file"]
    H --> Z
    Z --> End([End])
```

#### 4.7.3. SCP receive, multiple files

Each file gets its own `SSH_SCP_OPEN` and `SSH_SCP_CLOSE` pair. The SSH session stays
open between files and may sit idle while the next remote path is selected.

```mermaid
flowchart TD
    A([Start]) --> B["SSH_OPEN<br/>subsystem = 2 (SCP)<br/>connect and authenticate"]
    B --> BQ{"ERR_OK?"}
    BQ -->|no| BX([Handle SSH error])
    BQ -->|yes| N["Select next remote file path<br/>(from the client's file list)"]
    N --> M{"More files?"}
    M -->|no| Z["SSH_CLOSE"]
    M -->|yes| C["SSH_SCP_OPEN<br/>C bit 0 = 1 (receive)<br/>path = current remote file"]
    C --> CQ{"ERR_OK?"}
    CQ -->|no| N
    CQ -->|yes| D["Open local MSX file for writing"]
    D --> E["SSH_SCP_READ<br/>DE = buffer, HL = max chunk"]
    E --> EQ{"ERR_NO_DATA?"}
    EQ -->|yes| E
    EQ -->|no| EQ2{"ERR_OK and BC > 0?"}
    EQ2 -->|yes| F["Write BC bytes to local MSX file"]
    F --> E
    EQ2 -->|no| EQ3{"ERR_OK and BC = 0 (EOF)?"}
    EQ3 -->|yes| G["Close local MSX file<br/>SSH_SCP_CLOSE (finish current file)"]
    G --> N
    EQ3 -->|no| X["Close local MSX file<br/>SSH_SCP_CLOSE (abort current file)"]
    X --> N
    Z --> End([End])
```

#### 4.7.4. SCP send, single file

To send a file, get its size from the local MSX file before `SSH_SCP_OPEN` so the
parameter block declares the exact number of bytes that will be written. The remote path
names the complete destination file.

```mermaid
flowchart TD
    A([Start]) --> B["SSH_OPEN<br/>subsystem = 2 (SCP)<br/>connect and authenticate"]
    B --> BQ{"ERR_OK?"}
    BQ -->|no| BX([Handle SSH error])
    BQ -->|yes| F["Open local MSX file for reading<br/>read its file size"]
    F --> FQ{"Open OK?"}
    FQ -->|no| Z["SSH_CLOSE"]
    FQ -->|yes| G["Fill parameter block:<br/>file size, mode, remote destination path"]
    G --> C["SSH_SCP_OPEN<br/>C bit 0 = 0 (send)"]
    C --> CQ{"ERR_OK?"}
    CQ -->|no| X["Close local MSX file"]
    X --> Z
    CQ -->|yes| H["Read next chunk from local MSX file"]
    H --> HQ{"End of local file?"}
    HQ -->|yes| I["Close local MSX file"]
    I --> J["SSH_SCP_CLOSE<br/>verify declared bytes were sent"]
    J --> Z
    HQ -->|no| K["SSH_SCP_WRITE<br/>DE = buffer, HL = chunk length"]
    K --> KQ{"ERR_NO_DATA or ERR_BUFFER?"}
    KQ -->|yes| K
    KQ -->|no| KQ2{"ERR_OK and BC > 0?"}
    KQ2 -->|no| ERR["Close local MSX file<br/>SSH_SCP_CLOSE (abort)<br/>SSH_CLOSE"]
    KQ2 -->|yes| L["Advance buffer by BC<br/>keep remaining bytes for next write"]
    L --> KQ3{"All bytes of chunk written?"}
    KQ3 -->|no| K
    KQ3 -->|yes| H
    Z --> End([End])
```

#### 4.7.5. SCP send, multiple files

The SSH session stays open between files. Repeat the open, write, and close steps for
each local file, then close the SSH session.

```mermaid
flowchart TD
    A([Start]) --> B["SSH_OPEN<br/>subsystem = 2 (SCP)<br/>connect and authenticate"]
    B --> BQ{"ERR_OK?"}
    BQ -->|no| BX([Handle SSH error])
    BQ -->|yes| N["Select next local MSX file to send"]
    N --> M{"More local files?"}
    M -->|no| Z["SSH_CLOSE"]
    M -->|yes| F["Open local MSX file<br/>read its file size"]
    F --> FQ{"Open OK?"}
    FQ -->|no| N
    FQ -->|yes| G["Fill parameter block:<br/>file size, mode, remote destination path"]
    G --> C["SSH_SCP_OPEN<br/>C bit 0 = 0 (send)"]
    C --> CQ{"ERR_OK?"}
    CQ -->|no| X["Close local MSX file"]
    X --> N
    CQ -->|yes| H["SSH_SCP_WRITE chunk loop<br/>until all declared bytes are sent"]
    H --> HQ{"Transfer OK?"}
    HQ -->|no| X2["Close local MSX file<br/>SSH_SCP_CLOSE (abort current file)"]
    X2 --> N
    HQ -->|yes| I["Close local MSX file<br/>SSH_SCP_CLOSE (finish current file)"]
    I --> N
    Z --> End([End])
```

#### 4.7.6. SFTP file handles and file transfer

The SFTP READ and WRITE loops follow the SCP examples in sections 4.7.2 and 4.7.4.
The differences are:

- SSH_OPEN uses subsystem 1 (SFTP).
- SSH_SFTP_OPEN returns the file handle in B; the client stores it.
- SSH_SFTP_READ and SSH_SFTP_WRITE take the file handle in C.
- SSH_SFTP_CLOSE takes the file handle in C and checks that the file position equals
  the declared file size.
- SSH_SFTP_SEEK changes the file position for resume.

The sequence diagram below shows the file handle lifecycle:

```mermaid
sequenceDiagram
    participant App as Application
    participant Impl as SSH Implementation
    participant Server as Remote SFTP Server

    App->>Impl: SSH_OPEN (subsystem = 1, SFTP)
    Impl-->>App: ERR_OK, conn = B

    App->>Impl: SSH_SFTP_OPEN (conn, receive, remote path)
    Impl->>Server: Open remote file
    Server-->>Impl: Remote file handle
    Impl-->>App: ERR_OK, file handle = B

    App->>Impl: SSH_SFTP_READ (conn, file handle, buffer, max)
    Impl->>Server: Read file at current position
    Server-->>Impl: Data or end of file
    Impl-->>App: ERR_OK, BC bytes (BC = 0 at EOF)

    Note over App: READ and WRITE loops follow SCP examples 4.7.2 and 4.7.4<br/>with the file handle in C and per-handle file positions

    App->>Impl: SSH_SFTP_SEEK (conn, file handle, offset block)
    Impl-->>App: ERR_OK

    App->>Impl: SSH_SFTP_CLOSE (conn, file handle)
    Impl->>Server: Close remote file
    Server-->>Impl: Status
    Impl-->>App: ERR_OK

    App->>Impl: SSH_CLOSE (conn)
    Impl-->>App: ERR_OK
```

#### 4.7.7. Directory listing while a file is open

File and directory handles are independent. The client may interleave file transfer calls
and directory enumeration calls, as shown here.

```mermaid
sequenceDiagram
    participant App as Application
    participant Impl as SSH Implementation
    participant Server as Remote SFTP Server

    App->>Impl: SSH_OPEN (subsystem = 1, SFTP)
    Impl-->>App: ERR_OK, conn = B

    App->>Impl: SSH_SFTP_OPEN (conn, receive, /remote/file.bin)
    Impl->>Server: Open file
    Server-->>Impl: Remote file handle
    Impl-->>App: ERR_OK, file handle F = B

    App->>Impl: SSH_SFTP_READ (conn, F, buffer, max)
    Impl->>Server: Read next file data
    Server-->>Impl: Data
    Impl-->>App: ERR_OK, BC bytes

    App->>Impl: SSH_SFTP_OPENDIR (conn, /remote/dir)
    Impl->>Server: Open directory
    Server-->>Impl: Remote directory handle
    Impl-->>App: ERR_OK, directory handle D = B

    loop Until ERR_OK with BC = 0
        App->>Impl: SSH_SFTP_READDIR (conn, D, buffer, max)
        Impl->>Server: Read next directory entry
        Server-->>Impl: Entry or end of directory
        Impl-->>App: ERR_OK, BC entry bytes (BC = 0 at end)
        Note over App: Parse entry<br/>Skip "." and ".." if present
    end

    App->>Impl: SSH_SFTP_CLOSEDIR (conn, D)
    Impl->>Server: Close directory
    Server-->>Impl: Status
    Impl-->>App: ERR_OK

    App->>Impl: SSH_SFTP_READ (conn, F, buffer, max)
    Impl->>Server: Continue reading file at saved position
    Server-->>Impl: Data
    Impl-->>App: ERR_OK, BC bytes

    Note over App: F and D are independent handles.<br/>Other file and directory calls may be interleaved until each handle is closed.

    App->>Impl: SSH_SFTP_CLOSE (conn, F)
    Impl-->>App: ERR_OK

    App->>Impl: SSH_CLOSE (conn)
    Impl-->>App: ERR_OK
```

#### 4.7.8. SFTP resume with seek

The client decides whether the local file and the remote file are the same version. The
implementation does not compare file contents. This flow also applies after reconnecting:
open the remote file again, compare its reported size, then seek to the local prefix size.

```mermaid
flowchart TD
    A([Start]) --> B["SSH_OPEN<br/>subsystem = 1 (SFTP)<br/>connect and authenticate"]
    B --> BQ{"ERR_OK?"}
    BQ -->|no| BX([Handle SSH error])
    BQ -->|yes| C["SSH_SFTP_OPEN<br/>C bit 0 = 1 (receive)<br/>remote path in parameter block"]
    C --> CQ{"ERR_OK?"}
    CQ -->|no| Z["SSH_CLOSE"]
    CQ -->|yes| D["Save file handle from B<br/>read remote size from parameter block"]
    D --> E{"Local partial file exists<br/>and client accepts same version?"}
    E -->|yes| F["SSH_SFTP_SEEK<br/>C = file handle<br/>HL = address of 8-byte local size"]
    E -->|no| G["Open local file at position 0"]
    F --> H["SSH_SFTP_READ loop<br/>same as SCP receive (4.7.2)<br/>with file handle in C"]
    G --> H
    H --> I["SSH_SFTP_CLOSE<br/>C = file handle"]
    I --> Z
    Z --> End([End])
```

---

## 5. Change log

### Version 1.0

First Release of SSH UNAPI specification
