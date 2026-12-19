# `/net` protocol specification

This document is the wire contract between the kernel VFS (client) and the
`strate-net` silo (server) bound to the `/net` scheme. It describes exactly
what `workspace/components/strate-net` implements; the conformance table at
the end is parsed by a host test (`paths::tests::protocol_md_paths_match_the_parser`)
so the document and the path parser cannot drift apart silently.

The crate is split in two:

- `strate_net` (lib): pure, host-testable helpers - path classification
  (`paths`), IPC payload helpers (`ipc`), readdir encoding (`readdir`),
  ephemeral ports (`ports`), DNS cache (`dns_cache`), UDP datagram header
  (`datagram`) and bounded queues (`bounded`).
- `strate-net-silo` (`src/main.rs` + modules): the `no_std` binary that owns
  the smoltcp interface and serves the scheme.

## 1. Message framing

Every request and reply is a `strat9_abi::data::IpcMessage`:

| field | size | meaning |
|---|---|---|
| `sender` | 8 | PID/TID of the sending process, filled by the kernel |
| `msg_type` | 4 | opcode (requests) or `0x80` (every reply) |
| `flags` | 4 | reserved, ignored by `/net` |
| `payload` | 240 | opcode-specific data, zero-filled by the sender |

`IpcMessage::REPLY_MSG_TYPE == 0x80`. A reply never echoes the request
opcode: the opcode only appears in requests.

### 1.1 Opcodes

| opcode | value | handled by `/net` |
|---|---|---|
| `OPCODE_OPEN` | `0x01` | yes |
| `OPCODE_READ` | `0x02` | yes |
| `OPCODE_WRITE` | `0x03` | yes |
| `OPCODE_CLOSE` | `0x04` | yes |
| `OPCODE_CREATE_FILE` | `0x05` | no, `EINVAL` |
| `OPCODE_CREATE_DIR` | `0x06` | no, `EINVAL` |
| `OPCODE_UNLINK` | `0x07` | no, `EINVAL` |
| `OPCODE_READDIR` | `0x08` | yes |

Any other `msg_type` is answered with `EINVAL` (`-22`) and no side effect.

### 1.2 Replies and status encoding

- Success replies use `msg_type = 0x80` and `payload[0..4] = 0` (little-endian
  `u32`), followed by the opcode-specific data described below.
- Error replies use `msg_type = 0x80` and
  `payload[0..4] = (errno as i32) as u32`, little-endian: the value is a
  **negative** errno (`-9` = `-EBADF` is encoded as `0xFFFFFFF7`). The kernel
  VFS accepts both the raw signed form and a positive errno.
- No reply carries data past the bytes described for it; the rest of the
  payload is zero.

## 2. Opcode payload layouts

All integers are little-endian unless stated otherwise. `ino` in a request
is the `file_id` (fid) returned by the matching `OPEN` reply.

### 2.1 OPEN request

| offset | size | field |
|---|---|---|
| 0 | 4 | `flags` - ignored by `/net`, accepted as-is |
| 4 | 2 | `path_len` (`u16`) |
| 6 | `path_len` | UTF-8 path bytes |

The path must fit in the payload (`path_len <= 234`) and be valid UTF-8;
otherwise `EINVAL`. All leading `/` are trimmed before classification
(`///tcp/listen/80` is `tcp/listen/80`). The path is later handed back
verbatim in info files such as `/net/tcp/connections`.

### 2.2 OPEN reply

| offset | size | field |
|---|---|---|
| 0 | 4 | `status` = 0 |
| 4 | 8 | `file_id` (fid) |
| 12 | 8 | `size` = `u64::MAX` (size unknown) |
| 20 | 4 | `file_flags` (handle flags, section 3.2) |

### 2.3 READ request

| offset | size | field |
|---|---|---|
| 0 | 8 | `ino` |
| 8 | 8 | `offset` |
| 16 | 4 | `count` |
| 20 | 4 | padding, ignored |

A truncated payload decodes as `(ino = 0, offset = 0, count = 0)`, which
then fails the ownership check with `EBADF`.

### 2.4 READ reply

| offset | size | field |
|---|---|---|
| 0 | 4 | `status` = 0 |
| 4 | 4 | `count` = number of data bytes |
| 8 | `count` | data, at most 232 bytes (`READ_INLINE_CAPACITY`) |

A successful read with `count == 0` is EOF (or an empty queue, see each
path). Long reads are truncated to 232 bytes; the client must advance
`offset` itself for seekable info files.

### 2.5 WRITE request

| offset | size | field |
|---|---|---|
| 0 | 8 | `ino` |
| 8 | 8 | `offset` - ignored by `/net` |
| 16 | 2 | `data_len` (`u16`) |
| 18 | `data_len` | data, at most 222 bytes (`WRITE_INLINE_CAPACITY`) |

`data_len` larger than the remaining payload yields empty data (the helpers
never read past the payload), it is not an error by itself.

### 2.6 WRITE reply

| offset | size | field |
|---|---|---|
| 0 | 4 | `status` = 0 |
| 4 | 4 | `written` = bytes accepted |

For streams `written` is what the socket accepted (may be short). For
control files it is the request `data_len` (0 when the request prefix is
malformed). For the ping endpoints it is the request `data_len`, even if
the ICMP send later fails (a failed send returns `EAGAIN` instead).

### 2.7 CLOSE request and reply

Request: `ino` (`u64`) at offset 0 - nothing else is read.

Reply: `status` (`u32`) at offset 0, always 0 on success. Closing releases
the fid, its ownership record, its sockets, pending DNS query and queued
ping state.

### 2.8 READDIR request

| offset | size | field |
|---|---|---|
| 0 | 8 | `ino` (must be the root directory handle) |
| 8 | 2 | `cursor` (`u16`, 0 for the first page) |
| 10 | .. | ignored |

### 2.9 READDIR reply

| offset | size | field |
|---|---|---|
| 0 | 4 | `status` = 0 |
| 4 | 2 | `next_cursor` (`u16`; `0xFFFF` = end of directory) |
| 6 | 1 | `entry_count` |
| 7 | 1 | `used_bytes` (entries bytes after the 8-byte header) |
| 8 | .. | `entry_count` entries |

Each entry:

| offset | size | field |
|---|---|---|
| 0 | 8 | `ino` = entry index + 1 |
| 8 | 1 | `file_type` = `DT_REG` (8) |
| 9 | 1 | `name_len` |
| 10 | `name_len` | name bytes (UTF-8) |

The cursor is monotonic: a non-final `next_cursor` is always strictly
greater than the request cursor, and `0xFFFF` terminates enumeration.
Because the cursor is a `u16` with `0xFFFF` reserved as the sentinel, at
most 65535 entries can be enumerated. Names may contain `/` (the root
listing is flat). A name longer than 255 bytes can never be encoded and is
skipped, which still advances the cursor.

## 3. Handles, fids and ownership

### 3.1 Fids

`OPEN` allocates a fid from a monotonically increasing counter starting at
1. Fids are small and guessable, so the silo records the `sender` that
opened each fid and **every** operation (read, write, close, readdir and
`tcp/adopt`) checks that the requesting `sender` owns the fid. A request
from any other sender - including a valid fid from another process - gets
`EBADF` (`-9`). Unknown and already-closed fids also get `EBADF`.

The sender identity comes from the IPC message header, not from the payload;
a client cannot choose it.

### 3.2 Handle flags (`file_flags` in the OPEN reply)

The base constants are `strat9_abi::data` bits: `DIRECTORY = 1 << 0`,
`DEVICE = 1 << 1`, `PIPE = 1 << 2`, `APPEND = 1 << 3`, `CHUNK_READ = 1 << 4`,
`CHUNK_WRITE = 1 << 5`.

| handle kind | value | composition |
|---|---|---|
| root directory | `0x01` | `DIRECTORY` |
| info file | `0x10` | `CHUNK_READ` |
| control file | `0x00` | none |
| TCP stream | `0x34` | `PIPE \| CHUNK_READ \| CHUNK_WRITE` |
| UDP datagram | `0x10` | `CHUNK_READ` |

`INFO` and `DATAGRAM` have the same numeric value; the handler - not the
flag - decides the semantics.

## 4. Path namespace

`classify_open_path` runs on the path with leading `/` trimmed. Exact info
entries are matched first, then the dynamic prefixes below.

| Path | Route | Handle flags | Read | Write |
|---|---|---|---|---|
| `/net` | Root | `0x01` | READDIR (a READ returns the listing text) | `EPERM` |
| `/net/<info>` (section 5) | Info | `0x10` | generated content | `EPERM` |
| `/net/resolve/<name>` | Resolve | `0x10` | resolve state machine (section 7) | `EPERM` |
| `/net/ping/<ipv4>` | Ping4 | `0x00` | dequeue one ping reply | send ICMP echo |
| `/net/ping6/<ipv6>` | Ping6 | `0x00` | dequeue one ping reply | send ICMPv6 echo |
| `/net/tcp/connect/<ip>/<port>[/<local_port>]` | TcpConnect | `0x34` | TCP connection read | TCP connection write |
| `/net/tcp/listen/<port>` | TcpListen | `0x34` | listener read | listener write |
| `/net/tcp/listen-once/<port>` | TcpListen | `0x34` | listener read | listener write |
| `/net/tcp/accept/<port>` | TcpAccept | `0x34` | accept read (section 8) | `EOPNOTSUPP` |
| `/net/tcp/adopt/<fid>` | TcpAdopt | `0x34` | TCP connection read | TCP connection write |
| `/net/udp/bind/<port>` | UdpBind | `0x10` | datagram + header | send to last peer |
| `/net/udp/connect/<ip>/<port>` | UdpPeer | `0x10` | datagram payload | send to peer |
| `/net/udp/send/<ip>/<port>` | UdpPeer | `0x10` | datagram payload | send to peer |
| `/net/ip/set/...`, `/net/ip6/set/...`, `/net/dns/set/...`, `/net/dhcp/...`, `/net/route/...` | Control | `0x00` | `EBADF` | control write (section 9) |
| recognized prefix, malformed argument | Invalid | - | OPEN fails `EINVAL` | |
| anything else | Unknown | - | OPEN fails `ENOENT` | |

Ports are `1..=65535`: port 0 is rejected at OPEN with `EINVAL` because the
stack would otherwise pick a port implicitly. `<fid>` for adopt must be a
non-zero `u64`; `<ip>` accepts an IPv4 or IPv6 literal.

An OPEN reply is still a fid with `size = u64::MAX`; a read of a control
handle fails because no content generator exists for it.

## 5. Information files

Every entry below is listed by READDIR at `/net` and is an openable
read-only file (`HANDLE_FLAG_INFO`). Content is generated on first read and
cached per handle, except ping paths which are never cached; a read at
`offset == 0` regenerates it. Reads are truncated to 232 bytes, so a client
must use the `offset` field for long content (`/net/stats`).

| Path | Content (exact text, `\n`-terminated) |
|---|---|
| `/net/ip` | `<address>/<prefix>\n`, or `0.0.0.0/0\n` when unconfigured |
| `/net/address` | `<host>\n`, or `0.0.0.0\n` |
| `/net/prefix` | `<prefix_len>\n`, or `0\n` |
| `/net/netmask` | `<netmask>\n`, or `0.0.0.0\n` |
| `/net/broadcast` | `<broadcast>\n`, or `0.0.0.0\n` |
| `/net/gateway` | `<gateway>\n`, or `0.0.0.0\n` if none |
| `/net/route` | `default via <gw>\n` (IPv4 config first, then IPv6), or `none\n` |
| `/net/routes` | one `<cidr> via <gw>\n` per route, or `none\n` |
| `/net/dns` | one `<server>\n` per configured server, or `0.0.0.0\n` |
| `/net/dhcp` | `on\n` or `off\n` |
| `/net/resolve` | `use /net/resolve/<hostname>\n` |
| `/net/ping` | `use /net/ping/<ipv4> or /net/ping6/<ipv6>\n` |
| `/net/tcp` | `use /net/tcp/listen/<port>, /net/tcp/listen-once/<port>, /net/tcp/accept/<port>, /net/tcp/adopt/<fid>, /net/tcp/connect/<ip>/<port>[/<local_port>], /net/tcp/listeners, /net/tcp/connections, /net/tcp/stats\n` |
| `/net/tcp/listeners` | `none\n`, or per listener `fid=<fid> port=<port> state=<STATE> mode=<auto\|once>\n`, and per acceptor `fid=<fid> port=<port> mode=accept backlog=<n> states=<s1,s2,...>\n` |
| `/net/tcp/connections` | `none\n`, or per connection `fid=<fid> local=<endpoint> remote=<endpoint> state=<STATE>\n` (fallback `fid=<fid> local_port=<port> remote=<endpoint> state=<STATE>\n` before the endpoints exist) |
| `/net/tcp/stats` | `listeners=<n>\nconnections=<n>\nestablished=<n>\nconnecting=<n>\nclosing=<n>\n` |
| `/net/udp` | `use /net/udp/bind/<port>, /net/udp/connect/<ip>/<port> or /net/udp/send/<ip>/<port>\n` |
| `/net/ip6`, `/net/ip6/address` | `<ipv6 address>\n` (configured address, else link-local) |
| `/net/ip6/gateway` | `<gateway>\n`, or `::\n` |
| `/net/stats` | counters, one `key=value\n` per line, in this order: `rx_frames`, `rx_errors`, `tx_frames`, `tx_drops`, `tcp_listeners`, `tcp_acceptors`, `tcp_connections`, `tcp_unadopted`, `tcp_established`, `tcp_connecting`, `tcp_closing`, `udp_bound`, `udp_connections`, `open_handles`, `owned_handles`, `next_fid`, `linger_sockets`, `sockets`, `tcp_sockets`, `tcp_buffer_bytes~`, `cached_content_bytes`, `pending_pings`, `ping_replies`, `dns_pending`, `dns_cache_entries`, `dns_cache_hits`, `dns_cache_misses`, `dns_queries`, `dns_timeouts`, `dns_failures`, `pings_sent`, `ping_timeouts`, `tcp_accepted`, `tcp_rejected`, `accept_recycled`, `ipc_requests` |

TCP state names are the smoltcp names: `CLOSED`, `LISTEN`, `SYN-SENT`,
`SYN-RECEIVED`, `ESTABLISHED`, `FIN-WAIT-1`, `FIN-WAIT-2`, `CLOSE-WAIT`,
`CLOSING`, `LAST-ACK`, `TIME-WAIT`.

The root README is also readable as a file (`READ` on `/net`): the same
entries as READDIR, one per line.

## 6. TCP endpoints

### 6.1 Connect - `/net/tcp/connect/<ip>/<port>[/<local_port>]`

- `local_port` defaults to an ephemeral port (section 12).
- `EADDRINUSE` if the local port is already used by a listener, acceptor or
  connection; `ENOBUFS` if 32 connections are already open; `ENOSPC` if no
  ephemeral port is free; `ECONNREFUSED` if the stack refuses the connect.
- The connect is non-blocking: the handle is returned immediately and the
  handshake proceeds in the serve loop.

Connection read (`handle_tcp_conn_read`):

- `count == 0` returns an empty read.
- Socket closed/not open: `ECONNRESET` (`-104`).
- `SYN-SENT`/`SYN-RECEIVED`: `EINPROGRESS` (`-115`).
- Data available: up to `min(count, 232)` bytes.
- Peer closed its side (`!may_recv`): empty read (EOF), so the client can
  tell EOF from "nothing yet".
- Otherwise: `EAGAIN`.

Connection write (`handle_tcp_conn_write`): same state errors; sends
`min(data_len, 222)` bytes and replies `written = n`; `EAGAIN` when the send
buffer is full.

### 6.2 Listen - `/net/tcp/listen/<port>` and `/net/tcp/listen-once/<port>`

A listening handle is a single TCP socket that becomes the connection when a
peer connects. `listen` re-listens automatically when the connection ends;
`listen-once` reports `ECONNRESET` instead.

- OPEN: `EADDRINUSE` if the port is already used or `listen` fails.
- Read: `count == 0` returns an empty read; if the socket is dead it is
  aborted and re-listened (`listen`) or `ECONNRESET` is returned (`once`);
  data is returned when available; a fully closed connection is
  reaped/re-listened; otherwise `EAGAIN`.
- Write: same dead-socket handling, then sends data; `EAGAIN` if the socket
  cannot send yet.

### 6.3 Accept and adopt - `/net/tcp/accept/<port>` + `/net/tcp/adopt/<fid>`

smoltcp has no accept queue: a listening socket *becomes* the connection.
The acceptor is a pool of `TCP_ACCEPT_BACKLOG` (2) listening sockets on one
port, so a second SYN is still accepted while the first connection waits to
be drained.

Two-step handshake:

1. OPEN `/net/tcp/accept/<port>`: `EADDRINUSE` if the port is used,
   `ENOBUFS` if 4 acceptors already exist, `EADDRINUSE` if the pool cannot be
   created.
2. READ the acceptor handle: scans the pool, recycles dead sockets, and on
   an established connection:
   - rejects with `ENOBUFS` if 32 connections already exist;
   - removes the socket from the pool and replenishes it with a fresh
     listener when one can be created;
   - allocates a new fid owned by the reader and returns it as an 8-byte
     little-endian payload (`ipc::encode_fid`);
   - otherwise `EAGAIN` (no connection ready).
   A `count == 0` read returns an empty read. WRITE on an acceptor returns
   `EOPNOTSUPP`.
3. OPEN `/net/tcp/adopt/<fid>` from the same process: moves the connection to
   a brand-new normal stream fid and invalidates the accept fid. Adopting a
   fid that is not owned by the caller, or is not an accepted connection,
   returns `EBADF`.

Unadopted connections belong to the acceptor: closing it closes them (and
the pooled listeners). Adopting clears that ownership. Accepted connections
count towards the 32-connection limit until closed.

### 6.4 Hygiene

Every TCP socket is created with a 16 KiB receive and 16 KiB send buffer,
a 60 s idle timeout, 30 s TCP keep-alive and Nagle disabled. Closed sockets
linger up to 60 s to finish the FIN handshake before being aborted.

## 7. Name resolution - `/net/resolve/<name>`

The silo is single-threaded, so DNS is asynchronous. The state machine per
fid is:

1. `name` empty: `EINVAL`.
2. `name` is a literal IPv4 or IPv6 address: returns `<address>\n` at once.
3. A query is already pending for this fid: poll it (step 6).
4. Cache lookup, first for AAAA when IPv6 is configured (else A), then the
   other family. A hit returns `<address>\n`.
5. No IPv4 and no IPv6 configuration at all: `EAGAIN`. Otherwise start one
   query (A or AAAA) on the shared smoltcp DNS socket and return `EAGAIN`.
   `EINVAL` if smoltcp rejects the name; `EAGAIN` if no query slot is free.
6. Polling the pending query:
   - answer with at least one address: cache it (60 s TTL) and return
     `<address>\n` (the first address);
   - empty answer or query failure: if it was AAAA and IPv4 is configured,
     start the A fallback query and return `EAGAIN`; otherwise `ENOENT`;
   - still pending and the 12 s deadline passed: cancel the query and
     return `ETIMEDOUT`;
   - still pending: `EAGAIN`.

The serve loop cancels queries past their deadline even if the client never
reads again (`poll_dns`); the next read of such a fid reports `ETIMEDOUT`
once. Closing the fid cancels its query. At most 8 queries may be pending;
an expired slot is reclaimed before starting a new one.

Cache: 32 entries max, 60 s TTL, keyed by `(name, family)`, evicting the
soonest expiry when full. The DNS server list comes from `/net/dns/set/...`,
DHCP, or the default gateway (3 servers max).

## 8. Ping - `/net/ping/<ipv4>` and `/net/ping6/<ipv6>`

Open gives a `CONTROL` handle. The handle is a queue endpoint, not a
seekable file.

WRITE (standard WRITE payload):

- `data[0..2]` (little-endian `u16`) is the ICMP echo sequence number; 0
  when the data is shorter than 2 bytes.
- The silo sends one ICMP echo request with a 40-byte payload, its random
  per-stack identifier, that sequence number and an 8-byte random token.
- Reply `written = data_len` from the request prefix. `EAGAIN` if the
  socket cannot send.
- Pinging one of our own addresses synthesizes a reply with RTT 1 µs
  without sending anything.

READ:

- Ignores `offset`; each read dequeues at most one reply for this handle.
- Reply data is 10 bytes: `[seq u16 LE][rtt_us u64 LE]`.
- If no reply is queued, the read succeeds with `count = 0` (looks like EOF).

ICMP echo replies are matched on identifier, token, target address and
address family, so a reply from another host or to another ping is ignored.
Pending pings time out after 5 s. At most 64 pings may be pending and at
most 128 replies may be queued; both queues drop their oldest entry when
full. `MAX_PENDING_PINGS`/`MAX_PING_REPLIES` are enforced by
`bounded::push_bounded`.

## 9. Control paths (write-only)

OPEN succeeds for any path with these prefixes (the argument is validated on
WRITE, not OPEN), with `CONTROL` flags. A READ of a control handle returns
`EBADF` because no content handler exists. WRITE replies with
`written = data_len` on success.

| Path | Effect |
|---|---|
| `/net/ip/set/<a.b.c.d>/<prefix>` | Disables DHCP and DHCP-provided DNS; sets the IPv4 address/prefix, keeps the current gateway. `EINVAL` if malformed. |
| `/net/ip6/set/<ipv6>/<prefix>` | Sets the IPv6 address/prefix, keeps the gateway. `EINVAL` if malformed. |
| `/net/dns/set/<idx>/<ip>` | `idx < 3`; `0.0.0.0` clears the slot; disables DHCP; updates the DNS servers. `EINVAL` if malformed. |
| `/net/dhcp/enable` | Enables DHCP, clears DNS servers, resets the DHCP socket and the IPv4 runtime config. |
| `/net/dhcp/disable` | Disables DHCP processing (keeps the current config). |
| `/net/route/add/<cidr>/<gw>` | Adds or replaces the route for `<cidr>`. `EINVAL` on a bad cidr/gateway, `ENOSPC` if the table is full or the families differ. |
| `/net/route/del/<cidr>` | Removes the route. `EINVAL` on a bad cidr, `ENOENT` if absent. |
| `/net/route/default/set/<gw>` | Replaces the default route of the gateway's family and records it as the config gateway. `ENOSPC` if the table is full. |
| `/net/route/default/clear` | Removes both default routes and clears both configured gateways. |

DHCP is enabled at startup and on `/net/dhcp/enable`; a lease sets the IPv4
address, the default route and the DNS servers. Any other write to a
non-control handle that reaches the fallthrough returns `EPERM` (`-1`).

## 10. UDP endpoints

### 10.1 Bound - `/net/udp/bind/<port>`

OPEN: `EADDRINUSE` if the port is used by another bound/connected UDP socket
or the bind fails. Flags are `DATAGRAM`.

READ returns exactly one datagram per call, prefixed with a 19-byte header
(`datagram::encode`):

| offset | size | field |
|---|---|---|
| 0 | 1 | family: 4 or 6 |
| 1 | 16 | source address (IPv4 in bytes 1..5, rest zero; IPv6 all 16) |
| 17 | 2 | source port, **big-endian** |
| 19 | .. | datagram payload |

The datagram is consumed even when truncated to `count`. A `count` smaller
than the 19-byte header returns `EINVAL` **without consuming** the datagram.
`count == 0` returns an empty read without consuming. After a successful
read the source endpoint is remembered as `last_peer`.

WRITE sends to `last_peer`; before any datagram has been received it
returns `EDESTADDRREQ` (`-89`). Buffer full: `EAGAIN`; unaddressable:
`EINVAL`.

### 10.2 Connected - `/net/udp/connect/<ip>/<port>` and `/net/udp/send/<ip>/<port>`

Both forms behave identically: a UDP socket bound to an ephemeral port and
connected to the given peer.

- OPEN: `ENOSPC` if no ephemeral port is free, `EADDRINUSE` on bind failure.
- READ returns the payload (no header) of the next datagram **from the
  configured peer**, silently discarding datagrams from anyone else; one
  datagram per read, truncated to `count`; `EAGAIN` when none is queued.
- WRITE sends to the peer; `EAGAIN` when the buffer is full, `EINVAL` when
  unaddressable.

UDP sockets have 64 KiB receive and send buffers with 32 packet slots each.

## 11. Unsupported operations

- `CREATE_FILE`, `CREATE_DIR`, `UNLINK` and every other unknown opcode:
  `EINVAL` reply.
- No `stat`, `lseek`, `fsync`, `truncate`, `rename`, `link`, `symlink`,
  `chmod`, `chown` on `/net` handles.
- OPEN flags (`O_CREAT`, `O_TRUNC`, `O_APPEND`, ...) are ignored.
- WRITE on an accept handle: `EOPNOTSUPP`. READ on a control handle:
  `EBADF`.
- No TCP half-close/shutdown: CLOSE starts the FIN handshake for both
  directions.
- No `MSG_PEEK` for UDP, no multicast membership management, no raw
  sockets. Connected UDP reads drop datagrams from other peers instead of
  queueing them.
- `/net/tcp/listeners`, `/net/tcp/connections`, `/net/tcp/stats` are info
  files, not directories (READDIR on them is `ENOTDIR`).

## 12. Limits

| Limit | Value |
|---|---|
| IPC payload | 240 bytes |
| OPEN inline path | 234 bytes |
| READ inline data | 232 bytes |
| WRITE inline data | 222 bytes |
| TCP connections (`MAX_TCP_CONNECTIONS`) | 32 |
| Accept backlog per acceptor (`TCP_ACCEPT_BACKLOG`) | 2 listening sockets |
| Acceptors (`MAX_TCP_ACCEPTORS`) | 4 |
| TCP socket buffers | 16 KiB rx + 16 KiB tx each |
| UDP socket buffers | 64 KiB rx + 64 KiB tx, 32 packet slots each |
| ICMP buffers | 4 KiB + 4 KiB, 16 packet slots each |
| Pending DNS queries (`MAX_PENDING_DNS`) | 8 |
| DNS cache (`DNS_CACHE_CAPACITY`) | 32 entries, 60 s TTL |
| DNS query deadline (`DNS_QUERY_TIMEOUT_NS`) | 12 s |
| Pending pings (`MAX_PENDING_PINGS`) | 64 |
| Queued ping replies (`MAX_PING_REPLIES`) | 128 |
| Ping timeout (`PING_TIMEOUT_NS`) | 5 s |
| TCP idle timeout / keep-alive | 60 s / 30 s |
| TCP close linger (`LINGER_TIMEOUT_NS`) | 60 s |
| Ephemeral ports | 49152..=65535 (16384 ports) |
| DNS servers | 3 |
| Ethernet MTU / burst | 1514 bytes / 8 |

## 13. Errno values used by `/net`

| errno | value | where |
|---|---|---|
| `EPERM` | -1 | write on an info handle (fallthrough) |
| `ENOENT` | -2 | unknown path; resolution failed; route/del missing |
| `EIO` | -5 | TCP receive error |
| `EBADF` | -9 | unknown fid, wrong owner, read of a control handle, adopt of a non-connection |
| `EAGAIN` | -11 | would block / query in progress / no datagram / ping send failed |
| `ENOTDIR` | -20 | READDIR on a non-root handle |
| `EINVAL` | -22 | malformed payload/path, unknown opcode, UDP unaddressable, short datagram read |
| `ENOSPC` | -28 | ephemeral ports exhausted; routing table full |
| `EDESTADDRREQ` | -89 | UDP bound write before any datagram was received |
| `EOPNOTSUPP` | -95 | write on an accept handle |
| `EADDRINUSE` | -98 | TCP/UDP port already in use or bind failed |
| `ECONNRESET` | -104 | TCP socket closed (connection or listen-once) |
| `ENOBUFS` | -105 | TCP connection/acceptor limit reached |
| `ETIMEDOUT` | -110 | DNS query deadline |
| `ECONNREFUSED` | -111 | TCP connect refused |
| `EINPROGRESS` | -115 | TCP handshake not complete |

## 14. Conformance table

Concrete paths, machine-checked against `classify_open_path` by
`paths::tests::protocol_md_paths_match_the_parser`. Format: `path|route`.

<!-- conformance:begin -->
/net|Root
/net/ip|Info
/net/address|Info
/net/prefix|Info
/net/netmask|Info
/net/broadcast|Info
/net/gateway|Info
/net/route|Info
/net/routes|Info
/net/dns|Info
/net/dhcp|Info
/net/resolve|Info
/net/ping|Info
/net/tcp|Info
/net/tcp/listeners|Info
/net/tcp/connections|Info
/net/tcp/stats|Info
/net/udp|Info
/net/ip6|Info
/net/ip6/address|Info
/net/ip6/gateway|Info
/net/stats|Info
/net/resolve/example.org|Resolve
/net/ping/10.0.0.1|Ping4
/net/ping6/::1|Ping6
/net/tcp/connect/10.0.0.1/80|TcpConnect
/net/tcp/connect/10.0.0.1/80/1234|TcpConnect
/net/tcp/connect/::1/443|TcpConnect
/net/tcp/listen/8080|TcpListen
/net/tcp/listen-once/8080|TcpListen
/net/tcp/accept/8080|TcpAccept
/net/tcp/adopt/7|TcpAdopt
/net/udp/bind/5353|UdpBind
/net/udp/connect/1.2.3.4/53|UdpPeer
/net/udp/send/1.2.3.4/53|UdpPeer
/net/ip/set/10.0.0.2/24|Control
/net/ip6/set/::1/128|Control
/net/dns/set/0/1.1.1.1|Control
/net/dhcp/enable|Control
/net/dhcp/disable|Control
/net/route/add/0.0.0.0/0/192.168.1.1|Control
/net/route/del/10.0.0.0/8|Control
/net/route/default/set/192.168.1.1|Control
/net/route/default/clear|Control
/net/tcp/connect/10.0.0.1|Invalid
/net/tcp/listen/0|Invalid
/net/tcp/adopt/0|Invalid
/net/udp/send/1.2.3.4|Invalid
/net/ping/not-an-ip|Invalid
/net/nope|Unknown
/net/dhcp/enable/x|Unknown
<!-- conformance:end -->
