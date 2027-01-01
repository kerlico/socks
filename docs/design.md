# SOCKS5 Design

[English](design.md) · [简体中文](zh/design.md)

The `socks` module in `kerlico/socks` implements both sides of SOCKS5. See the [Kerlico architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) for routing and landing selection.

## 1. Scope

Both `socks` and `socks5` select the same inbound and landing dialer (`make_socks_landing`). Both support TCP `CONNECT`, `UDP ASSOCIATE`, IPv4, IPv6 and domain targets, with `noauth` or `password` authentication. The module excludes `BIND`, SOCKS4/4a, GSS-API and UDP fragmentation (`FRAG != 0`).

## 2. Interoperability

RFC 1928 defines SOCKS5 and RFC 1929 defines username/password authentication. The local wire clients in `tests/socks_connect.cpp`, `tests/socks_auth.cpp` and `tests/socks_udp.cpp` exercise negotiation, relay and error handling. These tests use the RFCs as the reference and do not require an external client release.

## 3. Architecture

```mermaid
flowchart TB
    IN["SocksInbound · socks.cpp"] --> NEG["Method selection and optional RFC 1929 authentication"]
    IN --> TCP["CONNECT · SocksTcpStream"]
    IN --> UDP["UDP ASSOCIATE · UdpAssociate"]
    TCP & UDP --> WIRE["socks_wire.hpp"]
    TCP & UDP --> OUT["kerlico-outbound · SDK"]
    TCP & UDP --> R["SocksRelayReactor"]
    OUT --> LAND["make_socks_landing · landing.cpp"]
    LAND --> WIRE
    LAND --> RMT["Remote SOCKS5 server"]
```

`SocksInbound` authenticates the client before dispatch. The SDK selects a route and invokes the landing dialer only when the selected exit requires one.

| File | Role |
|---|---|
| `src/socks.cpp/.hpp` | `SocksInbound` listener, negotiation, auth, CONNECT handoff and dynamic users |
| `src/landing.cpp` | `make_socks_landing` closes pending sockets on negotiation failure and moves each `LandingSocket` into the stream on success. TCP uses the control socket as a stream. UDP retains it alongside the relay socket. |
| `src/socks_wire.hpp` | SOCKS5 header codecs and IP endpoint helpers (`kerlico::socks_wire`) |
| `src/udp_associate.cpp` | UDP ASSOCIATE state on a relay shard or standalone receiver, with SOCKS5 header handling per datagram |
| `src/socks_reactor.hpp` | Shared `kqueue`/`epoll` event loop for TCP pairs and UDP ASSOCIATE sockets/targets, with group and owner teardown |
| `src/socks_tcp.hpp` | Nonblocking TCP pair relay with `kqueue` `ev.data`-bounded reads, deferred half-close drain, Linux 256 KiB shared-pipe `splice` |
| `src/socks_sockmap.hpp` | Dependency-free Linux eBPF `SOCKHASH` (`BPF_SK_SKB_STREAM_VERDICT` + `SO_COOKIE`) passthrough |
| `src/module.cpp` | `kerlico::modules::socks()` parses JSON for inbounds and landings |

## 4. Wire format

| Message | Fields in wire order |
|---|---|
| Method negotiation | `[VER=5][NMETHODS][METHODS…]` → `[VER=5][METHOD]`. Methods include `0x00` (no authentication), `0x02` (password) and `0xff` (refused). |
| RFC 1929 | `[VER=1][ULEN][USER][PLEN][PASS]` → `[VER=1][STATUS]`. Status `0` means success. |
| Request | `[VER=5][CMD][RSV=0][ATYP][DST.ADDR][DST.PORT]`. `0x01` requests `CONNECT` and `0x03` requests `UDP ASSOCIATE`. |
| Reply | `[VER=5][REP][RSV=0][ATYP][BND.ADDR][BND.PORT]` |
| UDP datagram (RFC 1928 §7) | `[RSV=0][RSV=0][FRAG=0][ATYP][DST.ADDR][DST.PORT][DATA]`. The receiver discards fragments. |

`ATYP` selects IPv4 (`0x01`), a length-prefixed domain (`0x03`) or IPv6 (`0x04`). Ports use 2 bytes in network order.

## 5. Handshake and session lifecycle

```mermaid
sequenceDiagram
    participant C as client
    participant I as SocksInbound
    participant O as Outbound
    participant T as target
    C->>I: [5][methods]
    alt password node
        I->>C: [5][2]
        C->>I: user / pass
        I-->>C: ok / failure
    else noauth node
        I->>C: [5][0]
    end
    C->>I: CONNECT target
    I->>O: Handoff(tag, user, target)
    O->>T: Dial through the selected exit
    alt connected
        O-->>I: report_connect(true)
        I-->>C: [5][0][BND]
        loop both directions
            C-->>T: relayed bytes
            T-->>C: relayed bytes
        end
    else failed
        O-->>I: report_connect(false)
        I-->>C: [5][3][BND]
    end
```

The diagram shows a successful negotiation followed by a `CONNECT` without sniffing. If the SDK needs client bytes for sniffing, it acknowledges `CONNECT` before reading them. `report_connect` sends at most one reply.

The accept thread waits on the nonblocking listener and the SDK `StopPipe`.
The `CompactWorkerPool` runs up to 64 workers with 1 MiB stacks. The inbound
tracks up to 1,024 sockets across queued and running handshakes. Shutdown
signals the pipe, joins the accept thread and closes the listener. It then
shuts down the tracked sockets and joins the worker pool.

Workers and cancelled tasks remove each socket from the active set before
closing it. A UDP association transfers both sockets to shared state before
allocating reactor flows. If allocation fails, only that state closes the
sockets. A failed acceptor or UDP receiver launch releases its listener or
relay socket so startup can be retried. If a connection worker slot cannot
be prepared, the acceptor removes and closes that client. A failed target
launch removes the borrowed key before releasing the target. The next datagram
can retry the same destination.

The request handler looks up the local endpoint once. CONNECT reuses that
address and port for the reply and UDP ASSOCIATE binds the relay to that address while pinning the
expected client IP to the TCP control peer (and any non-zero `DST.ADDR` /
`DST.PORT` requested in `UDP ASSOCIATE`, per RFC 1928 §7).

Each UDP association follows its TCP control connection.

```mermaid
stateDiagram-v2
    [*] --> Control: UDP ASSOCIATE granted
    Control --> Relaying: first wrapped datagram
    Relaying --> Relaying: per-target Handoff, replies re-wrapped
    Control --> [*] : control EOF, timeout or shutdown
    Relaying --> [*] : control EOF, timeout or shutdown
```

Closing the control connection retires the relay and all of its targets, even when no datagram has arrived.

## 6. Data plane

TCP CONNECT hands native client/target socket pairs to `SocksRelayReactor`
(returning `-1` from `SocksTcpStream::splice_*_fd()` while keeping
`SocksTcpLandingStream::splice_*_fd() >= 0`). On Linux, steady-state raw TCP
pairs attach to `SocksSockmap` (`BPF_SK_SKB_STREAM_VERDICT` returning `SK_PASS`
on miss, keyed by `SO_COOKIE`), falling back to a per-shard 256 KiB shared pipe
with `::splice()`. On macOS/BSD, reads are bounded by `kqueue` `ev.data`, and
half-close (`SHUT_WR`) waits until any spilled `ContiguousByteRing` drains.
`SocksInbound::~SocksInbound()` waits for active handshake workers and then calls
`reactor_->close_owner_sync(this)`.

Inbound UDP ASSOCIATE attaches both its bound `relay_fd` and TCP `control_fd` to
the pinned `SocksRelayReactor` shard via `add_group_sync()`, so control EOF, idle
timeout, and inbound shutdown retire the entire association group together.
Standalone `UdpAssociate::start()` retains its own receiver thread.
`SocksUdpLandingStream` pre-encodes its wire header once at construction,
receives into a demand-paged 65,535-byte `AlignedRawBuf` via `::recvfrom`,
verifies that the datagram sender `(IP, port)` matches `relay_addr_` (normalizing
IPv4-mapped IPv6), parses payloads with `udp_payload_offset()` without
per-datagram `inet_ntop` or string allocations, and wakes blocked `read()` calls
immediately on `abort()`.

```mermaid
flowchart TB
    C["Client UDP"] --> V["Validate source and RFC 1928 header"]
    V --> K["Four recent wire keys and flat map"]
    K -->|"Miss"| D["Dispatch pool"] --> O["Outbound routes and dials"]
    K -->|"Dial pending or landing"| Q["Bounded FIFO"]
    O -->|"Connected UDP socket"| N["Drain FIFO then publish"]
    N --> F["Native target"]
    K -->|"Adopted"| F
    Q --> L["SDK stream relay"]
    F --> R["One shard per association hash"]
    R --> H["Raw wire header and reply"] --> C
    L --> H
```

The receiver latches the client address and port only after checking the control
peer IP, header and nonzero target port. It indexes up to 1,024 targets by
encoded `ATYP`, address and port. The four-entry cache and `FlatHashMap` borrow
keys from the immutable wire header, preserving domain spelling even for IP-like
names. Only the receiver mutates these indexes. It removes cache entries before
releasing a target. The dispatch pool is bounded by the target limit to allow
blocking landings alongside native dials. The receiver releases an idle pool on
its next maintenance pass.

A relay requests a 4 MiB receive buffer, retries at 1 MiB and requests a 1 MiB
send buffer. Each wake drains up to 64 datagrams with one timestamp. Linux uses
`recvmmsg` with 2,048-byte slots and a demand-paged overflow span per slot. This
preserves a jumbo datagram even when the first message of a batch is short.
BSD uses a nonblocking `recvfrom` loop.

Each FIFO holds at most 256 datagrams or 256 KiB. Native adoption drains the
first datagram and FIFO under the same lock before publishing the descriptor.
The receiver then sends directly without that lock. Replies use one of four
lazy `kqueue` or `epoll` shards selected by association address. Each shard reads
into a reusable buffer behind the original wire header. On `kqueue`, the queued
byte count limits reads. Only successfully sent native payload bytes count.
Empty native datagrams work in either direction. Landings keep the SDK stream
contract, including zero for EOF and full writes for locally dropped replies.

Traffic in either direction refreshes the 300 s idle deadline. On shutdown,
the owner stops the receiver, aborts streams under the adoption lock, waits for
its shard to remove its entries and joins the dispatch pool before closing the
relay. The last target reference closes the native descriptor, so a sender
cannot race a descriptor reuse. A weak factory releases all reactor resources
when the last inbound or standalone association drops its reference.

## 7. Configuration

[The module entry point](../src/module.cpp) reads inbound settings and account fields. A node-level `users` array takes precedence even when empty.

| Inbound key | Type | Default | Alias and behavior |
|---|---|---|---|
| `auth` | string | `"password"` with accounts, otherwise `"noauth"` | Only these two values are valid. Explicit `password` with no accounts requires node-level `"users": []` for dynamic `Users/Add`. |
| `accounts` | object array | `[]` | Without node-level `users`, the module prefers `settings.accounts` over the SDK lists `settings.users`, `settings.clients` and `settings.peers`, in that order. |
| Account `email` | string | `socks-user-N` | `N` starts at 1 for configured accounts. Dynamic removal uses the email. |
| Account `user` | string | required for password authentication | `username`. Must be nonempty. |
| Account `pass` | string | required for password authentication | `password`. Must be nonempty. |

| Landing key | Type | Default | Alias and behavior |
|---|---|---|---|
| `user` | string | `""` | `username`. An empty value offers only `noauth`. A nonempty value offers both methods. |
| `pass` | string | `""` | `password`. Sent only if the server selects RFC 1929. |

## 8. Security notes

- RFC 1929 sends credentials in cleartext. SOCKS5 provides no replay protection. An unknown user and a wrong password receive the same failure reply, then the connection closes. Omitting `settings.auth` with a nonempty account list selects `password`.
- `UDP ASSOCIATE` checks the control peer IP and any specified nonzero `DST.ADDR` or `DST.PORT`. `SocksUdpLandingStream` drops datagrams from outside the negotiated relay address and port.
- The bounded `CompactWorkerPool` applies 15 s socket read and write timeouts during authentication and request parsing.
- Landing credentials (`user`, `pass`) must never appear in logs, the API or error messages.
- The inbound authenticates and hands off flows. Only the SDK outbound selects an exit and initiates dialing.

## 9. Testing

| Test | Covers |
|---|---|
| `socks_connect` | Noauth CONNECT (including bound reply `BND.PORT`), TCP half-close, malformed domains and sniffing |
| `socks_auth` | Password authentication with wrong credentials refused, correct credentials relay, omitted `auth` with `users` defaulting to `password`, empty `password` rejection without `users`, and dynamic `UserOps` |
| `socks_shutdown` | Listener shutdown with pending handshakes, bounded worker pool flood teardown, control descriptor reuse after a failed reactor handoff and active UDP associations, with descriptor counts after each round. Injected thread startup failures and retries at all four launch sites |
| `socks_udp` | Source IP and `DST.ADDR`/`DST.PORT` pinning checks, truncation, malformed headers, burst ordering, empty datagrams, mixed jumbo bursts, domain wire preservation, alternating targets and byte counts |
| `socks_landing` | Landing with noauth or password, domain ATYP=0x03 preservation, DNS of the proxy host, UDP ASSOCIATE (IPv4 / IPv6 / 0.0.0.0 rewrite, >4 KiB jumbo payload, spoofed non-relay sender port rejection, `abort()` wakeup), multi-landing failover, FakeDNS routing through a UDP landing |

## 10. Performance

### Native TCP adoption (`f510774`, Rank 2)

On macOS arm64 (`-O3 -UNDEBUG`), `r2` (`f510774`) was compared against `r1_sdk`
(`fe632ed` on finalized SDK `7680b6c`) using the historical `tests/bench/abba.py` driver (3.0 s window
after 200 ms warmup, 4 flows, 1 Gbit/s offered load, `ABBAABBA`). Both modes
passed `abba.py` with identical SHA-256 digests.

| Mode | Order | CPU ns/B | Unix calls/MiB | Context switches | Footprint (bytes) | Threads |
|---|---|---|---|---|---|---|
| `W1a` (`32 KiB` down) | AB | 0.557 → 0.389 | 39.4 → 48.8 | 8,645 → 3,768 | 1,654,988 → 1,089,728 | 10 → 3 |
| `W1a` (`32 KiB` down) | BA | 0.585 → 0.417 | 45.8 → 54.6 | 10,240 → 4,326 | 1,646,808 → 1,081,536 | 10 → 3 |
| `W1b` (`1 KiB` up) | AB | 2.469 → 2.291 | 764.4 → 952.1 | 83,508 → 41,102 | 1,646,784 → 1,089,728 | 10 → 3 |
| `W1b` (`1 KiB` up) | BA | 2.341 → 1.653 | 591.9 → 494.2 | 62,190 → 26,769 | 1,654,988 → 1,089,728 | 10 → 3 |

`r2` met the `<= 0.75 ns/B` `W1a` ceiling (even improving on blocking
`SO_RCVTIMEO`), cut `W1a`/`W1b` threads from `10` to `3`, and cut physical
footprint by ~34%. Under a separate quiet-load run, `r2` measured
`0.678 / 0.732 ns/B` on `W1a` and `2.726 / 1.862 ns/B` on `W1b`.

### Persistent handshake pool experiment (Rank 3)

A candidate adding a lazy 24-worker `HandshakePool`, 576-byte buffered handshake
parsing, `AccountSnapshot`, `FlatHashMap` `active_fds_`, and cached `bound_host_`
passed `6/6` tests but failed `abba.py` on all three modes (`W1a`, `W1b`, `W2`)
because keeping an idle handshake worker alive during steady-state transfer
added `+1` thread (`3 → 4` on TCP, `8 → 9` on UDP) and `+24–32 KiB` physical
footprint with no steady-state benefit. The benchmark retained `f510774`.

### Unified UDP ASSOCIATE reactor shards (`84168b7`, Rank 2b)

Moving inbound `relay_fd` and `control_fd` onto `SocksRelayReactor` shards
eliminated per-association receiver threads and `poll()` wakeups. All 6
standalone gates (`release`, `leaks`, `ASan+UBSan`, `TSan`, Linux `aarch64` and
`x86_64`) passed with zero leaks and zero races. Under concurrent background
host `vitest` load, `r2b_w2_final.jsonl` completed 7/8 `W2` observations before
the 30 s runner cap (each verifying all `200,000,000` bytes and SHA-256).
`r2` observed `14.42–16.66 ns/B`, `4,500–4,516 calls/MiB`, `67,741–70,664 csw`,
`8–10` threads, and `1.31–1.49 MiB`, while `r2b` observed `12.40–14.24 ns/B`,
`4,320–4,499 calls/MiB`, `28,451–65,316 csw`, `4–5` threads, and
`1.26–1.34 MiB` (approaching the `4,194 calls/MiB` macOS 4-syscall round-trip
floor). The [quiet-host repeat](plans/2026-12-26-data-plane-optimization.md) completed 8/8 observations. In AB/BA order, thread counts changed from 8.0/9.0 to 5.0/4.5, CPU from 10.81/11.23 to 10.84/10.46 ns/B, calls from 5,231/5,284 to 5,338/5,295 per MiB and footprint from 1.28/1.33 to 1.40/1.30 MiB. AB variation exceeded the strict `abba.py` threshold. Both orders used fewer threads.

### Zero-allocation UDP landing (Rank 4)

`SocksUdpLandingStream` pre-encodes its header once and uses a demand-paged
`AlignedRawBuf(65535)` with `udp_payload_offset()`. Native `W1/W2` workloads do
not execute landing code, so ABBA does not measure landing performance.
`socks_landing` verifies
a 5,000-byte UDP round trip alongside existing IPv4/IPv6 and FakeDNS checks.

### Native UDP adoption (`fe632ed`, Rank 1)

On macOS arm64 with `-O3 -UNDEBUG`, SDK `293f548` and baseline `3cab9dd`, the
parent drove four loopback associations each alternating four echo targets.
Each run offered 500 Mbit/s of 1,000-byte payloads for 200 ms of warmup and
3.0 s of measurement. Only the child server was sampled. Two ABBA rounds took
27.30 s. All 8 runs verified 200,000,000 payload bytes including warmup,
matching SHA-256 digests on both legs, traffic counters and descriptor counts.

| Order | CPU ns/B | Unix calls/MiB | Context switches | Footprint in bytes | Threads |
|---|---|---|---|---|---|
| AB | 19.78 → 14.53 | 4,194 → 5,007 | 238,511 → 108,248 | 1,810,648 → 1,392,844 | 26 → 10 |
| BA | 20.11 → 13.95 | 4,194 → 5,038 | 240,274 → 107,109 | 1,892,580 → 1,474,776 | 26 → 9.5 |

Both order medians improved CPU and footprint. Polling and nonblocking drains
increased Unix calls. The measured CPU and calls missed the proposed 7 ns/B
and 2,200 calls/MiB targets.

### Previous single-flow measurements

A macOS IPv4 loopback comparison used baseline `550f242` and candidate `ca2aeeb`
with the same Release SDK `da1411f`. A separate driver paced one flow for 10 s
per direction and rate. Each pair alternated revision order. UDP used 1400-byte
payloads after a 1-byte round trip to warm the target. TCP used 65536-byte
writes. CPU is proxy user plus system time as a percentage of one core, measured
with `getrusage`. Each pair below lists baseline then candidate.

| UDP direction | Limit (Mbit/s) | Received (Mbit/s) | CPU (%) | Missing packets |
|---|---:|---:|---:|---:|
| Up | 100 | 100.00 / 100.00 | 10.45 / 5.99 | 0 / 0 |
| Up | 200 | 199.96 / 200.00 | 22.34 / 10.71 | 32 / 0 |
| Up | 500 | 499.77 / 499.08 | 45.42 / 25.13 | 202 / 824 |
| Up | 1000 | 999.63 / 994.68 | 91.00 / 49.87 | 334 / 4749 |
| Down | 100 | 100.00 / 100.00 | 6.99 / 7.22 | 0 / 0 |
| Down | 200 | 200.00 / 200.00 | 12.19 / 10.13 | 0 / 0 |
| Down | 500 | 500.00 / 497.99 | 31.52 / 28.39 | 0 / 1798 |
| Down | 1000 | 990.93 / 998.83 | 65.35 / 53.88 | 8101 / 1042 |

UDP uplink CPU fell by 43–52%. Peak UDP RSS was 1.77–2.12 MiB for the baseline
and 1.72–1.73 MiB for the candidate. No UDP sequence number repeated or went
backwards. TCP delivered every byte at each limit. TCP CPU varied in both
directions across rates. The handshake removed one `getsockname` per connection.
Both measured revisions used the SDK for steady-state TCP relay.

**Loss checks.** A second 10 s run reversed the order at 500 and 1000 Mbit/s.
At 500 Mbit/s the uplink again missed more packets on the candidate (337 / 1862).
At 1000 Mbit/s the uplink missed 149 / 0. Downlink misses were 781 / 0 and
1493 / 35 respectively. Results varied between runs.

A separate 10 s probe at 500 Mbit/s counted datagrams returned by `recvfrom`,
successful kernel send submissions and packets received at the sink. Under
regular pacing the baseline delivered all 446429 packets. The candidate missed
54 before `recvfrom` and delivered all 446375 returned packets. With 180 packets
every 4.032 ms, the baseline missed 175 before `recvfrom` and 668 between receive
and submission. The candidate missed 808 before `recvfrom` and delivered all
445592 returned packets. These counts locate the gap without identifying its
kernel cause. Both revisions kept their default proxy socket buffers.

An earlier 1 s development build before the startup rollback changes used a
process-wide scalar C++ allocation counter. At 200 Mbit/s after warmup it
measured 17862 baseline allocations and zero candidate allocations for 17857
uplink packets. The 10 s comparison excluded this instrumentation. See the
[optimization guide](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md)
for the shared relay and measurement methodology.
