# SOCKS5 Design

- Repository: `kerlico/socks` (module `socks`, config aliases `socks`, `socks5`)
- Role: server inbound (CONNECT + UDP ASSOCIATE) and landing dialer
- Interoperability: RFC 1928 (SOCKS5), RFC 1929 (username/password auth)
- Upstream design: [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md)

## 1. Scope

**Supported inbound**: `socks5` with `noauth` or `password` authentication, TCP CONNECT and UDP ASSOCIATE, over IPv4 and IPv6.
**Supported landing**: the SOCKS5 landing dialer (`make_socks_landing`), with or without password auth.
**Not supported**: BIND, SOCKS4/4a, GSS-API auth, and fragmentation (`FRAG != 0`).

## 2. Interoperability

The reference is RFC 1928 / RFC 1929. The tests implement hand-rolled official clients (`tests/socks_connect.cpp`, `tests/socks_auth.cpp`, `tests/socks_udp.cpp`) and exercise the full negotiation, relay and error paths.

## 3. Architecture

```mermaid
flowchart TB
    CLI["external SOCKS5 client"]
    subgraph IN["src/socks.cpp · SocksInbound"]
        NEG["method negotiation + CONNECT"]
        AUTH["RFC 1929 username/password"]
    end
    subgraph UA["src/udp_associate.cpp · UdpAssociate"]
        BIND["bound UDP socket per control conn"]
        WRAP["RFC 1928 §7 datagram wrap/unwrap"]
    end
    OUT["kerlico-outbound (SDK)"]
    LAND["make_socks_landing<br/>(in socks.cpp)"]
    RMT["remote SOCKS5 server"]
    ECHO["target"]
    CLI --> NEG --> AUTH
    AUTH -- "Handoff" --> OUT --> ECHO
    CLI --> BIND --> WRAP
    WRAP -- "one Handoff per target" --> OUT
    OUT -- "native UDP descriptor" --> R["SocksRelayReactor"] --> WRAP
    OUT --> LAND --> RMT
```

| File | Role |
|---|---|
| `src/socks.cpp/.hpp` | `SocksInbound`: listener, negotiation, auth, CONNECT relay, dynamic users, and `make_socks_landing` |
| `src/socks_wire.hpp` | SOCKS5 header encode/decode helpers (`kerlico::socks_wire`) |
| `src/udp_associate.cpp` | UDP ASSOCIATE relay: one control connection owns a bound UDP socket; per-datagram SOCKS5 header handling |
| `src/socks_reactor.hpp` | Shared UDP event loop, descriptor registration and synchronous owner removal |
| `src/module.cpp` | `kerlico::modules::socks()`: JSON → inbound / landing |

## 4. Wire format

Negotiation: `[VER=5][NMETHODS][METHODS…]` → `[VER=5][METHOD]`; `0x00` noauth, `0x02` password. Password auth (RFC 1929): `[VER=1][ULEN][USER][PLEN][PASS]` → `[VER=1][STATUS]`.

Request: `[VER=5][CMD][RSV=0][ATYP][DST.ADDR][DST.PORT]` with `CMD 0x01` CONNECT, `ATYP 0x01` IPv4, `0x03` domain, `0x04` IPv6. Reply: `[VER=5][REP][RSV][ATYP][BND.ADDR][BND.PORT]`.

UDP ASSOCIATE datagram (RFC 1928 §7): `[RSV=0][RSV=0][FRAG=0][ATYP][DST.ADDR][DST.PORT][DATA]`. Fragments are rejected.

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
    O->>T: dial (once; fail = terminate)
    I-->>C: [5][0][BND]
    loop both directions
        C-->>T: relayed bytes
    end
```

The accept thread waits on a nonblocking listener and a shared SDK `StopPipe`.
Shutdown signals the pipe and joins the accept thread before closing the listener.
It shuts down active client sockets and waits for all connection workers. Each
worker untracks its socket before close, so descriptor reuse cannot remove a newer
connection from the active set. A failed acceptor or UDP receiver launch releases
its listener or relay socket so startup can be retried. If a connection worker
cannot start, the acceptor removes and closes that client without incrementing
the worker count. A failed target launch removes the borrowed key before releasing
the target. The next datagram can retry the same destination.

The request handler looks up the local endpoint once. CONNECT reuses that
address for the reply and UDP ASSOCIATE binds the relay to it.

UDP state per association:

```mermaid
stateDiagram-v2
    [*] --> Control: UDP ASSOCIATE granted
    Control --> Relaying: first wrapped datagram
    Relaying --> Relaying: per-target Handoff, replies re-wrapped
    Relaying --> [*] : control connection closes
```

## 6. Data plane

TCP CONNECT exposes the connected client descriptor for SDK forwarding, including
Linux `splice` and TCP half-close. The UDP control worker polls its TCP descriptor,
relay socket and a stop pipe. A standalone association starts its own receiver.

```mermaid
flowchart LR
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

Inbound `settings` (`src/module.cpp`):

| Key | Type | Default | Notes |
|---|---|---|---|
| `auth` | string | `"noauth"` | `noauth` or `password` |

Per-user fields (password nodes): `email`, `user` (alias `username`), `pass` (alias `password`).

Landing `settings`:

| Key | Type | Default | Alias | Notes |
|---|---|---|---|---|
| `user` | string | `""` | `username` | omit for a noauth remote |
| `pass` | string | `""` | `password` | |

## 8. Security notes

- Password auth failures get the RFC 1929 failure reply and the connection closes; no timing or error text distinguishes unknown user from wrong password.
- Landing credentials (`user`, `pass`) never appear in logs, the API or error messages.
- The inbound only authenticates and hands off; it never dials.

## 9. Testing

| Test | Covers |
|---|---|
| `socks_connect` | Noauth CONNECT, TCP half-close, malformed domains and sniffing |
| `socks_auth` | password auth: wrong credentials refused, correct credentials relay |
| `socks_shutdown` | Listener shutdown with pending handshakes, descriptor reuse and active UDP associations, with descriptor counts after each round. Injected thread startup failures and retries at all four launch sites |
| `socks_udp` | Source checks, truncation, malformed headers, burst ordering, empty datagrams, mixed jumbo bursts, domain wire preservation, alternating targets and byte counts |
| `socks_landing` | landing dialer: noauth + password, domain ATYP=0x03 preservation, DNS of the proxy host, UDP ASSOCIATE (IPv4 / IPv6 / 0.0.0.0 rewrite), multi-landing failover, FakeDNS routing through a UDP landing |

## 10. Performance

### Native UDP adoption

On macOS arm64 with `-O3 -UNDEBUG`, SDK `293f548` and baseline `3cab9dd`, the
parent drove four loopback associations each alternating four echo targets.
Each run offered 500 Mbit/s of 1,000-byte payloads for 200 ms of warmup and
3.0 s of measurement. Only the child server was sampled. Two ABBA rounds took
27.30 s. All eight runs verified 200,000,000 payload bytes including warmup,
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
payloads after a one-byte round trip to warm the target. TCP used 65536-byte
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
The steady-state TCP relay remains in the SDK.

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
