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
    OUT --> LAND --> RMT
```

| File | Role |
|---|---|
| `src/socks.cpp/.hpp` | `SocksInbound`: listener, negotiation, auth, CONNECT relay, dynamic users, and `make_socks_landing` |
| `src/socks_wire.hpp` | SOCKS5 header encode/decode helpers (`kerlico::socks_wire`) |
| `src/udp_associate.cpp` | UDP ASSOCIATE relay: one control connection owns a bound UDP socket; per-datagram SOCKS5 header handling |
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
connection from the active set.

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

TCP CONNECT hands the flow to `kerlico-outbound` as a `Handoff`; the relay loop is the SDK's. UDP ASSOCIATE keeps one bound socket per control connection; each client datagram produces one `Handoff` for its target, and replies are re-wrapped to the association endpoint. No threads are created per association.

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
| `socks_shutdown` | Listener shutdown with pending handshakes, descriptor reuse and active clients |
| `socks_udp` | UDP ASSOCIATE: wrapped datagram to a UDP echo, reply re-wrapped |
| `socks_landing` | landing dialer: noauth + password, domain ATYP=0x03 preservation, DNS of the proxy host, UDP ASSOCIATE (IPv4 / IPv6 / 0.0.0.0 rewrite), multi-landing failover |

## 10. Performance

SOCKS5 is a control-plane-light protocol; the relay is the SDK's shared data plane. Nothing protocol-specific is worth a dedicated baseline; see [optimization.md](https://github.com/kerlico/kerlico/blob/main/docs/optimization.md) for the shared data-plane techniques.
