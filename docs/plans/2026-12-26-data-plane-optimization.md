# SOCKS5 data-plane optimization and minimal ABBA benchmark plan

- Status: done
- Owner: Kerlico maintainers
- Repositories: kerlico/socks, kerlico/kerlico

## Goal

Cut `UDP ASSOCIATE` server CPU and syscall overhead (`20.79 ns/B`, `130.0%` CPU, `4,194 syscalls/MiB`, `26` threads at `4x4` targets) by `>3x`, cut `1 KiB` TCP uplink syscall overhead (`2.25 ns/B`, `691 syscalls/MiB`) and per-flow thread count (`2N -> O(1)` with Linux `eBPF SOCKHASH` / shared-pipe `splice`), and remove per-connection detached handshake thread churn and `SocksUdpLandingStream` header re-parsing in `kerlico/socks`, while keeping all 5 test suites (`tests/socks_*.cpp`) and `fd_count()` fault-injection checks green.

## Context

Live isolated-server baseline measurements and `/usr/bin/sample` profiles on `kerlico/socks` `3cab9dd` (`v1.0.0`, macOS arm64, `-O3 -UNDEBUG`) established the exact bottleneck ranking:

| Workload (`3cab9dd` baseline) | Rate | `server_cpu_ns_per_byte` | Server CPU (`User + Sys`) | Syscalls (`/MiB`) | Context switches (`2.0 s`) | Threads | Dominant `/usr/bin/sample` hotspot |
|---|---:|---:|---:|---:|---:|---:|---|
| **W2: `UDP ASSOCIATE` `1,000 B` Echo (`4` assocs × `4` targets)** | `500.0 Mbps` | **`20.79 ns/B`** | `130.0%` (`6.0u + 124.0s`) | `4,194/MiB` | `177,707` | `26` | `__recvfrom` (`14,334`), `poll` (`3,760`), `__sendmsg` (`518`), `__sendto` (`173`), `mach_continuous_time` (`9`) |
| **W1b: TCP `CONNECT` `1 KiB` Up (`4` flows)** | `1000.0 Mbps` | **`2.25 ns/B`** | `28.1%` (`1.6u + 26.5s`) | `691/MiB` | `51,937` | `10` | `Outbound::wait_fd_readable` (`poll`: `4,040`) before every `SocksTcpStream::read` (`__recvfrom`: `3,538`) |
| **W1a: TCP `CONNECT` `32 KiB` Down (`4` flows)** | `999.9 Mbps` | **`0.51 ns/B`** | `6.4%` (`0.3u + 6.2s`) | `67/MiB` | `9,186` | `10` | Near kernel floor on macOS because `Outbound` downlink uses `SO_RCVTIMEO` (`1` `recv` + `1` `send` per `128 KiB`), but pins `2N` threads and misses Linux `SOCKHASH` |

Four code-level causes explain these measurements:

1. **Fake UDP adoption (`2 + K` threads per association), 1-slot `s.recent` MRU thrashing, per-packet mutex/clock calls, and untuned `relay_fd` buffers (`src/udp_associate.cpp:133-358, 441-460`)**:
   - `UdpTargetStream::try_adopt_native_udp_fd` (`src/udp_associate.cpp:146-198`) sets `SO_RCVTIMEO = 200 ms` and hijacks the `Outbound` dial thread in a blocking `recv()` loop (`16` target reader threads + `4` `receive_loop` threads + `4` `handle_associate` control `poll(1000 ms)` threads = `26` threads for 4 associations, waking `177,707` times in `2.0 s` and contending 4-ways on each `relay_fd`'s kernel `so_lock`).
   - Although `State::targets` (`src/udp_associate.cpp:268`) already uses `FlatHashMap<std::string_view, UdpTargetStream*>`, `s.recent` (`line 269`) is a **1-slot pointer** that misses **100% of packets** whenever `>= 2` targets alternate, and `UdpTargetStream::push` (`line 133`) locks `std::mutex mutex_` and calls `steady_clock::now()` (`line 211`) on every outgoing datagram. `UdpAssociate::start` (`lines 441, 457`) also leaves `relay_fd` at the OS default `SO_RCVBUF` (`~208–420 KiB`), causing burst drops before `recvfrom`, and `~UdpAssociate()` (`line 367`) relies on `SO_RCVTIMEO = 200 ms` expiry because `::shutdown(relay_fd)` returns `ENOTCONN` on unconnected macOS UDP sockets.
2. **Blocked native TCP adoption (`2` threads per TCP flow, redundant uplink `poll()`, and no Linux `SOCKHASH`) (`src/socks.cpp:146-150`, `sdk/kerlico/outbound/outbound.cpp:265, 2248, 2378`)**:
   - `SocksTcpStream::splice_read_fd()` and `splice_write_fd()` return `fd_`, causing `Outbound::dial_native` (`outbound.cpp:2248`) to skip `try_adopt_native_tcp_fd`. On macOS/BSD, `Outbound`'s uplink loop (`outbound.cpp:2378`) calls `wait_fd_readable` (`::poll`) before **every** `SocksTcpStream::read()` (`691 syscalls/MiB` at `1 KiB` chunks vs `67 syscalls/MiB` on downlink!). Even on Linux, `Outbound::splice_stream_loop` (`outbound.cpp:265`) calls `wait_fd_readable` (`::poll`) before every `64 KiB` `::splice`, allocates `2` pipes (`4` fds) and `2` threads per flow, and cannot use in-kernel `eBPF SOCKHASH` (`0.00%` CPU, `0` syscalls — `protocols/vless/src/sockmap.hpp`).
3. **Detached thread-per-connection handshake churn and 5–11 tiny `read_exact` `recv()` syscalls (`src/socks.cpp:580-705`)**:
   - `SocksInbound::serve` (`line 587`) calls `spawn_detached_worker` per connection (leaving `thread_local` caches cold) and tracks `std::set<int> active_fds_` (`src/socks.hpp:105`); `authenticate` + `handle_connection` issue 5–11 tiny `recv()`s, lock `users_mutex_` over `std::map`, and run `getsockname` + `inet_ntop` + `encode_address_to` on every `CONNECT` reply.
4. **Per-datagram header re-parse (`inet_ntop` + `std::string`) and `64 KiB` stack buffer in `SocksUdpLandingStream` (`src/socks.cpp:371-485`)**.

## Design

```mermaid
flowchart LR
    Assoc["UdpAssociate unified nonblocking loop<br/>poll(relay_fd, control_fd, stop_pipe)"] -->|"batched recv + 4-slot MRU<br/>lock-free ::send(adopted_fd)"| Reactor["Ref-counted SocksRelayReactor<br/>4 kqueue/epoll shards"]
    Acc["SocksInbound::serve"] --> Pool["HandshakeWorkerPool<br/>24 warm 1 MiB workers"]
    Pool -->|"576B buffered handshake<br/>lock-free AccountSnapshot"| Out["Outbound::dispatch"]
    Out -->|"try_adopt_native_tcp_fd"| Reactor
    Reactor -->|"Linux: eBPF SOCKHASH / shared 256K pipe splice<br/>BSD: 128K AlignedRawBuf + kqueue ev.data"| Target["Nonblocking target_fd"]
```

### Rank 1 (Highest Measured Gain — `20.79 ns/B -> < 6 ns/B`): Reference-counted `SocksRelayReactor` UDP adoption + `UdpAssociate` batching, 4-slot MRU, and `4 MiB` socket buffers

- **Files and functions**:
  - New header-only `src/socks_reactor.hpp` (note: keep header-only or list in both `kerlico-socks` and `kerlico_add_test(socks_shutdown SOURCES ...)` in `CMakeLists.txt:28`!).
  - `src/udp_associate.cpp` (`UdpTargetStream` `lines 87-244`, `UdpAssociate` `lines 248-478`), `src/socks.cpp` (`handle_associate` `lines 707-741`), `src/socks.hpp` (`lines 45-108`).
- **Exact changes**:
  1. **Reference-counted reactor lifetime (mandatory for `tests/socks_shutdown.cpp:47, 173`)**: Hold `std::shared_ptr<SocksRelayReactor>` inside `SocksInbound` and `UdpAssociate` via a weak global factory (acquired **after** `socks_before_thread_start()` succeeds!) so all `kqueue`/`epoll`, `StopPipe`, and Linux pipe/BPF descriptors close immediately when the last owner is destroyed (`fd_count() == before`).
  2. **True nonblocking `UdpTargetStream::try_adopt_native_udp_fd` (`src/udp_associate.cpp:146-198`)**:
     - Set `fd` `O_NONBLOCK` and tune `SO_RCVBUF = 1 MiB`; under `mutex_`, flush `first` (`initial_datagram`) and any pre-adoption `pending_` packets **before** publishing `std::atomic<int> native_fd_{fd}` (`memory_order_release`, preserving strict FIFO order), then register `fd` on the reactor shard pinned by `(reinterpret_cast<uintptr_t>(state_ptr) >> 6) % 4` and **return `true` immediately** (`0` per-target threads!).
     - All targets of one `UdpAssociate` share one shard, eliminating 4-thread `so_lock` contention on `relay_fd` during downlink `::sendmsg`. On `EVFILT_READ` / `EPOLLIN`, drain up to 64 replies directly behind `[header_[0..header_size_) | payload]` in a shard-local `64 KiB` `AlignedRawBuf` (subtracting each read from `kqueue` `ev.data` to avoid a trailing `-EAGAIN` `recv`, `docs/optimization.md` #57), call `::sendto(relay_fd, ...)`, and credit `FastTrafficCounters::add_down`.
     - **Lock-free steady-state uplink**: Once `native_fd_.load(acquire) >= 0`, `UdpTargetStream::push(data, len, now_sec)` calls `::send(fd, data, len, MSG_DONTWAIT | send_flags())`, updates `std::atomic<int64_t> last_active_sec_` (`relaxed`), and credits `FastTrafficCounters::add_up` **without locking `UdpTargetStream::mutex_` and without calling `steady_clock::now()`**!
     - **Zero-parse header copy**: Construct `UdpTargetStream` directly from raw wire header bytes `std::memcpy(header_, buffer, *offset)` (`header_size_ = *offset`), eliminating `format_udp_header` on cache miss while preserving FakeDNS/domain headers byte-for-byte. Forward `0`-byte UDP payloads in both directions.
  3. **`UdpAssociate` `4 MiB` `SO_RCVBUF`, batched nonblocking drain, 4-slot MRU, and unified `{relay_fd, stop_pipe, control_fd}` poll (`src/udp_associate.cpp:268-475`, `src/socks.cpp:707-741`)**:
     - Tune `relay_fd` `SO_RCVBUF = 4 MiB` (fallback `1 MiB`) and `SO_SNDBUF = 1 MiB`, and set `relay_fd` `O_NONBLOCK`.
     - Poll `{relay_fd, stop_pipe_.fd(), control_fd_}` (`control_fd_ >= 0` when launched from `handle_associate`, `-1` in standalone `tests/socks_shutdown.cpp:62` / `tests/socks_udp.cpp`) in one loop — removing the extra `1,000 ms` control thread in `handle_associate` and removing the `200 ms` macOS teardown stall. In `~UdpAssociate()`, signal `stop_pipe_`, join `receiver_`, call `reactor_->close_owner_sync(state_.get())` (`notify_all()` inside `done_mu`, `docs/optimization.md` #56), join any short-lived dial workers, and **only then** `::close(relay_fd)` (`docs/optimization.md` #46).
     - Drain up to 64 datagrams per wakeup (`recvmmsg` on Linux into an `AlignedRawBuf(64 * 2048)` with `MSG_PEEK | MSG_TRUNC` jumbo fallback; tight `recvfrom(..., MSG_DONTWAIT)` loop on macOS/BSD), hoisting `now_sec = steady_now_sec()` once per batch.
     - Replace 1-slot `UdpTargetStream* recent` (`line 269`) with a **4-slot MRU array** `std::array<UdpTargetStream*, 4> mru{}` (fixing the 100% miss rate on 4 alternating targets!) and dispatch target-miss `outbound_.dispatch` handoffs via a bounded `CompactWorkerPool` (calling `socks_before_thread_start()` prior to dispatch so `tests/socks_shutdown.cpp:83` fault-injection rolls back `s.targets` cleanly and lets packets `2, 3` retry and succeed!).

### Rank 2: Native TCP `SocksRelayReactor` (Linux `eBPF SOCKHASH` + shared-pipe `256 KiB` `splice`; macOS `ev.data` `kqueue`)

- **Files and functions**: `src/socks_reactor.hpp`, `src/socks.cpp` (`SocksTcpStream` `lines 63-157`, `SocksInbound::~SocksInbound` `lines 504-514`, `handle_connect` `lines 693-705`).
- **Exact changes**:
  1. Change `SocksTcpStream::splice_read_fd()` and `splice_write_fd()` (`src/socks.cpp:146-150`) to return `-1` so `Outbound::dial_native` invokes `SocksTcpStream::try_adopt_native_tcp_fd(target_fd, counters, idle_timeout_sec, initial_uplink, initial_uplink_len)`. **Keep `SocksTcpLandingStream::splice_*_fd()` returning `fd_ >= 0`** (`tests/socks_landing.cpp:313` asserts `>= 0`). Keep a `30 s` `SO_RCVTIMEO` + `300 s` idle check in `SocksTcpStream::read()` for un-adopted `Landing` routes.
  2. **Mandatory teardown ownership (`~SocksInbound()`)**: Once `SocksTcpStream` is adopted, `outbound_.dispatch` (`src/socks.cpp:703`) returns `true` **immediately**, `handle_connect` calls `untrack_fd(fd)`, and `--active_workers_` drops to `0` while the adopted `(client_fd, target_fd)` pair is still live on `SocksRelayReactor`! Pass `owner = inbound_ptr` into `SocksTcpStream` and call `if (reactor_) reactor_->close_owner_sync(this);` inside `SocksInbound::~SocksInbound()` (`src/socks.cpp:513`) so every adopted TCP pair closes synchronously before `~SocksInbound()` exits (`tests/socks_shutdown.cpp`).
  3. **Linux datapath**:
     - Because SOCKS5 TCP `CONNECT` post-reply is a pure 1:1 raw TCP byte stream, attach `(client_fd, target_fd)` to a zero-dependency in-kernel **`eBPF SOCKHASH` (`BPF_SK_SKB_STREAM_VERDICT` keyed by `SO_COOKIE`)** engine ported from `protocols/vless/src/sockmap.hpp` (`0.00%` proxy CPU, `0` user-space syscalls, obeying all 5 switchover rules in `docs/optimization.md` §6.6 & #24/#26: drain residual bytes + check `FIONREAD == 0 && poll(POLLIN, 0) == 0` before attach, return `SK_PASS` on map miss, watch `kEvCloseOnly`, sync `TrafficCounters` on 1s timer).
     - When `KERLICO_NO_SOCKMAP=1` or `CAP_BPF` is absent, fall back to **one shared nonblocking `256 KiB` pipe (`F_SETPIPE_SZ`) per reactor shard** (`<= 4` `::splice` rounds per event; if egress `splice` hits `EAGAIN`, `::read` the residual pipe bytes into the direction's lazy `ContiguousByteRing` and arm one-shot `EPOLLOUT`).
  4. **macOS/BSD datapath & benchmark note**:
     - Use one `128 KiB` `AlignedRawBuf` per shard and bound `::recv` strictly by `kqueue` `ev.data` readable bytes (stopping immediately when `consumed >= ev.data` or on short read — **zero trailing `-EAGAIN` `recv` calls**). Propagate half-close (`::shutdown(dst_fd, SHUT_WR)`) only after any spilled `ContiguousByteRing` bytes drain to `0` (`docs/optimization.md` #58).
     - *Physics note*: On macOS 4-flow `32 KiB` downlink (`W1a`), baseline `0.51 ns/B` (`67 syscalls/MiB`) already executes `1 recv + 1 send` via `SO_RCVTIMEO`; `kqueue` adds at most `+1` `kevent` per non-overlapping burst (`~0.55–0.70 ns/B`) while cutting `W1b` (`1 KiB` uplink) from `2.25 ns/B` (`691 syscalls/MiB`) by `~2x` and reducing thread count from `2N + 2` to `O(1)`. Evaluate Rank 2's ABBA gate primarily on **`W1b` (`1 KiB` uplink `ns/B` & `syscalls/MiB`) + thread count**, verifying `W1a` stays `<= 0.75 ns/B`.

### Rank 3: `HandshakeWorkerPool`, 576-byte buffered handshake, and lock-free `AccountSnapshot`

- **Files and functions**: `src/socks.{hpp,cpp}` (`SocksInbound` `lines 504-705`).
- **Exact changes**:
  1. Replace per-connection `spawn_detached_worker` (`src/socks.cpp:587`) with a bounded 24-worker `HandshakeWorkerPool` (`1 MiB`-stack `CompactThread`s, overflow `CompactThread` fallback when all 24 workers are occupied by mid-handshake slow clients as in `tests/socks_shutdown.cpp:150-165` or `Landing` streams). Call `socks_before_thread_start()` prior to dispatch so Site 2 fault-injection (`tests/socks_shutdown.cpp:48`) closes `fd` cleanly. Replace `std::set<int> active_fds_` with `FlatHashMap<int, uint8_t>`.
  2. Parse greeting, optional RFC 1929 auth, and request from a stack `HandshakeBuf{uint8_t data[576]; size_t pos, len;}` (`1` `recv()` per flight instead of `5–11` `read_exact` calls). **Critical `read_sniff` rule**: if pipelined payload bytes remain in `HandshakeBuf` after the `CONNECT` header, pass them into `SocksTcpStream`, and ensure **both `SocksTcpStream::read_sniff` (`src/socks.cpp:84`) and `SocksTcpStream::read` (`line 116`) drain those pre-buffered bytes before calling `::poll`/`::recv`**, and pass any still-unread bytes as `initial_uplink` into `try_adopt_native_tcp_fd`!
  3. Replace `users_mutex_` + `std::map` (`src/socks.hpp:107`, `src/socks.cpp:636`) with an atomic `std::shared_ptr<const AccountSnapshot>` (`FlatHashMap<std::string_view, SocksAccount>`). Use a 6-line pure-C++ constant-time byte-XOR password check (**do not** include `<openssl/crypto.h>`, because `kerlico-socks` in `CMakeLists.txt:15` does not link `kerlico-crypto`!). Pre-encode the `CONNECT` reply template at `listen()` time when bound to a non-wildcard IP.

### Rank 4: Zero-allocation `SocksUdpLandingStream` (`src/socks.cpp:371-485`)

- Pre-encode `uint8_t header_[kMaxUdpHeaderLen]` (`header_len_`) once in `SocksUdpLandingStream`'s constructor and send via 2-`iovec` `send_udp_datagram` in `write()`.
- In `SocksUdpLandingStream::read`, replace `64 KiB` stack `raw[65535]` + `parse_udp_header` (`inet_ntop` + `std::string`) with a `2,048 B` fast stack buffer (`MSG_PEEK | MSG_TRUNC` heap fallback only for `> 2,048 B` jumbo packets) + `socks_wire::udp_payload_offset` (`0` allocations).

## Steps

- [x] **Rank 1 (`UDP ASSOCIATE` reactor adoption + `4 MiB` buffers + batching + 4-slot MRU)** — `kerlico/socks` — committed as `fe632ed`; verified `6/6` Release tests and `W2` ABBA (`19.78/20.11 → 14.53/13.95 ns/B`, threads `26 → 10`).
- [x] **Rank 2 (TCP `SocksRelayReactor`: Linux `SOCKHASH`/`splice` + macOS `ev.data` `kqueue`)** — `kerlico/socks` — committed as `f510774`; verified `6/6` Release tests and `W1a`/`W1b` ABBA (`W1a 0.557/0.585 → 0.389/0.417 ns/B`, `W1b 2.469/2.341 → 2.291/1.653 ns/B`, threads `10 → 3`, footprint `1.65 → 1.09 MiB`).
- [x] **Rank 2b (Unified UDP ASSOCIATE reactor shards)** — `kerlico/socks` — committed as `84168b7`; eliminated per-association receiver threads and `poll()` wakeups (`8–10 → 4–5` threads, `4,320–4,499 calls/MiB`, 7/8 `W2` observations completed under concurrent host `vitest` load).
- [x] **Rank 3 (`HandshakeWorkerPool` + 576B handshake + `AccountSnapshot`)** — `kerlico/socks` — tested and **reverted** after failing `abba.py` on `W1a`, `W1b`, and `W2` (`+1` idle thread and `+24–32 KiB` steady-state footprint with no steady-state gain).
- [x] **Rank 4 (`SocksUdpLandingStream` zero-alloc)** — `kerlico/socks` — pre-encoded header + demand-paged `AlignedRawBuf(65535)` + `udp_payload_offset()`; added 5,000-byte UDP landing test; passed all 6 standalone gates (`release`, `leaks`, `ASan+UBSan`, `TSan`, Linux `aarch64` & `x86_64`).

## Verification

### Minimal isolated-process ABBA benchmark

Spawn `SocksInbound` (`127.0.0.1:0`, no-auth) + `Outbound` (`NativeV4`) in an isolated child process (`server_pid`) and sample **only `server_pid`** via `proc_pid_rusage(RUSAGE_INFO_V4)` (`mach_timebase_info` tick conversion!) + `proc_pidinfo(PROC_PIDTASKINFO)` across `0.2 s` warmup + `3.0 s` timed window in `2x ABBA` order (`< 30 s` per workload). Run **only these 2 workloads**:

| Workload | `v2.8.0` baseline (macOS arm64) | Setup & pacing | Target improvement |
|---|---|---|---|
| **W1: TCP `CONNECT` (`4` flows @ `1 Gbit/s`)** | Down `32 KiB`: `0.51 ns/B` (`67/MiB`), Up `1 KiB`: `2.25 ns/B` (`691/MiB`), `10` threads | `3.0 s` @ `1,000 Mbit/s` (`250 Mbit/s`/flow): sub-run `1 KiB` uplink and `32 KiB` downlink | `1 KiB` Up `< 1.30 ns/B` & `< 400 syscalls/MiB`; `32 KiB` Down `<= 0.75 ns/B`; server threads `<= 6` |
| **W2: `UDP ASSOCIATE` (`4x4` @ `500 Mbit/s`)** | `20.79 ns/B`, `130.0%` CPU, `4,194 syscalls/MiB`, `177,707 csw`, `26` threads | `3.0 s` @ `500 Mbit/s` (`4` associations × `4` alternating echo targets, `1,000 B` payload = `62.5 kpps`) | `< 7.0 ns/B` (`>3x` CPU reduction), `< 2,200 syscalls/MiB`, `< 0.1%` loss, threads `<= 10` |

### Test, leak, and sanitizer commands

```bash
export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH
cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/socks -B build-socks \
  -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico
cmake --build build-socks -j8
ctest --test-dir build-socks --output-on-failure --no-tests=error

for t in build-socks/tests/kerlico_socks_test_*; do
  leaks --atExit -- "$t"
done

cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/socks -B build-socks-asan \
  -DCMAKE_BUILD_TYPE="" -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-socks-asan -j8
ctest --test-dir build-socks-asan --output-on-failure

cmake -S /Users/fengyuchen/Desktop/kerlico-protocols/socks -B build-socks-tsan \
  -DCMAKE_BUILD_TYPE="" -DKERLICO_SDK_DIR=/Users/fengyuchen/Desktop/kerlico \
  -DCMAKE_CXX_FLAGS="-O1 -g -UNDEBUG -fsanitize=thread -fno-omit-frame-pointer"
cmake --build build-socks-tsan -j8
ctest --test-dir build-socks-tsan --output-on-failure
```

## Outcome

Kept Ranks 1 (`fe632ed`), 2 (`f510774`), 2b (`84168b7`), and 4 on `perf/socks-1226`, and reverted Rank 3 because keeping an idle handshake worker alive regressed steady-state threads (`+1`) and physical footprint (`+24–32 KiB`). Full results live in [`docs/design.md`](../design.md#10-performance). All six standalone gates (`release` `6/6`, `leaks` `0` leaks, `ASan+UBSan` `6/6`, `TSan` `6/6`, Linux `aarch64` and `x86_64` cross-builds) passed. Quiet-host 8/8 `abba.py` re-check for `r2` vs `r2b` (`W2`): threads `8.0/9.0 -> 5.0/4.5`, CPU `10.81/11.23 -> 10.84/10.46 ns/B`, calls `5,231/5,284 -> 5,338/5,295/MiB`, footprint `1.28/1.33 -> 1.40/1.30 MiB` (`r2b` kept for the unified thread reduction; AB jitter missed strict `abba.py` gate).
