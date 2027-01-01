# SOCKS5 设计

[English](../design.md) · [简体中文](design.md)

`kerlico/socks` 中的 `socks` 模块实现了 SOCKS5 的服务端和客户端。路由与落地选择见 [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)。

## 1. 支持范围

`socks` 和 `socks5` 使用相同的入站和落地拨号器（`make_socks_landing`）。两种角色都支持 TCP `CONNECT`、`UDP ASSOCIATE`、IPv4、IPv6 和域名目标，认证方式可选 `noauth` 或 `password`。不支持 `BIND`、SOCKS4/4a、GSS-API 和 UDP 分片（`FRAG != 0`）。

## 2. 互操作性

RFC 1928 定义 SOCKS5，RFC 1929 定义用户名和密码认证。`tests/socks_connect.cpp`、`tests/socks_auth.cpp` 和 `tests/socks_udp.cpp` 中的本地客户端按报文格式测试协商、中继及错误处理。这些测试以 RFC 为准，无需安装特定版本的外部客户端。

## 3. 架构

```mermaid
flowchart TB
    IN["SocksInbound · socks.cpp"] --> NEG["选择认证方式，可选 RFC 1929"]
    IN --> TCP["CONNECT · SocksTcpStream"]
    IN --> UDP["UDP ASSOCIATE · UdpAssociate"]
    TCP & UDP --> WIRE["socks_wire.hpp"]
    TCP & UDP --> OUT["kerlico-outbound · SDK"]
    TCP & UDP --> R["SocksRelayReactor"]
    OUT --> LAND["make_socks_landing · landing.cpp"]
    LAND --> WIRE
    LAND --> RMT["远端 SOCKS5 服务器"]
```

`SocksInbound` 在分发前认证客户端。SDK 选择路由，仅在所选出口需要时调用落地拨号器。

| 文件 | 职责 |
|---|---|
| `src/socks.cpp/.hpp` | `SocksInbound` 负责监听、协商、认证、移交 CONNECT 连接和动态管理用户 |
| `src/landing.cpp` | `make_socks_landing` 与远端代理协商，失败时关闭待用的套接字，成功时将各个 `LandingSocket` 移交给流。TCP 直接使用控制套接字传输，UDP 则同时保留控制和中继套接字。 |
| `src/socks_wire.hpp` | SOCKS5 头部编解码和 IP 端点辅助函数（`kerlico::socks_wire`） |
| `src/udp_associate.cpp` | 每个 UDP ASSOCIATE 关联的状态由中继分片或独立接收器管理，逐包处理 SOCKS5 头部 |
| `src/socks_reactor.hpp` | TCP 连接对、UDP ASSOCIATE 套接字和目标共享的 `kqueue`/`epoll` 事件循环，支持按组或按所有者清理 |
| `src/socks_tcp.hpp` | 非阻塞 TCP 双向中继，按 `kqueue` 的 `ev.data` 限制读取量，排空后半关闭，Linux 下用 256 KiB 共享管道执行 `splice` |
| `src/socks_sockmap.hpp` | 无外部依赖的 Linux eBPF `SOCKHASH` 透传（`BPF_SK_SKB_STREAM_VERDICT` + `SO_COOKIE`） |
| `src/module.cpp` | `kerlico::modules::socks()` 解析 JSON，创建入站或落地拨号器 |

## 4. 报文格式

| 消息 | 字段顺序 |
|---|---|
| 方法协商 | `[VER=5][NMETHODS][METHODS…]` → `[VER=5][METHOD]`。`0x00` 表示免认证，`0x02` 表示密码认证，`0xff` 表示拒绝。 |
| RFC 1929 | `[VER=1][ULEN][USER][PLEN][PASS]` → `[VER=1][STATUS]`。状态 `0` 表示成功。 |
| 请求 | `[VER=5][CMD][RSV=0][ATYP][DST.ADDR][DST.PORT]`。`0x01` 请求 `CONNECT`，`0x03` 请求 `UDP ASSOCIATE`。 |
| 应答 | `[VER=5][REP][RSV=0][ATYP][BND.ADDR][BND.PORT]` |
| UDP 数据报（RFC 1928 §7） | `[RSV=0][RSV=0][FRAG=0][ATYP][DST.ADDR][DST.PORT][DATA]`。接收端丢弃分片。 |

`ATYP` 指定 IPv4（`0x01`）、带长度前缀的域名（`0x03`）或 IPv6（`0x04`）。端口以网络字节序占 2 字节。

## 5. 握手与会话生命周期

```mermaid
sequenceDiagram
    participant C as 客户端
    participant I as SocksInbound
    participant O as Outbound
    participant T as 目标
    C->>I: [5][methods]
    alt password 节点
        I->>C: [5][2]
        C->>I: user / pass
        I-->>C: 认证成功或失败
    else noauth 节点
        I->>C: [5][0]
    end
    C->>I: CONNECT 目标地址
    I->>O: Handoff(tag, user, target)
    O->>T: 通过选定出口拨号
    alt 连接成功
        O-->>I: report_connect(true)
        I-->>C: [5][0][BND]
        loop 双向传输
            C-->>T: 转发字节流
            T-->>C: 转发字节流
        end
    else 连接失败
        O-->>I: report_connect(false)
        I-->>C: [5][3][BND]
    end
```

图中协商成功后执行 `CONNECT`，未启用嗅探。若 SDK 需要读取客户端数据进行嗅探，会在读取前确认 `CONNECT` 成功。`report_connect` 最多发送一次应答。

接入线程等待非阻塞监听套接字和 SDK 的 `StopPipe`。`CompactWorkerPool` 最多运行 64 个工作线程，每个线程栈为 1 MiB。排队中和正在握手的连接合计最多占用 1,024 个套接字。关闭时先通过管道通知接入线程，等它退出后关闭监听套接字，再中止仍在跟踪的连接并等待线程池退出。

工作线程和取消的排队任务均在关闭套接字前注销它，避免描述符复用导致新连接被误删。UDP 关联先将两个套接字移交给共享状态，再为事件循环分配流。分配失败时仅由共享状态关闭套接字。接入线程或 UDP 接收器启动失败时会释放监听或中继套接字，以便重试。无法为连接分配工作线程时，接入线程注销并关闭该客户端。目标启动失败时，先删除借用的键，再释放目标，下一个数据报可重试同一目的地。

请求处理器只查询一次本地端点。CONNECT 应答复用该本地地址与端口，UDP ASSOCIATE 则将中继绑定到该地址，并要求客户端 IP 与 TCP 控制连接对端一致。如果 `UDP ASSOCIATE` 指定了非零 `DST.ADDR` 或 `DST.PORT`，还需满足这些限制（RFC 1928 §7）。

每个 UDP 关联的生命周期由其 TCP 控制连接决定。

```mermaid
stateDiagram-v2
    [*] --> Control: UDP ASSOCIATE 成功
    Control --> Relaying: 收到首个封装数据报
    Relaying --> Relaying: 按目标提交 Handoff，重新封装应答
    Control --> [*] : 控制连接 EOF、超时或关闭
    Relaying --> [*] : 控制连接 EOF、超时或关闭
```

即使尚未收到数据报，关闭控制连接也会清理中继和全部目标。

## 6. 数据面

TCP CONNECT 将原生客户端和目标套接字对移交给 `SocksRelayReactor`。`SocksTcpStream::splice_*_fd()` 返回 `-1`，而 `SocksTcpLandingStream::splice_*_fd() >= 0`。Linux 下，进入稳定传输阶段的裸 TCP 连接对接入 `SocksSockmap`，以 `SO_COOKIE` 为键，`BPF_SK_SKB_STREAM_VERDICT` 未命中时返回 `SK_PASS`。无法接入时，使用每个分片的 256 KiB 共享管道执行 `::splice()`。macOS/BSD 按 `kqueue` 的 `ev.data` 限制读取量，等待 `ContiguousByteRing` 排空后再执行半关闭（`SHUT_WR`）。`SocksInbound::~SocksInbound()` 等待活动握手任务完成，然后调用 `reactor_->close_owner_sync(this)`。

入站 UDP ASSOCIATE 通过 `add_group_sync()` 将已绑定的 `relay_fd` 和 TCP `control_fd` 注册到同一 `SocksRelayReactor` 分片。控制连接 EOF、空闲超时或入站关闭都会清理整个关联组。单独使用 `UdpAssociate::start()` 时仍有独立的接收线程。
`SocksUdpLandingStream` 构造时只编码一次报文头，通过 `::recvfrom` 将数据读入按需分配物理页的 65,535 字节 `AlignedRawBuf`。它会先将 IPv4 映射的 IPv6 地址规范化，再核对来源 `(IP, port)` 是否与 `relay_addr_` 一致。`udp_payload_offset()` 解析载荷时无需逐包调用 `inet_ntop` 或分配字符串。`abort()` 会立即唤醒阻塞的 `read()`。

```mermaid
flowchart TB
    C["客户端 UDP"] --> V["校验来源和 RFC 1928 头部"]
    V --> K["最近四个报文键和扁平哈希表"]
    K -->|"未命中"| D["分发线程池"] --> O["Outbound 选路并拨号"]
    K -->|"正在拨号或经落地转发"| Q["有界 FIFO"]
    O -->|"已连接的 UDP 套接字"| N["排空 FIFO 后发布描述符"]
    N --> F["原生目标套接字"]
    K -->|"已接管"| F
    Q --> L["SDK 流中继"]
    F --> R["按关联哈希选择分片"]
    R --> H["用原始报文头封装应答"] --> C
    L --> H
```

接收器先核对控制连接对端 IP、报文头和非零目标端口，再锁定客户端地址和端口。它以编码后的 `ATYP`、地址及端口为键，最多索引 1,024 个目标。四项缓存和 `FlatHashMap` 从不可变报文头借用键，因此形似 IP 的域名也能保留原始拼写。只有接收器能修改这些索引，它会先删除缓存项再释放目标。分发线程池以目标数上限为界，可同时处理阻塞式落地和原生拨号。接收器在下次维护时释放空闲线程池。

中继申请 4 MiB 接收缓冲区，失败后改用 1 MiB，并申请 1 MiB 发送缓冲区。每次唤醒最多读取 64 个数据报，共用一个时间戳。Linux 通过 `recvmmsg` 接收，每个槽有 2,048 字节和按需分配物理页的溢出区。即使批次中的首包很短，后续超大数据报也能完整保留。BSD 循环调用非阻塞 `recvfrom`。

每个 FIFO 最多容纳 256 个数据报或 256 KiB，任一限制先达到即停止入队。接管原生套接字时，在同一把锁下发送首包并排空 FIFO，之后才发布描述符。接收器随后直接发送，无需再持有该锁。应答按关联地址分配给四个按需创建的 `kqueue` 或 `epoll` 分片之一。分片将数据读入复用缓冲区，紧跟在原始报文头之后。`kqueue` 上按排队字节数限制读取量。原生路径只统计发送成功的载荷字节，两个方向都支持空数据报。落地沿用 SDK 流接口约定，读到 EOF 返回零，本地丢弃应答时仍返回完整写入长度。

任一方向的流量都会刷新 300 s 空闲期限。关闭时，所有者先停止接收器，在接管锁内中止各流，等待分片移除相关条目并等待分发线程池退出，最后关闭中继。目标最后一个引用负责关闭原生描述符，避免发送与描述符复用发生竞争。工厂仅持有弱引用，最后一个入站或独立关联释放引用后，事件循环资源随之释放。

## 7. 配置

[模块入口](../../src/module.cpp)读取入站设置和账户字段。节点顶层的 `users` 数组优先级最高，即使为空也生效。

| 入站键 | 类型 | 默认值 | 别名与行为 |
|---|---|---|---|
| `auth` | 字符串 | 有账户时为 `"password"`，否则为 `"noauth"` | 仅接受这两个值。没有初始账户而显式指定 `password` 时，须在节点顶层配置 `"users": []`，再通过 `Users/Add` 动态添加。 |
| `accounts` | 对象数组 | `[]` | 节点顶层没有 `users` 时，模块优先读取 `settings.accounts`，随后按顺序使用 SDK 的 `settings.users`、`settings.clients`、`settings.peers`。 |
| 账户 `email` | 字符串 | `socks-user-N` | 配置中的账户从 1 开始编号（`N`）。动态删除时按邮箱查找。 |
| 账户 `user` | 字符串 | 密码认证必填 | 别名为 `username`，不能为空。 |
| 账户 `pass` | 字符串 | 密码认证必填 | 别名为 `password`，不能为空。 |

| 落地键 | 类型 | 默认值 | 别名与行为 |
|---|---|---|---|
| `user` | 字符串 | `""` | 别名为 `username`。空值只提供 `noauth`，非空时同时提供两种认证方式。 |
| `pass` | 字符串 | `""` | 别名为 `password`。仅在服务端选择 RFC 1929 时发送。 |

## 8. 安全注意事项

- RFC 1929 以明文发送凭据。SOCKS5 没有重放保护。未知用户与密码错误都会收到相同的失败应答，随后连接关闭。账户列表非空时，省略 `settings.auth` 会启用 `password`。
- `UDP ASSOCIATE` 检查控制连接对端 IP，以及请求中指定的非零 `DST.ADDR` 或 `DST.PORT`。`SocksUdpLandingStream` 丢弃来自协商中继地址和端口以外的数据报。
- 有界 `CompactWorkerPool` 在认证和请求解析期间将套接字读写超时设为 15 s。
- 日志、API 和错误消息中不得出现落地凭据（`user`、`pass`）。
- 入站负责认证并移交流量。只有 SDK 出站组件负责选择出口并发起拨号。

## 9. 测试

| 测试 | 覆盖范围 |
|---|---|
| `socks_connect` | 免认证 CONNECT（含应答 `BND.PORT` 校验）、TCP 半关闭、畸形域名和嗅探 |
| `socks_auth` | 拒绝错误凭据、正确凭据中继、配置 `users` 时省略 `auth` 默认启用 `password`、没有 `users` 时拒绝空账户的 `password` 配置，以及动态 `UserOps` |
| `socks_shutdown` | 握手未完成时停止监听、连接洪峰下关闭有界线程池、事件循环接管失败后复用控制描述符、活动 UDP 关联、每轮描述符计数，以及在四处线程启动点注入失败并重试 |
| `socks_udp` | 来源 IP 和 `DST.ADDR`/`DST.PORT` 限制、截断、畸形头部、突发顺序、空数据报、混合超大数据报、保留域名原始编码、交替目标和字节统计 |
| `socks_landing` | 免认证与密码认证、保留域名 ATYP=0x03、代理主机 DNS、UDP ASSOCIATE（IPv4、IPv6、0.0.0.0 改写、超过 4 KiB 的载荷、拒绝伪造的非中继源端口、`abort()` 唤醒）、多落地故障转移、通过 UDP 落地执行 FakeDNS 路由 |

## 10. 性能

### 接管原生 TCP（`f510774`，第 2 项）

在 macOS arm64（`-O3 -UNDEBUG`）上，用历史测试程序 `tests/bench/abba.py` 比较 `r2`（`f510774`）和 `r1_sdk`（`fe632ed`，SDK `7680b6c`）。每轮预热 200 ms 后测量 3.0 s，4 条流，发送负载 1 Gbit/s，顺序为 `ABBAABBA`。两种模式均通过 `abba.py` 检查，SHA-256 摘要一致。

| 模式 | 顺序 | CPU ns/B | Unix 调用次数/MiB | 上下文切换次数 | 物理内存占用（字节） | 线程数 |
|---|---|---|---|---|---|---|
| `W1a` (`32 KiB` 下行) | AB | 0.557 → 0.389 | 39.4 → 48.8 | 8,645 → 3,768 | 1,654,988 → 1,089,728 | 10 → 3 |
| `W1a` (`32 KiB` 下行) | BA | 0.585 → 0.417 | 45.8 → 54.6 | 10,240 → 4,326 | 1,646,808 → 1,081,536 | 10 → 3 |
| `W1b` (`1 KiB` 上行) | AB | 2.469 → 2.291 | 764.4 → 952.1 | 83,508 → 41,102 | 1,646,784 → 1,089,728 | 10 → 3 |
| `W1b` (`1 KiB` 上行) | BA | 2.341 → 1.653 | 591.9 → 494.2 | 62,190 → 26,769 | 1,654,988 → 1,089,728 | 10 → 3 |

`r2` 的 `W1a` 达到 `<= 0.75 ns/B` 的目标，优于阻塞式 `SO_RCVTIMEO`。`W1a` 和 `W1b` 的线程数均从 `10` 降至 `3`，物理内存占用下降约 34%。另一次低负载测试中，`r2` 的 `W1a` 为 `0.678 / 0.732 ns/B`，`W1b` 为 `2.726 / 1.862 ns/B`。

### 未采用的常驻握手池实验（第 3 项）

实验版本使用按需启动的 24 线程 `HandshakePool`、576 字节握手解析缓冲区、`AccountSnapshot`、以 `FlatHashMap` 存储的 `active_fds_` 和缓存的 `bound_host_`。它通过 `6/6` 项测试，但 `W1a`、`W1b`、`W2` 三种模式均未通过 `abba.py`。稳定传输时，保留空闲握手线程后，线程数变化为 `+1`（TCP 为 `3 → 4`，UDP 为 `8 → 9`），物理内存变化为 `+24–32 KiB`，稳定传输性能没有改善，因此恢复到 `f510774`。

### UDP ASSOCIATE 共享事件循环分片（`84168b7`，第 2b 项）

入站 `relay_fd` 和 `control_fd` 由 `SocksRelayReactor` 分片管理，省去了每个关联的接收线程和 `poll()` 唤醒。6 项独立验证（`release`、`leaks`、`ASan+UBSan`、`TSan`、Linux `aarch64` 和 `x86_64`）全部通过，未检测到泄漏或数据竞争。主机后台同时运行 `vitest` 时，`r2b_w2_final.jsonl` 在 30 s 时限内完成 7/8 次 `W2` 观测，每次均验证 `200,000,000` 字节及 SHA-256。以下结果依次给出每字节 CPU 时间、每 MiB 调用次数、上下文切换次数、线程数和物理内存。

- `r2` 为 `14.42–16.66 ns/B`、`4,500–4,516 calls/MiB`、`67,741–70,664 csw`、`8–10` 和 `1.31–1.49 MiB`。
- `r2b` 为 `12.40–14.24 ns/B`、`4,320–4,499 calls/MiB`、`28,451–65,316 csw`、`4–5` 和 `1.26–1.34 MiB`，接近 macOS 每次往返 4 次系统调用时的下限 `4,194 calls/MiB`。

[空闲主机复测](../plans/2026-12-26-data-plane-optimization.md)完成 8/8 次观测。按 AB/BA 顺序，线程数从 8.0/9.0 变为 5.0/4.5，CPU 从 10.81/11.23 变为 10.84/10.46 ns/B，每 MiB 调用次数从 5,231/5,284 变为 5,338/5,295，物理内存占用从 1.28/1.33 变为 1.40/1.30 MiB。AB 顺序的波动超出 `abba.py` 的严格阈值。两种顺序的线程数均减少。

### 零分配 UDP 落地（第 4 项）

`SocksUdpLandingStream` 只预编码一次头部，使用按需分配物理页的 `AlignedRawBuf(65535)` 和 `udp_payload_offset()`。原生 `W1/W2` 负载不会执行落地代码，因而无法从 ABBA 结果判断落地性能。`socks_landing` 除了 IPv4、IPv6 和 FakeDNS 检查，还验证 5,000 字节 UDP 往返。

### 接管原生 UDP（`fe632ed`，第 1 项）

在 macOS arm64（`-O3 -UNDEBUG`、SDK `293f548`、基线 `3cab9dd`）上，父进程驱动四个回环关联，每个关联交替访问四个回显目标。每轮以 500 Mbit/s 发送 1,000 字节载荷，预热 200 ms，测量 3.0 s。只对服务器子进程采样。两轮 ABBA 耗时 27.30 s。全部 8 次运行均验证了含预热在内的 200,000,000 字节载荷、两段路径的 SHA-256 摘要一致性、流量计数和描述符计数。

| 顺序 | CPU ns/B | Unix 调用次数/MiB | 上下文切换次数 | 物理内存占用（字节） | 线程数 |
|---|---|---|---|---|---|
| AB | 19.78 → 14.53 | 4,194 → 5,007 | 238,511 → 108,248 | 1,810,648 → 1,392,844 | 26 → 10 |
| BA | 20.11 → 13.95 | 4,194 → 5,038 | 240,274 → 107,109 | 1,892,580 → 1,474,776 | 26 → 9.5 |

两种顺序下 CPU 和物理内存占用的中位数均下降。轮询和非阻塞批量读取增加了 Unix 调用次数。实测 CPU 和调用次数未达到 7 ns/B 和 2,200 次调用/MiB 的目标。

### 单流历史测量

macOS IPv4 回环测试以同一 Release SDK `da1411f` 比较基线 `550f242` 和候选版本 `ca2aeeb`。独立驱动程序控制一条流的速率，每个方向和速率组合测量 10 s，每对测试交替版本顺序。UDP 先用 1 字节往返预热目标，再发送 1400 字节载荷。TCP 每次写入 65536 字节。用 `getrusage` 测得代理进程的用户态和系统态时间之和，以单核占比表示 CPU。表中每对数值依次为基线和候选版本。

| UDP 方向 | 限速 (Mbit/s) | 接收速率 (Mbit/s) | CPU (%) | 丢包数 |
|---|---:|---:|---:|---:|
| 上行 | 100 | 100.00 / 100.00 | 10.45 / 5.99 | 0 / 0 |
| 上行 | 200 | 199.96 / 200.00 | 22.34 / 10.71 | 32 / 0 |
| 上行 | 500 | 499.77 / 499.08 | 45.42 / 25.13 | 202 / 824 |
| 上行 | 1000 | 999.63 / 994.68 | 91.00 / 49.87 | 334 / 4749 |
| 下行 | 100 | 100.00 / 100.00 | 6.99 / 7.22 | 0 / 0 |
| 下行 | 200 | 200.00 / 200.00 | 12.19 / 10.13 | 0 / 0 |
| 下行 | 500 | 500.00 / 497.99 | 31.52 / 28.39 | 0 / 1798 |
| 下行 | 1000 | 990.93 / 998.83 | 65.35 / 53.88 | 8101 / 1042 |

UDP 上行 CPU 下降 43–52%。基线 UDP 峰值 RSS 为 1.77–2.12 MiB，候选版本为 1.72–1.73 MiB。UDP 序号无重复或倒退。TCP 在每档限速下均完整交付，CPU 随速率有升有降。握手每条连接减少一次 `getsockname`。这两个版本均由 SDK 执行稳定阶段的 TCP 中继。

**丢包复测。** 第二次 10 s 测试在 500 和 1000 Mbit/s 下调换版本顺序。500 Mbit/s 时，候选版本的上行丢包仍较多（337 / 1862）。1000 Mbit/s 时上行丢包为 149 / 0。两档下行丢包分别为 781 / 0 和 1493 / 35。各轮结果存在波动。

另一次 500 Mbit/s、10 s 的测试分别统计 `recvfrom` 返回的数据报、成功提交给内核的发送请求和接收端收到的包。均匀发送时，基线交付全部 446429 包。候选版本在 `recvfrom` 前丢失 54 包，返回的 446375 包全部交付。每 4.032 ms 发送 180 包时，基线在 `recvfrom` 前丢失 175 包，在接收和提交之间丢失 668 包。候选版本在 `recvfrom` 前丢失 808 包，返回的 445592 包全部交付。这些计数可以定位丢包阶段，无法确定内核层面的原因。两个版本均保留默认代理套接字缓冲区。

在加入启动失败回滚之前，另一个开发版本用进程级 C++ 标量分配计数器测量了 1 s。预热后，200 Mbit/s 下的 17857 个上行包触发基线 17862 次分配，候选版本为零。10 s 对比未启用该计数器。共享中继与测量方法见[优化指南](https://github.com/kerlico/kerlico/blob/main/docs/zh/optimization.md)。
