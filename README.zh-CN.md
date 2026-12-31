# kerlico/socks

[English](README.md) · [简体中文](README.zh-CN.md)

本模块为 [Kerlico](https://github.com/kerlico/kerlico) 提供 SOCKS5 入站和落地拨号器。两种角色都接受协议名 `socks` 和 `socks5`。

- 入站支持 IPv4 和 IPv6 上的 TCP `CONNECT` 与 `UDP ASSOCIATE`（RFC 1928 §7）。可选 `noauth` 或 RFC 1929 `password` 认证。密码认证节点支持动态管理用户。
- 落地拨号器可通过免认证或需要凭据的 SOCKS5 服务器连接目标，并支持按顺序故障转移。

## 构建和测试

需要 CMake 3.22 或更高版本和支持 C++20 的编译器。在仓库根目录执行以下命令，假设 Kerlico 源码位于 `../kerlico`。如需自动获取 SDK，请使用全新的构建目录并省略 `-DKERLICO_SDK_DIR`。可通过 `-DKERLICO_SDK_REF` 指定分支或标签，默认值为 `main`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-socks-server --version
```

## 检查配置并运行

构建会生成协议库和单协议服务器。服务器使用与 `kerlico-server` 相同的配置格式。请先编辑[示例配置](examples/config.json)。

示例监听 `0.0.0.0`，其中端口 `1080` 的入站启用 `noauth`。在本机使用时，请先将两个入站都绑定到 `127.0.0.1`，并替换密码认证节点中的 `REPLACE_ME`。RFC 1929 以明文传输密码。

```bash
./build/kerlico-socks-server -t -c examples/config.json
./build/kerlico-socks-server -c examples/config.json
```

## 文档

- [协议设计](docs/zh/design.md)介绍报文格式、握手、会话生命周期、数据面和配置。
- [Kerlico 系统架构](https://github.com/kerlico/kerlico/blob/main/docs/zh/architecture.md)介绍各模块如何协作。

## 许可证

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
