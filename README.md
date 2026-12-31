# kerlico/socks

[English](README.md) · [简体中文](README.zh-CN.md)

[Kerlico](https://github.com/kerlico/kerlico) provides a SOCKS5 inbound and landing dialer through this module. Both roles accept the protocol names `socks` and `socks5`.

- The inbound supports TCP `CONNECT` and `UDP ASSOCIATE` (RFC 1928 §7) over IPv4 and IPv6. Choose `noauth` or RFC 1929 `password` authentication. Password nodes support dynamic user management.
- The landing dialer connects through a SOCKS5 server with or without credentials and participates in ordered failover.

## Build and test

Use CMake 3.22 or later and a C++20 compiler. Run these commands from the repository root with Kerlico checked out at `../kerlico`. To fetch the SDK, use a fresh build directory and omit `-DKERLICO_SDK_DIR`. Select a branch or tag with `-DKERLICO_SDK_REF` (default `main`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKERLICO_SDK_DIR="$PWD/../kerlico"
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-socks-server --version
```

## Check the configuration and run

The build produces the protocol library and a single-protocol server that reads the same configuration format as `kerlico-server`. Edit the [example configuration](examples/config.json) first.

The example listens on `0.0.0.0` and includes a `noauth` inbound on port `1080`. For local use, bind both inbounds to `127.0.0.1` and replace `REPLACE_ME` on the password node before starting the server. RFC 1929 sends passwords in cleartext.

```bash
./build/kerlico-socks-server -t -c examples/config.json
./build/kerlico-socks-server -c examples/config.json
```

## Documentation

- The [protocol design](docs/design.md) covers the wire format, handshake, session lifecycle, data plane and configuration.
- The [Kerlico architecture](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md) explains how modules work together.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
