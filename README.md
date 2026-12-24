# kerlico/socks

SOCKS5 server inbound and landing dialer for [Kerlico](https://github.com/kerlico/kerlico):

- **Inbound**: `noauth` and `password` (RFC 1929) authentication, TCP CONNECT and UDP ASSOCIATE (RFC 1928 §7), IPv4 and IPv6, dynamic user management.
- **Landing**: the SOCKS5 landing dialer for landing endpoints and ordered failover policies.

Server inbound aliases: `socks`, `socks5`. Landing role: yes.

## Build and test

```bash
cmake -S . -B build -DKERLICO_SDK_DIR=<path to a kerlico checkout>   # omit to fetch kerlico/kerlico
cmake --build build -j8
ctest --test-dir build --output-on-failure
./build/kerlico-socks-server -t -c examples/config.json   # check a config
./build/kerlico-socks-server -c examples/config.json
```

## Documentation

- [docs/design.md](docs/design.md): wire format, lifecycle, configuration.
- [kerlico/kerlico docs/architecture.md](https://github.com/kerlico/kerlico/blob/main/docs/architecture.md): overall design.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
