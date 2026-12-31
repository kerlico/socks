// SOCKS5 landing client dialer + IPv6 listener end-to-end tests:
// - TCP (no-auth & password auth, domain ATYP=0x03 preservation, DNS resolution of proxy host)
// - UDP ASSOCIATE (IPv4, IPv6, and 0.0.0.0 unspecified relay address rewrite)
// - Multi-landing failover on dead port and wrong credentials via Outbound.

#include "socks.hpp"
#include "socks_wire.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

uint16_t free_port_v4(int socktype = SOCK_STREAM) {
    int fd = ::socket(AF_INET, socktype, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

bool ipv6_loopback_available() {
    int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return false;
    int yes = 1;
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    bool ok = (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    ::close(fd);
    return ok;
}

uint16_t start_tcp_echo_v4(bool close_after_one = false) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(::listen(fd, 16) == 0);
    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0);
    uint16_t port = ntohs(bound.sin_port);

    std::thread([fd, close_after_one]() {
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client, close_after_one]() {
                uint8_t buf[4096];
                for (;;) {
                    ssize_t n = ::recv(client, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buf + done, static_cast<size_t>(n) - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                    if (close_after_one) break;
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
    return port;
}

uint16_t start_tcp_echo_v6() {
    int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    assert(fd >= 0);
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(::listen(fd, 16) == 0);
    sockaddr_in6 bound{};
    socklen_t len = sizeof(bound);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0);
    uint16_t port = ntohs(bound.sin6_port);

    std::thread([fd]() {
        for (;;) {
            int client = ::accept(fd, nullptr, nullptr);
            if (client < 0) break;
            std::thread([client]() {
                uint8_t buf[4096];
                for (;;) {
                    ssize_t n = ::recv(client, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buf + done, static_cast<size_t>(n) - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                }
                ::close(client);
            }).detach();
        }
        ::close(fd);
    }).detach();
    return port;
}

uint16_t start_udp_echo_v4() {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0);
    uint16_t port = ntohs(bound.sin_port);

    std::thread([fd]() {
        uint8_t buf[8192];
        for (;;) {
            sockaddr_in from{};
            socklen_t flen = sizeof(from);
            ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from),
                                   &flen);
            if (n <= 0) break;
            ::sendto(fd, buf, static_cast<size_t>(n), 0, reinterpret_cast<sockaddr*>(&from), flen);
        }
        ::close(fd);
    }).detach();
    return port;
}

uint16_t start_udp_echo_v6() {
    int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
    assert(fd >= 0);
    int yes = 1;
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = 0;
    assert(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    sockaddr_in6 bound{};
    socklen_t len = sizeof(bound);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0);
    uint16_t port = ntohs(bound.sin6_port);

    std::thread([fd]() {
        uint8_t buf[8192];
        for (;;) {
            sockaddr_in6 from{};
            socklen_t flen = sizeof(from);
            ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from),
                                   &flen);
            if (n <= 0) break;
            ::sendto(fd, buf, static_cast<size_t>(n), 0, reinterpret_cast<sockaddr*>(&from), flen);
        }
        ::close(fd);
    }).detach();
    return port;
}

// One-shot mock SOCKS5 UDP server that replies with BND.ADDR = 0.0.0.0:<relay_port>
// and echoes the wrapped SOCKS5 UDP packet back to the sender.
uint16_t start_zero_bind_udp_socks_mock() {
    int tcp_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(tcp_fd >= 0);
    sockaddr_in taddr{};
    taddr.sin_family = AF_INET;
    taddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    taddr.sin_port = 0;
    assert(::bind(tcp_fd, reinterpret_cast<sockaddr*>(&taddr), sizeof(taddr)) == 0);
    assert(::listen(tcp_fd, 4) == 0);
    socklen_t tlen = sizeof(taddr);
    assert(::getsockname(tcp_fd, reinterpret_cast<sockaddr*>(&taddr), &tlen) == 0);
    uint16_t tcp_port = ntohs(taddr.sin_port);

    int udp_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(udp_fd >= 0);
    sockaddr_in uaddr{};
    uaddr.sin_family = AF_INET;
    uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    uaddr.sin_port = 0;
    assert(::bind(udp_fd, reinterpret_cast<sockaddr*>(&uaddr), sizeof(uaddr)) == 0);
    socklen_t ulen = sizeof(uaddr);
    assert(::getsockname(udp_fd, reinterpret_cast<sockaddr*>(&uaddr), &ulen) == 0);
    uint16_t udp_port = ntohs(uaddr.sin_port);

    std::thread([tcp_fd, udp_fd, udp_port]() {
        int c = ::accept(tcp_fd, nullptr, nullptr);
        if (c >= 0) {
            uint8_t buf[64];
            (void)::recv(c, buf, 3, 0);
            uint8_t mrep[] = {5, 0};
            (void)::send(c, mrep, 2, 0);
            (void)::recv(c, buf, 10, 0);
            // Reply with 0.0.0.0:udp_port!
            uint8_t rep[] = {5, 0, 0, 1, 0, 0, 0, 0,
                             static_cast<uint8_t>(udp_port >> 8),
                             static_cast<uint8_t>(udp_port & 0xFF)};
            (void)::send(c, rep, sizeof(rep), 0);

            uint8_t pkt[2048];
            sockaddr_in from{};
            socklen_t flen = sizeof(from);
            ssize_t n = ::recvfrom(udp_fd, pkt, sizeof(pkt), 0,
                                   reinterpret_cast<sockaddr*>(&from), &flen);
            if (n > 0) {
                ::sendto(udp_fd, pkt, static_cast<size_t>(n), 0,
                         reinterpret_cast<sockaddr*>(&from), flen);
            }
            uint8_t dummy = 0;
            while (::recv(c, &dummy, 1, 0) > 0) {
            }
            ::close(c);
        }
        ::close(udp_fd);
        ::close(tcp_fd);
    }).detach();
    return tcp_port;
}

class OneShotUserStream : public InboundStream {
public:
    explicit OneShotUserStream(std::string payload) : payload_(std::move(payload)) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (sent_) return 0;
        sent_ = true;
        size_t n = std::min(capacity, payload_.size());
        std::memcpy(buffer, payload_.data(), n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        received_.append(reinterpret_cast<const char*>(data), length);
        return length;
    }

    void report_connect(bool ok) override { connected = ok; }

    bool connected{false};
    std::string received_;

private:
    std::string payload_;
    bool sent_{false};
};

}  // namespace

int main() {
    const uint16_t tcp_echo = start_tcp_echo_v4(false);
    const uint16_t tcp_echo_oneshot = start_tcp_echo_v4(true);
    const uint16_t udp_echo = start_udp_echo_v4();

    // Upstream SOCKS5 server with custom DNS hosts ("echo.socks.test" -> 127.0.0.1)
    // and password auth enabled.
    DnsConfig upstream_dns_cfg;
    upstream_dns_cfg.hosts["echo.socks.test"] = {"127.0.0.1"};
    Outbound upstream_outbound;
    upstream_outbound.set_dns(std::make_shared<DnsResolver>(upstream_dns_cfg));
    Stats upstream_stats;

    SocksInbound upstream_socks("upstream-socks", upstream_outbound, upstream_stats,
                                /*require_password=*/true);
    upstream_socks.add_user({"alice@socks", "alice", "s3cr3t"});
    assert(upstream_socks.listen("127.0.0.1", 0));
    const uint16_t socks_port = upstream_socks.bound_port();
    assert(socks_port != 0);

    // Local DNS for resolving the landing server domain "socks-proxy.local" -> 127.0.0.1
    // (note: local DNS does NOT know "echo.socks.test", proving ATYP=0x03 preservation!).
    DnsConfig client_dns_cfg;
    client_dns_cfg.hosts["socks-proxy.local"] = {"127.0.0.1"};
    auto client_dns = std::make_shared<DnsResolver>(client_dns_cfg);

    // 1. Direct TCP landing with password auth + domain ATYP=0x03 preservation + splice fds + half-close.
    {
        auto dial = make_socks_landing(
            SocksLandingConfig{"socks-proxy.local", socks_port, "alice", "s3cr3t", client_dns});
        auto stream = dial(Destination{"echo.socks.test", tcp_echo, Transport::Tcp});
        assert(stream != nullptr);
        assert(stream->splice_read_fd() >= 0);
        assert(stream->splice_write_fd() >= 0);

        const char* msg = "hello socks5 landing tcp";
        assert(stream->write(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg)) ==
               std::strlen(msg));
        stream->close_write();
        uint8_t reply[64]{};
        size_t got = stream->read(reply, sizeof(reply));
        assert(got == std::strlen(msg));
        assert(std::memcmp(reply, msg, got) == 0);
    }

    // 2. Wrong password fails before returning a stream and leaks no credentials.
    {
        auto bad_dial = make_socks_landing(
            SocksLandingConfig{"127.0.0.1", socks_port, "alice", "wrong-secret", client_dns});
        bool failed = false;
        try {
            auto s = bad_dial(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
            failed = (s == nullptr);
        } catch (const OpenError& err) {
            failed = true;
            assert(std::string(err.what()).find("wrong-secret") == std::string::npos);
            assert(std::string(err.what()).find("alice") == std::string::npos);
        }
        assert(failed);
    }

    // 3. Direct UDP landing over SOCKS5 UDP ASSOCIATE (two back-to-back packets).
    {
        auto dial = make_socks_landing(
            SocksLandingConfig{"127.0.0.1", socks_port, "alice", "s3cr3t", client_dns});
        auto stream = dial(Destination{"echo.socks.test", udp_echo, Transport::Udp});
        assert(stream != nullptr);

        for (const char* msg : {"udp-socks-1", "udp-socks-2"}) {
            size_t len = std::strlen(msg);
            assert(stream->write(reinterpret_cast<const uint8_t*>(msg), len) == len);
            uint8_t buf[128]{};
            size_t got = stream->read(buf, sizeof(buf));
            assert(got == len);
            assert(std::memcmp(buf, msg, len) == 0);
        }
        // Exercise >4 KiB datagrams with the pre-encoded header and demand-paged rx_buf_.
        std::vector<uint8_t> jumbo(5000), echo(5000);
        for (size_t i = 0; i < jumbo.size(); ++i) jumbo[i] = static_cast<uint8_t>(i * 29 + 7);
        assert(stream->write(jumbo.data(), jumbo.size()) == jumbo.size());
        size_t got = stream->read(echo.data(), echo.size());
        assert(got == jumbo.size() && echo == jumbo);
    }

    // Restore the fake destination for routing while preserving its client-side
    // reply header. Only the upstream SOCKS node can resolve the real domain.
    {
        DnsConfig config;
        config.fakedns = true;
        auto dns = std::make_shared<DnsResolver>(config);
        auto fake = dns->fake_pool().allocate_v4("echo.socks.test");
        Stats stats;
        Outbound local;
        local.set_dns(dns);
        local.set_bypass_private_ip(false);
        local.add_landing_endpoint(
            {"upstream", make_socks_landing({"127.0.0.1", socks_port, "alice", "s3cr3t", nullptr})});
        NodeRoute route;
        route.rules = {Rule{{"full:echo.socks.test"}, OutboundChoice::Landing, "upstream"}};
        local.set_node_route("udp-entry", route);
        {
            SocksInbound entry("udp-entry", local, stats);
            assert(entry.listen("127.0.0.1", 0));
            auto dial = make_socks_landing({"127.0.0.1", entry.bound_port(), "", "", nullptr});
            auto stream = dial(Destination{fake, udp_echo, Transport::Udp});
            for (uint8_t id = 1; id <= 3; ++id) {
                assert(stream->write(&id, 1) == 1);
                uint8_t received[4];
                assert(stream->read(received, sizeof(received)) == 1 && received[0] == id);
            }
        }
        assert(stats.get("outbound>>>landing>>>endpoint>>>upstream>>>traffic>>>uplink") == 3);
        assert(stats.get("outbound>>>landing>>>endpoint>>>upstream>>>traffic>>>downlink") == 3);
    }

    // 4. UDP ASSOCIATE reply with 0.0.0.0 relay IP is rewritten to server's IP.
    {
        uint16_t mock_port = start_zero_bind_udp_socks_mock();
        auto dial = make_socks_landing(SocksLandingConfig{"127.0.0.1", mock_port, "", "", nullptr});
        auto stream = dial(Destination{"127.0.0.1", udp_echo, Transport::Udp});
        assert(stream != nullptr);

        const char* msg = "zero-bind-rewrite";
        size_t len = std::strlen(msg);
        assert(stream->write(reinterpret_cast<const uint8_t*>(msg), len) == len);
        uint8_t buf[128]{};
        size_t got = stream->read(buf, sizeof(buf));
        assert(got == len);
        assert(std::memcmp(buf, msg, len) == 0);
    }

    // 5. Outbound multi-landing failover: dead port -> wrong password -> good SOCKS5 landing.
    {
        uint16_t dead_port = free_port_v4();
        Outbound mid_outbound;
        mid_outbound.add_landing_endpoint(
            {"dead", make_socks_landing({"127.0.0.1", dead_port, "", "", nullptr})});
        mid_outbound.add_landing_endpoint(
            {"bad-auth", make_socks_landing({"127.0.0.1", socks_port, "alice", "bad", nullptr})});
        mid_outbound.add_landing_endpoint(
            {"good", make_socks_landing({"127.0.0.1", socks_port, "alice", "s3cr3t", nullptr})});
        mid_outbound.add_landing_policy({"pool", {"dead", "bad-auth", "good"}});
        mid_outbound.set_default_landing_policy("pool");

        auto user = std::make_shared<OneShotUserStream>("failover-ok");
        Handoff flow{"entry", "bob@entry",
                     Destination{"echo.socks.test", tcp_echo_oneshot, Transport::Tcp}, user};
        Stats mid_stats;
        assert(mid_outbound.dispatch(std::move(flow), {}, OutboundChoice::Landing, mid_stats,
                                     std::nullopt));
        assert(user->connected);
        assert(user->received_ == "failover-ok");
        assert(mid_stats.get("outbound>>>landing>>>endpoint>>>good>>>traffic>>>uplink") ==
               std::strlen("failover-ok"));
    }

    // 6. IPv6 listener (IPV6_V6ONLY=1) + IPv6 SOCKS5 landing (TCP & UDP).
    if (ipv6_loopback_available()) {
        const uint16_t echo6_tcp = start_tcp_echo_v6();
        const uint16_t echo6_udp = start_udp_echo_v6();

        Outbound out6;
        Stats stats6;
        SocksInbound socks6("socks-v6", out6, stats6, /*require_password=*/false);
        assert(socks6.listen("::1", 0));
        uint16_t port6 = socks6.bound_port();
        assert(port6 != 0);

        auto dial6 = make_socks_landing(SocksLandingConfig{"::1", port6, "", "", nullptr});
        {
            auto s = dial6(Destination{"::1", echo6_tcp, Transport::Tcp});
            assert(s != nullptr);
            const char* msg = "ipv6-tcp-ping";
            assert(s->write(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg)) ==
                   std::strlen(msg));
            uint8_t buf[64]{};
            size_t n = s->read(buf, sizeof(buf));
            assert(n == std::strlen(msg));
            assert(std::memcmp(buf, msg, n) == 0);
        }
        {
            auto s = dial6(Destination{"::1", echo6_udp, Transport::Udp});
            assert(s != nullptr);
            const char* msg = "ipv6-udp-ping";
            assert(s->write(reinterpret_cast<const uint8_t*>(msg), std::strlen(msg)) ==
                   std::strlen(msg));
            uint8_t buf[64]{};
            size_t n = s->read(buf, sizeof(buf));
            assert(n == std::strlen(msg));
            assert(std::memcmp(buf, msg, n) == 0);
        }
    }

    // 7. Regression: SocksUdpLandingStream drops spoofed packets from arbitrary
    //    third-party ports and accepts only datagrams from the negotiated relay endpoint.
    {
        int tcp_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int relay_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        int spoof_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(tcp_fd >= 0 && relay_fd >= 0 && spoof_fd >= 0);

        sockaddr_in taddr{};
        taddr.sin_family = AF_INET;
        taddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        taddr.sin_port = 0;
        socklen_t tlen = sizeof(taddr);
        assert(::bind(tcp_fd, reinterpret_cast<sockaddr*>(&taddr), tlen) == 0);
        assert(::listen(tcp_fd, 4) == 0);
        assert(::getsockname(tcp_fd, reinterpret_cast<sockaddr*>(&taddr), &tlen) == 0);
        const uint16_t mock_tcp_port = ntohs(taddr.sin_port);

        sockaddr_in raddr{};
        raddr.sin_family = AF_INET;
        raddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        raddr.sin_port = 0;
        socklen_t rlen = sizeof(raddr);
        assert(::bind(relay_fd, reinterpret_cast<sockaddr*>(&raddr), rlen) == 0);
        assert(::getsockname(relay_fd, reinterpret_cast<sockaddr*>(&raddr), &rlen) == 0);
        const uint16_t mock_relay_port = ntohs(raddr.sin_port);

        sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        saddr.sin_port = 0;
        socklen_t slen = sizeof(saddr);
        assert(::bind(spoof_fd, reinterpret_cast<sockaddr*>(&saddr), slen) == 0);
        assert(::getsockname(spoof_fd, reinterpret_cast<sockaddr*>(&saddr), &slen) == 0);
        assert(ntohs(saddr.sin_port) != mock_relay_port);

        std::thread mock_server([tcp_fd, relay_fd, spoof_fd, mock_relay_port, udp_echo]() {
            int c = ::accept(tcp_fd, nullptr, nullptr);
            assert(c >= 0);
            uint8_t buf[64]{};
            assert(socks_wire::read_exact(c, buf, 3));
            const uint8_t mrep[] = {5, 0};
            assert(socks_wire::write_all(c, mrep, sizeof(mrep)));
            assert(socks_wire::read_exact(c, buf, 10));
            const uint8_t rep[] = {5, 0, 0, 1, 127, 0, 0, 1,
                                   static_cast<uint8_t>(mock_relay_port >> 8),
                                   static_cast<uint8_t>(mock_relay_port & 0xFF)};
            assert(socks_wire::write_all(c, rep, sizeof(rep)));

            // Wait for the landing stream's initial outbound UDP packet to learn its port.
            uint8_t pkt[2048]{};
            sockaddr_in client_udp{};
            socklen_t clen = sizeof(client_udp);
            ssize_t n = ::recvfrom(relay_fd, pkt, sizeof(pkt), 0,
                                   reinterpret_cast<sockaddr*>(&client_udp), &clen);
            assert(n > 0);

            // Inject 3 valid-looking SOCKS5 UDP frames from `spoof_fd` (non-relay port)
            // ahead of the legitimate reply from `relay_fd`.
            const char* forged = "spoofed-payload";
            auto forged_pkt = socks_wire::wrap_udp_header(
                "127.0.0.1", udp_echo, reinterpret_cast<const uint8_t*>(forged),
                std::strlen(forged));
            assert(forged_pkt.has_value());
            for (int i = 0; i < 3; ++i) {
                assert(::sendto(spoof_fd, forged_pkt->data(), forged_pkt->size(), 0,
                                reinterpret_cast<const sockaddr*>(&client_udp), clen) ==
                       static_cast<ssize_t>(forged_pkt->size()));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(15));

            const char* authentic = "authentic-relay-reply";
            auto auth_pkt = socks_wire::wrap_udp_header(
                "127.0.0.1", udp_echo, reinterpret_cast<const uint8_t*>(authentic),
                std::strlen(authentic));
            assert(auth_pkt.has_value());
            assert(::sendto(relay_fd, auth_pkt->data(), auth_pkt->size(), 0,
                            reinterpret_cast<const sockaddr*>(&client_udp), clen) ==
                   static_cast<ssize_t>(auth_pkt->size()));

            uint8_t dummy = 0;
            while (::recv(c, &dummy, 1, 0) > 0) {
            }
            ::close(c);
        });

        auto dial = make_socks_landing(
            SocksLandingConfig{"127.0.0.1", mock_tcp_port, "", "", nullptr});
        auto stream = dial(Destination{"127.0.0.1", udp_echo, Transport::Udp});
        assert(stream != nullptr);

        const char* probe = "probe";
        assert(stream->write(reinterpret_cast<const uint8_t*>(probe), std::strlen(probe)) ==
               std::strlen(probe));
        uint8_t rx[128]{};
        size_t got = stream->read(rx, sizeof(rx));
        const char* expected = "authentic-relay-reply";
        assert(got == std::strlen(expected));
        assert(std::memcmp(rx, expected, got) == 0);

        // Also verify SocksUdpLandingStream::abort() wakes a blocked read() immediately
        // and rejects subsequent writes.
        std::atomic<bool> read_exited{false};
        std::thread blocked_reader([&]() {
            uint8_t b[64]{};
            size_t r = stream->read(b, sizeof(b));
            assert(r == 0);
            read_exited.store(true, std::memory_order_release);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        const auto t0 = std::chrono::steady_clock::now();
        stream->abort();
        blocked_reader.join();
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - t0)
                                    .count();
        assert(read_exited.load(std::memory_order_acquire));
        assert(elapsed_ms < 250);
        bool write_rejected = false;
        try {
            (void)stream->write(reinterpret_cast<const uint8_t*>("x"), 1);
        } catch (const OpenError&) {
            write_rejected = true;
        }
        assert(write_rejected);

        stream.reset();
        mock_server.join();
        ::close(spoof_fd);
        ::close(relay_fd);
        ::close(tcp_fd);
    }

    // 8. Regression: SocksTcpLandingStream::abort() wakes a blocked read() cleanly.
    {
        auto dial = make_socks_landing(
            SocksLandingConfig{"127.0.0.1", socks_port, "alice", "s3cr3t", client_dns});
        auto stream = dial(Destination{"127.0.0.1", tcp_echo, Transport::Tcp});
        assert(stream != nullptr);
        std::thread blocked_reader([&]() {
            uint8_t b[64]{};
            assert(stream->read(b, sizeof(b)) == 0);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        stream->abort();
        blocked_reader.join();
        bool write_rejected = false;
        try {
            (void)stream->write(reinterpret_cast<const uint8_t*>("x"), 1);
        } catch (const OpenError&) {
            write_rejected = true;
        }
        assert(write_rejected);
    }

    std::printf("socks landing and ipv6 end-to-end tests ok\n");
    return 0;
}
