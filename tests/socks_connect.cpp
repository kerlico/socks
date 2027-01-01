#include "socks.hpp"
#include "socks_wire.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

// A small TCP echo server for one connection.
uint16_t start_echo() {
    uint16_t port = free_port();
    std::thread([port]() {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
            ::listen(fd, 1) < 0) {
            ::close(fd);
            return;
        }
        int client = ::accept(fd, nullptr, nullptr);
        if (client < 0) {
            ::close(fd);
            return;
        }
        uint8_t buffer[1024];
        for (;;) {
            ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            size_t done = 0;
            while (done < static_cast<size_t>(n)) {
                ssize_t w = ::send(client, buffer + done, n - done, 0);
                if (w <= 0) break;
                done += static_cast<size_t>(w);
            }
        }
        ::close(client);
        ::close(fd);
    }).detach();
    return port;
}

// A minimal blocking SOCKS5 client used by the test.
struct SocksClient {
    int fd;

    explicit SocksClient(uint16_t port) {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    }

    ~SocksClient() { ::close(fd); }

    bool greet_noauth() {
        uint8_t hello[] = {5, 1, 0};
        if (::send(fd, hello, sizeof(hello), 0) != 3) return false;
        uint8_t reply[2];
        if (::recv(fd, reply, 2, 0) != 2) return false;
        return reply[0] == 5 && reply[1] == 0;
    }

    uint16_t last_bnd_port{0};

    bool connect_target(uint16_t port) {
        uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1,
                             uint8_t(port >> 8), uint8_t(port)};
        if (::send(fd, request, sizeof(request), 0) != 10) return false;
        uint8_t reply[10];
        if (::recv(fd, reply, 10, 0) != 10) return false;
        if (reply[0] != 5 || reply[2] != 0 || reply[3] != 1) return false;
        last_bnd_port = static_cast<uint16_t>((uint16_t(reply[8]) << 8) | reply[9]);
        return reply[1] == 0;
    }

    bool send(const char* data, size_t length) {
        return ::send(fd, data, length, 0) == static_cast<ssize_t>(length);
    }

    size_t receive(uint8_t* buffer, size_t capacity) {
        return static_cast<size_t>(::recv(fd, buffer, capacity, 0));
    }
};

}  // namespace

int main() {
    uint16_t echo_port = start_echo();
    uint16_t socks_port = free_port();

    Stats stats;
    Outbound outbound;
    SocksInbound socks("socks-node", outbound, stats, /*require_password=*/false);
    assert(socks.listen("127.0.0.1", socks_port));

    // Let the accept loop start.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    SocksClient client(socks_port);
    assert(client.greet_noauth());
    assert(client.connect_target(echo_port));
    assert(client.last_bnd_port == socks_port);

    const char* payload = "ping over socks";
    assert(client.send(payload, std::strlen(payload)));

    assert(::shutdown(client.fd, SHUT_WR) == 0);
    uint8_t reply[64];
    size_t n = client.receive(reply, sizeof(reply));
    assert(n == std::strlen(payload));
    assert(std::memcmp(reply, payload, n) == 0);

    assert(client.receive(reply, sizeof(reply)) == 0);

    // A slow client must receive the entire downlink before server FIN. The
    // client may continue to write after the origin half-closes its send side.
    {
        int listener = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(listener >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof(addr);
        assert(::bind(listener, reinterpret_cast<sockaddr*>(&addr), len) == 0);
        assert(::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        assert(::listen(listener, 1) == 0);
        SocksClient c(socks_port);
        set_tcp_socket_timeouts(c.fd, 5000, 5000);
        assert(c.greet_noauth() && c.connect_target(ntohs(addr.sin_port)));
        int target = ::accept(listener, nullptr, nullptr);
        assert(target >= 0);
        set_tcp_socket_timeouts(target, 5000, 5000);
        std::vector<uint8_t> bytes(2 * 1024 * 1024 + 117), received(bytes.size());
        for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = uint8_t(i * 37 + (i >> 8));
        std::thread writer([&] {
            assert(socks_wire::write_all(target, bytes.data(), bytes.size()));
            assert(::shutdown(target, SHUT_WR) == 0);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        assert(socks_wire::read_exact(c.fd, received.data(), received.size()));
        assert(received == bytes);
        uint8_t last;
        assert(::recv(c.fd, &last, 1, 0) == 0);
        assert(c.send("x", 1));
        assert(::shutdown(c.fd, SHUT_WR) == 0);
        assert(::recv(target, &last, 1, 0) == 1 && last == 'x');
        assert(::recv(target, &last, 1, 0) == 0);
        writer.join();
        ::close(target);
        ::close(listener);
    }

    // Regression 1: ATYP=0x03 domain containing embedded NUL byte must be rejected.
    {
        SocksClient bad(socks_port);
        assert(bad.greet_noauth());
        const uint8_t bad_req[] = {
            5, 1, 0, 3, 9, 'e', 'v', 'i', 'l', '\0', '.', 'c', 'o', 'm', 0x00, 0x50};
        assert(::send(bad.fd, bad_req, sizeof(bad_req), 0) == static_cast<ssize_t>(sizeof(bad_req)));
        struct timeval tv{2, 0};
        ::setsockopt(bad.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        uint8_t rep[16]{};
        assert(::recv(bad.fd, rep, sizeof(rep), 0) <= 0);
    }

    // Regression 2: sniff=true on SOCKS5 IP literal MUST NOT deadlock (both
    // client-first HTTP sniffing AND server-first banner protocol with 200ms fallback).
    {
        uint16_t sniff_socks_port = free_port();
        uint16_t banner_port = free_port();
        // Start a server-first banner server (like SSH/SMTP): speaks first on accept.
        std::thread([banner_port]() {
            int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            int yes = 1;
            ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(banner_port);
            if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
                ::listen(fd, 4) < 0) {
                ::close(fd);
                return;
            }
            int c = ::accept(fd, nullptr, nullptr);
            if (c >= 0) {
                const char* banner = "SSH-2.0-kerlico\r\n";
                ::send(c, banner, std::strlen(banner), 0);
                ::close(c);
            }
            ::close(fd);
        }).detach();

        Stats sniff_stats;
        Outbound sniff_outbound;
        std::atomic<int> sniff_rule_hits{0};
        sniff_outbound.add_landing_endpoint(
            {"sniff-hit", [&](const Destination&) -> std::shared_ptr<InboundStream> {
                 sniff_rule_hits.fetch_add(1);
                 // Simple echo mock stream.
                 class EchoMock : public InboundStream {
                 public:
                     size_t read(uint8_t* b, size_t cap) override {
                         std::unique_lock<std::mutex> lk(mu_);
                         cv_.wait(lk, [&] { return !buf_.empty() || closed_; });
                         if (buf_.empty()) return 0;
                         size_t k = std::min(cap, buf_.size());
                         std::memcpy(b, buf_.data(), k);
                         buf_.erase(0, k);
                         return k;
                     }
                     size_t write(const uint8_t* d, size_t len) override {
                         std::lock_guard<std::mutex> lk(mu_);
                         buf_.append(reinterpret_cast<const char*>(d), len);
                         cv_.notify_all();
                         return len;
                     }
                     void close_write() override {
                         std::lock_guard<std::mutex> lk(mu_);
                         closed_ = true;
                         cv_.notify_all();
                     }
                 private:
                     std::mutex mu_;
                     std::condition_variable cv_;
                     std::string buf_;
                     bool closed_{false};
                 };
                 return std::make_shared<EchoMock>();
             }});
        NodeRoute nr;
        nr.sniff = true;
        nr.default_choice = OutboundChoice::Default;
        nr.rules = {Rule{{"full:sniff.socks.test"}, OutboundChoice::Landing, "sniff-hit"}};
        sniff_outbound.set_node_route("sniff-socks", nr);

        SocksInbound sniff_socks("sniff-socks", sniff_outbound, sniff_stats, false);
        assert(sniff_socks.listen("127.0.0.1", sniff_socks_port));
        std::this_thread::sleep_for(std::chrono::milliseconds(50));

        // 2a. Client-first HTTP over IP literal: SOCKS reply arrives before sniff,
        //     then Host header routes to `sniff-hit`.
        {
            SocksClient c(sniff_socks_port);
            struct timeval tv{3, 0};
            ::setsockopt(c.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            assert(c.greet_noauth());
            assert(c.connect_target(echo_port));
            const char* http = "GET / HTTP/1.1\r\nHost: sniff.socks.test\r\n\r\n";
            assert(c.send(http, std::strlen(http)));
            uint8_t got[128]{};
            ssize_t r = ::recv(c.fd, got, sizeof(got), 0);
            assert(r == static_cast<ssize_t>(std::strlen(http)));
            assert(std::memcmp(got, http, static_cast<size_t>(r)) == 0);
            assert(sniff_rule_hits.load() == 1);
        }

        // A silent client must receive the SSH banner after the 200 ms sniff timeout.
        {
            SocksClient c(sniff_socks_port);
            struct timeval tv{3, 0};
            ::setsockopt(c.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            assert(c.greet_noauth());
            assert(c.connect_target(banner_port));
            uint8_t got[64]{};
            ssize_t r = ::recv(c.fd, got, sizeof(got), 0);
            assert(r == static_cast<ssize_t>(std::strlen("SSH-2.0-kerlico\r\n")));
            assert(std::memcmp(got, "SSH-2.0-kerlico\r\n", static_cast<size_t>(r)) == 0);
        }
    }

    std::printf("socks connect end-to-end test ok\n");
    return 0;
}
