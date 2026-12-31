#include "socks.hpp"
#include "socks_reactor.hpp"
#include "socks_wire.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <fcntl.h>
#include <system_error>

using namespace kerlico;

static std::atomic<bool> fail_next{false};

void kerlico::socks_before_thread_start() {
    if (fail_next.exchange(false)) {
        throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
    }
}

namespace kerlico {

static std::atomic<bool> fail_relay_flow{false};

void socks_before_relay_flow() {
    if (fail_relay_flow.exchange(false)) throw std::bad_alloc();
}

struct SocksUdpHandoffTest {
    static void run(Outbound& outbound, Stats& stats) {
        auto reactor = SocksRelayReactor::acquire();
        int pair[2];
        assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        {
            UdpAssociate relay(pair[0], "handoff", outbound, stats, "node");
            assert(relay.bind_relay("127.0.0.1", false));
            fail_relay_flow = true;
            assert(!relay.attach_to_reactor(&relay, reactor));
            assert(!fail_relay_flow);
            assert(::fcntl(pair[0], F_GETFD) == -1 && errno == EBADF);
            // The failed handoff released both sockets. A new owner can
            // immediately reuse the control descriptor before relay dies.
            assert(::dup2(pair[1], pair[0]) == pair[0]);
        }
        assert(::fcntl(pair[0], F_GETFD) >= 0);
        ::close(pair[0]);
        ::close(pair[1]);
    }
};

}  // namespace kerlico

namespace {
int fd_count() {
    int count = 0;
    for (int fd = 0; fd < 1024; ++fd) count += ::fcntl(fd, F_GETFD) >= 0;
    return count;
}

int connect_client(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    set_tcp_socket_timeouts(fd, 3000, 3000);
    return fd;
}

// Faults are injected immediately before thread construction. Reuse the same
// listener, association and target so stale registration breaks the retry.
void failed_starts(Outbound& outbound, Stats& stats) {
    const int before = fd_count();
    {
        SocksInbound inbound("retry", outbound, stats);
        fail_next = true;
        assert(!inbound.listen("127.0.0.1", 0));
        assert(!fail_next && !inbound.bound_port() && fd_count() == before);
        assert(inbound.listen("127.0.0.1", 0));
        fail_next = true;
        int client = connect_client(inbound.bound_port());
        uint8_t byte;
        assert(::recv(client, &byte, 1, 0) == 0 && !fail_next);
        ::close(client);
        client = connect_client(inbound.bound_port());
        const uint8_t hello[] = {5, 1, 0};
        uint8_t method[2];
        assert(socks_wire::write_all(client, hello, sizeof(hello)));
        assert(socks_wire::read_exact(client, method, sizeof(method)));
        assert(method[0] == 5 && method[1] == 0);
        ::close(client);
    }
    assert(fd_count() == before);
    {
        UdpAssociate relay(-1, "test", outbound, stats, "retry");
        fail_next = true;
        assert(!relay.start("127.0.0.1"));
        assert(!fail_next && !relay.relay_port() && fd_count() == before);
        assert(relay.start("127.0.0.1"));
        int target = ::socket(AF_INET, SOCK_DGRAM, 0);
        int sender = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(target >= 0 && sender >= 0);
        set_tcp_socket_timeouts(target, 3000, 3000);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t len = sizeof(addr);
        assert(::bind(target, reinterpret_cast<sockaddr*>(&addr), len) == 0);
        assert(::getsockname(target, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        uint8_t id = 1;
        auto pkt = socks_wire::wrap_udp_header("127.0.0.1", ntohs(addr.sin_port), &id, 1);
        assert(pkt);
        addr.sin_port = htons(relay.relay_port());
        fail_next = true;
        for (uint8_t seq : {1, 2, 3}) {
            pkt->back() = seq;
            assert(::sendto(sender, pkt->data(), pkt->size(), 0,
                            reinterpret_cast<sockaddr*>(&addr), len) == ssize_t(pkt->size()));
        }
        for (uint8_t seq : {2, 3}) {
            assert(::recv(target, &id, 1, 0) == 1 && id == seq);
        }
        assert(!fail_next);
        ::close(sender);
        ::close(target);
    }
    assert(fd_count() == before);
}

// The dispatch task returns after adoption. An active pair must still close
// synchronously when the inbound goes away, including both read sides.
void active_tcp(Outbound& outbound, Stats& stats) {
    int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    assert(::bind(listener, reinterpret_cast<sockaddr*>(&addr), len) == 0);
    assert(::listen(listener, 1) == 0);
    assert(::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const uint16_t port = ntohs(addr.sin_port);
    int client, target;
    uint8_t byte;
    {
        SocksInbound node("live-tcp", outbound, stats);
        assert(node.listen("127.0.0.1", 0));
        client = connect_client(node.bound_port());
        uint8_t req[]{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1,
                      uint8_t(port >> 8), uint8_t(port), 77};
        assert(socks_wire::write_all(client, req, sizeof(req)));
        uint8_t reply[12];
        assert(socks_wire::read_exact(client, reply, sizeof(reply)));
        assert(reply[1] == 0 && reply[3] == 0);
        target = ::accept(listener, nullptr, nullptr);
        assert(target >= 0);
        set_tcp_socket_timeouts(target, 3000, 3000);
        assert(::recv(target, &byte, 1, 0) == 1 && byte == 77);
        assert(::send(target, &byte, 1, 0) == 1);
        assert(::recv(client, &byte, 1, 0) == 1 && byte == 77);
    }
    for (int fd : {target, client}) {
        assert(::recv(fd, &byte, 1, 0) == 0);
        ::close(fd);
    }
    ::close(listener);
}

// Keep native UDP targets active while the node stops. A completed round must
// release every fd before the next round reuses them.
void active_associations(Outbound& outbound, Stats& stats) {
    int target = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(target >= 0);
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(endpoint);
    assert(::bind(target, reinterpret_cast<sockaddr*>(&endpoint), len) == 0);
    assert(::getsockname(target, reinterpret_cast<sockaddr*>(&endpoint), &len) == 0);
    set_tcp_socket_timeouts(target, 3000, 3000);
    std::vector<int> clients;
    {
        SocksInbound node("active", outbound, stats);
        assert(node.listen("127.0.0.1", 0));
        for (uint8_t id = 1; id <= 6; ++id) {
            int control = connect_client(node.bound_port());
            uint8_t req[] = {5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
            assert(socks_wire::write_all(control, req, sizeof(req)));
            uint8_t reply[12];
            assert(socks_wire::read_exact(control, reply, sizeof(reply)));
            assert(reply[1] == 0 && reply[3] == 0);
            auto relay = endpoint;
            std::memcpy(&relay.sin_port, reply + 10, 2);
            int udp = ::socket(AF_INET, SOCK_DGRAM, 0);
            auto packet = socks_wire::wrap_udp_header("127.0.0.1", ntohs(endpoint.sin_port), &id, 1);
            assert(packet);
            assert(::sendto(udp, packet->data(), packet->size(), 0,
                            reinterpret_cast<sockaddr*>(&relay), len) == ssize_t(packet->size()));
            uint8_t got;
            assert(::recv(target, &got, 1, 0) == 1 && got == id);
            if (id % 2 == 0) ::close(control);
            else clients.push_back(control);
            clients.push_back(udp);
        }
    }
    for (auto fd : clients) ::close(fd);
    ::close(target);
}
}  // namespace

int main() {
    Stats stats;
    Outbound outbound;
    const int before = fd_count();
    SocksUdpHandoffTest::run(outbound, stats);
    assert(fd_count() == before);
    for (int round = 0; round < 10; ++round) {
        failed_starts(outbound, stats);
        std::vector<int> pending;
        {
            SocksInbound inbound("shutdown", outbound, stats);
            assert(inbound.listen("127.0.0.1", 0));
            assert(!inbound.listen("127.0.0.1", 0));
            const auto port = inbound.bound_port();
            for (int i = 0; i < 24; ++i) {
                int fd = connect_client(port);
                if (i % 3 == 0) {
                    ::close(fd);
                    continue;
                }
                const uint8_t hello[] = {5, 1, 0};
                assert(socks_wire::write_all(fd, hello, sizeof(hello)));
                uint8_t method[2];
                assert(socks_wire::read_exact(fd, method, sizeof(method)));
                assert(method[0] == 5 && method[1] == 0);
                pending.push_back(fd);
            }
            pending.push_back(connect_client(port));
        }
        for (int fd : pending) {
            uint8_t byte;
            auto n = ::recv(fd, &byte, 1, 0);
            assert(n == 0 || (n < 0 && errno == ECONNRESET));
            ::close(fd);
        }
        active_tcp(outbound, stats);
        active_associations(outbound, stats);
        assert(fd_count() == before);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    // Flood shutdown check: open more concurrent idle connections (120) than
    // the bounded worker pool ceiling (64), then destroy SocksInbound and verify
    // both running and queued slots close and join cleanly with zero fd leaks.
    {
        std::vector<int> flood;
        flood.reserve(120);
        {
            SocksInbound inbound("flood-shutdown", outbound, stats);
            assert(inbound.listen("127.0.0.1", 0));
            const uint16_t port = inbound.bound_port();
            for (int i = 0; i < 120; ++i) {
                flood.push_back(connect_client(port));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        for (int fd : flood) {
            uint8_t byte = 0;
            auto n = ::recv(fd, &byte, 1, 0);
            assert(n == 0 || (n < 0 && errno == ECONNRESET));
            ::close(fd);
        }
        assert(fd_count() == before);
    }

    std::printf("SOCKS shutdown fd count %d -> %d\n", before, fd_count());
}
