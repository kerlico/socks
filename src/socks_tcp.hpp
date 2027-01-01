#pragma once

#include "socks_wire.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/outbound/outbound.hpp"
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <unistd.h>
#ifdef __linux__
#include "socks_sockmap.hpp"
#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#endif
#endif

namespace kerlico {

// A shard drains its pipe before returning to the event loop. A partial write
// spills into that direction's private ring, never into the next flow's pipe.
struct SocksTcpResources {
#ifdef __linux__
    SocksSockmap map;
    int pipe[2]{-1, -1};
    bool ensure_pipe() {
        if (pipe[0] != -1) return true;
        if (::pipe2(pipe, O_NONBLOCK | O_CLOEXEC) < 0) return false;
        (void)::fcntl(pipe[1], F_SETPIPE_SZ, 256 * 1024);
        return true;
    }
    void reset_pipe() {
        if (pipe[0] >= 0) {
            ::close(pipe[0]);
            ::close(pipe[1]);
            pipe[0] = pipe[1] = -1;
        }
    }
    ~SocksTcpResources() { reset_pipe(); }
#endif
};

class SocksTcpPair {
public:
    enum { Read = 1, Write = 2, Closed = 4 };
    SocksTcpPair(int client, int target, std::shared_ptr<InboundStream> stream,
                 const TrafficCounters& counters, int timeout, const uint8_t* data, size_t n)
        : fd_{client, target}, stream_(std::move(stream)), counters_(counters), timeout_(timeout) {
        if (n) tx_[0].append(data, n);
    }
    ~SocksTcpPair() {
#ifdef __linux__
        detach();
#endif
        if (fd_[1] >= 0) ::close(fd_[1]);
    }
    int release_target() noexcept { return std::exchange(fd_[1], -1); }
    int fd(int side) const { return fd_[side]; }
    int interest(int side) const {
#ifdef __linux__
        if (map_) return Closed;
#endif
        return ((!eof_[side] && tx_[side].empty()) ? Read : 0) |
               (!tx_[side ^ 1].empty() ? Write : 0);
    }
    bool start(int64_t now, SocksTcpResources& resources) {
        last_ = now;
        if (!flush(0, now)) return false;
#ifdef __linux__
        try_attach(resources.map);
#endif
        return true;
    }
    bool tick(int64_t now) {
#ifdef __linux__
        if (map_) {
            auto before = last_;
            update(map_->read_bytes(cookies_[0]), map_->read_bytes(cookies_[1]), now);
            stalled_ = last_ == before ? stalled_ + 1 : 0;
            if (stalled_ >= 2 && now - attached_ >= 2 && readable()) detach();
        }
#endif
        return now - last_ < timeout_;
    }
    bool ready(int side, int events, int64_t available, int64_t now,
               AlignedRawBuf& scratch, SocksTcpResources& resources) {
#ifdef __linux__
        if (map_) {
            if (!(events & Closed)) return true;
            detach();
        }
#endif
        if ((events & Write) && !flush(side ^ 1, now)) return false;
        if ((events & (Read | Closed)) && (interest(side) & Read)) {
#ifdef __linux__
            if (can_splice_ && resources.ensure_pipe()) {
                if (!splice_data(side, now, scratch, resources)) return false;
            } else {
                can_splice_ = false;
            }
            if (!can_splice_ && !copy(side, available, now, scratch)) return false;
#else
            if (!copy(side, available, now, scratch)) return false;
#endif
        }
#ifdef __linux__
        try_attach(resources.map);
#endif
        return !(eof_[0] && eof_[1]);
    }

private:
    int fd_[2];
    // Hold the client until both the dispatch worker and the shard have
    // finished. The worker must untrack its number before it can be reused.
    std::shared_ptr<InboundStream> stream_;
    TrafficCounters counters_;
    int timeout_;
    int64_t last_{};
    ContiguousByteRing tx_[2];
    bool eof_[2]{};

    void credit(int side, size_t n, int64_t now) {
        if (!n) return;
        for (const auto& c : side ? counters_.downlink : counters_.uplink)
            if (c) c->fetch_add(n, std::memory_order_relaxed);
        last_ = now;
    }
    bool finish(int side) {
        eof_[side] = true;
        // Reading is disabled while a spill is pending. FIN can be observed
        // only after the previous writes to this peer have completed.
        ::shutdown(fd_[side ^ 1], SHUT_WR);
        return true;
    }
    bool flush(int side, int64_t now) {
        auto& tx = tx_[side];
        while (!tx.empty()) {
            iovec spans[2];
            tx.readable_iov(spans);
            ssize_t n = ::send(fd_[side ^ 1], spans[0].iov_base, spans[0].iov_len,
                               MSG_DONTWAIT | socks_wire::send_flags());
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
            if (n <= 0) return false;
            tx.consume(n);
            credit(side, n, now);
        }
        return true;
    }
    bool copy(int side, int64_t available, int64_t now, AlignedRawBuf& scratch) {
        constexpr size_t capacity = 128 * 1024;
        scratch.ensure_capacity(capacity);
        for (int round = 0; round < 4; ++round) {
            auto wanted = available > 0 ? std::min(size_t(available), capacity) : capacity;
            ssize_t n = ::recv(fd_[side], scratch.data(), wanted, MSG_DONTWAIT);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK;
            if (n == 0) return finish(side);
            ssize_t sent;
            do {
                sent = ::send(fd_[side ^ 1], scratch.data(), n, MSG_DONTWAIT | socks_wire::send_flags());
            } while (sent < 0 && errno == EINTR);
            if (sent < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
                sent = 0;
            }
            credit(side, sent, now);
            if (sent < n) {
                tx_[side].append(scratch.data() + sent, n - sent);
                return true;
            }
            if (size_t(n) < wanted || (available >= 0 && (available -= n) <= 0)) break;
        }
        return true;
    }
#ifdef __linux__
    bool can_splice_{true};
    bool detached_{false};
    SocksSockmap* map_{};
    uint64_t cookies_[2]{}, counted_[2]{};
    int64_t attached_{};
    unsigned stalled_{};
    bool readable() const {
        pollfd fds[]{{fd_[0], POLLIN, 0}, {fd_[1], POLLIN, 0}};
        return ::poll(fds, 2, 0) != 0;
    }
    void try_attach(SocksSockmap& map) {
        if (!map.available() || map_ || detached_ || eof_[0] || eof_[1] ||
            !tx_[0].empty() || !tx_[1].empty()) return;
        for (int fd : fd_) {
            int queued = 0;
            if (::ioctl(fd, FIONREAD, &queued) || queued) return;
        }
        if (readable()) return;
        if (map.attach_pair(fd_[0], fd_[1], cookies_[0], cookies_[1])) {
            map_ = &map;
            attached_ = last_;
        } else detached_ = true;
    }
    void update(uint64_t up, uint64_t down, int64_t now) {
        uint64_t bytes[]{up, down};
        for (int side : {0, 1}) if (bytes[side] > counted_[side]) {
            credit(side, bytes[side] - counted_[side], now);
            counted_[side] = bytes[side];
        }
    }
    void detach() {
        if (!map_) return;
        uint64_t up, down;
        map_->detach_pair(cookies_[0], cookies_[1], up, down);
        update(up, down, last_);
        map_ = nullptr;
        detached_ = true;
    }
    bool splice_data(int side, int64_t now, AlignedRawBuf& scratch, SocksTcpResources& r) {
        constexpr int flags = SPLICE_F_MOVE | SPLICE_F_NONBLOCK;
        for (int round = 0; round < 4; ++round) {
            ssize_t n = ::splice(fd_[side], nullptr, r.pipe[1], nullptr, 256 * 1024, flags);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
            if (n < 0 && (errno == EINVAL || errno == ENOSYS)) {
                can_splice_ = false;
                return true;
            }
            if (n < 0) return false;
            if (!n) return finish(side);
            struct PipeDrainGuard {
                SocksTcpResources& res;
                ssize_t& pending;
                ~PipeDrainGuard() {
                    if (pending > 0) res.reset_pipe();
                }
            } drain_guard{r, n};
            while (n > 0) {
                ssize_t w = ::splice(r.pipe[0], nullptr, fd_[side ^ 1], nullptr, n, flags);
                if (w < 0 && errno == EINTR) continue;
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK ||
                              errno == EINVAL || errno == ENOSYS)) {
                    const bool disable_splice = (errno == EINVAL || errno == ENOSYS);
                    if (disable_splice) can_splice_ = false;
                    scratch.ensure_capacity(n);
                    while (n > 0) {
                        auto got = ::read(r.pipe[0], scratch.data(), n);
                        if (got < 0 && errno == EINTR) continue;
                        if (got <= 0) return false;
                        tx_[side].append(scratch.data(), got);
                        n -= got;
                    }
                    return disable_splice ? flush(side, now) : true;
                }
                if (w <= 0) return false;
                credit(side, w, now);
                n -= w;
            }
        }
        return true;
    }
#endif
};
}  // namespace kerlico
