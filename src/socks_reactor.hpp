#pragma once

#include "socks_tcp.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <array>
#include <chrono>
#include <fcntl.h>
#include <system_error>
#include <unistd.h>
#ifdef __linux__
#include <signal.h>
#include <sys/epoll.h>
#else
#include <sys/event.h>
#endif

namespace kerlico {

struct SocksTrafficCounters {
    TrafficCounters handles;
    void add_up(size_t n) const { credit(handles.uplink, n); }
    void add_down(size_t n) const { credit(handles.downlink, n); }
private:
    static void credit(const std::shared_ptr<std::atomic<uint64_t>> (&handles)[3], size_t n) {
        for (const auto& h : handles)
            if (h) h->fetch_add(n, std::memory_order_relaxed);
    }
};

// One event thread per occupied shard. All targets of one association share a
// shard and serialize replies to its single relay socket. A flow owns its fd
// until both the receiver's index and the event loop release their references.
class SocksRelayReactor {
public:
    struct Flow {
        virtual ~Flow() = default;
        virtual bool receive(int64_t available, int64_t now, AlignedRawBuf& scratch) = 0;
        virtual bool expired(int64_t now) const = 0;
        virtual void retire() = 0;
        virtual bool retires_group() const { return false; }
    };

    static std::shared_ptr<SocksRelayReactor> acquire() {
        static std::mutex mu;
        static std::weak_ptr<SocksRelayReactor> weak;
        std::lock_guard lock(mu);
        auto reactor = weak.lock();
        if (!reactor) weak = reactor = std::make_shared<SocksRelayReactor>();
        return reactor;
    }

    static int64_t now_sec() {
        using namespace std::chrono;
        return duration_cast<seconds>(steady_clock::now().time_since_epoch()).count();
    }

    static bool nonblocking(int fd) {
        int flags = ::fcntl(fd, F_GETFL);
        return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
    }

    struct Shard {
        Shard() {
#ifdef __linux__
            poll_ = ::epoll_create1(EPOLL_CLOEXEC);
#else
            poll_ = ::kqueue();
            if (poll_ >= 0) (void)::fcntl(poll_, F_SETFD, FD_CLOEXEC);
#endif
            try {
                if (poll_ < 0 || ::pipe(wake_) ||
                    ::fcntl(wake_[0], F_SETFD, FD_CLOEXEC) < 0 ||
                    ::fcntl(wake_[1], F_SETFD, FD_CLOEXEC) < 0 ||
                    !nonblocking(wake_[0]) || !nonblocking(wake_[1]) ||
                    !watch(wake_[0], 0, 0, SocksTcpPair::Read)) {
                    throw std::system_error(errno, std::generic_category());
                }
                thread_ = CompactThread([this] { run(); });
            } catch (...) {
                close_poll();
                throw;
            }
        }
        ~Shard() {
            post([this] { stopping_ = true; });
            thread_.join();
            close_poll();
        }

        void add(const void* owner, int fd, std::shared_ptr<Flow> flow,
                 const void* group = nullptr) {
            post([this, owner, group, fd, flow = std::move(flow)] {
                if (flow->expired(now_sec())) {
                    flow->retire();
                    return;
                }
                const uint64_t id = next_++;
                if (watch(fd, id << 1, 0, SocksTcpPair::Read))
                    entries_.try_emplace(id, Entry{owner, group, fd, flow, {}, {SocksTcpPair::Read, 0}});
                else flow->retire();
            });
        }
        bool add_group_sync(const void* owner, const void* group,
                            int relay_fd, std::shared_ptr<Flow> relay_flow,
                            int control_fd, std::shared_ptr<Flow> control_flow) {
            std::mutex done_mu;
            std::condition_variable done_cv;
            bool done = false;
            bool ok = false;
            post([&] {
                const uint64_t rid = next_++;
                const uint64_t cid = next_++;
                bool relay_watched = false;
                try {
                    if (watch(relay_fd, rid << 1, 0, SocksTcpPair::Read)) {
                        relay_watched = true;
                        entries_.try_emplace(
                            rid, Entry{owner, group, relay_fd, relay_flow, {},
                                       {SocksTcpPair::Read, 0}});
                        if (control_fd < 0 || watch(control_fd, cid << 1, 0, SocksTcpPair::Read)) {
                            if (control_fd >= 0) {
                                entries_.try_emplace(
                                    cid, Entry{owner, group, control_fd, control_flow, {},
                                               {SocksTcpPair::Read, 0}});
                            }
                            ok = true;
                        } else {
                            watch(relay_fd, rid << 1, SocksTcpPair::Read, 0);
                            entries_.erase(rid);
                        }
                    }
                } catch (...) {
                    if (relay_watched) {
                        watch(relay_fd, rid << 1, SocksTcpPair::Read, 0);
                        entries_.erase(rid);
                    }
                    if (control_fd >= 0) {
                        watch(control_fd, cid << 1, SocksTcpPair::Read, 0);
                        entries_.erase(cid);
                    }
                    ok = false;
                }
                std::lock_guard lock(done_mu);
                done = true;
                done_cv.notify_all();
            });
            std::unique_lock lock(done_mu);
            done_cv.wait(lock, [&] { return done; });
            return ok;
        }
        void add_tcp(const void* owner, const std::shared_ptr<SocksTcpPair>& pair) {
            post([this, owner, pair] {
                const uint64_t id = next_++;
                if (!tcp_) tcp_ = std::make_unique<SocksTcpResources>();
                if (!pair->start(now_sec(), *tcp_)) return;
                auto [entry, inserted] = entries_.try_emplace(id, Entry{owner, nullptr, -1, {}, pair, {0, 0}});
                if (!update(id, *entry)) retire(id, *entry);
            });
        }
        void close_owner_sync(const void* owner) {
            std::mutex done_mu;
            std::condition_variable done_cv;
            bool done = false;
            post([&] {
                prune(owner, 0);
                // A dial worker joined by State::dials.reset() during the first
                // prune may have posted a late add() right before exiting.
                std::vector<std::function<void()>> late;
                {
                    std::lock_guard lock(mu_);
                    late.swap(pending_);
                }
                for (auto& task : late) {
                    task();
                    task = {};
                }
                prune(owner, 0);
                std::lock_guard lock(done_mu);
                done = true;
                done_cv.notify_all();
            });
            std::unique_lock lock(done_mu);
            done_cv.wait(lock, [&] { return done; });
        }

    private:
        struct Entry {
            const void* owner;
            const void* group;
            int fd;
            std::shared_ptr<Flow> flow;
            std::shared_ptr<SocksTcpPair> tcp;
            int masks[2];
        };
        int poll_{-1}, wake_[2]{-1, -1};
        CompactThread thread_;
        std::mutex mu_;
        std::vector<std::function<void()>> pending_;
        std::unique_ptr<SocksTcpResources> tcp_;
        FlatHashMap<uint64_t, Entry> entries_;
        uint64_t next_{1};
        AlignedRawBuf scratch_;
        bool stopping_{false};

        void close_poll() {
            for (int fd : {wake_[0], wake_[1], poll_}) if (fd >= 0) ::close(fd);
        }
        void post(std::function<void()> task) {
            std::lock_guard lock(mu_);
            pending_.push_back(std::move(task));
            if (pending_.size() == 1) {
                while (::write(wake_[1], "x", 1) < 0 && errno == EINTR) {}
            }
        }
        bool watch(int fd, uint64_t token, int old_mask, int mask) {
            if (mask == old_mask) return true;
            int rc;
#ifdef __linux__
            epoll_event ev{};
            ev.data.u64 = token;
            if (mask & SocksTcpPair::Read) ev.events |= EPOLLIN | EPOLLRDHUP;
            if (mask & SocksTcpPair::Write) ev.events |= EPOLLOUT;
            if (mask & SocksTcpPair::Closed) ev.events |= EPOLLRDHUP;
            int op = !mask ? EPOLL_CTL_DEL : old_mask ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
            do {
                rc = ::epoll_ctl(poll_, op, fd, &ev);
            } while (rc < 0 && errno == EINTR);
#else
            struct kevent changes[2];
            int n = 0;
            for (int bit : {SocksTcpPair::Read, SocksTcpPair::Write}) {
                if ((old_mask ^ mask) & bit) {
                    EV_SET(&changes[n], fd, bit == SocksTcpPair::Read ? EVFILT_READ : EVFILT_WRITE,
                           mask & bit ? EV_ADD : EV_DELETE, 0, 0, reinterpret_cast<void*>(token));
                    ++n;
                }
            }
            do {
                rc = ::kevent(poll_, changes, n, nullptr, 0, nullptr);
            } while (rc < 0 && errno == EINTR);
#endif
            return rc == 0;
        }
        bool update(uint64_t id, Entry& entry) {
            for (int side : {0, 1}) {
                int next = entry.tcp->interest(side);
                if (next == entry.masks[side]) continue;
                if (!watch(entry.tcp->fd(side), (id << 1) | side, entry.masks[side], next)) return false;
                entry.masks[side] = next;
            }
            return true;
        }
        void retire(uint64_t id, Entry& entry) {
            if (entry.tcp) {
                for (int side : {0, 1})
                    watch(entry.tcp->fd(side), (id << 1) | side, entry.masks[side], 0);
            } else {
                watch(entry.fd, id << 1, entry.masks[0], 0);
                entry.flow->retire();
            }
            entries_.erase(id);
        }
        void prune_group(const void* group) {
            SmallVec<uint64_t, 32> remove;
            entries_.for_each([&](uint64_t id, Entry& e) {
                if (e.group == group) remove.push_back(id);
            });
            for (auto id : remove) {
                if (auto* e = entries_.find(id)) retire(id, *e);
            }
        }
        void prune(const void* owner, int64_t now) {
            SmallVec<uint64_t, 32> remove;
            SmallVec<const void*, 8> groups;
            entries_.for_each([&](uint64_t id, Entry& e) {
                if (owner) {
                    if (owner == e.owner) remove.push_back(id);
                } else if (e.tcp ? !e.tcp->tick(now) || !update(id, e) : e.flow->expired(now)) {
                    if (!e.tcp && e.group && e.flow->retires_group()) {
                        groups.push_back(e.group);
                    } else {
                        remove.push_back(id);
                    }
                }
            });
            for (auto id : remove) {
                if (auto* e = entries_.find(id)) retire(id, *e);
            }
            for (const void* g : groups) prune_group(g);
        }
        void run() {
#ifdef __linux__
            // splice cannot specify MSG_NOSIGNAL on a closing destination.
            sigset_t sig;
            ::sigemptyset(&sig);
            ::sigaddset(&sig, SIGPIPE);
            ::pthread_sigmask(SIG_BLOCK, &sig, nullptr);
#endif
            std::vector<std::function<void()>> work;
            int64_t last_check = 0;
            while (!stopping_) {
#ifdef __linux__
                epoll_event events[64];
                int count = ::epoll_wait(poll_, events, 64, entries_.empty() ? -1 : 1000);
#else
                struct kevent events[64];
                timespec timeout{1, 0};
                int count = ::kevent(poll_, nullptr, 0, events, 64, entries_.empty() ? nullptr : &timeout);
#endif
                const auto now = now_sec();
                for (int i = 0; i < count; ++i) {
#ifdef __linux__
                    auto token = events[i].data.u64;
                    auto flags = events[i].events;
                    int mask = (flags & EPOLLIN ? SocksTcpPair::Read : 0) |
                               (flags & (EPOLLOUT | EPOLLERR | EPOLLHUP) ? SocksTcpPair::Write : 0) |
                               (flags & (EPOLLRDHUP | EPOLLHUP | EPOLLERR) ? SocksTcpPair::Closed : 0);
                    int64_t available = -1;
#else
                    auto token = reinterpret_cast<uintptr_t>(events[i].udata);
                    int mask = events[i].filter == EVFILT_READ ? SocksTcpPair::Read : SocksTcpPair::Write;
                    int64_t available = events[i].data;
#endif
                    if (token) {
                        // Tokens distinguish stale notifications after descriptor reuse.
                        auto id = token >> 1;
                        auto* entry = entries_.find(id);
                        if (!entry) continue;
                        bool ok = entry->tcp ?
                            entry->tcp->ready(token & 1, mask, available, now, scratch_, *tcp_) &&
                                update(id, *entry) : entry->flow->receive(available, now, scratch_);
                        if (!ok) {
                            if (!entry->tcp && entry->group && entry->flow->retires_group()) {
                                prune_group(entry->group);
                            } else {
                                retire(id, *entry);
                            }
                        }
                        continue;
                    }
                    char buf[128];
                    while (::read(wake_[0], buf, sizeof(buf)) > 0) {}
                    {
                        std::lock_guard lock(mu_);
                        work.swap(pending_);
                    }
                    for (auto& task : work) {
                        task();
                        task = {};  // Release captures before the next owner barrier.
                    }
                    work.clear();
                }
                if (now != last_check) {
                    prune(nullptr, now);
                    last_check = now;
                }
            }
        }
    };

    void close_owner_sync(const void* owner) {
        std::array<Shard*, 4> active{};
        size_t count = 0;
        {
            std::lock_guard lock(mu_);
            for (auto& s : shards_) {
                if (s) active[count++] = s.get();
            }
        }
        for (size_t i = 0; i < count; ++i) active[i]->close_owner_sync(owner);
    }
    Shard& shard(const void* owner) {
        std::lock_guard lock(mu_);
        auto& ptr = shards_[(reinterpret_cast<uintptr_t>(owner) >> 6) % shards_.size()];
        if (!ptr) ptr = std::make_unique<Shard>();
        return *ptr;
    }
private:
    std::mutex mu_;
    std::array<std::unique_ptr<Shard>, 4> shards_;
};

}  // namespace kerlico
