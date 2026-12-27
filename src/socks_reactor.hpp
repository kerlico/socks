#pragma once

#include "kerlico/core/fast_containers.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <array>
#include <chrono>
#include <fcntl.h>
#include <system_error>
#include <unistd.h>
#ifdef __linux__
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
        for (const auto& h : handles) h->fetch_add(n, std::memory_order_relaxed);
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
#endif
            try {
                if (poll_ < 0 || ::pipe(wake_) || !nonblocking(wake_[0]) ||
                    !nonblocking(wake_[1]) || !watch(wake_[0], 0, true)) {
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

        void add(const void* owner, int fd, std::shared_ptr<Flow> flow) {
            post([this, owner, fd, flow = std::move(flow)] {
                const uint64_t id = next_++;
                if (watch(fd, id, true)) entries_.try_emplace(id, Entry{owner, fd, flow});
                else flow->retire();
            });
        }
        void close_owner_sync(const void* owner) {
            std::mutex done_mu;
            std::condition_variable done_cv;
            bool done = false;
            post([&] {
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
            int fd;
            std::shared_ptr<Flow> flow;
        };
        int poll_{-1}, wake_[2]{-1, -1};
        CompactThread thread_;
        std::mutex mu_;
        std::vector<std::function<void()>> pending_;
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
        bool watch(int fd, uint64_t id, bool add) {
            int rc;
#ifdef __linux__
            epoll_event ev{};
            ev.data.u64 = id;
            ev.events = EPOLLIN;
            do {
                rc = ::epoll_ctl(poll_, add ? EPOLL_CTL_ADD : EPOLL_CTL_DEL, fd, &ev);
            } while (rc < 0 && errno == EINTR);
#else
            struct kevent change;
            EV_SET(&change, fd, EVFILT_READ, add ? EV_ADD : EV_DELETE, 0, 0,
                   reinterpret_cast<void*>(id));
            do {
                rc = ::kevent(poll_, &change, 1, nullptr, 0, nullptr);
            } while (rc < 0 && errno == EINTR);
#endif
            return rc == 0;
        }
        void retire(uint64_t id, Entry& entry) {
            watch(entry.fd, id, false);
            entry.flow->retire();
            entries_.erase(id);
        }
        void prune(const void* owner, int64_t now) {
            SmallVec<uint64_t, 32> remove;
            entries_.for_each([&](uint64_t id, const Entry& e) {
                if (owner ? owner == e.owner : e.flow->expired(now)) remove.push_back(id);
            });
            for (auto id : remove) retire(id, *entries_.find(id));
        }
        void run() {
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
                    auto id = events[i].data.u64;
                    int64_t available = -1;
#else
                    auto id = reinterpret_cast<uintptr_t>(events[i].udata);
                    int64_t available = events[i].data;
#endif
                    if (id) {
                        // Tokens distinguish stale notifications after descriptor reuse.
                        auto* entry = entries_.find(id);
                        if (entry && !entry->flow->receive(available, now, scratch_)) retire(id, *entry);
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
