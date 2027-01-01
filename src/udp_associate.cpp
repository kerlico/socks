//! SOCKS5 UDP ASSOCIATE relay (RFC 1928 §7). One control connection owns a
//! bound UDP socket (IPv4 or IPv6); each client datagram carries the SOCKS5
//! UDP header (RSV FRAG ATYP DST.ADDR DST.PORT). One Handoff per target:
//! client payloads queue on the flow, replies re-wrap to the association
//! endpoint, and the outbound module dials the target like any UDP destination.

#include "socks.hpp"
#include "socks_reactor.hpp"
#include "socks_wire.hpp"
#include "kerlico/core/fast_containers.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <poll.h>
#include <string_view>
#include <system_error>
#include <utility>

namespace kerlico {

namespace {

using socks_wire::kMaxUdpHeaderLen;
using socks_wire::parse_udp_header;
using socks_wire::send_udp_datagram;
using socks_wire::set_socket_nosigpipe;
using socks_wire::strip_brackets;

constexpr size_t kMaxTargetQueueBytes = 256 * 1024;
constexpr size_t kMaxTargetQueuePackets = 256;
constexpr size_t kMaxUdpTargets = 1024;
constexpr int64_t kUdpTargetIdleTimeout = 300;
constexpr size_t kBatch = 64;

void set_buffer(int fd, int option, int bytes) {
    if (::setsockopt(fd, SOL_SOCKET, option, &bytes, sizeof(bytes)) < 0 && bytes > (1 << 20)) {
        bytes = 1 << 20;
        ::setsockopt(fd, SOL_SOCKET, option, &bytes, sizeof(bytes));
    }
}

// Shared lifetime token decouples UdpTargetStream from UdpAssociate::State so
// late shard tasks or landing threads never dereference a destroyed State.
struct AssocSignal {
    std::atomic<int64_t> last_activity_sec{SocksRelayReactor::now_sec()};
    std::atomic<bool> stopping{false};
    std::atomic<int> relay_fd{-1};
};

// One receiver owns the index. A dispatch task retains the target while it
// dials or relays a landing, and the shard retains it after native adoption.
class UdpTargetStream final : public InboundStream, public SocksRelayReactor::Flow,
                              public std::enable_shared_from_this<UdpTargetStream> {
public:
    UdpTargetStream(SocksRelayReactor::Shard& shard, const void* owner, const void* group,
                    std::shared_ptr<AssocSignal> sig, const sockaddr_storage& client,
                    socklen_t client_len, const uint8_t* wire, size_t length)
        : shard_(shard), owner_(owner), group_(group), sig_(std::move(sig)), client_(client),
          client_len_(client_len), header_size_(length) {
        std::memcpy(header_, wire, length);
    }
    ~UdpTargetStream() override {
        // A concurrent sender may already have loaded native_fd_. Its receiver
        // holds a reference through the send even after the shard retires us.
        if (owned_fd_ >= 0) ::close(owned_fd_);
    }
    std::string_view key() const {
        return {reinterpret_cast<const char*>(header_ + 3), header_size_ - 3};
    }
    bool closed() const { return native_fd_.load(std::memory_order_acquire) == kClosed; }

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock lock(mutex_);
        for (;;) {
            while (!closed() && !sig_->stopping.load(std::memory_order_acquire) &&
                   pending_.empty()) {
                auto left = last_active_.load(std::memory_order_relaxed) +
                            kUdpTargetIdleTimeout - SocksRelayReactor::now_sec();
                if (left <= 0) {
                    native_fd_.store(kClosed, std::memory_order_release);
                    return 0;
                }
                ready_.wait_for(lock, std::chrono::seconds(left));
            }
            if (closed() || sig_->stopping.load(std::memory_order_acquire)) return 0;
            auto pkt = std::move(pending_.front());
            pending_.pop_front();
            queued_bytes_ -= pkt.size();
            if (pkt.empty() && capacity > 0) {
                // Zero denotes EOF on InboundStream::read(); skip empty datagrams on landings.
                continue;
            }
            lock.unlock();
            size_t n = std::min(capacity, pkt.size());
            if (n) std::memcpy(buffer, pkt.data(), n);
            return n;
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        const int rfd = sig_->relay_fd.load(std::memory_order_acquire);
        if (!sig_->stopping.load(std::memory_order_acquire) && rfd >= 0 &&
            send_udp_datagram(rfd, header_, header_size_, data, length,
                              reinterpret_cast<const sockaddr*>(&client_), client_len_) >= 0)
            activity(SocksRelayReactor::now_sec());
        // A dropped local reply must not reset a pinned landing.
        return length;
    }

    bool push(const uint8_t* data, size_t length, int64_t now) {
        int fd = native_fd_.load(std::memory_order_acquire);
        if (fd == kPending) {
            std::lock_guard lock(mutex_);
            fd = native_fd_.load(std::memory_order_acquire);
            if (fd == kPending) {
                if (pending_.size() < kMaxTargetQueuePackets &&
                    queued_bytes_ + length <= kMaxTargetQueueBytes) {
                    pending_.emplace_back(data, data + length);
                    queued_bytes_ += length;
                    last_active_.store(now, std::memory_order_relaxed);
                    if (pending_.size() == 1) ready_.notify_all();
                }
                return true;
            }
        }
        if (fd < 0) return false;
        send_native(fd, data, length, now);
        return true;
    }

    bool try_adopt_native_udp_fd(int fd, const TrafficCounters& counters, int timeout,
                                 const uint8_t* first, size_t first_len) override {
        if (!SocksRelayReactor::nonblocking(fd)) return false;
        set_buffer(fd, SO_RCVBUF, 1 << 20);
        std::lock_guard lock(mutex_);
        if (closed() || sig_->stopping.load(std::memory_order_acquire)) {
            ::close(fd);
            return true;
        }
        owned_fd_ = fd;
        counters_.handles = counters;
        idle_timeout_ = timeout;
        const auto now = SocksRelayReactor::now_sec();
        if (first) send_native(fd, first, first_len, now);
        for (const auto& pkt : pending_) send_native(fd, pkt.data(), pkt.size(), now);
        pending_.clear();
        pending_.shrink_to_fit();
        queued_bytes_ = 0;
        // Shutdown takes this same lock before posting the owner barrier.
        native_fd_.store(fd, std::memory_order_release);
        try {
            shard_.add(owner_, fd, shared_from_this(), group_);
        } catch (...) {
            ::close(owned_fd_);
            owned_fd_ = -1;
            native_fd_.store(kClosed, std::memory_order_release);
        }
        return true;
    }

    bool receive(int64_t available, int64_t now, AlignedRawBuf& scratch) override {
        const int rfd = sig_->relay_fd.load(std::memory_order_acquire);
        if (closed() || sig_->stopping.load(std::memory_order_acquire) || rfd < 0) return false;
        scratch.ensure_capacity(65535 + kMaxUdpHeaderLen);
        auto* buf = scratch.data();
        std::memcpy(buf, header_, header_size_);
        for (size_t i = 0; i < kBatch; ++i) {
            ssize_t n = ::recv(owned_fd_, buf + header_size_, 65535, MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) continue;
                return errno == EAGAIN || errno == EWOULDBLOCK;
            }
            ssize_t sent;
            do {
                sent = ::sendto(rfd, buf, header_size_ + n, socks_wire::send_flags(),
                                reinterpret_cast<const sockaddr*>(&client_), client_len_);
            } while (sent < 0 && errno == EINTR);
            if (sent >= 0) {
                activity(now);
                counters_.add_down(n);
            }
            if (available >= 0 && (available -= n) <= 0) break;
        }
        return true;
    }
    bool expired(int64_t now) const override {
        return closed() || sig_->stopping.load(std::memory_order_acquire) ||
               now - last_active_.load(std::memory_order_relaxed) >= idle_timeout_;
    }
    void retire() override { native_fd_.store(kClosed, std::memory_order_release); }
    void abort() override {
        std::lock_guard lock(mutex_);
        retire();
        pending_.clear();
        ready_.notify_all();
    }
    void dispatch_done() {
        std::lock_guard lock(mutex_);
        if (owned_fd_ < 0) retire();
    }

private:
    void activity(int64_t now) {
        last_active_.store(now, std::memory_order_relaxed);
        sig_->last_activity_sec.store(now, std::memory_order_relaxed);
    }
    void send_native(int fd, const uint8_t* data, size_t size, int64_t now) {
        ssize_t sent;
        do {
            sent = ::send(fd, data, size, MSG_DONTWAIT | socks_wire::send_flags());
        } while (sent < 0 && errno == EINTR);
        if (sent >= 0) {
            counters_.add_up(sent);
            last_active_.store(now, std::memory_order_relaxed);
        }
    }

    static constexpr int kPending = -1, kClosed = -2;
    SocksRelayReactor::Shard& shard_;
    const void* owner_;
    const void* group_;
    std::shared_ptr<AssocSignal> sig_;
    const sockaddr_storage client_;
    const socklen_t client_len_;
    uint8_t header_[kMaxUdpHeaderLen];
    const size_t header_size_;
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    size_t queued_bytes_{0};
    int owned_fd_{-1};
    int idle_timeout_{};
    std::atomic<int> native_fd_{kPending};
    SocksTrafficCounters counters_;
    std::atomic<int64_t> last_active_{SocksRelayReactor::now_sec()};
};
}  // namespace

struct UdpAssociate::State {
    int relay_fd{-1};
    int control_fd{-1};
    const void* owner{nullptr};
    std::string email;
    std::string node_tag;
    Outbound* outbound{nullptr};
    Stats* stats{nullptr};
    StopPipe stop;
    SocksRelayReactor::Shard* shard{};
    std::shared_ptr<AssocSignal> sig{std::make_shared<AssocSignal>()};
    std::atomic<int64_t> last_control_sec{SocksRelayReactor::now_sec()};
    sockaddr_storage control_peer{};
    socklen_t control_peer_len{0};
    bool has_control_peer{false};
    sockaddr_storage expected_client_ip{};
    socklen_t expected_client_ip_len{0};
    bool has_expected_client_ip{false};
    uint16_t pinned_client_port_be{0};
    sockaddr_storage client{};
    socklen_t client_len{0};
    FlatHashMap<std::string_view, std::shared_ptr<UdpTargetStream>> targets;
    std::array<UdpTargetStream*, 4> mru{};
    size_t next_slot{};
    std::unique_ptr<CompactWorkerPool> dials;
    int64_t last_reap_sec{0};

    ~State() { shutdown_all(); }

    void shutdown_all() {
        sig->stopping.store(true, std::memory_order_release);
        sig->relay_fd.store(-1, std::memory_order_release);
        targets.for_each([](auto, auto& stream) { stream->abort(); });
        dials.reset();
        targets.clear();
        for (auto& ptr : mru) ptr = nullptr;
        if (relay_fd >= 0) {
            ::close(relay_fd);
            relay_fd = -1;
        }
        if (control_fd >= 0) {
            ::close(control_fd);
            control_fd = -1;
        }
    }

    void erase(std::string_view key) {
        for (auto& ptr : mru) if (ptr && ptr->key() == key) ptr = nullptr;
        targets.erase(key);
    }
    void reap() {
        SmallVec<std::string_view, 16> closed;
        targets.for_each([&](std::string_view key, const auto& ptr) {
            if (ptr->closed()) closed.push_back(key);
        });
        for (auto key : closed) erase(key);
        if (dials && dials->inflight_tasks() == 0) dials.reset();
    }
    void process(const uint8_t* buffer, size_t n, const sockaddr_storage& from,
                 socklen_t from_length, int64_t now) {
        if (client_len > 0) {
            if (!socks_wire::same_endpoint(client, client_len, from, from_length)) return;
        } else {
            if (has_control_peer &&
                !socks_wire::same_ip(control_peer, control_peer_len, from, from_length)) {
                return;
            }
            if (has_expected_client_ip &&
                !socks_wire::same_ip(expected_client_ip, expected_client_ip_len, from,
                                     from_length)) {
                return;
            }
            const uint16_t from_port = socks_wire::endpoint_port(from, from_length);
            if (from_port == 0) return;
            if (pinned_client_port_be != 0 && from_port != pinned_client_port_be) return;
        }
        auto offset = socks_wire::udp_payload_offset(buffer, n);
        if (!offset || !(buffer[*offset - 2] | buffer[*offset - 1])) return;
        if (client_len == 0) {
            client = from;
            client_len = std::min<socklen_t>(from_length, sizeof(sockaddr_storage));
        }
        last_activity_sec_store(now);
        std::string_view key(reinterpret_cast<const char*>(buffer + 3), *offset - 3);
        auto* payload = buffer + *offset;
        size_t length = n - *offset;
        UdpTargetStream* hit = nullptr;
        for (auto* ptr : mru) {
            if (ptr && ptr->key() == key) { hit = ptr; break; }
        }
        if (!hit) {
            if (auto* ptr = targets.find(key)) {
                hit = ptr->get();
                mru[next_slot++ % mru.size()] = hit;
            }
        }
        if (hit) {
            if (hit->push(payload, length, now)) return;
            erase(key);
        }
        if (targets.size() >= kMaxUdpTargets) {
            reap();
            if (targets.size() >= kMaxUdpTargets) return;
        }
        auto header = parse_udp_header(buffer, n);
        if (!header) return;
        const void* eff_owner = owner ? owner : this;
        auto stream = std::make_shared<UdpTargetStream>(*shard, eff_owner, this, sig, client,
            client_len, buffer, *offset);
        stream->push(payload, length, now);
        Handoff flow{node_tag, email, Destination{header->host, header->port, Transport::Udp}, stream};
        try {
            targets.try_emplace(stream->key(), stream);
            socks_before_thread_start();
            // Bound concurrent dispatches by the association target limit.
            // Blocking landing streams must not starve native dials.
            if (!dials) dials = std::make_unique<CompactWorkerPool>(kMaxUdpTargets);
            dials->submit([stream, flow = std::move(flow), ob = outbound, st = stats,
                           signal = sig]() mutable {
                if (!signal->stopping.load(std::memory_order_acquire) && !stream->closed())
                    ob->dispatch(std::move(flow), {}, OutboundChoice::Default, *st, std::nullopt);
                stream->dispatch_done();
            });
            mru[next_slot++ % mru.size()] = stream.get();
        } catch (...) {
            stream->abort();
            erase(key);
        }
    }

    void last_activity_sec_store(int64_t now) {
        sig->last_activity_sec.store(now, std::memory_order_relaxed);
    }

    struct RelayFlow final : public SocksRelayReactor::Flow {
        explicit RelayFlow(std::shared_ptr<State> state) : state_(std::move(state)) {}
        bool retires_group() const override { return true; }
        bool receive(int64_t available, int64_t now, AlignedRawBuf& scratch) override {
            auto& s = *state_;
            if (s.sig->stopping.load(std::memory_order_acquire)) return false;
#ifdef __linux__
            (void)available;
            constexpr size_t small = 2048, tail = 65535 - small;
            if (!slab_) {
                slab_ = std::make_unique<AlignedRawBuf>(kBatch * small);
                overflow_ = std::make_unique<AlignedRawBuf>(kBatch * tail);
            }
            sockaddr_storage peers[kBatch];
            mmsghdr msgs[kBatch];
            iovec iov[kBatch][2];
            for (size_t i = 0; i < kBatch; ++i) {
                iov[i][0] = {slab_->data() + i * small, small};
                iov[i][1] = {overflow_->data() + i * tail, tail};
                msgs[i].msg_hdr.msg_name = &peers[i];
                msgs[i].msg_hdr.msg_namelen = sizeof(sockaddr_storage);
                msgs[i].msg_hdr.msg_iov = iov[i];
                msgs[i].msg_hdr.msg_iovlen = 2;
                msgs[i].msg_hdr.msg_control = nullptr;
                msgs[i].msg_hdr.msg_controllen = 0;
                msgs[i].msg_hdr.msg_flags = 0;
            }
            scratch.ensure_capacity(65535);
            int count = ::recvmmsg(s.relay_fd, msgs, kBatch, MSG_DONTWAIT, nullptr);
            if (count < 0) return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
            for (int i = 0; i < count; ++i) {
                auto* data = slab_->data() + i * small;
                if (msgs[i].msg_len > small) {
                    std::memcpy(scratch.data(), data, small);
                    std::memcpy(scratch.data() + small, overflow_->data() + i * tail,
                                msgs[i].msg_len - small);
                    data = scratch.data();
                }
                s.process(data, msgs[i].msg_len, peers[i], msgs[i].msg_hdr.msg_namelen, now);
            }
            return true;
#else
            scratch.ensure_capacity(65535);
            uint8_t* buffer = scratch.data();
            for (size_t i = 0; i < kBatch; ++i) {
                sockaddr_storage from;
                socklen_t len = sizeof(from);
                auto n = ::recvfrom(s.relay_fd, buffer, 65535, MSG_DONTWAIT,
                                    reinterpret_cast<sockaddr*>(&from), &len);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    return errno == EAGAIN || errno == EWOULDBLOCK;
                }
                s.process(buffer, size_t(n), from, len, now);
                if (available >= 0 && (available -= n) <= 0) break;
            }
            return true;
#endif
        }
        bool expired(int64_t now) const override {
            auto& s = *state_;
            if (s.sig->stopping.load(std::memory_order_acquire)) return true;
            if (now != s.last_reap_sec) {
                s.reap();
                s.last_reap_sec = now;
            }
            return s.control_fd >= 0 &&
                   now - std::max(s.last_control_sec.load(std::memory_order_relaxed),
                                  s.sig->last_activity_sec.load(std::memory_order_relaxed)) >=
                       kUdpTargetIdleTimeout;
        }
        void retire() override {
            state_->sig->stopping.store(true, std::memory_order_release);
            state_->targets.for_each([](auto, auto& stream) { stream->abort(); });
        }
    private:
        std::shared_ptr<State> state_;
#ifdef __linux__
        std::unique_ptr<AlignedRawBuf> slab_;
        std::unique_ptr<AlignedRawBuf> overflow_;
#endif
    };

    struct ControlFlow final : public SocksRelayReactor::Flow {
        explicit ControlFlow(std::shared_ptr<State> state) : state_(std::move(state)) {}
        bool retires_group() const override { return true; }
        bool receive(int64_t, int64_t now, AlignedRawBuf&) override {
            uint8_t discard[128];
            auto n = ::recv(state_->control_fd, discard, sizeof(discard), MSG_DONTWAIT);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return true;
            if (n <= 0) return false;
            state_->last_control_sec.store(now, std::memory_order_relaxed);
            return true;
        }
        bool expired(int64_t) const override { return state_->sig->stopping.load(std::memory_order_acquire); }
        void retire() override { state_->sig->stopping.store(true, std::memory_order_release); }
    private:
        std::shared_ptr<State> state_;
    };
};

void UdpAssociate::receive_loop() {
    auto& s = *state_;
    auto process = [&](const uint8_t* buffer, size_t n, const sockaddr_storage& from,
                       socklen_t from_length, int64_t now) {
        s.process(buffer, n, from, from_length, now);
    };

#ifdef __linux__
    // A short first datagram cannot rule out a later jumbo packet in the same
    // recvmmsg call. Use a demand-paged second span for each slot's overflow.
    constexpr size_t small = 2048, tail = 65535 - small;
    AlignedRawBuf slab(kBatch * small), overflow(kBatch * tail);
    sockaddr_storage peers[kBatch];
    mmsghdr msgs[kBatch]{};
    iovec iov[kBatch][2];
    for (size_t i = 0; i < kBatch; ++i) {
        iov[i][0] = {slab.data() + i * small, small};
        iov[i][1] = {overflow.data() + i * tail, tail};
        msgs[i].msg_hdr.msg_iov = iov[i];
        msgs[i].msg_hdr.msg_iovlen = 2;
        msgs[i].msg_hdr.msg_name = &peers[i];
    }
#endif
    uint8_t buffer[65535];
    pollfd fds[] = {{s.relay_fd, POLLIN, 0}, {s.stop.fd(), POLLIN, 0}, {control_fd_, POLLIN, 0}};
    auto last_check = SocksRelayReactor::now_sec();
    auto last_control = last_check;
    while (!s.sig->stopping.load(std::memory_order_acquire)) {
        int result = ::poll(fds, 3, 1000);
        if (result < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[1].revents || s.sig->stopping.load(std::memory_order_acquire)) break;
        const auto now = SocksRelayReactor::now_sec();
        if (fds[2].revents) {
            uint8_t discard[128];
            auto n = ::recv(control_fd_, discard, sizeof(discard), MSG_DONTWAIT);
            if (n <= 0 && !(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) {
                break;
            }
            if (n > 0) last_control = now;
        }
        if (now != last_check) {
            s.reap();
            last_check = now;
            if (control_fd_ >= 0 && now - std::max(last_control, s.sig->last_activity_sec.load()) >=
                kUdpTargetIdleTimeout) break;
        }
        if (!fds[0].revents) continue;
#ifdef __linux__
        for (auto& msg : msgs) msg.msg_hdr.msg_namelen = sizeof(sockaddr_storage);
        int count = ::recvmmsg(s.relay_fd, msgs, kBatch, MSG_DONTWAIT, nullptr);
        for (int i = 0; i < count; ++i) {
            auto* data = slab.data() + i * small;
            if (msgs[i].msg_len > small) {
                std::memcpy(buffer, data, small);
                std::memcpy(buffer + small, overflow.data() + i * tail, msgs[i].msg_len - small);
                data = buffer;
            }
            process(data, msgs[i].msg_len, peers[i], msgs[i].msg_hdr.msg_namelen, now);
        }
#else
        for (size_t i = 0; i < kBatch; ++i) {
            sockaddr_storage from;
            socklen_t len = sizeof(from);
            auto n = ::recvfrom(s.relay_fd, buffer, sizeof(buffer), MSG_DONTWAIT,
                                reinterpret_cast<sockaddr*>(&from), &len);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            process(buffer, size_t(n), from, len, now);
        }
#endif
    }
}

UdpAssociate::UdpAssociate(int control_fd, std::string email, Outbound& outbound,
                           Stats& stats, std::string node_tag)
    : control_fd_(control_fd),
      email_(std::move(email)),
      node_tag_(std::move(node_tag)),
      outbound_(outbound),
      stats_(stats),
      state_(std::make_unique<State>()) {
    state_->email = email_;
    state_->node_tag = node_tag_;
    state_->outbound = &outbound_;
    state_->stats = &stats_;
}

UdpAssociate::~UdpAssociate() {
    if (!state_) return;
    state_->sig->stopping.store(true, std::memory_order_release);
    state_->stop.signal();
    if (receiver_.joinable()) receiver_.join();
    state_->targets.for_each([](auto, auto& stream) { stream->abort(); });
    if (state_->shard) state_->shard->close_owner_sync(state_.get());
    state_->shutdown_all();
    if (control_fd_ >= 0) ::close(control_fd_);
}

bool UdpAssociate::attach_to_reactor(const void* owner,
                                     const std::shared_ptr<SocksRelayReactor>& reactor) {
    if (!state_ || state_->relay_fd < 0 || !reactor) return false;
    try {
        // Transfer the control socket once. If shard or flow construction fails,
        // the shared state closes both sockets before another client reuses them.
        state_->control_fd = std::exchange(control_fd_, -1);
        std::shared_ptr<State> shared(std::move(state_));
        shared->owner = owner;
        shared->shard = &reactor->shard(shared.get());
        shared->last_control_sec.store(SocksRelayReactor::now_sec(), std::memory_order_relaxed);
#ifdef KERLICO_SOCKS_TEST_STARTUP
        socks_before_relay_flow();
#endif
        auto relay_flow = std::make_shared<State::RelayFlow>(shared);
        std::shared_ptr<SocksRelayReactor::Flow> ctrl_flow;
        if (shared->control_fd >= 0) {
            if (!SocksRelayReactor::nonblocking(shared->control_fd)) return false;
            ctrl_flow = std::make_shared<State::ControlFlow>(shared);
        }
        return shared->shard->add_group_sync(owner, shared.get(), shared->relay_fd, relay_flow,
                                              shared->control_fd, ctrl_flow);
    } catch (const std::bad_alloc&) {
        state_.reset();
        return false;
    } catch (const std::system_error&) {
        state_.reset();
        return false;
    }
}

int64_t UdpAssociate::last_activity_steady_sec() const noexcept {
    return state_ ? state_->sig->last_activity_sec.load(std::memory_order_relaxed) : 0;
}

uint16_t UdpAssociate::relay_port() const {
    if (state_->relay_fd < 0) return 0;
    sockaddr_storage bound{};
    socklen_t length = sizeof(bound);
    if (::getsockname(state_->relay_fd, reinterpret_cast<sockaddr*>(&bound), &length) < 0) {
        return 0;
    }
    if (bound.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(&bound)->sin_port);
    }
    if (bound.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&bound)->sin6_port);
    }
    return 0;
}

bool UdpAssociate::start_receiver(int fd, bool threaded) {
    set_buffer(fd, SO_RCVBUF, 4 << 20);
    set_buffer(fd, SO_SNDBUF, 1 << 20);
    if (!SocksRelayReactor::nonblocking(fd) || (threaded && !state_->stop.open())) {
        ::close(fd);
        return false;
    }
    state_->relay_fd = fd;
    state_->sig->relay_fd.store(fd, std::memory_order_release);
    try {
        if (threaded) {
            socks_before_thread_start();
            reactor_ = SocksRelayReactor::acquire();
            state_->shard = &reactor_->shard(state_.get());
            receiver_ = std::thread([this]() { receive_loop(); });
        }
    } catch (...) {
        state_->shard = nullptr;
        reactor_.reset();
        state_->stop.reset();
        ::close(fd);
        state_->relay_fd = -1;
        state_->sig->relay_fd.store(-1, std::memory_order_release);
        return false;
    }
    return true;
}

bool UdpAssociate::start(uint32_t client_ip) {
    in_addr addr{};
    addr.s_addr = client_ip;
    char text[INET_ADDRSTRLEN];
    if (::inet_ntop(AF_INET, &addr, text, sizeof(text)) == nullptr) return false;
    return start(std::string(text));
}

bool UdpAssociate::start(const std::string& bind_host) {
    return bind_relay(bind_host, true);
}

void UdpAssociate::pin_client_ip(const sockaddr_storage& addr, socklen_t len) {
    if (!state_) return;
    state_->expected_client_ip = addr;
    state_->expected_client_ip_len = len;
    state_->has_expected_client_ip = true;
}

void UdpAssociate::pin_client_port(uint16_t host_order_port) {
    if (!state_) return;
    state_->pinned_client_port_be = htons(host_order_port);
}

bool UdpAssociate::bind_relay(const std::string& bind_host, bool threaded) {
    if (state_->relay_fd >= 0) return false;
    if (control_fd_ >= 0) {
        sockaddr_storage peer{};
        socklen_t peer_len = sizeof(peer);
        if (::getpeername(control_fd_, reinterpret_cast<sockaddr*>(&peer), &peer_len) < 0) {
            return false;
        }
        state_->control_peer = peer;
        state_->control_peer_len = peer_len;
        state_->has_control_peer = true;
    }

    std::string clean = strip_brackets(bind_host);
    if (clean.empty() || clean.find('\0') != std::string::npos) return false;
    in_addr v4{};
    if (::inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return false;
        (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
        set_socket_nosigpipe(fd, /*tcp=*/false);
        sockaddr_in bind_addr{};
        bind_addr.sin_family = AF_INET;
        bind_addr.sin_addr = v4;
        bind_addr.sin_port = 0;
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
            ::close(fd);
            return false;
        }
        return start_receiver(fd, threaded);
    }

    in6_addr v6{};
    if (::inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
        int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
        if (fd < 0) return false;
        (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
        set_socket_nosigpipe(fd, /*tcp=*/false);
        int yes = 1;
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) < 0) {
            ::close(fd);
            return false;
        }
        sockaddr_in6 bind_addr{};
        bind_addr.sin6_family = AF_INET6;
        bind_addr.sin6_addr = v6;
        bind_addr.sin6_port = 0;
        if (IN6_IS_ADDR_LINKLOCAL(&v6) && control_fd_ >= 0) {
            sockaddr_storage local_ss{};
            socklen_t local_len = sizeof(local_ss);
            if (::getsockname(control_fd_, reinterpret_cast<sockaddr*>(&local_ss), &local_len) == 0 &&
                local_ss.ss_family == AF_INET6) {
                const auto* lsin6 = reinterpret_cast<const sockaddr_in6*>(&local_ss);
                if (std::memcmp(&lsin6->sin6_addr, &v6, sizeof(v6)) == 0) {
                    bind_addr.sin6_scope_id = lsin6->sin6_scope_id;
                }
            }
        }
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
            ::close(fd);
            return false;
        }
        return start_receiver(fd, threaded);
    }

    return false;
}

}  // namespace kerlico
