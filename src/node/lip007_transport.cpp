// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/lip007_transport.h>

#include <logging.h>
#include <netbase.h>
#include <node/lip007_service.h>
#include <node/lip007_sync.h>
#include <util/sock.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace lip007 {
namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
constexpr int MAX_INBOUND{8};
constexpr size_t MAX_OUTBOUND{8};

CService ParseEndpoint(std::string_view endpoint)
{
    // Require a literal and an explicit port. Never resolve names or bind all interfaces.
    const auto colon = endpoint.rfind(':');
    const uint16_t port = colon == endpoint.npos ? 0 : ToIntegral<uint16_t>(endpoint.substr(colon + 1)).value_or(0);
    if (port && endpoint.find('\0') == endpoint.npos) {
        const auto host = endpoint.substr(0, colon);
        if (host.size() > 2 && host.front() == '[' && host.back() == ']') {
            in6_addr ip{};
            if (inet_pton(AF_INET6, std::string{host.substr(1, host.size() - 2)}.c_str(), &ip) == 1) {
                const CService address{ip, port};
                // No mapped IPv4 aliases, multicast, or link-local addresses requiring a zone.
                if (address.IsIPv6() && !address.IsBindAny() && ip.s6_addr[0] != 0xff && !IN6_IS_ADDR_LINKLOCAL(&ip)) {
                    return address;
                }
            }
        } else {
            in_addr ip{};
            if (inet_pton(AF_INET, std::string{host}.c_str(), &ip) == 1) {
                const auto first = ntohl(ip.s_addr) >> 24;
                if (first > 0 && first < 224) return CService{ip, port};
            }
        }
    }
    throw std::invalid_argument("LIP007 endpoints must use a unicast IPv4:port or [IPv6]:port with port in 1..65535");
}

std::unique_ptr<Sock> Listen(const CService& address)
{
    sockaddr_storage local{};
    socklen_t size{sizeof(local)};
    auto sock = CreateSockTCP(address);
    if (!sock || !address.GetSockAddr(reinterpret_cast<sockaddr*>(&local), &size)) {
        throw std::runtime_error("Cannot create LIP007 socket");
    }
#ifdef IPV6_V6ONLY
    const int v6only{1};
    if (address.IsIPv6() && sock->SetSockOpt(IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) != 0) {
        throw std::runtime_error("Cannot configure LIP007 IPv6 socket");
    }
#endif
#ifndef WIN32
    const int reuse{1};
    if (sock->SetSockOpt(SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0) {
        throw std::runtime_error("Cannot configure LIP007 socket");
    }
#endif
    if (sock->Bind(reinterpret_cast<const sockaddr*>(&local), size) != 0 || sock->Listen(MAX_INBOUND) != 0) {
        throw std::runtime_error("Cannot listen on LIP007 endpoint " + address.ToString());
    }
    return sock;
}

// Poll each nonblocking connection independently. An unreachable host must
// not stall established peers, other connection attempts or worker shutdown.
struct Dial {
    std::unique_ptr<Sock> socket;
    Clock::time_point retry{};
    Clock::time_point deadline{};

    std::unique_ptr<Sock> Poll(const CService& address)
    {
        const auto now = Clock::now();
        if (!socket) {
            if (now < retry) return nullptr;
            retry = now + 1s;
            sockaddr_storage remote{};
            socklen_t size{sizeof(remote)};
            auto sock = CreateSockTCP(address);
            if (!sock || !address.GetSockAddr(reinterpret_cast<sockaddr*>(&remote), &size)) return nullptr;
            if (sock->Connect(reinterpret_cast<const sockaddr*>(&remote), size) == 0) return sock;
            const int error = WSAGetLastError();
#ifdef WIN32
            if (error == WSAEISCONN) return sock;
            // Older Winsock versions also report WSAEINVAL while connecting.
            if (error != WSAEINVAL && error != WSAEINPROGRESS && error != WSAEWOULDBLOCK) return nullptr;
#else
            if (error != WSAEINPROGRESS && error != WSAEWOULDBLOCK) return nullptr;
#endif
            socket = std::move(sock);
            deadline = now + std::chrono::milliseconds{nConnectTimeout};
        }

        Sock::Event ready{0};
        if (socket->Wait(0ms, Sock::RECV | Sock::SEND, &ready)) {
            if (ready == 0 && now < deadline) return nullptr;
            int error{0};
            socklen_t size{sizeof(error)};
            if (ready != 0 && socket->GetSockOpt(SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0) {
                return std::move(socket);
            }
        }
        socket.reset();
        return nullptr;
    }
};

bool RetryIO()
{
    const int error = WSAGetLastError();
    return error == WSAEINTR || error == WSAEAGAIN || error == WSAEWOULDBLOCK;
}

// One worker owns every socket. Keep partial writes and reads between polls.
// Never perform network I/O while holding the validation lock.
struct Session {
    const std::unique_ptr<Sock> socket;
    const std::optional<CService> outbound; //!< Empty for inbound peers.
    const uint64_t serial;
    Peer peer;
    Bytes send;
    size_t sent{0};
    std::array<unsigned char, 64 * 1024> input;
    size_t received{0};
    Clock::time_point progress{Clock::now()};
    bool close{false};

    // Both sides may be withholding intermediate TIPs after a disconnect.
    // Resume from validated history once the replacement hello matches.
    Session(std::unique_ptr<Sock> sock, std::optional<CService> address, uint64_t id, const Service& service,
            std::optional<uint256> target)
        : socket{std::move(sock)}, outbound{std::move(address)}, serial{id},
          peer{service.profile, service.registration, target}, send{peer.Hello()} {}

    bool Transfer()
    {
        if ((!peer.Complete() || (outbound && !peer.RemoteTip()) || sent < send.size()) &&
            Clock::now() - progress > 60s) return false;
        if (sent < send.size()) {
            const auto count = socket->Send(send.data() + sent, send.size() - sent, MSG_NOSIGNAL);
            if (count == 0 || (count < 0 && !RetryIO())) return false;
            if (count > 0) {
                sent += count;
                progress = Clock::now();
            }
            if (sent == send.size()) {
                send.clear();
                sent = 0;
            }
        }
        const auto count = socket->Recv(input.data(), input.size(), 0);
        if (count <= 0) return count < 0 && RetryIO();
        received = count;
        progress = Clock::now();
        return true;
    }

    bool Advance(Chain& chain, Mining& miner, const LitecoinSnapshot& snapshot, uint64_t now,
                 const std::set<uint256>& handoffs)
    {
        if (received) {
            if (!peer.Receive({input.data(), received}, chain, miner, snapshot, now, handoffs)) return false;
            received = 0;
        }
        if (!peer.Poll(chain, miner, snapshot, now, handoffs)) return false;
        // Both peers can send a full block simultaneously. Continue reading
        // while a write is pending, with bounded backpressure per connection.
        auto output = peer.TakeOutput();
        if (!output.empty()) {
            if (send.size() - sent + output.size() > 8 * 1024 * 1024) return false;
            if (send.empty()) {
                send = std::move(output);
                progress = Clock::now();
            } else {
                send.erase(send.begin(), send.begin() + sent);
                sent = 0;
                send.insert(send.end(), output.begin(), output.end());
            }
        }
        return true;
    }
};

// Remember failed streams rather than taking a snapshot of available peers.
// A replacement can join while the child is still awaiting validation.
struct Retry {
    enum class Source { ANY, ADVERTISER, DISCONNECTED };
    Peer::Download download;
    std::set<uint64_t> failed_sources;
    uint64_t yielded{0};
    Source source{Source::ANY};
    bool was_deferred{false};
};

void RetryDownloads(std::map<uint256, Retry>& retries, std::list<Session>& sessions, const Chain& chain,
                    uint64_t now, std::set<uint256> withdrawn)
{
    const bool offline = std::none_of(sessions.begin(), sessions.end(), [](const Session& s) { return !s.close; });
    for (auto& session : sessions) {
        if (session.close) {
            // Serials are never reused. Bound the set to live sessions.
            for (auto& [target, retry] : retries) retry.failed_sources.erase(session.serial);
        }
        while (const auto id = session.peer.TakeMissingTransaction(session.close)) {
            for (auto& source : sessions) {
                if (!source.close && source.serial != session.serial && source.peer.RetryTransaction(*id)) break;
            }
        }
        auto failed = session.peer.TakeUnavailable(session.close);
        if (!failed || chain.Lookup(failed->target)) continue;
        if (!retries.count(failed->target) && retries.size() >= MAX_INBOUND + MAX_OUTBOUND) continue;
        auto& retry = retries[failed->target];
        // Local eviction and failed replay both remove a deferred proof.
        // Prefer another provider for one pass, then allow the original
        // source again if the alternate is busy, disconnects or reports MISSING.
        if (failed->dropped) {
            retry.yielded = session.serial;
            retry.failed_sources.erase(session.serial);
        } else if (!session.close && !failed->withdrawn && !failed->paused_page) {
            retry.failed_sources.insert(session.serial);
        }
        retry.was_deferred = failed->dropped || failed->withdrawn || failed->paused_page || session.peer.DeferredTarget() == failed->target;
        retry.source = failed->withdrawn ? Retry::Source::ADVERTISER : Retry::Source::ANY;
        retry.download = std::move(*failed);
    }
    // A paused page can move directly to a borrowed stream via OfferMissing.
    // Its original advertiser can still withdraw it. Count even a closing
    // advertiser here because a disconnect must retain the continuation.
    if (!withdrawn.empty()) {
        for (const auto& session : sessions) {
            if (const auto& tip = session.peer.RemoteTip()) withdrawn.erase(*tip);
        }
        for (const auto& target : withdrawn) retries.erase(target);
        for (auto& session : sessions) {
            if (const auto& target = session.peer.Target(); target && withdrawn.count(*target)) {
                session.peer.ReleaseBorrowedTarget();
            }
        }
    }
    // Process fresh offers after misses, including a MISSING and a new TIP
    // in one read. A cached RemoteTip alone must never undo a later miss.
    for (auto& session : sessions) {
        const auto tip = session.peer.TakeHandoffTip();
        if (!tip || session.close) continue;
        const auto it = retries.find(*tip);
        if (it != retries.end()) it->second.failed_sources.erase(session.serial);
    }
    auto parents = chain.MissingParents();
    for (auto it = retries.begin(); it != retries.end();) {
        const auto& target = it->first;
        auto& retry = it->second;
        const auto yielded = std::exchange(retry.yielded, 0);
        bool pending{false};
        if (!chain.Lookup(target)) {
            pending = std::any_of(sessions.begin(), sessions.end(), [&](const Session& session) {
                return !session.close && session.peer.Target() == target;
            });
            if (!pending) {
                const auto& child = retry.download.child;
                const bool deferred = child && !chain.Lookup(*child) && chain.HasDeferred(*child);
                // After a TIP switch, prefer a peer still advertising this
                // branch. Keep the child pending across a disconnect. Another
                // peer can serve history if validation finishes first.
                if (retry.source != Retry::Source::ANY) {
                    for (const auto& session : sessions) {
                        if (session.peer.RemoteTip() != target) continue;
                        retry.source = session.close ? Retry::Source::DISCONNECTED : Retry::Source::ADVERTISER;
                        if (!session.close) break;
                    }
                }
                // Only a deferred proof survives the loss of all connections.
                // Ordinary in-flight GETBLOCKs restart from headers. Keep the
                // deferred child's locator even if validation finishes offline.
                pending = (deferred || (offline && retry.was_deferred)) && retry.source != Retry::Source::ADVERTISER;
                for (auto& session : sessions) {
                    if (session.close || session.serial == yielded || retry.failed_sources.count(session.serial)) continue;
                    if (retry.source == Retry::Source::ADVERTISER && session.peer.RemoteTip() != target) continue;
                    if (deferred || session.peer.Resume(retry.download, now)) {
                        pending = true;
                        break;
                    }
                    // A busy alternate may be waiting indefinitely on a
                    // displaced reference. Return an unclaimed parent to the
                    // scheduler below so each peer can retry after its timeout.
                    pending = !parents.count(target);
                }
            }
            if (yielded) pending = true;
        }
        if (pending) ++it;
        else it = retries.erase(it);
    }

    // A header page can have a missing parent before its child arrives.
    // Try another stream immediately, retaining the page if all are busy.
    for (auto& source : sessions) {
        if (source.close || !source.peer.Target()) continue;
        for (auto& alternate : sessions) {
            if (!alternate.close && source.peer.OfferMissing(alternate.peer, parents, now)) break;
        }
    }

    // Direct block submissions can extend a fork that no peer advertises.
    // Ask for its missing ancestry via the normal paginated header download,
    // without stealing a target already owned by a stream or a handoff.
    if (parents.empty()) return;
    for (const auto& entry : retries) parents.erase(entry.first);
    for (const auto& session : sessions) {
        if (!session.close && session.peer.Target()) parents.erase(*session.peer.Target());
    }
    for (auto& session : sessions) {
        if (!session.close) session.peer.RequestParent(parents, now);
    }
}

void Run(CThreadInterrupt& stop, ChainstateManager& manager, Service& service, const Endpoints& endpoints, const Sock* listener)
{
    std::list<Session> sessions;
    std::map<uint256, Retry> retries;
    uint64_t serial{0};
    std::map<CService, Dial> dials;
    bool available{false};
    uint64_t activation_revision{0};
    bool waiting_for_tip{!endpoints.connect.empty()};
    bool caught_up{false};
    std::optional<uint256> initial_target;
    while (!stop) {
        // A pending handoff owns its child and locator. Starting an independent
        // header request on a new connection would bypass the deferral wait.
        const auto resume = initial_target && !retries.count(*initial_target) ? initial_target : std::nullopt;
        if (listener) {
            sockaddr_storage from{};
            socklen_t size{sizeof(from)};
            auto sock = listener->Accept(reinterpret_cast<sockaddr*>(&from), &size);
            CService remote;
            if (sock && available && remote.SetSockAddr(reinterpret_cast<const sockaddr*>(&from)) &&
                (!endpoints.bind->IsLocal() || remote.IsLocal()) &&
                std::count_if(sessions.begin(), sessions.end(), [](const Session& s) { return !s.outbound; }) < MAX_INBOUND &&
                SetSocketNonBlocking(sock->Get())) {
                sessions.emplace_back(std::move(sock), std::nullopt, ++serial, service, resume);
            }
        }
        if (available) {
            for (const auto& address : endpoints.connect) {
                if (stop) return;
                if (std::any_of(sessions.begin(), sessions.end(), [&](const Session& s) { return s.outbound == address; })) continue;
                if (auto sock = dials[address].Poll(address)) {
                    sessions.emplace_back(std::move(sock), address, ++serial, service, resume);
                }
            }
        }
        const auto previous_revision = activation_revision;
        try {
            LOCK(cs_main);
            const uint64_t now = GetTime();
            const auto snapshot = service.Refresh(manager, now);
            if (activation_revision != service.ActivationRevision()) {
                // An activation rollback ends the previous sessions, including any
                // unfinished downloads. Ordinary reconnects keep their target.
                activation_revision = service.ActivationRevision();
                for (auto& session : sessions) session.close = true;
                retries.clear();
                initial_target.reset();
                waiting_for_tip = !endpoints.connect.empty();
                caught_up = false;
            }
            auto* chain = service.GetChain();
            // A temporarily ineligible branch can recover by downloading missing history.
            available = chain != nullptr;
            if (available) {
                const size_t accepted = chain->Accepted().size();
                // A listener can already be serving genesis. Its first inbound
                // TIP must not suspend that view or discard pending work.
                // Configured upstreams still have to complete the initial sync.
                if (!waiting_for_tip && !initial_target && chain->Selected()) caught_up = true;
                // A matching TIP must not race the handoff, even on the poll
                // that discovers the source disconnect before RetryDownloads.
                std::set<uint256> handoffs;
                for (const auto& entry : retries) handoffs.insert(entry.first);
                for (const auto& session : sessions) {
                    if (const auto target = session.peer.DeferredTarget()) handoffs.insert(*target);
                }
                const bool alternate = std::count_if(sessions.begin(), sessions.end(), [](const Session& session) {
                    return !session.close && session.peer.Ready();
                }) > 1;
                bool announced{false};
                std::set<uint256> withdrawn;
                for (auto& session : sessions) {
                    // A downstream connection cannot use our unverified local
                    // head to complete its sync. Permit only the one outbound
                    // greeting needed when both endpoints await an initial TIP.
                    session.peer.SetPublishing(!waiting_for_tip && !initial_target,
                                               waiting_for_tip && session.outbound.has_value());
                    if (alternate && !session.close) session.peer.YieldDroppedProof(*chain);
                    const auto previous = session.peer.RemoteTip();
                    if (!session.close) session.close = !session.Advance(*chain, service.Miner(), snapshot, now, handoffs);
                    if (const auto target = session.peer.DeferredTarget()) handoffs.insert(*target);
                    if (previous && previous != session.peer.RemoteTip()) withdrawn.insert(*previous);
                    // An inbound announcement cannot replace a configured
                    // outbound peer's first TIP or its disconnected target.
                    if (!session.close && (session.outbound || endpoints.connect.empty()) &&
                        previous != session.peer.RemoteTip()) announced = true;
                }
                // A peer may deliver a valid block followed by a malformed
                // frame. Persist every accepted block before sending a reply.
                if (accepted != chain->Accepted().size()) service.Commit(snapshot);
                RetryDownloads(retries, sessions, *chain, now, std::move(withdrawn));
                if (!caught_up && (waiting_for_tip || initial_target || announced)) {
                    // An advertised target is complete only when a full block
                    // validated. An idle connection, a page boundary, or a
                    // deferred proof is insufficient. Recheck under cs_main so
                    // RPC submissions and deferred replays also finish sync.
                    // A new announcement can supersede a disconnected or
                    // withdrawn target. A disconnect alone cannot finish sync.
                    if (initial_target && (announced || chain->Lookup(*initial_target))) initial_target.reset();
                    for (const auto& session : sessions) {
                        const auto& tip = session.peer.RemoteTip();
                        if (session.close || !tip || (!session.outbound && !endpoints.connect.empty())) continue;
                        waiting_for_tip = false;
                        if (!chain->Lookup(*tip)) initial_target = *tip;
                    }
                    // A known genesis completes catch-up too. Later TIPs
                    // cannot withdraw that view or invalidate mining jobs.
                    caught_up = !waiting_for_tip && !initial_target;
                    service.SetInitialSync(!caught_up);
                }
            }
        } catch (const std::exception& e) {
            LogPrintf("LIP007 peer synchronization stopped: %s\n", e.what());
            available = false;
        }
        // Closing pending sockets also belongs outside cs_main.
        if (!available || previous_revision != activation_revision) dials.clear();
        if (!available) {
            retries.clear();
            sessions.clear();
        }
        // Discard displaced sessions before sending any buffered data. Keep
        // socket I/O outside cs_main and validate received frames next poll.
        sessions.remove_if([](const Session& session) { return session.close; });
        bool busy{false};
        for (auto& session : sessions) {
            session.close = !session.Transfer();
            busy |= session.received != 0 || !session.send.empty();
        }
        stop.sleep_for(!available ? 1000ms : busy ? 5ms : 100ms);
    }
}

} // namespace

Endpoints ParseEndpoints(const ArgsManager& args)
{
    Endpoints endpoints;
    for (const auto& value : args.GetArgs("-lip007bind")) {
        if (endpoints.bind) throw std::invalid_argument("Only one -lip007bind endpoint is supported");
        endpoints.bind = ParseEndpoint(value);
    }
    for (const auto& value : args.GetArgs("-lip007connect")) {
        const auto address = ParseEndpoint(value);
        if (endpoints.bind == address || !endpoints.connect.insert(address).second) {
            throw std::invalid_argument("LIP007 endpoints must be distinct");
        }
        if (endpoints.connect.size() > MAX_OUTBOUND) throw std::invalid_argument("At most 8 -lip007connect endpoints are supported");
    }
    return endpoints;
}

Transport::Transport(ChainstateManager& manager, Service& service, const Endpoints& endpoints)
{
    auto listener = endpoints.bind ? Listen(*endpoints.bind) : nullptr;
    if (!endpoints.connect.empty()) {
        LOCK(cs_main);
        service.RequireInitialTip();
    }
    m_worker = std::thread([this, &manager, &service, endpoints, listener = std::move(listener)] {
        util::TraceThread("lip007", [&] { Run(m_interrupt, manager, service, endpoints, listener.get()); });
    });
}

Transport::~Transport()
{
    Interrupt();
    if (m_worker.joinable()) m_worker.join();
}

} // namespace lip007
