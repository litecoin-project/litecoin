// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/lip007_sync.h>

#include <crypto/common.h>
#include <hash.h>
#include <streams.h>

#include <algorithm>
#include <ios>
#include <string_view>
#include <utility>

namespace lip007 {
namespace {

constexpr size_t HELLO_SIZE{134};
constexpr size_t FRAME_PREFIX{5};
constexpr size_t MAX_LOCATOR{32};
constexpr size_t MAX_HEADERS{128};
constexpr uint64_t REQUEST_TIMEOUT{60};
// Connection-local buffering limits. These are independent of block validity.
constexpr size_t MAX_BUFFERED_OUTPUT{2 * (FRAME_PREFIX + MAX_BLOCK_BYTES)};
constexpr size_t MAX_TX_REQUESTS{4096};
constexpr size_t MAX_INVENTORY{65536};

std::vector<uint256> Locator(const Chain& chain, const Branch* anchor)
{
    std::vector<uint256> ids;
    while (anchor && anchor->tip.height && ids.size() + 1 < MAX_LOCATOR) {
        ids.push_back(anchor->tip.id);
        anchor = chain.Lookup(anchor->parent);
    }
    ids.push_back(chain.Genesis());
    return ids;
}

} // namespace

Peer::Peer(const uint256& network, const uint256& registration, std::optional<uint256> resume_target)
    : m_network{network}, m_registration{registration}, m_latest{resume_target}
{
}

Bytes Peer::Hello() const
{
    Bytes bytes{'L', 'I', 'P', '7'};
    CVectorWriter{SER_NETWORK, 0, bytes, bytes.size(), uint16_t{1}, m_network, m_registration,
                  RegtestGenesisID(), RegtestRulesDigest()};
    return bytes;
}

bool Peer::ValidSize(Kind kind, size_t size)
{
    if (size > MAX_BLOCK_BYTES) return false;
    switch (kind) {
    case Kind::TIP:
    case Kind::GETBLOCK:
    case Kind::INVTX:
    case Kind::GETTX:
        return size == 32;
    case Kind::GETHEADERS:
        return size >= 65 && size <= 33 + 32 * MAX_LOCATOR && (size - 33) % 32 == 0;
    case Kind::HEADERS:
        return size >= 34 && size <= 34 + MAX_HEADERS * HEADER_SIZE && (size - 34) % HEADER_SIZE == 0;
    case Kind::BLOCK:
        return size >= HEADER_SIZE + 4;
    case Kind::TX:
        return size > 0 && size <= MAX_TRANSACTION_BYTES;
    case Kind::MISSING:
        return size == 33;
    }
    return false;
}

bool Peer::Send(Kind kind, Span<const unsigned char> payload)
{
    if (!ValidSize(kind, payload.size()) ||
        m_out.size() + FRAME_PREFIX + payload.size() > MAX_BUFFERED_OUTPUT) return false;
    CVectorWriter out{SER_NETWORK, 0, m_out, m_out.size()};
    out << static_cast<uint8_t>(kind) << static_cast<uint32_t>(payload.size());
    out.write(MakeByteSpan(payload));
    return true;
}

bool Peer::ServeHeaders(Span<const unsigned char> payload, const Chain& chain)
{
    SpanReader in{SER_NETWORK, 0, payload};
    uint256 target;
    uint8_t count;
    in >> target >> count;
    if (!count || count > MAX_LOCATOR || in.size() != 32U * count) return false;
    std::vector<uint256> locator(count);
    std::set<uint256> seen;
    for (auto& id : locator) {
        in >> id;
        if (!seen.insert(id).second) return false;
    }
    if (locator.back() != chain.Genesis()) return false;
    const auto* cursor = chain.Lookup(target);
    if (!cursor) {
        Bytes missing;
        CVectorWriter{SER_NETWORK, 0, missing, 0, static_cast<uint8_t>(Kind::GETHEADERS), target};
        return Send(Kind::MISSING, missing);
    }

    // The peer may request a known branch other than our selected branch.
    // Retain only the 128 immediate descendants of a possible anchor.
    std::deque<const Branch*> window;
    Bytes response;
    size_t best = locator.size();
    while (cursor) {
        const auto position = std::find(locator.begin(), locator.end(), cursor->tip.id);
        const size_t index = position - locator.begin();
        if (index < best) {
            best = index;
            response.clear();
            CVectorWriter out{SER_NETWORK, 0, response, 0, cursor->tip.id, static_cast<uint16_t>(window.size())};
            for (const auto* branch : window) out.write(MakeByteSpan(branch->bytes).first(HEADER_SIZE));
            if (best == 0) break;
        }
        if (!cursor->tip.height) break;
        window.push_front(cursor);
        if (window.size() > MAX_HEADERS) window.pop_back();
        cursor = chain.Lookup(cursor->parent);
    }
    return !response.empty() && Send(Kind::HEADERS, response);
}

bool Peer::ReadHeaders(Span<const unsigned char> payload, const Chain& chain)
{
    if (!m_request || m_request->kind != Kind::GETHEADERS || !m_download.empty()) return false;
    SpanReader in{SER_NETWORK, 0, payload};
    uint256 anchor;
    uint16_t count;
    in >> anchor >> count;
    const auto& locator = m_request->locator;
    if (count > MAX_HEADERS || in.size() != count * HEADER_SIZE ||
        std::find(locator.begin(), locator.end(), anchor) == locator.end() ||
        (m_anchor && *m_anchor != anchor)) return false;
    const auto* ancestor = chain.Lookup(anchor);
    if (!ancestor) return false;
    ChainTip previous = ancestor->tip;
    const auto& profile = chain.GetProfile();
    for (uint16_t i = 0; i < count; ++i) {
        Header h;
        in >> h;
        const auto expected = NextTarget(profile, previous);
        if (previous.id == m_request->id || h.version != 1 || h.mode > 1 || (h.mode == 1 && !profile.aux) ||
            h.registration != m_registration || h.previous != previous.id ||
            h.height != uint64_t{previous.height} + 1 || h.time <= previous.time ||
            h.reference_height < previous.reference_height ||
            (h.reference_height == previous.reference_height && h.reference != previous.reference) ||
            !expected || h.target != *expected || !MoneyRange(h.fees) || (h.fees && h.miner.IsNull())) return false;
        const auto id = h.GetID();
        // The response must use the first locator ID on the requested path.
        if (std::find(locator.begin(), locator.end(), id) != locator.end()) return false;
        m_download.push_back(id);
        if (previous.height % profile.epoch == 0) previous.epoch_start_time = h.time;
        previous.id = id;
        previous.height = h.height;
        previous.time = h.time;
        previous.reference = h.reference;
        previous.reference_height = h.reference_height;
        previous.target = h.target;
        // Header announcements alone never contribute work.
    }
    if (count < MAX_HEADERS && previous.id != m_request->id) return false;
    m_anchor = previous.id;
    m_request.reset();
    return true;
}

bool Peer::Handle(Kind kind, Span<const unsigned char> payload, Chain& chain, Mining& mining,
                  const LitecoinSnapshot& snapshot, uint64_t now)
{
    // A second inbound request must wait for the preceding reply.
    if ((kind == Kind::GETHEADERS || kind == Kind::GETBLOCK || kind == Kind::GETTX) &&
        std::exchange(m_reply_pending, true)) return false;
    SpanReader in{SER_NETWORK, 0, payload};
    uint256 id;
    switch (kind) {
    case Kind::TIP:
        in >> id;
        m_remote_tip = id;
        if (id != m_target) {
            m_latest = id;
        } else {
            m_latest.reset();
        }
        return true;
    case Kind::GETHEADERS:
        return ServeHeaders(payload, chain);
    case Kind::HEADERS:
        return ReadHeaders(payload, chain);
    case Kind::GETBLOCK:
    case Kind::GETTX: {
        in >> id;
        if (kind == Kind::GETBLOCK) {
            const auto* branch = chain.Lookup(id);
            if (branch && branch->tip.height) return Send(Kind::BLOCK, branch->bytes);
        } else if (m_publish && chain.Selected()) {
            if (const auto* entry = mining.FindTx(id)) return Send(Kind::TX, entry->bytes);
        }
        Bytes missing;
        CVectorWriter{SER_NETWORK, 0, missing, 0, static_cast<uint8_t>(kind), id};
        return Send(Kind::MISSING, missing);
    }
    case Kind::BLOCK: {
        if (!m_request || m_request->kind != Kind::GETBLOCK || m_download.empty() ||
            m_download.front() != m_request->id ||
            Hash(std::string_view{"LIP7/id"}, payload.first(HEADER_SIZE)) != m_request->id) return false;
        const auto result = chain.Submit(payload, snapshot, now);
        if (result == SubmitStatus::DEFERRED) {
            m_deferred = m_request->id;
        } else if (result != SubmitStatus::ACCEPTED && result != SubmitStatus::DUPLICATE) {
            return false;
        }
        m_request.reset();
        mining.Refresh(chain, snapshot);
        return true;
    }
    case Kind::INVTX:
        in >> id;
        if (m_seen.insert(id).second && !mining.FindTx(id)) {
            if (m_tx.size() >= MAX_TX_REQUESTS) return false;
            m_tx.push_back(id);
        }
        return m_seen.size() <= MAX_INVENTORY;
    case Kind::TX: {
        if (!m_request || m_request->kind != Kind::GETTX) return false;
        const auto tx = DecodeTransaction(payload, m_registration);
        if (!tx || tx->id != m_request->id) return false;
        m_request.reset();
        // A sequence can have confirmed or become obsolete while in flight.
        // Only queued transactions will appear in local relay inventory.
        if (m_publish && chain.Selected()) (void)mining.SubmitTransaction(chain, snapshot, payload);
        return true;
    }
    case Kind::MISSING: {
        uint8_t requested;
        in >> requested >> id;
        if (!m_request || static_cast<uint8_t>(m_request->kind) != requested || m_request->id != id) return false;
        if (m_request->kind == Kind::GETTX) {
            m_missing_tx = id;
        } else {
            m_unavailable = Download{*m_target, std::nullopt};
            if (m_request->kind == Kind::GETBLOCK) m_unavailable->child = id;
            // Reconnect or switch peers if the initial download cannot continue.
            if (!m_publish && !m_latest) return false;
            ClearDownload();
        }
        m_request.reset();
        return true;
    }
    }
    return false;
}

void Peer::ClearDownload()
{
    m_target.reset();
    m_anchor.reset();
    m_deferred.reset();
    m_download.clear();
}

void Peer::YieldDroppedProof(const Chain& chain)
{
    // Refresh may have replayed and rejected a previously deferred proof.
    // Preserve the same-stream retry in Advance when there is no other peer.
    if (!m_deferred || chain.Lookup(*m_deferred) || chain.HasDeferred(*m_deferred)) return;
    m_unavailable = Download{*m_target, m_deferred};
    ClearDownload();
}

std::optional<Peer::Download> Peer::TakeUnavailable(bool disconnected)
{
    if (m_unavailable) return std::exchange(m_unavailable, std::nullopt);
    if (!disconnected || !m_target) return std::nullopt;
    // A deferred block has consumed its GETBLOCK request, but later children
    // still need a source. Its proof lives in the shared validation queue.
    if (m_deferred) return Download{*m_target, m_deferred};
    if (!m_request || m_request->kind == Kind::GETTX) return std::nullopt;
    Download download{*m_target, std::nullopt};
    if (m_request->kind == Kind::GETBLOCK) download.child = m_request->id;
    return download;
}

std::optional<uint256> Peer::TakeMissingTransaction(bool disconnected)
{
    if (m_missing_tx) return std::exchange(m_missing_tx, std::nullopt);
    if (disconnected && m_request && m_request->kind == Kind::GETTX) return m_request->id;
    return std::nullopt;
}

bool Peer::RetryTransaction(const uint256& id)
{
    // Use the same queue as INVTX. A busy stream can finish its current
    // request first, and m_seen prevents bouncing between missing sources.
    if (!Ready() || m_tx.size() >= MAX_TX_REQUESTS || m_seen.size() >= MAX_INVENTORY ||
        !m_seen.insert(id).second) return false;
    m_tx.push_back(id);
    return true;
}

bool Peer::Resume(const Download& download)
{
    if (!Ready() || m_request || m_target || m_latest) return false;
    m_target = download.target;
    if (download.child) {
        // Request exactly the same child, even on a peer advertising a
        // different selected tip. Resume header pagination from it afterwards.
        m_download.push_back(*download.child);
        m_anchor = download.child;
    }
    return true;
}

bool Peer::Advance(Chain& chain, Mining& mining, const LitecoinSnapshot& snapshot, uint64_t now,
                   const std::set<uint256>& handoffs)
{
    if (chain.Network() != m_network || chain.GetProfile().registration != m_registration) return false;
    const auto& genesis = chain.Lookup(chain.Genesis())->tip;
    if (!snapshot.active || !snapshot.active(genesis.reference_height, genesis.reference)) return false;
    const auto expired = [now](uint64_t start) { return now > start && now - start > REQUEST_TIMEOUT; };
    if (!m_opened) m_opened = now;
    if (!m_ready) return !expired(*m_opened);
    if (m_request && expired(m_request->time)) return false;

    const auto* selected = chain.Selected();
    if (!selected || (!m_publish && !m_greet)) {
        m_announced.reset();
    } else if (m_publish ? m_announced != selected->tip.id : !m_announced && !m_remote_tip) {
        if (!Send(Kind::TIP, selected->tip.id)) return false;
        m_announced = selected->tip.id;
    }
    if (!selected || !m_publish) {
        m_inventory.reset();
    } else if (m_inventory != mining.Revision()) {
        for (const auto& [id, owner] : mining.Inventory()) {
            if (m_seen.insert(id).second && !Send(Kind::INVTX, id)) return false;
            if (m_seen.size() > MAX_INVENTORY) return false;
        }
        m_inventory = mining.Revision();
    }
    if (m_request) return true;

    // A bounded retry queue may evict a download, or a later replay may
    // reject its proof. Keep the ID at the front until some proof validates.
    if (m_deferred && (chain.Lookup(*m_deferred) || !chain.HasDeferred(*m_deferred))) m_deferred.reset();
    if (m_target && chain.Lookup(*m_target)) {
        ClearDownload();
    } else if (m_deferred && m_latest) {
        // Another stream may have suppressed this same TIP while we owned
        // the deferred child. Give the transport its continuation first.
        m_unavailable = Download{*m_target, m_deferred, /*withdrawn=*/true};
        ClearDownload();
    }
    if (!m_target && m_latest) {
        // Keep the remote TIP for initial synchronization, but let the
        // transport resume a handed-off target from its validated child.
        if (!handoffs.count(*m_latest) && !chain.Lookup(*m_latest)) m_target = m_latest;
        m_latest.reset();
    }
    if (m_target && !m_deferred) {
        while (!m_download.empty() && chain.Lookup(m_download.front())) m_download.pop_front();
        if (!m_download.empty()) {
            m_request = Request{Kind::GETBLOCK, m_download.front(), now, {}};
            return Send(Kind::GETBLOCK, m_request->id);
        }
        const auto locator = Locator(chain, m_anchor ? chain.Lookup(*m_anchor) : selected);
        m_request = Request{Kind::GETHEADERS, *m_target, now, locator};
        Bytes request;
        CVectorWriter out{SER_NETWORK, 0, request, 0, *m_target, static_cast<uint8_t>(locator.size())};
        for (const auto& id : locator) out << id;
        return Send(Kind::GETHEADERS, request);
    }
    while (m_publish && selected && !m_tx.empty()) {
        const auto id = m_tx.front();
        m_tx.pop_front();
        if (mining.FindTx(id)) continue;
        m_request = Request{Kind::GETTX, id, now, {}};
        return Send(Kind::GETTX, id);
    }
    return true;
}

bool Peer::Poll(Chain& chain, Mining& mining, const LitecoinSnapshot& snapshot, uint64_t now,
                const std::set<uint256>& handoffs)
{
    if (m_failed || !Advance(chain, mining, snapshot, now, handoffs)) {
        m_failed = true;
        return false;
    }
    return true;
}

bool Peer::Receive(Span<const unsigned char> chunk, Chain& chain, Mining& mining,
                   const LitecoinSnapshot& snapshot, uint64_t now, const std::set<uint256>& handoffs)
{
    if (!Poll(chain, mining, snapshot, now, handoffs)) return false;
    try {
        // Copy at most one bounded frame. Validate the prefix as soon as it
        // arrives, before buffering any bytes of its declared payload.
        while (!chunk.empty()) {
            size_t required = m_ready ? FRAME_PREFIX : HELLO_SIZE;
            if (m_ready && m_in.size() >= FRAME_PREFIX) required += ReadLE32(m_in.data() + 1);
            const size_t consume = std::min(chunk.size(), required - m_in.size());
            m_in.insert(m_in.end(), chunk.begin(), chunk.begin() + consume);
            chunk = chunk.subspan(consume);
            if (m_in.size() < required) break;
            if (!m_ready) {
                if (m_in != Hello()) {
                    m_failed = true;
                    return false;
                }
                m_ready = true;
            } else {
                const auto kind = static_cast<Kind>(m_in[0]);
                const auto size = ReadLE32(m_in.data() + 1);
                if (!ValidSize(kind, size)) {
                    m_failed = true;
                    return false;
                }
                if (m_in.size() == FRAME_PREFIX) continue;
                const auto payload = Span<const unsigned char>{m_in}.subspan(FRAME_PREFIX);
                if (!Handle(kind, payload, chain, mining, snapshot, now)) {
                    m_failed = true;
                    return false;
                }
            }
            m_in.clear();
            if (!Poll(chain, mining, snapshot, now, handoffs)) return false;
        }
    } catch (const std::ios_base::failure&) {
        m_failed = true;
        return false;
    }
    return true;
}

Bytes Peer::TakeOutput()
{
    m_reply_pending = false;
    return std::exchange(m_out, Bytes{});
}

} // namespace lip007
