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

Peer::Peer(const ProfileSpec& profile, const uint256& registration, std::optional<uint256> resume_target)
    : m_network{profile.network}, m_registration{registration}, m_genesis{profile.genesis},
      m_rules{profile.rules}, m_latest{resume_target}
{
}

Bytes Peer::Hello() const
{
    Bytes bytes{'L', 'I', 'P', '7'};
    CVectorWriter{SER_NETWORK, 0, bytes, bytes.size(), uint16_t{1}, m_network, m_registration,
                  m_genesis, m_rules};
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
        m_handoff_tip.reset(); // A newer TIP in the same read supersedes the offer.
        if (id != m_target) {
            m_latest = id;
        } else {
            m_source = TargetSource::ANNOUNCED;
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
        if (m_transactions.insert_or_assign(id, TxState::KNOWN).second && !mining.FindTx(id)) {
            if (m_tx.size() >= MAX_TX_REQUESTS) return false;
            m_tx.push_back(id);
        }
        return m_transactions.size() <= MAX_INVENTORY;
    case Kind::TX: {
        if (!m_request || m_request->kind != Kind::GETTX) return false;
        const auto tx = DecodeTransaction(payload, m_registration);
        if (!tx || tx->id != m_request->id) return false;
        m_transactions.at(tx->id) = TxState::KNOWN;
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
            // Another stream or RPC may have supplied the block before this
            // reply. Leave the page intact so Advance skips the known prefix.
            if (chain.Lookup(id)) {
                m_request.reset();
                return true;
            }
            // A direct target can become an ancestor on a later page. Record
            // both IDs before retaining or handing off this download, even
            // when no deferred child currently depends on either one.
            for (auto it = m_missing_parents.begin(); it != m_missing_parents.end();) {
                if (!ParentCoolingDown(it->first, now) || chain.Lookup(it->first)) it = m_missing_parents.erase(it);
                else ++it;
            }
            m_missing_parents[id] = now;
            m_missing_parents[*m_target] = now;
            const auto parents = chain.MissingParents();
            if (m_source == TargetSource::WITHDRAWN ||
                (id != *m_target && (parents.count(id) || !parents.count(*m_target) || m_remote_tip == m_target))) {
                // Keep a linked page unless the parent scheduler can restart
                // the search. Advance releases a withdrawn page after this reply.
                m_request.reset();
                return true;
            }
            m_unavailable = Download{*m_target, std::nullopt};
            if (m_request->kind == Kind::GETBLOCK) m_unavailable->child = id;
            // An idle peer can help with unrelated ancestry during initial
            // sync. A missing parent has its own retry timer on this stream.
            if (!m_publish && !m_latest && !parents.count(*m_target)) return false;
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
    m_source = TargetSource::ANNOUNCED;
    m_anchor.reset();
    m_deferred.reset();
    m_download.clear();
}

std::optional<uint256> Peer::TakeHandoffTip()
{
    return std::exchange(m_handoff_tip, std::nullopt);
}

void Peer::ReleaseBorrowedTarget()
{
    if (m_source != TargetSource::BORROWED) return;
    // Leave the validated or deferred child in Chain. Only the continuation
    // belongs to this handoff. A GETTX is independent of the branch.
    if (m_request && m_request->kind != Kind::GETTX) {
        m_source = TargetSource::WITHDRAWN;
    } else {
        ClearDownload();
    }
}

void Peer::YieldDroppedProof(const Chain& chain)
{
    // Refresh may have replayed and rejected a previously deferred proof.
    // Preserve the same-stream retry in Advance when there is no other peer.
    if (!m_deferred || chain.Lookup(*m_deferred) || chain.HasDeferred(*m_deferred)) return;
    m_unavailable = Download{*m_target, m_deferred};
    m_unavailable->dropped = true;
    ClearDownload();
}

std::optional<Peer::Download> Peer::TakeUnavailable(bool disconnected)
{
    if (m_unavailable) return std::exchange(m_unavailable, std::nullopt);
    if (!disconnected || !m_target || m_source == TargetSource::WITHDRAWN) return std::nullopt;
    // A deferred child or a parent waiting on its retry timer still needs
    // a source for the rest of the page, even with no GETBLOCK in flight.
    if (!m_download.empty()) return Download{*m_target, m_download.front()};
    if (!m_request || m_request->kind == Kind::GETTX) return std::nullopt;
    return Download{*m_target, std::nullopt};
}

std::optional<uint256> Peer::TakeMissingTransaction(bool disconnected)
{
    if (m_missing_tx) return std::exchange(m_missing_tx, std::nullopt);
    if (!disconnected) return std::nullopt;
    if (m_request && m_request->kind == Kind::GETTX) {
        const auto id = m_request->id;
        m_request.reset();
        return id;
    }
    // A retry may be waiting behind an unrelated block or transaction.
    if (m_tx.empty()) return std::nullopt;
    const auto id = m_tx.front();
    m_tx.pop_front();
    return id;
}

bool Peer::RetryTransaction(const uint256& id)
{
    // Try each stream once, including peers that never sent an INVTX.
    if (!Ready() || m_tx.size() >= MAX_TX_REQUESTS || m_transactions.size() >= MAX_INVENTORY ||
        !m_transactions.emplace(id, TxState::TRIED).second) return false;
    m_tx.push_back(id);
    return true;
}

bool Peer::ParentCoolingDown(const uint256& id, uint64_t now) const
{
    const auto it = m_missing_parents.find(id);
    return it != m_missing_parents.end() && now >= it->second && now - it->second < REQUEST_TIMEOUT;
}

bool Peer::Resume(const Download& download, uint64_t now)
{
    if (!Ready() || m_request || m_target) return false;
    // A pending TIP takes priority only when we can request it.
    if (m_latest && !ParentCoolingDown(*m_latest, now)) return false;
    // A handoff may revisit a peer that reported this parent missing in a
    // previous round. Apply the same timeout as for a fresh parent request.
    if (ParentCoolingDown(download.target, now)) return false;
    m_target = download.target;
    m_source = m_remote_tip == m_target ? TargetSource::ANNOUNCED : TargetSource::BORROWED;
    if (download.paused_page) {
        m_download = *download.paused_page;
        m_anchor = m_download.back();
    } else if (download.child) {
        // Request exactly the same child, even on a peer advertising a
        // different selected tip. Resume header pagination from it afterwards.
        m_download.push_back(*download.child);
        m_anchor = download.child;
    }
    return true;
}

bool Peer::OfferMissing(Peer& alternate, const std::set<uint256>& parents, uint64_t now)
{
    if (m_download.empty() || m_download.front() == m_target) return false;
    const auto& child = m_download.front();
    // The normal parent scheduler already offers direct gaps separately.
    // An alternate must be able to ask for the block immediately, otherwise
    // leave the original page in place for validation or timeout.
    if (!ParentCoolingDown(child, now) || parents.count(child) || alternate.ParentCoolingDown(child, now) ||
        !alternate.Resume({*m_target, child}, now)) return false;
    ClearDownload();
    return true;
}

void Peer::RequestParent(std::set<uint256>& parents, uint64_t now)
{
    // History downloads may proceed while publication is suspended.
    // Resume gives existing targets and pending announcements priority.
    for (const auto& id : parents) {
        if (!Resume({id, std::nullopt}, now)) continue;
        parents.erase(id);
        return;
    }
}

bool Peer::Advance(Chain& chain, Mining& mining, const LitecoinSnapshot& snapshot, uint64_t now,
                   const std::set<uint256>& handoffs)
{
    if (chain.Network() != m_network || chain.GetProfile().registration != m_registration ||
        chain.Genesis() != m_genesis) return false;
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
            auto& state = m_transactions[id];
            if (state == TxState::KNOWN) continue;
            if (m_transactions.size() > MAX_INVENTORY || !Send(Kind::INVTX, id)) return false;
            state = TxState::KNOWN;
        }
        m_inventory = mining.Revision();
    }
    if (m_request) return true;
    if (m_source == TargetSource::WITHDRAWN) ClearDownload();

    // A bounded retry queue may evict a download, or a later replay may
    // reject its proof. Keep the ID at the front until some proof validates.
    if (m_deferred && (chain.Lookup(*m_deferred) || !chain.HasDeferred(*m_deferred))) m_deferred.reset();
    while (!m_download.empty() && chain.Lookup(m_download.front())) m_download.pop_front();
    // Keep the announcement through the retry delay. The deferred child
    // that put this TIP in MissingParents() can be evicted in the meantime.
    const bool borrowed = m_source == TargetSource::BORROWED;
    const bool tip_ready = m_latest && !ParentCoolingDown(*m_latest, now);
    if (m_target && chain.Lookup(*m_target)) {
        ClearDownload();
    } else if (m_latest && (tip_ready || !borrowed) && !m_download.empty() &&
               (m_deferred || ParentCoolingDown(m_download.front(), now))) {
        // Only a previous advertiser can withdraw this branch. A TIP that
        // was cooling down before the handoff can interrupt it, as can a
        // new announcement from a peer serving someone else's history.
        m_unavailable = Download{*m_target, m_download.front(), /*withdrawn=*/!borrowed};
        if (borrowed) m_unavailable->paused_page = std::move(m_download);
        ClearDownload();
    }
    if (!m_target && tip_ready) {
        const auto tip = *m_latest;
        m_latest.reset();
        if (!chain.Lookup(tip)) {
            // An alternate that previously lacked the branch may now have
            // it. Leave the linked page and deferred child with the scheduler.
            if (handoffs.count(tip)) m_handoff_tip = tip;
            else m_target = tip;
        }
    }
    if (m_target && !m_deferred) {
        if (m_download.empty()) {
            const auto locator = Locator(chain, m_anchor ? chain.Lookup(*m_anchor) : selected);
            m_request = Request{Kind::GETHEADERS, *m_target, now, locator};
            Bytes request;
            CVectorWriter out{SER_NETWORK, 0, request, 0, *m_target, static_cast<uint8_t>(locator.size())};
            for (const auto& id : locator) out << id;
            return Send(Kind::GETHEADERS, request);
        }
        // A sibling TIP or handoff can lead back to a missing parent under
        // a different target. Keep the page and allow transaction relay until
        // the timer expires or another stream supplies the parent.
        // The branch timer gates a new search. Once the missing prefix
        // arrives, the final block on this linked page can proceed at once.
        if (m_download.front() == m_target || !ParentCoolingDown(m_download.front(), now)) {
            m_request = Request{Kind::GETBLOCK, m_download.front(), now, {}};
            return Send(Kind::GETBLOCK, m_request->id);
        }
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
