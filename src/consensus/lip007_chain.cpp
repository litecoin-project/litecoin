// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip007_chain.h>

#include <crypto/common.h>
#include <hash.h>
#include <streams.h>

#include <algorithm>
#include <string_view>
#include <utility>

namespace lip007 {
namespace {

bool Available(const LitecoinSnapshot& snapshot)
{
    return snapshot.active && snapshot.active(snapshot.height, snapshot.hash);
}

bool Active(const ChainTip& tip, const LitecoinSnapshot& snapshot)
{
    return tip.reference_height <= snapshot.height && snapshot.active(tip.reference_height, tip.reference);
}

} // namespace

Chain::Chain(const uint256& network, const Profile& profile, AccountState genesis)
    : m_profile{profile}, m_network{network}, m_genesis{genesis.id}
{
    ChainTip tip;
    tip.id = m_genesis;
    tip.reference_height = genesis.reference_height;
    tip.reference = genesis.reference;
    m_order.insert(tip);
    m_branches.emplace(m_genesis, Branch{tip, std::move(genesis), {}, {}});
}

std::optional<Chain> Chain::Regtest(const uint256& network, const uint256& registration,
                                    const lip005::State& activation)
{
    Profile profile;
    auto genesis = RegtestGenesis(network, registration, activation, profile);
    if (!genesis) return std::nullopt;
    return Chain{network, profile, std::move(*genesis)};
}

const Branch* Chain::Lookup(const uint256& id) const
{
    const auto it = m_branches.find(id);
    return it == m_branches.end() ? nullptr : &it->second;
}

const Branch* Chain::Selected() const
{
    return m_selected ? Lookup(*m_selected) : nullptr;
}

const Balances* Chain::Projected() const
{
    return m_projected ? &*m_projected : nullptr;
}

ViewStatus Chain::CheckTips(const uint256& litecoin, const uint256& sidechain) const
{
    if (!m_selected || !m_projected) return ViewStatus::UNAVAILABLE;
    return *m_selected == sidechain && m_projected->reference == litecoin ? ViewStatus::VALID : ViewStatus::STALE;
}

void Chain::Publish(std::optional<uint256> id, std::optional<Balances> projection)
{
    if (id != m_selected || (projection && m_projected && projection->reference != m_projected->reference)) {
        ++m_generation;
    }
    m_selected = id;
    m_projected = std::move(projection);
}

ViewStatus Chain::Refresh(const LitecoinSnapshot& snapshot)
{
    if (Available(snapshot) && Active(m_branches.at(m_genesis).tip, snapshot)) {
        // Every branch already validated all intermediate Litecoin links at
        // acceptance. Its last reference commits to that complete ancestry.
        // A displaced descendant does not disqualify its surviving parent.
        for (const auto& tip : m_order) {
            if (!Active(tip, snapshot)) continue;
            Balances projection;
            const auto& branch = m_branches.at(tip.id);
            const auto result = ProjectAccounts(branch.accounts, snapshot.height, snapshot.hash,
                                                snapshot.history, projection);
            if (result == AccountStatus::INCONSISTENT) break;
            if (result != AccountStatus::VALID) continue;
            Publish(tip.id, std::move(projection));
            return ViewStatus::VALID;
        }
    }
    Publish(std::nullopt, std::nullopt);
    return ViewStatus::UNAVAILABLE;
}

SubmitStatus Chain::ReplayBlock(Span<const unsigned char> bytes, const LitecoinSnapshot& snapshot, uint64_t now)
{
    if (!Available(snapshot)) return SubmitStatus::UNAVAILABLE;
    const auto block = DecodeBlock(bytes);
    if (!block || block->header.registration != m_profile.registration) return SubmitStatus::INVALID;
    const auto& header = block->header;
    if (header.height == 1 && header.previous != m_genesis) return SubmitStatus::INVALID;
    const auto* parent = Lookup(header.previous);
    if (!parent || !Active(m_branches.at(m_genesis).tip, snapshot) || !Active(parent->tip, snapshot) ||
        header.reference_height > snapshot.height) return SubmitStatus::DEFERRED;

    ChainTip tip;
    const auto proof = CheckWork(*block, m_profile, parent->tip, snapshot.active, now, tip);
    if (proof == ProofStatus::DEFERRED) return SubmitStatus::DEFERRED;
    if (proof != ProofStatus::VALID) return SubmitStatus::INVALID;

    // Even when the parent's projection cannot account for a later Litecoin
    // payment, its committed state can still validate the missing request.
    AccountState accounts;
    const auto result = ConnectAccounts(parent->accounts, *block, snapshot.history, accounts);
    if (result == AccountStatus::INVALID) return SubmitStatus::INVALID;
    if (result == AccountStatus::INCONSISTENT) return SubmitStatus::UNAVAILABLE;
    if (result != AccountStatus::VALID) return SubmitStatus::DEFERRED;
    if (Lookup(tip.id)) return SubmitStatus::DUPLICATE;
    m_branches.emplace(tip.id, Branch{tip, std::move(accounts), Bytes(bytes.begin(), bytes.end()), header.previous});
    m_order.insert(tip);
    m_accepted.push_back(tip.id);
    return SubmitStatus::ACCEPTED;
}

bool Chain::HasDeferred(const uint256& id) const
{
    return std::any_of(m_deferred.begin(), m_deferred.end(), [&](const auto& block) { return block.id == id; });
}

std::set<uint256> Chain::MissingParents() const
{
    std::set<uint256> parents;
    for (const auto& block : m_deferred) {
        // Remember only retains fully framed blocks. Read just the header.
        Header header;
        SpanReader{SER_NETWORK, 0, block.bytes} >> header;
        if (!Lookup(header.previous)) parents.insert(header.previous);
    }
    // If several generations arrived out of order, request the first gap.
    for (const auto& block : m_deferred) parents.erase(block.id);
    return parents;
}

void Chain::Remember(Span<const unsigned char> bytes)
{
    // Local retry policy only. A peer may resubmit any evicted candidate.
    // Compare complete submissions so alternative proofs remain independent.
    constexpr size_t MAX_DEFERRED_BYTES{8 * MAX_BLOCK_BYTES};
    constexpr size_t MAX_DEFERRED_BLOCKS{128};
    const auto id = Hash(std::string_view{"LIP7/id"}, bytes.first(HEADER_SIZE));
    for (const auto& item : m_deferred) {
        if (item.id == id && Span<const unsigned char>{item.bytes} == bytes) return;
    }
    while (m_deferred_size + bytes.size() > MAX_DEFERRED_BYTES || m_deferred.size() >= MAX_DEFERRED_BLOCKS) {
        m_deferred_size -= m_deferred.front().bytes.size();
        m_deferred.pop_front();
    }
    m_deferred.push_back({id, Bytes{bytes.begin(), bytes.end()}});
    m_deferred_size += bytes.size();
}

SubmitStatus Chain::Submit(Span<const unsigned char> bytes, const LitecoinSnapshot& snapshot, uint64_t now)
{
    const auto status = ReplayBlock(bytes, snapshot, now);
    if (status == SubmitStatus::DEFERRED) {
        Remember(bytes);
    } else if (status == SubmitStatus::UNAVAILABLE) {
        Publish(std::nullopt, std::nullopt);
        return status;
    } else {
        const auto match = std::find_if(m_deferred.begin(), m_deferred.end(), [&](const DeferredBlock& entry) {
            return Span<const unsigned char>{entry.bytes} == bytes;
        });
        if (match != m_deferred.end()) {
            m_deferred_size -= match->bytes.size();
            m_deferred.erase(match);
        }
    }
    Refresh(snapshot);
    return status;
}

size_t Chain::RetryDeferred(const LitecoinSnapshot& snapshot, uint64_t now)
{
    size_t accepted{0};
    // Parent first, even if a child arrived before its ancestors.
    std::stable_sort(m_deferred.begin(), m_deferred.end(), [](const DeferredBlock& a, const DeferredBlock& b) {
        // Only framed blocks reach this queue. Height follows version, mode and registration.
        constexpr size_t HEIGHT_OFFSET{2 + 1 + 32};
        return ReadLE32(a.bytes.data() + HEIGHT_OFFSET) < ReadLE32(b.bytes.data() + HEIGHT_OFFSET);
    });
    for (auto it = m_deferred.begin(); it != m_deferred.end();) {
        const auto status = ReplayBlock(it->bytes, snapshot, now);
        if (status == SubmitStatus::UNAVAILABLE) {
            Publish(std::nullopt, std::nullopt);
            return accepted;
        }
        if (status == SubmitStatus::DEFERRED) {
            ++it;
            continue;
        }
        if (status == SubmitStatus::ACCEPTED) ++accepted;
        m_deferred_size -= it->bytes.size();
        it = m_deferred.erase(it);
    }
    Refresh(snapshot);
    return accepted;
}

} // namespace lip007
