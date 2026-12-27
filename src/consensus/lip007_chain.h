// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_LIP007_CHAIN_H
#define BITCOIN_CONSENSUS_LIP007_CHAIN_H

#include <consensus/lip007_accounts.h>

#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <vector>

namespace lip007 {

/** All callbacks must read a single fully validated Litecoin view. An empty
 * active callback denotes an unavailable snapshot. Never retain the callbacks. */
struct LitecoinSnapshot {
    uint32_t height{0};
    uint256 hash;
    ActiveReference active;
    PegReader history;
};

struct Branch {
    ChainTip tip;
    AccountState accounts; //!< At the block's committed reference only
    Bytes bytes; //!< First accepted complete proof and body, empty at genesis
    uint256 parent;
};

enum class SubmitStatus { ACCEPTED, DUPLICATE, DEFERRED, INVALID, UNAVAILABLE, STALE };
enum class ViewStatus { VALID, STALE, UNAVAILABLE };

/** One v3 registration. The owner serializes access and calls Refresh on
 * each new Litecoin view, including loss of availability and same-height
 * replacements. Old valid branches remain available for reorganization. */
class Chain
{
    struct Prefer {
        bool operator()(const ChainTip& a, const ChainTip& b) const { return BetterTip(a, b); }
    };

    Profile m_profile;
    uint256 m_network;
    uint256 m_genesis;
    std::map<uint256, Branch> m_branches;
    std::set<ChainTip, Prefer> m_order;
    std::vector<uint256> m_accepted;
    std::optional<uint256> m_selected;
    std::optional<Balances> m_projected;
    uint64_t m_generation{0};
    struct DeferredBlock {
        uint256 id;
        Bytes bytes;
    };
    std::deque<DeferredBlock> m_deferred;
    size_t m_deferred_size{0};

    Chain(const uint256& network, const Profile& profile, AccountState genesis);
    void Publish(std::optional<uint256> id, std::optional<Balances> projection);
    void Remember(Span<const unsigned char> bytes);

public:
    static std::optional<Chain> Regtest(const uint256& network, const uint256& registration,
                                        const lip005::State& activation);
    const Profile& GetProfile() const { return m_profile; }
    const uint256& Network() const { return m_network; }
    const uint256& Genesis() const { return m_genesis; }
    /** Changes when either published tip changes, even if an old pair returns. */
    uint64_t Generation() const { return m_generation; }
    /** All fully validated blocks in acceptance order, excluding genesis. */
    const std::vector<uint256>& Accepted() const { return m_accepted; }
    const Branch* Lookup(const uint256& id) const;
    const Branch* Selected() const;
    const Balances* Projected() const;
    ViewStatus CheckTips(const uint256& litecoin, const uint256& sidechain) const;

    /** Reconcile active references, then select by eligible work and wire ID.
     * An unavailable result clears the previously published view. */
    ViewStatus Refresh(const LitecoinSnapshot& snapshot);
    /** During private journal recovery, validate each entry without publishing
     * or putting it into the bounded peer retry queue. The journal owner retains
     * deferred entries and must Refresh before exposing the restored chain. */
    [[nodiscard]] SubmitStatus ReplayBlock(Span<const unsigned char> bytes,
                                           const LitecoinSnapshot& snapshot, uint64_t now);
    /** Recheck full submissions, including previously accepted block IDs.
     * Acceptance and publication are independent. */
    [[nodiscard]] SubmitStatus Submit(Span<const unsigned char> bytes,
                                     const LitecoinSnapshot& snapshot, uint64_t now);
    /** Retry bounded deferred submissions after fetching parents, a clock
     * advance or a history change. Returns the number of newly valid blocks. */
    size_t RetryDeferred(const LitecoinSnapshot& snapshot, uint64_t now);
    size_t DeferredCount() const { return m_deferred.size(); }
    /** A peer may wait for a retry only while a candidate is actually retained. */
    bool HasDeferred(const uint256& id) const;
    /** Parents absent from both validated history and the bounded retry queue. */
    std::set<uint256> MissingParents() const;
};

} // namespace lip007

#endif // BITCOIN_CONSENSUS_LIP007_CHAIN_H
