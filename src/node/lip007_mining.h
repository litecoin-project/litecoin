// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_LIP007_MINING_H
#define BITCOIN_NODE_LIP007_MINING_H

#include <consensus/lip007_chain.h>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <vector>

namespace lip007 {

enum class QueueStatus { QUEUED, DUPLICATE, CONFLICT, INVALID, UNAVAILABLE };

struct QueueEntry {
    Transaction tx;
    Bytes bytes;
};

struct TransactionResult {
    QueueStatus status;
    std::optional<uint256> txid;
    std::optional<uint256> request;
};

enum class RequestPhase { UNKNOWN, QUEUED, UNBUNDLED, PENDING, AUTHORIZED, PAID, RELEASED };

struct RequestInfo {
    RequestPhase phase{RequestPhase::UNKNOWN};
    std::optional<Reservation> reservation;
};

enum class Admission { BLOCKED, CONDITIONAL, OPEN };

struct OfferPage {
    Admission admission{Admission::BLOCKED};
    std::vector<uint256> items;
};

/** Simulate all choices against the LIP005 state at the observed tip.
 * Each returned ID names a reservation in Selected()->accounts. */
std::optional<OfferPage> Offers(const Chain& chain, const lip005::State& active,
                                std::optional<uint256> after, size_t limit);

struct Job {
    uint256 id;
    Header header;
    Bytes body; //!< Canonical count, lengths and complete signed transactions
};

struct WorkResult {
    SubmitStatus status;
    std::optional<uint256> child;
};

/** One instance per chain. The owner serializes access under the chain's lock
 * and checks RPC scope and any requested tips before calling these methods. */
class Mining
{
    struct StoredJob {
        Job job;
        uint64_t generation;
    };

    std::optional<uint256> m_registration;
    uint256 m_network;
    std::optional<uint64_t> m_generation;
    uint64_t m_inventory{0};
    std::map<uint256, QueueEntry> m_queue; //!< First valid entry per owner
    std::map<uint256, uint256> m_transactions; //!< txid -> owner
    std::map<uint256, uint256> m_requests; //!< request ID -> owner
    std::deque<StoredJob> m_jobs;
    size_t m_job_bytes{0};

    void Index(const QueueEntry& entry);

public:
    /** A Litecoin tip transition invalidates the exact height signed by each queued Vault-out. */
    void DropHeightBoundRequests();
    /** Call after refreshing the chain, before exposing queue or job state. */
    void Refresh(const Chain& chain, const LitecoinSnapshot& snapshot);
    /** Local inventory changes on admission and revalidation for peer relay. */
    uint64_t Revision() const { return m_inventory; }
    const std::map<uint256, uint256>& Inventory() const { return m_transactions; }
    const QueueEntry* Queued(const uint256& owner) const;
    const QueueEntry* FindTx(const uint256& txid) const;
    const QueueEntry* QueuedRequest(const uint256& request) const;
    RequestInfo LookupRequest(const Balances& view, const uint256& request) const;
    [[nodiscard]] TransactionResult SubmitTransaction(const Chain& chain, const LitecoinSnapshot& snapshot,
                                                       Span<const unsigned char> bytes);
    [[nodiscard]] std::optional<Job> Issue(const Chain& chain, const LitecoinSnapshot& snapshot,
                                          uint8_t mode, const uint256& miner, uint64_t now);
    [[nodiscard]] WorkResult SubmitWork(Chain& chain, const LitecoinSnapshot& snapshot, const uint256& job,
                                       Span<const unsigned char> solution, uint64_t now);
};

} // namespace lip007

#endif // BITCOIN_NODE_LIP007_MINING_H
