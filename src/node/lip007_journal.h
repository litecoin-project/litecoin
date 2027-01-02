// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_LIP007_JOURNAL_H
#define BITCOIN_NODE_LIP007_JOURNAL_H

#include <consensus/lip007_chain.h>
#include <fs.h>

#include <set>

class CBlockIndex;
class CDBWrapper;
class VersionBitsCache;
namespace Consensus { struct Params; }

namespace lip007 {

/** Private, registration-scoped storage. Entries are keyed by Litecoin block
 * hash so either side of a reorg can be replayed without reusing stale events.
 * Only verified committed balances are checkpointed, never a projection. */
class PegJournal
{
    CDBWrapper& m_db;
    const uint256 m_registration;
public:
    PegJournal(CDBWrapper& db, const uint256& registration) : m_db{db}, m_registration{registration} {}

    /** Return the first enforcing height only if this branch has reached it. */
    static std::optional<uint32_t> DeploymentHeight(const CBlockIndex& tip, const Consensus::Params& params, VersionBitsCache& cache);
    /** Fixed-height instances keep the original path. Isolate each private signalling schedule. */
    static fs::path Directory(const fs::path& base, const uint256& network, const uint256& registration, const uint256& schedule);

    /** Persist a contiguous extension before publishing it. Each record refers
     * to its parent. Dropping the suffix restores that parent's own history. */
    void Append(uint32_t deployment, const lip005::RegistrationState* activation, const PegBlock* previous,
                const std::map<uint32_t, PegBlock>& blocks);
    /** Older activations without a deployment height need independent confirmation
     * by Litecoin state or its undo before they can be reused. */
    std::optional<lip005::RegistrationState> Activation(const LitecoinSnapshot& tip, uint32_t deployment,
                                                       const std::optional<uint256>& confirmed = {});
    std::optional<PegBlock> Load(uint32_t height, const uint256& hash, const uint256& parent,
                                 const PegBlock* previous) const;

    /** Return false only while a known checkpoint block still awaits replay. */
    bool VerifyCheckpoint(const Chain& chain, const LitecoinSnapshot& tip,
                          const std::set<uint256>& deferred = {}) const;
    void Checkpoint(const Branch& branch);
};

} // namespace lip007

#endif // BITCOIN_NODE_LIP007_JOURNAL_H
