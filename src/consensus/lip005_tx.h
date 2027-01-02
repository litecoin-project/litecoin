// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_LIP005_TX_H
#define BITCOIN_CONSENSUS_LIP005_TX_H

#include <consensus/lip005_state.h>

class CCoinsViewCache;

namespace lip005 {

/** Ordered, disposable changes for a single candidate block. Standard transaction
 * checks (including amounts, maturity and witnesses) still run independently. */
class BlockView
{
    std::map<COutPoint, uint256> m_treasuries;
    std::map<uint256, unsigned> m_deposits;
    std::set<uint256> m_paid;
    uint32_t m_height;
    State m_state;

    bool ApplyInternal(const CTransaction& tx, const CCoinsViewCache* inputs, std::optional<uint256>* operation, bool signing);
    friend bool CheckUnsignedDeposit(const State&, uint32_t, const CTransaction&, const CCoinsViewCache&);

public:
    BlockView(const State& parent, uint32_t height);
    /** A null input view is permitted only for replay of already validated blocks. */
    [[nodiscard]] bool Apply(const CTransaction& tx, const CCoinsViewCache* inputs,
                             std::optional<uint256>* operation = nullptr);
    State Finish(const uint256& network, const uint256& block, const std::vector<CTxOut>& coinbase,
                 std::vector<uint32_t>* applied = nullptr) &&;
};

/** Signing preflight only. Still requires contextual checks and full validation after signing. */
bool CheckUnsignedDeposit(const State& state, uint32_t height, const CTransaction& tx, const CCoinsViewCache& inputs);
bool CheckTreasuries(const State& state, const CCoinsViewCache& inputs);
std::optional<CMutableTransaction> CreatePayout(const uint256& id, const RegistrationState& reg, uint32_t height);

} // namespace lip005
#endif // BITCOIN_CONSENSUS_LIP005_TX_H
