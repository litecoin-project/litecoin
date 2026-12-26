// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_LIP007_ACCOUNTS_H
#define BITCOIN_CONSENSUS_LIP007_ACCOUNTS_H

#include <consensus/lip005_state.h>
#include <consensus/lip007.h>

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <variant>
#include <vector>

class CBlock;
class CPubKey;

namespace lip007 {

constexpr uint64_t DEPOSIT_CONFIRMATIONS{24};
constexpr uint64_t REWARD_MATURITY{100};

struct Transfer {
    uint256 recipient;
    CAmount amount{0};
};

struct Transaction {
    uint256 id;
    uint256 owner;
    uint64_t sequence{0};
    CAmount fee{0};
    std::variant<Transfer, lip005::Request, lip005::Cancel> action;
};

/** v3 regtest profile. Caller must hold an ECCVerifyHandle. */
std::optional<uint256> OwnerProgram(const CPubKey& pubkey);
std::optional<Transaction> DecodeTransaction(Span<const unsigned char> tx, const uint256& registration);

enum class Phase { ACTIVE, RETIRING, RETIRED };

struct DepositCredit {
    COutPoint outpoint;
    uint256 recipient;
    CAmount amount{0};
};

struct Settlement {
    uint256 bundle;
};

using LiveBundles = std::map<uint256, std::shared_ptr<const lip005::Bundle>>;

/** One registration in one already validated Litecoin block. Operations are
 * in transaction order. Live bundles, authorization and phase are end-of-block. */
struct PegBlock {
    uint256 registration;
    uint32_t height{0};
    uint256 previous;
    uint256 hash;
    std::vector<std::variant<DepositCredit, Settlement>> operations;
    CAmount escrow{0};
    Phase phase{Phase::ACTIVE};
    LiveBundles live;
    std::optional<uint256> authorized;
};

std::optional<PegBlock> ExtractPegBlock(const uint256& registration, uint32_t height, const CBlock& block,
                                        const lip005::State& before, const lip005::State& after);

/** Read every intervening height from a single active Litecoin snapshot. */
using PegReader = std::function<std::optional<PegBlock>(const uint256&, uint32_t)>;

struct Account {
    CAmount spendable{0};
    uint64_t sequence{0};
    std::optional<uint64_t> last_nonce;
};

struct Reservation {
    lip005::Terms terms;
    bool cancelled{false};
    std::set<uint256> covering;
    uint256 block;
    uint256 txid;
};

struct ClosedRequest {
    Reservation request;
    bool paid{false};
};

struct Reward {
    uint64_t maturity{0};
    uint256 miner;
    CAmount amount{0};
};

/** A projection is a disposable balance view, never a sidechain parent. */
struct Balances {
    uint256 registration;
    uint32_t reference_height{0};
    uint256 reference;
    Phase phase{Phase::ACTIVE};
    CAmount escrow{0};
    std::map<uint256, Account> accounts;
    std::map<uint256, Reservation> reservations;
    std::map<uint256, ClosedRequest> closed; //!< Historical metadata, excluded from supply.
    std::map<uint256, Reward> immature;
    std::map<uint64_t, std::vector<DepositCredit>> pending;
    std::set<COutPoint> deposits;
    std::map<uint64_t, std::set<uint256>> deadlines;
    LiveBundles live;
    std::optional<uint256> authorized;

    bool Balanced() const;
    bool AuthorizationMatched() const;
};

/** Retain the committed parent as undo for the entire transition. */
struct AccountState : Balances {
    uint256 id;
    uint32_t height{0};
};

uint256 RegtestRulesDigest();
uint256 RegtestGenesisID();

/** Bind the v3 account rules and work parameters to a validated activation. */
std::optional<AccountState> RegtestGenesis(const uint256& network, const uint256& registration,
                                           const lip005::State& activation, Profile& profile);

enum class AccountStatus {
    VALID,
    INVALID,             //!< Intrinsic block or transaction failure.
    DEFERRED,            //!< Missing or displaced Litecoin history.
    UNMATCHED_PAYMENT,   //!< Reconsider on another branch.
    UNMATCHED_APPROVAL,  //!< Projection only. May clear on expiry.
    INCONSISTENT,        //!< Stop publication and recover the local state.
};

/** After CheckWork, validate the signed body at the block's own reference.
 * Only VALID writes child. Eligibility at the observed tip is checked separately. */
[[nodiscard]] AccountStatus ConnectAccounts(const AccountState& parent, const Block& block,
                                             const PegReader& history, AccountState& child);

/** Project to the active tip without unlocking funds in the committed parent.
 * Only VALID writes projected. Even a deferred parent can have an eligible child. */
[[nodiscard]] AccountStatus ProjectAccounts(const AccountState& parent, uint32_t height, const uint256& hash,
                                             const PegReader& history, Balances& projected);

} // namespace lip007

#endif // BITCOIN_CONSENSUS_LIP007_ACCOUNTS_H
