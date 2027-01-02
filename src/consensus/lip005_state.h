// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_LIP005_STATE_H
#define BITCOIN_CONSENSUS_LIP005_STATE_H

#include <consensus/lip005.h>
#include <primitives/transaction.h>
#include <serialize.h>

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <type_traits>
#include <utility>
#include <vector>

namespace lip005 {

// Use widened arithmetic even if the encoded reference is UINT32_MAX.
constexpr uint64_t LIFECYCLE_WINDOW{8064};
constexpr uint32_t LIFECYCLE_THRESHOLD{4033};
constexpr uint64_t ADMISSION_WINDOW{8064};
constexpr uint64_t VOTING_WINDOW{46080};
constexpr uint32_t APPROVAL_SCORE{34560}; // 75% of the voting window, measured as a score.
constexpr uint64_t PAYOUT_WINDOW{8064};
constexpr size_t MAX_PENDING{8};

enum class Status : uint8_t { PROPOSED, ACTIVE, RETIRING };

/** A coinbase output is identified by its containing block, not its txid. */
struct Origin {
    uint256 block;
    uint32_t index{0};
    uint32_t height{0};

    SERIALIZE_METHODS(Origin, obj) { READWRITE(obj.block, obj.index, obj.height); }
};

struct LifecycleVote {
    uint256 id;
    Origin origin;
    uint32_t approvals{0};

    SERIALIZE_METHODS(LifecycleVote, obj) { READWRITE(obj.id, obj.origin, obj.approvals); }
};

// Only the chainstate database stores detached bundle payloads.
class PayloadStream;

struct BundleState {
    uint256 id;
    Origin origin;
    std::shared_ptr<const Bundle> payload;
    uint32_t score{0};
    uint32_t approved_height{0};

    SERIALIZE_METHODS(BundleState, obj)
    {
        CScript script;
        SER_WRITE(obj, script = EncodeScript(*obj.payload));
        if constexpr (std::is_same_v<Stream, PayloadStream>) {
            SER_WRITE(obj, script = s.Reference(obj.id, script));
        }
        READWRITE(obj.id, obj.origin, script, obj.score, obj.approved_height);
        if constexpr (std::is_same_v<Stream, PayloadStream>) {
            SER_READ(obj, script = s.Resolve(obj.id, script));
        }
        SER_READ(obj, obj.LoadPayload(script));
    }

private:
    void LoadPayload(const CScript& script);
};

struct RegistrationState {
    Register proposal;
    Origin origin;
    Status status{Status::PROPOSED};
    std::optional<LifecycleVote> vote;
    uint256 activation;
    uint32_t activation_height{0};
    CAmount escrow{0};
    COutPoint outpoint;
    std::vector<BundleState> pending; //!< In admission order.
    std::optional<BundleState> authorized;
    std::map<uint64_t, std::set<uint256>> closed; //!< Last admissible height -> closed request IDs.

    SERIALIZE_METHODS(RegistrationState, obj)
    {
        CScript script;
        uint8_t status_code{0};
        SER_WRITE(obj, script = EncodeScript(obj.proposal));
        SER_WRITE(obj, status_code = static_cast<uint8_t>(obj.status));
        READWRITE(script, obj.origin, status_code, obj.vote, obj.activation, obj.activation_height,
                  obj.escrow, obj.outpoint, obj.pending, obj.authorized, obj.closed);
        SER_READ(obj, obj.LoadProposal(script, status_code));
    }

private:
    void LoadProposal(const CScript& script, uint8_t status_code);
};

struct Undo;

/** Only occupied slots are present. A disposable copy shares immutable bundle payloads. */
struct State {
    std::map<uint256, RegistrationState> registrations;

    SERIALIZE_METHODS(State, obj)
    {
        READWRITE(obj.registrations);
        SER_READ(obj, obj.CheckRegistrations());
    }

private:
    void CheckRegistrations() const;
    friend bool ApplyUndo(State&, const Undo&);
};

/** Structural changes retain payloads only if the new view no longer has them. */
struct ContestUndo {
    std::vector<std::pair<uint256, uint32_t>> pending; //!< Previous IDs and scores, in admission order.
    std::vector<BundleState> removed;
    std::optional<BundleState> authorized;

    SERIALIZE_METHODS(ContestUndo, obj) { READWRITE(obj.pending, obj.removed, obj.authorized); }
};

struct RegistrationUndo {
    std::optional<std::pair<uint8_t, std::optional<LifecycleVote>>> lifecycle;
    std::optional<std::pair<CAmount, COutPoint>> treasury;
    std::optional<ContestUndo> contest;
    std::map<uint256, uint32_t> scores; //!< Score-only changes never copy entries.
    std::map<uint64_t, std::set<uint256>> closed; //!< Empty means the group did not exist.

    SERIALIZE_METHODS(RegistrationUndo, obj)
    {
        READWRITE(obj.lifecycle, obj.treasury, obj.contest, obj.scores, obj.closed);
    }
};

struct Undo {
    std::set<uint256> created;
    std::map<uint256, RegistrationState> removed;
    std::map<uint256, RegistrationUndo> changed;

    SERIALIZE_METHODS(Undo, obj) { READWRITE(obj.created, obj.removed, obj.changed); }
};

/** Store differences for one forward block. The enclosing record binds the tips and checksum. */
Undo MakeUndo(const State& before, const State& after);
/** Apply to the corresponding child view. On inconsistent data leave state unchanged. */
[[nodiscard]] bool ApplyUndo(State& state, const Undo& undo);

bool CanPay(const BundleState& bundle, uint32_t height);

/**
 * Advance a disposable view once per enforcing block, including empty blocks.
 * The caller has already applied treasury transactions in order and recorded
 * each paying registration in paid, leaving its authorization in place here.
 * Optionally return the coinbase output indices that took effect, in order.
 */
void ApplyCoinbase(State& state, const uint256& network, const uint256& block, uint32_t height,
                   const std::vector<CTxOut>& outputs, const std::set<uint256>& paid = {},
                   std::vector<uint32_t>* applied = nullptr);

} // namespace lip005

#endif // BITCOIN_CONSENSUS_LIP005_STATE_H
