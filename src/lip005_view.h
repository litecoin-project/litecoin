// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LIP005_VIEW_H
#define BITCOIN_LIP005_VIEW_H

#include <consensus/lip005_state.h>
#include <consensus/params.h>
#include <hash.h>

namespace lip005 {

/** A peg view is usable only together with the fully validated coins at this tip. */
struct Snapshot {
    uint32_t version{1};
    uint256 network;
    int32_t activation{0};
    int32_t height{0};
    uint256 block;
    State state;

    // Fixed-height regtest keeps its original v1 encoding. A signalling
    // history is bound to the exact deployment, including the timeout mode.
    uint256 schedule{};

    static uint256 Schedule(const Consensus::Params& params)
    {
        const auto& dep = params.vDeployments[Consensus::DEPLOYMENT_LIP005];
        HashWriter writer;
        writer << dep.bit << dep.nStartTime << dep.nTimeout << dep.nStartHeight << dep.nTimeoutHeight
               << params.nMinerConfirmationWindow << params.nRuleChangeActivationThreshold;
        return writer.GetHash();
    }

    static Snapshot ForTip(const Consensus::Params& params, int height, const uint256& block, State state)
    {
        Snapshot result{1, params.hashGenesisBlock, params.LIP005TrackingHeight().value(), height, block, std::move(state)};
        if (!params.lip005_height) {
            result.version = 2;
            result.schedule = Schedule(params);
        }
        return result;
    }

    bool Supported() const { return version == 1 || version == 2; }

    bool Matches(const Consensus::Params& params, int expected_height, const uint256& expected_block) const
    {
        const auto tracking = params.LIP005TrackingHeight();
        return tracking && network == params.hashGenesisBlock &&
               (params.lip005_height ? version == 1 : version == 2 && schedule == Schedule(params)) &&
               activation == *tracking && height == expected_height && block == expected_block &&
               (height >= activation || state.registrations.empty());
    }

    SERIALIZE_METHODS(Snapshot, obj)
    {
        READWRITE(obj.version, obj.network, obj.activation, obj.height, obj.block, obj.state);
        if (obj.version == 2) READWRITE(obj.schedule);
    }
};

struct UndoRecord {
    uint256 parent;
    int32_t height{0};
    Undo undo;
    uint256 checksum;

    uint256 Checksum(const uint256& block) const
    {
        HashWriter writer;
        writer << block << parent << height << undo;
        return writer.GetHash();
    }

    SERIALIZE_METHODS(UndoRecord, obj)
    {
        READWRITE(obj.parent, obj.height, obj.undo, obj.checksum);
    }
};

/** Cache overlay, merged into the next view only when the matching UTXOs flush. */
struct Batch {
    std::shared_ptr<const Snapshot> tip;
    std::map<uint256, std::optional<UndoRecord>> undo;
    size_t undo_usage{0}; //!< Nested allocations, excluding the outer map nodes.
    bool dirty{false};

    void SetUndo(const uint256& block, std::optional<UndoRecord> record);
};

} // namespace lip005
#endif // BITCOIN_LIP005_VIEW_H
