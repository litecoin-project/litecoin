#include <mweb/mweb_node.h>

#include <chain.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <mw/consensus/Amount.h>
#include <mw/consensus/ExitOnlyValidator.h>
#include <mw/node/BlockValidator.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <undo.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <validation.h>

using namespace MWEB;

bool Node::IsExitOnly(const CBlockIndex* prev, const ChainstateManager& chainman)
{
    return DeploymentActiveAfter(prev, chainman, Consensus::DEPLOYMENT_MWEB_EXIT)
        && DeploymentActiveAfter(prev, chainman, Consensus::DEPLOYMENT_MWEB);
}

bool Node::CheckExitStructure(const CTransaction& tx, CAmount available)
{
    return tx.IsMWEBOnly() && !tx.mweb_tx.m_transaction->GetInputs().empty()
        && mw::ExitOnlyValidator::CheckStructure(tx.mweb_tx.m_transaction->GetBody(), available);
}

// Converts an EConsensusError into a lowercase reject-reason suffix,
// e.g. UTXO_MISSING -> "utxo-missing".
static std::string ConsensusErrorRejectSuffix(const EConsensusError type)
{
    std::string str = ConsensusErrorString(type);
    for (char& c : str) {
        c = (c == '_') ? '-' : ToLower(c);
    }
    return str;
}

bool Node::ContextualCheckBlock(const CBlock& block, const Consensus::Params& consensus_params, const ChainstateManager& chainman, const CBlockIndex* pindexPrev, BlockValidationState& state)
{
    // HasMWEBTx() is true only when mweb txs being shared outside of a block (for use by mempools).
    // Blocks themselves do not store mweb txs like normal txs.
    // They are instead stored and processed separately in the mweb block.
    // So at this point, no txs should contain MWEB data.
    for (const CTransactionRef& pTx : block.vtx) {
        if (pTx->HasMWEBTx()) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "unexpected-mweb-data", "Block contains transactions with MWEB data attached");
        }
    }

    // If MWEB is enabled, we must have an mweb_block. If it's not enabled, we must not have an MWEB block.
    if (!DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_MWEB)) {
        // No MWEB data is allowed in blocks that don't commit to MWEB data, as this would otherwise leave room for spam
        if (!block.mweb_block.IsNull()) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "unexpected-mweb-data", "MWEB not activated, but extension block found");
        }

        // The HogEx marker is not committed by the canonical merkle root, so before activation it is mutated data, just like an extension block.
        for (const CTransactionRef& pTx : block.vtx) {
            if (pTx->IsHogEx()) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "unexpected-mweb-data", "MWEB not activated, but HogEx marker found");
            }
        }

        return true;
    } else if (block.mweb_block.IsNull()) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "mweb-missing", "MWEB activated but extension block not found");
    }

    // Last transaction must be marked as HogEx.
    // Note: We don't commit to the HogEx indicator, so if indicator not set, just mark the block as mutated.
    const CTransactionRef& pHogEx = block.vtx.back();
    if (!pHogEx->IsHogEx()) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "hogex-missing", "hogex missing");
    }

    // Only the last transaction in the block should be marked as the HogEx.
    for (size_t i = 0; i < block.vtx.size() - 1; i++) {
        if (block.vtx[i]->IsHogEx()) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-hogex-position", "hogex in wrong position");
        }
    }

    // Validate each transaction in the block.
    for (const auto& tx : block.vtx) {
        // Verify that there are no pegin outputs in the coinbase or HogEx transactions.
        if (tx->IsCoinBase() || tx->IsHogEx()) {
            for (const CTxOut& out : tx->vout) {
                if (out.scriptPubKey.IsMWEBPegin()) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-tx-unexpected-pegin", "Pegin found in coinbase or HogEx");
                }
            }
        }
    }

    // UnserializeTransaction ensures that vout is never empty when the HogEx indicator is set.
    assert(!pHogEx->vout.empty());

    // Verify that the first HogEx output contains the HogAddr.
    mw::Hash mweb_hash;
    if (!pHogEx->vout.front().scriptPubKey.IsMWEBHogAddr(&mweb_hash)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-hogex", "HogEx missing or invalid");
    }

    // Verify that the MWEB header hash matches.
    if (mweb_hash != block.mweb_block.m_block->GetHash()) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "mweb-hash-mismatch", "MWEB header hash doesn't match hogex hash");
    }

    // Verify that the MWEB block's height is correct.
    if (block.mweb_block.GetHeight() != (pindexPrev->nHeight + 1)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "mweb-height-mismatch", "Invalid MWEB block height");
    }

    // Authenticate kernel data against the HogEx-committed header before
    // using body fields to decide the validity of the canonical block hash.
    if (!block.mweb_block.m_block->HasValidKernelMMR()) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-blk-mweb", "MWEB kernel root doesn't match body");
    }

    // Verify that pegout features are canonical once the pegout rule is active.
    if (pindexPrev->nHeight + 1 >= consensus_params.mweb_pegout_feature_activation_height) {
        for (const mw::Kernel& kernel : block.mweb_block.m_block->GetKernels()) {
            if (!kernel.HasCanonicalPegOutFeature()) {
                // Empty feature fields can have alternate wire encodings that
                // reserialize to the same kernel MMR leaf. Do not permanently
                // invalidate the canonical block hash based on those fields.
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-mweb-empty-pegout", "Pegout feature set without pegouts");
            }
        }
    }

    // Verify that extra data features are canonical once the extra data rule is active.
    if (pindexPrev->nHeight + 1 >= consensus_params.mweb_extradata_feature_activation_height) {
        for (const mw::Kernel& kernel : block.mweb_block.m_block->GetKernels()) {
            if (!kernel.HasCanonicalExtraDataFeature()) {
                // As above, reject this body without poisoning a valid same-hash body.
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-mweb-empty-extradata", "Extra data feature set without extra data");
            }
        }
    }

    const bool exit_only = IsExitOnly(pindexPrev, chainman);
    if (exit_only && !mw::ExitOnlyValidator::CheckKernels(block.mweb_block.m_block->GetTxBody())) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-mweb-exit-kernel");
    }

    // The output MMR size is part of the MWEB header, which the block hash
    // commits to through the HogEx. An exit-only block cannot add outputs, so
    // a header whose size differs from the parent's makes the block invalid
    // whatever body comes with it. The parent's header is only known once the
    // parent has been connected; otherwise the check runs again at connection.
    if (exit_only && pindexPrev->mweb_header &&
        block.mweb_block.GetMWEBHeader()->GetNumTXOs() != pindexPrev->mweb_header->GetNumTXOs()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-mweb-exit-outputs");
    }

    // For the very first HogEx transaction, all inputs are pegins, so start at index of 0.
    // For all other HogEx transaction, the first input is not a pegin, so start looking for pegins at index 1.
    const bool is_first_hogex = !DeploymentActiveAt(*pindexPrev, chainman, Consensus::DEPLOYMENT_MWEB);
    size_t next_pegin_idx = is_first_hogex ? 0 : 1;

    // Loop through the block's txs looking for all outputs with pegin scriptPubKeys (skip Coinbase & HogEx which don't support pegins).
    // While looping though, we perform 2 tasks:
    //
    // 1. Calculate the total value of the HogEx inputs (hogex_input_amount).
    // This is the previous HogEx's first output amount (pIndexPrev->mweb_amount) plus the sum of all pegin output amounts.
    //
    // 2. Verify the HogEx inputs (ignoring the input that spends previous HogEx output) exactly match the pegin outputs.
    for (size_t nTx = 1; nTx < block.vtx.size() - 1; nTx++) {
        const CTransactionRef& pTx = block.vtx[nTx];
        for (size_t nOut = 0; nOut < pTx->vout.size(); nOut++) {
            const CTxOut& output = pTx->vout[nOut];
            if (output.scriptPubKey.IsMWEBPegin()) {
                if (exit_only) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-mweb-exit-pegin");
                }
                if (pHogEx->vin.size() <= next_pegin_idx) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "pegins-missing", "Pegins missing from HogEx");
                }

                const COutPoint& hogex_input = pHogEx->vin[next_pegin_idx++].prevout;
                if (hogex_input.n != nOut || hogex_input.hash != pTx->GetHash()) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "pegin-mismatch", "HogEx pegins do not match block's pegins");
                }
            }
        }
    }

    // 'next_pegin_idx' should equal the size of pHogEx->vin, meaning all HogEx inputs match the pegin outputs.
    // If it's not equal, that means we have more HogEx inputs than pegin outputs.
    if (next_pegin_idx != pHogEx->vin.size()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "extra-hogex-input", "HogEx contains unexpected input(s)");
    }

    // Verify that the mw::Block's structure is valid, and the pegins and
    // pegouts all match. The body's signatures and range proofs are verified
    // in ConnectBlock, once ApplyBlock has tied the body to the committed
    // MWEB header and the UTXO set: the block hash does not commit to the
    // input and output bytes, so before that binding an invented body could
    // buy the expensive verification for free, repeatedly, per connection.
    if (!MWEB::Node::ValidateMWEBBlock(block)) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-blk-mweb", "BlockValidator::ValidateBlockStructure failed");
    }

    if (exit_only && !mw::ExitOnlyValidator::CheckStructure(block.mweb_block.m_block->GetTxBody())) {
        return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-mweb-exit-body");
    }

    return true;
}

bool Node::ValidateMWEBBlock(const CBlock& block)
{
    const CTransactionRef& pHogEx = block.vtx.back();

    // Find all pegin scriptPubKeys in the block.
    // We don't support pegins in the coinbase tx or the HogEx tx, so skip those.
    std::vector<PegInCoin> block_pegins;
    for (size_t i = 1; i < block.vtx.size() - 1; i++) {
        for (const CTxOut& out : block.vtx[i]->vout) {
            mw::Hash kernel_id;
            if (out.scriptPubKey.IsMWEBPegin(&kernel_id)) {
                block_pegins.push_back(PegInCoin{out.nValue, std::move(kernel_id)});
            }
        }
    }

    // Find all pegout outputs in the HogEx transaction.
    // The first output is not a pegout. It contains the MWEB balance and header hash.
    // The remaining outputs are all pegouts.
    std::vector<PegOutCoin> hogex_pegouts;
    for (size_t i = 1; i < pHogEx->vout.size(); i++) {
        const CTxOut& out = pHogEx->vout[i];
        const CScript& pubkey = out.scriptPubKey;
        hogex_pegouts.push_back(PegOutCoin(out.nValue, {pubkey.begin(), pubkey.end()}));
    }

    // Call into the libmw context-free block validator to validate the TxBody's
    // structure, and verify that the pegins and pegouts all match.
    return BlockValidator::ValidateBlockStructure(block.mweb_block.m_block, block_pegins, hogex_pegouts);
}

bool Node::ConnectBlock(const CBlock& block, const Consensus::Params& consensus_params, const ChainstateManager& chainman, const CBlockIndex* pindexPrev, CBlockUndo& blockundo, mw::CoinsViewCache& mweb_view, BlockValidationState& state)
{
    // Revalidate the body actually being applied, including after disk reload.
    if (!ContextualCheckBlock(block, consensus_params, chainman, pindexPrev, state)) {
        return false;
    }

    if (!block.mweb_block.IsNull()) {
        const CTransactionRef& pHogEx = block.vtx.back();

        // Verify that the first input of the HogEx tx spends the first output of the previous block's HogEx tx.
        // There is one important exception case we must handle, though.
        // The very first HogEx tx won't have a previous one to spend.
        // For that special case, this check will be skipped, and its first input will be treated as a pegin.
        const bool is_first_hogex = !DeploymentActiveAt(*pindexPrev, chainman, Consensus::DEPLOYMENT_MWEB);
        if (!is_first_hogex) {
            const COutPoint& prev_hogex_out = pHogEx->vin.front().prevout;
            if (prev_hogex_out.n != 0 || pindexPrev->hogex_hash != prev_hogex_out.hash) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "invalid-hogex-input", "First input of HogEx does not point to previous HogEx");
            }
        }

        // Loop through the block's txs looking for all outputs with pegin scriptPubKeys (skip Coinbase & HogEx which don't support pegins).
        // While looping though, we perform 2 tasks:
        //
        // 1. Calculate the total value of the HogEx inputs (hogex_input_amount).
        // This is the previous HogEx's first output amount (pIndexPrev->mweb_amount) plus the sum of all pegin output amounts.
        //
        // 2. Verify the HogEx inputs (ignoring the input that spends previous HogEx output) exactly match the pegin outputs.
        CAmount hogex_input_amount = pindexPrev->mweb_amount;
        for (size_t nTx = 1; nTx < block.vtx.size() - 1; nTx++) {
            const CTransactionRef& pTx = block.vtx[nTx];
            for (const CTxOut& output : pTx->vout) {
                if (output.scriptPubKey.IsMWEBPegin()) {
                    hogex_input_amount += output.nValue;
                    if (!MoneyRange(hogex_input_amount)) {
                        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "accumulated-pegin-outofrange", "Accumulated pegin amount for the block is out of range");
                    }
                }
            }
        }

        const auto mweb_fee = block.mweb_block.GetTotalFee();
        const auto supply_change = block.mweb_block.GetSupplyChange();
        if (!mweb_fee || !supply_change) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-mweb-amount", "Invalid MWEB amount accounting");
        }

        // For the HogEx transaction, the fee must be equal to the total fee of the extension block.
        CAmount hogex_fee = hogex_input_amount - pHogEx->GetValueOut();
        if (!MoneyRange(hogex_fee) || hogex_fee != *mweb_fee) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-mweb-fee-mismatch", "HogEx fee does not match MWEB fee.");
        }

        // Verify that the value of the first HogEx output matches the expected new value of the MWEB.
        // This is calculated simply as: 'mweb_amount = previous_amount + supply_change'
        // where 'supply_change = (pegins - pegouts) - fees'
        const auto mweb_amount = AmountUtil::TrySafeAdd(pindexPrev->mweb_amount, *supply_change);
        if (!mweb_amount) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-mweb-amount", "Invalid MWEB supply change");
        }

        if (!MoneyRange(*mweb_amount) || *mweb_amount != pHogEx->vout.front().nValue) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "mweb-amount-mismatch", "HogEx amount does not match expected MWEB amount");
        }

        const bool exit_only = IsExitOnly(pindexPrev, chainman);
        const bool allow_historical_metadata_mismatch =
            !exit_only && !consensus_params.mweb_input_metadata_grandfather_blockhash.IsNull()
            && block.GetHash() == consensus_params.mweb_input_metadata_grandfather_blockhash;

        // ApplyBlock ties the body to the MWEB header committed by the block
        // hash (output and leafset roots) and to the UTXO set, so it runs
        // before the body's signatures and range proofs are verified: a body
        // that does not match the committed header is rejected without any
        // expensive cryptography.
        try {
            blockundo.mwundo = mweb_view.ApplyBlock(block.mweb_block.m_block, allow_historical_metadata_mismatch);
        } catch (const ValidationException& e) {
            // The canonical block hash commits to the MWEB header, but not the
            // full body. A different body can therefore cause any stateful
            // ApplyBlock failure without changing the proof-of-work hash.
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, strprintf("mweb-connect-failed-%s", ConsensusErrorRejectSuffix(e.GetType())), strprintf("MWEB::Node::ConnectBlock(): Failed to connect MWEB block: %s", e.what()));
        } catch (const std::exception& e) {
            // Not a consensus rejection: an unexpected (system) error prevented the
            // block from being applied. Treat the block as mutated so it is neither
            // marked permanently invalid nor blamed on a peer.
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "mweb-connect-failed", strprintf("MWEB::Node::ConnectBlock(): Failed to connect MWEB block: %s", e.what()));
        }

        for (const auto& input : block.mweb_block.m_block->GetInputs()) {
            // Verify that none of the MWEB inputs are spending frozen MWEB outputs.
            for (const uint256& frozen_output_id : consensus_params.frozen_mweb_output_ids) {
                if (uint256(input.GetOutputID().vec()) == frozen_output_id) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "frozen-mweb-output-spent",
                        strprintf("MWEB::Node::ConnectBlock(): Frozen MWEB output spent: %s", input.GetOutputID().ToHex()));
                }
            }
        }

        // ApplyBlock has compared each input commitment with the spent coin.
        // Input extra data can vary without changing the block hash.
        if (exit_only && !mw::ExitOnlyValidator::CheckOpenings(block.mweb_block.m_block->GetTxBody())) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-mweb-exit-opening");
        }

        // The body now matches the committed MWEB header and the UTXO set, so
        // it is worth verifying its signatures and range proofs. The block
        // hash commits to the kernels (through the kernel root) but not to
        // these proofs, so a failure is mutated data, not an invalid hash.
        if (!BlockValidator::ValidateBlockCrypto(block.mweb_block.m_block)) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-blk-mweb", "BlockValidator::ValidateBlockCrypto failed");
        }
    }

    return true;
}

bool Node::CheckTransaction(const CTransaction& tx, TxValidationState& state)
{
    std::unordered_map<mw::Hash, CAmount> tx_pegins;
    for (const CTxOut& out : tx.vout) {
        mw::Hash kernel_id;
        if (out.scriptPubKey.IsMWEBPegin(&kernel_id)) {
            if (tx_pegins.find(kernel_id) != tx_pegins.end()) {
                return state.Invalid(TxValidationResult::TX_RECENT_CONSENSUS_CHANGE, "duplicate-tx-pegins");
            }

            tx_pegins.insert({std::move(kernel_id), out.nValue});
        }
    }

    auto pegin_coins = tx.mweb_tx.GetPegIns();
    if (pegin_coins.size() != tx_pegins.size()) {
        return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "pegin-count-mismatch");
    }

    for (const auto& pegin : pegin_coins) {
        auto iter = tx_pegins.find(pegin.GetKernelID());
        if (iter == tx_pegins.end() || pegin.GetAmount() != iter->second) {
            return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "pegin-mismatch");
        }
    }

    // Every pegout is copied into a HogEx output, and HogEx outputs with pegin
    // scripts are consensus-invalid (bad-tx-unexpected-pegin), so a pegout to a
    // pegin script can never be mined. Reject it here so it can't sit in the
    // mempool poisoning every block template that selects it.
    for (const PegOutCoin& pegout : tx.mweb_tx.GetPegOuts()) {
        if (pegout.GetScriptPubKey().IsMWEBPegin()) {
            return state.Invalid(TxValidationResult::TX_CONSENSUS, "mweb-pegout-pegin-script");
        }
    }

    return true;
}

bool Node::CheckTransactionMWEB(const CTransaction& tx, TxValidationState& state)
{
    // If the transaction has MWEB data, call the libmw transaction validation logic.
    // This verifies every MWEB signature and range proof, so callers should run it
    // only after the cheap checks - in particular after the inputs were found, so
    // that an orphan transaction cannot be made to repeat this work every time one
    // of its parents arrives.
    if (tx.HasMWEBTx()) {
        if (const auto tx_error = tx.mweb_tx.m_transaction->Validate()) {
            return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, strprintf("bad-mweb-txn-%s", ConsensusErrorRejectSuffix(*tx_error)));
        }
    }

    return true;
}
