// Copyright (c) 2015-2018 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CORE_MEMUSAGE_H
#define BITCOIN_CORE_MEMUSAGE_H

#include <primitives/transaction.h>
#include <primitives/block.h>
#include <memusage.h>

static inline size_t RecursiveDynamicUsage(const CScript& script) {
    return memusage::DynamicUsage(script);
}

static inline size_t RecursiveDynamicUsage(const COutPoint& out) {
    return 0;
}

static inline size_t RecursiveDynamicUsage(const CTxIn& in) {
    size_t mem = RecursiveDynamicUsage(in.scriptSig) + RecursiveDynamicUsage(in.prevout) + memusage::DynamicUsage(in.scriptWitness.stack);
    for (std::vector<std::vector<unsigned char> >::const_iterator it = in.scriptWitness.stack.begin(); it != in.scriptWitness.stack.end(); it++) {
         mem += memusage::DynamicUsage(*it);
    }
    return mem;
}

static inline size_t RecursiveDynamicUsage(const CTxOut& out) {
    return RecursiveDynamicUsage(out.scriptPubKey);
}

// libmw's fixed-size byte types (hashes, commitments, public keys, signatures)
// are vector-backed, so each one carries its own heap allocation.
static inline size_t MWEBFixedBytesUsage(size_t num_bytes) {
    return memusage::MallocUsage(num_bytes);
}

static inline size_t RecursiveDynamicUsage(const Input& input) {
    return MWEBFixedBytesUsage(32) /* output ID */
         + MWEBFixedBytesUsage(33) /* commitment */
         + MWEBFixedBytesUsage(33) /* output pubkey */
         + (input.GetInputPubKey() ? MWEBFixedBytesUsage(33) : 0)
         + memusage::DynamicUsage(input.GetExtraData())
         + MWEBFixedBytesUsage(64) /* signature */
         + MWEBFixedBytesUsage(32) /* cached hash */;
}

static inline size_t RecursiveDynamicUsage(const Output& output) {
    const OutputMessage& message = output.GetOutputMessage();
    size_t mem = MWEBFixedBytesUsage(33) /* commitment */
               + MWEBFixedBytesUsage(33) /* sender pubkey */
               + MWEBFixedBytesUsage(33) /* receiver pubkey */
               + MWEBFixedBytesUsage(33) /* key exchange pubkey */
               + MWEBFixedBytesUsage(16) /* masked nonce */
               + memusage::DynamicUsage(message.extra_data)
               + MWEBFixedBytesUsage(32) /* message hash */
               + MWEBFixedBytesUsage(64) /* signature */
               + MWEBFixedBytesUsage(32) /* cached hash */;
    if (output.GetRangeProof()) {
        mem += memusage::DynamicUsage(output.GetRangeProof())
             + memusage::DynamicUsage(output.GetRangeProof()->vec())
             + MWEBFixedBytesUsage(32) /* cached proof hash */;
    }
    return mem;
}

static inline size_t RecursiveDynamicUsage(const Kernel& kernel) {
    size_t mem = MWEBFixedBytesUsage(33) /* excess */
               + (kernel.HasStealthExcess() ? MWEBFixedBytesUsage(33) : 0)
               + memusage::DynamicUsage(kernel.GetExtraData())
               + MWEBFixedBytesUsage(64) /* signature */
               + MWEBFixedBytesUsage(32) /* cached hash */;
    const std::vector<PegOutCoin>& pegouts = kernel.GetPegOuts();
    mem += memusage::DynamicUsage(pegouts);
    for (const PegOutCoin& pegout : pegouts) {
        mem += RecursiveDynamicUsage(pegout.GetScriptPubKey());
    }
    return mem;
}

static inline size_t RecursiveDynamicUsage(const TxBody& body) {
    size_t mem = memusage::DynamicUsage(body.GetInputs())
               + memusage::DynamicUsage(body.GetOutputs())
               + memusage::DynamicUsage(body.GetKernels());
    for (const Input& input : body.GetInputs()) {
        mem += RecursiveDynamicUsage(input);
    }
    for (const Output& output : body.GetOutputs()) {
        mem += RecursiveDynamicUsage(output);
    }
    for (const Kernel& kernel : body.GetKernels()) {
        mem += RecursiveDynamicUsage(kernel);
    }
    return mem;
}

static inline size_t RecursiveDynamicUsage(const MWEB::Tx& mweb_tx) {
    if (mweb_tx.IsNull()) return 0;
    return memusage::DynamicUsage(mweb_tx.m_transaction)
         + 2 * MWEBFixedBytesUsage(32) /* kernel and stealth offsets */
         + MWEBFixedBytesUsage(32) /* cached hash */
         + RecursiveDynamicUsage(mweb_tx.m_transaction->GetBody());
}

static inline size_t RecursiveDynamicUsage(const MWEB::Block& mweb_block) {
    if (mweb_block.IsNull()) return 0;
    size_t mem = memusage::DynamicUsage(mweb_block.m_block)
               + RecursiveDynamicUsage(mweb_block.m_block->GetTxBody());
    if (mweb_block.m_block->GetHeader()) {
        // Three roots, two offsets and the cached hash, each heap-backed.
        mem += memusage::DynamicUsage(mweb_block.m_block->GetHeader()) + 6 * MWEBFixedBytesUsage(32);
    }
    return mem;
}

static inline size_t RecursiveDynamicUsage(const CTransaction& tx) {
    size_t mem = memusage::DynamicUsage(tx.vin) + memusage::DynamicUsage(tx.vout);
    for (std::vector<CTxIn>::const_iterator it = tx.vin.begin(); it != tx.vin.end(); it++) {
        mem += RecursiveDynamicUsage(*it);
    }
    for (std::vector<CTxOut>::const_iterator it = tx.vout.begin(); it != tx.vout.end(); it++) {
        mem += RecursiveDynamicUsage(*it);
    }
    mem += RecursiveDynamicUsage(tx.mweb_tx);
    return mem;
}

static inline size_t RecursiveDynamicUsage(const CMutableTransaction& tx) {
    size_t mem = memusage::DynamicUsage(tx.vin) + memusage::DynamicUsage(tx.vout);
    for (std::vector<CTxIn>::const_iterator it = tx.vin.begin(); it != tx.vin.end(); it++) {
        mem += RecursiveDynamicUsage(*it);
    }
    for (std::vector<CTxOut>::const_iterator it = tx.vout.begin(); it != tx.vout.end(); it++) {
        mem += RecursiveDynamicUsage(*it);
    }
    return mem;
}

static inline size_t RecursiveDynamicUsage(const CBlock& block) {
    size_t mem = memusage::DynamicUsage(block.vtx);
    for (const auto& tx : block.vtx) {
        mem += memusage::DynamicUsage(tx) + RecursiveDynamicUsage(*tx);
    }
    mem += RecursiveDynamicUsage(block.mweb_block);
    return mem;
}

static inline size_t RecursiveDynamicUsage(const CBlockLocator& locator) {
    return memusage::DynamicUsage(locator.vHave);
}

template<typename X>
static inline size_t RecursiveDynamicUsage(const std::shared_ptr<X>& p) {
    return p ? memusage::DynamicUsage(p) + RecursiveDynamicUsage(*p) : 0;
}

#endif // BITCOIN_CORE_MEMUSAGE_H
