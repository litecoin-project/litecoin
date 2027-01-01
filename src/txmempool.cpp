// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <txmempool.h>

#include <chain.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <reverse_iterator.h>
#include <util/check.h>
#include <util/moneystr.h>
#include <util/overflow.h>
#include <util/system.h>
#include <util/time.h>
#include <validationinterface.h>
#include <validation.h>

#include <cmath>
#include <optional>

bool TestLockPointValidity(CChain& active_chain, const LockPoints& lp)
{
    AssertLockHeld(cs_main);
    // If there are relative lock times then the maxInputBlock will be set
    // If there are no relative lock times, the LockPoints don't depend on the chain
    if (lp.maxInputBlock) {
        // Check whether active_chain is an extension of the block at which the LockPoints
        // calculation was valid.  If not LockPoints are no longer valid
        if (!active_chain.Contains(lp.maxInputBlock)) {
            return false;
        }
    }

    // LockPoints still valid
    return true;
}

CTxMemPoolEntry::CTxMemPoolEntry(const CTransactionRef& tx, CAmount fee,
                                 int64_t time, unsigned int entry_height,
                                 bool spends_coinbase_or_pegout, int64_t sigops_cost, LockPoints lp)
    : tx{tx},
      nFee{fee},
      nTxWeight(GetTransactionWeight(*tx)),
      mweb_weight(tx->mweb_tx.GetMWEBWeight()),
      nUsageSize{RecursiveDynamicUsage(tx)},
      nTime{time},
      entryHeight{entry_height},
      spendsCoinbaseOrPegout{spends_coinbase_or_pegout},
      sigOpCost{sigops_cost},
      m_modified_fee{nFee},
      lockPoints{lp},
      nSizeWithDescendants{GetTxSize()},
      nModFeesWithDescendants{nFee},
      nMWEBWeightWithDescendants{mweb_weight},
      nSizeWithAncestors{GetTxSize()},
      nModFeesWithAncestors{nFee},
      nSigOpCostWithAncestors{sigOpCost},
      nMWEBWeightWithAncestors{mweb_weight} {}

void CTxMemPoolEntry::UpdateModifiedFee(CAmount fee_diff)
{
    nModFeesWithDescendants = SaturatingAdd(nModFeesWithDescendants, fee_diff);
    nModFeesWithAncestors = SaturatingAdd(nModFeesWithAncestors, fee_diff);
    m_modified_fee = SaturatingAdd(m_modified_fee, fee_diff);
}

void CTxMemPoolEntry::UpdateLockPoints(const LockPoints& lp)
{
    lockPoints = lp;
}

size_t CTxMemPoolEntry::GetTxSize() const
{
    return GetVirtualTransactionSize(nTxWeight, sigOpCost, ::nBytesPerSigOp);
}

void CTxMemPool::UpdateForDescendants(txiter updateIt, cacheMap& cachedDescendants,
                                      const std::set<uint256>& setExclude, std::set<uint256>& descendants_to_remove)
{
    CTxMemPoolEntry::Children stageEntries, descendants;
    stageEntries = updateIt->GetMemPoolChildrenConst();

    while (!stageEntries.empty()) {
        const CTxMemPoolEntry& descendant = *stageEntries.begin();
        descendants.insert(descendant);
        stageEntries.erase(descendant);
        const CTxMemPoolEntry::Children& children = descendant.GetMemPoolChildrenConst();
        for (const CTxMemPoolEntry& childEntry : children) {
            cacheMap::iterator cacheIt = cachedDescendants.find(mapTx.iterator_to(childEntry));
            if (cacheIt != cachedDescendants.end()) {
                // We've already calculated this one, just add the entries for this set
                // but don't traverse again.
                for (txiter cacheEntry : cacheIt->second) {
                    descendants.insert(*cacheEntry);
                }
            } else if (!descendants.count(childEntry)) {
                // Schedule for later processing
                stageEntries.insert(childEntry);
            }
        }
    }
    // descendants now contains all in-mempool descendants of updateIt.
    // Update and add to cached descendant map
    int64_t modifySize = 0;
    CAmount modifyFee = 0;
    int64_t modifyCount = 0;
    int64_t modifyMWEBWeight = 0;
    for (const CTxMemPoolEntry& descendant : descendants) {
        if (!setExclude.count(descendant.GetTx().GetHash())) {
            modifySize += descendant.GetTxSize();
            modifyFee += descendant.GetModifiedFee();
            modifyMWEBWeight += descendant.GetMWEBWeight();
            modifyCount++;
            cachedDescendants[updateIt].insert(mapTx.iterator_to(descendant));
            // Update ancestor state for each descendant
            mapTx.modify(mapTx.iterator_to(descendant), [=](CTxMemPoolEntry& e) {
              e.UpdateAncestorState(updateIt->GetTxSize(), updateIt->GetModifiedFee(), 1, updateIt->GetSigOpCost(), updateIt->GetMWEBWeight());
            });
            // Don't directly remove the transaction here -- doing so would
            // invalidate iterators in cachedDescendants. Mark it for removal
            // by inserting into descendants_to_remove.
            if (descendant.GetCountWithAncestors() > uint64_t(m_limits.ancestor_count) || descendant.GetSizeWithAncestors() > uint64_t(m_limits.ancestor_size_vbytes)) {
                descendants_to_remove.insert(descendant.GetTx().GetHash());
            }
        }
    }
    mapTx.modify(updateIt, [=](CTxMemPoolEntry& e) { e.UpdateDescendantState(modifySize, modifyFee, modifyCount, modifyMWEBWeight); });
}

void CTxMemPool::UpdateTransactionsFromBlock(const std::vector<uint256>& vHashesToUpdate)
{
    AssertLockHeld(cs);
    // For each entry in vHashesToUpdate, store the set of in-mempool, but not
    // in-vHashesToUpdate transactions, so that we don't have to recalculate
    // descendants when we come across a previously seen entry.
    cacheMap mapMemPoolDescendantsToUpdate;

    // Use a set for lookups into vHashesToUpdate (these entries are already
    // accounted for in the state of their ancestors)
    std::set<uint256> setAlreadyIncluded(vHashesToUpdate.begin(), vHashesToUpdate.end());

    std::set<uint256> descendants_to_remove;

    // Iterate in reverse, so that whenever we are looking at a transaction
    // we are sure that all in-mempool descendants have already been processed.
    // This maximizes the benefit of the descendant cache and guarantees that
    // CTxMemPool::m_children will be updated, an assumption made in
    // UpdateForDescendants.
    for (const uint256 &hash : reverse_iterate(vHashesToUpdate)) {
        // calculate children from mapNextTx
        txiter it = mapTx.find(hash);
        if (it == mapTx.end()) {
            continue;
        }

        // First calculate the children, and update CTxMemPool::m_children to
        // include them, and update their CTxMemPoolEntry::m_parents to include this tx.
        // we cache the in-mempool children to avoid duplicate updates
        {
            WITH_FRESH_EPOCH(m_epoch);
            for (const AnyOutput& output : it->GetTx().GetOutputs()) {
                auto iter = mapNextTx.find(output.GetID());
                if (iter != mapNextTx.end()) {
                    const uint256& childHash = iter->second->GetHash();
                    txiter childIter = mapTx.find(childHash);
                    assert(childIter != mapTx.end());
                    // We can skip updating entries we've encountered before or that
                    // are in the block (which are already accounted for).
                    if (!visited(childIter) && !setAlreadyIncluded.count(childHash)) {
                        UpdateChild(it, childIter, true);
                        UpdateParent(childIter, it, true);
                    }
                }
            }
        } // release epoch guard for UpdateForDescendants
        UpdateForDescendants(it, mapMemPoolDescendantsToUpdate, setAlreadyIncluded, descendants_to_remove);
    }

    for (const auto& txid : descendants_to_remove) {
        // This txid may have been removed already in a prior call to removeRecursive.
        // Therefore we ensure it is not yet removed already.
        if (const std::optional<txiter> txiter = GetIter(txid)) {
            removeRecursive((*txiter)->GetTx(), MemPoolRemovalReason::SIZELIMIT);
        }
    }
}

bool CTxMemPool::CalculateAncestorsAndCheckLimits(size_t entry_size,
                                                  size_t entry_count,
                                                  setEntries& setAncestors,
                                                  CTxMemPoolEntry::Parents& staged_ancestors,
                                                  uint64_t limitAncestorCount,
                                                  uint64_t limitAncestorSize,
                                                  uint64_t limitDescendantCount,
                                                  uint64_t limitDescendantSize,
                                                  std::string &errString) const
{
    size_t totalSizeWithAncestors = entry_size;

    while (!staged_ancestors.empty()) {
        const CTxMemPoolEntry& stage = staged_ancestors.begin()->get();
        txiter stageit = mapTx.iterator_to(stage);

        setAncestors.insert(stageit);
        staged_ancestors.erase(stage);
        totalSizeWithAncestors += stageit->GetTxSize();

        if (stageit->GetSizeWithDescendants() + entry_size > limitDescendantSize) {
            errString = strprintf("exceeds descendant size limit for tx %s [limit: %u]", stageit->GetTx().GetHash().ToString(), limitDescendantSize);
            return false;
        } else if (stageit->GetCountWithDescendants() + entry_count > limitDescendantCount) {
            errString = strprintf("too many descendants for tx %s [limit: %u]", stageit->GetTx().GetHash().ToString(), limitDescendantCount);
            return false;
        } else if (totalSizeWithAncestors > limitAncestorSize) {
            errString = strprintf("exceeds ancestor size limit [limit: %u]", limitAncestorSize);
            return false;
        }

        const CTxMemPoolEntry::Parents& parents = stageit->GetMemPoolParentsConst();
        for (const CTxMemPoolEntry& parent : parents) {
            txiter parent_it = mapTx.iterator_to(parent);

            // If this is a new ancestor, add it.
            if (setAncestors.count(parent_it) == 0) {
                staged_ancestors.insert(parent);
            }
            if (staged_ancestors.size() + setAncestors.size() + entry_count > limitAncestorCount) {
                errString = strprintf("too many unconfirmed ancestors [limit: %u]", limitAncestorCount);
                return false;
            }
        }
    }

    return true;
}

bool CTxMemPool::CheckPackageLimits(const Package& package,
                                    uint64_t limitAncestorCount,
                                    uint64_t limitAncestorSize,
                                    uint64_t limitDescendantCount,
                                    uint64_t limitDescendantSize,
                                    std::string &errString) const
{
    CTxMemPoolEntry::Parents staged_ancestors;
    size_t total_size = 0;
    for (const auto& tx : package) {
        total_size += GetVirtualTransactionSize(*tx);
        for (const AnyInput& input : tx->GetInputs()) {
            std::optional<txiter> piter = GetIter(input.GetID());
            if (piter) {
                staged_ancestors.insert(**piter);
                if (staged_ancestors.size() + package.size() > limitAncestorCount) {
                    errString = strprintf("too many unconfirmed parents [limit: %u]", limitAncestorCount);
                    return false;
                }
            }
        }
    }
    // When multiple transactions are passed in, the ancestors and descendants of all transactions
    // considered together must be within limits even if they are not interdependent. This may be
    // stricter than the limits for each individual transaction.
    setEntries setAncestors;
    const auto ret = CalculateAncestorsAndCheckLimits(total_size, package.size(),
                                                      setAncestors, staged_ancestors,
                                                      limitAncestorCount, limitAncestorSize,
                                                      limitDescendantCount, limitDescendantSize, errString);
    // It's possible to overestimate the ancestor/descendant totals.
    if (!ret) errString.insert(0, "possibly ");
    return ret;
}

bool CTxMemPool::CalculateMemPoolAncestors(const CTxMemPoolEntry &entry,
                                           setEntries &setAncestors,
                                           uint64_t limitAncestorCount,
                                           uint64_t limitAncestorSize,
                                           uint64_t limitDescendantCount,
                                           uint64_t limitDescendantSize,
                                           std::string &errString,
                                           bool fSearchForParents /* = true */) const
{
    CTxMemPoolEntry::Parents staged_ancestors;
    const CTransaction &tx = entry.GetTx();

    if (fSearchForParents) {
        // Get parents of this transaction that are in the mempool
        // GetMemPoolParents() is only valid for entries in the mempool, so we
        // iterate mapTx to find parents.
        for (const AnyInput& input : tx.GetInputs()) {
            std::optional<txiter> piter = GetIter(input.GetID());
            if (piter) {
                staged_ancestors.insert(**piter);
                if (staged_ancestors.size() + 1 > limitAncestorCount) {
                    errString = strprintf("too many unconfirmed parents [limit: %u]", limitAncestorCount);
                    return false;
                }
            }
        }
    } else {
        // If we're not searching for parents, we require this to already be an
        // entry in the mempool and use the entry's cached parents.
        txiter it = mapTx.iterator_to(entry);
        staged_ancestors = it->GetMemPoolParentsConst();
    }

    return CalculateAncestorsAndCheckLimits(entry.GetTxSize(), /*entry_count=*/1,
                                            setAncestors, staged_ancestors,
                                            limitAncestorCount, limitAncestorSize,
                                            limitDescendantCount, limitDescendantSize, errString);
}

void CTxMemPool::UpdateAncestorsOf(bool add, txiter it, setEntries &setAncestors)
{
    const CTxMemPoolEntry::Parents& parents = it->GetMemPoolParentsConst();
    // add or remove this tx as a child of each parent
    for (const CTxMemPoolEntry& parent : parents) {
        UpdateChild(mapTx.iterator_to(parent), it, add);
    }
    const int64_t updateCount = (add ? 1 : -1);
    const int64_t updateSize = updateCount * it->GetTxSize();
    const CAmount updateFee = updateCount * it->GetModifiedFee();
    const int64_t updateMWEBWeight = updateCount * it->GetMWEBWeight();
    for (txiter ancestorIt : setAncestors) {
        mapTx.modify(ancestorIt, [=](CTxMemPoolEntry& e) { e.UpdateDescendantState(updateSize, updateFee, updateCount, updateMWEBWeight); });
    }
}

void CTxMemPool::UpdateEntryForAncestors(txiter it, const setEntries &setAncestors)
{
    int64_t updateCount = setAncestors.size();
    int64_t updateSize = 0;
    CAmount updateFee = 0;
    int64_t updateSigOpsCost = 0;
    int64_t updateMWEBWeight = 0;
    for (txiter ancestorIt : setAncestors) {
        updateSize += ancestorIt->GetTxSize();
        updateFee += ancestorIt->GetModifiedFee();
        updateSigOpsCost += ancestorIt->GetSigOpCost();
        updateMWEBWeight += ancestorIt->GetMWEBWeight();
    }
    mapTx.modify(it, [=](CTxMemPoolEntry& e){ e.UpdateAncestorState(updateSize, updateFee, updateCount, updateSigOpsCost, updateMWEBWeight); });
}

void CTxMemPool::UpdateChildrenForRemoval(txiter it)
{
    const CTxMemPoolEntry::Children& children = it->GetMemPoolChildrenConst();
    for (const CTxMemPoolEntry& updateIt : children) {
        UpdateParent(mapTx.iterator_to(updateIt), it, false);
    }
}

void CTxMemPool::UpdateForRemoveFromMempool(const setEntries &entriesToRemove, bool updateDescendants)
{
    // For each entry, walk back all ancestors and decrement size associated with this
    // transaction
    const uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
    setEntries detachedAncestors, detachedDescendants;
    if (updateDescendants) {
        // updateDescendants should be true whenever we're not recursively
        // removing a tx and all its descendants, eg when a transaction is
        // confirmed in a block.
        // Here we only update statistics and not data in CTxMemPool::Parents
        // and CTxMemPoolEntry::Children (which we need to preserve until we're
        // finished with all operations that need to traverse the mempool).
        for (txiter removeIt : entriesToRemove) {
            setEntries setDescendants;
            CalculateDescendants(removeIt, setDescendants);
            setDescendants.erase(removeIt); // don't update state for self
            int64_t modifySize = -((int64_t)removeIt->GetTxSize());
            CAmount modifyFee = -removeIt->GetModifiedFee();
            int modifySigOps = -removeIt->GetSigOpCost();
            int64_t modifyMWEBWeight = -((int64_t)removeIt->GetMWEBWeight());
            for (txiter dit : setDescendants) {
                mapTx.modify(dit, [=](CTxMemPoolEntry& e){ e.UpdateAncestorState(modifySize, modifyFee, -1, modifySigOps, modifyMWEBWeight); });
            }

            // MWEB kernel matching can remove a transaction before its parents,
            // or match a different version whose parents are not in the block.
            // Its remaining ancestors and descendants lose any dependency path
            // through it, which subtracting only the entry itself cannot track.
            if (removeIt->GetMemPoolParentsConst().empty()) {
                continue;
            }
            setEntries ancestors;
            std::string dummy;
            CalculateMemPoolAncestors(*removeIt, ancestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
            setEntries remainingAncestors, remainingDescendants;
            for (txiter ancestor : ancestors) {
                if (!entriesToRemove.count(ancestor)) {
                    remainingAncestors.insert(ancestor);
                }
            }
            for (txiter descendant : setDescendants) {
                if (!entriesToRemove.count(descendant)) {
                    remainingDescendants.insert(descendant);
                }
            }
            if (remainingAncestors.empty() || remainingDescendants.empty()) {
                continue;
            }
            detachedAncestors.insert(remainingAncestors.begin(), remainingAncestors.end());
            detachedDescendants.insert(remainingDescendants.begin(), remainingDescendants.end());
        }
    }
    for (txiter removeIt : entriesToRemove) {
        setEntries setAncestors;
        const CTxMemPoolEntry &entry = *removeIt;
        std::string dummy;
        // Since this is a tx that is already in the mempool, we can call CMPA
        // with fSearchForParents = false.  If the mempool is in a consistent
        // state, then using true or false should both be correct, though false
        // should be a bit faster.
        // However, if we happen to be in the middle of processing a reorg, then
        // the mempool can be in an inconsistent state.  In this case, the set
        // of ancestors reachable via GetMemPoolParents()/GetMemPoolChildren()
        // will be the same as the set of ancestors whose packages include this
        // transaction, because when we add a new transaction to the mempool in
        // addUnchecked(), we assume it has no children, and in the case of a
        // reorg where that assumption is false, the in-mempool children aren't
        // linked to the in-block tx's until UpdateTransactionsFromBlock() is
        // called.
        // So if we're being called during a reorg, ie before
        // UpdateTransactionsFromBlock() has been called, then
        // GetMemPoolParents()/GetMemPoolChildren() will differ from the set of
        // mempool parents we'd calculate by searching, and it's important that
        // we use the cached notion of ancestor transactions as the set of
        // things to update for removal.
        CalculateMemPoolAncestors(entry, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
        // Note that UpdateAncestorsOf severs the child links that point to
        // removeIt in the entries for the parents of removeIt.
        UpdateAncestorsOf(false, removeIt, setAncestors);
    }
    // After updating all the ancestor sizes, we can now sever the link between each
    // transaction being removed and any mempool children (ie, update CTxMemPoolEntry::m_parents
    // for each direct child of a transaction being removed).
    for (txiter removeIt : entriesToRemove) {
        UpdateChildrenForRemoval(removeIt);
    }

    // Recompute after all links to removed entries have been severed. An
    // alternate path may still connect an ancestor and descendant, so blindly
    // subtracting all former ancestors would also give incorrect totals.
    for (txiter it : detachedDescendants) {
        setEntries ancestors;
        std::string dummy;
        CalculateMemPoolAncestors(*it, ancestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
        uint64_t size = it->GetTxSize();
        CAmount fees = it->GetModifiedFee();
        int64_t sigops = it->GetSigOpCost();
        uint64_t mweb_weight = it->GetMWEBWeight();
        for (txiter ancestor : ancestors) {
            size += ancestor->GetTxSize();
            fees = SaturatingAdd(fees, ancestor->GetModifiedFee());
            sigops += ancestor->GetSigOpCost();
            mweb_weight += ancestor->GetMWEBWeight();
        }
        const uint64_t count = ancestors.size() + 1;
        mapTx.modify(it, [=](CTxMemPoolEntry& e) {
            e.SetAncestorState(size, fees, count, sigops, mweb_weight);
        });
    }
    for (txiter it : detachedAncestors) {
        setEntries descendants;
        CalculateDescendants(it, descendants); // includes the entry itself
        uint64_t size = 0;
        CAmount fees = 0;
        uint64_t mweb_weight = 0;
        for (txiter descendant : descendants) {
            size += descendant->GetTxSize();
            fees = SaturatingAdd(fees, descendant->GetModifiedFee());
            mweb_weight += descendant->GetMWEBWeight();
        }
        const uint64_t count = descendants.size();
        mapTx.modify(it, [=](CTxMemPoolEntry& e) {
            e.SetDescendantState(size, fees, count, mweb_weight);
        });
    }
}

void CTxMemPoolEntry::UpdateDescendantState(int64_t modifySize, CAmount modifyFee, int64_t modifyCount, int64_t modifyMWEBWeight)
{
    nSizeWithDescendants += modifySize;
    assert(int64_t(nSizeWithDescendants) >= 0);
    nModFeesWithDescendants = SaturatingAdd(nModFeesWithDescendants, modifyFee);
    nCountWithDescendants += modifyCount;
    assert(int64_t(nCountWithDescendants) > 0);
    nMWEBWeightWithDescendants += modifyMWEBWeight;
    assert(int64_t(nMWEBWeightWithDescendants) >= 0);
}

void CTxMemPoolEntry::UpdateAncestorState(int64_t modifySize, CAmount modifyFee, int64_t modifyCount, int64_t modifySigOps, int64_t modifyMWEBWeight)
{
    nSizeWithAncestors += modifySize;
    assert(int64_t(nSizeWithAncestors) >= 0);
    nModFeesWithAncestors = SaturatingAdd(nModFeesWithAncestors, modifyFee);
    nCountWithAncestors += modifyCount;
    assert(int64_t(nCountWithAncestors) > 0);
    nSigOpCostWithAncestors += modifySigOps;
    assert(int(nSigOpCostWithAncestors) >= 0);
    nMWEBWeightWithAncestors += modifyMWEBWeight;
    assert(int64_t(nMWEBWeightWithAncestors) >= 0);
}

void CTxMemPoolEntry::SetDescendantState(uint64_t size, CAmount fees, uint64_t count, uint64_t mweb_weight)
{
    assert(count > 0);
    nSizeWithDescendants = size;
    nModFeesWithDescendants = fees;
    nCountWithDescendants = count;
    nMWEBWeightWithDescendants = mweb_weight;
}

void CTxMemPoolEntry::SetAncestorState(uint64_t size, CAmount fees, uint64_t count, int64_t sigops, uint64_t mweb_weight)
{
    assert(count > 0);
    assert(sigops >= 0);
    nSizeWithAncestors = size;
    nModFeesWithAncestors = fees;
    nCountWithAncestors = count;
    nSigOpCostWithAncestors = sigops;
    nMWEBWeightWithAncestors = mweb_weight;
}

void RecentMWEBTxCache::Put(const mw::Hash& kernel_id, const CTransactionRef& tx)
{
    const auto it = m_index.find(kernel_id);
    if (it != m_index.end()) {
        // Keep the kernel's place in the queue: it is as old as it was.
        if (it->second->tx == tx) return;
        Release(it->second->tx);
        it->second->tx = tx;
    } else {
        m_index.emplace(kernel_id, m_queue.insert(m_queue.end(), Entry{kernel_id, tx}));
    }

    const auto usage = m_tx_usage.emplace(tx.get(), TxUsage{0, 0});
    if (usage.second) {
        usage.first->second.bytes = RecursiveDynamicUsage(tx);
        m_tx_bytes += usage.first->second.bytes;
    }
    ++usage.first->second.kernels;

    while (m_queue.size() > m_max_kernels || m_tx_bytes > m_max_bytes) {
        EvictOldest();
    }
}

CTransactionRef RecentMWEBTxCache::Get(const mw::Hash& kernel_id) const
{
    const auto it = m_index.find(kernel_id);
    return it == m_index.end() ? nullptr : it->second->tx;
}

bool RecentMWEBTxCache::EvictOldest()
{
    if (m_queue.empty()) return false;

    Release(m_queue.front().tx);
    m_index.erase(m_queue.front().kernel_id);
    m_queue.pop_front();
    return true;
}

void RecentMWEBTxCache::Clear()
{
    m_queue.clear();
    m_index.clear();
    m_tx_usage.clear();
    m_tx_bytes = 0;
}

size_t RecentMWEBTxCache::DynamicMemoryUsage() const
{
    return m_tx_bytes
        + memusage::MallocUsage(sizeof(Entry) + 2 * sizeof(void*)) * m_queue.size()
        + memusage::DynamicUsage(m_index)
        + memusage::DynamicUsage(m_tx_usage);
}

void RecentMWEBTxCache::Release(const CTransactionRef& tx)
{
    const auto usage = m_tx_usage.find(tx.get());
    assert(usage != m_tx_usage.end());
    if (--usage->second.kernels == 0) {
        m_tx_bytes -= usage->second.bytes;
        m_tx_usage.erase(usage);
    }
}

CTxMemPool::CTxMemPool(const Options& opts)
    : m_check_ratio{opts.check_ratio},
      minerPolicyEstimator{opts.estimator},
      m_max_size_bytes{opts.max_size_bytes},
      m_expiry{opts.expiry},
      m_incremental_relay_feerate{opts.incremental_relay_feerate},
      m_min_relay_feerate{opts.min_relay_feerate},
      m_dust_relay_feerate{opts.dust_relay_feerate},
      m_permit_bare_multisig{opts.permit_bare_multisig},
      m_max_datacarrier_bytes{opts.max_datacarrier_bytes},
      m_require_standard{opts.require_standard},
      m_enable_rbf{opts.enable_rbf},
      m_full_rbf{opts.full_rbf},
      m_limits{opts.limits}
{
    _clear(); //lock free clear
}

bool CTxMemPool::isSpent(const AnyOutputID& output_id) const
{
    LOCK(cs);
    return mapNextTx.count(output_id);
}

unsigned int CTxMemPool::GetTransactionsUpdated() const
{
    return nTransactionsUpdated;
}

void CTxMemPool::AddTransactionsUpdated(unsigned int n)
{
    nTransactionsUpdated += n;
}

void CTxMemPool::addUnchecked(const CTxMemPoolEntry &entry, setEntries &setAncestors, bool validFeeEstimate)
{
    // Add to memory pool without checking anything.
    // Used by AcceptToMemoryPool(), which DOES do
    // all the appropriate checks.
    indexed_transaction_set::iterator newit = mapTx.insert(entry).first;

    // Update transaction for any feeDelta created by PrioritiseTransaction
    CAmount delta{0};
    ApplyDelta(entry.GetTx().GetHash(), delta);
    // The following call to UpdateModifiedFee assumes no previous fee modifications
    Assume(entry.GetFee() == entry.GetModifiedFee());
    if (delta) {
        mapTx.modify(newit, [&delta](CTxMemPoolEntry& e) { e.UpdateModifiedFee(delta); });
    }

    // Update cachedInnerUsage to include contained transaction's usage.
    // (When we update the entry for in-mempool parents, memory usage will be
    // further updated.)
    cachedInnerUsage += entry.DynamicMemoryUsage();

    const CTransaction& tx = newit->GetTx();
    std::set<uint256> setParentTransactions;
    for (const AnyInput& input : tx.GetInputs()) {
        mapNextTx.insert(std::make_pair(input.GetID(), &tx));

        if (input.IsMWEB()) {
            auto parentIter = mapTxOutputs_MWEB.find(input.ToMWEB());
            if (parentIter != mapTxOutputs_MWEB.end()) {
                setParentTransactions.insert(parentIter->second->GetHash());
            }
        } else {
            setParentTransactions.insert(input.GetTxIn().prevout.hash);
        }
    }

    // MWEB: Add transaction to mapTxOutputs_MWEB for each output
    for (const mw::Hash& output_id : tx.mweb_tx.GetOutputIDs()) {
        mapTxOutputs_MWEB.insert(std::make_pair(output_id, &tx));
    }

    // MWEB: Add transaction to mapTxKernels_MWEB for each kernel
    for (const mw::Hash& kernel_id : tx.mweb_tx.GetKernelIDs()) {
        mapTxKernels_MWEB.insert(std::make_pair(kernel_id, &tx));
    }

    // Don't bother worrying about child transactions of this one.
    // Normal case of a new transaction arriving is that there can't be any
    // children, because such children would be orphans.
    // An exception to that is if a transaction enters that used to be in a block.
    // In that case, our disconnect block logic will call UpdateTransactionsFromBlock
    // to clean up the mess we're leaving here.

    // Update ancestors with information about this tx
    for (const auto& pit : GetIterSet(setParentTransactions)) {
            UpdateParent(newit, pit, true);
    }
    UpdateAncestorsOf(true, newit, setAncestors);
    UpdateEntryForAncestors(newit, setAncestors);

    nTransactionsUpdated++;
    totalTxSize += entry.GetTxSize();
    m_total_fee += entry.GetFee();
    if (minerPolicyEstimator) {
        minerPolicyEstimator->processTransaction(entry, validFeeEstimate);
    }

    // Store the in-block witness hash (any attached MWEB payload stripped) so
    // compact block short IDs, which commit to in-block hashes, still match.
    vTxHashes.emplace_back(tx.GetBlockWitnessHash(), newit);
    newit->vTxHashesIdx = vTxHashes.size() - 1;
}

void CTxMemPool::removeUnchecked(txiter it, MemPoolRemovalReason reason)
{
    // We increment mempool sequence value no matter removal reason
    // even if not directly reported below.
    uint64_t mempool_sequence = GetAndIncrementSequence();

    if (reason != MemPoolRemovalReason::BLOCK) {
        // Notify clients that a transaction has been removed from the mempool
        // for any reason except being included in a block. Clients interested
        // in transactions included in blocks can subscribe to the BlockConnected
        // notification.
        GetMainSignals().TransactionRemovedFromMempool(it->GetSharedTx(), reason, mempool_sequence);
    }

    CTransactionRef ptx = it->GetSharedTx();

    const uint256 hash = ptx->GetHash();
    for (const AnyInput& txin : ptx->GetInputs())
        mapNextTx.erase(txin.GetID());

    // MWEB: Remove transaction from mapTxOutputs_MWEB for each output
    for (const mw::Hash& output_id : ptx->mweb_tx.GetOutputIDs()) {
        mapTxOutputs_MWEB.erase(output_id);
    }

    // MWEB: Remove transaction from mapTxKernels_MWEB for each kernel
    for (const mw::Hash& kernel_id : ptx->mweb_tx.GetKernelIDs()) {
        mapTxKernels_MWEB.erase(kernel_id);
    }

    // MWEB: When removing MWEB transactions from the mempool after a block is connected,
    // cache the original tx in recentTxsByKernel, in case we need to replay it during a reorg.
    if (reason == MemPoolRemovalReason::BLOCK || reason == MemPoolRemovalReason::REORG) {
        for (const mw::Hash& kernel_id : ptx->mweb_tx.GetKernelIDs()) {
            recentTxsByKernel.Put(kernel_id, ptx);
        }
    }

    RemoveUnbroadcastTx(hash, true /* add logging because unchecked */ );

    if (vTxHashes.size() > 1) {
        vTxHashes[it->vTxHashesIdx] = std::move(vTxHashes.back());
        vTxHashes[it->vTxHashesIdx].second->vTxHashesIdx = it->vTxHashesIdx;
        vTxHashes.pop_back();
        if (vTxHashes.size() * 2 < vTxHashes.capacity())
            vTxHashes.shrink_to_fit();
    } else
        vTxHashes.clear();

    totalTxSize -= it->GetTxSize();
    m_total_fee -= it->GetFee();
    cachedInnerUsage -= it->DynamicMemoryUsage();
    cachedInnerUsage -= memusage::DynamicUsage(it->GetMemPoolParentsConst()) + memusage::DynamicUsage(it->GetMemPoolChildrenConst());
    mapTx.erase(it);
    nTransactionsUpdated++;
    if (minerPolicyEstimator) {minerPolicyEstimator->removeTx(hash, false);}
}

// Calculates descendants of entry that are not already in setDescendants, and adds to
// setDescendants. Assumes entryit is already a tx in the mempool and CTxMemPoolEntry::m_children
// is correct for tx and all descendants.
// Also assumes that if an entry is in setDescendants already, then all
// in-mempool descendants of it are already in setDescendants as well, so that we
// can save time by not iterating over those entries.
void CTxMemPool::CalculateDescendants(txiter entryit, setEntries& setDescendants) const
{
    setEntries stage;
    if (setDescendants.count(entryit) == 0) {
        stage.insert(entryit);
    }
    // Traverse down the children of entry, only adding children that are not
    // accounted for in setDescendants already (because those children have either
    // already been walked, or will be walked in this iteration).
    while (!stage.empty()) {
        txiter it = *stage.begin();
        setDescendants.insert(it);
        stage.erase(it);

        const CTxMemPoolEntry::Children& children = it->GetMemPoolChildrenConst();
        for (const CTxMemPoolEntry& child : children) {
            txiter childiter = mapTx.iterator_to(child);
            if (!setDescendants.count(childiter)) {
                stage.insert(childiter);
            }
        }
    }
}

void CTxMemPool::removeRecursive(const CTransaction &origTx, MemPoolRemovalReason reason)
{
    // Remove transaction from memory pool
    AssertLockHeld(cs);
    setEntries txToRemove;
    txiter origit = mapTx.find(origTx.GetHash());
    if (origit != mapTx.end()) {
        txToRemove.insert(origit);
    } else {
        // When recursively removing but origTx isn't in the mempool
        // be sure to remove any children that are in the pool. This can
        // happen during chain re-orgs if origTx isn't re-accepted into
        // the mempool for any reason.
        for (const AnyOutput& output : origTx.GetOutputs()) {
            auto it = mapNextTx.find(output.GetID());
            if (it == mapNextTx.end())
                continue;
            txiter nextit = mapTx.find(it->second->GetHash());
            assert(nextit != mapTx.end());
            txToRemove.insert(nextit);
        }
    }
    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }

    RemoveStaged(setAllRemoves, false, reason);
}

void CTxMemPool::removeMatching(const std::function<bool(txiter)>& filter)
{
    AssertLockHeld(cs);
    setEntries removals;
    for (auto it = mapTx.begin(); it != mapTx.end(); ++it) {
        if (filter(it)) {
            CalculateDescendants(it, removals);
        }
    }
    RemoveStaged(removals, false, MemPoolRemovalReason::REORG);
}

void CTxMemPool::removeForReorg(CChain& chain, std::function<bool(txiter)> check_final_and_mature)
{
    // Remove transactions spending a coinbase which are now immature and no-longer-final transactions
    AssertLockHeld(cs);
    AssertLockHeld(::cs_main);

    removeMatching(check_final_and_mature);
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        assert(TestLockPointValidity(chain, it->GetLockPoints()));
    }
}

void CTxMemPool::removeConflict(const AnyOutputID& input_id, const CTransaction* tx)
{
    AssertLockHeld(cs);
    auto it = mapNextTx.find(input_id);
    if (it != mapNextTx.end()) {
        const CTransaction& txConflict = *it->second;
        if (tx == nullptr || txConflict != *tx)
        {
            ClearPrioritisation(txConflict.GetHash());
            removeRecursive(txConflict, MemPoolRemovalReason::CONFLICT);
        }
    }
}

void CTxMemPool::removeConflicts(const CTransaction &tx)
{
    // Remove transactions which depend on inputs of tx, recursively
    AssertLockHeld(cs);
    for (const AnyInput& input : tx.GetInputs()) {
        removeConflict(input.GetID(), &tx);
    }
}

/**
 * Called when a block is connected. Removes from mempool and updates the miner fee estimator.
 */
void CTxMemPool::removeForBlock(const CBlock& block, unsigned int nBlockHeight, DisconnectedBlockTransactions* disconnectpool)
{
    AssertLockHeld(cs);
    std::set<uint256> mweb_conflict_hashes;

    // Resolve MWEB conflicts before classifying kernel matches as mined. An
    // aggregate can share some kernels with a block while another component
    // conflicts with a block input. Kernel IDs also do not commit to inputs or
    // outputs. Preserve kernel identity as the BLOCK boundary, while removing
    // only non-mined branches whose outputs do not survive the block.
    if (!block.mweb_block.IsNull()) {
        const auto block_kernels = block.mweb_block.GetKernelIDs();
        const auto block_spent = block.mweb_block.GetSpentIDs();
        const std::set<mw::Hash> block_spent_set(block_spent.begin(), block_spent.end());
        const auto block_outputs = block.mweb_block.GetOutputIDs();
        const std::set<mw::Hash> block_output_set(block_outputs.begin(), block_outputs.end());
        std::set<uint256> block_txids;
        std::set<COutPoint> block_spent_outpoints;
        for (const CTransactionRef& tx : block.vtx) {
            block_txids.insert(tx->GetHash());
            for (const CTxIn& input : tx->vin) {
                block_spent_outpoints.insert(input.prevout);
            }
        }

        const auto all_kernels_mined = [&block_kernels](const CTransaction& tx) {
            const auto& tx_kernels = tx.mweb_tx.GetKernelIDs();
            return !tx_kernels.empty() && std::all_of(
                tx_kernels.begin(), tx_kernels.end(),
                [&block_kernels](const mw::Hash& kernel_id) {
                    return block_kernels.count(kernel_id) != 0;
                });
        };

        std::set<uint256> mined_hashes;
        std::vector<CTransactionRef> conflicts;
        for (txiter it = mapTx.begin(); it != mapTx.end(); ++it) {
            CTransactionRef ptx = it->GetSharedTx();
            if (!ptx->HasMWEBTx()) {
                if (block_txids.count(ptx->GetHash()) != 0) {
                    mined_hashes.insert(ptx->GetHash());
                }
                continue;
            }

            const auto& tx_kernels = ptx->mweb_tx.GetKernelIDs();
            const auto& tx_spent = ptx->mweb_tx.GetSpentIDs();
            const bool shares_kernel = std::any_of(
                tx_kernels.begin(), tx_kernels.end(),
                [&block_kernels](const mw::Hash& kernel_id) {
                    return block_kernels.count(kernel_id) != 0;
                });
            const bool spends_block_input = std::any_of(
                tx_spent.begin(), tx_spent.end(),
                [&block_spent_set](const mw::Hash& spent_id) {
                    return block_spent_set.count(spent_id) != 0;
                });
            // Output IDs do not commit to their creating transaction, so a
            // different mempool transaction can create an output this block
            // creates. It cannot be mined while that output exists.
            const auto tx_outputs = ptx->mweb_tx.GetOutputIDs();
            const bool creates_block_output = std::any_of(
                tx_outputs.begin(), tx_outputs.end(),
                [&block_output_set](const mw::Hash& output_id) {
                    return block_output_set.count(output_id) != 0;
                });
            const bool canonical_side_mined = ptx->IsMWEBOnly()
                || block_txids.count(ptx->GetHash()) != 0;
            const bool tx_mined = canonical_side_mined && all_kernels_mined(*ptx);

            if (tx_mined) {
                mined_hashes.insert(ptx->GetHash());
            } else if (shares_kernel || spends_block_input || creates_block_output) {
                conflicts.push_back(std::move(ptx));
            }
        }

        const auto output_survives = [&](const AnyOutput& output) {
            if (output.IsMWEB()) {
                const mw::Hash& output_id = output.ToMWEBOutputID();
                return block_output_set.count(output_id) != 0
                    && block_spent_set.count(output_id) == 0;
            }

            const COutPoint& outpoint = output.ToOutPoint();
            return block_txids.count(outpoint.hash) != 0
                && block_spent_outpoints.count(outpoint) == 0;
        };

        // Mined parents can have a non-mined alternative child when their
        // output was consumed or cut through by this block.
        for (const uint256& mined_hash : mined_hashes) {
            txiter mined_it = mapTx.find(mined_hash);
            if (mined_it == mapTx.end()) continue;

            for (const AnyOutput& output : mined_it->GetTx().GetOutputs()) {
                if (output_survives(output)) continue;
                auto child_it = mapNextTx.find(output.GetID());
                if (child_it == mapNextTx.end()) continue;

                txiter child_entry = mapTx.find(child_it->second->GetHash());
                if (child_entry != mapTx.end()
                    && mined_hashes.count(child_entry->GetTx().GetHash()) == 0) {
                    conflicts.push_back(child_entry->GetSharedTx());
                }
            }
        }

        // Expand only through branches whose parent outputs do not survive the
        // block. Mined descendants remain for the normal BLOCK path below.
        for (size_t i = 0; i < conflicts.size(); ++i) {
            CTransactionRef conflict = conflicts[i];
            if (mined_hashes.count(conflict->GetHash()) != 0
                || !mweb_conflict_hashes.insert(conflict->GetHash()).second) {
                continue;
            }

            for (const AnyOutput& output : conflict->GetOutputs()) {
                if (output_survives(output)) continue;
                auto child_it = mapNextTx.find(output.GetID());
                if (child_it == mapNextTx.end()) continue;

                txiter child_entry = mapTx.find(child_it->second->GetHash());
                if (child_entry != mapTx.end()
                    && child_entry->GetTx().GetHash() != conflict->GetHash()
                    && mined_hashes.count(child_entry->GetTx().GetHash()) == 0) {
                    conflicts.push_back(child_entry->GetSharedTx());
                }
            }
        }
    }

    std::vector<const CTxMemPoolEntry*> entries;
    for (const auto& tx : block.vtx)
    {
        uint256 hash = tx->GetHash();

        indexed_transaction_set::iterator i = mapTx.find(hash);
        if (i != mapTx.end() && mweb_conflict_hashes.count(hash) == 0)
            entries.push_back(&*i);
    }

    // MWEB: Check for transactions with kernels included in the block.
    // If we add a map of txs by kernel hash in the future, this can be made more efficient.
    std::vector<CTransactionRef> txs = block.vtx;
    if (!block.mweb_block.IsNull()) {
        auto block_kernels = block.mweb_block.GetKernelIDs();
        for (txiter it = mapTx.begin(); it != mapTx.end(); ++it) {
            CTransactionRef ptx = it->GetSharedTx();
            if (!ptx->HasMWEBTx()) continue;
            if (mweb_conflict_hashes.count(ptx->GetHash()) != 0) continue;

            const auto& tx_kernels = ptx->mweb_tx.GetKernelIDs();
            bool remove_tx = std::any_of(tx_kernels.begin(), tx_kernels.end(),
                [&block_kernels](const mw::Hash& kernel_id) {
                    return block_kernels.count(kernel_id) != 0;
                }
            );
            if (remove_tx) {
                entries.push_back(&*it);
                txs.push_back(ptx);
            }
        }
    }

    // Before the txs in the new block have been removed from the mempool, update policy estimates
    if (minerPolicyEstimator) {minerPolicyEstimator->processBlock(nBlockHeight, entries);}

    setEntries conflict_entries;
    for (const uint256& conflict_hash : mweb_conflict_hashes) {
        txiter conflict_it = mapTx.find(conflict_hash);
        if (conflict_it != mapTx.end()) {
            ClearPrioritisation(conflict_hash);
            conflict_entries.insert(conflict_it);
        }
    }
    RemoveStaged(conflict_entries, true, MemPoolRemovalReason::CONFLICT);

    for (const auto& tx : txs)
    {
        txiter it = mapTx.find(tx->GetHash());
        if (it != mapTx.end()) {
            setEntries stage;
            stage.insert(it);
            RemoveStaged(stage, true, MemPoolRemovalReason::BLOCK);
        }
        removeConflicts(*tx);
        ClearPrioritisation(tx->GetHash());
    }

    if (!block.mweb_block.IsNull()) {
        for (const mw::Hash& spent_id : block.mweb_block.GetSpentIDs()) {
            removeConflict(AnyOutputID{spent_id}, nullptr);
        }
    }

    lastRollingFeeUpdate = GetTime();
    blockSinceLastRollingFeeBump = true;

    if (disconnectpool) {
        // MWEB-only transactions aren't in block.vtx. If all kernels of one are mined again, it's confirmed and doesn't
        // have to be restored after the reorg. Trying it would fail and take its children out of the mempool.
        if (!block.mweb_block.IsNull() && !disconnectpool->queuedTx.empty()) {
            const auto block_kernels = block.mweb_block.GetKernelIDs();
            for (const CTransactionRef& tx : disconnectpool->queuedTx) {
                if (!tx->IsMWEBOnly()) continue;
                const auto tx_kernels = tx->mweb_tx.GetKernelIDs();
                if (std::includes(block_kernels.begin(), block_kernels.end(), tx_kernels.begin(), tx_kernels.end())) {
                    txs.push_back(tx);
                }
            }
        }
        disconnectpool->removeForBlock(txs);
    }
}

void CTxMemPool::_clear()
{
    vTxHashes.clear();
    mapTx.clear();
    mapNextTx.clear();
    mapTxOutputs_MWEB.clear();
    mapTxKernels_MWEB.clear();
    recentTxsByKernel.Clear();
    totalTxSize = 0;
    m_total_fee = 0;
    cachedInnerUsage = 0;
    lastRollingFeeUpdate = GetTime();
    blockSinceLastRollingFeeBump = false;
    rollingMinimumFeeRate = 0;
    ++nTransactionsUpdated;
}

void CTxMemPool::clear()
{
    LOCK(cs);
    _clear();
}

void CTxMemPool::check(const CCoinsViewCache& active_coins_tip, int64_t spendheight) const
{
    if (m_check_ratio == 0) return;

    if (GetRand(m_check_ratio) >= 1) return;

    AssertLockHeld(::cs_main);
    LOCK(cs);
    LogPrint(BCLog::MEMPOOL, "Checking mempool with %u transactions and %u inputs\n", (unsigned int)mapTx.size(), (unsigned int)mapNextTx.size());

    uint64_t checkTotal = 0;
    CAmount check_total_fee{0};
    uint64_t innerUsage = 0;
    uint64_t prev_ancestor_count{0};
    size_t check_mweb_outputs{0};
    size_t check_mweb_kernels{0};

    CCoinsViewCache mempoolDuplicate(const_cast<CCoinsViewCache*>(&active_coins_tip));

    for (const auto& it : GetSortedDepthAndScore()) {
        checkTotal += it->GetTxSize();
        check_total_fee += it->GetFee();
        innerUsage += it->DynamicMemoryUsage();
        const CTransaction& tx = it->GetTx();
        innerUsage += memusage::DynamicUsage(it->GetMemPoolParentsConst()) + memusage::DynamicUsage(it->GetMemPoolChildrenConst());
        CTxMemPoolEntry::Parents setParentCheck;
        for (const AnyInput& input : tx.GetInputs()) {
            // Check that every mempool transaction's inputs refer to available coins, or other mempool tx's.
            auto opt_it2 = GetIter(input.GetID());
            if (opt_it2) {
                auto it2 = *opt_it2;
                const CTransaction& tx2 = it2->GetTx();
                if (input.IsMWEB()) {
                    const auto parent_output_iter = mapTxOutputs_MWEB.find(input.ToMWEB());
                    assert(parent_output_iter != mapTxOutputs_MWEB.end());
                    assert(parent_output_iter->second == &tx2);
                    assert(tx2.mweb_tx.GetOutputIDs().count(input.ToMWEB()) == 1);
                } else {
                    const CTxIn& txin = input.GetTxIn();
                    assert(tx2.vout.size() > txin.prevout.n && !tx2.vout[txin.prevout.n].IsNull());
                }
                setParentCheck.insert(*it2);
            }
            // We are iterating through the mempool entries sorted in order by ancestor count.
            // All parents must have been checked before their children and their coins added to
            // the mempoolDuplicate coins cache.
            assert(mempoolDuplicate.HaveCoin(input.GetID()));
            // Check whether its inputs are marked in mapNextTx.
            auto it3 = mapNextTx.find(input.GetID());
            assert(it3 != mapNextTx.end());
            assert(it3->first == input.GetID());
            assert(it3->second == &tx);
        }
        auto comp = [](const CTxMemPoolEntry& a, const CTxMemPoolEntry& b) -> bool {
            return a.GetTx().GetHash() == b.GetTx().GetHash();
        };
        assert(setParentCheck.size() == it->GetMemPoolParentsConst().size());
        assert(std::equal(setParentCheck.begin(), setParentCheck.end(), it->GetMemPoolParentsConst().begin(), comp));
        // Verify ancestor state is correct.
        setEntries setAncestors;
        uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
        std::string dummy;
        CalculateMemPoolAncestors(*it, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy);
        uint64_t nCountCheck = setAncestors.size() + 1;
        uint64_t nSizeCheck = it->GetTxSize();
        uint64_t nMWEBWeightCheck = it->GetMWEBWeight();
        CAmount nFeesCheck = it->GetModifiedFee();
        int64_t nSigOpCheck = it->GetSigOpCost();

        for (txiter ancestorIt : setAncestors) {
            nSizeCheck += ancestorIt->GetTxSize();
            nMWEBWeightCheck += ancestorIt->GetMWEBWeight();
            nFeesCheck += ancestorIt->GetModifiedFee();
            nSigOpCheck += ancestorIt->GetSigOpCost();
        }

        assert(it->GetCountWithAncestors() == nCountCheck);
        assert(it->GetSizeWithAncestors() == nSizeCheck);
        assert(it->GetMWEBWeightWithAncestors() == nMWEBWeightCheck);
        assert(it->GetSigOpCostWithAncestors() == nSigOpCheck);
        assert(it->GetModFeesWithAncestors() == nFeesCheck);
        // Sanity check: we are walking in ascending ancestor count order.
        assert(prev_ancestor_count <= it->GetCountWithAncestors());
        prev_ancestor_count = it->GetCountWithAncestors();

        // Check children against mapNextTx
        CTxMemPoolEntry::Children setChildrenCheck;
        uint64_t child_sizes = 0;
        uint64_t child_mweb_weight = 0;
        for (const AnyOutput& output : it->GetTx().GetOutputs()) {
            if (output.IsMWEB()) {
                ++check_mweb_outputs;
                const auto mweb_output_iter = mapTxOutputs_MWEB.find(output.ToMWEBOutputID());
                assert(mweb_output_iter != mapTxOutputs_MWEB.end());
                assert(mweb_output_iter->second == &tx);
            }

            auto iter = mapNextTx.find(output.GetID());
            if (iter != mapNextTx.end()) {
                assert(iter->second != nullptr);
                txiter childit = mapTx.find(iter->second->GetHash());
                assert(childit != mapTx.end()); // mapNextTx points to in-mempool transactions
                if (setChildrenCheck.insert(*childit).second) {
                    child_sizes += childit->GetTxSize();
                    child_mweb_weight += childit->GetMWEBWeight();
                }
            }
        }

        assert(setChildrenCheck.size() == it->GetMemPoolChildrenConst().size());
        assert(std::equal(setChildrenCheck.begin(), setChildrenCheck.end(), it->GetMemPoolChildrenConst().begin(), comp));
        // Also check to make sure size is greater than sum with immediate children.
        // just a sanity check, not definitive that this calc is correct...
        assert(it->GetSizeWithDescendants() >= child_sizes + it->GetTxSize());
        assert(it->GetMWEBWeightWithDescendants() >= child_mweb_weight + it->GetMWEBWeight());

        // Check each kernel against mapTxKernels_MWEB
        for (const mw::Hash& kernel_id : tx.mweb_tx.GetKernelIDs()) {
            ++check_mweb_kernels;
            const auto mweb_kernel_iter = mapTxKernels_MWEB.find(kernel_id);
            assert(mweb_kernel_iter != mapTxKernels_MWEB.end());
            assert(mweb_kernel_iter->second == &tx);
        }

        TxValidationState dummy_state; // Not used. CheckTxInputs() should always pass
        CAmount txfee = 0;
        assert(!tx.IsCoinBase());
        assert(!tx.IsHogEx());
        assert(Consensus::CheckTxInputs(tx, dummy_state, mempoolDuplicate, spendheight, txfee));

        UpdateCoins(tx, mempoolDuplicate, MEMPOOL_HEIGHT);
    }
    for (auto it = mapNextTx.cbegin(); it != mapNextTx.cend(); it++) {
        assert(it->second != nullptr);
        uint256 hash = it->second->GetHash();
        indexed_transaction_set::const_iterator it2 = mapTx.find(hash);
        assert(it2 != mapTx.end());
        const CTransaction& tx = it2->GetTx();
        assert(&tx == it->second);
    }
    assert(mapTxOutputs_MWEB.size() == check_mweb_outputs);
    for (auto it = mapTxOutputs_MWEB.cbegin(); it != mapTxOutputs_MWEB.cend(); it++) {
        assert(it->second != nullptr);
        const uint256 hash = it->second->GetHash();
        indexed_transaction_set::const_iterator it2 = mapTx.find(hash);
        assert(it2 != mapTx.end());
        const CTransaction& tx = it2->GetTx();
        assert(&tx == it->second);
        assert(tx.mweb_tx.GetOutputIDs().count(it->first) == 1);
    }
    assert(mapTxKernels_MWEB.size() == check_mweb_kernels);
    for (auto it = mapTxKernels_MWEB.cbegin(); it != mapTxKernels_MWEB.cend(); it++) {
        assert(it->second != nullptr);
        const uint256 hash = it->second->GetHash();
        indexed_transaction_set::const_iterator it2 = mapTx.find(hash);
        assert(it2 != mapTx.end());
        const CTransaction& tx = it2->GetTx();
        assert(&tx == it->second);
        assert(tx.mweb_tx.GetKernelIDs().count(it->first) == 1);
    }

    assert(totalTxSize == checkTotal);
    assert(m_total_fee == check_total_fee);
    assert(innerUsage == cachedInnerUsage);
}

bool CTxMemPool::CompareDepthAndScore(const uint256& hasha, const uint256& hashb, bool wtxid)
{
    /* Return `true` if hasha should be considered sooner than hashb. Namely when:
     *   a is not in the mempool, but b is
     *   both are in the mempool and a has fewer ancestors than b
     *   both are in the mempool and a has a higher score than b
     */
    LOCK(cs);
    indexed_transaction_set::const_iterator j = wtxid ? get_iter_from_wtxid(hashb) : mapTx.find(hashb);
    if (j == mapTx.end()) return false;
    indexed_transaction_set::const_iterator i = wtxid ? get_iter_from_wtxid(hasha) : mapTx.find(hasha);
    if (i == mapTx.end()) return true;
    uint64_t counta = i->GetCountWithAncestors();
    uint64_t countb = j->GetCountWithAncestors();
    if (counta == countb) {
        return CompareTxMemPoolEntryByScore()(*i, *j);
    }
    return counta < countb;
}

namespace {
class DepthAndScoreComparator
{
public:
    bool operator()(const CTxMemPool::indexed_transaction_set::const_iterator& a, const CTxMemPool::indexed_transaction_set::const_iterator& b)
    {
        uint64_t counta = a->GetCountWithAncestors();
        uint64_t countb = b->GetCountWithAncestors();
        if (counta == countb) {
            return CompareTxMemPoolEntryByScore()(*a, *b);
        }
        return counta < countb;
    }
};
} // namespace

std::vector<CTxMemPool::indexed_transaction_set::const_iterator> CTxMemPool::GetSortedDepthAndScore() const
{
    std::vector<indexed_transaction_set::const_iterator> iters;
    AssertLockHeld(cs);

    iters.reserve(mapTx.size());

    for (indexed_transaction_set::iterator mi = mapTx.begin(); mi != mapTx.end(); ++mi) {
        iters.push_back(mi);
    }
    std::sort(iters.begin(), iters.end(), DepthAndScoreComparator());
    return iters;
}

void CTxMemPool::queryHashes(std::vector<uint256>& vtxid) const
{
    LOCK(cs);
    auto iters = GetSortedDepthAndScore();

    vtxid.clear();
    vtxid.reserve(mapTx.size());

    for (auto it : iters) {
        vtxid.push_back(it->GetTx().GetHash());
    }
}

static TxMempoolInfo GetInfo(CTxMemPool::indexed_transaction_set::const_iterator it) {
    return TxMempoolInfo{it->GetSharedTx(), it->GetTime(), it->GetFee(), it->GetTxSize(), it->GetMWEBWeight(), it->GetModifiedFee() - it->GetFee()};
}

std::vector<TxMempoolInfo> CTxMemPool::infoAll() const
{
    LOCK(cs);
    auto iters = GetSortedDepthAndScore();

    std::vector<TxMempoolInfo> ret;
    ret.reserve(mapTx.size());
    for (auto it : iters) {
        ret.push_back(GetInfo(it));
    }

    return ret;
}

CTransactionRef CTxMemPool::get(const uint256& hash) const
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = mapTx.find(hash);
    if (i == mapTx.end())
        return nullptr;
    return i->GetSharedTx();
}

TxMempoolInfo CTxMemPool::info(const GenTxid& gtxid) const
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = (gtxid.IsWtxid() ? get_iter_from_wtxid(gtxid.GetHash()) : mapTx.find(gtxid.GetHash()));
    if (i == mapTx.end())
        return TxMempoolInfo();
    return GetInfo(i);
}

void CTxMemPool::PrioritiseTransaction(const uint256& hash, const CAmount& nFeeDelta)
{
    {
        LOCK(cs);
        CAmount &delta = mapDeltas[hash];
        delta = SaturatingAdd(delta, nFeeDelta);
        txiter it = mapTx.find(hash);
        if (it != mapTx.end()) {
            mapTx.modify(it, [&nFeeDelta](CTxMemPoolEntry& e) { e.UpdateModifiedFee(nFeeDelta); });
            // Now update all ancestors' modified fees with descendants
            setEntries setAncestors;
            uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
            std::string dummy;
            CalculateMemPoolAncestors(*it, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
            for (txiter ancestorIt : setAncestors) {
                mapTx.modify(ancestorIt, [=](CTxMemPoolEntry& e){ e.UpdateDescendantState(0, nFeeDelta, 0, 0);});
            }
            // Now update all descendants' modified fees with ancestors
            setEntries setDescendants;
            CalculateDescendants(it, setDescendants);
            setDescendants.erase(it);
            for (txiter descendantIt : setDescendants) {
                mapTx.modify(descendantIt, [=](CTxMemPoolEntry& e){ e.UpdateAncestorState(0, nFeeDelta, 0, 0, 0); });
            }
            ++nTransactionsUpdated;
        }
    }
    LogPrintf("PrioritiseTransaction: %s fee += %s\n", hash.ToString(), FormatMoney(nFeeDelta));
}

void CTxMemPool::ApplyDelta(const uint256& hash, CAmount &nFeeDelta) const
{
    AssertLockHeld(cs);
    std::map<uint256, CAmount>::const_iterator pos = mapDeltas.find(hash);
    if (pos == mapDeltas.end())
        return;
    const CAmount &delta = pos->second;
    nFeeDelta += delta;
}

void CTxMemPool::ClearPrioritisation(const uint256& hash)
{
    AssertLockHeld(cs);
    mapDeltas.erase(hash);
}

const CTransaction* CTxMemPool::GetConflictTx(const AnyOutputID& input_id) const
{
    const auto it = mapNextTx.find(input_id);
    return it == mapNextTx.end() ? nullptr : it->second;
}

std::optional<CTxMemPool::txiter> CTxMemPool::GetIter(const uint256& txid) const
{
    auto it = mapTx.find(txid);
    if (it != mapTx.end()) return it;
    return std::nullopt;
}

std::optional<CTxMemPool::txiter> CTxMemPool::GetIter(const AnyOutputID& input_id) const
{
    if (input_id.IsMWEB()) {
        auto iter = mapTxOutputs_MWEB.find(input_id.ToMWEB());
        if (iter != mapTxOutputs_MWEB.end()) {
            return GetIter(iter->second->GetHash());
        }
    } else {
        return GetIter(input_id.ToOutPoint().hash);
    }

    return std::nullopt;
}

CTxMemPool::setEntries CTxMemPool::GetIterSet(const std::set<uint256>& hashes) const
{
    CTxMemPool::setEntries ret;
    for (const auto& h : hashes) {
        const auto mi = GetIter(h);
        if (mi) ret.insert(*mi);
    }
    return ret;
}

bool CTxMemPool::HasNoInputsOf(const CTransaction &tx) const
{
    for (const AnyInput& input : tx.GetInputs()) {
        if (input.IsMWEB()) {
            if (mapTxOutputs_MWEB.find(input.ToMWEB()) != mapTxOutputs_MWEB.end()) {
                return false;
            }
        } else if (exists(GenTxid::Txid(input.GetTxIn().prevout.hash))) {
            return false;
        }
    }

    return true;
}

CCoinsViewMemPool::CCoinsViewMemPool(CCoinsView* baseIn, const CTxMemPool& mempoolIn) : CCoinsViewBacked(baseIn), mempool(mempoolIn) { }

bool CCoinsViewMemPool::GetCoin(const COutPoint &outpoint, Coin &coin) const {
    // Check to see if the inputs are made available by another tx in the package.
    // These Coins would not be available in the underlying CoinsView.
    if (auto it = m_temp_added.find(outpoint); it != m_temp_added.end()) {
        coin = it->second;
        return true;
    }

    // If an entry in the mempool exists, always return that one, as it's guaranteed to never
    // conflict with the underlying cache, and it cannot have pruned entries (as it contains full)
    // transactions. First checking the underlying cache risks returning a pruned entry instead.
    CTransactionRef ptx = mempool.get(outpoint.hash);
    if (ptx) {
        if (outpoint.n < ptx->vout.size()) {
            coin = Coin(ptx->vout[outpoint.n], MEMPOOL_HEIGHT, false, false);
            return true;
        } else {
            return false;
        }
    }
    return base->GetCoin(outpoint, coin);
}

void CCoinsViewMemPool::PackageAddTransaction(const CTransactionRef& tx)
{
    for (const AnyOutput& output : tx->GetOutputs()) {
        if (output.IsMWEB()) {
            m_temp_added_mweb.emplace(
                output.ToMWEBOutputID(),
                std::make_shared<mw::Coin>(mw::Coin::ForMempool(output.ToMWEBOutput())));
        } else {
            m_temp_added.emplace(output.ToOutPoint(), Coin(output.GetTxOut(), MEMPOOL_HEIGHT, false, false));
        }
    }
}

bool CCoinsViewMemPool::HaveCoin(const AnyOutputID& output_id) const
{
    if (output_id.IsMWEB()) {
        if (m_temp_added_mweb.find(output_id.ToMWEB()) != m_temp_added_mweb.end()) {
            return true;
        }

        if (mempool.mapNextTx.find(output_id) != mempool.mapNextTx.end()) {
            return false;
        }

        auto iter = mempool.mapTxOutputs_MWEB.find(output_id.ToMWEB());
        if (iter != mempool.mapTxOutputs_MWEB.end()) {
            assert(mempool.mapTx.count(iter->second->GetHash()) > 0);
            return true;
        }

        auto mweb_view = GetMWEBView();
        return mweb_view && mweb_view->HasCoin(output_id.ToMWEB());
    } else {
        return base->HaveCoin(output_id);
    }
}

bool CCoinsViewMemPool::GetMWEBCoin(const mw::Hash& output_id, mw::Coin::CPtr& coin) const
{
    if (auto coin_iter = m_temp_added_mweb.find(output_id); coin_iter != m_temp_added_mweb.end()) {
        coin = coin_iter->second;
        return true;
    }

    if (mempool.mapNextTx.find(output_id) != mempool.mapNextTx.end()) {
        return false;
    }

    auto iter = mempool.mapTxOutputs_MWEB.find(output_id);
    if (iter != mempool.mapTxOutputs_MWEB.end()) {
        //assert(mempool.mapTx.count(iter->second->GetHash()) > 0);
        //assert(!iter->second->mweb_tx.IsNull());
        mw::Output output;
        if (iter->second->mweb_tx.GetOutput(output_id, output)) {
            coin = std::make_shared<mw::Coin>(mw::Coin::ForMempool(std::move(output)));
            return true;
        }

        return false;
    }

    auto mweb_view = GetMWEBView();
    if (!mweb_view) return false;
    coin = mweb_view->GetCoin(output_id);
    return coin != nullptr;
}

size_t CTxMemPool::DynamicMemoryUsage() const {
    LOCK(cs);
    // Estimate the overhead of mapTx to be 15 pointers + an allocation, as no exact formula for boost::multi_index_contained is implemented.
    return memusage::MallocUsage(sizeof(CTxMemPoolEntry) + 15 * sizeof(void*)) * mapTx.size() + memusage::DynamicUsage(mapNextTx) + memusage::DynamicUsage(mapTxOutputs_MWEB) + memusage::DynamicUsage(mapTxKernels_MWEB) + memusage::DynamicUsage(mapDeltas) + memusage::DynamicUsage(vTxHashes) + cachedInnerUsage + recentTxsByKernel.DynamicMemoryUsage();
}

void CTxMemPool::RemoveUnbroadcastTx(const uint256& txid, const bool unchecked) {
    LOCK(cs);

    if (m_unbroadcast_txids.erase(txid))
    {
        LogPrint(BCLog::MEMPOOL, "Removed %i from set of unbroadcast txns%s\n", txid.GetHex(), (unchecked ? " before confirmation that txn was sent out" : ""));
    }
}

void CTxMemPool::RemoveStaged(setEntries &stage, bool updateDescendants, MemPoolRemovalReason reason) {
    AssertLockHeld(cs);
    UpdateForRemoveFromMempool(stage, updateDescendants);
    for (txiter it : stage) {
        removeUnchecked(it, reason);
    }
}

int CTxMemPool::Expire(std::chrono::seconds time)
{
    AssertLockHeld(cs);
    indexed_transaction_set::index<entry_time>::type::iterator it = mapTx.get<entry_time>().begin();
    setEntries toremove;
    while (it != mapTx.get<entry_time>().end() && it->GetTime() < time) {
        toremove.insert(mapTx.project<0>(it));
        it++;
    }
    setEntries stage;
    for (txiter removeit : toremove) {
        CalculateDescendants(removeit, stage);
    }
    RemoveStaged(stage, false, MemPoolRemovalReason::EXPIRY);
    return stage.size();
}

void CTxMemPool::addUnchecked(const CTxMemPoolEntry &entry, bool validFeeEstimate)
{
    setEntries setAncestors;
    uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
    std::string dummy;
    CalculateMemPoolAncestors(entry, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy);
    return addUnchecked(entry, setAncestors, validFeeEstimate);
}

void CTxMemPool::UpdateChild(txiter entry, txiter child, bool add)
{
    AssertLockHeld(cs);
    CTxMemPoolEntry::Children s;
    if (add && entry->GetMemPoolChildren().insert(*child).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && entry->GetMemPoolChildren().erase(*child)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

void CTxMemPool::UpdateParent(txiter entry, txiter parent, bool add)
{
    AssertLockHeld(cs);
    CTxMemPoolEntry::Parents s;
    if (add && entry->GetMemPoolParents().insert(*parent).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && entry->GetMemPoolParents().erase(*parent)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

CFeeRate CTxMemPool::GetMinFee(size_t sizelimit) const {
    LOCK(cs);
    if (!blockSinceLastRollingFeeBump || rollingMinimumFeeRate == 0)
        return CFeeRate(llround(rollingMinimumFeeRate));

    int64_t time = GetTime();
    if (time > lastRollingFeeUpdate + 10) {
        double halflife = ROLLING_FEE_HALFLIFE;
        if (DynamicMemoryUsage() < sizelimit / 4)
            halflife /= 4;
        else if (DynamicMemoryUsage() < sizelimit / 2)
            halflife /= 2;

        rollingMinimumFeeRate = rollingMinimumFeeRate / pow(2.0, (time - lastRollingFeeUpdate) / halflife);
        lastRollingFeeUpdate = time;

        if (rollingMinimumFeeRate < (double)m_incremental_relay_feerate.GetFeePerK() / 2) {
            rollingMinimumFeeRate = 0;
            return CFeeRate(0);
        }
    }
    return std::max(CFeeRate(llround(rollingMinimumFeeRate)), m_incremental_relay_feerate);
}

void CTxMemPool::trackPackageRemoved(const CFeeRate& rate) {
    AssertLockHeld(cs);
    if (rate.GetFeePerK() > rollingMinimumFeeRate) {
        rollingMinimumFeeRate = rate.GetFeePerK();
        blockSinceLastRollingFeeBump = false;
    }
}

void CTxMemPool::TrimToSize(size_t sizelimit, std::vector<COutPoint>* pvNoSpendsRemaining) {
    AssertLockHeld(cs);

    // Transactions removed for a block or a reorg are only kept to restore
    // them after a reorg. Give their memory back before evicting an
    // unconfirmed one.
    while (DynamicMemoryUsage() > sizelimit && recentTxsByKernel.EvictOldest()) {}

    unsigned nTxnRemoved = 0;
    CFeeRate maxFeeRateRemoved(0);
    while (!mapTx.empty() && DynamicMemoryUsage() > sizelimit) {
        indexed_transaction_set::index<descendant_score>::type::iterator it = mapTx.get<descendant_score>().begin();

        // We set the new mempool min fee to the feerate of the removed set, plus the
        // "minimum reasonable fee rate" (ie some value under which we consider txn
        // to have 0 fee). This way, we don't allow txn to enter mempool with feerate
        // equal to txn which were removed with no block in between.
        CFeeRate removed(it->GetModFeesWithDescendants(), it->GetSizeWithDescendants(), it->GetMWEBWeightWithDescendants());
        removed += m_incremental_relay_feerate;
        trackPackageRemoved(removed);
        maxFeeRateRemoved = std::max(maxFeeRateRemoved, removed);

        setEntries stage;
        CalculateDescendants(mapTx.project<0>(it), stage);
        nTxnRemoved += stage.size();

        std::vector<CTransaction> txn;
        if (pvNoSpendsRemaining) {
            txn.reserve(stage.size());
            for (txiter iter : stage)
                txn.push_back(iter->GetTx());
        }
        RemoveStaged(stage, false, MemPoolRemovalReason::SIZELIMIT);
        if (pvNoSpendsRemaining) {
            for (const CTransaction& tx : txn) {
                for (const CTxIn& txin : tx.vin) {
                    if (exists(GenTxid::Txid(txin.prevout.hash))) continue;
                    pvNoSpendsRemaining->push_back(txin.prevout);
                }
            }
        }
    }

    if (maxFeeRateRemoved > CFeeRate(0)) {
        LogPrint(BCLog::MEMPOOL, "Removed %u txn, rolling minimum fee bumped to %s\n", nTxnRemoved, maxFeeRateRemoved.ToString());
    }
}

uint64_t CTxMemPool::CalculateDescendantMaximum(txiter entry) const {
    // find parent with highest descendant count
    std::vector<txiter> candidates;
    setEntries counted;
    candidates.push_back(entry);
    uint64_t maximum = 0;
    while (candidates.size()) {
        txiter candidate = candidates.back();
        candidates.pop_back();
        if (!counted.insert(candidate).second) continue;
        const CTxMemPoolEntry::Parents& parents = candidate->GetMemPoolParentsConst();
        if (parents.size() == 0) {
            maximum = std::max(maximum, candidate->GetCountWithDescendants());
        } else {
            for (const CTxMemPoolEntry& i : parents) {
                candidates.push_back(mapTx.iterator_to(i));
            }
        }
    }
    return maximum;
}

void CTxMemPool::GetTransactionAncestry(const uint256& txid, size_t& ancestors, size_t& descendants, size_t* const ancestorsize, CAmount* const ancestorfees, size_t* const ancestor_mweb_weight) const {
    LOCK(cs);
    auto it = mapTx.find(txid);
    ancestors = descendants = 0;
    if (it != mapTx.end()) {
        ancestors = it->GetCountWithAncestors();
        if (ancestorsize) *ancestorsize = it->GetSizeWithAncestors();
        if (ancestorfees) *ancestorfees = it->GetModFeesWithAncestors();
        if (ancestor_mweb_weight) *ancestor_mweb_weight = it->GetMWEBWeightWithAncestors();
        descendants = CalculateDescendantMaximum(it);
    }
}

bool CTxMemPool::GetLoadTried() const
{
    LOCK(cs);
    return m_load_tried;
}

void CTxMemPool::SetLoadTried(bool load_tried)
{
    LOCK(cs);
    m_load_tried = load_tried;
}
