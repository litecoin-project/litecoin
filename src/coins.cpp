// Copyright (c) 2012-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <lip005_view.h>

#include <consensus/consensus.h>
#include <logging.h>
#include <random.h>
#include <util/trace.h>
#include <version.h>

#include <stdexcept>

bool CCoinsView::GetCoin(const COutPoint &outpoint, Coin &coin) const { return false; }
uint256 CCoinsView::GetBestBlock() const { return uint256(); }
std::vector<uint256> CCoinsView::GetHeadBlocks() const { return std::vector<uint256>(); }
bool CCoinsView::BatchWrite(CCoinsMap& mapCoins, const uint256& hashBlock, const mw::CoinsViewCache::Ptr& derivedView, lip005::Batch*) { return false; }
std::unique_ptr<CCoinsViewCursor> CCoinsView::Cursor() const { return nullptr; }

bool CCoinsView::HaveCoin(const AnyOutputID& output_id) const
{
    if (output_id.IsMWEB()) {
        auto mweb_view = GetMWEBView();
        if (!mweb_view) {
            return false;
        }
        return GetMWEBView()->HasCoin(output_id.ToMWEB());
    } else {
        Coin coin;
        return GetCoin(output_id.ToOutPoint(), coin);
    }
}

CCoinsViewBacked::CCoinsViewBacked(CCoinsView *viewIn) : base(viewIn) { }
bool CCoinsViewBacked::GetCoin(const COutPoint &outpoint, Coin &coin) const { return base->GetCoin(outpoint, coin); }
bool CCoinsViewBacked::HaveCoin(const AnyOutputID& output_id) const { return base->HaveCoin(output_id); }
uint256 CCoinsViewBacked::GetBestBlock() const { return base->GetBestBlock(); }
std::vector<uint256> CCoinsViewBacked::GetHeadBlocks() const { return base->GetHeadBlocks(); }
void CCoinsViewBacked::SetBackend(CCoinsView &viewIn) { base = &viewIn; }
bool CCoinsViewBacked::BatchWrite(CCoinsMap& mapCoins, const uint256& hashBlock, const mw::CoinsViewCache::Ptr& derivedView, lip005::Batch* peg) { return base->BatchWrite(mapCoins, hashBlock, derivedView, peg); }
std::unique_ptr<CCoinsViewCursor> CCoinsViewBacked::Cursor() const { return base->Cursor(); }
size_t CCoinsViewBacked::EstimateSize() const { return base->EstimateSize(); }
mw::ICoinsView::Ptr CCoinsViewBacked::GetMWEBView() const { return base->GetMWEBView(); }
bool CCoinsViewBacked::GetMWEBCoin(const mw::Hash& output_id, mw::Coin::CPtr& coin) const { return base->GetMWEBCoin(output_id, coin); }

CCoinsViewCache::CCoinsViewCache(CCoinsView* baseIn) : CCoinsViewBacked(baseIn), cachedCoinsUsage(0), mweb_view(baseIn->GetMWEBView() ? std::make_shared<mw::CoinsViewCache>(baseIn->GetMWEBView()) : nullptr) { }

static size_t ClosedUsage(const std::map<uint64_t, std::set<uint256>>& closed)
{
    size_t bytes = memusage::DynamicUsage(closed);
    for (const auto& [height, ids] : closed) bytes += memusage::DynamicUsage(ids);
    return bytes;
}

static size_t BundleUsage(const lip005::BundleState& bundle)
{
    // Charge the maximum decoded destination per entry without walking all
    // withdrawal scripts every time the node checks cache pressure.
    return memusage::DynamicUsage(bundle.payload) + memusage::DynamicUsage(bundle.payload->entries) +
           bundle.payload->entries.size() * memusage::MallocUsage(34);
}

static size_t RegistrationUsage(const std::map<uint256, lip005::RegistrationState>& registrations)
{
    size_t bytes = memusage::DynamicUsage(registrations);
    for (const auto& [id, reg] : registrations) {
        bytes += memusage::MallocUsage(reg.proposal.name.capacity() + 1) +
                 memusage::DynamicUsage(reg.pending) + ClosedUsage(reg.closed);
        for (const auto& bundle : reg.pending) bytes += BundleUsage(bundle);
        if (reg.authorized) bytes += BundleUsage(*reg.authorized);
    }
    return bytes;
}

static size_t UndoUsage(const lip005::Undo& undo)
{
    size_t bytes = memusage::DynamicUsage(undo.created) + RegistrationUsage(undo.removed) +
                   memusage::DynamicUsage(undo.changed);
    for (const auto& [id, delta] : undo.changed) {
        bytes += memusage::DynamicUsage(delta.scores) + ClosedUsage(delta.closed);
        if (!delta.contest) continue;
        const auto& contest = *delta.contest;
        bytes += memusage::DynamicUsage(contest.pending) + memusage::DynamicUsage(contest.removed);
        for (const auto& bundle : contest.removed) bytes += BundleUsage(bundle);
        if (contest.authorized) bytes += BundleUsage(*contest.authorized);
    }
    return bytes;
}

void lip005::Batch::SetUndo(const uint256& block, std::optional<UndoRecord> record)
{
    dirty = true;
    // Cache only nested allocations. The outer map already accounts for
    // inline UndoRecords and for the tombstones left by disconnects.
    auto& entry = undo[block];
    if (entry) undo_usage -= UndoUsage(entry->undo);
    entry = std::move(record);
    if (entry) undo_usage += UndoUsage(entry->undo);
}

static size_t PegUsage(const lip005::Batch& peg)
{
    return memusage::DynamicUsage(peg.undo) + peg.undo_usage + memusage::DynamicUsage(peg.tip) +
           (peg.tip ? RegistrationUsage(peg.tip->state.registrations) : 0);
}

size_t CCoinsViewCache::DynamicMemoryUsage() const {
    return memusage::DynamicUsage(cacheCoins) + cachedCoinsUsage +
        memusage::DynamicUsage(mweb_view) + (mweb_view ? mweb_view->DynamicMemoryUsage() : 0) +
        memusage::DynamicUsage(m_lip005) + (m_lip005 ? PegUsage(*m_lip005) : 0);
}

CCoinsMap::iterator CCoinsViewCache::FetchCoin(const COutPoint &outpoint) const {
    CCoinsMap::iterator it = cacheCoins.find(outpoint);
    if (it != cacheCoins.end())
        return it;
    Coin tmp;
    if (!base->GetCoin(outpoint, tmp))
        return cacheCoins.end();
    CCoinsMap::iterator ret = cacheCoins.emplace(std::piecewise_construct, std::forward_as_tuple(outpoint), std::forward_as_tuple(std::move(tmp))).first;
    if (ret->second.coin.IsSpent()) {
        // The parent only has an empty entry for this outpoint; we can consider our
        // version as fresh.
        ret->second.flags = CCoinsCacheEntry::FRESH;
    }
    cachedCoinsUsage += ret->second.coin.DynamicMemoryUsage();
    return ret;
}

bool CCoinsViewCache::GetCoin(const COutPoint &outpoint, Coin& coin) const {
    CCoinsMap::const_iterator it = FetchCoin(outpoint);
    if (it != cacheCoins.end()) {
        coin = it->second.coin;
        return !coin.IsSpent();
    }
    return false;
}

void CCoinsViewCache::AddCoin(const COutPoint &outpoint, Coin&& coin, bool possible_overwrite) {
    assert(!coin.IsSpent());
    if (coin.out.scriptPubKey.IsUnspendable()) return;
    CCoinsMap::iterator it;
    bool inserted;
    std::tie(it, inserted) = cacheCoins.emplace(std::piecewise_construct, std::forward_as_tuple(outpoint), std::tuple<>());
    bool fresh = false;
    if (!inserted) {
        cachedCoinsUsage -= it->second.coin.DynamicMemoryUsage();
    }
    if (!possible_overwrite) {
        if (!it->second.coin.IsSpent()) {
            throw std::logic_error("Attempted to overwrite an unspent coin (when possible_overwrite is false)");
        }
        // If the coin exists in this cache as a spent coin and is DIRTY, then
        // its spentness hasn't been flushed to the parent cache. We're
        // re-adding the coin to this cache now but we can't mark it as FRESH.
        // If we mark it FRESH and then spend it before the cache is flushed
        // we would remove it from this cache and would never flush spentness
        // to the parent cache.
        //
        // Re-adding a spent coin can happen in the case of a re-org (the coin
        // is 'spent' when the block adding it is disconnected and then
        // re-added when it is also added in a newly connected block).
        //
        // If the coin doesn't exist in the current cache, or is spent but not
        // DIRTY, then it can be marked FRESH.
        fresh = !(it->second.flags & CCoinsCacheEntry::DIRTY);
    }
    it->second.coin = std::move(coin);
    it->second.flags |= CCoinsCacheEntry::DIRTY | (fresh ? CCoinsCacheEntry::FRESH : 0);
    cachedCoinsUsage += it->second.coin.DynamicMemoryUsage();
    TRACE5(utxocache, add,
           outpoint.hash.data(),
           (uint32_t)outpoint.n,
           (uint32_t)it->second.coin.nHeight,
           (int64_t)it->second.coin.out.nValue,
           (bool)it->second.coin.IsCoinBase());
}

void CCoinsViewCache::EmplaceCoinInternalDANGER(COutPoint&& outpoint, Coin&& coin) {
    cachedCoinsUsage += coin.DynamicMemoryUsage();
    cacheCoins.emplace(
        std::piecewise_construct,
        std::forward_as_tuple(std::move(outpoint)),
        std::forward_as_tuple(std::move(coin), CCoinsCacheEntry::DIRTY));
}

void AddCoins(CCoinsViewCache& cache, const CTransaction &tx, int nHeight, bool check_for_overwrite) {
    bool fCoinbase = tx.IsCoinBase();
    size_t i = 0;
    for (const AnyOutput& output : tx.GetOutputs()) {
        // MWEB: The first output in the HogEx transaction is the HogAddr.
        // The HogAddr is always spent in the next HogEx, so should not be subjected to pegout maturity rules.
        bool fPegout = tx.IsHogEx() && i > 0;

        // Coinbase transactions can always be overwritten, in order to correctly
        // deal with the pre-BIP30 occurrences of duplicate coinbase transactions.
        bool overwrite = check_for_overwrite ? cache.HaveCoin(output.GetID()) : fCoinbase;

        if (output.IsMWEB()) {
            cache.GetMWEBCacheView()->AddCoin(nHeight, output.ToMWEBOutput());
        } else {
            cache.AddCoin(output.ToOutPoint(), Coin(output.GetTxOut(), nHeight, fCoinbase, fPegout), overwrite);
        }
        ++i;
    }
}

bool CCoinsViewCache::SpendCoin(const COutPoint &outpoint, Coin* moveout) {
    CCoinsMap::iterator it = FetchCoin(outpoint);
    if (it == cacheCoins.end()) return false;
    cachedCoinsUsage -= it->second.coin.DynamicMemoryUsage();
    TRACE5(utxocache, spent,
           outpoint.hash.data(),
           (uint32_t)outpoint.n,
           (uint32_t)it->second.coin.nHeight,
           (int64_t)it->second.coin.out.nValue,
           (bool)it->second.coin.IsCoinBase());
    if (moveout) {
        *moveout = std::move(it->second.coin);
    }
    if (it->second.flags & CCoinsCacheEntry::FRESH) {
        cacheCoins.erase(it);
    } else {
        it->second.flags |= CCoinsCacheEntry::DIRTY;
        it->second.coin.Clear();
    }
    return true;
}

static const Coin coinEmpty;

const Coin& CCoinsViewCache::AccessCoin(const COutPoint &outpoint) const {
    CCoinsMap::const_iterator it = FetchCoin(outpoint);
    if (it == cacheCoins.end()) {
        return coinEmpty;
    } else {
        return it->second.coin;
    }
}

bool CCoinsViewCache::HaveCoin(const AnyOutputID& output_id) const {
    if (output_id.IsMWEB()) {
        auto mweb_cache = GetMWEBCacheView();
        if (mweb_cache) {
            if (mweb_cache->HasCoinInCache(output_id.ToMWEB())) {
                return true;
            }

            if (mweb_cache->HasSpendInCache(output_id.ToMWEB())) {
                return false;
            }
        }

        return base->HaveCoin(output_id);
    } else {
        CCoinsMap::const_iterator it = FetchCoin(output_id.ToOutPoint());
        return (it != cacheCoins.end() && !it->second.coin.IsSpent());
    }
}

bool CCoinsViewCache::GetMWEBCoin(const mw::Hash& output_id, mw::Coin::CPtr& coin) const {
    auto mweb_cache = GetMWEBCacheView();
    if (mweb_cache == nullptr) {
        return false;
    }

    if (mweb_cache->HasCoinInCache(output_id)) {
        coin = mweb_cache->GetCoin(output_id);
        assert(coin != nullptr);
        return true;
    }

    if (mweb_cache->HasSpendInCache(output_id)) {
        return false;
    }

    return base->GetMWEBCoin(output_id, coin);
}

bool CCoinsViewCache::HaveCoinInCache(const AnyOutputID& output_id) const {
    if (output_id.IsOutPoint()) {
        CCoinsMap::const_iterator it = cacheCoins.find(output_id.ToOutPoint());
        return (it != cacheCoins.end() && !it->second.coin.IsSpent());
    }

    return false;
}

uint256 CCoinsViewCache::GetBestBlock() const {
    if (hashBlock.IsNull())
        hashBlock = base->GetBestBlock();
    return hashBlock;
}


void CCoinsViewCache::SetBackend(CCoinsView& viewIn) {
    base = &viewIn;
    m_lip005.reset();
    mweb_view = viewIn.GetMWEBView() ? std::make_shared<mw::CoinsViewCache>(viewIn.GetMWEBView()) : nullptr;
}

std::shared_ptr<const lip005::Snapshot> CCoinsViewCache::GetLIP005Snapshot() const
{
    if (!m_lip005) m_lip005 = std::make_shared<lip005::Batch>();
    if (!m_lip005->tip) m_lip005->tip = base->GetLIP005Snapshot();
    return m_lip005->tip;
}

bool CCoinsViewCache::GetLIP005Undo(const uint256& block, lip005::UndoRecord& record) const
{
    if (m_lip005) {
        const auto it = m_lip005->undo.find(block);
        if (it != m_lip005->undo.end()) {
            if (!it->second) return false;
            record = *it->second;
            return true;
        }
    }
    return base->GetLIP005Undo(block, record);
}

const lip005::State& CCoinsViewCache::GetLIP005State() const
{
    auto tip = GetLIP005Snapshot();
    if (!tip || tip->version != 1) throw std::runtime_error("LIP005 state unavailable");
    return tip->state;
}

void CCoinsViewCache::SetLIP005State(lip005::State state, const uint256& network, int activation, int height,
                                    const uint256& block, const uint256& parent)
{
    if (height > 0) {
        // Only genesis can initialize a peg without a parent snapshot.
        lip005::UndoRecord record{parent, height, lip005::MakeUndo(GetLIP005State(), state), {}};
        record.checksum = record.Checksum(block);
        m_lip005->SetUndo(block, std::move(record));
    } else if (!m_lip005) {
        m_lip005 = std::make_shared<lip005::Batch>();
    }
    m_lip005->dirty = true;
    m_lip005->tip = std::make_shared<const lip005::Snapshot>(
        lip005::Snapshot{1, network, activation, height, block, std::move(state)});
}

void CCoinsViewCache::PruneLIP005Undo(const uint256& block)
{
    // An erasure travels in the same batch as the advancing tip. Do not
    // discard old-branch undo until replay can start at the new durable tip.
    const auto tip = GetLIP005Snapshot();
    if (tip && tip->version == 1) m_lip005->SetUndo(block, std::nullopt);
}

bool CCoinsViewCache::UndoLIP005(const uint256& block, const uint256& parent, int height)
{
    const auto tip = GetLIP005Snapshot();
    lip005::UndoRecord record;
    if (!tip || tip->version != 1 || tip->block != block || tip->height != height || height <= 0 ||
        !GetLIP005Undo(block, record) || record.height != height || record.parent != parent ||
        record.checksum != record.Checksum(block)) return false;
    auto previous = std::make_shared<lip005::Snapshot>(*tip);
    if (!lip005::ApplyUndo(previous->state, record.undo)) return false;
    previous->height--;
    previous->block = parent;
    m_lip005->SetUndo(block, std::nullopt);
    m_lip005->tip = std::move(previous);
    return true;
}

void CCoinsViewCache::SetBestBlock(const uint256 &hashBlockIn) {
    hashBlock = hashBlockIn;
}

bool CCoinsViewCache::BatchWrite(CCoinsMap &mapCoins, const uint256 &hashBlockIn, const mw::CoinsViewCache::Ptr& derivedView, lip005::Batch* peg) {
    if (peg && peg->tip && peg->tip->block != hashBlockIn) return false;
    for (CCoinsMap::iterator it = mapCoins.begin(); it != mapCoins.end(); it = mapCoins.erase(it)) {
        // Ignore non-dirty entries (optimization).
        if (!(it->second.flags & CCoinsCacheEntry::DIRTY)) {
            continue;
        }
        CCoinsMap::iterator itUs = cacheCoins.find(it->first);
        if (itUs == cacheCoins.end()) {
            // The parent cache does not have an entry, while the child cache does.
            // We can ignore it if it's both spent and FRESH in the child
            if (!(it->second.flags & CCoinsCacheEntry::FRESH && it->second.coin.IsSpent())) {
                // Create the coin in the parent cache, move the data up
                // and mark it as dirty.
                CCoinsCacheEntry& entry = cacheCoins[it->first];
                entry.coin = std::move(it->second.coin);
                cachedCoinsUsage += entry.coin.DynamicMemoryUsage();
                entry.flags = CCoinsCacheEntry::DIRTY;
                // We can mark it FRESH in the parent if it was FRESH in the child
                // Otherwise it might have just been flushed from the parent's cache
                // and already exist in the grandparent
                if (it->second.flags & CCoinsCacheEntry::FRESH) {
                    entry.flags |= CCoinsCacheEntry::FRESH;
                }
            }
        } else {
            // Found the entry in the parent cache
            if ((it->second.flags & CCoinsCacheEntry::FRESH) && !itUs->second.coin.IsSpent()) {
                // The coin was marked FRESH in the child cache, but the coin
                // exists in the parent cache. If this ever happens, it means
                // the FRESH flag was misapplied and there is a logic error in
                // the calling code.
                throw std::logic_error("FRESH flag misapplied to coin that exists in parent cache");
            }

            if ((itUs->second.flags & CCoinsCacheEntry::FRESH) && it->second.coin.IsSpent()) {
                // The grandparent cache does not have an entry, and the coin
                // has been spent. We can just delete it from the parent cache.
                cachedCoinsUsage -= itUs->second.coin.DynamicMemoryUsage();
                cacheCoins.erase(itUs);
            } else {
                // A normal modification.
                cachedCoinsUsage -= itUs->second.coin.DynamicMemoryUsage();
                itUs->second.coin = std::move(it->second.coin);
                cachedCoinsUsage += itUs->second.coin.DynamicMemoryUsage();
                itUs->second.flags |= CCoinsCacheEntry::DIRTY;
                // NOTE: It isn't safe to mark the coin as FRESH in the parent
                // cache. If it already existed and was spent in the parent
                // cache then marking it FRESH would prevent that spentness
                // from being flushed to the grandparent.
            }
        }
    }

    // MWEB: Flushes mweb coins
    if (derivedView != nullptr) {
        derivedView->Flush(nullptr);
    }

    if (peg && peg->tip) {
        if (!m_lip005) m_lip005 = std::make_shared<lip005::Batch>();
        m_lip005->dirty = true;
        m_lip005->tip = peg->tip;
        for (auto& [block, record] : peg->undo) m_lip005->SetUndo(block, std::move(record));
    }
    hashBlock = hashBlockIn;
    return true;
}

bool CCoinsViewCache::Flush() {
    // A read alone must never write a rejected snapshot back to the database.
    auto* peg = m_lip005 && m_lip005->dirty ? m_lip005.get() : nullptr;
    bool fOk = base->BatchWrite(cacheCoins, hashBlock, mweb_view, peg);
    if (fOk) m_lip005.reset();
    cacheCoins.clear();
    cachedCoinsUsage = 0;
    return fOk;
}

void CCoinsViewCache::Uncache(const AnyOutputID& output_id)
{
    if (output_id.IsOutPoint()) {
        const COutPoint& outpoint = output_id.ToOutPoint();
        CCoinsMap::iterator it = cacheCoins.find(outpoint);
        if (it != cacheCoins.end() && it->second.flags == 0) {
            cachedCoinsUsage -= it->second.coin.DynamicMemoryUsage();
            TRACE5(utxocache, uncache,
                   outpoint.hash.data(),
                   (uint32_t)outpoint.n,
                   (uint32_t)it->second.coin.nHeight,
                   (int64_t)it->second.coin.out.nValue,
                   (bool)it->second.coin.IsCoinBase());
            cacheCoins.erase(it);
        }
    }
}

unsigned int CCoinsViewCache::GetCacheSize() const {
    return cacheCoins.size();
}

bool CCoinsViewCache::HaveInputs(const CTransaction& tx) const
{
    if (!tx.IsCoinBase()) {
        for (const AnyInput& input : tx.GetInputs()) {
            if (!HaveCoin(input.GetID())) {
                return false;
            }
        }
    }
    return true;
}

void CCoinsViewCache::ReallocateCache()
{
    // Cache should be empty when we're calling this.
    assert(cacheCoins.size() == 0);
    cacheCoins.~CCoinsMap();
    ::new (&cacheCoins) CCoinsMap();
}

static const size_t MIN_TRANSACTION_OUTPUT_WEIGHT = WITNESS_SCALE_FACTOR * ::GetSerializeSize(CTxOut(), PROTOCOL_VERSION);
static const size_t MAX_OUTPUTS_PER_BLOCK = MAX_BLOCK_WEIGHT / MIN_TRANSACTION_OUTPUT_WEIGHT;

const Coin& AccessByTxid(const CCoinsViewCache& view, const uint256& txid)
{
    COutPoint iter(txid, 0);
    while (iter.n < MAX_OUTPUTS_PER_BLOCK) {
        const Coin& alternate = view.AccessCoin(iter);
        if (!alternate.IsSpent()) return alternate;
        ++iter.n;
    }
    return coinEmpty;
}

bool CCoinsViewErrorCatcher::GetCoin(const COutPoint &outpoint, Coin &coin) const {
    try {
        return CCoinsViewBacked::GetCoin(outpoint, coin);
    } catch(const std::runtime_error& e) {
        for (const auto& f : m_err_callbacks) {
            f();
        }
        LogPrintf("Error reading from database: %s\n", e.what());
        // Starting the shutdown sequence and returning false to the caller would be
        // interpreted as 'entry not found' (as opposed to unable to read data), and
        // could lead to invalid interpretation. Just exit immediately, as we can't
        // continue anyway, and all writes should be atomic.
        std::abort();
    }
}
