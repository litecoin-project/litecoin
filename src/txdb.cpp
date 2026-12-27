// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <txdb.h>

#include <chain.h>
#include <lip005_view.h>
#include <pow.h>
#include <random.h>
#include <shutdown.h>
#include <uint256.h>
#include <util/system.h>
#include <util/translation.h>
#include <util/vector.h>

#include <stdint.h>

static constexpr uint8_t DB_COIN{'C'};
static constexpr uint8_t DB_LIP005{'L'}; // tip, or tip prefix plus block hash for undo
static constexpr auto DB_LIP005_PRUNED = std::make_pair(DB_LIP005, uint8_t{'U'});
static constexpr uint8_t DB_BLOCK_FILES{'f'};
static constexpr uint8_t DB_BLOCK_INDEX{'b'};

static constexpr uint8_t DB_BEST_BLOCK{'B'};
static constexpr uint8_t DB_HEAD_BLOCKS{'H'};
static constexpr uint8_t DB_FLAG{'F'};
static constexpr uint8_t DB_REINDEX_FLAG{'R'};
static constexpr uint8_t DB_LAST_BLOCK{'l'};

// Keys used in previous version that might still be found in the DB:
static constexpr uint8_t DB_COINS{'c'};
static constexpr uint8_t DB_TXINDEX_BLOCK{'T'};
//               uint8_t DB_TXINDEX{'t'}

std::optional<bilingual_str> CheckLegacyTxindex(CBlockTreeDB& block_tree_db)
{
    CBlockLocator ignored{};
    if (block_tree_db.Read(DB_TXINDEX_BLOCK, ignored)) {
        return _("The -txindex upgrade started by a previous version cannot be completed. Restart with the previous version or run a full -reindex.");
    }
    bool txindex_legacy_flag{false};
    block_tree_db.ReadFlag("txindex", txindex_legacy_flag);
    if (txindex_legacy_flag) {
        // Disable legacy txindex and warn once about occupied disk space
        if (!block_tree_db.WriteFlag("txindex", false)) {
            return Untranslated("Failed to write block index db flag 'txindex'='0'");
        }
        return _("The block index db contains a legacy 'txindex'. To clear the occupied disk space, run a full -reindex, otherwise ignore this error. This error message will not be displayed again.");
    }
    return std::nullopt;
}

bool CCoinsViewDB::NeedsUpgrade()
{
    std::unique_ptr<CDBIterator> cursor{m_db->NewIterator()};
    // DB_COINS was deprecated in v0.15.0, commit
    // 1088b02f0ccd7358d2b7076bb9e122d59d502d02
    cursor->Seek(std::make_pair(DB_COINS, uint256{}));
    return cursor->Valid();
}

namespace {

struct CoinEntry {
    COutPoint* outpoint;
    uint8_t key;
    explicit CoinEntry(const COutPoint* ptr) : outpoint(const_cast<COutPoint*>(ptr)), key(DB_COIN)  {}

    SERIALIZE_METHODS(CoinEntry, obj) { READWRITE(obj.key, obj.outpoint->hash, VARINT(obj.outpoint->n)); }
};

} // namespace

CCoinsViewDB::CCoinsViewDB(fs::path ldb_path, size_t nCacheSize, bool fMemory, bool fWipe) :
    m_db(std::make_unique<CDBWrapper>(ldb_path, nCacheSize, fMemory, fWipe, true)),
    m_ldb_path(ldb_path),
    m_is_memory(fMemory) { }

void CCoinsViewDB::ResizeCache(size_t new_cache_size)
{
    // We can't do this operation with an in-memory DB since we'll lose all the coins upon
    // reset.
    if (!m_is_memory) {
        // Have to do a reset first to get the original `m_db` state to release its
        // filesystem lock.
        m_db.reset();
        m_db = std::make_unique<CDBWrapper>(
            m_ldb_path, new_cache_size, m_is_memory, /*fWipe=*/false, /*obfuscate=*/true);
    }
}

bool CCoinsViewDB::GetCoin(const COutPoint &outpoint, Coin &coin) const {
    return m_db->Read(CoinEntry(&outpoint), coin);
}

bool CCoinsViewDB::HaveCoin(const AnyOutputID& output_id) const {
    if (output_id.IsMWEB()) {
        assert(GetMWEBView() != nullptr);
        return GetMWEBView()->HasCoin(output_id.ToMWEB());
    } else {
        return m_db->Exists(CoinEntry(&output_id.ToOutPoint()));
    }
}

bool CCoinsViewDB::GetMWEBCoin(const mw::Hash& output_id, mw::Coin::CPtr& coin) const {
    assert(GetMWEBView() != nullptr);
    coin = GetMWEBView()->GetCoin(output_id);

    return coin != nullptr;
}

uint256 CCoinsViewDB::GetBestBlock() const {
    uint256 hashBestChain;
    if (!m_db->Read(DB_BEST_BLOCK, hashBestChain))
        return uint256();
    return hashBestChain;
}

std::vector<uint256> CCoinsViewDB::GetHeadBlocks() const {
    std::vector<uint256> vhashHeadBlocks;
    if (!m_db->Read(DB_HEAD_BLOCKS, vhashHeadBlocks)) {
        return std::vector<uint256>();
    }
    return vhashHeadBlocks;
}

namespace lip005 {

using Payloads = std::map<uint256, CScript>;

static auto PayloadKey(const uint256& id)
{
    return std::make_pair(DB_LIP005, std::make_pair(uint8_t{'P'}, id));
}

/** Replace only the immutable script in each disk bundle by its digest.
 * The ordinary in-memory and checksum serializers remain self-contained. */
class PayloadStream : public OverrideStream<CDataStream>
{
    const CDBWrapper& m_db;
    Payloads* const m_payloads;

public:
    PayloadStream(CDataStream& stream, const CDBWrapper& db, Payloads* payloads)
        : OverrideStream{&stream, stream.GetType(), stream.GetVersion()}, m_db{db}, m_payloads{payloads} {}

    CScript Reference(const uint256& id, const CScript& script)
    {
        // Each bundle is live, or retained by the undo which removed it.
        // Score-only undo and older contest snapshots store its ID only.
        if (!m_payloads->emplace(id, script).second) throw std::ios_base::failure("Duplicate LIP005 payload owner");
        const uint256 digest = Hash(script);
        return CScript{digest.begin(), digest.end()};
    }

    CScript Resolve(const uint256& id, const CScript& reference)
    {
        // Earlier local snapshots and standalone test records have inline scripts.
        if (reference.size() != 32) return reference;
        CScript script;
        if (!m_db.Read(PayloadKey(id), script) || Hash(script) != uint256{std::vector<unsigned char>(reference.begin(), reference.end())}) {
            throw std::ios_base::failure("Missing or damaged LIP005 payload");
        }
        if (m_payloads && !m_payloads->emplace(id, script).second) {
            throw std::ios_base::failure("Duplicate LIP005 payload owner");
        }
        return script;
    }
};

/** Check the height-dependent invariants of a decoded snapshot before it
 * becomes a source of state for RPC, relay, replay or the next flush. */
static bool CheckLifecycle(const Snapshot& snapshot)
{
    if (snapshot.height < 0 || snapshot.activation <= 0) return false;
    const uint64_t tip = snapshot.height;
    const auto valid_origin = [&](const Origin& origin) {
        return !origin.block.IsNull() && origin.height >= uint32_t(snapshot.activation) && origin.height <= tip &&
               (origin.height != tip || origin.block == snapshot.block);
    };
    for (const auto& [id, reg] : snapshot.state.registrations) {
        const auto& origin = reg.origin;
        if (!valid_origin(origin) || id != RegistrationId(snapshot.network, reg.proposal.slot, origin.block, origin.index)) return false;
        if (reg.status == Status::PROPOSED) {
            // LoadProposal already requires an activation vote and no treasury.
            const auto& opened = reg.vote->origin;
            if (!reg.activation.IsNull() || opened.block != origin.block || opened.index != origin.index ||
                opened.height != origin.height || !reg.pending.empty() || reg.authorized || !reg.closed.empty()) return false;
        } else {
            if (reg.activation.IsNull() || reg.activation_height != origin.height + LIFECYCLE_WINDOW ||
                reg.activation_height > tip || (reg.activation_height == tip && reg.activation != snapshot.block)) return false;
            // Retirement can only be proposed after the activation block.
            if (reg.vote && reg.vote->origin.height <= reg.activation_height) return false;
            if (reg.status == Status::RETIRING && tip <= reg.activation_height + LIFECYCLE_WINDOW) return false;
        }
        if (reg.vote) {
            const auto& opened = reg.vote->origin;
            if (!valid_origin(opened) || tip >= opened.height + LIFECYCLE_WINDOW ||
                reg.vote->approvals > tip - opened.height) return false;
        }

        // A vote cannot count in the proposal block. There is at most one
        // admission per registration and block, in strictly increasing order.
        uint64_t previous = reg.activation_height;
        const auto valid_bundle = [&](const BundleState& bundle) {
            const uint64_t height = bundle.origin.height;
            if (!valid_origin(bundle.origin) || height <= previous || bundle.payload->payout + bundle.payload->fee > reg.escrow) return false;
            for (const auto& entry : bundle.payload->entries) {
                const uint64_t reference = entry.terms.reference;
                if (reference < reg.activation_height || reference >= height || height > reference + ADMISSION_WINDOW) return false;
            }
            const uint64_t deadline = height + VOTING_WINDOW;
            if (bundle.approved_height) {
                return bundle.approved_height >= height + APPROVAL_SCORE && bundle.approved_height <= deadline &&
                       bundle.approved_height <= tip && tip < bundle.approved_height + PAYOUT_WINDOW;
            }
            return bundle.score <= tip - height && tip < deadline && bundle.score + (deadline - tip) >= APPROVAL_SCORE;
        };
        for (const auto& pending : reg.pending) {
            if (!valid_bundle(pending)) return false;
            previous = pending.origin.height;
        }
        if (reg.authorized && !valid_bundle(*reg.authorized)) return false;
        for (const auto& [deadline, ids] : reg.closed) {
            if (ids.empty() || deadline < tip || deadline >= tip + ADMISSION_WINDOW ||
                deadline < reg.activation_height + ADMISSION_WINDOW) return false;
        }
    }
    return true;
}

template<typename T>
struct DiskRead {
    T& record;
    const CDBWrapper& db;
    Payloads* payloads{nullptr};

    void Unserialize(CDataStream& stream)
    {
        PayloadStream input{stream, db, payloads};
        ::Unserialize(input, record);
        if (!stream.empty()) throw std::ios_base::failure("Trailing LIP005 data");
        if constexpr (std::is_same_v<T, Snapshot>) {
            if (!CheckLifecycle(record)) throw std::ios_base::failure("Inconsistent LIP005 snapshot lifecycle");
        }
    }
};

template<typename T>
struct DiskWrite {
    const T& record;
    const CDBWrapper& db;
    Payloads& payloads;

    void Serialize(CDataStream& stream) const
    {
        PayloadStream output{stream, db, &payloads};
        ::Serialize(output, record);
    }
};

static bool WriteBatch(const CDBWrapper& db, CDBBatch& batch, const Batch& changes)
{
    Payloads before, after;
    Snapshot old;
    DiskRead<Snapshot> old_tip{old, db, &before};
    if (db.Exists(DB_LIP005) && !db.Read(DB_LIP005, old_tip)) return false;
    for (const auto& [block, record] : changes.undo) {
        const auto key = std::make_pair(DB_LIP005, block);
        if (db.Exists(key)) {
            UndoRecord prior;
            DiskRead<UndoRecord> previous{prior, db, &before};
            if (!db.Read(key, previous) || prior.checksum != prior.Checksum(block)) return false;
        }
        if (record) batch.Write(key, DiskWrite<UndoRecord>{*record, db, after});
        else batch.Erase(key);
    }
    batch.Write(DB_LIP005, DiskWrite<Snapshot>{*changes.tip, db, after});

    // A live payload can move to undo or back without rewriting any bytes.
    // Erase it only when its last owner disappears in this same synced batch.
    for (const auto& [id, script] : after) {
        auto it = before.find(id);
        if (it != before.end()) {
            if (it->second != script) return false;
            before.erase(it);
        } else {
            batch.Write(PayloadKey(id), script);
        }
    }
    for (const auto& item : before) batch.Erase(PayloadKey(item.first));
    return true;
}

} // namespace lip005

std::shared_ptr<const lip005::Snapshot> CCoinsViewDB::GetLIP005Snapshot() const
{
    try {
        if (!m_db->Exists(DB_LIP005)) return {};
        auto snapshot = std::make_shared<lip005::Snapshot>();
        lip005::DiskRead<lip005::Snapshot> reader{*snapshot, *m_db};
        if (m_db->Read(DB_LIP005, reader)) return snapshot;
    } catch (const dbwrapper_error& e) {
        LogPrintf("LIP005 snapshot read failed: %s\n", e.what());
    }
    // Distinguish damage from absence without exposing partially decoded registrations.
    auto invalid = std::make_shared<lip005::Snapshot>();
    invalid->version = 0;
    return invalid;
}

bool CCoinsViewDB::GetLIP005Undo(const uint256& block, lip005::UndoRecord& record) const
{
    try {
        lip005::DiskRead<lip005::UndoRecord> reader{record, *m_db};
        return m_db->Read(std::make_pair(DB_LIP005, block), reader);
    } catch (const dbwrapper_error& e) {
        return error("LIP005 undo read failed for %s: %s", block.ToString(), e.what());
    }
}

static bool ReadLIP005PrunePosition(const CDBWrapper& db, const CBlockIndex& tip, std::pair<int32_t, uint256>& pruned)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    if (!db.Exists(DB_LIP005_PRUNED)) {
        pruned = {};
        return true;
    }
    if (!db.Read(DB_LIP005_PRUNED, pruned) || pruned.first <= 0 || pruned.first > tip.nHeight ||
        tip.GetAncestor(pruned.first)->GetBlockHash() != pruned.second) {
        return error("Inconsistent LIP005 prune position");
    }
    return true;
}

bool CCoinsViewDB::IsLIP005UndoPruned(const CBlockIndex& tip, const CBlockIndex& block) const
{
    AssertLockHeld(cs_main);
    if (m_flush_failed || block.nHeight <= 0 || tip.GetAncestor(block.nHeight) != &block) return false;
    try {
        std::pair<int32_t, uint256> pruned;
        return ReadLIP005PrunePosition(*m_db, tip, pruned) && block.nHeight <= pruned.first;
    } catch (const dbwrapper_error& e) {
        return error("LIP005 prune position read failed: %s", e.what());
    }
}

bool CCoinsViewDB::PruneLIP005Undo(const CBlockIndex& tip, int reserve)
{
    AssertLockHeld(cs_main);
    // Disconnecting every available block can take the tip all the way to
    // the most recent pruned block. Keep a full undo window even at that tip.
    const CBlockIndex* horizon = &tip;
    while (horizon->pprev && (horizon->nStatus & BLOCK_HAVE_UNDO)) horizon = horizon->pprev;
    const int through = horizon->nHeight - reserve;
    if (through <= 0) return true;

    // The block index is committed before the coins flush. If that flush or
    // this cleanup is interrupted, the same prefix is rediscovered at startup
    // without relying on dirty index entries or a DB_HEAD_BLOCKS marker.
    std::pair<int32_t, uint256> pruned{};
    try {
        if (m_flush_failed || GetBestBlock() != tip.GetBlockHash()) return false;
        if (!ReadLIP005PrunePosition(*m_db, tip, pruned)) return false;
        if (pruned.first >= through) return true;
        const auto snapshot = GetLIP005Snapshot();
        if (!snapshot || snapshot->version != 1 || snapshot->block != tip.GetBlockHash()) return false;
        while (pruned.first < through) {
            lip005::Batch changes;
            changes.tip = snapshot;
            // A block file may contain nonconsecutive heights. Advance only
            // over a fully pruned prefix. Retry gaps on the next prune pass.
            while (pruned.first < through && changes.undo.size() < 4096) {
                const auto* index = tip.GetAncestor(pruned.first + 1);
                if (index->nStatus & (BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO)) break;
                pruned = {index->nHeight, index->GetBlockHash()};
                changes.SetUndo(pruned.second, std::nullopt);
            }
            if (changes.undo.empty()) break;
            CDBBatch batch{*m_db};
            if (!lip005::WriteBatch(*m_db, batch, changes)) return false;
            // The cursor, undo erasures and final payload releases move together.
            batch.Write(DB_LIP005_PRUNED, pruned);
            if (!m_db->WriteBatch(batch, true)) return false;
        }
        return true;
    } catch (const std::exception& e) {
        return error("LIP005 prune cleanup failed: %s", e.what());
    }
}

bool CCoinsViewDB::BatchWrite(CCoinsMap &mapCoins, const uint256 &hashBlock, const mw::CoinsViewCache::Ptr& derivedView, lip005::Batch* peg) {
    if (peg && peg->tip && (peg->tip->version != 1 || peg->tip->block != hashBlock)) {
        m_flush_failed = true;
        return error("LIP005 tip does not match the UTXO batch");
    }
    if (m_flush_failed) {
        LogPrintf("%s: refusing to write coin database after a failed chainstate flush\n", __func__);
        return false;
    }

    // LevelDB reports some failures by exception. Keep writes disabled on
    // every early exit once we start draining the dirty cache.
    m_flush_failed = true; // reset only after the synced batch succeeds
    std::shared_ptr<CDBBatch> batch = std::make_shared<CDBBatch>(*m_db);
    size_t count = 0;
    size_t changed = 0;
    size_t batch_size = (size_t)gArgs.GetIntArg("-dbbatchsize", nDefaultDbBatchSize);
    int crash_simulate = gArgs.GetIntArg("-dbcrashratio", 0);
    assert(!hashBlock.IsNull());

    uint256 old_tip = GetBestBlock();
    if (old_tip.IsNull()) {
        // We may be in the middle of replaying.
        std::vector<uint256> old_heads = GetHeadBlocks();
        if (old_heads.size() == 2) {
            assert(old_heads[0] == hashBlock);
            old_tip = old_heads[1];
        }
    }

    // In the first batch, mark the database as being in the middle of a
    // transition from old_tip to hashBlock.
    // A vector is used for future extensibility, as we may want to support
    // interrupting after partial writes from multiple independent reorgs.
    batch->Erase(DB_BEST_BLOCK);
    batch->Write(DB_HEAD_BLOCKS, Vector(hashBlock, old_tip));

    for (CCoinsMap::iterator it = mapCoins.begin(); it != mapCoins.end();) {
        if (it->second.flags & CCoinsCacheEntry::DIRTY) {
            CoinEntry entry(&it->first);
            if (it->second.coin.IsSpent())
                batch->Erase(entry);
            else
                batch->Write(entry, it->second.coin);
            changed++;
        }
        count++;
        CCoinsMap::iterator itOld = it++;
        mapCoins.erase(itOld);
        if (batch->SizeEstimate() > batch_size) {
            LogPrint(BCLog::COINDB, "Writing partial batch of %.2f MiB\n", batch->SizeEstimate() * (1.0 / 1048576.0));
            if (!m_db->WriteBatch(*batch)) {
                return false;
            }
            batch->Clear();
            if (crash_simulate) {
                static FastRandomContext rng;
                if (rng.randrange(crash_simulate) == 0) {
                    LogPrintf("Simulating a crash. Goodbye.\n");
                    _Exit(0);
                }
            }
        }
    }

    // MWEB: Flushes MWEB coins & MMRs. This writes and syncs the new MMR/leafset
    // file generation now; the corresponding leveldb entries (coins, leaves,
    // MMRInfo) go into this final batch so they commit atomically with
    // DB_BEST_BLOCK. On failure the batch is discarded, leaving leveldb at the
    // old MMRInfo generation (any new-generation files are orphans that later
    // flushes overwrite). The failure is latched because the coin updates
    // erased from mapCoins above are now neither in memory nor on disk: a
    // subsequent flush (e.g. at shutdown) must not mark the database
    // consistent. The caller aborts the node and restart recovers, replaying
    // from DB_HEAD_BLOCKS if a partial batch was committed.
    try {
        derivedView->Flush(batch.get());
    } catch (const std::exception& e) {
        LogPrintf("%s: MWEB flush failed: %s\n", __func__, e.what());
        return false;
    }

    // Keep the old peg view and undo intact until all three views advance together.
    try {
        if (peg && peg->tip && !lip005::WriteBatch(*m_db, *batch, *peg)) {
            return error("LIP005 flush failed: inconsistent payload or undo");
        }
    } catch (const std::exception& e) {
        return error("LIP005 flush failed: %s", e.what());
    }

    // In the last batch, mark the database as consistent with hashBlock again.
    batch->Erase(DB_HEAD_BLOCKS);
    batch->Write(DB_BEST_BLOCK, hashBlock);

    // Publish the new chainstate tip only after the new MWEB files have been durably written.
    LogPrint(BCLog::COINDB, "Writing final batch of %.2f MiB\n", batch->SizeEstimate() * (1.0 / 1048576.0));
    try {
        if (!m_db->WriteBatch(*batch, true)) return false;
    } catch (const dbwrapper_error& e) {
        // ReplayBlocks propagates a failed flush to startup before the
        // chainstate can be published. Keep the failure latched for shutdown.
        return error("Final chainstate batch failed: %s", e.what());
    }
    m_flush_failed = false;
    derivedView->Compact(); // MWEB: Cleanup old MMR files
    LogPrint(BCLog::COINDB, "Committed %u changed transaction outputs (out of %u) to coin database...\n", (unsigned int)changed, (unsigned int)count);
    return true;
}

size_t CCoinsViewDB::EstimateSize() const
{
    return m_db->EstimateSize(DB_COIN, uint8_t(DB_COIN + 1));
}

CBlockTreeDB::CBlockTreeDB(size_t nCacheSize, bool fMemory, bool fWipe) : CDBWrapper(gArgs.GetDataDirNet() / "blocks" / "index", nCacheSize, fMemory, fWipe) {
}

bool CBlockTreeDB::ReadBlockFileInfo(int nFile, CBlockFileInfo &info) {
    return Read(std::make_pair(DB_BLOCK_FILES, nFile), info);
}

bool CBlockTreeDB::WriteReindexing(bool fReindexing) {
    if (fReindexing)
        return Write(DB_REINDEX_FLAG, uint8_t{'1'});
    else
        return Erase(DB_REINDEX_FLAG);
}

void CBlockTreeDB::ReadReindexing(bool &fReindexing) {
    fReindexing = Exists(DB_REINDEX_FLAG);
}

bool CBlockTreeDB::ReadLastBlockFile(int &nFile) {
    return Read(DB_LAST_BLOCK, nFile);
}

/** Specialization of CCoinsViewCursor to iterate over a CCoinsViewDB */
class CCoinsViewDBCursor: public CCoinsViewCursor
{
public:
    // Prefer using CCoinsViewDB::Cursor() since we want to perform some
    // cache warmup on instantiation.
    CCoinsViewDBCursor(CDBIterator* pcursorIn, const uint256&hashBlockIn):
        CCoinsViewCursor(hashBlockIn), pcursor(pcursorIn) {}
    ~CCoinsViewDBCursor() = default;

    bool GetKey(COutPoint &key) const override;
    bool GetValue(Coin &coin) const override;

    bool Valid() const override;
    void Next() override;

private:
    std::unique_ptr<CDBIterator> pcursor;
    std::pair<char, COutPoint> keyTmp;

    friend class CCoinsViewDB;
};

std::unique_ptr<CCoinsViewCursor> CCoinsViewDB::Cursor() const
{
    auto i = std::make_unique<CCoinsViewDBCursor>(
        const_cast<CDBWrapper&>(*m_db).NewIterator(), GetBestBlock());
    /* It seems that there are no "const iterators" for LevelDB.  Since we
       only need read operations on it, use a const-cast to get around
       that restriction.  */
    i->pcursor->Seek(DB_COIN);
    // Cache key of first record
    if (i->pcursor->Valid()) {
        CoinEntry entry(&i->keyTmp.second);
        i->pcursor->GetKey(entry);
        i->keyTmp.first = entry.key;
    } else {
        i->keyTmp.first = 0; // Make sure Valid() and GetKey() return false
    }
    return i;
}

bool CCoinsViewDBCursor::GetKey(COutPoint &key) const
{
    // Return cached key
    if (keyTmp.first == DB_COIN) {
        key = keyTmp.second;
        return true;
    }
    return false;
}

bool CCoinsViewDBCursor::GetValue(Coin &coin) const
{
    return pcursor->GetValue(coin);
}

bool CCoinsViewDBCursor::Valid() const
{
    return keyTmp.first == DB_COIN;
}

void CCoinsViewDBCursor::Next()
{
    pcursor->Next();
    CoinEntry entry(&keyTmp.second);
    if (!pcursor->Valid() || !pcursor->GetKey(entry)) {
        keyTmp.first = 0; // Invalidate cached key after last record so that Valid() and GetKey() return false
    } else {
        keyTmp.first = entry.key;
    }
}

bool CBlockTreeDB::WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*> >& fileInfo, int nLastFile, const std::vector<const CBlockIndex*>& blockinfo) {
    CDBBatch batch(*this);
    for (std::vector<std::pair<int, const CBlockFileInfo*> >::const_iterator it=fileInfo.begin(); it != fileInfo.end(); it++) {
        batch.Write(std::make_pair(DB_BLOCK_FILES, it->first), *it->second);
    }
    batch.Write(DB_LAST_BLOCK, nLastFile);
    for (std::vector<const CBlockIndex*>::const_iterator it=blockinfo.begin(); it != blockinfo.end(); it++) {
        batch.Write(std::make_pair(DB_BLOCK_INDEX, (*it)->GetBlockHash()), CDiskBlockIndex(*it));
    }
    return WriteBatch(batch, true);
}

bool CBlockTreeDB::WriteFlag(const std::string &name, bool fValue) {
    return Write(std::make_pair(DB_FLAG, name), fValue ? uint8_t{'1'} : uint8_t{'0'});
}

bool CBlockTreeDB::ReadFlag(const std::string &name, bool &fValue) {
    uint8_t ch;
    if (!Read(std::make_pair(DB_FLAG, name), ch))
        return false;
    fValue = ch == uint8_t{'1'};
    return true;
}

bool CBlockTreeDB::LoadBlockIndexGuts(const Consensus::Params& consensusParams, std::function<CBlockIndex*(const uint256&)> insertBlockIndex)
{
    AssertLockHeld(::cs_main);
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(DB_BLOCK_INDEX, uint256()));

    // Load m_block_index
    while (pcursor->Valid()) {
        if (ShutdownRequested()) return false;
        std::pair<uint8_t, uint256> key;
        if (pcursor->GetKey(key) && key.first == DB_BLOCK_INDEX) {
            CDiskBlockIndex diskindex;
            if (pcursor->GetValue(diskindex)) {
                // Construct block index object
                CBlockIndex* pindexNew = insertBlockIndex(diskindex.ConstructBlockHash());
                pindexNew->pprev          = insertBlockIndex(diskindex.hashPrev);
                pindexNew->nHeight        = diskindex.nHeight;
                pindexNew->nFile          = diskindex.nFile;
                pindexNew->nDataPos       = diskindex.nDataPos;
                pindexNew->nUndoPos       = diskindex.nUndoPos;
                pindexNew->nVersion       = diskindex.nVersion;
                pindexNew->hashMerkleRoot = diskindex.hashMerkleRoot;
                pindexNew->nTime          = diskindex.nTime;
                pindexNew->nBits          = diskindex.nBits;
                pindexNew->nNonce         = diskindex.nNonce;
                pindexNew->nStatus        = diskindex.nStatus;
                pindexNew->nTx            = diskindex.nTx;
                pindexNew->mweb_header    = diskindex.mweb_header;
                pindexNew->hogex_hash     = diskindex.hogex_hash;
                pindexNew->mweb_amount    = diskindex.mweb_amount;

                // Litecoin: Disable PoW Sanity check while loading block index from disk.
                // We use the sha256 hash for the block index for performance reasons, which is recorded for later use.
                // CheckProofOfWork() uses the scrypt hash which is discarded after a block is accepted.
                // While it is technically feasible to verify the PoW, doing so takes several minutes as it
                // requires recomputing every PoW hash during every Litecoin startup.
                // We opt instead to simply trust the data that is on your local disk.
                //if (!CheckProofOfWork(pindexNew->GetBlockHash(), pindexNew->nBits, consensusParams))
                //    return error("%s: CheckProofOfWork failed: %s", __func__, pindexNew->ToString());

                pcursor->Next();
            } else {
                return error("%s: failed to read value", __func__);
            }
        } else {
            break;
        }
    }

    return true;
}
