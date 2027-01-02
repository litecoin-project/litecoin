// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <coins.h>
#include <consensus/lip005_tx.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <lip005_view.h>
#include <mw/crypto/Blinds.h>
#include <mw/crypto/Hasher.h>
#include <mw/crypto/KeyDerivation.h>
#include <mw/db/LeafDB.h>
#include <mw/db/MMRInfoDB.h>
#include <mw/mmr/MMRUtil.h>
#include <mw/mmr/PruneList.h>
#include <mw/mmr/Segment.h>
#include <mw/models/tx/MutableTx.h>
#include <mw/node/CoinsView.h>
#include <node/blockstorage.h>
#include <node/chainstate.h>
#include <node/interface_ui.h>
#include <node/miner.h>
#include <node/transaction.h>
#include <pow.h>
#include <primitives/block.h>
#include <script/standard.h>
#include <test/util/mining.h>
#include <test/util/script.h>
#include <test/util/setup_common.h>
#include <timedata.h>
#include <txdb.h>
#include <txmempool.h>
#include <undo.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <test_framework/TxBuilder.h>

#include <boost/signals2/connection.hpp>
#include <boost/test/unit_test.hpp>

#include <memory>
#include <algorithm>
#include <limits>
#include <optional>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

// Substitute only the opened chainstate handle during replay. Reads and
// partial writes still use the on-disk database. A failed synchronized write
// reaches CDBWrapper's normal LevelDB status-to-exception conversion.
class ScopedSyncWriteFailure final : public leveldb::DB, private leveldb::WriteBatch::Handler
{
    CDBWrapper& m_wrapper;
    leveldb::DB* const m_db;

    void Put(const leveldb::Slice& key, const leveldb::Slice&) override
    {
        wrote_best |= key == "B";
        wrote_snapshot |= key == "L";
        wrote_undo |= key.size() == 33 && key[0] == 'L';
    }
    void Delete(const leveldb::Slice& key) override
    {
        erased_heads |= key == "H";
        erased_undo |= key.size() == 33 && key[0] == 'L';
        erased_payload |= key.size() == 34 && key[0] == 'L' && key[1] == 'P';
    }

public:
    explicit ScopedSyncWriteFailure(CDBWrapper& wrapper) : m_wrapper{wrapper}, m_db{wrapper.pdb}
    {
        m_wrapper.pdb = this;
    }
    ~ScopedSyncWriteFailure() override { m_wrapper.pdb = m_db; }

    bool wrote_best{false}, wrote_snapshot{false}, wrote_undo{false}, erased_heads{false};
    bool erased_undo{false}, erased_payload{false};

    leveldb::Status Write(const leveldb::WriteOptions& options, leveldb::WriteBatch* batch) override
    {
        if (!options.sync) return m_db->Write(options, batch);
        const auto status = batch->Iterate(this);
        if (!status.ok()) return status;
        return leveldb::Status::IOError("injected synchronized chainstate write failure");
    }
    leveldb::Status Put(const leveldb::WriteOptions& o, const leveldb::Slice& k, const leveldb::Slice& v) override { return m_db->Put(o, k, v); }
    leveldb::Status Delete(const leveldb::WriteOptions& o, const leveldb::Slice& k) override { return m_db->Delete(o, k); }
    leveldb::Status Get(const leveldb::ReadOptions& o, const leveldb::Slice& k, std::string* v) override { return m_db->Get(o, k, v); }
    leveldb::Iterator* NewIterator(const leveldb::ReadOptions& o) override { return m_db->NewIterator(o); }
    const leveldb::Snapshot* GetSnapshot() override { return m_db->GetSnapshot(); }
    void ReleaseSnapshot(const leveldb::Snapshot* s) override { m_db->ReleaseSnapshot(s); }
    bool GetProperty(const leveldb::Slice& p, std::string* v) override { return m_db->GetProperty(p, v); }
    void GetApproximateSizes(const leveldb::Range* r, int n, uint64_t* v) override { m_db->GetApproximateSizes(r, n, v); }
    void CompactRange(const leveldb::Slice* b, const leveldb::Slice* e) override { m_db->CompactRange(b, e); }
};

namespace {

constexpr CAmount DEPOSIT{10 * COIN};
constexpr CAmount MWEB_FEE{10'000};
constexpr CAmount CANONICAL_FEE{20'000};
constexpr size_t DB_CACHE_BYTES{1 << 20};

// Retain the recipient keys so all chained spends have valid signatures and
// match the receiver key and commitment of the actual previous output.
struct Transactions
{
    SecretKey spend_key{SecretKey::Random()};
    SecretKey sender_key{SecretKey::Random()};
    StealthAddress address{PublicKey::From(SecretKey::Random()), PublicKey::From(spend_key)};

    test::Tx Pegin(const CAmount amount = DEPOSIT) const
    {
        const auto output = test::TxOutput::Create(sender_key, address, amount - MWEB_FEE);
        const auto blind = BlindingFactor::Random();
        const auto kernel = mw::Kernel::Create(blind, std::nullopt, MWEB_FEE, amount, {}, std::nullopt, {});
        return test::Tx{mw::Transaction::Create(Blinds(output.GetBlind()).Sub(blind).Total(), sender_key,
            {}, {output.GetOutput()}, {kernel}), {output}};
    }

    test::Tx Spend(const test::TxOutput& output, const std::vector<PegOutCoin>& pegouts = {}) const
    {
        const auto key = mw::DeriveOutputSpendKey(spend_key, mw::DeriveSharedSecret(sender_key, address, output.GetAmount()));
        test::TxBuilder builder;
        builder.AddInput(output.GetAmount(), key, output.GetBlind(), output.GetOutputID());
        CAmount change = output.GetAmount() - MWEB_FEE;
        for (const auto& pegout : pegouts) change -= pegout.GetAmount();
        BOOST_REQUIRE_GE(change, 0);
        if (change > 0) builder.AddOutput(change, sender_key, address);
        if (pegouts.empty()) builder.AddPlainKernel(MWEB_FEE);
        else builder.AddPegoutKernel(pegouts, MWEB_FEE);
        return builder.Build();
    }
};

CMutableTransaction Wrap(const test::Tx& transaction)
{
    CMutableTransaction tx;
    tx.mweb_tx = mw::MutableTx::From(*transaction.GetTransaction());
    for (const auto& pegin : transaction.GetPegIns()) {
        tx.vout.emplace_back(pegin.GetAmount(), GetScriptForPegin(pegin.GetKernelID()));
    }
    return tx;
}

void CheckCoin(const CCoinsView& view, const test::TxOutput& output, const int height)
{
    mw::Coin::CPtr coin;
    BOOST_REQUIRE(view.HaveCoin(output.GetOutputID()));
    BOOST_REQUIRE(view.GetMWEBCoin(output.GetOutputID(), coin));
    BOOST_REQUIRE(coin);
    BOOST_CHECK_EQUAL(coin->GetBlockHeight(), height);
    BOOST_CHECK(coin->GetOutput().Serialized() == output.GetOutput().Serialized());
    BOOST_CHECK(view.GetMWEBView()->GetLeafSet()->Contains(coin->GetLeafIndex()));
}

void CheckMissing(const CCoinsView& view, const test::TxOutput& output)
{
    mw::Coin::CPtr coin;
    BOOST_CHECK(!view.HaveCoin(output.GetOutputID()));
    BOOST_CHECK(!view.GetMWEBCoin(output.GetOutputID(), coin));
}

void CheckRoots(const CCoinsView& view, const mw::Header::CPtr& header)
{
    const auto mweb = view.GetMWEBView();
    BOOST_REQUIRE(mweb);
    if (header) {
        BOOST_REQUIRE(mweb->GetBestHeader());
        BOOST_CHECK(*mweb->GetBestHeader() == *header);
        BOOST_CHECK(mweb->GetOutputPMMR()->Root() == header->GetOutputRoot());
        BOOST_CHECK_EQUAL(mweb->GetOutputPMMR()->GetNumLeaves(), header->GetNumTXOs());
        BOOST_CHECK(mweb->GetLeafSet()->Root() == header->GetLeafsetRoot());
    } else {
        BOOST_CHECK(!mweb->GetBestHeader());
        BOOST_CHECK_EQUAL(mweb->GetOutputPMMR()->GetNumLeaves(), 0U);
        BOOST_CHECK(mweb->GetLeafSet()->Root() == Hashed(std::vector<uint8_t>{}));
    }
}

struct AppliedBlock
{
    mw::Block::CPtr block;
    mw::BlockUndo::CPtr undo;
    uint256 Hash() const { return uint256{block->GetHash().vec()}; }
};

AppliedBlock Apply(CCoinsViewCache& view, const std::vector<test::Tx>& transactions)
{
    const auto mweb = view.GetMWEBCacheView();
    const int height = mweb->GetBestHeader() ? mweb->GetBestHeader()->GetHeight() + 1 : 100;
    std::vector<mw::Transaction::CPtr> txs;
    for (const auto& tx : transactions) txs.push_back(tx.GetTransaction());
    const auto block = mw::CoinsViewCache(mweb).BuildNextBlock(height, txs);
    const auto undo = mweb->ApplyBlock(block);
    view.SetBestBlock(uint256{block->GetHash().vec()});
    return {block, undo};
}

struct SpentHistory
{
    std::vector<test::TxOutput> deposits;
    AppliedBlock first;
    AppliedBlock horizon;
    BitSet retained;
    AppliedBlock tip;
    test::Tx recent;
};

std::vector<mmr::Segment> Segments(const mw::ICoinsView& view)
{
    std::vector<mmr::Segment> result;
    const auto leaves = view.GetLeafSet()->ToBitSet();
    for (uint64_t i = 0; i < leaves.size(); ++i) {
        if (!leaves.test(i)) continue;
        for (const uint16_t count : {1, 2, 1000}) {
            result.push_back(mmr::SegmentFactory::Assemble(*view.GetOutputPMMR(), *view.GetLeafSet(), mmr::LeafIndex::At(i), count));
        }
    }
    return result;
}

void CheckSegments(const std::vector<mmr::Segment>& before, const mw::ICoinsView& view)
{
    const auto after = Segments(view);
    BOOST_REQUIRE_EQUAL(before.size(), after.size());
    for (size_t i = 0; i < before.size(); ++i) {
        BOOST_CHECK(before[i].leaves == after[i].leaves);
        BOOST_CHECK(before[i].hashes == after[i].hashes);
        BOOST_CHECK(before[i].lower_peak == after[i].lower_peak);
    }
}

// A real LevelDB plus MWEB MMR/leafset files, with the same paired cache used by
// chainstate. Reopening releases both views before opening the committed state.
class MWEBViewTestingSetup : public BasicTestingSetup
{
public:
    MWEBViewTestingSetup() : BasicTestingSetup{CBaseChainParams::REGTEST} { Reopen(nullptr); }

    void Reopen(const mw::Header::CPtr& header)
    {
        m_cache.reset();
        m_db.reset();
        m_db = std::make_unique<CCoinsViewDB>(m_path_root / "coins", DB_CACHE_BYTES, false, false);
        m_db->SetMWEBView(mw::CoinsViewDB::Open(m_path_root / "mweb", header, m_db->GetDB()));
        m_cache = std::make_unique<CCoinsViewCache>(m_db.get());
    }

    COutPoint AddCanonical(CCoinsViewCache& view, const bool pegout = false)
    {
        const COutPoint outpoint{InsecureRand256(), 0};
        view.AddCoin(outpoint, Coin{CTxOut{COIN, P2WSH_OP_TRUE}, 100, false, pegout}, false);
        return outpoint;
    }

    SpentHistory PopulateSpentHistory()
    {
        std::vector<test::Tx> txs;
        std::vector<test::TxOutput> deposits;
        for (int i = 0; i < 4; ++i) {
            txs.push_back(m_txs.Pegin());
            deposits.push_back(txs.back().GetOutputs().front());
        }
        const auto first = Apply(*m_cache, txs);
        const auto view = m_cache->GetMWEBView();
        std::sort(deposits.begin(), deposits.end(), [&](const auto& a, const auto& b) {
            return view->GetCoin(a.GetOutputID())->GetLeafIndex() < view->GetCoin(b.GetOutputID())->GetLeafIndex();
        });
        const auto horizon = Apply(*m_cache, {m_txs.Spend(deposits[0]), m_txs.Spend(deposits[1])});
        const auto retained = view->GetLeafSet()->ToBitSet();
        const auto recent = m_txs.Spend(deposits[2]);
        const auto tip = Apply(*m_cache, {recent});
        BOOST_REQUIRE(m_cache->Flush());
        return {deposits, first, horizon, retained, tip, recent};
    }

    Transactions m_txs;
    std::unique_ptr<CCoinsViewDB> m_db;
    std::unique_ptr<CCoinsViewCache> m_cache;
};

// Inject a failure at the MWEB write boundary without depending on filesystem
// permissions or altering production code. All reads use the real backing view.
class FailingMWEBView : public mw::ICoinsView
{
public:
    explicit FailingMWEBView(const mw::ICoinsView::Ptr& base)
        : ICoinsView(base->GetBestHeader(), base->GetDatabase()), m_base(base) {}
    bool IsCache() const noexcept override { return false; }
    mw::Coin::CPtr GetCoin(const mw::Hash& id) const override { return m_base->GetCoin(id); }
    void AddCoin(uint64_t height, const mw::Output& output) override { m_base->AddCoin(height, output); }
    mw::Coin::CPtr SpendCoin(const mw::Hash& id) override { return m_base->SpendCoin(id); }
    bool attempted_write{false};
    void WriteBatch(CDBBatch*, const CoinsViewUpdates&, const mw::Header::CPtr&) override
    {
        attempted_write = true;
        throw std::runtime_error("injected MWEB write failure");
    }
    ILeafSet::Ptr GetLeafSet() const noexcept override { return m_base->GetLeafSet(); }
    IMMR::Ptr GetOutputPMMR() const noexcept override { return m_base->GetOutputPMMR(); }
    bool HasCoinInCache(const mw::Hash& id) const noexcept override { return m_base->HasCoinInCache(id); }
    void Compact() const override { m_base->Compact(); }
    void Compact(const mw::Header::CPtr& horizon, const BitSet& leaves) override { m_base->Compact(horizon, leaves); }
    std::optional<int32_t> GetCompactionHeight() const noexcept override { return m_base->GetCompactionHeight(); }
    bool NeedsCompaction(int32_t height) const override { return m_base->NeedsCompaction(height); }
    MMRInfo GetNextMMRInfo(CDBBatch* batch) const override { return m_base->GetNextMMRInfo(batch); }
    void SaveMMRInfo(CDBBatch* batch, const MMRInfo& info) override { m_base->SaveMMRInfo(batch, info); }
private:
    mw::ICoinsView::Ptr m_base;
};

struct MinedBlock
{
    CBlockIndex* index;
    CBlock block;
};

void SolveAndConnect(node::NodeContext& node, const std::shared_ptr<CBlock>& candidate)
{
    while (!CheckProofOfWork(candidate->GetPoWHash(), candidate->nBits, node.chainman->GetConsensus())) ++candidate->nNonce;
    BOOST_REQUIRE(node.chainman->ProcessNewBlock(candidate, true, true, nullptr));
    BOOST_REQUIRE(WITH_LOCK(cs_main, return node.chainman->ActiveTip()->GetBlockHash()) == candidate->GetHash());
}

CTransactionRef FirstDeposit(const uint256& registration, const COutPoint& funding)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(funding);
    tx.vin.front().scriptWitness.stack = {WITNESS_STACK_ELEM_OP_TRUE};
    tx.vout.emplace_back(9 * COIN, lip005::TreasuryScript(registration));
    tx.vout.emplace_back(0, lip005::EncodeScript(lip005::Deposit{registration, uint256{4}}));
    tx.vout.emplace_back(COIN, P2WSH_OP_TRUE);
    return MakeTransactionRef(std::move(tx));
}

struct LIP005DiskSetup : ChainTestingSetup {
    LIP005DiskSetup() : ChainTestingSetup{CBaseChainParams::REGTEST, {"-lip005height=1"}} {}
};

struct LIP005DelayedSetup : ChainTestingSetup {
    LIP005DelayedSetup() : ChainTestingSetup{CBaseChainParams::REGTEST, {"-lip005height=150"}} {}
};

struct LIP005PruneSetup : ChainTestingSetup {
    LIP005PruneSetup() : ChainTestingSetup{CBaseChainParams::REGTEST, {"-lip005height=1", "-fastprune=1", "-vbparams=mweb:-2:0"}} {}
};

struct LIP005ActivationSetup : TestingSetup {
    LIP005ActivationSetup() : TestingSetup{CBaseChainParams::REGTEST, {"-acceptnonstdtxn=1", "-lip005height=2"}} {}
};

class MWEBChainstateTestingSetup : public TestingSetup
{
public:
    static std::vector<const char*> Args(bool peg)
    {
        std::vector<const char*> args{"-acceptnonstdtxn=0", "-vbparams=mweb:-1:9223372036854775807:0:0"};
        if (peg) args.push_back("-lip005height=1");
        return args;
    }

    explicit MWEBChainstateTestingSetup(bool peg = false)
        : TestingSetup{CBaseChainParams::REGTEST, Args(peg)}
    {
        SetMockTime(1'601'450'001);
        {
            LOCK(cs_main);
            ReopenCoins(/*wipe=*/true);
            auto& coins = State().CoinsTip();
            auto* genesis = State().m_chain.Tip();
            coins.SetBestBlock(genesis->GetBlockHash());
            if (peg) coins.SetLIP005State({}, m_node.chainman->GetConsensus(), 0, genesis->GetBlockHash(), {});
            // ALWAYS_ACTIVE needs a previous HogAddr. Seed only an empty genesis
            // MWEB state; every subsequent transition uses real mined blocks.
            const auto empty = mw::CoinsViewCache(coins.GetMWEBView()).BuildNextBlock(0, {});
            coins.GetMWEBCacheView()->ApplyBlock(empty);
            genesis->mweb_header = empty->GetHeader();
            genesis->hogex_hash = uint256::ONE;
            genesis->mweb_amount = 0;
            coins.AddCoin(COutPoint{genesis->hogex_hash, 0},
                Coin{CTxOut{0, CScript() << OP_8 << empty->GetHash().vec()}, 0, false}, false);
        }
        // Keep this anchor: legacy height-zero undo omits metadata needed to
        // restore the synthetic genesis HogAddr.
        m_anchor = Mine();
    }

    Chainstate& State() { return m_node.chainman->ActiveChainstate(); }

    CTransactionRef FundPegin(const test::Tx& pegin)
    {
        LOCK(cs_main);
        auto tx = Wrap(pegin);
        const COutPoint funding{InsecureRand256(), 0};
        tx.vin.emplace_back(funding);
        tx.vin.front().scriptWitness.stack = {WITNESS_STACK_ELEM_OP_TRUE};
        State().CoinsTip().AddCoin(funding,
            Coin{CTxOut{CTransaction{tx}.GetValueOut() + CANONICAL_FEE, P2WSH_OP_TRUE}, State().m_chain.Height(), false}, false);
        return MakeTransactionRef(tx);
    }

    MinedBlock Mine(const std::vector<CTransactionRef>& transactions = {},
                    const std::optional<lip005::Message>& message = {}, const CTransactionRef& deposit = {})
    {
        for (const auto& tx : transactions) {
            const auto result = WITH_LOCK(cs_main, return m_node.chainman->ProcessTransaction(tx));
            BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
        }
        if (message) {
            auto candidate = PrepareBlock(m_node, P2WSH_OP_TRUE);
            CMutableTransaction coinbase{*candidate->vtx[0]};
            coinbase.vout.emplace_back(0, lip005::EncodeScript(*message));
            candidate->vtx[0] = MakeTransactionRef(std::move(coinbase));
            if (deposit) candidate->vtx.insert(candidate->vtx.end() - 1, deposit); // Before HogEx.
            node::RegenerateCommitments(*candidate, *m_node.chainman);
            SolveAndConnect(m_node, candidate);
        } else {
            MineBlock(m_node, P2WSH_OP_TRUE);
        }
        LOCK(cs_main);
        auto* tip = State().m_chain.Tip();
        CBlock block;
        BOOST_REQUIRE(node::ReadBlockFromDisk(block, tip, m_node.chainman->GetConsensus()));
        BOOST_REQUIRE(block.GetHogEx());
        return {tip, block};
    }

    void CheckTip(const MinedBlock& mined)
    {
        LOCK(cs_main);
        auto& view = State().CoinsTip();
        BOOST_REQUIRE(State().m_chain.Tip() == mined.index);
        BOOST_CHECK(view.GetBestBlock() == mined.index->GetBlockHash());
        BOOST_CHECK(mined.index->nStatus & BLOCK_HAVE_MWEB);
        BOOST_REQUIRE(mined.index->mweb_header);
        BOOST_CHECK(*mined.index->mweb_header == *mined.block.mweb_block.GetMWEBHeader());
        BOOST_CHECK(mined.index->hogex_hash == mined.block.GetHogEx()->GetHash());
        BOOST_CHECK_EQUAL(mined.index->mweb_amount, mined.block.GetHogEx()->vout.front().nValue);
        CheckRoots(view, mined.index->mweb_header);
        const auto& hogaddr = view.AccessCoin(COutPoint{mined.index->hogex_hash, 0});
        BOOST_REQUIRE(!hogaddr.IsSpent());
        BOOST_CHECK(!hogaddr.IsPegout());
        BOOST_CHECK(!hogaddr.IsCoinBase());
        BOOST_CHECK_EQUAL(hogaddr.nHeight, mined.index->nHeight);
        BOOST_CHECK(hogaddr.out == mined.block.GetHogEx()->vout.front());
    }

    void Invalidate(CBlockIndex* index)
    {
        BlockValidationState state;
        BOOST_REQUIRE_MESSAGE(State().InvalidateBlock(state, index), state.ToString());
        // Mempool resurrection has its own suite. Keep fork construction here
        // independent of which disconnected transactions happen to be cached.
        m_node.mempool->clear();
    }

    void Reconsider(CBlockIndex* index)
    {
        WITH_LOCK(cs_main, State().ResetBlockFailureFlags(index));
        BlockValidationState state;
        BOOST_REQUIRE_MESSAGE(State().ActivateBestChain(state), state.ToString());
    }

    void Flush()
    {
        BlockValidationState state;
        BOOST_REQUIRE_MESSAGE(State().FlushStateToDisk(state, FlushStateMode::ALWAYS), state.ToString());
    }

    void ReopenCoins(const bool wipe = false) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        State().ResetCoinsViews();
        State().InitCoinsDB(DB_CACHE_BYTES, /*in_memory=*/false, wipe, "mweb_chainstate");
        State().InitCoinsCache(DB_CACHE_BYTES);
    }

    Transactions m_txs;
    MinedBlock m_anchor;
};

class LIP005ChainstateSetup : public MWEBChainstateTestingSetup
{
public:
    uint256 registration;
    const COutPoint treasury{uint256{11}, 0};
    const COutPoint funding{uint256{12}, 0};

    LIP005ChainstateSetup() : MWEBChainstateTestingSetup(true)
    {
        // Leave room for a full activation interval in the persisted test view.
        const uint256 proposal = m_anchor.index->GetBlockHash();
        MineToHeight(m_node, P2WSH_OP_TRUE, lip005::LIFECYCLE_WINDOW);
        m_anchor = Mine();
        LOCK(cs_main);
        auto& coins = State().CoinsTip();
        const uint256 network = m_node.chainman->GetConsensus().hashGenesisBlock;
        const uint256 anchor = m_anchor.index->GetBlockHash();
        registration = lip005::RegistrationId(network, 7, proposal, 1);
        lip005::State peg;
        auto& reg = peg.registrations[registration];
        reg.proposal = {7, "Recovery", uint256{2}, uint256{3}, 1, false};
        reg.origin = {proposal, 1, 1};
        reg.status = lip005::Status::ACTIVE;
        reg.activation = anchor;
        reg.activation_height = m_anchor.index->nHeight;
        reg.escrow = 100 * COIN;
        reg.outpoint = treasury;
        coins.AddCoin(treasury, Coin{CTxOut{reg.escrow, lip005::TreasuryScript(registration)}, 1, false}, false);
        coins.AddCoin(funding, Coin{CTxOut{10 * COIN + CANONICAL_FEE, P2WSH_OP_TRUE}, 1, false}, false);
        coins.SetLIP005State(std::move(peg), m_node.chainman->GetConsensus(), m_anchor.index->nHeight, anchor, m_anchor.index->pprev->GetBlockHash());
    }

    lip005::Bundle Proposal() const
    {
        const lip005::Terms terms{uint256{4}, 0, uint32_t(m_anchor.index->nHeight), P2WSH_OP_TRUE, COIN, CANONICAL_FEE};
        return {registration, {{lip005::RequestId(registration, terms), terms}}, terms.net, terms.share};
    }

    CTransactionRef TopUp() const
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(treasury);
        tx.vin.emplace_back(funding);
        tx.vin.back().scriptWitness.stack = {WITNESS_STACK_ELEM_OP_TRUE};
        tx.vout.emplace_back(110 * COIN, lip005::TreasuryScript(registration));
        tx.vout.emplace_back(0, lip005::EncodeScript(lip005::Deposit{registration, uint256{4}}));
        return MakeTransactionRef(std::move(tx));
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_chainstate_tests, MWEBViewTestingSetup)

// Compaction removes old spent leaves while preserving recent undo, all light-client proofs and restartable forward operation.
BOOST_AUTO_TEST_CASE(spent_history_compaction_lifecycle)
{
    const auto history = PopulateSpentHistory();
    const auto tip_proofs = Segments(*m_cache->GetMWEBView());
    const auto horizon_proofs = [&] {
        mw::CoinsViewCache historical(m_cache->GetMWEBView());
        historical.UndoBlock(history.tip.undo);
        return Segments(historical);
    }();
    const auto before = MMRInfoDB(m_db->GetDB()).GetLatest();
    BOOST_REQUIRE(before);
    m_cache->GetMWEBView()->Compact(history.horizon.block->GetHeader(), history.retained);
    auto info = MMRInfoDB(m_db->GetDB()).GetLatest();
    BOOST_REQUIRE(info);
    BOOST_CHECK_EQUAL(info->version, 2);
    BOOST_CHECK_EQUAL(info->compacted->GetHeight(), 101);
    BOOST_CHECK_EQUAL(info->compacted->GetNumTXOs(), 6U);
    BOOST_CHECK(!info->cleanup_pending);
    BOOST_CHECK(*info->compacted == *history.horizon.block->GetHeader());
    BOOST_CHECK(!File(PMMR::GetPath(m_path_root / "mweb", 'O', before->index)).Exists());
    LeafDB leaves('O', m_db->GetDB());
    BOOST_CHECK(!leaves.Get(mmr::LeafIndex::At(0)));
    BOOST_CHECK(!leaves.Get(mmr::LeafIndex::At(1)));
    for (uint64_t i = 2; i < 7; ++i) BOOST_CHECK(leaves.Get(mmr::LeafIndex::At(i)));
    CheckRoots(*m_cache, history.tip.block->GetHeader());
    CheckSegments(tip_proofs, *m_cache->GetMWEBView());
    {
        mw::CoinsViewCache historical(m_cache->GetMWEBView());
        historical.UndoBlock(history.tip.undo);
        CheckSegments(horizon_proofs, historical);
    }
    m_cache->GetMWEBView()->Compact(history.horizon.block->GetHeader(), history.retained);
    BOOST_CHECK_EQUAL(MMRInfoDB(m_db->GetDB()).GetLatest()->index, info->index);

    Reopen(history.tip.block->GetHeader());
    CheckRoots(*m_cache, history.tip.block->GetHeader());
    CheckSegments(tip_proofs, *m_cache->GetMWEBView());
    m_cache->GetMWEBCacheView()->UndoBlock(history.tip.undo);
    m_cache->SetBestBlock(history.horizon.Hash());
    CheckCoin(*m_cache, history.deposits[2], 100);
    CheckSegments(horizon_proofs, *m_cache->GetMWEBView());
    BOOST_CHECK_THROW(m_cache->GetMWEBCacheView()->UndoBlock(history.horizon.undo), std::runtime_error);
    CheckRoots(*m_cache, history.horizon.block->GetHeader());
    CheckCoin(*m_cache, history.deposits[2], 100);
    BOOST_REQUIRE(m_cache->Flush());
    Reopen(history.horizon.block->GetHeader());
    const auto replacement = Apply(*m_cache, {history.recent});
    BOOST_CHECK(replacement.Hash() == history.tip.Hash());
    BOOST_REQUIRE(m_cache->Flush());
    const auto retained = m_cache->GetMWEBView()->GetLeafSet()->ToBitSet();
    m_cache->GetMWEBView()->Compact(replacement.block->GetHeader(), retained);
    BOOST_CHECK(!LeafDB('O', m_db->GetDB()).Get(mmr::LeafIndex::At(2)));
    BOOST_CHECK(!PruneList::GetPath(m_path_root / "mweb", info->compact_index).Exists());
    Reopen(replacement.block->GetHeader());
    CheckSegments(tip_proofs, *m_cache->GetMWEBView());
    CheckCoin(*m_cache, history.recent.GetOutputs().front(), 102);
}

// Failure before publication preserves the old generation; retrying replaces orphan files and survives another restart.
BOOST_AUTO_TEST_CASE(spent_history_compaction_unpublished_generation)
{
    const auto history = PopulateSpentHistory();
    const auto proofs = Segments(*m_cache->GetMWEBView());
    const auto before = MMRInfoDB(m_db->GetDB()).GetLatest();
    const auto target = LeafSet::GetPath(m_path_root / "mweb", before->index + 1);
    target.CreateDir();
    BOOST_CHECK_THROW(m_cache->GetMWEBView()->Compact(history.horizon.block->GetHeader(), history.retained), FileException);
    BOOST_CHECK_EQUAL(MMRInfoDB(m_db->GetDB()).GetLatest()->index, before->index);
    BOOST_CHECK(LeafDB('O', m_db->GetDB()).Get(mmr::LeafIndex::At(0)));
    BOOST_CHECK(!m_cache->GetMWEBView()->GetCompactionHeight());
    CheckRoots(*m_cache, history.tip.block->GetHeader());
    Reopen(history.tip.block->GetHeader());
    CheckRoots(*m_cache, history.tip.block->GetHeader());
    target.Remove();
    m_cache->GetMWEBView()->Compact(history.horizon.block->GetHeader(), history.retained);
    BOOST_CHECK(!LeafDB('O', m_db->GetDB()).Get(mmr::LeafIndex::At(0)));
    CheckRoots(*m_cache, history.tip.block->GetHeader());
    Reopen(history.tip.block->GetHeader());
    CheckRoots(*m_cache, history.tip.block->GetHeader());
    CheckSegments(proofs, *m_cache->GetMWEBView());
}

// A crash after publishing the new generation but during leaf deletion resumes cleanup without recompacting the files.
BOOST_AUTO_TEST_CASE(spent_history_compaction_resumes_leaf_cleanup)
{
    const auto history = PopulateSpentHistory();
    auto info = *MMRInfoDB(m_db->GetDB()).GetLatest();
    ++info.index;
    info.version = 2;
    info.compact_index = info.index;
    info.compacted = *history.horizon.block->GetHeader();
    info.cleanup_pending = true;
    auto view = m_db->GetMWEBView();
    auto mmr = std::dynamic_pointer_cast<PMMR>(view->GetOutputPMMR())->Compact(
        info.index, MMRUtil::BuildCompactBitSet(6, history.retained), 6);
    auto leafset = std::dynamic_pointer_cast<LeafSet>(view->GetLeafSet())->Copy(info.index);
    CDBBatch interrupted(*m_db->GetDB());
    MMRInfoDB(m_db->GetDB(), &interrupted).Save(info);
    LeafDB('O', m_db->GetDB(), &interrupted).Remove({mmr::LeafIndex::At(0)});
    BOOST_REQUIRE(m_db->GetDB()->WriteBatch(interrupted, true));
    mmr.reset();
    leafset.reset();
    view.reset();
    Reopen(history.tip.block->GetHeader());
    BOOST_CHECK(m_cache->GetMWEBView()->NeedsCompaction(101));
    BOOST_CHECK(LeafDB('O', m_db->GetDB()).Get(mmr::LeafIndex::At(1)));
    m_cache->GetMWEBView()->Compact(history.horizon.block->GetHeader(), history.retained);
    BOOST_CHECK(!LeafDB('O', m_db->GetDB()).Get(mmr::LeafIndex::At(1)));
    BOOST_CHECK(!m_cache->GetMWEBView()->NeedsCompaction(101));
    BOOST_CHECK_EQUAL(MMRInfoDB(m_db->GetDB()).GetLatest()->index, info.index);
    CheckRoots(*m_cache, history.tip.block->GetHeader());
}

// Missing compacted files fail closed on restart instead of silently treating pruned hash offsets as a complete MMR.
BOOST_AUTO_TEST_CASE(spent_history_compaction_missing_files)
{
    const auto history = PopulateSpentHistory();
    m_cache->GetMWEBView()->Compact(history.horizon.block->GetHeader(), history.retained);
    const auto info = MMRInfoDB(m_db->GetDB()).GetLatest();
    m_cache.reset();
    m_db->SetMWEBView(nullptr);
    const auto path = PruneList::GetPath(m_path_root / "mweb", info->compact_index);
    const auto bytes = File(path).ReadBytes();
    path.Remove();
    BOOST_CHECK_THROW(mw::CoinsViewDB::Open(m_path_root / "mweb", history.tip.block->GetHeader(), m_db->GetDB()), FileException);
    File(path).Write(bytes);
    const auto hash_path = PMMR::GetPath(m_path_root / "mweb", 'O', info->index);
    hash_path.Remove();
    BOOST_CHECK_THROW(mw::CoinsViewDB::Open(m_path_root / "mweb", history.tip.block->GetHeader(), m_db->GetDB()), dbwrapper_error);
    BOOST_CHECK(!hash_path.Exists());
}

// Unreadable or missing metadata for an existing MWEB tip cannot silently open a fresh, uncompacted generation.
BOOST_AUTO_TEST_CASE(spent_history_compaction_corrupt_metadata)
{
    const auto history = PopulateSpentHistory();
    m_cache->GetMWEBView()->Compact(history.horizon.block->GetHeader(), history.retained);
    const auto info = MMRInfoDB(m_db->GetDB()).GetLatest();
    m_cache.reset();
    m_db->SetMWEBView(nullptr);
    const std::string key = "M" + std::to_string(std::numeric_limits<uint32_t>::max());
    for (const bool missing : {false, true}) {
        if (missing) BOOST_REQUIRE(m_db->GetDB()->Erase(key));
        else BOOST_REQUIRE(m_db->GetDB()->Write(key, uint8_t{2})); // Truncated version 2 record.
        BOOST_CHECK_THROW(mw::CoinsViewDB::Open(m_path_root / "mweb", history.tip.block->GetHeader(), m_db->GetDB()), dbwrapper_error);
        BOOST_CHECK(!PMMR::GetPath(m_path_root / "mweb", 'O', 0).Exists());
        MMRInfoDB(m_db->GetDB()).Save(*info);
    }
    Reopen(history.tip.block->GetHeader());
    CheckRoots(*m_cache, history.tip.block->GetHeader());
}

// Deleting more than one batch of synthetic spent leaf records preserves the remaining leaf and the published MMR root.
BOOST_AUTO_TEST_CASE(spent_history_compaction_multiple_delete_batches)
{
    constexpr uint64_t NUM_LEAVES{10002};
    const auto header = [&] {
        const auto view = m_db->GetMWEBView();
        PMMRCache cache(view->GetOutputPMMR());
        for (uint64_t i = 0; i < NUM_LEAVES; ++i) cache.Add(std::vector<uint8_t>(32, i % 251));
        CDBBatch batch(*m_db->GetDB());
        cache.Flush(1, &batch);
        const auto leafset = std::dynamic_pointer_cast<LeafSet>(view->GetLeafSet());
        leafset->Add(mmr::LeafIndex::At(NUM_LEAVES - 1));
        leafset->Flush(1);
        const auto header = std::make_shared<mw::Header>(100, cache.Root(), mw::Hash{}, leafset->Root(),
            BlindingFactor{}, BlindingFactor{}, NUM_LEAVES, 0);
        MMRInfoDB(m_db->GetDB(), &batch).Save(MMRInfo{0, 1, header->GetHash(), 0, std::nullopt});
        batch.Write(uint8_t{'B'}, uint256{header->GetHash().vec()});
        BOOST_REQUIRE(m_db->GetDB()->WriteBatch(batch, true));
        return header;
    }();
    Reopen(header);
    m_cache->GetMWEBView()->Compact(header, m_cache->GetMWEBView()->GetLeafSet()->ToBitSet());
    const auto info = MMRInfoDB(m_db->GetDB()).GetLatest();
    BOOST_CHECK(!info->cleanup_pending);
    LeafDB leaves('O', m_db->GetDB());
    for (uint64_t i = 0; i < NUM_LEAVES - 1; ++i) BOOST_CHECK(!leaves.Get(mmr::LeafIndex::At(i)));
    BOOST_CHECK(leaves.Get(mmr::LeafIndex::At(NUM_LEAVES - 1)));
    Reopen(header);
    CheckRoots(*m_cache, header);
}

// A height boundary still prevents disconnecting empty blocks when the MMR leaf count does not change.
BOOST_AUTO_TEST_CASE(spent_history_compaction_empty_blocks)
{
    const auto first = Apply(*m_cache, {});
    const auto horizon = Apply(*m_cache, {});
    const auto tip = Apply(*m_cache, {});
    BOOST_CHECK_THROW(m_cache->GetMWEBView()->Compact(horizon.block->GetHeader(), BitSet{}), std::runtime_error);
    BOOST_REQUIRE(m_cache->Flush());
    m_cache->GetMWEBView()->Compact(horizon.block->GetHeader(), BitSet{});
    Reopen(tip.block->GetHeader());
    m_cache->GetMWEBCacheView()->UndoBlock(tip.undo);
    CheckRoots(*m_cache, horizon.block->GetHeader());
    BOOST_CHECK_THROW(m_cache->GetMWEBCacheView()->UndoBlock(horizon.undo), std::runtime_error);
    CheckRoots(*m_cache, horizon.block->GetHeader());
    m_cache->SetBestBlock(horizon.Hash());
    BOOST_REQUIRE(m_cache->Flush());
    BOOST_CHECK_THROW(m_cache->GetMWEBView()->Compact(first.block->GetHeader(), BitSet{}), std::runtime_error);
    const auto deposit = m_txs.Pegin();
    const auto next = Apply(*m_cache, {deposit});
    BOOST_REQUIRE(m_cache->Flush());
    Reopen(next.block->GetHeader());
    CheckCoin(*m_cache, deposit.GetOutputs().front(), 102);
}

// Full compaction headers round-trip, while legacy empty hashes retain their encoding and unsupported populated hashes are rejected.
BOOST_AUTO_TEST_CASE(spent_history_metadata_versions)
{
    const auto header = Apply(*m_cache, {m_txs.Pegin()}).block->GetHeader();
    for (const uint8_t version : {0, 1, 2}) {
        for (const bool populated : {false, true}) {
            MMRInfo info{version, 7, header->GetHash(), populated ? 4U : 0U, std::nullopt};
            CDataStream expected(SER_NETWORK, PROTOCOL_VERSION);
            expected << info.version << info.index << info.pruned << info.compact_index;
            if (version == 2) {
                if (populated) info.compacted = *header;
                info.cleanup_pending = populated;
                expected << info.compacted << info.cleanup_pending;
            } else {
                const std::optional<mw::Hash> legacy = populated ? std::make_optional(header->GetHash()) : std::nullopt;
                expected << legacy;
                if (populated) {
                    MMRInfo decoded;
                    BOOST_CHECK_THROW(expected >> decoded, std::ios_base::failure);
                    continue;
                }
            }
            const auto bytes = info.Serialized();
            BOOST_REQUIRE_EQUAL(bytes.size(), expected.size());
            BOOST_CHECK(std::equal(bytes.begin(), bytes.end(), UCharCast(expected.data())));
            const auto decoded = MMRInfo::Deserialize(bytes);
            BOOST_CHECK_EQUAL(decoded.version, version);
            BOOST_CHECK_EQUAL(decoded.index, info.index);
            BOOST_CHECK_EQUAL(decoded.compact_index, info.compact_index);
            BOOST_CHECK(decoded.pruned == info.pruned);
            BOOST_REQUIRE_EQUAL(decoded.compacted.has_value(), populated);
            if (populated) {
                BOOST_CHECK(decoded.compacted->Serialized() == header->Serialized());
                BOOST_CHECK(decoded.compacted->GetHash() == header->GetHash());
                BOOST_CHECK_EQUAL(decoded.compacted->GetHeight(), header->GetHeight());
                BOOST_CHECK_EQUAL(decoded.compacted->GetNumTXOs(), header->GetNumTXOs());
            }
            BOOST_CHECK_EQUAL(decoded.cleanup_pending, info.cleanup_pending);
        }
    }
}

// Views without an MWEB backend answer MWEB lookups as missing instead of dereferencing a nonexistent cache.
BOOST_AUTO_TEST_CASE(canonical_only_view_handles_mweb_lookups)
{
    CCoinsView base;
    CCoinsViewCache cache(&base);
    const auto tx = m_txs.Pegin();
    BOOST_CHECK(!cache.GetMWEBView());
    CheckMissing(cache, tx.GetOutputs().front());
}

// Each cache charges its own MWEB changes; nested and disk flushes transfer state and release local allocations.
BOOST_AUTO_TEST_CASE(mweb_memory_accounting_follows_cache_lifecycle)
{
    const size_t empty_usage = m_cache->DynamicMemoryUsage();
    const auto deposit = m_txs.Pegin();
    Apply(*m_cache, {deposit});
    const size_t funded_usage = m_cache->DynamicMemoryUsage();
    BOOST_CHECK_GT(funded_usage, empty_usage + sizeof(mw::Coin) + RangeProof::SIZE);
    BOOST_CHECK_EQUAL(m_cache->GetCacheSize(), 0U);

    CCoinsViewCache child(m_cache.get());
    const size_t child_empty_usage = child.DynamicMemoryUsage();
    BOOST_CHECK_LT(child_empty_usage, funded_usage);
    CheckCoin(child, deposit.GetOutputs().front(), 100);
    BOOST_CHECK_EQUAL(child.DynamicMemoryUsage(), child_empty_usage);
    const auto spend = m_txs.Spend(deposit.GetOutputs().front());
    const auto applied = Apply(child, {spend});
    BOOST_CHECK_GT(child.DynamicMemoryUsage(), child_empty_usage + sizeof(mw::Coin) + RangeProof::SIZE);
    BOOST_CHECK_EQUAL(m_cache->DynamicMemoryUsage(), funded_usage);

    BOOST_REQUIRE(child.Flush());
    BOOST_CHECK_EQUAL(child.DynamicMemoryUsage(), child_empty_usage);
    BOOST_CHECK_GT(m_cache->DynamicMemoryUsage(), funded_usage);
    CheckMissing(*m_cache, deposit.GetOutputs().front());
    CheckCoin(*m_cache, spend.GetOutputs().front(), 101);
    CheckRoots(*m_cache, applied.block->GetHeader());

    BOOST_REQUIRE(m_cache->Flush());
    BOOST_CHECK_EQUAL(m_cache->DynamicMemoryUsage(), child_empty_usage);
    m_cache->ReallocateCache();
    BOOST_CHECK_EQUAL(m_cache->DynamicMemoryUsage(), child_empty_usage);
    CheckCoin(*m_cache, spend.GetOutputs().front(), 101);
    CheckRoots(*m_cache, applied.block->GetHeader());

    CCoinsView canonical_only;
    child.SetBackend(canonical_only);
    BOOST_CHECK_EQUAL(child.DynamicMemoryUsage(), CCoinsViewCache(&canonical_only).DynamicMemoryUsage());
}

// Undoing the first MWEB block keeps pending actions charged until the null-header state is flushed.
BOOST_AUTO_TEST_CASE(mweb_memory_accounting_after_undo)
{
    const size_t empty_usage = m_cache->DynamicMemoryUsage();
    const auto deposit = m_txs.Pegin();
    const auto applied = Apply(*m_cache, {deposit});
    m_cache->GetMWEBCacheView()->UndoBlock(applied.undo);
    BOOST_CHECK_GT(m_cache->DynamicMemoryUsage(), empty_usage + sizeof(mw::Coin) + RangeProof::SIZE);
    CheckMissing(*m_cache, deposit.GetOutputs().front());
    CheckRoots(*m_cache, nullptr);
    BOOST_REQUIRE(m_cache->Flush());
    BOOST_CHECK_EQUAL(m_cache->DynamicMemoryUsage(), empty_usage);
    CheckMissing(*m_db, deposit.GetOutputs().front());
    CheckRoots(*m_db, nullptr);
}

// A child cache exposes newly connected MWEB and canonical coins without publishing either to the database.
BOOST_AUTO_TEST_CASE(unflushed_changes_are_visible_only_in_cache)
{
    const auto tx = m_txs.Pegin();
    const auto applied = Apply(*m_cache, {tx});
    const auto canonical = AddCanonical(*m_cache);
    CheckCoin(*m_cache, tx.GetOutputs().front(), 100);
    CheckMissing(*m_db, tx.GetOutputs().front());
    BOOST_CHECK(m_cache->HaveCoin(canonical));
    BOOST_CHECK(!m_db->HaveCoin(canonical));
    BOOST_CHECK(m_cache->GetBestBlock() == applied.Hash());
    BOOST_CHECK(m_db->GetBestBlock().IsNull());
    CheckRoots(*m_cache, applied.block->GetHeader());
}

// Flushing a nested cache publishes both kinds of coin and its tip to the parent, but not yet to disk.
BOOST_AUTO_TEST_CASE(nested_flush_updates_both_coin_views_and_tip)
{
    const auto tx = m_txs.Pegin();
    CCoinsViewCache child(m_cache.get());
    const auto applied = Apply(child, {tx});
    const auto canonical = AddCanonical(child);
    CheckMissing(*m_cache, tx.GetOutputs().front());
    BOOST_REQUIRE(child.Flush());
    CheckCoin(*m_cache, tx.GetOutputs().front(), 100);
    BOOST_CHECK(m_cache->HaveCoin(canonical));
    BOOST_CHECK(m_cache->GetBestBlock() == applied.Hash());
    CheckMissing(*m_db, tx.GetOutputs().front());
    BOOST_CHECK(!m_db->HaveCoin(canonical));
    CheckRoots(*m_cache, applied.block->GetHeader());
}

// Discarding a speculative spend leaves the parent coin, roots, and tip untouched.
BOOST_AUTO_TEST_CASE(discarded_child_does_not_publish_spends)
{
    const auto parent = m_txs.Pegin();
    const auto first = Apply(*m_cache, {parent});
    const auto spend = m_txs.Spend(parent.GetOutputs().front());
    {
        CCoinsViewCache child(m_cache.get());
        Apply(child, {spend});
        CheckMissing(child, parent.GetOutputs().front());
        CheckCoin(child, spend.GetOutputs().front(), 101);
    }
    CheckCoin(*m_cache, parent.GetOutputs().front(), 100);
    CheckMissing(*m_cache, spend.GetOutputs().front());
    BOOST_CHECK(m_cache->GetBestBlock() == first.Hash());
    CheckRoots(*m_cache, first.block->GetHeader());
}

// A cached MWEB spend masks a still-unspent database coin, including through another nested cache and Uncache calls.
BOOST_AUTO_TEST_CASE(mweb_spend_tombstone_prevents_read_through)
{
    const auto tx = m_txs.Pegin();
    Apply(*m_cache, {tx});
    BOOST_REQUIRE(m_cache->Flush());
    const auto& output = tx.GetOutputs().front();
    CheckCoin(*m_db, output, 100);
    m_cache->GetMWEBCacheView()->SpendCoin(output.GetOutputID());
    CCoinsViewCache child(m_cache.get());
    CheckMissing(*m_cache, output);
    CheckMissing(child, output);
    child.Uncache(output.GetOutputID());
    m_cache->Uncache(output.GetOutputID());
    CheckMissing(child, output);
    CheckCoin(*m_db, output, 100);
}

// MWEB availability is separate from the canonical HaveCoinInCache hint used during admission and uncaching.
BOOST_AUTO_TEST_CASE(mweb_availability_does_not_use_canonical_cache_hint)
{
    const auto tx = m_txs.Pegin();
    Apply(*m_cache, {tx});
    const auto& output = tx.GetOutputs().front();
    BOOST_CHECK(m_cache->GetMWEBCacheView()->HasCoinInCache(output.GetOutputID()));
    BOOST_CHECK(!m_cache->HaveCoinInCache(output.GetOutputID()));
    CheckCoin(*m_cache, output, 100);
}

// Switching a coins backend must rebuild its MWEB overlay instead of retaining outputs from the old backend.
BOOST_AUTO_TEST_CASE(backend_switch_replaces_mweb_overlay)
{
    const auto tx = m_txs.Pegin();
    Apply(*m_cache, {tx});
    CCoinsViewCache overlay(m_cache.get());
    CheckCoin(overlay, tx.GetOutputs().front(), 100);
    CCoinsView canonical_only;
    overlay.SetBackend(canonical_only);
    BOOST_CHECK(!overlay.GetMWEBView());
    CheckMissing(overlay, tx.GetOutputs().front());
    overlay.SetBackend(*m_cache);
    CheckCoin(overlay, tx.GetOutputs().front(), 100);
}

// UpdateCoins spends and creates both kinds of output in the paired canonical and MWEB caches.
BOOST_AUTO_TEST_CASE(update_coins_tracks_hybrid_spends_in_both_views)
{
    const auto funding = m_txs.Pegin();
    Apply(*m_cache, {funding});
    const auto canonical = AddCanonical(*m_cache, /*pegout=*/true);
    const auto spend = m_txs.Spend(funding.GetOutputs().front());
    auto hybrid = Wrap(spend);
    hybrid.vin.emplace_back(canonical);
    hybrid.vout.emplace_back(COIN - CANONICAL_FEE, P2WSH_OP_TRUE);
    const CTransaction tx{hybrid};
    BOOST_REQUIRE(m_cache->HaveInputs(tx));
    UpdateCoins(tx, *m_cache, 101);
    BOOST_CHECK(!m_cache->HaveInputs(tx));
    CheckMissing(*m_cache, funding.GetOutputs().front());
    CheckCoin(*m_cache, spend.GetOutputs().front(), 101);
    BOOST_CHECK(!m_cache->HaveCoin(canonical));
    BOOST_CHECK(m_cache->HaveCoin(COutPoint{tx.GetHash(), 0}));
}

// HogAddr is immediately spendable by the next HogEx; only subsequent HogEx outputs receive the peg-out maturity flag.
BOOST_AUTO_TEST_CASE(add_coins_distinguishes_hogaddr_from_pegouts)
{
    CMutableTransaction hogex;
    hogex.m_hogEx = true;
    hogex.vin.emplace_back(uint256::ONE, 0);
    hogex.vout = {{5 * COIN, CScript() << OP_8 << std::vector<uint8_t>(32, 1)},
                 {COIN, P2WSH_OP_TRUE}, {2 * COIN, P2WSH_OP_TRUE}};
    const CTransaction tx{hogex};
    AddCoins(*m_cache, tx, 100);
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        const auto& coin = m_cache->AccessCoin(COutPoint{tx.GetHash(), static_cast<uint32_t>(i)});
        BOOST_REQUIRE(!coin.IsSpent());
        BOOST_CHECK_EQUAL(coin.IsPegout(), i > 0);
        BOOST_CHECK(!coin.IsCoinBase());
        BOOST_CHECK_EQUAL(coin.nHeight, 100U);
    }
}

// An in-block MWEB parent/child spend leaves only the child unspent, and undo removes both newly created outputs.
BOOST_AUTO_TEST_CASE(in_block_spend_and_undo_restore_empty_view)
{
    const auto parent = m_txs.Pegin();
    const auto child = m_txs.Spend(parent.GetOutputs().front());
    const auto applied = Apply(*m_cache, {parent, child});
    CheckMissing(*m_cache, parent.GetOutputs().front());
    CheckCoin(*m_cache, child.GetOutputs().front(), 100);
    BOOST_REQUIRE_EQUAL(applied.undo->GetCoinsAdded().size(), 2U);
    BOOST_REQUIRE_EQUAL(applied.undo->GetCoinsSpent().size(), 1U);
    m_cache->GetMWEBCacheView()->UndoBlock(applied.undo);
    CheckMissing(*m_cache, parent.GetOutputs().front());
    CheckMissing(*m_cache, child.GetOutputs().front());
    CheckRoots(*m_cache, nullptr);
}

// A database flush and cold reopen retain canonical peg-out metadata, MWEB coins, both commitments, and the committed tip.
BOOST_AUTO_TEST_CASE(flush_and_reopen_preserve_paired_chainstate)
{
    const auto tx = m_txs.Pegin();
    const auto applied = Apply(*m_cache, {tx});
    const auto canonical = AddCanonical(*m_cache, /*pegout=*/true);
    BOOST_REQUIRE(m_cache->Flush());
    Reopen(applied.block->GetHeader());
    BOOST_CHECK(m_db->GetBestBlock() == applied.Hash());
    BOOST_CHECK(m_db->GetHeadBlocks().empty());
    CheckRoots(*m_db, applied.block->GetHeader());
    CheckCoin(*m_db, tx.GetOutputs().front(), 100);
    Coin coin;
    BOOST_REQUIRE(m_db->GetCoin(canonical, coin));
    BOOST_CHECK(coin.IsPegout());
    BOOST_CHECK_EQUAL(coin.nHeight, 100U);
    BOOST_CHECK_EQUAL(coin.out.nValue, COIN);
}

// A persisted spend stays spent after reopening, while its replacement keeps its height and MMR position.
BOOST_AUTO_TEST_CASE(persisted_spend_survives_reopen)
{
    const auto deposit = m_txs.Pegin();
    Apply(*m_cache, {deposit});
    BOOST_REQUIRE(m_cache->Flush());
    const auto spend = m_txs.Spend(deposit.GetOutputs().front());
    const auto applied = Apply(*m_cache, {spend});
    const auto expected_coin = m_cache->GetMWEBView()->GetCoin(spend.GetOutputs().front().GetOutputID());
    BOOST_REQUIRE(expected_coin);
    BOOST_REQUIRE(m_cache->Flush());
    Reopen(applied.block->GetHeader());
    CheckMissing(*m_cache, deposit.GetOutputs().front());
    CheckCoin(*m_cache, spend.GetOutputs().front(), 101);
    const auto recovered = m_db->GetMWEBView()->GetCoin(spend.GetOutputs().front().GetOutputID());
    BOOST_REQUIRE(recovered);
    BOOST_CHECK(recovered->GetLeafIndex() == expected_coin->GetLeafIndex());
    CheckRoots(*m_cache, applied.block->GetHeader());
}

// Undoing a persisted block restores the original coin and leaf index, and the restored state itself survives another reopen.
BOOST_AUTO_TEST_CASE(persisted_undo_restores_original_coin_and_roots)
{
    const auto deposit = m_txs.Pegin();
    const auto first = Apply(*m_cache, {deposit});
    const auto original = m_cache->GetMWEBView()->GetCoin(deposit.GetOutputs().front().GetOutputID());
    BOOST_REQUIRE(m_cache->Flush());
    const auto spend = m_txs.Spend(deposit.GetOutputs().front());
    const auto second = Apply(*m_cache, {spend});
    BOOST_REQUIRE(m_cache->Flush());
    Reopen(second.block->GetHeader());
    m_cache->GetMWEBCacheView()->UndoBlock(second.undo);
    m_cache->SetBestBlock(first.Hash());
    BOOST_REQUIRE(m_cache->Flush());
    Reopen(first.block->GetHeader());
    CheckCoin(*m_cache, deposit.GetOutputs().front(), 100);
    CheckMissing(*m_cache, spend.GetOutputs().front());
    BOOST_CHECK(m_cache->GetMWEBView()->GetCoin(deposit.GetOutputs().front().GetOutputID())->GetLeafIndex() == original->GetLeafIndex());
    BOOST_CHECK(m_db->GetBestBlock() == first.Hash());
    CheckRoots(*m_cache, first.block->GetHeader());
}

// Rewinding the first persisted MWEB block must flush the now-null header and empty commitments, not leave old disk state behind.
BOOST_AUTO_TEST_CASE(rewinding_first_mweb_block_persists_empty_state)
{
    const auto tx = m_txs.Pegin();
    const auto first = Apply(*m_cache, {tx});
    BOOST_REQUIRE(m_cache->Flush());
    m_cache->GetMWEBCacheView()->UndoBlock(first.undo);
    m_cache->SetBestBlock(uint256::ONE);
    BOOST_REQUIRE(m_cache->Flush());
    Reopen(nullptr);
    CheckMissing(*m_db, tx.GetOutputs().front());
    CheckRoots(*m_db, nullptr);
    BOOST_CHECK(m_db->GetBestBlock() == uint256::ONE);
    const auto replacement = m_txs.Pegin(2 * COIN);
    const auto next = Apply(*m_cache, {replacement});
    BOOST_REQUIRE(m_cache->Flush());
    Reopen(next.block->GetHeader());
    CheckCoin(*m_db, replacement.GetOutputs().front(), 100);
    CheckMissing(*m_db, tx.GetOutputs().front());
}

// A late commitment failure preserves cached coins, roots, and accounted memory, allowing the valid block to be retried.
BOOST_AUTO_TEST_CASE(failed_mweb_apply_is_atomic)
{
    const auto deposit = m_txs.Pegin();
    const auto first = Apply(*m_cache, {deposit});
    const auto spend = m_txs.Spend(deposit.GetOutputs().front());
    const auto valid = mw::CoinsViewCache(m_cache->GetMWEBView()).BuildNextBlock(101, {spend.GetTransaction()});
    const auto bad_header = mw::MutHeader{valid->GetHeader()}.SetOutputRoot(mw::Hash{}).Build();
    const auto invalid = std::make_shared<mw::Block>(bad_header, valid->GetTxBody());
    const size_t usage = m_cache->DynamicMemoryUsage();
    BOOST_CHECK_EXCEPTION(m_cache->GetMWEBCacheView()->ApplyBlock(invalid), ValidationException,
        [](const auto& error) { return error.GetType() == EConsensusError::MMR_MISMATCH; });
    BOOST_CHECK_EQUAL(m_cache->DynamicMemoryUsage(), usage);
    CheckCoin(*m_cache, deposit.GetOutputs().front(), 100);
    CheckMissing(*m_cache, spend.GetOutputs().front());
    CheckRoots(*m_cache, first.block->GetHeader());
    m_cache->GetMWEBCacheView()->ApplyBlock(valid);
    CheckMissing(*m_cache, deposit.GetOutputs().front());
    CheckCoin(*m_cache, spend.GetOutputs().front(), 101);
    CheckRoots(*m_cache, valid->GetHeader());
}

// A failed MWEB write retains pending allocations, leaves the database tip unchanged, and prevents later flushes on that instance.
BOOST_AUTO_TEST_CASE(failed_mweb_flush_does_not_publish_and_latches_failure)
{
    const auto first_tx = m_txs.Pegin();
    const auto first = Apply(*m_cache, {first_tx});
    BOOST_REQUIRE(m_cache->Flush());
    const auto base = m_db->GetMWEBView();
    m_cache.reset();
    m_db->SetMWEBView(std::make_shared<FailingMWEBView>(base));
    m_cache = std::make_unique<CCoinsViewCache>(m_db.get());
    const auto second_tx = m_txs.Pegin(2 * COIN);
    const auto second = Apply(*m_cache, {second_tx});
    const auto canonical = AddCanonical(*m_cache);
    const size_t usage = m_cache->GetMWEBCacheView()->DynamicMemoryUsage();
    BOOST_CHECK(!m_cache->Flush());
    BOOST_CHECK_EQUAL(m_cache->GetMWEBCacheView()->DynamicMemoryUsage(), usage);
    BOOST_CHECK(m_db->GetBestBlock() == first.Hash());
    BOOST_CHECK(m_db->GetHeadBlocks().empty());
    BOOST_CHECK(!m_db->HaveCoin(canonical));
    CheckMissing(*m_db, second_tx.GetOutputs().front());
    CheckCoin(*m_db, first_tx.GetOutputs().front(), 100);
    m_cache.reset();
    m_db->SetMWEBView(base);
    CCoinsViewCache retry(m_db.get());
    retry.SetBestBlock(second.Hash());
    BOOST_CHECK(!retry.Flush());
    BOOST_CHECK(m_db->GetBestBlock() == first.Hash());
}

// Mining an empty extension advances the paired tips and HogAddr while preserving the empty output commitments and zero supply.
BOOST_FIXTURE_TEST_CASE(empty_block_advances_chainstate_metadata, MWEBChainstateTestingSetup)
{
    const auto next = Mine();
    CheckTip(next);
    BOOST_CHECK_EQUAL(next.index->mweb_amount, 0);
    BOOST_CHECK_EQUAL(next.index->mweb_header->GetNumTXOs(), 0U);
    LOCK(cs_main);
    BOOST_CHECK(!State().CoinsTip().HaveCoin(COutPoint{m_anchor.index->hogex_hash, 0}));
}

// Connecting a peg-in consumes its canonical funding and bridge output and creates the corresponding MWEB coin and locked balance.
BOOST_FIXTURE_TEST_CASE(pegin_connect_updates_both_utxo_sets, MWEBChainstateTestingSetup)
{
    const auto deposit = m_txs.Pegin();
    const auto tx = FundPegin(deposit);
    const auto mined = Mine({tx});
    CheckTip(mined);
    BOOST_CHECK_EQUAL(mined.index->mweb_amount, DEPOSIT - MWEB_FEE);
    LOCK(cs_main);
    CheckCoin(State().CoinsTip(), deposit.GetOutputs().front(), mined.index->nHeight);
    BOOST_CHECK(!State().CoinsTip().HaveCoin(tx->vin.front().prevout));
    BOOST_CHECK(!State().CoinsTip().HaveCoin(COutPoint{tx->GetHash(), 0}));
    BOOST_REQUIRE_EQUAL(mined.block.vtx.size(), 3U);
    BOOST_CHECK(!mined.block.vtx[1]->HasMWEBTx());
}

// A mined peg-out removes its MWEB input, creates MWEB change and a maturity-tagged canonical output, and reduces locked supply.
BOOST_FIXTURE_TEST_CASE(pegout_connect_updates_supply_and_coin_metadata, MWEBChainstateTestingSetup)
{
    const auto deposit = m_txs.Pegin();
    const auto first = Mine({FundPegin(deposit)});
    const auto withdrawal = m_txs.Spend(deposit.GetOutputs().front(), {{3 * COIN, P2WSH_OP_TRUE}});
    const auto second = Mine({MakeTransactionRef(Wrap(withdrawal))});
    CheckTip(second);
    BOOST_CHECK_EQUAL(second.index->mweb_amount, first.index->mweb_amount - 3 * COIN - MWEB_FEE);
    LOCK(cs_main);
    CheckMissing(State().CoinsTip(), deposit.GetOutputs().front());
    CheckCoin(State().CoinsTip(), withdrawal.GetOutputs().front(), second.index->nHeight);
    const auto& pegout = State().CoinsTip().AccessCoin(COutPoint{second.index->hogex_hash, 1});
    BOOST_REQUIRE(!pegout.IsSpent());
    BOOST_CHECK(pegout.IsPegout());
    BOOST_CHECK(!pegout.IsCoinBase());
    BOOST_CHECK_EQUAL(pegout.nHeight, second.index->nHeight);
    BOOST_CHECK_EQUAL(pegout.out.nValue, 3 * COIN);
}

// Invalidating and reconsidering a peg-out block restores and then reapplies both coin sets and exactly the same MWEB commitments.
BOOST_FIXTURE_TEST_CASE(disconnect_and_reconnect_restore_both_coin_sets, MWEBChainstateTestingSetup)
{
    const auto deposit = m_txs.Pegin();
    const auto first = Mine({FundPegin(deposit)});
    const auto withdrawal = m_txs.Spend(deposit.GetOutputs().front(), {{3 * COIN, P2WSH_OP_TRUE}});
    const auto second = Mine({MakeTransactionRef(Wrap(withdrawal))});
    Invalidate(second.index);
    CheckTip(first);
    {
        LOCK(cs_main);
        CheckCoin(State().CoinsTip(), deposit.GetOutputs().front(), first.index->nHeight);
        CheckMissing(State().CoinsTip(), withdrawal.GetOutputs().front());
        BOOST_CHECK(!State().CoinsTip().HaveCoin(COutPoint{second.index->hogex_hash, 1}));
    }
    Reconsider(second.index);
    CheckTip(second);
    LOCK(cs_main);
    CheckMissing(State().CoinsTip(), deposit.GetOutputs().front());
    CheckCoin(State().CoinsTip(), withdrawal.GetOutputs().front(), second.index->nHeight);
    BOOST_CHECK(State().CoinsTip().AccessCoin(COutPoint{second.index->hogex_hash, 1}).IsPegout());
}

// Persisted block undo contains the original MWEB coin and header and can still disconnect the block after reopening coin views.
BOOST_FIXTURE_TEST_CASE(disk_undo_remains_usable_after_coin_view_reopen, MWEBChainstateTestingSetup)
{
    const auto deposit = m_txs.Pegin();
    const auto first = Mine({FundPegin(deposit)});
    const auto spend = m_txs.Spend(deposit.GetOutputs().front());
    const auto second = Mine({MakeTransactionRef(Wrap(spend))});
    Flush();
    {
        LOCK(cs_main);
        CBlockUndo undo;
        BOOST_REQUIRE(node::UndoReadFromDisk(undo, second.index));
        BOOST_REQUIRE(undo.mwundo);
        BOOST_REQUIRE(undo.mwundo->GetPreviousHeader());
        BOOST_CHECK(*undo.mwundo->GetPreviousHeader() == *first.index->mweb_header);
        BOOST_REQUIRE_EQUAL(undo.mwundo->GetCoinsSpent().size(), 1U);
        BOOST_CHECK(undo.mwundo->GetCoinsSpent().front()->GetOutputID() == deposit.GetOutputs().front().GetOutputID());
        ReopenCoins();
    }
    CheckTip(second);
    Invalidate(second.index);
    CheckTip(first);
    LOCK(cs_main);
    CheckCoin(State().CoinsTip(), deposit.GetOutputs().front(), first.index->nHeight);
}

// TestBlockValidity applies its MWEB work only to a temporary cache, leaving the active tip, coins, and roots untouched.
BOOST_FIXTURE_TEST_CASE(block_validity_check_does_not_publish_chainstate, MWEBChainstateTestingSetup)
{
    const auto deposit = m_txs.Pegin();
    const auto tx = FundPegin(deposit);
    {
        LOCK(cs_main);
        const auto result = m_node.chainman->ProcessTransaction(tx);
        BOOST_REQUIRE(result.m_result_type == MempoolAcceptResult::ResultType::VALID);
    }
    const auto candidate = PrepareBlock(m_node, P2WSH_OP_TRUE);
    {
        LOCK(cs_main);
        BlockValidationState state;
        BOOST_REQUIRE_MESSAGE(TestBlockValidity(state, Params(), State(), *candidate, m_anchor.index,
            GetAdjustedTime, false, true), state.ToString());
        CheckMissing(State().CoinsTip(), deposit.GetOutputs().front());
        BOOST_CHECK(State().CoinsTip().HaveCoin(tx->vin.front().prevout));
    }
    CheckTip(m_anchor);
}

// An isolated view can rewind to an ancestor without changing the active chain or its UTXO and MWEB state.
BOOST_FIXTURE_TEST_CASE(arbitrary_ancestor_view_is_isolated, MWEBChainstateTestingSetup)
{
    const auto deposit = m_txs.Pegin();
    const auto first = Mine({FundPegin(deposit)});
    const auto spend = m_txs.Spend(deposit.GetOutputs().front());
    const auto second = Mine({MakeTransactionRef(Wrap(spend))});
    LOCK(cs_main);
    CCoinsViewCache historical(&State().CoinsTip());
    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(State().ActivateArbitraryChain(state, first.index, historical), state.ToString());
    BOOST_CHECK(historical.GetBestBlock() == first.index->GetBlockHash());
    CheckRoots(historical, first.index->mweb_header);
    CheckCoin(historical, deposit.GetOutputs().front(), first.index->nHeight);
    CheckMissing(historical, spend.GetOutputs().front());
    CheckTip(second);
    CheckMissing(State().CoinsTip(), deposit.GetOutputs().front());
    CheckCoin(State().CoinsTip(), spend.GetOutputs().front(), second.index->nHeight);
}

// An isolated fork view reconnects multiple blocks in order and advances its own best block after each connection.
BOOST_FIXTURE_TEST_CASE(arbitrary_fork_view_connects_multiple_blocks_without_publishing, MWEBChainstateTestingSetup)
{
    const auto deposit = m_txs.Pegin();
    const auto fork = Mine({FundPegin(deposit)});
    const auto first_spend = m_txs.Spend(deposit.GetOutputs().front());
    const auto first = Mine({MakeTransactionRef(Wrap(first_spend))});
    const auto second_spend = m_txs.Spend(first_spend.GetOutputs().front());
    const auto second = Mine({MakeTransactionRef(Wrap(second_spend))});
    Invalidate(first.index);
    const auto alternate = m_txs.Spend(deposit.GetOutputs().front(), {{COIN, P2WSH_OP_TRUE}});
    const auto active = Mine({MakeTransactionRef(Wrap(alternate))});
    LOCK(cs_main);
    const auto old_status = second.index->nStatus;
    CCoinsViewCache branch(&State().CoinsTip());
    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(State().ActivateArbitraryChain(state, second.index, branch), state.ToString());
    BOOST_CHECK(branch.GetBestBlock() == second.index->GetBlockHash());
    CheckRoots(branch, second.index->mweb_header);
    CheckMissing(branch, deposit.GetOutputs().front());
    CheckMissing(branch, first_spend.GetOutputs().front());
    CheckMissing(branch, alternate.GetOutputs().front());
    CheckCoin(branch, second_spend.GetOutputs().front(), second.index->nHeight);
    BOOST_CHECK(!branch.HaveCoin(COutPoint{active.index->hogex_hash, 1}));
    BOOST_CHECK_EQUAL(second.index->nStatus, old_status);
    BOOST_CHECK(first.index->pprev == fork.index);
    CheckTip(active);
    CheckCoin(State().CoinsTip(), alternate.GetOutputs().front(), active.index->nHeight);
    CheckMissing(State().CoinsTip(), second_spend.GetOutputs().front());
}

// An interrupted flush after compaction opens the old durable MWEB generation and replays to matching canonical and MWEB tips.
BOOST_FIXTURE_TEST_CASE(replay_interrupted_flush_restores_mweb_and_canonical_state, MWEBChainstateTestingSetup)
{
    const auto deposit = m_txs.Pegin();
    const auto first = Mine({FundPegin(deposit)});
    Flush();
    {
        LOCK(cs_main);
        const auto mweb = State().CoinsDB().GetMWEBView();
        mweb->Compact(first.index->mweb_header, mweb->GetLeafSet()->ToBitSet());
    }
    const auto withdrawal = m_txs.Spend(deposit.GetOutputs().front(), {{COIN, P2WSH_OP_TRUE}});
    const auto second = Mine({MakeTransactionRef(Wrap(withdrawal))});
    {
        LOCK(cs_main);
        auto& db = State().CoinsDB();
        BOOST_REQUIRE(db.GetBestBlock() == first.index->GetBlockHash());
        // Match the on-disk transition markers written by CCoinsViewDB::BatchWrite.
        CDBBatch interrupted(*db.GetDB());
        interrupted.Erase(uint8_t{'B'}); // DB_BEST_BLOCK
        interrupted.Write(uint8_t{'H'}, std::vector<uint256>{second.index->GetBlockHash(), first.index->GetBlockHash()});
        BOOST_REQUIRE(db.GetDB()->WriteBatch(interrupted, true));
        ReopenCoins(); // Drop the unflushed tip, as a restart would.
    }
    BOOST_REQUIRE(State().ReplayBlocks());
    {
        LOCK(cs_main);
        BOOST_CHECK(State().CoinsDB().GetHeadBlocks().empty());
        BOOST_CHECK(State().CoinsDB().GetBestBlock() == second.index->GetBlockHash());
        ReopenCoins();
        CheckMissing(State().CoinsTip(), deposit.GetOutputs().front());
        CheckCoin(State().CoinsTip(), withdrawal.GetOutputs().front(), second.index->nHeight);
        BOOST_CHECK(State().CoinsTip().AccessCoin(COutPoint{second.index->hogex_hash, 1}).IsPegout());
    }
    CheckTip(second);
}

BOOST_FIXTURE_TEST_CASE(lip005_mempool_activation, LIP005ActivationSetup)
{
    // The nonstandard mempool may contain lookalikes before activation. The
    // block chosen by another miner does not include this transaction.
    const auto block = PrepareBlock(m_node, P2WSH_OP_TRUE);
    const COutPoint funding{uint256{12}, 0};
    const auto tx = FirstDeposit(uint256{13}, funding);
    {
        LOCK(cs_main);
        auto& coins = m_node.chainman->ActiveChainstate().CoinsTip();
        coins.AddCoin(funding, Coin{CTxOut{10 * COIN + CANONICAL_FEE, P2WSH_OP_TRUE}, 0, false}, false);
        const auto result = m_node.chainman->ProcessTransaction(tx);
        BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
        BOOST_CHECK(m_node.mempool->exists(GenTxid::Txid(tx->GetHash())));
    }
    SolveAndConnect(m_node, block);
    LOCK(cs_main);
    BOOST_CHECK(!m_node.mempool->exists(GenTxid::Txid(tx->GetHash())));
    BOOST_CHECK_EQUAL(m_node.chainman->ProcessTransaction(tx).m_state.GetRejectReason(), "bad-lip005-treasury");
}

BOOST_FIXTURE_TEST_CASE(lip005_mempool_disjoint_first_deposits, LIP005ChainstateSetup)
{
    const COutPoint other{uint256{13}, 0};
    {
        LOCK(cs_main);
        auto& coins = State().CoinsTip();
        auto peg = coins.GetLIP005State();
        auto& reg = peg.registrations.at(registration);
        reg.escrow = 0;
        reg.outpoint.SetNull();
        BOOST_REQUIRE(coins.SpendCoin(treasury));
        coins.AddCoin(other, Coin{CTxOut{10 * COIN + CANONICAL_FEE, P2WSH_OP_TRUE}, 1, false}, false);
        coins.SetLIP005State(std::move(peg), m_node.chainman->GetConsensus(), m_anchor.index->nHeight, m_anchor.index->GetBlockHash(),
                            m_anchor.index->pprev->GetBlockHash());
    }
    const auto first = FirstDeposit(registration, funding);
    const auto winner = FirstDeposit(registration, other);
    const auto block = PrepareBlock(m_node, P2WSH_OP_TRUE);
    block->vtx.insert(block->vtx.end() - 1, winner);
    node::RegenerateCommitments(*block, *m_node.chainman);
    CMutableTransaction spend_change;
    spend_change.vin.emplace_back(first->GetHash(), 2);
    spend_change.vin[0].scriptWitness.stack = {WITNESS_STACK_ELEM_OP_TRUE};
    spend_change.vout.emplace_back(COIN - CANONICAL_FEE, P2WSH_OP_TRUE);
    const auto child = MakeTransactionRef(spend_change);
    auto& pool = *m_node.mempool;
    {
        LOCK(cs_main);
        const auto dry_run = m_node.chainman->ProcessTransaction(winner, /*test_accept=*/true);
        BOOST_REQUIRE_MESSAGE(dry_run.m_result_type == MempoolAcceptResult::ResultType::VALID, dry_run.m_state.ToString());
        BOOST_CHECK(WITH_LOCK(pool.cs, return pool.m_lip005_operations.empty()));
        for (const auto& tx : {first, child}) {
            const auto result = m_node.chainman->ProcessTransaction(tx);
            BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
        }
        BOOST_CHECK_EQUAL(m_node.chainman->ProcessTransaction(winner).m_state.GetRejectReason(), "lip005-conflict");
        BOOST_CHECK(WITH_LOCK(pool.cs, return pool.m_lip005_operations.at(registration)) == first->GetHash());
    }
    SolveAndConnect(m_node, block);
    LOCK(cs_main);
    BOOST_CHECK(!pool.exists(GenTxid::Txid(first->GetHash())));
    BOOST_CHECK(!pool.exists(GenTxid::Txid(child->GetHash())));
    BOOST_CHECK(WITH_LOCK(pool.cs, return pool.m_lip005_operations.empty()));
    BOOST_CHECK_EQUAL(m_node.chainman->ProcessTransaction(first).m_state.GetRejectReason(), "bad-lip005-treasury");
    CMutableTransaction rebuilt{*first};
    rebuilt.vin.insert(rebuilt.vin.begin(), CTxIn(winner->GetHash(), 0));
    rebuilt.vout[0].nValue += winner->vout[0].nValue;
    const auto result = m_node.chainman->ProcessTransaction(MakeTransactionRef(rebuilt));
    BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
    BOOST_CHECK(WITH_LOCK(pool.cs, return pool.m_lip005_operations.at(registration)) == rebuilt.GetHash());
}

BOOST_FIXTURE_TEST_CASE(lip005_runtime_snapshot_read_failure, LIP005ChainstateSetup)
{
    const auto candidate = PrepareBlock(m_node, P2WSH_OP_TRUE);
    Flush();
    LOCK(cs_main);
    auto& chainstate = State();
    auto& coins = chainstate.CoinsTip();
    auto* db = chainstate.CoinsDB().GetDB();
    const auto expected = chainstate.CoinsDB().GetLIP005Snapshot();
    BOOST_REQUIRE(expected);
    const auto mweb = coins.GetMWEBCacheView();
    const auto header = mweb->GetBestHeader();
    BOOST_REQUIRE(header);
    mweb->SetBestHeader(nullptr);
    BOOST_CHECK(chainstate.GetLIP005Readiness() == LIP005Readiness::RECOVERING);
    mweb->SetBestHeader(header);
    const auto tx = TopUp();
    const auto accepts = [&] {
        const auto result = m_node.chainman->ProcessTransaction(tx, /*test_accept=*/true);
        BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
    };
    accepts();
    BOOST_REQUIRE(coins.Flush());
    const uint8_t key{'L'};
    BOOST_REQUIRE(db->Erase(key, true));
    BOOST_CHECK(!chainstate.LIP005Ready());
    BOOST_CHECK(!chainstate.LoadChainTip());
    BOOST_CHECK_THROW(coins.GetLIP005State(), std::runtime_error);
    BOOST_CHECK_EQUAL(m_node.chainman->ProcessTransaction(tx).m_state.GetRejectReason(), "lip005-view-unavailable");
    BOOST_CHECK_THROW(PrepareBlock(m_node, P2WSH_OP_TRUE), std::runtime_error);
    BlockValidationState state;
    BOOST_CHECK(!TestBlockValidity(state, Params(), chainstate, *candidate, m_anchor.index, GetAdjustedTime, false, true));
    BOOST_CHECK(state.IsError());
    BOOST_CHECK(!m_node.mempool->exists(GenTxid::Txid(tx->GetHash())));

    // Test every provenance field after a cache eviction, without restarting.
    const auto rejects = [&](auto mutate) {
        auto changed = *expected;
        mutate(changed);
        BOOST_REQUIRE(db->Write(key, changed, true));
        BOOST_CHECK(!chainstate.LIP005Ready());
        BOOST_CHECK(!chainstate.LoadChainTip());
        BOOST_REQUIRE(coins.Flush());
    };
    rejects([](auto& tip) { ++tip.version; });
    rejects([](auto& tip) { tip.network.SetNull(); });
    rejects([](auto& tip) { ++tip.activation; });
    rejects([](auto& tip) { ++tip.height; });
    rejects([](auto& tip) { tip.block.SetNull(); });
    rejects([&](auto& tip) { --tip.state.registrations.at(registration).escrow; });
    rejects([&](auto& tip) { tip.state.registrations.at(registration).activation.SetNull(); });
    rejects([&](auto& tip) { --tip.state.registrations.at(registration).activation_height; });
    rejects([&](auto& tip) { ++tip.state.registrations.at(registration).origin.index; });
    rejects([&](auto& tip) { tip.state.registrations.at(registration).status = lip005::Status::RETIRING; });
    BOOST_REQUIRE(db->Write(key, uint8_t{1}, true));
    BOOST_CHECK(!chainstate.LIP005Ready());
    BOOST_CHECK_THROW(coins.GetLIP005State(), std::runtime_error);
    BOOST_REQUIRE(db->Write(key, *expected, true));
    BOOST_REQUIRE(coins.Flush());
    BOOST_REQUIRE(chainstate.LIP005Ready());
    BOOST_REQUIRE(chainstate.LoadChainTip());
    accepts();
    BOOST_REQUIRE(PrepareBlock(m_node, P2WSH_OP_TRUE));

    // Readiness can change after admission. Keep the operation in the pool,
    // but withhold a fresh announcement until all views match again.
    std::string error;
    const auto broadcast = [&](const CTransactionRef& candidate, bool relay = true) {
        return node::BroadcastTransaction(m_node, candidate, error, /*max_tx_fee=*/0, relay, /*wait_callback=*/false);
    };
    BOOST_REQUIRE(broadcast(tx) == TransactionError::OK);
    BOOST_CHECK(m_node.mempool->info(GenTxid::Wtxid(tx->GetWitnessHash())).m_lip005_operation);
    const COutPoint ordinary_input{uint256{44}, 0};
    coins.AddCoin(ordinary_input, Coin{CTxOut{COIN + CANONICAL_FEE, P2WSH_OP_TRUE}, 1, false}, false);
    CMutableTransaction spend;
    spend.vin.emplace_back(ordinary_input);
    spend.vin.front().scriptWitness.stack = {WITNESS_STACK_ELEM_OP_TRUE};
    spend.vout.emplace_back(COIN, P2WSH_OP_TRUE);
    const auto ordinary = MakeTransactionRef(std::move(spend));
    BOOST_REQUIRE(broadcast(ordinary) == TransactionError::OK);
    mweb->SetBestHeader(nullptr);
    BOOST_CHECK(broadcast(tx) == TransactionError::MEMPOOL_ERROR);
    BOOST_CHECK_EQUAL(error, "lip005-view-unavailable");
    BOOST_CHECK(broadcast(tx, false) == TransactionError::OK);
    BOOST_CHECK(broadcast(ordinary) == TransactionError::OK);
    mweb->SetBestHeader(header);
    BOOST_CHECK(broadcast(tx) == TransactionError::OK);
}

// A clean restart needs the matching schema, network, activation and processed
// tip. A damaged undo must leave the caller's cache unchanged.
BOOST_FIXTURE_TEST_CASE(lip005_restart_provenance_and_undo, LIP005ChainstateSetup)
{
    const auto admitted = Mine({}, lip005::Message{Proposal()});
    const auto retirement = Mine({}, lip005::Message{lip005::Retire{registration}});
    const auto next = Mine();
    Flush();
    LOCK(cs_main);
    ReopenCoins();
    BOOST_REQUIRE(State().ReplayBlocks());
    auto& db = State().CoinsDB();
    const auto expected = db.GetLIP005Snapshot();
    BOOST_REQUIRE(expected);
    BOOST_CHECK(expected->block == next.index->GetBlockHash());
    BOOST_CHECK(expected->network == m_node.chainman->GetConsensus().hashGenesisBlock);
    BOOST_CHECK_EQUAL(expected->state.registrations.at(registration).pending.size(), 1U);
    BOOST_CHECK(lip005::CheckTreasuries(expected->state, State().CoinsTip()));

    // LevelDB stores the immutable bundle once and resolves it by ID.
    const auto id = expected->state.registrations.at(registration).pending.front().id;
    const auto payload = std::make_pair(uint8_t{'L'}, std::make_pair(uint8_t{'P'}, id));
    CScript script;
    BOOST_REQUIRE(db.GetDB()->Read(payload, script));
    BOOST_CHECK(script == lip005::EncodeScript(Proposal()));
    BOOST_REQUIRE(db.GetDB()->Erase(payload, true));
    BOOST_CHECK(!State().ReplayBlocks());
    BOOST_REQUIRE(db.GetDB()->Write(payload, CScript{OP_TRUE}, true));
    BOOST_CHECK(!State().ReplayBlocks());
    BOOST_REQUIRE(db.GetDB()->Write(payload, script, true));
    BOOST_REQUIRE(State().ReplayBlocks());

    // A matching best-block hash cannot excuse a missing or altered escrow.
    auto& coins = State().CoinsTip();
    const Coin original = coins.AccessCoin(treasury);
    BOOST_REQUIRE(coins.SpendCoin(treasury));
    BOOST_CHECK(!State().LoadChainTip());
    Coin wrong = original;
    --wrong.out.nValue;
    coins.AddCoin(treasury, std::move(wrong), true);
    BOOST_CHECK(!State().LoadChainTip());
    coins.AddCoin(treasury, Coin{original}, true);
    BOOST_REQUIRE(State().LoadChainTip());

    const auto rejects = [&](auto mutate) {
        auto changed = *expected;
        mutate(changed);
        BOOST_REQUIRE(db.GetDB()->Write(uint8_t{'L'}, changed, true));
        BOOST_CHECK(!State().ReplayBlocks());
        BOOST_CHECK(db.GetBestBlock() == expected->block);
    };
    rejects([](auto& tip) { ++tip.version; });
    rejects([](auto& tip) { tip.network.SetNull(); });
    rejects([](auto& tip) { ++tip.activation; });
    rejects([](auto& tip) { ++tip.height; });
    rejects([](auto& tip) { tip.block.SetNull(); });
    // Keep the head and all derived IDs self-consistent. Only a lookup of
    // the recorded heights on the durable branch can detect these mismatches.
    const auto foreign_origin = [&](auto mutate) {
        auto changed = *expected;
        mutate(changed);
        BOOST_REQUIRE(db.GetDB()->Write(uint8_t{'L'}, changed, true));
        const auto decoded = db.GetLIP005Snapshot();
        BOOST_REQUIRE(decoded && decoded->version == 1);
        BOOST_CHECK(!State().ReplayBlocks());
        BOOST_CHECK(db.GetBestBlock() == expected->block);
    };
    foreign_origin([&](auto& tip) { tip.state.registrations.at(registration).activation = uint256{91}; });
    foreign_origin([&](auto& tip) {
        auto entry = tip.state.registrations.extract(registration);
        auto& reg = entry.mapped();
        reg.vote.reset();
        reg.pending.clear();
        reg.origin.block = uint256{92};
        entry.key() = lip005::RegistrationId(tip.network, reg.proposal.slot, reg.origin.block, reg.origin.index);
        tip.state.registrations.insert(std::move(entry));
    });
    foreign_origin([&](auto& tip) {
        auto& vote = *tip.state.registrations.at(registration).vote;
        vote.origin.block = uint256{93};
        vote.id = lip005::LifecycleId(lip005::Action::RETIRE, registration, vote.origin.block, vote.origin.index);
    });
    foreign_origin([&](auto& tip) {
        auto& bundle = tip.state.registrations.at(registration).pending.front();
        bundle.origin.block = uint256{94};
        bundle.id = lip005::BundleId(registration, bundle.origin.block, bundle.origin.index);
    });
    BOOST_REQUIRE(db.GetDB()->Write(uint8_t{'L'}, uint8_t{1}, true)); // Truncated metadata.
    BOOST_CHECK(!State().ReplayBlocks());
    BOOST_REQUIRE(db.GetDB()->Erase(uint8_t{'L'}, true));
    BOOST_CHECK(!State().ReplayBlocks());
    BOOST_REQUIRE(db.GetDB()->Write(uint8_t{'L'}, *expected, true));
    BOOST_REQUIRE(State().ReplayBlocks());

    lip005::UndoRecord record;
    BOOST_REQUIRE(db.GetLIP005Undo(expected->block, record));
    const auto key = std::make_pair(uint8_t{'L'}, expected->block);
    const auto checksum = record.checksum;
    BOOST_CHECK(checksum == record.Checksum(expected->block));
    record.checksum.SetNull();
    BOOST_REQUIRE(db.GetDB()->Write(key, record, true));
    BOOST_CHECK(!State().ReplayBlocks());
    CCoinsViewCache isolated(&db);
    BOOST_CHECK(!isolated.UndoLIP005(expected->block, record.parent, record.height));
    BOOST_CHECK(isolated.GetLIP005Snapshot()->block == expected->block);
    BOOST_REQUIRE(db.GetDB()->Erase(key, true));
    BOOST_CHECK(!State().ReplayBlocks());
    BOOST_CHECK(!isolated.UndoLIP005(expected->block, record.parent, record.height));
    record.checksum = checksum;
    BOOST_REQUIRE(db.GetDB()->Write(key, record, true));
    BOOST_REQUIRE(isolated.UndoLIP005(expected->block, record.parent, record.height));
    BOOST_CHECK(isolated.GetLIP005Snapshot()->block == record.parent);
    for (const auto* index : {retirement.index, admitted.index}) {
        BOOST_REQUIRE(isolated.UndoLIP005(index->GetBlockHash(), index->pprev->GetBlockHash(), index->nHeight));
    }
    BOOST_CHECK(isolated.GetLIP005State().registrations.at(registration).pending.empty());
    BOOST_CHECK(db.GetLIP005Snapshot()->block == expected->block);
}

// Exercise the same cache and disk ownership transfers as block-file pruning.
// Use synthetic block IDs, but advance every voting height under the v3 rules.
BOOST_AUTO_TEST_CASE(lip005_prune_pinned_payload)
{
    const auto hash_at = [](uint32_t height) { return (HashWriter{} << height).GetHash(); };
    const uint256 network = hash_at(0);
    const uint256 registration = lip005::RegistrationId(network, 7, hash_at(1), 0);
    constexpr uint32_t activation = 1 + lip005::LIFECYCLE_WINDOW;
    constexpr uint32_t proposed = activation + 1;
    constexpr uint32_t voted = proposed + 1;
    // At score one the proposal becomes unwinnable with APPROVAL_SCORE - 2 blocks left.
    constexpr uint32_t rejected = proposed + lip005::VOTING_WINDOW - lip005::APPROVAL_SCORE + 2;
    const auto bundle = lip005::BundleId(registration, hash_at(proposed), 0);
    const auto payload = std::make_pair(uint8_t{'L'}, std::make_pair(uint8_t{'P'}, bundle));
    const lip005::Terms terms{uint256{4}, 0, activation, P2WSH_OP_TRUE, COIN, CANONICAL_FEE};
    const auto script = lip005::EncodeScript(lip005::Bundle{
        registration, {{lip005::RequestId(registration, terms), terms}}, terms.net, terms.share});
    const auto ack = lip005::EncodeScript(lip005::Acknowledge{
        lip005::LifecycleId(lip005::Action::ACTIVATE, registration, hash_at(1), 0)});

    Consensus::Params history_params{};
    history_params.hashGenesisBlock = network;
    history_params.lip005_height = 1;
    m_cache->SetLIP005State({}, history_params, 0, network, {});
    const auto advance = [&](uint32_t height) {
        auto state = m_cache->GetLIP005State();
        std::vector<CTxOut> outputs;
        if (height == 1) {
            outputs.emplace_back(0, lip005::EncodeScript(lip005::Register{7, "Prune", uint256{2}, uint256{3}, 1, false}));
        } else if (height <= 1 + lip005::LIFECYCLE_THRESHOLD) {
            outputs.emplace_back(0, ack);
        } else if (height == proposed) {
            auto& reg = state.registrations.at(registration);
            reg.escrow = 100 * COIN;
            reg.outpoint = COutPoint{uint256{11}, 0};
            m_cache->AddCoin(reg.outpoint, Coin{CTxOut{reg.escrow, lip005::TreasuryScript(registration)}, int(height), false}, false);
            outputs.emplace_back(0, script);
        } else if (height == voted) {
            outputs.emplace_back(0, lip005::EncodeScript(lip005::Vote{registration, lip005::Choice::SUPPORT, bundle}));
        }
        const auto block = hash_at(height);
        lip005::ApplyCoinbase(state, network, block, height, outputs);
        m_cache->SetLIP005State(std::move(state), history_params, height, block, hash_at(height - 1));
        m_cache->SetBestBlock(block);
    };
    for (uint32_t height = 1; height <= rejected; ++height) {
        advance(height);
        if (height % 4096 == 0 || height == voted || height == rejected) BOOST_REQUIRE(m_cache->Flush());
    }
    Reopen(nullptr);
    BOOST_REQUIRE(m_cache->GetBestBlock() == hash_at(rejected));
    BOOST_REQUIRE(m_cache->GetLIP005State().registrations.at(registration).pending.empty());
    lip005::UndoRecord record;
    BOOST_REQUIRE(m_db->GetLIP005Undo(hash_at(voted), record));
    BOOST_CHECK_EQUAL(record.undo.changed.at(registration).scores.at(bundle), 0U);
    // Use the production cleanup path with a pruned prefix ending exactly
    // one rollback reserve beyond the score change.
    std::vector<CBlockIndex> indices(rejected + MIN_BLOCKS_TO_KEEP + 1);
    std::vector<uint256> hashes(indices.size());
    for (uint32_t height = 0; height < indices.size(); ++height) {
        auto& index = indices[height];
        hashes[height] = hash_at(height);
        index.phashBlock = &hashes[height];
        index.nHeight = height;
        if (height) index.pprev = &indices[height - 1];
        index.BuildSkip();
    }
    {
        LOCK(cs_main);
        for (size_t i = voted + MIN_BLOCKS_TO_KEEP + 1; i < indices.size(); ++i) {
            indices[i].nStatus |= BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO;
        }
        BOOST_CHECK(!m_db->IsLIP005UndoPruned(indices[rejected], indices[voted]));
        BOOST_REQUIRE(m_db->PruneLIP005Undo(indices[rejected], MIN_BLOCKS_TO_KEEP));
    }
    Reopen(nullptr);
    BOOST_REQUIRE(m_cache->GetBestBlock() == hash_at(rejected));
    BOOST_CHECK(!m_db->GetLIP005Undo(hash_at(proposed), record));
    BOOST_CHECK(!m_db->GetLIP005Undo(hash_at(voted), record));
    {
        LOCK(cs_main);
        const auto& tip = indices[rejected];
        // Reimporting the block at the cutoff restores its data flag only.
        indices[voted].nStatus |= BLOCK_HAVE_DATA;
        BOOST_CHECK(m_db->IsLIP005UndoPruned(tip, indices[proposed]));
        BOOST_CHECK(m_db->IsLIP005UndoPruned(tip, indices[voted]));
        BOOST_CHECK(!m_db->IsLIP005UndoPruned(tip, indices[voted + 1]));

        // Neither the queried block nor the persisted cutoff may be off branch.
        const uint256 alternate_hash{42};
        CBlockIndex fork;
        fork.phashBlock = &alternate_hash;
        fork.nHeight = voted;
        fork.pprev = &indices[proposed];
        BOOST_CHECK(!m_db->IsLIP005UndoPruned(tip, fork));
        BOOST_CHECK(!m_db->IsLIP005UndoPruned(fork, indices[proposed]));
    }
    CScript stored;
    BOOST_REQUIRE(m_db->GetDB()->Read(payload, stored));
    BOOST_CHECK(stored == script);
    BOOST_REQUIRE(m_cache->UndoLIP005(hash_at(rejected), hash_at(rejected - 1), rejected));
    m_cache->SetBestBlock(hash_at(rejected - 1));
    BOOST_REQUIRE(m_cache->Flush());
    Reopen(nullptr);
    BOOST_REQUIRE(m_cache->GetBestBlock() == hash_at(rejected - 1));
    const auto snapshot = m_db->GetLIP005Snapshot();
    BOOST_REQUIRE(snapshot && snapshot->block == hash_at(rejected - 1));
    const auto& pending = snapshot->state.registrations.at(registration).pending;
    BOOST_REQUIRE_EQUAL(pending.size(), 1U);
    BOOST_CHECK(pending.front().id == bundle);
    BOOST_CHECK_EQUAL(pending.front().score, 1U);
    BOOST_CHECK(lip005::EncodeScript(*pending.front().payload) == script);

    // After replay only the rejection undo owns the payload. Once that block
    // leaves the rollback window the same durable batch may remove both.
    for (uint32_t height = rejected; height <= rejected + MIN_BLOCKS_TO_KEEP; ++height) advance(height);
    BOOST_REQUIRE(m_cache->Flush());
    BOOST_REQUIRE(m_db->GetDB()->Exists(payload));
    {
        LOCK(cs_main);
        for (auto& index : indices) index.nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO);
        indices.back().nStatus |= BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO;
        BOOST_REQUIRE(m_db->PruneLIP005Undo(indices.back(), MIN_BLOCKS_TO_KEEP));
        BOOST_REQUIRE(m_db->GetLIP005Undo(hash_at(rejected), record));
        indices.back().nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO);
        ScopedSyncWriteFailure failure{*m_db->GetDB()};
        BOOST_CHECK(!m_db->PruneLIP005Undo(indices.back(), MIN_BLOCKS_TO_KEEP));
        BOOST_CHECK(failure.erased_undo && failure.erased_payload);
    }
    Reopen(nullptr);
    BOOST_REQUIRE(m_db->GetLIP005Undo(hash_at(rejected), record));
    BOOST_REQUIRE(m_db->GetDB()->Exists(payload));
    {
        LOCK(cs_main);
        BOOST_CHECK(!m_db->IsLIP005UndoPruned(indices.back(), indices[rejected]));
        BOOST_REQUIRE(m_db->PruneLIP005Undo(indices.back(), MIN_BLOCKS_TO_KEEP));
        BOOST_CHECK(m_db->IsLIP005UndoPruned(indices.back(), indices[rejected]));
    }
    Reopen(nullptr);
    BOOST_REQUIRE(m_cache->GetBestBlock() == hash_at(rejected + MIN_BLOCKS_TO_KEEP));
    BOOST_CHECK(!m_db->GetLIP005Undo(hash_at(rejected), record));
    BOOST_CHECK(!m_db->GetDB()->Exists(payload));
}

BOOST_FIXTURE_TEST_CASE(lip005_interrupted_prune_restart, LIP005PruneSetup)
{
    node::ChainstateLoadOptions options;
    options.mempool = m_node.mempool.get();
    options.prune = true;
    const auto restart = [&] {
        SyncWithValidationInterfaceQueue();
        m_node.chainman = std::make_unique<ChainstateManager>(ChainstateManager::Options{Params(), GetAdjustedTime});
        return node::LoadChainstate(*m_node.chainman, m_cache_sizes, options);
    };
    BOOST_REQUIRE(std::get<0>(restart()) == node::ChainstateLoadStatus::SUCCESS);
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    MineToHeight(m_node, P2WSH_OP_TRUE, 900);
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().FlushStateToDisk(state, FlushStateMode::ALWAYS));

    uint256 removed, retained, accessible;
    lip005::UndoRecord oldest;
    {
        LOCK(cs_main);
        auto& chain = m_node.chainman->ActiveChainstate();
        auto& manager = m_node.chainman->m_blockman;
        auto& db = chain.CoinsDB();
        // Interrupt after the block-index write and unlink. There are no
        // dirty indices or pending coins batches to signal the missing cleanup.
        const int last = chain.m_chain[MIN_BLOCKS_TO_KEEP + 1]->nFile;
        BOOST_REQUIRE_LT(last, chain.m_chain[chain.m_chain.Height() - MIN_BLOCKS_TO_KEEP]->nFile);
        std::set<int> files;
        for (int file = 0; file <= last; ++file) {
            manager.PruneOneBlockFile(file);
            files.insert(file);
        }
        manager.m_have_pruned = true;
        BOOST_REQUIRE(manager.m_block_tree_db->WriteFlag("prunedblockfiles", true));
        BOOST_REQUIRE(manager.WriteBlockIndexDB());
        node::UnlinkPrunedFiles(files);
        const auto* first = manager.GetFirstStoredBlock(*chain.m_chain.Tip());
        const int cutoff = first->nHeight - 1 - static_cast<int>(MIN_BLOCKS_TO_KEEP);
        BOOST_REQUIRE_GT(cutoff, 0);
        removed = chain.m_chain[cutoff]->GetBlockHash();
        retained = chain.m_chain[cutoff + 1]->GetBlockHash();
        accessible = first->GetBlockHash();
        BOOST_REQUIRE(db.GetHeadBlocks().empty());
        {
            ScopedSyncWriteFailure failure{*db.GetDB()};
            BOOST_CHECK(!chain.ReplayBlocks());
            BOOST_CHECK(failure.erased_undo);
        }
        lip005::UndoRecord record;
        BOOST_REQUIRE(db.GetLIP005Undo(removed, record));

        // Simulate an upgrade with the oldest required peg undo already
        // pruned. The current tip and every reversible block are intact.
        BOOST_REQUIRE(db.GetLIP005Undo(retained, oldest));
        BOOST_REQUIRE(db.GetDB()->Erase(std::make_pair(uint8_t{'L'}, retained), true));
    }
    {
        const auto [status, message] = restart();
        BOOST_REQUIRE(status == node::ChainstateLoadStatus::FAILURE);
        BOOST_CHECK(message.original.find("-reindex ") != std::string::npos);
        BOOST_CHECK(message.original.find("-reindex-chainstate") == std::string::npos);
        LOCK(cs_main);
        auto& chain = m_node.chainman->ActiveChainstate();
        BOOST_CHECK(!chain.LIP005Ready());
        BOOST_CHECK(!chain.CanFlushToDisk());
        auto& db = chain.CoinsDB();
        lip005::UndoRecord record;
        BOOST_CHECK(db.GetLIP005Undo(removed, record)); // No cleanup before validation.
        BOOST_REQUIRE(db.GetDB()->Write(std::make_pair(uint8_t{'L'}, retained), oldest, true));
    }

    // A successful retry must survive a second clean reopen.
    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto [status, message] = restart();
        BOOST_REQUIRE_MESSAGE(status == node::ChainstateLoadStatus::SUCCESS, message.original);
        LOCK(cs_main);
        auto& chain = m_node.chainman->ActiveChainstate();
        BOOST_CHECK(chain.LIP005Ready());
        auto& db = chain.CoinsDB();
        lip005::UndoRecord record;
        BOOST_CHECK(!db.GetLIP005Undo(removed, record));
        BOOST_CHECK(db.GetLIP005Undo(retained, record));
        BOOST_CHECK(db.GetLIP005Undo(accessible, record));
        if (attempt) BOOST_REQUIRE(db.GetDB()->Erase(std::make_pair(uint8_t{'L'}, accessible), true));
    }
    // Required undo is still mandatory even outside the last 288 heights.
    const auto [status, message] = restart();
    BOOST_CHECK(status == node::ChainstateLoadStatus::FAILURE);
    BOOST_CHECK(message.original.find("-reindex ") != std::string::npos);
    BOOST_CHECK(message.original.find("-reindex-chainstate") == std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(lip005_delayed_history_restart, LIP005DelayedSetup)
{
    node::ChainstateLoadOptions options;
    options.mempool = m_node.mempool.get();
    const auto restart = [&] {
        SyncWithValidationInterfaceQueue();
        m_node.chainman = std::make_unique<ChainstateManager>(ChainstateManager::Options{Params(), GetAdjustedTime});
        return node::LoadChainstate(*m_node.chainman, m_cache_sizes, options);
    };
    BOOST_REQUIRE(std::get<0>(restart()) == node::ChainstateLoadStatus::SUCCESS);
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    MineToHeight(m_node, P2WSH_OP_TRUE, 151);
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().FlushStateToDisk(state, FlushStateMode::ALWAYS));

    // A complete post-activation suffix is insufficient. Lose a single undo
    // entry from before enforcement, then separately reopen with a stale tip.
    uint256 ancestor;
    lip005::UndoRecord undo;
    const auto expected = [&] {
        LOCK(cs_main);
        auto& chain = m_node.chainman->ActiveChainstate();
        ancestor = chain.m_chain[100]->GetBlockHash();
        auto& db = chain.CoinsDB();
        BOOST_REQUIRE(db.GetLIP005Undo(ancestor, undo));
        BOOST_REQUIRE(db.GetDB()->Erase(std::make_pair(uint8_t{'L'}, ancestor), true));
        return db.GetLIP005Snapshot();
    }();
    BOOST_REQUIRE(expected && expected->height == 151 && expected->activation == 150);
    for (const bool missing : {true, false}) {
        const auto [status, message] = restart();
        BOOST_REQUIRE(status == node::ChainstateLoadStatus::FAILURE);
        BOOST_CHECK(message.original.find("-reindex-chainstate") != std::string::npos);
        LOCK(cs_main);
        auto& chain = m_node.chainman->ActiveChainstate();
        BOOST_CHECK(!chain.LIP005Ready());
        BOOST_CHECK(!chain.CanFlushToDisk());
        auto& db = chain.CoinsDB();
        BOOST_CHECK(db.GetBestBlock() == expected->block);
        if (missing) {
            BOOST_REQUIRE(db.GetDB()->Write(std::make_pair(uint8_t{'L'}, ancestor), undo, true));
            auto stale = *expected;
            stale.block = ancestor;
            BOOST_REQUIRE(db.GetDB()->Write(uint8_t{'L'}, stale, true));
        } else {
            BOOST_REQUIRE(db.GetDB()->Write(uint8_t{'L'}, *expected, true));
        }
    }
    const auto [status, message] = restart();
    BOOST_REQUIRE_MESSAGE(status == node::ChainstateLoadStatus::SUCCESS, message.original);
    LOCK(cs_main);
    auto& chain = m_node.chainman->ActiveChainstate();
    BOOST_REQUIRE(chain.LIP005Ready());
    const auto restored = chain.CoinsTip().GetLIP005Snapshot();
    BOOST_REQUIRE(restored);
    BOOST_CHECK((HashWriter{} << *restored).GetHash() == (HashWriter{} << *expected).GetHash());
}

BOOST_FIXTURE_TEST_CASE(lip005_startup_final_sync_failure, LIP005DiskSetup)
{
    node::ChainstateLoadOptions options;
    options.mempool = m_node.mempool.get();
    const auto restart = [&] {
        SyncWithValidationInterfaceQueue();
        m_node.chainman = std::make_unique<ChainstateManager>(ChainstateManager::Options{Params(), GetAdjustedTime});
        return node::LoadChainstate(*m_node.chainman, m_cache_sizes, options);
    };
    BOOST_REQUIRE(std::get<0>(restart()) == node::ChainstateLoadStatus::SUCCESS);
    BlockValidationState state;
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(state));
    MineBlock(m_node, P2WSH_OP_TRUE);
    BOOST_REQUIRE(m_node.chainman->ActiveChainstate().FlushStateToDisk(state, FlushStateMode::ALWAYS));

    const auto block = PrepareBlock(m_node, P2WSH_OP_TRUE);
    CMutableTransaction coinbase{*block->vtx.front()};
    const lip005::Register proposal{7, "Recovery", uint256{2}, uint256{3}, 1, false};
    coinbase.vout.emplace_back(0, lip005::EncodeScript(proposal));
    block->vtx[0] = MakeTransactionRef(std::move(coinbase));
    node::RegenerateCommitments(*block, *m_node.chainman);
    SolveAndConnect(m_node, block);

    const std::vector<uint256> heads{block->GetHash(), block->hashPrevBlock};
    const COutPoint reward{block->vtx.front()->GetHash(), 0};
    uint256 expected;
    {
        LOCK(cs_main);
        auto& chain = m_node.chainman->ActiveChainstate();
        const auto snapshot = chain.CoinsTip().GetLIP005Snapshot();
        BOOST_REQUIRE(snapshot && snapshot->state.registrations.size() == 1U);
        expected = (HashWriter{} << *snapshot).GetHash();
        // Persist the block index and a transition marker, leaving the
        // previous snapshot durable as if interrupted before the final batch.
        BOOST_REQUIRE(m_node.chainman->m_blockman.WriteBlockIndexDB());
        auto& db = chain.CoinsDB();
        BOOST_REQUIRE(db.GetBestBlock() == heads[1]);
        CDBBatch interrupted(*db.GetDB());
        interrupted.Erase(uint8_t{'B'});
        interrupted.Write(uint8_t{'H'}, heads);
        BOOST_REQUIRE(db.GetDB()->WriteBatch(interrupted, true));
    }

    // Both failed startups must leave enough durable state for the next retry.
    for (int attempt = 0; attempt < 2; ++attempt) {
        std::optional<ScopedSyncWriteFailure> failure;
        // Replay announces its start after opening the on-disk coins view.
        boost::signals2::scoped_connection connect{uiInterface.ShowProgress_connect(
            [&](const std::string&, int progress, bool) {
                if (progress != 0 || failure) return;
                LOCK(cs_main);
                failure.emplace(*m_node.chainman->ActiveChainstate().CoinsDB().GetDB());
            })};
        const auto [status, message] = restart();
        BOOST_REQUIRE(failure);
        BOOST_CHECK(failure->wrote_best && failure->wrote_snapshot && failure->wrote_undo && failure->erased_heads);
        BOOST_REQUIRE(status == node::ChainstateLoadStatus::FAILURE);
        BOOST_CHECK(message.original.find("Unable to replay blocks") != std::string::npos);
        LOCK(cs_main);
        auto& chain = m_node.chainman->ActiveChainstate();
        auto& db = chain.CoinsDB();
        BOOST_CHECK(!chain.CanFlushToDisk());
        BOOST_CHECK(!chain.LIP005Ready());
        BOOST_CHECK(db.FlushFailed());
        BOOST_CHECK(db.GetBestBlock().IsNull());
        BOOST_CHECK(db.GetHeadBlocks() == heads);
        const auto snapshot = db.GetLIP005Snapshot();
        BOOST_REQUIRE(snapshot && snapshot->block == heads[1]);
        BOOST_CHECK(!db.HaveCoin(reward));
        lip005::UndoRecord record;
        BOOST_CHECK(!db.GetLIP005Undo(heads[0], record));
    }

    // Recover once, then reopen the clean state to check durability.
    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto [status, message] = restart();
        BOOST_REQUIRE_MESSAGE(status == node::ChainstateLoadStatus::SUCCESS, message.original);
        LOCK(cs_main);
        auto& chain = m_node.chainman->ActiveChainstate();
        auto& db = chain.CoinsDB();
        BOOST_REQUIRE(chain.LIP005Ready());
        BOOST_CHECK(db.GetHeadBlocks().empty());
        BOOST_CHECK(db.GetBestBlock() == heads[0]);
        BOOST_CHECK(db.HaveCoin(reward));
        const auto snapshot = db.GetLIP005Snapshot();
        BOOST_REQUIRE(snapshot);
        BOOST_CHECK((HashWriter{} << *snapshot).GetHash() == expected);
        lip005::UndoRecord record;
        BOOST_REQUIRE(db.GetLIP005Undo(heads[0], record));
        BOOST_CHECK(record.parent == heads[1]);
        BOOST_CHECK(record.checksum == record.Checksum(heads[0]));
    }
}

BOOST_FIXTURE_TEST_CASE(lip005_replay_fork_after_repeated_flush_failure, LIP005ChainstateSetup)
{
    const auto pegin = m_txs.Pegin();
    const auto fork = Mine({FundPegin(pegin)}, lip005::Message{Proposal()});
    const auto& source = pegin.GetOutputs().front();
    uint256 bundle;
    {
        LOCK(cs_main);
        const auto& pending = State().CoinsTip().GetLIP005State().registrations.at(registration).pending;
        BOOST_REQUIRE_EQUAL(pending.size(), 1U);
        bundle = pending[0].id;
    }
    const lip005::Message vote{lip005::Vote{registration, lip005::Choice::SUPPORT, bundle}};
    const auto old_spend = m_txs.Spend(source);
    const auto old = Mine({MakeTransactionRef(Wrap(old_spend))}, vote);
    Flush();
    const auto old_hash = old.index->GetBlockHash();
    Invalidate(old.index);
    CheckTip(fork);
    const auto replacement = m_txs.Spend(source, {{COIN, P2WSH_OP_TRUE}});
    const CTransactionRef topup = TopUp();
    const auto first = Mine({MakeTransactionRef(Wrap(replacement))}, vote, topup);
    const auto last = Mine({}, vote);
    CheckTip(last);
    const auto new_hash = last.index->GetBlockHash();
    const COutPoint updated{topup->GetHash(), 0};
    const std::vector<uint256> heads{new_hash, old_hash};

    uint256 clean_state;
    lip005::UndoRecord clean_first, clean_last, durable_undo;
    {
        LOCK(cs_main);
        const auto& view = State().CoinsTip();
        const auto& reg = view.GetLIP005State().registrations.at(registration);
        BOOST_CHECK_EQUAL(reg.escrow, 110 * COIN);
        BOOST_CHECK(reg.outpoint == updated);
        BOOST_REQUIRE_EQUAL(reg.pending.size(), 1U);
        BOOST_CHECK_EQUAL(reg.pending.front().score, 2U);
        clean_state = (HashWriter{} << *view.GetLIP005Snapshot()).GetHash();
        BOOST_REQUIRE(view.GetLIP005Undo(first.index->GetBlockHash(), clean_first));
        BOOST_REQUIRE(view.GetLIP005Undo(new_hash, clean_last));
        auto& db = State().CoinsDB();
        BOOST_REQUIRE(db.GetBestBlock() == old_hash);
        BOOST_REQUIRE(db.GetLIP005Undo(old_hash, durable_undo));
        BOOST_REQUIRE(db.GetLIP005Snapshot()->block == old_hash);

        // Simulate a partial canonical batch that already erased output zero
        // of the old treasury. LIP005 and MWEB still refer to the old branch.
        CDBBatch interrupted(*db.GetDB());
        interrupted.Erase(uint8_t{'B'});
        interrupted.Write(uint8_t{'H'}, heads);
        interrupted.Erase(std::make_pair(uint8_t{'C'}, std::make_pair(treasury.hash, uint8_t{0})));
        BOOST_REQUIRE(db.GetDB()->WriteBatch(interrupted, true));
        BOOST_REQUIRE(!db.HaveCoin(treasury));
        ReopenCoins();
    }

    // Repeat the interrupted fork at both write boundaries. The final sync
    // fails after the new MWEB files are written and the peg undo is staged.
    for (const bool final_sync : {false, false, true, true}) {
        {
            LOCK(cs_main);
            auto& db = State().CoinsDB();
            if (final_sync) {
                ScopedSyncWriteFailure failure{*db.GetDB()};
                BOOST_CHECK(!State().ReplayBlocks());
                BOOST_REQUIRE(failure.wrote_best && failure.wrote_snapshot && failure.wrote_undo && failure.erased_heads);
            } else {
                auto failing = std::make_shared<FailingMWEBView>(db.GetMWEBView());
                db.SetMWEBView(failing);
                BOOST_CHECK(!State().ReplayBlocks());
                BOOST_REQUIRE(failing->attempted_write);
            }
            BOOST_CHECK(db.FlushFailed());
            BOOST_CHECK(State().GetLIP005Readiness() == LIP005Readiness::DATABASE_ERROR);
            BOOST_CHECK(db.GetBestBlock().IsNull());
            BOOST_CHECK(db.GetHeadBlocks() == heads);
            const auto peg = db.GetLIP005Snapshot();
            BOOST_REQUIRE(peg && peg->block == old_hash);
            const auto& reg = peg->state.registrations.at(registration);
            BOOST_CHECK(reg.outpoint == treasury);
            BOOST_CHECK_EQUAL(reg.pending.at(0).score, 1U);
            lip005::UndoRecord record;
            BOOST_REQUIRE(db.GetLIP005Undo(old_hash, record));
            BOOST_CHECK(record.checksum == durable_undo.checksum);
            BOOST_CHECK(!db.GetLIP005Undo(new_hash, record));
            CheckCoin(db, old_spend.GetOutputs().front(), old.index->nHeight);
            CheckMissing(db, replacement.GetOutputs().front());
        }
        WITH_LOCK(cs_main, ReopenCoins());
    }

    BOOST_REQUIRE(State().ReplayBlocks());
    for (int restart = 0; restart < 2; ++restart) {
        LOCK(cs_main);
        ReopenCoins();
        BOOST_REQUIRE(State().ReplayBlocks());
        const auto& db = State().CoinsDB();
        BOOST_CHECK(db.GetHeadBlocks().empty());
        BOOST_CHECK(db.GetBestBlock() == new_hash);
        BOOST_REQUIRE(State().LIP005Ready());
        const auto& view = State().CoinsTip();
        BOOST_REQUIRE(view.GetLIP005Snapshot());
        BOOST_CHECK((HashWriter{} << *view.GetLIP005Snapshot()).GetHash() == clean_state);
        BOOST_CHECK(lip005::CheckTreasuries(view.GetLIP005State(), view));
        BOOST_CHECK(!view.HaveCoin(treasury));
        BOOST_CHECK(!view.HaveCoin(funding));
        BOOST_CHECK(view.AccessCoin(updated).out == topup->vout.front());
        lip005::UndoRecord record;
        BOOST_CHECK(!db.GetLIP005Undo(old_hash, record));
        BOOST_REQUIRE(db.GetLIP005Undo(first.index->GetBlockHash(), record));
        BOOST_CHECK(record.checksum == clean_first.checksum);
        BOOST_REQUIRE(db.GetLIP005Undo(new_hash, record));
        BOOST_CHECK(record.checksum == clean_last.checksum);
        CheckMissing(view, old_spend.GetOutputs().front());
        CheckCoin(view, replacement.GetOutputs().front(), first.index->nHeight);
        CheckTip(last);
    }
}

BOOST_AUTO_TEST_SUITE_END()
