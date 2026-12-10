// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <memusage.h>
#include <mw/node/CoinsView.h>
#include <mweb/mweb_db.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <txdb.h>

#include <test_framework/Miner.h>
#include <test_framework/models/Tx.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <stdexcept>

namespace {

// Inject a failure at the MWEB write boundary without depending on filesystem
// permissions or altering production code. All reads use the real backing view.
class FailingMWEBView : public mw::ICoinsView
{
public:
    explicit FailingMWEBView(const mw::ICoinsView::Ptr& base)
        : ICoinsView(base->GetBestHeader(), base->GetDatabase()), m_base(base) {}
    bool IsCache() const noexcept override { return false; }
    UTXO::CPtr GetUTXO(const mw::Hash& id) const override { return m_base->GetUTXO(id); }
    void WriteBatch(const mw::DBBatch::UPtr&, const CoinsViewUpdates&, const mw::Header::CPtr&) override { throw std::runtime_error("injected MWEB write failure"); }
    ILeafSet::Ptr GetLeafSet() const noexcept override { return m_base->GetLeafSet(); }
    IMMR::Ptr GetOutputPMMR() const noexcept override { return m_base->GetOutputPMMR(); }
    bool HasCoinInCache(const mw::Hash& id) const noexcept override { return m_base->HasCoinInCache(id); }
    void Compact() const override { m_base->Compact(); }

private:
    mw::ICoinsView::Ptr m_base;
};

// A coin database paired with an on-disk MWEB view, as CChainState::InitCoinsDB sets them up.
struct MWEBCoinsDBTestingSetup : public BasicTestingSetup {
    MWEBCoinsDBTestingSetup()
        : BasicTestingSetup(CBaseChainParams::REGTEST),
          m_db(MakeUnique<CCoinsViewDB>(GetDataDir() / "chainstate", 1 << 20, /* fMemory */ true, /* fWipe */ false)),
          m_mweb_base(mw::CoinsViewDB::Open(GetDataDir(), nullptr, std::make_shared<MWEB::DBWrapper>(m_db->GetDB()))),
          m_miner(GetDataDir())
    {
        m_db->SetMWEBView(m_mweb_base);
    }

    const mw::Hash& OutputID(const test::Tx& tx) const { return tx.GetOutputs().front().GetOutputID(); }

    std::unique_ptr<CCoinsViewDB> m_db;
    mw::ICoinsView::Ptr m_mweb_base;
    test::Miner m_miner;
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_chainstate_tests, MWEBCoinsDBTestingSetup)

// MWEB outputs held by a coins cache count towards its memory usage (and so the -dbcache budget) until they are flushed.
BOOST_AUTO_TEST_CASE(mweb_cache_counts_towards_coins_cache_usage)
{
    CCoinsViewCache cache(m_db.get());
    const size_t empty_usage = cache.DynamicMemoryUsage();

    const test::Tx tx = test::Tx::CreatePegIn(5'000'000);
    cache.GetMWEBCacheView()->ApplyBlock(m_miner.MineBlock(1, {tx}).GetBlock(), false);
    BOOST_CHECK_EQUAL(cache.GetCacheSize(), 0U);
    const size_t proof_usage = memusage::DynamicUsage(tx.GetOutputs().front().GetOutput().GetRangeProof()->vec());
    BOOST_CHECK_GT(proof_usage, 600U);
    BOOST_CHECK_GT(cache.DynamicMemoryUsage(), empty_usage + proof_usage);

    cache.SetBestBlock(InsecureRand256());
    BOOST_REQUIRE(cache.Flush());
    BOOST_CHECK_LT(cache.DynamicMemoryUsage(), empty_usage + proof_usage);
    BOOST_CHECK(m_mweb_base->GetUTXO(OutputID(tx)) != nullptr);
}

// Undoing the first MWEB block leaves a null best header. That state must still reach the database,
// or the next first MWEB block is applied on top of the stale one.
BOOST_AUTO_TEST_CASE(rewinding_first_mweb_block_is_flushed)
{
    const test::Tx first_tx = test::Tx::CreatePegIn(5'000'000);
    mw::BlockUndo::CPtr undo;
    {
        CCoinsViewCache cache(m_db.get());
        undo = cache.GetMWEBCacheView()->ApplyBlock(m_miner.MineBlock(1, {first_tx}).GetBlock(), false);
        cache.SetBestBlock(InsecureRand256());
        BOOST_REQUIRE(cache.Flush());
    }
    BOOST_REQUIRE(m_mweb_base->GetBestHeader() != nullptr);
    BOOST_REQUIRE(m_mweb_base->GetUTXO(OutputID(first_tx)) != nullptr);
    BOOST_REQUIRE_EQUAL(m_mweb_base->GetOutputPMMR()->GetNumLeaves(), 1U);

    {
        CCoinsViewCache cache(m_db.get());
        CCoinsViewCache disconnect_view(&cache);
        disconnect_view.GetMWEBCacheView()->UndoBlock(undo);
        BOOST_REQUIRE(disconnect_view.GetMWEBCacheView()->GetBestHeader() == nullptr);
        disconnect_view.SetBestBlock(InsecureRand256());
        BOOST_REQUIRE(disconnect_view.Flush());
        BOOST_CHECK(cache.GetMWEBCacheView()->GetBestHeader() == nullptr);
        BOOST_CHECK(cache.GetMWEBCacheView()->GetUTXO(OutputID(first_tx)) == nullptr);
        BOOST_REQUIRE(cache.Flush());
    }
    BOOST_CHECK(m_mweb_base->GetBestHeader() == nullptr);
    BOOST_CHECK(m_mweb_base->GetUTXO(OutputID(first_tx)) == nullptr);
    BOOST_CHECK_EQUAL(m_mweb_base->GetOutputPMMR()->GetNumLeaves(), 0U);

    // A competing first MWEB block connects on the rewound state.
    m_miner.Rewind(0);
    const test::Tx competing_tx = test::Tx::CreatePegIn(3'000'000);
    {
        CCoinsViewCache cache(m_db.get());
        cache.GetMWEBCacheView()->ApplyBlock(m_miner.MineBlock(1, {competing_tx}).GetBlock(), false);
        cache.SetBestBlock(InsecureRand256());
        BOOST_REQUIRE(cache.Flush());
    }
    BOOST_CHECK(m_mweb_base->GetUTXO(OutputID(competing_tx)) != nullptr);
    BOOST_CHECK(m_mweb_base->GetUTXO(OutputID(first_tx)) == nullptr);
    BOOST_CHECK_EQUAL(m_mweb_base->GetOutputPMMR()->GetNumLeaves(), 1U);
}

// A failed MWEB write leaves the database tip unchanged and prevents later flushes on that instance.
BOOST_AUTO_TEST_CASE(failed_mweb_flush_does_not_publish_and_latches_failure)
{
    const uint256 first_hash = InsecureRand256();
    const uint256 second_hash = InsecureRand256();
    const test::Tx first_tx = test::Tx::CreatePegIn(5'000'000);
    {
        CCoinsViewCache cache(m_db.get());
        cache.GetMWEBCacheView()->ApplyBlock(m_miner.MineBlock(1, {first_tx}).GetBlock(), false);
        cache.SetBestBlock(first_hash);
        BOOST_REQUIRE(cache.Flush());
    }
    BOOST_REQUIRE(m_db->GetBestBlock() == first_hash);

    m_db->SetMWEBView(std::make_shared<FailingMWEBView>(m_mweb_base));
    const COutPoint canonical{InsecureRand256(), 0};
    const test::Tx second_tx = test::Tx::CreatePegIn(2'000'000);
    {
        CCoinsViewCache cache(m_db.get());
        cache.GetMWEBCacheView()->ApplyBlock(m_miner.MineBlock(2, {second_tx}).GetBlock(), false);
        cache.AddCoin(canonical, Coin(CTxOut(COIN, CScript() << OP_TRUE), 2, /* fCoinBase */ false, /* fPegout */ false), false);
        cache.SetBestBlock(second_hash);
        BOOST_CHECK(!cache.Flush());
    }
    BOOST_CHECK(m_db->GetBestBlock() == first_hash);
    BOOST_CHECK(m_db->GetHeadBlocks().empty());
    BOOST_CHECK(!m_db->HaveCoin(canonical));
    BOOST_CHECK(m_mweb_base->GetUTXO(OutputID(second_tx)) == nullptr);
    BOOST_CHECK(m_mweb_base->GetUTXO(OutputID(first_tx)) != nullptr);

    // The coin updates of the failed batch are gone, so even a flush that could now
    // succeed must not mark the database consistent at the new tip.
    m_db->SetMWEBView(m_mweb_base);
    {
        CCoinsViewCache retry(m_db.get());
        retry.SetBestBlock(second_hash);
        BOOST_CHECK(!retry.Flush());
    }
    BOOST_CHECK(m_db->GetBestBlock() == first_hash);
}

BOOST_AUTO_TEST_SUITE_END()
