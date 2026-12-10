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

namespace {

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

BOOST_AUTO_TEST_SUITE_END()
