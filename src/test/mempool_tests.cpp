// Copyright (c) 2011-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/policy.h>
#include <primitives/block.h>
#include <txmempool.h>
#include <util/system.h>
#include <util/time.h>
#include <validation.h>

#include <mw/consensus/Aggregation.h>
#include <test/util/setup_common.h>
#include <test_framework/TxBuilder.h>

#include <boost/test/unit_test.hpp>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(mempool_tests, TestingSetup)

static constexpr auto REMOVAL_REASON_DUMMY = MemPoolRemovalReason::REPLACED;

static CTransactionRef WrapMWEBTx(const mw::Transaction::CPtr& tx)
{
    CMutableTransaction mutable_tx;
    mutable_tx.mweb_tx = MWEB::Tx{tx};
    return MakeTransactionRef(std::move(mutable_tx));
}

static CBlock BuildMWEBBlock(const mw::Transaction::CPtr& tx)
{
    const auto header = std::make_shared<mw::Header>(
        1,
        mw::Hash{},
        mw::Hash{},
        mw::Hash{},
        tx->GetKernelOffset(),
        tx->GetStealthOffset(),
        tx->GetOutputs().size(),
        tx->GetKernels().size()
    );
    CBlock block;
    block.mweb_block = MWEB::Block{std::make_shared<mw::Block>(header, tx->GetBody())};
    return block;
}

static std::pair<mw::Transaction::CPtr, SecretKey> BuildMWEBPegout(
    const test::TxOutput& input)
{
    const SecretKey input_key = SecretKey::Random();
    const Input mweb_input = Input::Create(
        input.GetOutputID(),
        input.GetCommitment(),
        input_key,
        input.GetSpendKey()
    );
    const BlindingFactor kernel_excess = BlindingFactor::Random();
    const Kernel kernel = Kernel::Create(
        kernel_excess,
        boost::none,
        CAmount{0},
        boost::none,
        {PegOutCoin{static_cast<CAmount>(input.GetAmount()), CScript{} << OP_TRUE}},
        boost::none
    );
    mw::Transaction::CPtr tx = mw::Transaction::Create(
        Blinds().Sub(input.GetBlind()).Sub(kernel_excess).Total(),
        Blinds().Add(input_key).Sub(input.GetSpendKey()).Total(),
        {mweb_input},
        {},
        {kernel}
    );
    tx->Validate();
    return {std::move(tx), input_key};
}

static mw::Transaction::CPtr CutThrough(
    const test::Tx& parent,
    const SecretKey& parent_sender,
    const mw::Transaction::CPtr& child,
    const SecretKey& child_input_key)
{
    const test::TxOutput& parent_output = parent.GetOutputs().front();
    const mw::Transaction::CPtr aggregate = Aggregation::Aggregate({
        parent.GetTransaction(),
        child
    });
    const BlindingFactor stealth_offset = Blinds(aggregate->GetStealthOffset())
        .Add(parent_output.GetSpendKey())
        .Sub(parent_sender)
        .Sub(child_input_key)
        .Total();
    mw::Transaction::CPtr cut_through = mw::Transaction::Create(
        aggregate->GetKernelOffset(),
        stealth_offset,
        parent.GetTransaction()->GetInputs(),
        {},
        aggregate->GetKernels()
    );
    cut_through->Validate();
    return cut_through;
}

BOOST_AUTO_TEST_CASE(MempoolRemoveTest)
{
    // Test CTxMemPool::remove functionality

    TestMemPoolEntryHelper entry;
    // Parent transaction with three children,
    // and three grand-children:
    CMutableTransaction txParent;
    txParent.vin.resize(1);
    txParent.vin[0].scriptSig = CScript() << OP_11;
    txParent.vout.resize(3);
    for (int i = 0; i < 3; i++)
    {
        txParent.vout[i].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txParent.vout[i].nValue = 33000LL;
    }
    CMutableTransaction txChild[3];
    for (int i = 0; i < 3; i++)
    {
        txChild[i].vin.resize(1);
        txChild[i].vin[0].scriptSig = CScript() << OP_11;
        txChild[i].vin[0].prevout.hash = txParent.GetHash();
        txChild[i].vin[0].prevout.n = i;
        txChild[i].vout.resize(1);
        txChild[i].vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txChild[i].vout[0].nValue = 11000LL;
    }
    CMutableTransaction txGrandChild[3];
    for (int i = 0; i < 3; i++)
    {
        txGrandChild[i].vin.resize(1);
        txGrandChild[i].vin[0].scriptSig = CScript() << OP_11;
        txGrandChild[i].vin[0].prevout.hash = txChild[i].GetHash();
        txGrandChild[i].vin[0].prevout.n = 0;
        txGrandChild[i].vout.resize(1);
        txGrandChild[i].vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txGrandChild[i].vout[0].nValue = 11000LL;
    }


    CTxMemPool testPool;
    LOCK2(cs_main, testPool.cs);

    // Nothing in pool, remove should do nothing:
    unsigned int poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txParent), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize);

    // Just the parent:
    testPool.addUnchecked(entry.FromTx(txParent));
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txParent), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 1);

    // Parent, children, grandchildren:
    testPool.addUnchecked(entry.FromTx(txParent));
    for (int i = 0; i < 3; i++)
    {
        testPool.addUnchecked(entry.FromTx(txChild[i]));
        testPool.addUnchecked(entry.FromTx(txGrandChild[i]));
    }
    // Remove Child[0], GrandChild[0] should be removed:
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txChild[0]), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 2);
    // ... make sure grandchild and child are gone:
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txGrandChild[0]), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize);
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txChild[0]), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize);
    // Remove parent, all children/grandchildren should go:
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txParent), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 5);
    BOOST_CHECK_EQUAL(testPool.size(), 0U);

    // Add children and grandchildren, but NOT the parent (simulate the parent being in a block)
    for (int i = 0; i < 3; i++)
    {
        testPool.addUnchecked(entry.FromTx(txChild[i]));
        testPool.addUnchecked(entry.FromTx(txGrandChild[i]));
    }
    // Now remove the parent, as might happen if a block-re-org occurs but the parent cannot be
    // put into the mempool (maybe because it is non-standard):
    poolSize = testPool.size();
    testPool.removeRecursive(CTransaction(txParent), REMOVAL_REASON_DUMMY);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 6);
    BOOST_CHECK_EQUAL(testPool.size(), 0U);
}

BOOST_AUTO_TEST_CASE(MWEBRemoveForBlockConflict)
{
    const test::Tx funding = test::Tx::CreatePegIn(10'000);
    const test::Tx conflicting_spend = test::TxBuilder()
        .AddInput(funding.GetOutputs().front())
        .AddOutput(9'000)
        .AddPlainKernel(1'000)
        .Build();
    const test::Tx conflicting_child = test::Tx::CreatePegOut(
        conflicting_spend.GetOutputs().front()
    );
    const test::Tx block_spend = test::TxBuilder()
        .AddInput(funding.GetOutputs().front())
        .AddOutput(8'000)
        .AddPlainKernel(2'000)
        .Build();
    const test::Tx unrelated = test::Tx::CreatePegIn(5'000);

    const CTransactionRef conflicting_tx = WrapMWEBTx(conflicting_spend.GetTransaction());
    const CTransactionRef child_tx = WrapMWEBTx(conflicting_child.GetTransaction());
    const CTransactionRef unrelated_tx = WrapMWEBTx(unrelated.GetTransaction());
    const CBlock block = BuildMWEBBlock(block_spend.GetTransaction());

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.FromTx(conflicting_tx));
    pool.addUnchecked(entry.FromTx(child_tx));
    pool.addUnchecked(entry.FromTx(unrelated_tx));

    BOOST_REQUIRE(pool.exists(conflicting_tx->GetHash()));
    BOOST_REQUIRE(pool.exists(child_tx->GetHash()));
    BOOST_REQUIRE(pool.exists(unrelated_tx->GetHash()));

    pool.removeForBlock(block, 1, nullptr);

    BOOST_CHECK(!pool.exists(conflicting_tx->GetHash()));
    BOOST_CHECK(!pool.exists(child_tx->GetHash()));
    BOOST_CHECK(pool.exists(unrelated_tx->GetHash()));
    for (const mw::Hash& kernel_id : conflicting_tx->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(!pool.recentTxsByKernel.Cached(kernel_id));
    }
    for (const mw::Hash& kernel_id : child_tx->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(!pool.recentTxsByKernel.Cached(kernel_id));
    }
}

BOOST_AUTO_TEST_CASE(MWEBRemoveForBlockAggregatedConflict)
{
    const test::Tx shared_funding = test::Tx::CreatePegIn(10'000);
    const test::Tx shared_spend = test::TxBuilder()
        .AddInput(shared_funding.GetOutputs().front())
        .AddOutput(9'000)
        .AddPlainKernel(1'000)
        .Build();
    const test::Tx shared_child = test::Tx::CreatePegOut(
        shared_spend.GetOutputs().front()
    );
    const test::Tx conflicting_funding = test::Tx::CreatePegIn(20'000);
    const test::Tx conflicting_spend = test::TxBuilder()
        .AddInput(conflicting_funding.GetOutputs().front())
        .AddOutput(19'000)
        .AddPlainKernel(1'000)
        .Build();
    const test::Tx conflicting_child = test::Tx::CreatePegOut(
        conflicting_spend.GetOutputs().front()
    );
    const test::Tx block_spend = test::TxBuilder()
        .AddInput(conflicting_funding.GetOutputs().front())
        .AddOutput(18'000)
        .AddPlainKernel(2'000)
        .Build();
    const test::Tx unrelated = test::Tx::CreatePegIn(5'000);

    const mw::Transaction::CPtr mempool_aggregate = Aggregation::Aggregate({
        shared_spend.GetTransaction(),
        conflicting_spend.GetTransaction()
    });
    const CTransactionRef aggregate_tx = WrapMWEBTx(mempool_aggregate);
    const CTransactionRef shared_child_tx = WrapMWEBTx(shared_child.GetTransaction());
    const CTransactionRef child_tx = WrapMWEBTx(conflicting_child.GetTransaction());
    const CTransactionRef unrelated_tx = WrapMWEBTx(unrelated.GetTransaction());

    const mw::Transaction::CPtr block_aggregate = Aggregation::Aggregate({
        shared_spend.GetTransaction(),
        shared_child.GetTransaction(),
        block_spend.GetTransaction()
    });
    const CBlock block = BuildMWEBBlock(block_aggregate);

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.FromTx(aggregate_tx));
    pool.addUnchecked(entry.FromTx(shared_child_tx));
    pool.addUnchecked(entry.FromTx(child_tx));
    pool.addUnchecked(entry.FromTx(unrelated_tx));

    pool.removeForBlock(block, 1, nullptr);

    BOOST_CHECK(!pool.exists(aggregate_tx->GetHash()));
    BOOST_CHECK(!pool.exists(shared_child_tx->GetHash()));
    BOOST_CHECK(!pool.exists(child_tx->GetHash()));
    BOOST_CHECK(pool.exists(unrelated_tx->GetHash()));
    for (const mw::Hash& kernel_id : aggregate_tx->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(!pool.recentTxsByKernel.Cached(kernel_id));
    }
    for (const mw::Hash& kernel_id : shared_child_tx->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(pool.recentTxsByKernel.Cached(kernel_id));
    }
}

BOOST_AUTO_TEST_CASE(MWEBRemoveForBlockSameKernelAlternative)
{
    const test::Tx funding = test::Tx::CreatePegIn(10'000);
    const SecretKey sender_key = SecretKey::Random();
    const test::Tx mempool_spend = test::TxBuilder()
        .AddInput(funding.GetOutputs().front())
        .AddOutput(9'000, sender_key, SecretKey::Random(), SecretKey::Random())
        .AddPlainKernel(1'000)
        .Build();
    const test::Tx alternate_output = test::TxBuilder()
        .AddInput(funding.GetOutputs().front())
        .AddOutput(9'000, sender_key, SecretKey::Random(), SecretKey::Random())
        .AddPlainKernel(1'000)
        .Build();
    const test::Tx mempool_child = test::Tx::CreatePegOut(
        mempool_spend.GetOutputs().front()
    );
    const test::Tx unrelated = test::Tx::CreatePegIn(5'000);

    const BlindingFactor block_offset = Pedersen::AddBlindingFactors(
        {
            mempool_spend.GetKernelOffset(),
            alternate_output.GetOutputs().front().GetBlind()
        },
        {mempool_spend.GetOutputs().front().GetBlind()}
    );
    const mw::Transaction::CPtr block_variant = mw::Transaction::Create(
        block_offset,
        mempool_spend.GetStealthOffset(),
        mempool_spend.GetTransaction()->GetInputs(),
        {alternate_output.GetOutputs().front().GetOutput()},
        mempool_spend.GetKernels()
    );
    block_variant->Validate();
    BOOST_REQUIRE(block_variant->GetKernels().front().GetKernelID()
        == mempool_spend.GetKernels().front().GetKernelID());
    BOOST_REQUIRE(block_variant->GetOutputs().front().GetOutputID()
        != mempool_spend.GetOutputs().front().GetOutputID());

    const CTransactionRef mempool_tx = WrapMWEBTx(mempool_spend.GetTransaction());
    const CTransactionRef child_tx = WrapMWEBTx(mempool_child.GetTransaction());
    const CTransactionRef unrelated_tx = WrapMWEBTx(unrelated.GetTransaction());
    const CBlock block = BuildMWEBBlock(block_variant);

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.FromTx(mempool_tx));
    pool.addUnchecked(entry.FromTx(child_tx));
    pool.addUnchecked(entry.FromTx(unrelated_tx));

    pool.removeForBlock(block, 1, nullptr);

    BOOST_CHECK(!pool.exists(mempool_tx->GetHash()));
    BOOST_CHECK(!pool.exists(child_tx->GetHash()));
    BOOST_CHECK(pool.exists(unrelated_tx->GetHash()));
    for (const mw::Hash& kernel_id : mempool_tx->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(pool.recentTxsByKernel.Cached(kernel_id));
    }
}

BOOST_AUTO_TEST_CASE(MWEBRemoveForBlockMixedTransactionIdentity)
{
    const test::Tx pegin = test::Tx::CreatePegIn(9'000);
    CMutableTransaction mempool_mixed;
    mempool_mixed.vin.emplace_back(COutPoint{uint256S("01"), 0});
    mempool_mixed.vout.emplace_back(1'000, CScript{} << OP_TRUE);
    mempool_mixed.mweb_tx = MWEB::Tx{pegin.GetTransaction()};
    const CTransactionRef mempool_tx = MakeTransactionRef(mempool_mixed);

    CMutableTransaction child;
    child.vin.emplace_back(COutPoint{mempool_tx->GetHash(), 0});
    child.vout.emplace_back(1'000, CScript{} << OP_TRUE);
    const CTransactionRef child_tx = MakeTransactionRef(std::move(child));

    CMutableTransaction block_mixed = mempool_mixed;
    block_mixed.vin.front().prevout = COutPoint{uint256S("02"), 0};
    block_mixed.mweb_tx.SetNull();
    const CTransactionRef block_tx = MakeTransactionRef(std::move(block_mixed));
    BOOST_REQUIRE(block_tx->GetHash() != mempool_tx->GetHash());

    CBlock block = BuildMWEBBlock(pegin.GetTransaction());
    block.vtx.push_back(block_tx);

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.FromTx(mempool_tx));
    pool.addUnchecked(entry.FromTx(child_tx));

    pool.removeForBlock(block, 1, nullptr);

    BOOST_CHECK(!pool.exists(mempool_tx->GetHash()));
    BOOST_CHECK(!pool.exists(child_tx->GetHash()));
    for (const mw::Hash& kernel_id : mempool_tx->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(!pool.recentTxsByKernel.Cached(kernel_id));
    }
}

BOOST_AUTO_TEST_CASE(MWEBRemoveForBlockPreservesValidChild)
{
    const test::Tx funding = test::Tx::CreatePegIn(10'000);
    const test::Tx parent = test::TxBuilder()
        .AddInput(funding.GetOutputs().front())
        .AddOutput(9'000)
        .AddPlainKernel(1'000)
        .Build();
    const test::Tx child = test::Tx::CreatePegOut(parent.GetOutputs().front());
    const CTransactionRef parent_tx = WrapMWEBTx(parent.GetTransaction());
    const CTransactionRef child_tx = WrapMWEBTx(child.GetTransaction());
    const CBlock block = BuildMWEBBlock(parent.GetTransaction());

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.FromTx(parent_tx));
    pool.addUnchecked(entry.FromTx(child_tx));

    pool.removeForBlock(block, 1, nullptr);

    BOOST_CHECK(!pool.exists(parent_tx->GetHash()));
    BOOST_CHECK(pool.exists(child_tx->GetHash()));
    for (const mw::Hash& kernel_id : parent_tx->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(pool.recentTxsByKernel.Cached(kernel_id));
    }
}

// The transactions kept for reorg replay are bounded by the memory they use,
// not only by the number of their kernels.
BOOST_AUTO_TEST_CASE(RecentMWEBTxCacheLimits)
{
    const auto kernel_of = [](const CTransactionRef& tx) {
        const std::set<mw::Hash> kernel_ids = tx->mweb_tx.GetKernelIDs();
        BOOST_REQUIRE_EQUAL(kernel_ids.size(), 1U);
        return *kernel_ids.begin();
    };

    std::vector<CTransactionRef> txs;
    std::vector<mw::Hash> kernels;
    for (int i = 0; i < 3; ++i) {
        txs.push_back(WrapMWEBTx(test::Tx::CreatePegIn(1'000 + i).GetTransaction()));
        kernels.push_back(kernel_of(txs.back()));
    }
    const size_t tx_bytes = RecursiveDynamicUsage(txs[0]);
    BOOST_REQUIRE_EQUAL(RecursiveDynamicUsage(txs[1]), tx_bytes);
    BOOST_REQUIRE_EQUAL(RecursiveDynamicUsage(txs[2]), tx_bytes);
    const size_t no_limit = std::numeric_limits<size_t>::max();

    // The oldest kernel is dropped when there are too many.
    {
        RecentMWEBTxCache cache(2, no_limit);
        for (int i = 0; i < 3; ++i) cache.Put(kernels[i], txs[i]);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);
        BOOST_CHECK(!cache.Cached(kernels[0]));
        BOOST_CHECK(cache.Get(kernels[0]) == nullptr);
        BOOST_CHECK(cache.Get(kernels[1]) == txs[1]);
        BOOST_CHECK(cache.Get(kernels[2]) == txs[2]);
    }

    // The oldest kernels are dropped when the transactions use too much memory.
    {
        RecentMWEBTxCache cache(1000, 2 * tx_bytes);
        cache.Put(kernels[0], txs[0]);
        cache.Put(kernels[1], txs[1]);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);
        BOOST_CHECK_GE(cache.DynamicMemoryUsage(), 2 * tx_bytes);
        cache.Put(kernels[2], txs[2]);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);
        BOOST_CHECK(!cache.Cached(kernels[0]));
        BOOST_CHECK(cache.Cached(kernels[1]));
        BOOST_CHECK(cache.Cached(kernels[2]));

        BOOST_CHECK(cache.EvictOldest());
        BOOST_CHECK(!cache.Cached(kernels[1]));
        BOOST_CHECK(cache.EvictOldest());
        BOOST_CHECK(!cache.EvictOldest());
        BOOST_CHECK_EQUAL(cache.Size(), 0U);
        BOOST_CHECK_EQUAL(cache.DynamicMemoryUsage(), 0U);
    }

    // A transaction that is too large on its own is not kept.
    {
        RecentMWEBTxCache cache(1000, tx_bytes - 1);
        cache.Put(kernels[0], txs[0]);
        BOOST_CHECK_EQUAL(cache.Size(), 0U);
        BOOST_CHECK_EQUAL(cache.DynamicMemoryUsage(), 0U);
    }

    // A transaction is counted once, however many of its kernels are cached.
    {
        const CTransactionRef aggregate = WrapMWEBTx(Aggregation::Aggregate({
            txs[0]->mweb_tx.m_transaction,
            txs[1]->mweb_tx.m_transaction
        }));
        const size_t aggregate_bytes = RecursiveDynamicUsage(aggregate);
        BOOST_REQUIRE_GT(aggregate_bytes, tx_bytes);

        RecentMWEBTxCache cache(1000, aggregate_bytes);
        cache.Put(kernels[0], aggregate);
        cache.Put(kernels[1], aggregate);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);
        BOOST_CHECK(cache.Get(kernels[0]) == aggregate);
        BOOST_CHECK(cache.Get(kernels[1]) == aggregate);
        BOOST_CHECK_LT(cache.DynamicMemoryUsage(), 2 * aggregate_bytes);

        // Putting a kernel again neither counts its transaction twice nor
        // makes the kernel newer.
        cache.Put(kernels[0], aggregate);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);

        // The aggregate's memory is only given back with its last kernel, so
        // making room for another transaction drops both.
        cache.Put(kernels[2], txs[2]);
        BOOST_CHECK_EQUAL(cache.Size(), 1U);
        BOOST_CHECK(cache.Get(kernels[2]) == txs[2]);

        // A kernel can be moved to another transaction.
        cache.Put(kernels[2], txs[0]);
        BOOST_CHECK_EQUAL(cache.Size(), 1U);
        BOOST_CHECK(cache.Get(kernels[2]) == txs[0]);
        BOOST_CHECK_GE(cache.DynamicMemoryUsage(), tx_bytes);
        BOOST_CHECK_LT(cache.DynamicMemoryUsage(), 2 * tx_bytes);

        cache.Clear();
        BOOST_CHECK_EQUAL(cache.Size(), 0U);
        BOOST_CHECK_EQUAL(cache.DynamicMemoryUsage(), 0U);
    }
}

// Mined transactions kept for reorg replay count towards the mempool's memory
// usage, and are the first thing to go when the mempool is over its limit.
BOOST_AUTO_TEST_CASE(MWEBRecentTxCacheCountsTowardsMempoolUsage)
{
    const test::Tx mined = test::Tx::CreatePegIn(10'000);
    const test::Tx unconfirmed = test::Tx::CreatePegIn(5'000);
    const CTransactionRef mined_tx = WrapMWEBTx(mined.GetTransaction());
    const CTransactionRef unconfirmed_tx = WrapMWEBTx(unconfirmed.GetTransaction());
    const CBlock block = BuildMWEBBlock(mined.GetTransaction());
    const mw::Hash mined_kernel = *mined_tx->mweb_tx.GetKernelIDs().begin();

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.FromTx(unconfirmed_tx));
    pool.addUnchecked(entry.FromTx(mined_tx));

    pool.removeForBlock(block, 1, nullptr);
    BOOST_CHECK(!pool.exists(mined_tx->GetHash()));
    BOOST_CHECK(pool.recentTxsByKernel.Cached(mined_kernel));
    const size_t cache_usage = pool.recentTxsByKernel.DynamicMemoryUsage();
    BOOST_CHECK_GE(cache_usage, RecursiveDynamicUsage(mined_tx));
    const size_t usage_with_cache = pool.DynamicMemoryUsage();
    pool.recentTxsByKernel.Clear();
    BOOST_CHECK_EQUAL(pool.DynamicMemoryUsage(), usage_with_cache - cache_usage);
    pool.recentTxsByKernel.Put(mined_kernel, mined_tx);
    BOOST_CHECK_EQUAL(pool.DynamicMemoryUsage(), usage_with_cache);

    // Trimming takes the memory of the mined transaction back first.
    pool.TrimToSize(usage_with_cache - 1);
    BOOST_CHECK(!pool.recentTxsByKernel.Cached(mined_kernel));
    BOOST_CHECK(pool.exists(unconfirmed_tx->GetHash()));
    BOOST_CHECK_EQUAL(pool.DynamicMemoryUsage(), usage_with_cache - cache_usage);
    BOOST_CHECK(pool.GetMinFee(1) == CFeeRate(0));

    // Only then are unconfirmed transactions evicted.
    pool.TrimToSize(pool.DynamicMemoryUsage() - 1);
    BOOST_CHECK(!pool.exists(unconfirmed_tx->GetHash()));

    // Clearing the mempool clears the cache.
    pool.addUnchecked(entry.FromTx(mined_tx));
    pool.removeForBlock(block, 1, nullptr);
    BOOST_CHECK(pool.recentTxsByKernel.Cached(mined_kernel));
    pool.clear();
    BOOST_CHECK(!pool.recentTxsByKernel.Cached(mined_kernel));
    BOOST_CHECK_EQUAL(pool.recentTxsByKernel.DynamicMemoryUsage(), 0U);
}

// A reorg can return a confirmed transaction to a mempool that already holds a full
// ancestor-limit chain built on top of it. Entries pushed over the ancestor limits are evicted.
BOOST_AUTO_TEST_CASE(UpdateTransactionsFromBlockEnforcesAncestorLimits)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;

    CMutableTransaction parent;
    parent.vin.resize(1);
    parent.vin[0].scriptSig = CScript() << OP_11;
    parent.vout.resize(1);
    parent.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    parent.vout[0].nValue = 10 * COIN;

    // 25 chained transactions, within the limits while the parent is confirmed.
    std::vector<uint256> chain;
    uint256 prev = parent.GetHash();
    for (int i = 0; i < 25; ++i) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(prev, 0);
        tx.vin[0].scriptSig = CScript() << OP_11;
        tx.vout.resize(1);
        tx.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        tx.vout[0].nValue = 10 * COIN - (i + 1) * 1000;
        pool.addUnchecked(entry.Fee(1000).FromTx(tx));
        prev = tx.GetHash();
        chain.push_back(prev);
    }

    // The parent is disconnected and re-added.
    pool.addUnchecked(entry.Fee(1000).FromTx(parent));
    BOOST_CHECK_EQUAL(pool.size(), 26U);

    // The last transaction of the chain now has 26 ancestors (itself included).
    pool.UpdateTransactionsFromBlock({parent.GetHash()}, /* ancestor_size_limit */ 1000000, /* ancestor_count_limit */ 25);
    BOOST_CHECK_EQUAL(pool.size(), 25U);
    BOOST_CHECK(pool.exists(parent.GetHash()));
    BOOST_CHECK(pool.exists(chain[23]));
    BOOST_CHECK(!pool.exists(chain[24]));
}

// A reorg can remove the block that created an MWEB output without the creating
// transaction returning to the mempool. Spends of such outputs can never be mined,
// so they are evicted together with their descendants.
BOOST_AUTO_TEST_CASE(MWEBRemoveForReorgEvictsSpendsOfMissingOutputs)
{
    // Created by a transaction that is neither in the mempool nor in the chain.
    const test::Tx vanished = test::Tx::CreatePegIn(10'000);
    const test::Tx orphaned = test::TxBuilder()
        .AddInput(vanished.GetOutputs().front())
        .AddOutput(9'000)
        .AddPlainKernel(1'000)
        .Build();
    const test::Tx orphaned_child = test::TxBuilder()
        .AddInput(orphaned.GetOutputs().front())
        .AddOutput(8'000)
        .AddPlainKernel(1'000)
        .Build();

    // A spend whose parent is still in the mempool is unaffected.
    const test::Tx parent = test::Tx::CreatePegIn(20'000);
    const test::Tx child = test::TxBuilder()
        .AddInput(parent.GetOutputs().front())
        .AddOutput(19'000)
        .AddPlainKernel(1'000)
        .Build();

    const CTransactionRef orphaned_tx = WrapMWEBTx(orphaned.GetTransaction());
    const CTransactionRef orphaned_child_tx = WrapMWEBTx(orphaned_child.GetTransaction());
    const CTransactionRef parent_tx = WrapMWEBTx(parent.GetTransaction());
    const CTransactionRef child_tx = WrapMWEBTx(child.GetTransaction());

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.FromTx(orphaned_tx));
    pool.addUnchecked(entry.FromTx(orphaned_child_tx));
    pool.addUnchecked(entry.FromTx(parent_tx));
    pool.addUnchecked(entry.FromTx(child_tx));
    BOOST_CHECK(!pool.CheckMWEBInputsForReorg(*orphaned_tx, ::ChainstateActive().CoinsTip()));
    BOOST_CHECK(pool.CheckMWEBInputsForReorg(*orphaned_child_tx, ::ChainstateActive().CoinsTip()));
    BOOST_CHECK(pool.CheckMWEBInputsForReorg(*child_tx, ::ChainstateActive().CoinsTip()));

    pool.removeForReorg(&::ChainstateActive().CoinsTip(), ::ChainActive().Height() + 1, STANDARD_LOCKTIME_VERIFY_FLAGS);

    BOOST_CHECK(!pool.exists(orphaned_tx->GetHash()));
    BOOST_CHECK(!pool.exists(orphaned_child_tx->GetHash()));
    BOOST_CHECK(pool.exists(parent_tx->GetHash()));
    BOOST_CHECK(pool.exists(child_tx->GetHash()));
    BOOST_CHECK_EQUAL(pool.size(), 2U);
}

BOOST_AUTO_TEST_CASE(MWEBRemoveForBlockSupportsCutThrough)
{
    const test::Tx funding = test::Tx::CreatePegIn(10'000);
    const SecretKey parent_sender = SecretKey::Random();
    const test::Tx parent = test::TxBuilder()
        .AddInput(funding.GetOutputs().front())
        .AddOutput(
            9'000,
            parent_sender,
            SecretKey::Random(),
            SecretKey::Random()
        )
        .AddPlainKernel(1'000)
        .Build();
    const test::TxOutput& parent_output = parent.GetOutputs().front();
    const auto child = BuildMWEBPegout(parent_output);
    const mw::Transaction::CPtr cut_through = CutThrough(
        parent,
        parent_sender,
        child.first,
        child.second
    );

    const CTransactionRef parent_tx = WrapMWEBTx(parent.GetTransaction());
    const CTransactionRef child_tx = WrapMWEBTx(child.first);
    const CBlock block = BuildMWEBBlock(cut_through);

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.FromTx(parent_tx));
    pool.addUnchecked(entry.FromTx(child_tx));

    pool.removeForBlock(block, 1, nullptr);

    BOOST_CHECK(!pool.exists(parent_tx->GetHash()));
    BOOST_CHECK(!pool.exists(child_tx->GetHash()));
    for (const CTransactionRef& tx : {parent_tx, child_tx}) {
        for (const mw::Hash& kernel_id : tx->mweb_tx.GetKernelIDs()) {
            BOOST_CHECK(pool.recentTxsByKernel.Cached(kernel_id));
        }
    }
}

BOOST_AUTO_TEST_CASE(MWEBRemoveForBlockCutThroughAlternativeChild)
{
    const test::Tx funding = test::Tx::CreatePegIn(10'000);
    const SecretKey parent_sender = SecretKey::Random();
    const test::Tx parent = test::TxBuilder()
        .AddInput(funding.GetOutputs().front())
        .AddOutput(
            9'000,
            parent_sender,
            SecretKey::Random(),
            SecretKey::Random()
        )
        .AddPlainKernel(1'000)
        .Build();
    const auto mempool_child = BuildMWEBPegout(parent.GetOutputs().front());
    const auto block_child = BuildMWEBPegout(parent.GetOutputs().front());
    const mw::Transaction::CPtr cut_through = CutThrough(
        parent,
        parent_sender,
        block_child.first,
        block_child.second
    );

    const CTransactionRef parent_tx = WrapMWEBTx(parent.GetTransaction());
    const CTransactionRef child_tx = WrapMWEBTx(mempool_child.first);
    const CBlock block = BuildMWEBBlock(cut_through);

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.FromTx(parent_tx));
    pool.addUnchecked(entry.FromTx(child_tx));

    pool.removeForBlock(block, 1, nullptr);

    BOOST_CHECK(!pool.exists(parent_tx->GetHash()));
    BOOST_CHECK(!pool.exists(child_tx->GetHash()));
    for (const mw::Hash& kernel_id : parent_tx->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(pool.recentTxsByKernel.Cached(kernel_id));
    }
    for (const mw::Hash& kernel_id : child_tx->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(!pool.recentTxsByKernel.Cached(kernel_id));
    }
}

BOOST_AUTO_TEST_CASE(MWEBRemoveForBlockAncestorCounters)
{
    // A transaction without MWEB data, two without a transparent part, one with both parts that spends the outputs of the
    // first and of the last of them, and its child.
    const test::Tx funding = test::Tx::CreatePegIn(10'000);
    const test::Tx first = test::TxBuilder()
        .AddInput(funding.GetOutputs().front())
        .AddOutput(9'000)
        .AddPlainKernel(1'000)
        .Build();
    const test::Tx second = test::TxBuilder()
        .AddInput(first.GetOutputs().front())
        .AddOutput(8'000)
        .AddPlainKernel(1'000)
        .Build();
    const test::Tx third = test::TxBuilder()
        .AddInput(second.GetOutputs().front())
        .AddOutput(7'000)
        .AddPlainKernel(1'000)
        .Build();
    CMutableTransaction transparent;
    transparent.vin.emplace_back(COutPoint{uint256S("01"), 0});
    transparent.vout.emplace_back(1'000, CScript{} << OP_TRUE);
    CMutableTransaction both_parts;
    both_parts.vin.emplace_back(COutPoint{transparent.GetHash(), 0});
    both_parts.vout.emplace_back(1'000, CScript{} << OP_TRUE);
    CMutableTransaction block_tx = both_parts;
    both_parts.mweb_tx = MWEB::Tx{third.GetTransaction()};
    CMutableTransaction child;
    child.vin.emplace_back(COutPoint{both_parts.GetHash(), 0});
    child.vout.emplace_back(1'000, CScript{} << OP_TRUE);

    // The block lists the first, and the one with both parts without its MWEB part. The kernels name the other three.
    CBlock block = BuildMWEBBlock(Aggregation::Aggregate({
        first.GetTransaction(),
        second.GetTransaction(),
        third.GetTransaction()
    }));
    block.vtx.push_back(MakeTransactionRef(transparent));
    block.vtx.push_back(MakeTransactionRef(block_tx));
    BOOST_REQUIRE(block.vtx.back()->GetHash() == both_parts.GetHash());

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.Fee(500).FromTx(transparent));
    pool.addUnchecked(entry.Fee(100).FromTx(WrapMWEBTx(first.GetTransaction())));
    pool.addUnchecked(entry.Fee(200).FromTx(WrapMWEBTx(second.GetTransaction())));
    pool.addUnchecked(entry.Fee(300).FromTx(MakeTransactionRef(both_parts)));
    pool.addUnchecked(entry.Fee(400).FromTx(child));
    const auto it = pool.mapTx.find(child.GetHash());
    BOOST_REQUIRE(it != pool.mapTx.end());
    BOOST_REQUIRE_EQUAL(it->GetCountWithAncestors(), 5U);
    BOOST_REQUIRE_EQUAL(it->GetModFeesWithAncestors(), 1'500);

    // The block confirms all but the child, which has no unconfirmed ancestor then.
    pool.removeForBlock(block, 1, nullptr);
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    BOOST_CHECK_EQUAL(it->GetCountWithAncestors(), 1U);
    BOOST_CHECK_EQUAL(it->GetSizeWithAncestors(), it->GetTxSize());
    BOOST_CHECK_EQUAL(it->GetModFeesWithAncestors(), 400);
    BOOST_CHECK_EQUAL(it->GetSigOpCostWithAncestors(), it->GetSigOpCost());
    BOOST_CHECK_EQUAL(it->GetMWEBWeightWithAncestors(), it->GetMWEBWeight());
}

template<typename name>
static void CheckSort(CTxMemPool &pool, std::vector<std::string> &sortedOrder) EXCLUSIVE_LOCKS_REQUIRED(pool.cs)
{
    BOOST_CHECK_EQUAL(pool.size(), sortedOrder.size());
    typename CTxMemPool::indexed_transaction_set::index<name>::type::iterator it = pool.mapTx.get<name>().begin();
    int count=0;
    for (; it != pool.mapTx.get<name>().end(); ++it, ++count) {
        BOOST_CHECK_EQUAL(it->GetTx().GetHash().ToString(), sortedOrder[count]);
    }
}

BOOST_AUTO_TEST_CASE(MempoolIndexingTest)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;

    /* 3rd highest fee */
    CMutableTransaction tx1 = CMutableTransaction();
    tx1.vout.resize(1);
    tx1.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx1.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tx1));

    /* highest fee */
    CMutableTransaction tx2 = CMutableTransaction();
    tx2.vout.resize(1);
    tx2.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx2.vout[0].nValue = 2 * COIN;
    pool.addUnchecked(entry.Fee(20000LL).FromTx(tx2));

    /* lowest fee */
    CMutableTransaction tx3 = CMutableTransaction();
    tx3.vout.resize(1);
    tx3.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx3.vout[0].nValue = 5 * COIN;
    pool.addUnchecked(entry.Fee(0LL).FromTx(tx3));

    /* 2nd highest fee */
    CMutableTransaction tx4 = CMutableTransaction();
    tx4.vout.resize(1);
    tx4.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx4.vout[0].nValue = 6 * COIN;
    pool.addUnchecked(entry.Fee(15000LL).FromTx(tx4));

    /* equal fee rate to tx1, but newer */
    CMutableTransaction tx5 = CMutableTransaction();
    tx5.vout.resize(1);
    tx5.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx5.vout[0].nValue = 11 * COIN;
    entry.nTime = 1;
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tx5));
    BOOST_CHECK_EQUAL(pool.size(), 5U);

    std::vector<std::string> sortedOrder;
    sortedOrder.resize(5);
    sortedOrder[0] = tx3.GetHash().ToString(); // 0
    sortedOrder[1] = tx5.GetHash().ToString(); // 10000
    sortedOrder[2] = tx1.GetHash().ToString(); // 10000
    sortedOrder[3] = tx4.GetHash().ToString(); // 15000
    sortedOrder[4] = tx2.GetHash().ToString(); // 20000
    CheckSort<descendant_score>(pool, sortedOrder);

    /* low fee but with high fee child */
    /* tx6 -> tx7 -> tx8, tx9 -> tx10 */
    CMutableTransaction tx6 = CMutableTransaction();
    tx6.vout.resize(1);
    tx6.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx6.vout[0].nValue = 20 * COIN;
    pool.addUnchecked(entry.Fee(0LL).FromTx(tx6));
    BOOST_CHECK_EQUAL(pool.size(), 6U);
    // Check that at this point, tx6 is sorted low
    sortedOrder.insert(sortedOrder.begin(), tx6.GetHash().ToString());
    CheckSort<descendant_score>(pool, sortedOrder);

    CTxMemPool::setEntries setAncestors;
    setAncestors.insert(pool.mapTx.find(tx6.GetHash()));
    CMutableTransaction tx7 = CMutableTransaction();
    tx7.vin.resize(1);
    tx7.vin[0].prevout = COutPoint(tx6.GetHash(), 0);
    tx7.vin[0].scriptSig = CScript() << OP_11;
    tx7.vout.resize(2);
    tx7.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx7.vout[0].nValue = 10 * COIN;
    tx7.vout[1].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx7.vout[1].nValue = 1 * COIN;

    CTxMemPool::setEntries setAncestorsCalculated;
    std::string dummy;
    BOOST_CHECK_EQUAL(pool.CalculateMemPoolAncestors(entry.Fee(2000000LL).FromTx(tx7), setAncestorsCalculated, 100, 1000000, 1000, 1000000, dummy), true);
    BOOST_CHECK(setAncestorsCalculated == setAncestors);

    pool.addUnchecked(entry.FromTx(tx7), setAncestors);
    BOOST_CHECK_EQUAL(pool.size(), 7U);

    // Now tx6 should be sorted higher (high fee child): tx7, tx6, tx2, ...
    sortedOrder.erase(sortedOrder.begin());
    sortedOrder.push_back(tx6.GetHash().ToString());
    sortedOrder.push_back(tx7.GetHash().ToString());
    CheckSort<descendant_score>(pool, sortedOrder);

    /* low fee child of tx7 */
    CMutableTransaction tx8 = CMutableTransaction();
    tx8.vin.resize(1);
    tx8.vin[0].prevout = COutPoint(tx7.GetHash(), 0);
    tx8.vin[0].scriptSig = CScript() << OP_11;
    tx8.vout.resize(1);
    tx8.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx8.vout[0].nValue = 10 * COIN;
    setAncestors.insert(pool.mapTx.find(tx7.GetHash()));
    pool.addUnchecked(entry.Fee(0LL).Time(2).FromTx(tx8), setAncestors);

    // Now tx8 should be sorted low, but tx6/tx both high
    sortedOrder.insert(sortedOrder.begin(), tx8.GetHash().ToString());
    CheckSort<descendant_score>(pool, sortedOrder);

    /* low fee child of tx7 */
    CMutableTransaction tx9 = CMutableTransaction();
    tx9.vin.resize(1);
    tx9.vin[0].prevout = COutPoint(tx7.GetHash(), 1);
    tx9.vin[0].scriptSig = CScript() << OP_11;
    tx9.vout.resize(1);
    tx9.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx9.vout[0].nValue = 1 * COIN;
    pool.addUnchecked(entry.Fee(0LL).Time(3).FromTx(tx9), setAncestors);

    // tx9 should be sorted low
    BOOST_CHECK_EQUAL(pool.size(), 9U);
    sortedOrder.insert(sortedOrder.begin(), tx9.GetHash().ToString());
    CheckSort<descendant_score>(pool, sortedOrder);

    std::vector<std::string> snapshotOrder = sortedOrder;

    setAncestors.insert(pool.mapTx.find(tx8.GetHash()));
    setAncestors.insert(pool.mapTx.find(tx9.GetHash()));
    /* tx10 depends on tx8 and tx9 and has a high fee*/
    CMutableTransaction tx10 = CMutableTransaction();
    tx10.vin.resize(2);
    tx10.vin[0].prevout = COutPoint(tx8.GetHash(), 0);
    tx10.vin[0].scriptSig = CScript() << OP_11;
    tx10.vin[1].prevout = COutPoint(tx9.GetHash(), 0);
    tx10.vin[1].scriptSig = CScript() << OP_11;
    tx10.vout.resize(1);
    tx10.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx10.vout[0].nValue = 10 * COIN;

    setAncestorsCalculated.clear();
    BOOST_CHECK_EQUAL(pool.CalculateMemPoolAncestors(entry.Fee(200000LL).Time(4).FromTx(tx10), setAncestorsCalculated, 100, 1000000, 1000, 1000000, dummy), true);
    BOOST_CHECK(setAncestorsCalculated == setAncestors);

    pool.addUnchecked(entry.FromTx(tx10), setAncestors);

    /**
     *  tx8 and tx9 should both now be sorted higher
     *  Final order after tx10 is added:
     *
     *  tx3 = 0 (1)
     *  tx5 = 10000 (1)
     *  tx1 = 10000 (1)
     *  tx4 = 15000 (1)
     *  tx2 = 20000 (1)
     *  tx9 = 200k (2 txs)
     *  tx8 = 200k (2 txs)
     *  tx10 = 200k (1 tx)
     *  tx6 = 2.2M (5 txs)
     *  tx7 = 2.2M (4 txs)
     */
    sortedOrder.erase(sortedOrder.begin(), sortedOrder.begin()+2); // take out tx9, tx8 from the beginning
    sortedOrder.insert(sortedOrder.begin()+5, tx9.GetHash().ToString());
    sortedOrder.insert(sortedOrder.begin()+6, tx8.GetHash().ToString());
    sortedOrder.insert(sortedOrder.begin()+7, tx10.GetHash().ToString()); // tx10 is just before tx6
    CheckSort<descendant_score>(pool, sortedOrder);

    // there should be 10 transactions in the mempool
    BOOST_CHECK_EQUAL(pool.size(), 10U);

    // Now try removing tx10 and verify the sort order returns to normal
    pool.removeRecursive(pool.mapTx.find(tx10.GetHash())->GetTx(), REMOVAL_REASON_DUMMY);
    CheckSort<descendant_score>(pool, snapshotOrder);

    pool.removeRecursive(pool.mapTx.find(tx9.GetHash())->GetTx(), REMOVAL_REASON_DUMMY);
    pool.removeRecursive(pool.mapTx.find(tx8.GetHash())->GetTx(), REMOVAL_REASON_DUMMY);
}

BOOST_AUTO_TEST_CASE(MempoolAncestorIndexingTest)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;

    /* 3rd highest fee */
    CMutableTransaction tx1 = CMutableTransaction();
    tx1.vout.resize(1);
    tx1.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx1.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tx1));

    /* highest fee */
    CMutableTransaction tx2 = CMutableTransaction();
    tx2.vout.resize(1);
    tx2.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx2.vout[0].nValue = 2 * COIN;
    pool.addUnchecked(entry.Fee(20000LL).FromTx(tx2));
    uint64_t tx2Size = GetVirtualTransactionSize(CTransaction(tx2));

    /* lowest fee */
    CMutableTransaction tx3 = CMutableTransaction();
    tx3.vout.resize(1);
    tx3.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx3.vout[0].nValue = 5 * COIN;
    pool.addUnchecked(entry.Fee(0LL).FromTx(tx3));

    /* 2nd highest fee */
    CMutableTransaction tx4 = CMutableTransaction();
    tx4.vout.resize(1);
    tx4.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx4.vout[0].nValue = 6 * COIN;
    pool.addUnchecked(entry.Fee(15000LL).FromTx(tx4));

    /* equal fee rate to tx1, but newer */
    CMutableTransaction tx5 = CMutableTransaction();
    tx5.vout.resize(1);
    tx5.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx5.vout[0].nValue = 11 * COIN;
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tx5));
    BOOST_CHECK_EQUAL(pool.size(), 5U);

    std::vector<std::string> sortedOrder;
    sortedOrder.resize(5);
    sortedOrder[0] = tx2.GetHash().ToString(); // 20000
    sortedOrder[1] = tx4.GetHash().ToString(); // 15000
    // tx1 and tx5 are both 10000
    // Ties are broken by hash, not timestamp, so determine which
    // hash comes first.
    if (tx1.GetHash() < tx5.GetHash()) {
        sortedOrder[2] = tx1.GetHash().ToString();
        sortedOrder[3] = tx5.GetHash().ToString();
    } else {
        sortedOrder[2] = tx5.GetHash().ToString();
        sortedOrder[3] = tx1.GetHash().ToString();
    }
    sortedOrder[4] = tx3.GetHash().ToString(); // 0

    CheckSort<ancestor_score>(pool, sortedOrder);

    /* low fee parent with high fee child */
    /* tx6 (0) -> tx7 (high) */
    CMutableTransaction tx6 = CMutableTransaction();
    tx6.vout.resize(1);
    tx6.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx6.vout[0].nValue = 20 * COIN;
    uint64_t tx6Size = GetVirtualTransactionSize(CTransaction(tx6));

    pool.addUnchecked(entry.Fee(0LL).FromTx(tx6));
    BOOST_CHECK_EQUAL(pool.size(), 6U);
    // Ties are broken by hash
    if (tx3.GetHash() < tx6.GetHash())
        sortedOrder.push_back(tx6.GetHash().ToString());
    else
        sortedOrder.insert(sortedOrder.end()-1,tx6.GetHash().ToString());

    CheckSort<ancestor_score>(pool, sortedOrder);

    CMutableTransaction tx7 = CMutableTransaction();
    tx7.vin.resize(1);
    tx7.vin[0].prevout = COutPoint(tx6.GetHash(), 0);
    tx7.vin[0].scriptSig = CScript() << OP_11;
    tx7.vout.resize(1);
    tx7.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx7.vout[0].nValue = 10 * COIN;
    uint64_t tx7Size = GetVirtualTransactionSize(CTransaction(tx7));

    /* set the fee to just below tx2's feerate when including ancestor */
    CAmount fee = (20000/tx2Size)*(tx7Size + tx6Size) - 1;

    pool.addUnchecked(entry.Fee(fee).FromTx(tx7));
    BOOST_CHECK_EQUAL(pool.size(), 7U);
    sortedOrder.insert(sortedOrder.begin()+1, tx7.GetHash().ToString());
    CheckSort<ancestor_score>(pool, sortedOrder);

    /* after tx6 is mined, tx7 should move up in the sort */
    CBlock block;
    block.vtx.push_back(MakeTransactionRef(tx6));
    pool.removeForBlock(block, 1, nullptr);

    sortedOrder.erase(sortedOrder.begin()+1);
    // Ties are broken by hash
    if (tx3.GetHash() < tx6.GetHash())
        sortedOrder.pop_back();
    else
        sortedOrder.erase(sortedOrder.end()-2);
    sortedOrder.insert(sortedOrder.begin(), tx7.GetHash().ToString());
    CheckSort<ancestor_score>(pool, sortedOrder);

    // High-fee parent, low-fee child
    // tx7 -> tx8
    CMutableTransaction tx8 = CMutableTransaction();
    tx8.vin.resize(1);
    tx8.vin[0].prevout  = COutPoint(tx7.GetHash(), 0);
    tx8.vin[0].scriptSig = CScript() << OP_11;
    tx8.vout.resize(1);
    tx8.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx8.vout[0].nValue = 10*COIN;

    // Check that we sort by min(feerate, ancestor_feerate):
    // set the fee so that the ancestor feerate is above tx1/5,
    // but the transaction's own feerate is lower
    pool.addUnchecked(entry.Fee(5000LL).FromTx(tx8));
    sortedOrder.insert(sortedOrder.end()-1, tx8.GetHash().ToString());
    CheckSort<ancestor_score>(pool, sortedOrder);
}

static CTransactionRef CanonicalTestTx(const CAmount value)
{
    CMutableTransaction tx;
    tx.vout.resize(1);
    tx.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx.vout[0].nValue = value;
    return MakeTransactionRef(std::move(tx));
}

static CTransactionRef MWEBTransferTestTx()
{
    return WrapMWEBTx(test::TxBuilder().AddInput(10 * COIN).AddOutput(9 * COIN).AddPlainKernel(COIN).Build().GetTransaction());
}

// The miner only selects a package whose fees cover its MWEB charge plus the
// canonical fee floor, and stops at the first package that does not. The
// ancestor score must therefore rank by the fee left after the MWEB charge.
BOOST_AUTO_TEST_CASE(MempoolAncestorScoreMWEBFeeTest)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    const CompareTxMemPoolEntryByAncestorFee compare;
    const CFeeRate min_fee{20000};

    // A canonical transaction paying exactly the mining floor.
    const CTransactionRef canonical = CanonicalTestTx(1 * COIN);
    const CAmount canonical_fee = min_fee.GetFee(GetVirtualTransactionSize(*canonical));
    pool.addUnchecked(entry.Fee(canonical_fee).FromTx(canonical));

    // A canonical transaction paying nothing.
    const CTransactionRef low_fee = CanonicalTestTx(2 * COIN);
    pool.addUnchecked(entry.Fee(0).FromTx(low_fee));

    // A hybrid with a higher gross fee rate than the canonical transaction,
    // but one litoshi short of the floor once its MWEB charge is deducted.
    CMutableTransaction hybrid_mtx;
    hybrid_mtx.vout.resize(1);
    hybrid_mtx.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    hybrid_mtx.vout[0].nValue = 3 * COIN;
    hybrid_mtx.mweb_tx = MWEB::Tx{test::TxBuilder().AddPeginKernel(10 * COIN).AddOutput(10 * COIN).Build().GetTransaction()};
    const CTransactionRef hybrid = MakeTransactionRef(hybrid_mtx);
    const uint64_t hybrid_weight = hybrid->mweb_tx.GetMWEBWeight();
    BOOST_REQUIRE(!hybrid->IsMWEBOnly());
    BOOST_REQUIRE_GT(hybrid_weight, 0U);
    const CAmount hybrid_fee = min_fee.GetTotalFee(GetVirtualTransactionSize(*hybrid), hybrid_weight) - 1;
    pool.addUnchecked(entry.Fee(hybrid_fee).FromTx(hybrid));

    // Zero-size MWEB transfers paying their MWEB charge exactly, with a
    // surplus, and with a one litoshi deficit.
    std::vector<CTransactionRef> transfers{MWEBTransferTestTx(), MWEBTransferTestTx(), MWEBTransferTestTx()};
    std::sort(transfers.begin(), transfers.end(), [](const CTransactionRef& a, const CTransactionRef& b) { return a->GetHash() < b->GetHash(); });
    const CTransactionRef exact = transfers[0];
    const CTransactionRef surplus = transfers[1];
    const CTransactionRef deficit = transfers[2];
    const CAmount transfer_charge = CFeeRate{0}.GetTotalFee(0, exact->mweb_tx.GetMWEBWeight());
    BOOST_REQUIRE_GT(transfer_charge, 1);
    // Without canonical inputs or outputs they have no sigops and no size.
    pool.addUnchecked(entry.Fee(transfer_charge).SigOpsCost(0).FromTx(exact));
    pool.addUnchecked(entry.Fee(transfer_charge + 1).SigOpsCost(0).FromTx(surplus));
    pool.addUnchecked(entry.Fee(transfer_charge - 1).SigOpsCost(0).FromTx(deficit));

    const auto hybrid_it = pool.mapTx.find(hybrid->GetHash());
    const auto canonical_it = pool.mapTx.find(canonical->GetHash());
    BOOST_REQUIRE(hybrid_it != pool.mapTx.end() && canonical_it != pool.mapTx.end());
    BOOST_CHECK_EQUAL(pool.mapTx.find(exact->GetHash())->GetTxSize(), 0U);

    // The hybrid really does have the higher gross fee rate, and really is
    // below the miner's floor while the canonical transaction is not.
    BOOST_CHECK_GT(double(hybrid_it->GetModifiedFee()) * canonical_it->GetTxSize(), double(canonical_it->GetModifiedFee()) * hybrid_it->GetTxSize());
    BOOST_CHECK_LT(hybrid_it->GetModFeesWithAncestors(), min_fee.GetTotalFee(hybrid_it->GetSizeWithAncestors(), hybrid_it->GetMWEBWeightWithAncestors()));
    BOOST_CHECK_GE(canonical_it->GetModFeesWithAncestors(), min_fee.GetTotalFee(canonical_it->GetSizeWithAncestors(), canonical_it->GetMWEBWeightWithAncestors()));

    // Zero-size entries that cover their charge precede every finite rate (the
    // two tie, so the txid orders them), and the deficit sorts last.
    const std::vector<CTransactionRef> expected{exact, surplus, canonical, hybrid, low_fee, deficit};
    const auto& order = pool.mapTx.get<ancestor_score>();
    BOOST_REQUIRE_EQUAL(order.size(), expected.size());
    size_t index = 0;
    for (const CTxMemPoolEntry& e : order) {
        BOOST_CHECK(e.GetTx().GetHash() == expected[index++]->GetHash());
    }

    // The comparator is a strict weak ordering over all pairs.
    for (size_t i = 0; i < expected.size(); ++i) {
        const auto a = pool.mapTx.find(expected[i]->GetHash());
        BOOST_CHECK(!compare(*a, *a));
        for (size_t j = 0; j < expected.size(); ++j) {
            const auto b = pool.mapTx.find(expected[j]->GetHash());
            BOOST_CHECK_EQUAL(compare(*a, *b), i < j);
        }
    }

    // Every entry at or above the floor precedes every entry below it, so the
    // miner can stop at the first entry below the floor.
    bool below_floor = false;
    for (const CTxMemPoolEntry& e : order) {
        const bool meets_floor = e.GetModFeesWithAncestors() >= min_fee.GetTotalFee(e.GetSizeWithAncestors(), e.GetMWEBWeightWithAncestors());
        BOOST_CHECK(!(below_floor && meets_floor));
        below_floor = below_floor || !meets_floor;
    }
}

// MWEB weight must count as virtual size when ranking entries for eviction and
// relay: a zero-vsize MWEB-only transaction paying only its flat MWEB fee is
// evicted before a transaction whose fee rate over (vsize + MWEB weight) is
// higher, and the rolling minimum fee its eviction raises then applies to MWEB
// weight too, so the evicted transaction cannot simply be resubmitted.
BOOST_AUTO_TEST_CASE(MempoolSizeTrimmingPricesMWEBWeight)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;

    const CTransactionRef cheap = MWEBTransferTestTx();
    const uint64_t cheap_weight = cheap->mweb_tx.GetMWEBWeight();
    const CAmount flat_fee = CFeeRate{0}.GetTotalFee(0, cheap_weight);
    pool.addUnchecked(entry.Fee(flat_fee).SigOpsCost(0).FromTx(cheap));
    BOOST_REQUIRE_EQUAL(pool.mapTx.find(cheap->GetHash())->GetTxSize(), 0U);

    // Pays 10x the default minimum relay fee rate.
    const CTransactionRef high_fee = CanonicalTestTx(1 * COIN);
    pool.addUnchecked(entry.Fee(CFeeRate{10000}.GetFee(GetVirtualTransactionSize(*high_fee))).SigOpsCost(4).FromTx(high_fee));

    // The zero-vsize entry is the lowest scoring entry for eviction and relay.
    BOOST_CHECK(pool.mapTx.get<descendant_score>().begin()->GetTx().GetHash() == cheap->GetHash());
    BOOST_CHECK(CompareTxMemPoolEntryByScore()(*pool.mapTx.find(high_fee->GetHash()), *pool.mapTx.find(cheap->GetHash())));
    BOOST_CHECK(pool.CompareDepthAndScore(high_fee->GetHash(), cheap->GetHash()));

    pool.TrimToSize(pool.DynamicMemoryUsage() - 1);
    BOOST_CHECK(!pool.exists(cheap->GetHash()));
    BOOST_CHECK(pool.exists(high_fee->GetHash()));

    // Its eviction raises the rolling minimum, and that minimum is now owed on
    // MWEB weight: the evicted transaction's flat fee no longer gets it in.
    const CFeeRate min_fee = pool.GetMinFee(1);
    BOOST_CHECK(min_fee > CFeeRate{DEFAULT_MIN_RELAY_TX_FEE});
    BOOST_CHECK_GT(GetMWEBAdmissionFee(min_fee, cheap_weight), flat_fee);
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate{DEFAULT_MIN_RELAY_TX_FEE}, cheap_weight), flat_fee);
}

// Extreme negative prioritisation stays below ordinary candidates even after
// subtracting MWEB charges.
BOOST_AUTO_TEST_CASE(MempoolAncestorScoreExtremeNegativePriority)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;
    const CompareTxMemPoolEntryByAncestorFee compare;

    const CTransactionRef canonical = CanonicalTestTx(1 * COIN);
    CMutableTransaction hybrid_mtx;
    hybrid_mtx.vout.resize(1);
    hybrid_mtx.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    hybrid_mtx.vout[0].nValue = 3 * COIN;
    hybrid_mtx.mweb_tx = MWEB::Tx{test::TxBuilder().AddPeginKernel(10 * COIN).AddOutput(10 * COIN).Build().GetTransaction()};
    const CTransactionRef hybrid = MakeTransactionRef(hybrid_mtx);
    const CTransactionRef pure = MWEBTransferTestTx();

    pool.addUnchecked(entry.Fee(0).FromTx(canonical));
    pool.addUnchecked(entry.Fee(0).FromTx(hybrid));
    pool.addUnchecked(entry.Fee(0).SigOpsCost(0).FromTx(pure));
    pool.PrioritiseTransaction(hybrid->GetHash(), std::numeric_limits<CAmount>::min());
    pool.PrioritiseTransaction(pure->GetHash(), std::numeric_limits<CAmount>::min());

    const auto canonical_it = pool.mapTx.find(canonical->GetHash());
    const auto hybrid_it = pool.mapTx.find(hybrid->GetHash());
    const auto pure_it = pool.mapTx.find(pure->GetHash());
    BOOST_CHECK(compare(*canonical_it, *hybrid_it));
    BOOST_CHECK(compare(*hybrid_it, *pure_it));
    BOOST_CHECK(compare(*canonical_it, *pure_it));
    BOOST_CHECK(pool.mapTx.get<ancestor_score>().begin()->GetTx().GetHash() == canonical->GetHash());
}


BOOST_AUTO_TEST_CASE(MempoolSizeLimitTest)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;

    CMutableTransaction tx1 = CMutableTransaction();
    tx1.vin.resize(1);
    tx1.vin[0].scriptSig = CScript() << OP_1;
    tx1.vout.resize(1);
    tx1.vout[0].scriptPubKey = CScript() << OP_1 << OP_EQUAL;
    tx1.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tx1));

    CMutableTransaction tx2 = CMutableTransaction();
    tx2.vin.resize(1);
    tx2.vin[0].scriptSig = CScript() << OP_2;
    tx2.vout.resize(1);
    tx2.vout[0].scriptPubKey = CScript() << OP_2 << OP_EQUAL;
    tx2.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(entry.Fee(5000LL).FromTx(tx2));

    pool.TrimToSize(pool.DynamicMemoryUsage()); // should do nothing
    BOOST_CHECK(pool.exists(tx1.GetHash()));
    BOOST_CHECK(pool.exists(tx2.GetHash()));

    pool.TrimToSize(pool.DynamicMemoryUsage() * 3 / 4); // should remove the lower-feerate transaction
    BOOST_CHECK(pool.exists(tx1.GetHash()));
    BOOST_CHECK(!pool.exists(tx2.GetHash()));

    pool.addUnchecked(entry.FromTx(tx2));
    CMutableTransaction tx3 = CMutableTransaction();
    tx3.vin.resize(1);
    tx3.vin[0].prevout = COutPoint(tx2.GetHash(), 0);
    tx3.vin[0].scriptSig = CScript() << OP_2;
    tx3.vout.resize(1);
    tx3.vout[0].scriptPubKey = CScript() << OP_3 << OP_EQUAL;
    tx3.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(entry.Fee(20000LL).FromTx(tx3));

    pool.TrimToSize(pool.DynamicMemoryUsage() * 3 / 4); // tx3 should pay for tx2 (CPFP)
    BOOST_CHECK(!pool.exists(tx1.GetHash()));
    BOOST_CHECK(pool.exists(tx2.GetHash()));
    BOOST_CHECK(pool.exists(tx3.GetHash()));

    pool.TrimToSize(GetVirtualTransactionSize(CTransaction(tx1))); // mempool is limited to tx1's size in memory usage, so nothing fits
    BOOST_CHECK(!pool.exists(tx1.GetHash()));
    BOOST_CHECK(!pool.exists(tx2.GetHash()));
    BOOST_CHECK(!pool.exists(tx3.GetHash()));

    CFeeRate maxFeeRateRemoved(25000, GetVirtualTransactionSize(CTransaction(tx3)) + GetVirtualTransactionSize(CTransaction(tx2)), 0);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(), maxFeeRateRemoved.GetFeePerK() + 1000);

    CMutableTransaction tx4 = CMutableTransaction();
    tx4.vin.resize(2);
    tx4.vin[0].prevout.SetNull();
    tx4.vin[0].scriptSig = CScript() << OP_4;
    tx4.vin[1].prevout.SetNull();
    tx4.vin[1].scriptSig = CScript() << OP_4;
    tx4.vout.resize(2);
    tx4.vout[0].scriptPubKey = CScript() << OP_4 << OP_EQUAL;
    tx4.vout[0].nValue = 10 * COIN;
    tx4.vout[1].scriptPubKey = CScript() << OP_4 << OP_EQUAL;
    tx4.vout[1].nValue = 10 * COIN;

    CMutableTransaction tx5 = CMutableTransaction();
    tx5.vin.resize(2);
    tx5.vin[0].prevout = COutPoint(tx4.GetHash(), 0);
    tx5.vin[0].scriptSig = CScript() << OP_4;
    tx5.vin[1].prevout.SetNull();
    tx5.vin[1].scriptSig = CScript() << OP_5;
    tx5.vout.resize(2);
    tx5.vout[0].scriptPubKey = CScript() << OP_5 << OP_EQUAL;
    tx5.vout[0].nValue = 10 * COIN;
    tx5.vout[1].scriptPubKey = CScript() << OP_5 << OP_EQUAL;
    tx5.vout[1].nValue = 10 * COIN;

    CMutableTransaction tx6 = CMutableTransaction();
    tx6.vin.resize(2);
    tx6.vin[0].prevout = COutPoint(tx4.GetHash(), 1);
    tx6.vin[0].scriptSig = CScript() << OP_4;
    tx6.vin[1].prevout.SetNull();
    tx6.vin[1].scriptSig = CScript() << OP_6;
    tx6.vout.resize(2);
    tx6.vout[0].scriptPubKey = CScript() << OP_6 << OP_EQUAL;
    tx6.vout[0].nValue = 10 * COIN;
    tx6.vout[1].scriptPubKey = CScript() << OP_6 << OP_EQUAL;
    tx6.vout[1].nValue = 10 * COIN;

    CMutableTransaction tx7 = CMutableTransaction();
    tx7.vin.resize(2);
    tx7.vin[0].prevout = COutPoint(tx5.GetHash(), 0);
    tx7.vin[0].scriptSig = CScript() << OP_5;
    tx7.vin[1].prevout = COutPoint(tx6.GetHash(), 0);
    tx7.vin[1].scriptSig = CScript() << OP_6;
    tx7.vout.resize(2);
    tx7.vout[0].scriptPubKey = CScript() << OP_7 << OP_EQUAL;
    tx7.vout[0].nValue = 10 * COIN;
    tx7.vout[1].scriptPubKey = CScript() << OP_7 << OP_EQUAL;
    tx7.vout[1].nValue = 10 * COIN;

    pool.addUnchecked(entry.Fee(7000LL).FromTx(tx4));
    pool.addUnchecked(entry.Fee(1000LL).FromTx(tx5));
    pool.addUnchecked(entry.Fee(1100LL).FromTx(tx6));
    pool.addUnchecked(entry.Fee(9000LL).FromTx(tx7));

    // we only require this to remove, at max, 2 txn, because it's not clear what we're really optimizing for aside from that
    pool.TrimToSize(pool.DynamicMemoryUsage() - 1);
    BOOST_CHECK(pool.exists(tx4.GetHash()));
    BOOST_CHECK(pool.exists(tx6.GetHash()));
    BOOST_CHECK(!pool.exists(tx7.GetHash()));

    if (!pool.exists(tx5.GetHash()))
        pool.addUnchecked(entry.Fee(1000LL).FromTx(tx5));
    pool.addUnchecked(entry.Fee(9000LL).FromTx(tx7));

    pool.TrimToSize(pool.DynamicMemoryUsage() / 2); // should maximize mempool size by only removing 5/7
    BOOST_CHECK(pool.exists(tx4.GetHash()));
    BOOST_CHECK(!pool.exists(tx5.GetHash()));
    BOOST_CHECK(pool.exists(tx6.GetHash()));
    BOOST_CHECK(!pool.exists(tx7.GetHash()));

    pool.addUnchecked(entry.Fee(1000LL).FromTx(tx5));
    pool.addUnchecked(entry.Fee(9000LL).FromTx(tx7));

    CBlock block;
    SetMockTime(42);
    SetMockTime(42 + CTxMemPool::ROLLING_FEE_HALFLIFE);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(), maxFeeRateRemoved.GetFeePerK() + 1000);
    // ... we should keep the same min fee until we get a block
    pool.removeForBlock(block, 1, nullptr);
    SetMockTime(42 + 2*CTxMemPool::ROLLING_FEE_HALFLIFE);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(), llround((maxFeeRateRemoved.GetFeePerK() + 1000)/2.0));
    // ... then feerate should drop 1/2 each halflife

    SetMockTime(42 + 2*CTxMemPool::ROLLING_FEE_HALFLIFE + CTxMemPool::ROLLING_FEE_HALFLIFE/2);
    BOOST_CHECK_EQUAL(pool.GetMinFee(pool.DynamicMemoryUsage() * 5 / 2).GetFeePerK(), llround((maxFeeRateRemoved.GetFeePerK() + 1000)/4.0));
    // ... with a 1/2 halflife when mempool is < 1/2 its target size

    SetMockTime(42 + 2*CTxMemPool::ROLLING_FEE_HALFLIFE + CTxMemPool::ROLLING_FEE_HALFLIFE/2 + CTxMemPool::ROLLING_FEE_HALFLIFE/4);
    BOOST_CHECK_EQUAL(pool.GetMinFee(pool.DynamicMemoryUsage() * 9 / 2).GetFeePerK(), llround((maxFeeRateRemoved.GetFeePerK() + 1000)/8.0));
    // ... with a 1/4 halflife when mempool is < 1/4 its target size

    SetMockTime(42 + 7*CTxMemPool::ROLLING_FEE_HALFLIFE + CTxMemPool::ROLLING_FEE_HALFLIFE/2 + CTxMemPool::ROLLING_FEE_HALFLIFE/4);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(), 1000);
    // ... but feerate should never drop below 1000

    SetMockTime(42 + 8*CTxMemPool::ROLLING_FEE_HALFLIFE + CTxMemPool::ROLLING_FEE_HALFLIFE/2 + CTxMemPool::ROLLING_FEE_HALFLIFE/4);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(), 0);
    // ... unless it has gone all the way to 0 (after getting past 1000/2)

    SetMockTime(0);
}

inline CTransactionRef make_tx(std::vector<CAmount>&& output_values, std::vector<CTransactionRef>&& inputs=std::vector<CTransactionRef>(), std::vector<uint32_t>&& input_indices=std::vector<uint32_t>())
{
    CMutableTransaction tx = CMutableTransaction();
    tx.vin.resize(inputs.size());
    tx.vout.resize(output_values.size());
    for (size_t i = 0; i < inputs.size(); ++i) {
        tx.vin[i].prevout.hash = inputs[i]->GetHash();
        tx.vin[i].prevout.n = input_indices.size() > i ? input_indices[i] : 0;
    }
    for (size_t i = 0; i < output_values.size(); ++i) {
        tx.vout[i].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        tx.vout[i].nValue = output_values[i];
    }
    return MakeTransactionRef(tx);
}


BOOST_AUTO_TEST_CASE(MempoolAncestryTests)
{
    size_t ancestors, descendants;

    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    TestMemPoolEntryHelper entry;

    /* Base transaction */
    //
    // [tx1]
    //
    CTransactionRef tx1 = make_tx(/* output_values */ {10 * COIN});
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tx1));

    // Ancestors / descendants should be 1 / 1 (itself / itself)
    pool.GetTransactionAncestry(tx1->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 1ULL);
    BOOST_CHECK_EQUAL(descendants, 1ULL);

    /* Child transaction */
    //
    // [tx1].0 <- [tx2]
    //
    CTransactionRef tx2 = make_tx(/* output_values */ {495 * CENT, 5 * COIN}, /* inputs */ {tx1});
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tx2));

    // Ancestors / descendants should be:
    // transaction  ancestors   descendants
    // ============ =========== ===========
    // tx1          1 (tx1)     2 (tx1,2)
    // tx2          2 (tx1,2)   2 (tx1,2)
    pool.GetTransactionAncestry(tx1->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 1ULL);
    BOOST_CHECK_EQUAL(descendants, 2ULL);
    pool.GetTransactionAncestry(tx2->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 2ULL);
    BOOST_CHECK_EQUAL(descendants, 2ULL);

    /* Grand-child 1 */
    //
    // [tx1].0 <- [tx2].0 <- [tx3]
    //
    CTransactionRef tx3 = make_tx(/* output_values */ {290 * CENT, 200 * CENT}, /* inputs */ {tx2});
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tx3));

    // Ancestors / descendants should be:
    // transaction  ancestors   descendants
    // ============ =========== ===========
    // tx1          1 (tx1)     3 (tx1,2,3)
    // tx2          2 (tx1,2)   3 (tx1,2,3)
    // tx3          3 (tx1,2,3) 3 (tx1,2,3)
    pool.GetTransactionAncestry(tx1->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 1ULL);
    BOOST_CHECK_EQUAL(descendants, 3ULL);
    pool.GetTransactionAncestry(tx2->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 2ULL);
    BOOST_CHECK_EQUAL(descendants, 3ULL);
    pool.GetTransactionAncestry(tx3->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 3ULL);
    BOOST_CHECK_EQUAL(descendants, 3ULL);

    /* Grand-child 2 */
    //
    // [tx1].0 <- [tx2].0 <- [tx3]
    //              |
    //              \---1 <- [tx4]
    //
    CTransactionRef tx4 = make_tx(/* output_values */ {290 * CENT, 250 * CENT}, /* inputs */ {tx2}, /* input_indices */ {1});
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tx4));

    // Ancestors / descendants should be:
    // transaction  ancestors   descendants
    // ============ =========== ===========
    // tx1          1 (tx1)     4 (tx1,2,3,4)
    // tx2          2 (tx1,2)   4 (tx1,2,3,4)
    // tx3          3 (tx1,2,3) 4 (tx1,2,3,4)
    // tx4          3 (tx1,2,4) 4 (tx1,2,3,4)
    pool.GetTransactionAncestry(tx1->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 1ULL);
    BOOST_CHECK_EQUAL(descendants, 4ULL);
    pool.GetTransactionAncestry(tx2->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 2ULL);
    BOOST_CHECK_EQUAL(descendants, 4ULL);
    pool.GetTransactionAncestry(tx3->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 3ULL);
    BOOST_CHECK_EQUAL(descendants, 4ULL);
    pool.GetTransactionAncestry(tx4->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 3ULL);
    BOOST_CHECK_EQUAL(descendants, 4ULL);

    /* Make an alternate branch that is longer and connect it to tx3 */
    //
    // [ty1].0 <- [ty2].0 <- [ty3].0 <- [ty4].0 <- [ty5].0
    //                                              |
    // [tx1].0 <- [tx2].0 <- [tx3].0 <- [ty6] --->--/
    //              |
    //              \---1 <- [tx4]
    //
    CTransactionRef ty1, ty2, ty3, ty4, ty5;
    CTransactionRef* ty[5] = {&ty1, &ty2, &ty3, &ty4, &ty5};
    CAmount v = 5 * COIN;
    for (uint64_t i = 0; i < 5; i++) {
        CTransactionRef& tyi = *ty[i];
        tyi = make_tx(/* output_values */ {v}, /* inputs */ i > 0 ? std::vector<CTransactionRef>{*ty[i - 1]} : std::vector<CTransactionRef>{});
        v -= 50 * CENT;
        pool.addUnchecked(entry.Fee(10000LL).FromTx(tyi));
        pool.GetTransactionAncestry(tyi->GetHash(), ancestors, descendants);
        BOOST_CHECK_EQUAL(ancestors, i+1);
        BOOST_CHECK_EQUAL(descendants, i+1);
    }
    CTransactionRef ty6 = make_tx(/* output_values */ {5 * COIN}, /* inputs */ {tx3, ty5});
    pool.addUnchecked(entry.Fee(10000LL).FromTx(ty6));

    // Ancestors / descendants should be:
    // transaction  ancestors           descendants
    // ============ =================== ===========
    // tx1          1 (tx1)             5 (tx1,2,3,4, ty6)
    // tx2          2 (tx1,2)           5 (tx1,2,3,4, ty6)
    // tx3          3 (tx1,2,3)         5 (tx1,2,3,4, ty6)
    // tx4          3 (tx1,2,4)         5 (tx1,2,3,4, ty6)
    // ty1          1 (ty1)             6 (ty1,2,3,4,5,6)
    // ty2          2 (ty1,2)           6 (ty1,2,3,4,5,6)
    // ty3          3 (ty1,2,3)         6 (ty1,2,3,4,5,6)
    // ty4          4 (y1234)           6 (ty1,2,3,4,5,6)
    // ty5          5 (y12345)          6 (ty1,2,3,4,5,6)
    // ty6          9 (tx123, ty123456) 6 (ty1,2,3,4,5,6)
    pool.GetTransactionAncestry(tx1->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 1ULL);
    BOOST_CHECK_EQUAL(descendants, 5ULL);
    pool.GetTransactionAncestry(tx2->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 2ULL);
    BOOST_CHECK_EQUAL(descendants, 5ULL);
    pool.GetTransactionAncestry(tx3->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 3ULL);
    BOOST_CHECK_EQUAL(descendants, 5ULL);
    pool.GetTransactionAncestry(tx4->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 3ULL);
    BOOST_CHECK_EQUAL(descendants, 5ULL);
    pool.GetTransactionAncestry(ty1->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 1ULL);
    BOOST_CHECK_EQUAL(descendants, 6ULL);
    pool.GetTransactionAncestry(ty2->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 2ULL);
    BOOST_CHECK_EQUAL(descendants, 6ULL);
    pool.GetTransactionAncestry(ty3->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 3ULL);
    BOOST_CHECK_EQUAL(descendants, 6ULL);
    pool.GetTransactionAncestry(ty4->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 4ULL);
    BOOST_CHECK_EQUAL(descendants, 6ULL);
    pool.GetTransactionAncestry(ty5->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 5ULL);
    BOOST_CHECK_EQUAL(descendants, 6ULL);
    pool.GetTransactionAncestry(ty6->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 9ULL);
    BOOST_CHECK_EQUAL(descendants, 6ULL);

    /* Ancestors represented more than once ("diamond") */
    //
    // [ta].0 <- [tb].0 -----<------- [td].0
    //            |                    |
    //            \---1 <- [tc].0 --<--/
    //
    CTransactionRef ta, tb, tc, td;
    ta = make_tx(/* output_values */ {10 * COIN});
    tb = make_tx(/* output_values */ {5 * COIN, 3 * COIN}, /* inputs */  {ta});
    tc = make_tx(/* output_values */ {2 * COIN}, /* inputs */ {tb}, /* input_indices */ {1});
    td = make_tx(/* output_values */ {6 * COIN}, /* inputs */ {tb, tc}, /* input_indices */ {0, 0});
    pool.clear();
    pool.addUnchecked(entry.Fee(10000LL).FromTx(ta));
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tb));
    pool.addUnchecked(entry.Fee(10000LL).FromTx(tc));
    pool.addUnchecked(entry.Fee(10000LL).FromTx(td));

    // Ancestors / descendants should be:
    // transaction  ancestors           descendants
    // ============ =================== ===========
    // ta           1 (ta               4 (ta,tb,tc,td)
    // tb           2 (ta,tb)           4 (ta,tb,tc,td)
    // tc           3 (ta,tb,tc)        4 (ta,tb,tc,td)
    // td           4 (ta,tb,tc,td)     4 (ta,tb,tc,td)
    pool.GetTransactionAncestry(ta->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 1ULL);
    BOOST_CHECK_EQUAL(descendants, 4ULL);
    pool.GetTransactionAncestry(tb->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 2ULL);
    BOOST_CHECK_EQUAL(descendants, 4ULL);
    pool.GetTransactionAncestry(tc->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 3ULL);
    BOOST_CHECK_EQUAL(descendants, 4ULL);
    pool.GetTransactionAncestry(td->GetHash(), ancestors, descendants);
    BOOST_CHECK_EQUAL(ancestors, 4ULL);
    BOOST_CHECK_EQUAL(descendants, 4ULL);
}

BOOST_AUTO_TEST_SUITE_END()
