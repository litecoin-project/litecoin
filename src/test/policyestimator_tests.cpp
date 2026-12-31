// Copyright (c) 2011-2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <mw/models/tx/MutableTx.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/time.h>

#include <test/util/setup_common.h>
#include <test_framework/TxBuilder.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(policyestimator_tests, ChainTestingSetup)

BOOST_AUTO_TEST_CASE(BlockPolicyEstimates)
{
    CBlockPolicyEstimator& feeEst = *Assert(m_node.fee_estimator);
    CTxMemPool& mpool = *Assert(m_node.mempool);
    LOCK2(cs_main, mpool.cs);
    TestMemPoolEntryHelper entry;
    CAmount basefee(2000);
    CAmount deltaFee(100);
    std::vector<CAmount> feeV;

    // Populate vectors of increasing fees
    for (int j = 0; j < 10; j++) {
        feeV.push_back(basefee * (j+1));
    }

    // Store the hashes of transactions that have been
    // added to the mempool by their associate fee
    // txHashes[j] is populated with transactions either of
    // fee = basefee * (j+1)
    std::vector<uint256> txHashes[10];

    // Create a transaction template
    CScript garbage;
    for (unsigned int i = 0; i < 128; i++)
        garbage.push_back('X');
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].scriptSig = garbage;
    tx.vout.resize(1);
    tx.vout[0].nValue=0LL;
    CFeeRate baseRate(basefee, GetVirtualTransactionSize(CTransaction(tx)), tx.mweb_tx.GetMWEBWeight());

    // Create a fake block
    CBlock block;
    int blocknum = 0;

    // Loop through 200 blocks
    // At a decay .9952 and 4 fee transactions per block
    // This makes the tx count about 2.5 per bucket, well above the 0.1 threshold
    while (blocknum < 200) {
        for (int j = 0; j < 10; j++) { // For each fee
            for (int k = 0; k < 4; k++) { // add 4 fee txs
                tx.vin[0].prevout.n = 10000*blocknum+100*j+k; // make transaction unique
                uint256 hash = tx.GetHash();
                mpool.addUnchecked(entry.Fee(feeV[j]).Time(GetTime()).Height(blocknum).FromTx(tx));
                txHashes[j].push_back(hash);
            }
        }
        //Create blocks where higher fee txs are included more often
        for (int h = 0; h <= blocknum%10; h++) {
            // 10/10 blocks add highest fee transactions
            // 9/10 blocks add 2nd highest and so on until ...
            // 1/10 blocks add lowest fee transactions
            while (txHashes[9-h].size()) {
                CTransactionRef ptx = mpool.get(txHashes[9-h].back());
                if (ptx)
                    block.vtx.push_back(ptx);
                txHashes[9-h].pop_back();
            }
        }
        mpool.removeForBlock(block, ++blocknum, nullptr);
        block.vtx.clear();
        // Check after just a few txs that combining buckets works as expected
        if (blocknum == 3) {
            // At this point we should need to combine 3 buckets to get enough data points
            // So estimateFee(1) should fail and estimateFee(2) should return somewhere around
            // 9*baserate.  estimateFee(2) %'s are 100,100,90 = average 97%
            BOOST_CHECK(feeEst.estimateFee(1) == CFeeRate(0));
            BOOST_CHECK(feeEst.estimateFee(2).GetFeePerK() < 9*baseRate.GetFeePerK() + deltaFee);
            BOOST_CHECK(feeEst.estimateFee(2).GetFeePerK() > 9*baseRate.GetFeePerK() - deltaFee);
        }
    }

    std::vector<CAmount> origFeeEst;
    // Highest feerate is 10*baseRate and gets in all blocks,
    // second highest feerate is 9*baseRate and gets in 9/10 blocks = 90%,
    // third highest feerate is 8*base rate, and gets in 8/10 blocks = 80%,
    // so estimateFee(1) would return 10*baseRate but is hardcoded to return failure
    // Second highest feerate has 100% chance of being included by 2 blocks,
    // so estimateFee(2) should return 9*baseRate etc...
    for (int i = 1; i < 10;i++) {
        origFeeEst.push_back(feeEst.estimateFee(i).GetFeePerK());
        if (i > 2) { // Fee estimates should be monotonically decreasing
            BOOST_CHECK(origFeeEst[i-1] <= origFeeEst[i-2]);
        }
        int mult = 11-i;
        if (i % 2 == 0) { //At scale 2, test logic is only correct for even targets
            BOOST_CHECK(origFeeEst[i-1] < mult*baseRate.GetFeePerK() + deltaFee);
            BOOST_CHECK(origFeeEst[i-1] > mult*baseRate.GetFeePerK() - deltaFee);
        }
    }
    // Fill out rest of the original estimates
    for (int i = 10; i <= 48; i++) {
        origFeeEst.push_back(feeEst.estimateFee(i).GetFeePerK());
    }

    // Mine 50 more blocks with no transactions happening, estimates shouldn't change
    // We haven't decayed the moving average enough so we still have enough data points in every bucket
    while (blocknum < 250)
        mpool.removeForBlock(block, ++blocknum, nullptr);

    BOOST_CHECK(feeEst.estimateFee(1) == CFeeRate(0));
    for (int i = 2; i < 10;i++) {
        BOOST_CHECK(feeEst.estimateFee(i).GetFeePerK() < origFeeEst[i-1] + deltaFee);
        BOOST_CHECK(feeEst.estimateFee(i).GetFeePerK() > origFeeEst[i-1] - deltaFee);
    }


    // Mine 15 more blocks with lots of transactions happening and not getting mined
    // Estimates should go up
    while (blocknum < 265) {
        for (int j = 0; j < 10; j++) { // For each fee multiple
            for (int k = 0; k < 4; k++) { // add 4 fee txs
                tx.vin[0].prevout.n = 10000*blocknum+100*j+k;
                uint256 hash = tx.GetHash();
                mpool.addUnchecked(entry.Fee(feeV[j]).Time(GetTime()).Height(blocknum).FromTx(tx));
                txHashes[j].push_back(hash);
            }
        }
        mpool.removeForBlock(block, ++blocknum, nullptr);
    }

    for (int i = 1; i < 10;i++) {
        BOOST_CHECK(feeEst.estimateFee(i) == CFeeRate(0) || feeEst.estimateFee(i).GetFeePerK() > origFeeEst[i-1] - deltaFee);
    }

    // Mine all those transactions
    // Estimates should still not be below original
    for (int j = 0; j < 10; j++) {
        while(txHashes[j].size()) {
            CTransactionRef ptx = mpool.get(txHashes[j].back());
            if (ptx)
                block.vtx.push_back(ptx);
            txHashes[j].pop_back();
        }
    }
    mpool.removeForBlock(block, 266, nullptr);
    block.vtx.clear();
    BOOST_CHECK(feeEst.estimateFee(1) == CFeeRate(0));
    for (int i = 2; i < 10;i++) {
        BOOST_CHECK(feeEst.estimateFee(i) == CFeeRate(0) || feeEst.estimateFee(i).GetFeePerK() > origFeeEst[i-1] - deltaFee);
    }

    // Mine 400 more blocks where everything is mined every block
    // Estimates should be below original estimates
    while (blocknum < 665) {
        for (int j = 0; j < 10; j++) { // For each fee multiple
            for (int k = 0; k < 4; k++) { // add 4 fee txs
                tx.vin[0].prevout.n = 10000*blocknum+100*j+k;
                uint256 hash = tx.GetHash();
                mpool.addUnchecked(entry.Fee(feeV[j]).Time(GetTime()).Height(blocknum).FromTx(tx));
                CTransactionRef ptx = mpool.get(hash);
                if (ptx)
                    block.vtx.push_back(ptx);

            }
        }
        mpool.removeForBlock(block, ++blocknum, nullptr);
        block.vtx.clear();
    }
    BOOST_CHECK(feeEst.estimateFee(1) == CFeeRate(0));
    for (int i = 2; i < 9; i++) { // At 9, the original estimate was already at the bottom (b/c scale = 2)
        BOOST_CHECK(feeEst.estimateFee(i).GetFeePerK() < origFeeEst[i-1] - deltaFee);
    }
}

// Estimates have to use the fee rate that the block assembler ranks transactions by. MWEB-only
// transactions have none, so they must not change the estimates.
BOOST_AUTO_TEST_CASE(MWEBTransactionEstimates)
{
    const CFeeRate fee_rate{50000};
    const auto mweb_tx = test::TxBuilder().AddInput(10 * COIN).AddOutput(9 * COIN).AddPlainKernel(COIN).Build();

    CMutableTransaction mweb_only;
    mweb_only.mweb_tx = mw::MutableTx::From(*mweb_tx.GetTransaction());
    CMutableTransaction normal;
    normal.vin.resize(1);
    normal.vout.resize(2);
    CMutableTransaction pegin{normal};
    pegin.mweb_tx = mweb_only.mweb_tx;

    const uint32_t mweb_weight = CTransaction(mweb_only).mweb_tx.GetMWEBWeight();
    BOOST_REQUIRE_GT(mweb_weight, 0U);
    BOOST_REQUIRE_EQUAL(GetVirtualTransactionSize(CTransaction(mweb_only)), 0);

    const auto estimate = [&](const std::vector<CMutableTransaction>& mined, const std::vector<CMutableTransaction>& waiting = {}) {
        CBlockPolicyEstimator estimator{m_args.GetDataDirNet() / "mweb_fee_estimates.dat", /*read_stale_estimates=*/false};
        uint32_t n{0};
        for (unsigned int height = 1; height <= 50; ++height) {
            const auto add_to_mempool = [&](CMutableTransaction tx) {
                if (!tx.vin.empty()) tx.vin.front().prevout.n = n++; // Make the transaction unique
                const CTransactionRef ref = MakeTransactionRef(tx);
                const CAmount fee = fee_rate.GetFee(GetVirtualTransactionSize(*ref), ref->mweb_tx.GetMWEBWeight());
                const CTxMemPoolEntry entry = TestMemPoolEntryHelper().Fee(fee).Height(height - 1).SigOpsCost(0).FromTx(ref);
                estimator.processTransaction(entry, /*validFeeEstimate=*/true);
                return entry;
            };
            std::vector<CTxMemPoolEntry> entries;
            for (const CMutableTransaction& tx : mined) entries.push_back(add_to_mempool(tx));
            for (const CMutableTransaction& tx : waiting) add_to_mempool(tx);
            std::vector<const CTxMemPoolEntry*> block;
            for (const CTxMemPoolEntry& entry : entries) block.push_back(&entry);
            estimator.processBlock(height, block);
        }
        return estimator.estimateSmartFee(/*confTarget=*/6, /*feeCalc=*/nullptr, /*conservative=*/false);
    };

    BOOST_CHECK_EQUAL(estimate({normal, normal, normal}).ToString(), fee_rate.ToString());
    BOOST_CHECK_EQUAL(estimate({pegin, pegin, pegin}).ToString(), fee_rate.ToString());
    BOOST_CHECK_EQUAL(estimate({pegin, normal, normal, normal}).ToString(), fee_rate.ToString());
    BOOST_CHECK_EQUAL(estimate({mweb_only, normal, normal, normal}).ToString(), fee_rate.ToString());
    BOOST_CHECK(estimate({mweb_only}) == CFeeRate(0));

    // If peg-ins with the same fee rate keep waiting, it isn't high enough.
    BOOST_CHECK(estimate({normal, normal, normal}, /*waiting=*/{pegin, pegin, pegin}) == CFeeRate(0));
}

BOOST_AUTO_TEST_SUITE_END()
