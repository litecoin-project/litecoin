// Copyright (c) 2016-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <policy/feerate.h>
#include <policy/policy.h>

#include <limits>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(amount_tests)

BOOST_AUTO_TEST_CASE(MoneyRangeTest)
{
    BOOST_CHECK_EQUAL(MoneyRange(CAmount(-1)), false);
    BOOST_CHECK_EQUAL(MoneyRange(CAmount(0)), true);
    BOOST_CHECK_EQUAL(MoneyRange(CAmount(1)), true);
    BOOST_CHECK_EQUAL(MoneyRange(MAX_MONEY), true);
    BOOST_CHECK_EQUAL(MoneyRange(MAX_MONEY + CAmount(1)), false);
}

BOOST_AUTO_TEST_CASE(GetFeeTest)
{
    CFeeRate feeRate, altFeeRate;

    feeRate = CFeeRate(0);
    // Must always return 0
    BOOST_CHECK_EQUAL(feeRate.GetFee(0, 0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e5, 0), CAmount(0));

    feeRate = CFeeRate(1000);
    // Must always just return the arg
    BOOST_CHECK_EQUAL(feeRate.GetFee(0, 0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1, 0), CAmount(1));
    BOOST_CHECK_EQUAL(feeRate.GetFee(121, 0), CAmount(121));
    BOOST_CHECK_EQUAL(feeRate.GetFee(999, 0), CAmount(999));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e3, 0), CAmount(1e3));
    BOOST_CHECK_EQUAL(feeRate.GetFee(9e3, 0), CAmount(9e3));

    feeRate = CFeeRate(-1000);
    // Must always just return -1 * arg
    BOOST_CHECK_EQUAL(feeRate.GetFee(0, 0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1, 0), CAmount(-1));
    BOOST_CHECK_EQUAL(feeRate.GetFee(121, 0), CAmount(-121));
    BOOST_CHECK_EQUAL(feeRate.GetFee(999, 0), CAmount(-999));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e3, 0), CAmount(-1e3));
    BOOST_CHECK_EQUAL(feeRate.GetFee(9e3, 0), CAmount(-9e3));

    feeRate = CFeeRate(123);
    // Rounds up the result, if not integer
    BOOST_CHECK_EQUAL(feeRate.GetFee(0, 0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(8, 0), CAmount(1)); // Special case: returns 1 instead of 0
    BOOST_CHECK_EQUAL(feeRate.GetFee(9, 0), CAmount(2));
    BOOST_CHECK_EQUAL(feeRate.GetFee(121, 0), CAmount(15));
    BOOST_CHECK_EQUAL(feeRate.GetFee(122, 0), CAmount(16));
    BOOST_CHECK_EQUAL(feeRate.GetFee(999, 0), CAmount(123));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e3, 0), CAmount(123));
    BOOST_CHECK_EQUAL(feeRate.GetFee(9e3, 0), CAmount(1107));

    feeRate = CFeeRate(-123);
    // Truncates the result, if not integer
    BOOST_CHECK_EQUAL(feeRate.GetFee(0, 0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(8, 0), CAmount(-1)); // Special case: returns -1 instead of 0
    BOOST_CHECK_EQUAL(feeRate.GetFee(9, 0), CAmount(-1));

    // check alternate constructor
    feeRate = CFeeRate(1000);
    altFeeRate = CFeeRate(feeRate);
    BOOST_CHECK_EQUAL(feeRate.GetFee(100, 0), altFeeRate.GetFee(100, 0));

    // Check full constructor
    BOOST_CHECK(CFeeRate(CAmount(-1), 0, 0) == CFeeRate(0));
    BOOST_CHECK(CFeeRate(CAmount(0), 0, 0) == CFeeRate(0));
    BOOST_CHECK(CFeeRate(CAmount(1), 0, 0) == CFeeRate(0));
    // default value
    BOOST_CHECK(CFeeRate(CAmount(-1), 1000, 0) == CFeeRate(-1));
    BOOST_CHECK(CFeeRate(CAmount(0), 1000, 0) == CFeeRate(0));
    BOOST_CHECK(CFeeRate(CAmount(1), 1000, 0) == CFeeRate(1));
    // lost precision (can only resolve satoshis per kB)
    BOOST_CHECK(CFeeRate(CAmount(1), 1001, 0) == CFeeRate(0));
    BOOST_CHECK(CFeeRate(CAmount(2), 1001, 0) == CFeeRate(1));
    // some more integer checks
    BOOST_CHECK(CFeeRate(CAmount(26), 789, 0) == CFeeRate(32));
    BOOST_CHECK(CFeeRate(CAmount(27), 789, 0) == CFeeRate(34));
    // Maximum size in bytes, should not crash
    CFeeRate(MAX_MONEY, std::numeric_limits<uint32_t>::max(), std::numeric_limits<uint32_t>::max()).GetFeePerK();
}

// GetFee charges MWEB weight the flat BASE_MWEB_FEE at any rate, while
// GetMWEBAdmissionFee raises that charge to the given minimum fee rate over the
// weight's virtual-byte equivalent, so a rising mempool minimum fee applies to
// zero-vsize MWEB-only transactions too. The constructor rates fees over vsize
// plus the virtual-byte equivalent so evicted MWEB-only packages can raise the
// rolling minimum fee.
BOOST_AUTO_TEST_CASE(MWEBWeightFeeTest)
{
    // One MWEB weight unit equals MWEB_WEIGHT_TO_VBYTES vbytes, calibrated so the
    // scaled charge equals the flat fee exactly at DEFAULT_MIN_RELAY_TX_FEE.
    BOOST_CHECK_EQUAL(MWEB_WEIGHT_TO_VBYTES, BASE_MWEB_FEE * 1000 / DEFAULT_MIN_RELAY_TX_FEE);

    // GetFee charges the flat fee regardless of the rate.
    BOOST_CHECK_EQUAL(CFeeRate(1000).GetFee(0, 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(CFeeRate(1000).GetFee(500, 20), CAmount(500 + 20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(CFeeRate(3000).GetFee(0, 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(CFeeRate(0).GetFee(0, 20), CAmount(20 * BASE_MWEB_FEE));

    // The admission fee equals the flat fee at and below the default minimum
    // relay fee rate, and scales with the rate above it.
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(DEFAULT_MIN_RELAY_TX_FEE), 1), CAmount(BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(DEFAULT_MIN_RELAY_TX_FEE), 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(500), 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(0), 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(-1000), 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(3000), 1), CAmount(300));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(3000), 20), CAmount(6000));

    // The constructor rates fees over vsize plus the MWEB virtual-byte
    // equivalent, and round-trips with GetMWEBAdmissionFee above the floor.
    BOOST_CHECK(CFeeRate(CAmount(2000), 0, 20) == CFeeRate(1000));
    BOOST_CHECK(CFeeRate(CAmount(12000), 0, 20) == CFeeRate(6000));
    BOOST_CHECK(CFeeRate(CAmount(3000), 1000, 20) == CFeeRate(1000));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(CAmount(12000), 0, 20), 20), CAmount(12000));
}

// The block assembler takes off the flat MWEB fee before it ranks transactions by
// their fee rate. So this gives back the fee rate that a wallet used to set the fee.
BOOST_AUTO_TEST_CASE(MiningFeeRateTest)
{
    for (const CAmount fee_rate : {1000, 10000, 50000}) {
        BOOST_CHECK(GetMiningFeeRate(CFeeRate(fee_rate).GetFee(163, 21), 163, 21) == CFeeRate(fee_rate));
        BOOST_CHECK(GetMiningFeeRate(CFeeRate(fee_rate).GetFee(110), 110, 0) == CFeeRate(fee_rate));
    }

    // Transactions that don't cover the flat MWEB fee are last.
    BOOST_CHECK(GetMiningFeeRate(2000, 163, 21) < CFeeRate(0));

    // MWEB-only transactions have no vsize, so their weight counts.
    BOOST_CHECK(GetMiningFeeRate(2000, 0, 20) == CFeeRate(1000));
    BOOST_CHECK(GetMiningFeeRate(4000, 0, 20) == CFeeRate(2000));
}

BOOST_AUTO_TEST_CASE(BinaryOperatorTest)
{
    CFeeRate a, b;
    a = CFeeRate(1);
    b = CFeeRate(2);
    BOOST_CHECK(a < b);
    BOOST_CHECK(b > a);
    BOOST_CHECK(a == a);
    BOOST_CHECK(a <= b);
    BOOST_CHECK(a <= a);
    BOOST_CHECK(b >= a);
    BOOST_CHECK(b >= b);
    // a should be 0.00000002 LTC/kvB now
    a += a;
    BOOST_CHECK(a == b);
}

BOOST_AUTO_TEST_CASE(ToStringTest)
{
    CFeeRate feeRate;
    feeRate = CFeeRate(1);
    BOOST_CHECK_EQUAL(feeRate.ToString(), "0.00000001 LTC/kvB");
    BOOST_CHECK_EQUAL(feeRate.ToString(FeeEstimateMode::BTC_KVB), "0.00000001 LTC/kvB");
    BOOST_CHECK_EQUAL(feeRate.ToString(FeeEstimateMode::SAT_VB), "0.001 sat/vB");
}

BOOST_AUTO_TEST_SUITE_END()
