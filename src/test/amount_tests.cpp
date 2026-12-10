// Copyright (c) 2016-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <amount.h>
#include <policy/feerate.h>
#include <validation.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>

BOOST_FIXTURE_TEST_SUITE(amount_tests, BasicTestingSetup)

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
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e5), CAmount(0));

    feeRate = CFeeRate(1000);
    // Must always just return the arg
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1), CAmount(1));
    BOOST_CHECK_EQUAL(feeRate.GetFee(121), CAmount(121));
    BOOST_CHECK_EQUAL(feeRate.GetFee(999), CAmount(999));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e3), CAmount(1e3));
    BOOST_CHECK_EQUAL(feeRate.GetFee(9e3), CAmount(9e3));

    feeRate = CFeeRate(-1000);
    // Must always just return -1 * arg
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1), CAmount(-1));
    BOOST_CHECK_EQUAL(feeRate.GetFee(121), CAmount(-121));
    BOOST_CHECK_EQUAL(feeRate.GetFee(999), CAmount(-999));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e3), CAmount(-1e3));
    BOOST_CHECK_EQUAL(feeRate.GetFee(9e3), CAmount(-9e3));

    feeRate = CFeeRate(123);
    // Truncates the result, if not integer
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(8), CAmount(1)); // Special case: returns 1 instead of 0
    BOOST_CHECK_EQUAL(feeRate.GetFee(9), CAmount(1));
    BOOST_CHECK_EQUAL(feeRate.GetFee(121), CAmount(14));
    BOOST_CHECK_EQUAL(feeRate.GetFee(122), CAmount(15));
    BOOST_CHECK_EQUAL(feeRate.GetFee(999), CAmount(122));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e3), CAmount(123));
    BOOST_CHECK_EQUAL(feeRate.GetFee(9e3), CAmount(1107));

    feeRate = CFeeRate(-123);
    // Truncates the result, if not integer
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(8), CAmount(-1)); // Special case: returns -1 instead of 0
    BOOST_CHECK_EQUAL(feeRate.GetFee(9), CAmount(-1));

    // check alternate constructor
    feeRate = CFeeRate(1000);
    altFeeRate = CFeeRate(feeRate);
    BOOST_CHECK_EQUAL(feeRate.GetFee(100), altFeeRate.GetFee(100));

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
    CFeeRate(MAX_MONEY, std::numeric_limits<size_t>::max() >> 1, std::numeric_limits<size_t>::max() >> 1).GetFeePerK();

    // Maximum MWEB weight, should saturate instead of overflowing
    const uint64_t oversized_mweb_weight = uint64_t(std::numeric_limits<CAmount>::max() / 100) + 1;
    CFeeRate max_mweb_fee_rate(MAX_MONEY, 1000, oversized_mweb_weight);
    BOOST_CHECK_EQUAL(max_mweb_fee_rate.GetMWEBFee(oversized_mweb_weight), std::numeric_limits<CAmount>::max());
    BOOST_CHECK_EQUAL(CFeeRate(CAmount(1000)).GetTotalFee(1000, 2), CAmount(1200));
    BOOST_CHECK_EQUAL(CFeeRate(CAmount(1000)).GetTotalFee(1000, oversized_mweb_weight), std::numeric_limits<CAmount>::max());
}

// GetTotalFee charges MWEB weight the flat BASE_MWEB_FEE at any rate, while
// GetMWEBAdmissionFee raises that charge to the given minimum fee rate over the
// weight's virtual-byte equivalent, so a rising mempool minimum fee applies to
// zero-vsize MWEB-only transactions too. The constructor rates fees over vsize
// plus the virtual-byte equivalent so evicted MWEB-only packages can raise the
// rolling minimum fee.
BOOST_AUTO_TEST_CASE(MWEBWeightFeeTest)
{
    // One MWEB weight unit equals MWEB_WEIGHT_TO_VBYTES vbytes, calibrated so the
    // scaled charge equals the flat fee exactly at DEFAULT_MIN_RELAY_TX_FEE.
    BOOST_CHECK_EQUAL(CAmount(MWEB_WEIGHT_TO_VBYTES), BASE_MWEB_FEE * 1000 / CAmount(DEFAULT_MIN_RELAY_TX_FEE));

    // GetTotalFee charges the flat fee regardless of the rate.
    BOOST_CHECK_EQUAL(CFeeRate(1000).GetTotalFee(0, 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(CFeeRate(1000).GetTotalFee(500, 20), CAmount(500 + 20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(CFeeRate(3000).GetTotalFee(0, 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(CFeeRate(0).GetTotalFee(0, 20), CAmount(20 * BASE_MWEB_FEE));

    // The admission fee equals the flat fee at and below the default minimum
    // relay fee rate, and scales with the rate above it.
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(DEFAULT_MIN_RELAY_TX_FEE), 1), CAmount(BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(DEFAULT_MIN_RELAY_TX_FEE), 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(500), 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(0), 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(-1000), 20), CAmount(20 * BASE_MWEB_FEE));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(3000), 1), CAmount(300));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(3000), 20), CAmount(6000));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(3000), 0), CAmount(0));

    // Weights too large to scale saturate instead of overflowing.
    const uint64_t unscalable_weight = uint64_t(std::numeric_limits<uint32_t>::max() / MWEB_WEIGHT_TO_VBYTES) + 1;
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(3000), unscalable_weight), std::numeric_limits<CAmount>::max());

    // The constructor rates fees over vsize plus the MWEB virtual-byte
    // equivalent, and round-trips with GetMWEBAdmissionFee above the floor.
    BOOST_CHECK(CFeeRate(CAmount(2000), 0, 20) == CFeeRate(1000));
    BOOST_CHECK(CFeeRate(CAmount(12000), 0, 20) == CFeeRate(6000));
    BOOST_CHECK(CFeeRate(CAmount(3000), 1000, 20) == CFeeRate(1000));
    BOOST_CHECK_EQUAL(GetMWEBAdmissionFee(CFeeRate(CAmount(12000), 0, 20), 20), CAmount(12000));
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
    // a should be 0.00000002 BTC/kvB now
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
