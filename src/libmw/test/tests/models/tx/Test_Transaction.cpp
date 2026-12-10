// Copyright (c) 2021 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_memusage.h>
#include <mw/consensus/KernelSumValidator.h>
#include <primitives/transaction.h>

#include <test_framework/Deserializer.h>
#include <test_framework/TestMWEB.h>
#include <test_framework/TxBuilder.h>

BOOST_FIXTURE_TEST_SUITE(TestTransaction, MWEBTestingSetup)

BOOST_AUTO_TEST_CASE(TxTransaction)
{
    const CAmount pegInAmount = 123;
    const CAmount fee = 5;

    mw::Transaction::CPtr tx = test::TxBuilder()
        .AddInput(20).AddInput(30)
        .AddOutput(45).AddOutput(pegInAmount)
        .AddPlainKernel(fee).AddPeginKernel(pegInAmount)
        .Build().GetTransaction();

    KernelSumValidator::ValidateForTx(*tx);

    //
    // Serialization
    //
    {
        std::vector<uint8_t> serialized = tx->Serialized();

        Deserializer deserializer(serialized);
        BOOST_REQUIRE(deserializer.Read<BlindingFactor>() == tx->GetKernelOffset());
        BOOST_REQUIRE(deserializer.Read<BlindingFactor>() == tx->GetStealthOffset());
        BOOST_REQUIRE(deserializer.Read<TxBody>() == tx->GetBody());

        Deserializer deserializer2(serialized);
        BOOST_REQUIRE(*tx == deserializer2.Read<mw::Transaction>());
    }

    //
    // Getters
    //
    {
        const auto total_fee = tx->GetTotalFee();
        BOOST_REQUIRE(total_fee.has_value());
        BOOST_REQUIRE(*total_fee == fee);
    }
}

// Memory accounting must cover the MWEB payload: -maxmempool eviction and the
// compact-block extra-transaction guard both rely on RecursiveDynamicUsage, and
// an MWEB-only transaction measuring zero bytes would be exempt from both.
BOOST_AUTO_TEST_CASE(DynamicUsageCountsMWEBData)
{
    mw::Transaction::CPtr mweb_tx = test::TxBuilder()
        .AddInput(20).AddInput(30)
        .AddOutput(45)
        .AddPlainKernel(5)
        .Build().GetTransaction();

    CMutableTransaction mtx;
    mtx.mweb_tx = MWEB::Tx(mweb_tx);
    const CTransaction with_mweb(mtx);
    BOOST_REQUIRE(with_mweb.HasMWEBTx());
    const size_t usage = RecursiveDynamicUsage(with_mweb);

    mtx.mweb_tx = MWEB::Tx();
    const size_t stripped_usage = RecursiveDynamicUsage(CTransaction(mtx));

    // The payload holds at least a 675-byte range proof; make sure the usage
    // of the whole payload, not just the wrapper, is counted.
    BOOST_CHECK(usage > stripped_usage + 675);
}

BOOST_AUTO_TEST_SUITE_END()
