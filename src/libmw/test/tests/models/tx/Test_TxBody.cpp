// Copyright (c) 2021 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test_framework/TestMWEB.h>
#include <test_framework/TxBuilder.h>

#include <mw/consensus/ExitOnlyValidator.h>
#include <mw/models/tx/Kernel.h>

BOOST_FIXTURE_TEST_SUITE(TestTxBody, MWEBTestingSetup)

BOOST_AUTO_TEST_CASE(Test_TxBody)
{
    const uint64_t pegInAmount = 123;
    const uint64_t fee = 5;

    mw::Transaction::CPtr tx = test::TxBuilder()
        .AddInput(20).AddInput(30)
        .AddOutput(45).AddOutput(pegInAmount)
        .AddPlainKernel(fee).AddPeginKernel(pegInAmount)
        .Build().GetTransaction();

    const mw::TxBody& txBody = tx->GetBody();
    BOOST_REQUIRE(!txBody.Validate());

    //
    // Serialization
    //
    std::vector<uint8_t> serialized = txBody.Serialized();
    mw::TxBody txBody2;
    SpanReader(SER_NETWORK, PROTOCOL_VERSION, Span{serialized}) >> txBody2;
    BOOST_REQUIRE(txBody == txBody2);

    //
    // Getters
    //
    const auto total_fee = txBody.GetTotalFee();
    BOOST_REQUIRE(total_fee.has_value());
    BOOST_REQUIRE(*total_fee == fee);
}

BOOST_AUTO_TEST_CASE(TotalFeeOutOfRange_Test)
{
    const std::vector<mw::Kernel> kernels{
        mw::Kernel::Create(BlindingFactor::Random(), std::nullopt, MAX_MONEY, std::nullopt, std::vector<PegOutCoin>{}, std::nullopt, std::vector<uint8_t>{}),
        mw::Kernel::Create(BlindingFactor::Random(), std::nullopt, CAmount(1), std::nullopt, std::vector<PegOutCoin>{}, std::nullopt, std::vector<uint8_t>{})
    };

    mw::TxBody txBody({}, {}, kernels);
    BOOST_REQUIRE(!txBody.GetTotalFee().has_value());
}

// An opening uses little-endian litoshis and the original scalar, with no alternate encodings.
BOOST_AUTO_TEST_CASE(ExitOpeningEncoding)
{
    using Exit = mw::ExitOnlyValidator;
    const auto blind = BlindingFactor::Random();
    const Exit::Opening opening{0x1234, blind};
    const auto data = opening.Encode();
    BOOST_REQUIRE_EQUAL(data.size(), 41U);
    BOOST_CHECK_EQUAL(data[0], 1);
    BOOST_CHECK_EQUAL(data[1], 0x34);
    BOOST_CHECK_EQUAL(data[2], 0x12);
    const auto decoded = Exit::Decode(3, data);
    BOOST_REQUIRE(decoded);
    BOOST_CHECK_EQUAL(decoded->amount, opening.amount);
    BOOST_CHECK(decoded->raw_blind == blind);
    BOOST_CHECK(decoded->Matches(Commitment::Switch(blind, opening.amount)));
    BOOST_CHECK(!decoded->Matches(Commitment::Blinded(blind, opening.amount)));
    BOOST_CHECK(!decoded->Matches(Commitment::Switch(blind, opening.amount + 1)));
    BOOST_CHECK(!Exit::Decode(2, data));
    BOOST_CHECK(!Exit::Decode(7, data));
    auto invalid = data;
    invalid.push_back(0);
    BOOST_CHECK(!Exit::Decode(3, invalid));
    invalid.resize(40);
    BOOST_CHECK(!Exit::Decode(3, invalid));
    invalid = data;
    invalid[0] = 2;
    BOOST_CHECK(!Exit::Decode(3, invalid));
    invalid = data;
    WriteLE64(invalid.data() + 1, MAX_MONEY + 1);
    BOOST_CHECK(!Exit::Decode(3, invalid));
    invalid = data;
    std::fill(invalid.begin() + 9, invalid.end(), 0);
    BOOST_CHECK(!Exit::Decode(3, invalid));
    std::fill(invalid.begin() + 9, invalid.end(), 0xff);
    BOOST_CHECK(!Exit::Decode(3, invalid));
}

// Aggregation conserves all disclosed value including fees, and empty blocks can follow the last exit.
BOOST_AUTO_TEST_CASE(ExitBodyAccounting)
{
    using Exit = mw::ExitOnlyValidator;
    const auto input = [](CAmount value) {
        const auto blind = BlindingFactor::Random();
        const auto pubkey = PublicKey::From(SecretKey::Random());
        return mw::Input{Exit::FEATURES, mw::Hash{}, Commitment::Switch(blind, value), pubkey, pubkey,
                         Exit::Opening{value, blind}.Encode(), Signature{}};
    };
    const auto kernel = [](CAmount value, std::optional<CAmount> pegin = std::nullopt, bool stealth = true) {
        return mw::Kernel::Create(BlindingFactor::Random(), stealth ? std::make_optional(SecretKey::Random()) : std::nullopt,
                                  1, pegin, {PegOutCoin{value, CScript() << OP_TRUE}}, std::nullopt, {});
    };
    const mw::TxBody aggregate({input(40), input(60)}, {}, {kernel(48), kernel(50)});
    BOOST_CHECK(Exit::CheckStructure(aggregate));
    BOOST_CHECK(Exit::CheckOpenings(aggregate));
    BOOST_CHECK(Exit::CheckStructure(mw::TxBody({}, {}, {})));
    BOOST_CHECK(!Exit::CheckStructure(mw::TxBody({input(40)}, {}, {kernel(40)})));
    BOOST_CHECK(!Exit::CheckStructure(mw::TxBody({input(40)}, {}, {kernel(38)})));
    BOOST_CHECK(!Exit::CheckStructure(mw::TxBody({input(40)}, {}, {kernel(39, 0)})));
    BOOST_CHECK(!Exit::CheckStructure(mw::TxBody({input(40)}, {}, {kernel(39, std::nullopt, false)})));
    BOOST_CHECK(!Exit::CheckStructure(mw::TxBody({input(MAX_MONEY), input(1)}, {}, {kernel(MAX_MONEY - 1)})));
    BOOST_CHECK(!Exit::CheckStructure(mw::TxBody({input(0)}, {}, {})));
    const auto tx = test::TxBuilder().AddInput(40).AddOutput(39).AddPlainKernel(1).Build().GetTransaction();
    BOOST_CHECK(!Exit::CheckStructure(tx->GetBody()));
    BOOST_CHECK(!Exit::CheckKernels(tx->GetBody()));
}

BOOST_AUTO_TEST_SUITE_END()
