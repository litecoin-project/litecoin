// Copyright (c) 2021 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <mw/crypto/Schnorr.h>
#include <mw/models/tx/Kernel.h>

#include <chainparams.h>
#include <test_framework/TestMWEB.h>

#include <limits>

BOOST_FIXTURE_TEST_SUITE(TestKernel, MWEBTestingSetup)

// Feature rules activate at the deployed mainnet heights and immediately on test networks.
BOOST_AUTO_TEST_CASE(FeatureActivationHeights_Test)
{
    const auto main_params = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    BOOST_REQUIRE_EQUAL(main_params->GetConsensus().mweb_pegout_feature_activation_height, 3'154'440);
    BOOST_REQUIRE_EQUAL(main_params->GetConsensus().mweb_extradata_feature_activation_height, 3'172'640);

    const auto testnet_params = CreateChainParams(*m_node.args, CBaseChainParams::TESTNET);
    BOOST_REQUIRE_EQUAL(testnet_params->GetConsensus().mweb_pegout_feature_activation_height, 0);
    BOOST_REQUIRE_EQUAL(testnet_params->GetConsensus().mweb_extradata_feature_activation_height, 0);

    const auto signet_params = CreateChainParams(*m_node.args, CBaseChainParams::SIGNET);
    BOOST_REQUIRE_EQUAL(signet_params->GetConsensus().mweb_pegout_feature_activation_height, 0);
    BOOST_REQUIRE_EQUAL(signet_params->GetConsensus().mweb_extradata_feature_activation_height, 0);

    const auto regtest_params = CreateChainParams(*m_node.args, CBaseChainParams::REGTEST);
    BOOST_REQUIRE_EQUAL(regtest_params->GetConsensus().mweb_pegout_feature_activation_height, 0);
    BOOST_REQUIRE_EQUAL(regtest_params->GetConsensus().mweb_extradata_feature_activation_height, 0);
}

BOOST_AUTO_TEST_CASE(PlainKernel_Test)
{
    CAmount fee = 1000;
    BlindingFactor excess_blind = BlindingFactor::Random();
    mw::Kernel kernel = mw::Kernel::Create(excess_blind, std::nullopt, fee, std::nullopt, std::vector<PegOutCoin>{}, std::nullopt, std::vector<uint8_t>{});

    //
    // Serialization
    //
    {
        std::vector<uint8_t> serialized = kernel.Serialized();

        mw::Kernel kernel2;
        CDataStream(serialized, SER_DISK, 0) >> kernel2;
        BOOST_REQUIRE(kernel == kernel2);
    }

    //
    // Signature Message
    //
    {
        Hasher hasher;
        hasher << uint8_t(1);
        hasher << Commitment::Blinded(excess_blind, 0);
        ::WriteVarInt<Hasher, VarIntMode::NONNEGATIVE_SIGNED, CAmount>(hasher, fee);
        BOOST_REQUIRE(kernel.BuildSignedMsg().GetMsgHash() == hasher.hash());
    }

    //
    // Getters
    //
    {
        BOOST_REQUIRE(!kernel.HasPegIn());
        BOOST_REQUIRE(!kernel.HasPegOut());
        BOOST_REQUIRE(!kernel.HasStealthExcess());
        BOOST_REQUIRE(kernel.GetPegIn() == 0);
        BOOST_REQUIRE(kernel.GetPegOuts().empty());
        BOOST_REQUIRE(kernel.GetLockHeight() == 0);
        BOOST_REQUIRE(kernel.GetFee() == fee);
        BOOST_REQUIRE(kernel.GetCommitment() == Commitment::Blinded(excess_blind, 0));
        BOOST_REQUIRE(kernel.GetSignature() == Schnorr::Sign(excess_blind.data(), kernel.BuildSignedMsg().GetMsgHash()));
    }
}

BOOST_AUTO_TEST_CASE(NonStandardKernel_Test)
{
    CAmount fee = 1000;
    CAmount pegin = 10000;
    std::vector<uint8_t> rand1 = RandomBytes<30>();
    PegOutCoin pegout(2000, CScript(rand1.data(), rand1.data() + rand1.size()));
    int32_t lock_height = 123456;
    std::vector<uint8_t> rand2 = RandomBytes<30>();
    mw::Kernel standard_kernel(
        mw::Kernel::FEE_FEATURE_BIT | mw::Kernel::PEGIN_FEATURE_BIT | mw::Kernel::PEGOUT_FEATURE_BIT | mw::Kernel::HEIGHT_LOCK_FEATURE_BIT | mw::Kernel::STEALTH_EXCESS_FEATURE_BIT,
        fee,
        pegin,
        std::vector<PegOutCoin>{PegOutCoin(2000, CScript(rand2.data(), rand2.data() + rand2.size()))},
        lock_height,
        PublicKey::Random(),
        std::vector<uint8_t>{},
        Commitment::Random(),
        Signature(RandomBigInt<Signature::SIZE>())
    );
    std::vector<uint8_t> rand3 = RandomBytes<30>();
    mw::Kernel nonstandard_kernel1(
        mw::Kernel::ALL_FEATURE_BITS,
        fee,
        pegin,
        std::vector<PegOutCoin>{PegOutCoin(2000, CScript(rand3.data(), rand3.data() + rand3.size()))},
        lock_height,
        PublicKey::Random(),
        RandomBytes<20>(),
        standard_kernel.GetCommitment(),
        standard_kernel.GetSignature()
    );

    mw::Kernel nonstandard_kernel2(
        0x20,
        std::nullopt,
        std::nullopt,
        std::vector<PegOutCoin>{},
        std::nullopt,
        PublicKey::Random(),
        std::vector<uint8_t>{},
        standard_kernel.GetCommitment(),
        standard_kernel.GetSignature()
    );

    mw::Kernel nonstandard_kernel3(
        mw::Kernel::PEGOUT_FEATURE_BIT,
        std::nullopt,
        std::nullopt,
        {},
        std::nullopt,
        std::nullopt,
        {},
        standard_kernel.GetCommitment(),
        standard_kernel.GetSignature()
    );

    BOOST_REQUIRE(standard_kernel.IsStandard());
    BOOST_REQUIRE(!nonstandard_kernel1.IsStandard());
    BOOST_REQUIRE(!nonstandard_kernel2.IsStandard());
    BOOST_REQUIRE(!nonstandard_kernel3.IsStandard());
    BOOST_REQUIRE(nonstandard_kernel1.HasCanonicalExtraDataFeature());
    BOOST_REQUIRE(!nonstandard_kernel2.HasCanonicalExtraDataFeature());
    BOOST_REQUIRE(!nonstandard_kernel3.HasCanonicalPegOutFeature());
}

BOOST_AUTO_TEST_CASE(PegOutAmountOutOfRange_Test)
{
    std::vector<uint8_t> script_bytes = RandomBytes<30>();
    CScript script(script_bytes.data(), script_bytes.data() + script_bytes.size());

    mw::Kernel kernel = mw::Kernel::Create(
        BlindingFactor::Random(),
        std::nullopt,
        std::nullopt,
        std::nullopt,
        std::vector<PegOutCoin>{PegOutCoin(MAX_MONEY, script), PegOutCoin(1, script)},
        std::nullopt,
        std::vector<uint8_t>{}
    );

    BOOST_REQUIRE(!kernel.GetPegOutAmount().has_value());
}

BOOST_AUTO_TEST_CASE(SupplyChangeOutOfRange_Test)
{
    std::vector<uint8_t> script_bytes = RandomBytes<30>();
    CScript script(script_bytes.data(), script_bytes.data() + script_bytes.size());

    mw::Kernel kernel = mw::Kernel::Create(
        BlindingFactor::Random(),
        std::nullopt,
        std::numeric_limits<CAmount>::max(),
        std::nullopt,
        std::vector<PegOutCoin>{PegOutCoin(1, script)},
        std::nullopt,
        std::vector<uint8_t>{}
    );

    BOOST_REQUIRE(!kernel.GetSupplyChange().has_value());
}

BOOST_AUTO_TEST_SUITE_END()
