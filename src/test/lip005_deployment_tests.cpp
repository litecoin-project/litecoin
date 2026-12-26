// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <chainparamsbase.h>
#include <sync.h>
#include <test/util/chainstate.h>
#include <test/util/setup_common.h>
#include <util/system.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <stdexcept>
#include <string>

BOOST_AUTO_TEST_SUITE(lip005_deployment_tests)

BOOST_FIXTURE_TEST_CASE(default_off_and_regtest_only, BasicTestingSetup)
{
    ArgsManager args;
    for (const auto& network : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::SIGNET, CBaseChainParams::REGTEST}) {
        const auto params = CreateChainParams(args, network);
        BOOST_CHECK(!params->GetConsensus().lip005_height.has_value());
        BOOST_CHECK(!params->GetConsensus().IsLIP005Active(std::numeric_limits<int>::max()));
    }
    args.ForceSetArg("-lip005height", "1");
    for (const auto& network : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::SIGNET}) {
        BOOST_CHECK_THROW(CreateChainParams(args, network), std::runtime_error);
    }
}

BOOST_FIXTURE_TEST_CASE(activation_height, BasicTestingSetup)
{
    ArgsManager args;
    for (const int height : {1, 110, std::numeric_limits<int>::max()}) {
        args.ForceSetArg("-lip005height", std::to_string(height));
        const auto params = CreateChainParams(args, CBaseChainParams::REGTEST);
        const auto& consensus = params->GetConsensus();
        BOOST_REQUIRE(consensus.lip005_height.has_value());
        BOOST_CHECK_EQUAL(*consensus.lip005_height, height);
        BOOST_CHECK(!consensus.IsLIP005Active(height - 1));
        BOOST_CHECK(consensus.IsLIP005Active(height));
        BOOST_CHECK(consensus.IsLIP005Active(std::numeric_limits<int>::max()));
        // A disconnect below the deployment must restore the old rules.
        BOOST_CHECK(!consensus.IsLIP005Active(height - 1));
    }
    for (const char* invalid : {"", "0", "-1", "1.0", "+1", " 1", "1 ", "1x", "2147483648"}) {
        args.ForceSetArg("-lip005height", invalid);
        BOOST_CHECK_THROW(CreateChainParams(args, CBaseChainParams::REGTEST), std::runtime_error);
    }
    for (const char* invalid : {"-lip005height", "-nolip005height", "-nolip005height=0"}) {
        ArgsManager parser;
        SetupChainParamsBaseOptions(parser);
        std::string error;
        const char* argv[] = {"litecoind", invalid};
        BOOST_CHECK(!parser.ParseParameters(2, argv, error));
    }
}

BOOST_AUTO_TEST_CASE(require_full_history)
{
    // Height 110 is a recognized snapshot base when LIP005 is disabled.
    for (const int activation : {111, 110, 109}) {
        const std::string arg = "-lip005height=" + std::to_string(activation);
        TestChain100Setup setup{CBaseChainParams::REGTEST, {arg.c_str(), "-assumevalid=01"}};
        auto& manager = *setup.m_node.chainman;
        BOOST_REQUIRE(manager.GetConsensus().lip005_height.has_value());
        BOOST_CHECK(hashAssumeValid.IsNull());
        setup.mineBlocks(10);
        BOOST_REQUIRE(ExpectedAssumeutxo(110, manager.GetParams()) != nullptr);
        auto* original = &manager.ActiveChainstate();
        BOOST_CHECK(!CreateAndActivateUTXOSnapshot(setup.m_node, setup.m_path_root));
        BOOST_CHECK(!manager.SnapshotBlockhash().has_value());
        {
            LOCK(cs_main);
            BOOST_CHECK_THROW(manager.InitializeChainstate(setup.m_node.mempool.get(), manager.ActiveTip()->GetBlockHash()), std::logic_error);
            BOOST_CHECK_EQUAL(&manager.ActiveChainstate(), original);
            BOOST_CHECK_EQUAL(manager.ActiveHeight(), 110);
        }
        setup.mineBlocks(1);
        BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return manager.ActiveHeight()), 111);
    }
}

BOOST_AUTO_TEST_SUITE_END()
