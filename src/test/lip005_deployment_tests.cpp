// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <lip005_view.h>
#include <node/lip007_journal.h>
#include <node/lip007_service.h>
#include <streams.h>
#include <sync.h>
#include <test/util/chainstate.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <deque>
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
        BOOST_CHECK(!params->LIP007Params());
        BOOST_CHECK(!lip007::ConfiguredProfile(*params));
        const auto& consensus = params->GetConsensus();
        VersionBitsCache cache;
        BOOST_CHECK(!consensus.LIP005TrackingHeight());
        BOOST_CHECK(!DeploymentEnabled(consensus, Consensus::DEPLOYMENT_LIP005));
        BOOST_CHECK(!LIP005ActiveAfter(nullptr, consensus, cache));
        BOOST_CHECK_EQUAL(cache.Mask(consensus, Consensus::DEPLOYMENT_LIP005), 0U);
        BOOST_CHECK_EQUAL(consensus.vDeployments[Consensus::DEPLOYMENT_LIP005].bit, Consensus::BIP9Deployment::UNASSIGNED);
        BOOST_CHECK(!params->GetConsensus().IsLIP005Active(std::numeric_limits<int>::max()));
    }
    ArgsManager override_args;
    override_args.ForceSetArg("-vbparams", "lip005:1:31536001");
    BOOST_CHECK_THROW(CreateChainParams(override_args, CBaseChainParams::REGTEST), std::runtime_error);
    args.ForceSetArg("-lip005height", "1");
    for (const auto& network : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::SIGNET}) {
        BOOST_CHECK_THROW(CreateChainParams(args, network), std::runtime_error);
    }
}

BOOST_FIXTURE_TEST_CASE(lip007_network_profile_selection, BasicTestingSetup)
{
    // A profile is a separate opt-in from the Litecoin deployment. Exercise
    // both switches on copies of the parameters, without changing any network.
    struct TrialParams : CChainParams {
        explicit TrialParams(const CChainParams& base) : CChainParams{base} {}
        void Configure(const lip007::ProfileParams& p) { m_lip007_profile = p; }
        void Schedule()
        {
            auto& dep = consensus.vDeployments[Consensus::DEPLOYMENT_LIP005];
            dep.bit = 6;
            dep.nStartTime = 1;
            dep.nTimeout = 1 + 31536000;
        }
    };
    ArgsManager args;
    const auto base = CreateChainParams(args, CBaseChainParams::MAIN);
    const lip007::ProfileParams work{2, false, 123, uint256{4}, uint256{8}, 30, 10};
    TrialParams profile_only{*base};
    profile_only.Configure(work);
    BOOST_CHECK(!lip007::ConfiguredProfile(profile_only));
    TrialParams scheduled{*base};
    scheduled.Schedule();
    BOOST_CHECK(!lip007::ConfiguredProfile(scheduled));
    scheduled.Configure(work);
    const auto selected = lip007::ConfiguredProfile(scheduled);
    BOOST_REQUIRE(selected);
    BOOST_CHECK(selected->network == base->GetConsensus().hashGenesisBlock);
    BOOST_CHECK(selected->params.algorithm == 2 && !selected->params.aux);
    BOOST_CHECK(!lip007::ConfiguredProfile(*base));

    args.ForceSetArg("-lip005height", "1");
    const auto regtest = CreateChainParams(args, CBaseChainParams::REGTEST);
    const auto frozen = lip007::ConfiguredProfile(*regtest);
    BOOST_REQUIRE(frozen);
    BOOST_CHECK_EQUAL(HexStr(frozen->genesis), "eafb96f7901eddbcb5bca63d2492db06b6eafc645dfe4e275708935aacb8caa9");
    TrialParams trial{*regtest};
    trial.Configure(work);
    const auto custom = lip007::ConfiguredProfile(trial);
    BOOST_REQUIRE(custom);
    BOOST_CHECK(custom->genesis != frozen->genesis && custom->genesis != selected->genesis);
    auto bad = work;
    bad.aux = true;
    trial.Configure(bad);
    BOOST_CHECK(!lip007::ConfiguredProfile(trial)); // No fallback for an invalid explicit profile.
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

namespace {
// These parameters live only in a copy of the mainnet consensus object.
constexpr auto PEG = Consensus::DEPLOYMENT_LIP005;
constexpr int PERIOD = 8064;
constexpr int SIGNALS = 6048;
constexpr int32_t MASK = 1 << 6;
constexpr int64_t START = 1'600'000'000;
constexpr int64_t END = START + 31'536'000;

Consensus::Params TestSchedule(bool by_height)
{
    ArgsManager args;
    auto params = CreateChainParams(args, CBaseChainParams::MAIN)->GetConsensus();
    BOOST_REQUIRE_EQUAL(params.nMinerConfirmationWindow, PERIOD);
    BOOST_REQUIRE_EQUAL(params.nRuleChangeActivationThreshold, SIGNALS);
    auto& dep = params.vDeployments[PEG];
    dep.bit = 6;
    if (by_height) {
        dep.nStartTime = dep.nTimeout = 0;
        dep.nStartHeight = 2 * PERIOD;
        dep.nTimeoutHeight = 4 * PERIOD;
    } else {
        dep.nStartTime = START;
        dep.nTimeout = END;
    }
    return params;
}

struct History {
    // Stable addresses even when we extend two different branches from one parent.
    std::deque<CBlockIndex> blocks;

    CBlockIndex* Period(CBlockIndex* parent, uint32_t median, int signals)
    {
        for (int i = 0; i < PERIOD; ++i) {
            auto& block = blocks.emplace_back();
            block.pprev = parent;
            block.nHeight = parent ? parent->nHeight + 1 : 0;
            block.nTime = median - PERIOD + 6 + i;
            block.nVersion = VERSIONBITS_TOP_BITS | (i < signals ? MASK : 0);
            // A set bit without the required prefix must not count as signal 6,048.
            if (i == SIGNALS - 1 && signals == SIGNALS - 1) block.nVersion = MASK;
            block.BuildSkip();
            parent = &block;
        }
        BOOST_REQUIRE_EQUAL(parent->GetMedianTimePast(), median);
        return parent;
    }
};

void CheckState(const Consensus::Params& params, VersionBitsCache& cache, const CBlockIndex* parent,
                ThresholdState expected)
{
    BOOST_CHECK(cache.State(parent, params, PEG) == expected);
    BOOST_CHECK_EQUAL(LIP005ActiveAfter(parent, params, cache), expected == ThresholdState::ACTIVE);
    const bool signal = expected == ThresholdState::STARTED || expected == ThresholdState::LOCKED_IN;
    BOOST_CHECK_EQUAL(cache.ComputeBlockVersion(parent, params) & MASK, signal ? MASK : 0);
}
} // namespace

BOOST_FIXTURE_TEST_CASE(mainnet_sized_threshold_and_competing_branches, BasicTestingSetup)
{
    for (const bool by_height : {false, true}) {
        BOOST_TEST_CONTEXT("height based = " << by_height) {
            const auto params = TestSchedule(by_height);
            VersionBitsCache cache;
            History chain;
            // The last timestamp is already past T. Only its median matters.
            auto* almost = chain.Period(nullptr, START - 1, PERIOD);
            CheckState(params, cache, almost, ThresholdState::DEFINED);
            auto* before = chain.Period(nullptr, START - PERIOD, PERIOD);
            CheckState(params, cache, before, ThresholdState::DEFINED);
            auto* start = chain.Period(before, START, PERIOD);
            CheckState(params, cache, start->pprev, ThresholdState::DEFINED);
            CheckState(params, cache, start, ThresholdState::STARTED);

            auto* missed = chain.Period(start, START + 2 * PERIOD, SIGNALS - 1);
            auto* locked = chain.Period(start, START + 2 * PERIOD, SIGNALS);
            BOOST_CHECK_EQUAL(cache.Statistics(missed, params, PEG).count, SIGNALS - 1);
            BOOST_CHECK_EQUAL(cache.Statistics(locked, params, PEG).count, SIGNALS);
            CheckState(params, cache, missed, ThresholdState::STARTED);
            CheckState(params, cache, locked->pprev, ThresholdState::STARTED);
            CheckState(params, cache, locked, ThresholdState::LOCKED_IN);

            auto* active = chain.Period(locked, START + 3 * PERIOD, 0);
            auto* delayed = chain.Period(missed, START + 3 * PERIOD, SIGNALS);
            CheckState(params, cache, active->pprev, ThresholdState::LOCKED_IN);
            CheckState(params, cache, active, ThresholdState::ACTIVE);
            BOOST_CHECK_EQUAL(cache.StateSinceHeight(active, params, PEG), 4 * PERIOD);
            CheckState(params, cache, delayed, ThresholdState::LOCKED_IN);
            CheckState(params, cache, active, ThresholdState::ACTIVE);
            auto* later = chain.Period(delayed, START + 4 * PERIOD, 0);
            CheckState(params, cache, later, ThresholdState::ACTIVE);
            BOOST_CHECK_EQUAL(cache.StateSinceHeight(later, params, PEG), 5 * PERIOD);

            // The last LOCKED_IN block cannot begin a journal. An equal-height
            // fork can still be waiting when the other branch is enforcing.
            using lip007::PegJournal;
            BOOST_CHECK(!PegJournal::DeploymentHeight(*active, params, cache));
            auto* enforcing = chain.Period(active, START + 4 * PERIOD, 0);
            BOOST_CHECK(PegJournal::DeploymentHeight(*enforcing->GetAncestor(4 * PERIOD), params, cache) == 4 * PERIOD);
            BOOST_CHECK(PegJournal::DeploymentHeight(*enforcing, params, cache) == 4 * PERIOD);
            BOOST_CHECK(!PegJournal::DeploymentHeight(*later, params, cache));
            auto* late_tip = chain.Period(later, START + 5 * PERIOD, 0);
            BOOST_CHECK(PegJournal::DeploymentHeight(*late_tip, params, cache) == 5 * PERIOD);
            cache.Clear();
            BOOST_CHECK(PegJournal::DeploymentHeight(*late_tip, params, cache) == 5 * PERIOD);
            CheckState(params, cache, delayed, ThresholdState::LOCKED_IN);
            CheckState(params, cache, active, ThresholdState::ACTIVE);
        }
    }
}

BOOST_FIXTURE_TEST_CASE(lip007_prune_limit_tracks_activation_history, BasicTestingSetup)
{
    History chain;
    auto* first = chain.Period(nullptr, START - PERIOD, 0);
    auto* fork = chain.Period(first, START, 0);
    auto* early = chain.Period(fork, START + PERIOD, SIGNALS);
    auto* late = chain.Period(fork, START + PERIOD, SIGNALS - 1);
    for (int n = 2; n <= 5; ++n) {
        early = chain.Period(early, START + n * PERIOD, 0);
        late = chain.Period(late, START + n * PERIOD, n == 2 ? SIGNALS : 0);
    }
    const auto* before_late = late->GetAncestor(5 * PERIOD - 1);
    const int reserve = static_cast<int>(MIN_BLOCKS_TO_KEEP);
    for (const bool by_height : {false, true}) {
        BOOST_TEST_CONTEXT("height based = " << by_height) {
            auto params = TestSchedule(by_height);
            VersionBitsCache cache;
            // Both histories have passed the static database tracking bound.
            // Preserve the first possible decision on each, including after restart.
            BOOST_CHECK_EQUAL(LIP005PruneLimit(early, early, params, cache, true), 5 * PERIOD - 1);
            BOOST_CHECK_EQUAL(LIP005PruneLimit(late, late, params, cache, true), 6 * PERIOD - 1);
            cache.Clear();
            BOOST_CHECK_EQUAL(LIP005PruneLimit(late, late, params, cache, true), 6 * PERIOD - 1);
            BOOST_CHECK_EQUAL(LIP005PruneLimit(late, late, params, cache, false), late->nHeight - reserve);

            // A flush during a fork switch must retain both divergent suffixes.
            BOOST_CHECK_EQUAL(LIP005PruneLimit(early, late, params, cache, true), fork->nHeight);
            BOOST_CHECK_EQUAL(LIP005PruneLimit(late, early, params, cache, true), fork->nHeight);
            BOOST_CHECK_EQUAL(LIP005PruneLimit(before_late, late, params, cache, true), before_late->nHeight);
            BOOST_CHECK_EQUAL(LIP005PruneLimit(late, before_late, params, cache, true), before_late->nHeight - reserve);
            BOOST_CHECK_EQUAL(LIP005PruneLimit(nullptr, late, params, cache, true), 0);
            BOOST_CHECK_EQUAL(LIP005PruneLimit(late, nullptr, params, cache, true), 0);

            params.lip005_height = 1;
            BOOST_CHECK_EQUAL(LIP005PruneLimit(early, early, params, cache, true), lip005::LIFECYCLE_WINDOW);
        }
    }
}

BOOST_FIXTURE_TEST_CASE(lip007_journal_isolates_private_schedules, BasicTestingSetup)
{
    const fs::path base{"base"};
    const uint256 network{1}, registration{2};
    const auto directory = [&](const Consensus::Params& params) {
        const auto tip = lip005::Snapshot::ForTip(params, 10, uint256{3}, {});
        return lip007::PegJournal::Directory(base, network, registration, tip.schedule);
    };

    ArgsManager args;
    args.ForceSetArg("-lip005height", "1");
    const auto regtest = CreateChainParams(args, CBaseChainParams::REGTEST);
    const auto& fixed = regtest->GetConsensus();
    const auto original = base / "sidechains" / fs::PathFromString(HexStr(network)) / fs::PathFromString(HexStr(registration));
    BOOST_CHECK(directory(fixed) == original);
    CBlockIndex genesis, first;
    first.pprev = &genesis;
    first.nHeight = 1;
    VersionBitsCache cache;
    BOOST_CHECK(!lip007::PegJournal::DeploymentHeight(genesis, fixed, cache));
    BOOST_CHECK(lip007::PegJournal::DeploymentHeight(first, fixed, cache) == 1);

    for (const bool by_height : {false, true}) {
        auto params = TestSchedule(by_height);
        const auto path = directory(params);
        BOOST_CHECK(path != original);
        BOOST_CHECK(path != directory(TestSchedule(!by_height)));
        params.vDeployments[PEG].bit++;
        BOOST_CHECK(path != directory(params));
    }
}

BOOST_FIXTURE_TEST_CASE(median_time_timeout_and_threshold_precedence, BasicTestingSetup)
{
    const auto params = TestSchedule(false);
    VersionBitsCache cache;
    History chain;
    auto* start = chain.Period(nullptr, START, 0);
    auto* before = chain.Period(start, END - PERIOD, SIGNALS - 1);
    CheckState(params, cache, before, ThresholdState::STARTED);
    auto* expired = chain.Period(before, END, SIGNALS - 1);
    CheckState(params, cache, expired->pprev, ThresholdState::STARTED);
    CheckState(params, cache, expired, ThresholdState::FAILED);
    CheckState(params, cache, chain.Period(expired, END + PERIOD, PERIOD), ThresholdState::FAILED);
    auto* locked = chain.Period(before, END, SIGNALS);
    CheckState(params, cache, locked, ThresholdState::LOCKED_IN);
    CheckState(params, cache, chain.Period(locked, END + PERIOD, 0), ThresholdState::ACTIVE);
}

BOOST_FIXTURE_TEST_CASE(height_timeout_forces_lockin_only_with_finite_timeout, BasicTestingSetup)
{
    auto params = TestSchedule(true);
    VersionBitsCache cache;
    History chain;
    CBlockIndex* parent{nullptr};
    for (int i = 1; i <= 4; ++i) {
        parent = chain.Period(parent, START + i * PERIOD, 0);
        CheckState(params, cache, parent, i == 1 ? ThresholdState::DEFINED :
                   i < 4 ? ThresholdState::STARTED : ThresholdState::LOCKED_IN);
    }
    auto* next = chain.Period(parent, START + 5 * PERIOD, 0);
    CheckState(params, cache, next, ThresholdState::ACTIVE);
    params.vDeployments[PEG].nTimeoutHeight = Consensus::BIP9Deployment::NO_TIMEOUT;
    cache.Clear();
    CheckState(params, cache, parent, ThresholdState::STARTED);
    CheckState(params, cache, next, ThresholdState::STARTED);
    auto* enough = chain.Period(next, START + 6 * PERIOD, SIGNALS);
    CheckState(params, cache, enough, ThresholdState::LOCKED_IN);
    CheckState(params, cache, chain.Period(enough, START + 7 * PERIOD, 0), ThresholdState::ACTIVE);
}

BOOST_FIXTURE_TEST_CASE(saved_history_identifies_the_schedule, BasicTestingSetup)
{
    const uint256 block{42};
    for (const bool by_height : {false, true}) {
        const auto params = TestSchedule(by_height);
        const auto tip = lip005::Snapshot::ForTip(params, 10, block, {});
        CDataStream stream{SER_DISK, CLIENT_VERSION};
        stream << tip;
        lip005::Snapshot restored;
        stream >> restored;
        BOOST_CHECK(stream.empty());
        BOOST_CHECK(restored.Matches(params, 10, block));
        BOOST_CHECK(!restored.Matches(TestSchedule(!by_height), 10, block));
        auto changed = params;
        changed.vDeployments[PEG].bit++;
        BOOST_CHECK(!restored.Matches(changed, 10, block));
        changed = params;
        changed.nRuleChangeActivationThreshold--;
        BOOST_CHECK(!restored.Matches(changed, 10, block));
        changed = params;
        if (by_height) changed.vDeployments[PEG].nTimeoutHeight += PERIOD;
        else changed.vDeployments[PEG].nTimeout++;
        BOOST_CHECK(!restored.Matches(changed, 10, block));
    }
    ArgsManager args;
    args.ForceSetArg("-lip005height", "1");
    const auto regtest = CreateChainParams(args, CBaseChainParams::REGTEST);
    const auto& params = regtest->GetConsensus();
    const auto tip = lip005::Snapshot::ForTip(params, 10, block, {});
    CDataStream encoded{SER_DISK, CLIENT_VERSION}, original{SER_DISK, CLIENT_VERSION};
    encoded << tip;
    original << uint32_t{1} << params.hashGenesisBlock << int32_t{1} << int32_t{10} << block << tip.state;
    BOOST_CHECK_EQUAL_COLLECTIONS(encoded.begin(), encoded.end(), original.begin(), original.end());
    BOOST_CHECK(tip.Matches(params, 10, block));
}

BOOST_AUTO_TEST_SUITE_END()
