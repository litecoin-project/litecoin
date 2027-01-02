// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <consensus/lip005_state.h>
#include <hash.h>
#include <lip005_view.h>
#include <memusage.h>
#include <streams.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>

BOOST_AUTO_TEST_SUITE(lip005_state_tests)

using namespace lip005;

namespace {

const uint256 NETWORK{1};
const uint256 OPENING{2};
const Register PROFILE{7, "Test", uint256{3}, uint256{4}, 1, true};

CTxOut Output(const Message& message)
{
    return CTxOut(0, EncodeScript(message));
}

State Funded(const uint256& id)
{
    State state;
    auto& reg = state.registrations[id];
    reg.proposal = PROFILE;
    reg.origin = {OPENING, 0, 1};
    reg.status = Status::ACTIVE;
    reg.activation = uint256{5};
    reg.activation_height = 8065;
    reg.escrow = 100 * COIN;
    reg.outpoint = COutPoint(uint256{6}, 0);
    return state;
}

Bundle Withdrawal(const uint256& id, uint32_t reference, uint64_t nonce, CAmount net = 10 * COIN)
{
    Terms terms{uint256{7}, nonce, reference, CScript() << OP_0 << std::vector<unsigned char>(20, 0x11), net, 1000};
    return Bundle{id, {{RequestId(id, terms), terms}}, net, terms.share};
}

State RoundTrip(const State& state)
{
    CDataStream data{SER_DISK, 0};
    data << state;
    const auto bytes = data.str();
    State restored;
    data >> restored;
    BOOST_CHECK(data.empty());
    data << restored;
    BOOST_CHECK(data.str() == bytes);
    return restored;
}

void CheckUndo(const State& parent, State child)
{
    CDataStream disk{SER_DISK, 0};
    disk << MakeUndo(parent, child);
    Undo undo;
    disk >> undo;
    BOOST_CHECK(disk.empty());
    BOOST_REQUIRE(ApplyUndo(child, undo));
    CDataStream previous{SER_DISK, 0}, restored{SER_DISK, 0};
    previous << parent;
    restored << child;
    BOOST_CHECK(previous.str() == restored.str());
}

} // namespace

BOOST_AUTO_TEST_CASE(lifecycle_and_slot_reuse)
{
    const uint256 id = RegistrationId(NETWORK, PROFILE.slot, OPENING, 0);
    const auto ack = Output(Acknowledge{LifecycleId(Action::ACTIVATE, id, OPENING, 0)});
    Register duplicate = PROFILE;
    ++duplicate.slot;
    State state;
    std::vector<uint32_t> applied;
    ApplyCoinbase(state, NETWORK, OPENING, 1, {Output(PROFILE), Output(PROFILE), Output(duplicate), ack}, {}, &applied);
    BOOST_CHECK(applied == std::vector<uint32_t>{0});
    BOOST_REQUIRE_EQUAL(state.registrations.size(), 1U);
    BOOST_REQUIRE(state.registrations.at(id).vote.has_value());
    BOOST_CHECK_EQUAL(state.registrations.at(id).vote->approvals, 0U);
    CheckUndo(State{}, state);

    // A duplicate acknowledgment counts once. Even a passing vote waits the entire window.
    for (uint32_t h = 2; h < 8065; ++h) {
        const std::vector<CTxOut> outputs = h <= 4033 ? std::vector<CTxOut>{ack, ack} : std::vector<CTxOut>{};
        ApplyCoinbase(state, NETWORK, uint256{8}, h, outputs);
    }
    BOOST_CHECK_EQUAL(state.registrations.at(id).vote->approvals, 4032U);
    const State proposed = RoundTrip(state);
    State failed = proposed;
    ApplyCoinbase(failed, NETWORK, uint256{9}, 8065, {Output(PROFILE)});
    BOOST_CHECK(failed.registrations.empty());
    CheckUndo(proposed, failed);
    ApplyCoinbase(state, NETWORK, uint256{9}, 8065, {ack, ack, Output(Retire{id})}, {}, &applied);
    BOOST_CHECK(applied == std::vector<uint32_t>{0});
    auto& reg = state.registrations.at(id);
    BOOST_CHECK(reg.status == Status::ACTIVE);
    BOOST_CHECK_EQUAL(reg.activation_height, 8065U);
    BOOST_CHECK(reg.activation == uint256{9});
    BOOST_CHECK(!reg.vote);
    CheckUndo(proposed, state);

    ApplyCoinbase(state, NETWORK, uint256{10}, 8066, {Output(Retire{id}), Output(Retire{id})}, {}, &applied);
    BOOST_CHECK(applied == std::vector<uint32_t>{0});
    BOOST_REQUIRE(reg.vote.has_value());
    const auto retirement_ack = Output(Acknowledge{reg.vote->id});
    reg.vote->approvals = 4033;
    ApplyCoinbase(state, NETWORK, uint256{11}, 16129, {});
    BOOST_CHECK(reg.status == Status::ACTIVE);
    ApplyCoinbase(state, NETWORK, uint256{12}, 16130, {retirement_ack, Output(PROFILE)});
    BOOST_CHECK(reg.status == Status::RETIRING);
    const State retiring = state;
    ApplyCoinbase(state, NETWORK, uint256{13}, 16131, {Output(PROFILE)});
    CheckUndo(retiring, state);
    BOOST_CHECK(state.registrations.empty());
    ApplyCoinbase(state, NETWORK, uint256{14}, 16132, {Output(PROFILE)});
    BOOST_CHECK_EQUAL(state.registrations.count(RegistrationId(NETWORK, PROFILE.slot, uint256{14}, 0)), 1U);
}

BOOST_AUTO_TEST_CASE(contextual_admission_and_voting)
{
    const uint256 id = RegistrationId(NETWORK, PROFILE.slot, OPENING, 0);
    State state = Funded(id);
    const auto first = Output(Withdrawal(id, 8089, 0));
    const auto second = Output(Withdrawal(id, 8089, 1));
    const auto vote = Output(Vote{id, Choice::SUPPORT, BundleId(id, uint256{8}, 3)});
    std::vector<uint32_t> applied;
    ApplyCoinbase(state, NETWORK, uint256{8}, 8090, {
        Output(Withdrawal(id, 8064, 0)), Output(Withdrawal(id, 8090, 0)),
        Output(Withdrawal(id, 8089, 0, 100 * COIN)), first, second, vote, Output(Retire{id}),
    }, {}, &applied);
    BOOST_CHECK((applied == std::vector<uint32_t>{3, 6}));
    auto& reg = state.registrations.at(id);
    BOOST_REQUIRE_EQUAL(reg.pending.size(), 1U);
    BOOST_CHECK_EQUAL(reg.pending.front().score, 0U);
    BOOST_REQUIRE(reg.vote.has_value());
    const auto ack = Output(Acknowledge{reg.vote->id});
    const auto unknown = Output(Vote{id, Choice::SUPPORT, uint256{99}});
    const auto oppose = Output(Vote{id, Choice::OPPOSE, std::nullopt});
    ApplyCoinbase(state, NETWORK, uint256{9}, 8091, {ack, first, second, vote, unknown, vote}, {}, &applied);
    BOOST_CHECK((applied == std::vector<uint32_t>{0, 2, 3}));
    BOOST_REQUIRE_EQUAL(reg.pending.size(), 2U);
    BOOST_CHECK_EQUAL(reg.vote->approvals, 1U);
    BOOST_CHECK_EQUAL(reg.pending[0].score, 1U);
    BOOST_CHECK_EQUAL(reg.pending[1].score, 0U);
    ApplyCoinbase(state, NETWORK, uint256{10}, 8092, {vote, oppose}, {}, &applied);
    BOOST_CHECK(applied.empty());
    BOOST_CHECK_EQUAL(reg.pending[0].score, 1U);
    ApplyCoinbase(state, NETWORK, uint256{11}, 8093, {oppose});
    BOOST_CHECK_EQUAL(reg.pending[0].score, 0U);
    BOOST_CHECK_EQUAL(reg.pending[1].score, 0U);

    // Reverting a disposable view restores the original vote and pending state.
    State restored = RoundTrip(state);
    ApplyCoinbase(restored, NETWORK, uint256{12}, 8094, {vote});
    BOOST_CHECK_EQUAL(restored.registrations.at(id).pending[0].score, 1U);
    CheckUndo(state, restored);
    Undo undo = MakeUndo(state, restored);
    const auto& delta = undo.changed.at(id);
    BOOST_CHECK(!delta.contest && !delta.treasury && !delta.lifecycle);
    BOOST_CHECK_EQUAL(delta.scores.size(), 1U);
    BOOST_CHECK_EQUAL(delta.scores.at(reg.pending.front().id), 0U);
    BOOST_CHECK(GetSerializeSize(undo) < first.scriptPubKey.size());
    // A failed disconnect must not publish even the successfully restored scores.
    undo.changed.at(id).scores.emplace(uint256{98}, 1);
    BOOST_CHECK(!ApplyUndo(restored, undo));
    BOOST_CHECK_EQUAL(restored.registrations.at(id).pending[0].score, 1U);
    BOOST_CHECK_EQUAL(reg.pending[0].score, 0U);
}

BOOST_AUTO_TEST_CASE(v3_vault_out_score_boundaries)
{
    BOOST_CHECK_EQUAL(VOTING_WINDOW, 46080U);
    BOOST_CHECK_EQUAL(APPROVAL_SCORE, 34560U);
    const uint256 id = RegistrationId(NETWORK, PROFILE.slot, OPENING, 0);
    State initial = Funded(id);
    ApplyCoinbase(initial, NETWORK, uint256{8}, 8090, {Output(Withdrawal(id, 8089, 0))});
    const auto support = Output(Vote{id, Choice::SUPPORT, initial.registrations.at(id).pending.at(0).id});

    // Half the window, the signed 16-bit boundary and one vote short all remain pending.
    for (const uint32_t score : {23040U, 32768U, 34559U}) {
        State before = initial;
        before.registrations.at(id).pending.at(0).score = score - 1;
        State after = before;
        ApplyCoinbase(after, NETWORK, uint256{9}, 8090 + score, {support});
        const auto persisted = RoundTrip(after);
        const auto& reg = persisted.registrations.at(id);
        BOOST_CHECK(!reg.authorized);
        BOOST_REQUIRE_EQUAL(reg.pending.size(), 1U);
        BOOST_CHECK_EQUAL(reg.pending.front().score, score);
        CheckUndo(before, persisted);
    }
}

BOOST_AUTO_TEST_CASE(authorization_and_same_block_reopening)
{
    const uint256 id = RegistrationId(NETWORK, PROFILE.slot, OPENING, 0);
    State state = Funded(id);
    auto& reg = state.registrations.at(id);
    ApplyCoinbase(state, NETWORK, uint256{8}, 8090, {Output(Withdrawal(id, 8089, 0))});
    BOOST_REQUIRE_EQUAL(reg.pending.size(), 1U);
    const auto support = Output(Vote{id, Choice::SUPPORT, reg.pending.front().id});
    // Seed the last two voting blocks of an uninterrupted approval.
    constexpr uint32_t approval{8090 + APPROVAL_SCORE};
    constexpr uint32_t last_payout{approval + PAYOUT_WINDOW};
    reg.pending.front().score = APPROVAL_SCORE - 2;
    const Bundle losing = Withdrawal(id, approval - 2, 1);
    ApplyCoinbase(state, NETWORK, uint256{9}, approval - 1, {support, Output(losing)});
    BOOST_REQUIRE_EQUAL(reg.pending.size(), 2U);
    const State prior = state;
    const auto fresh = Output(Withdrawal(id, approval - 1, 2));
    ApplyCoinbase(state, NETWORK, uint256{10}, approval, {fresh, support});
    BOOST_REQUIRE(reg.authorized.has_value());
    CheckUndo(prior, state);
    // Only the losing rival needs its payload stored. The winner remains in the view.
    const Undo approval_undo = MakeUndo(prior, state);
    BOOST_REQUIRE(approval_undo.changed.at(id).contest.has_value());
    BOOST_CHECK_EQUAL(approval_undo.changed.at(id).contest->removed.size(), 1U);
    BOOST_CHECK(reg.pending.empty());
    BOOST_CHECK_EQUAL(reg.closed.at(last_payout - 2).count(losing.entries[0].id), 1U);
    BOOST_CHECK(!CanPay(*reg.authorized, approval));
    BOOST_CHECK(CanPay(*reg.authorized, approval + 1));
    BOOST_CHECK(CanPay(*reg.authorized, last_payout));
    BOOST_CHECK(!CanPay(*reg.authorized, last_payout + 1));

    State paid = RoundTrip(state);
    auto& settled = paid.registrations.at(id);
    settled.escrow -= settled.authorized->payload->payout + settled.authorized->payload->fee;
    settled.outpoint = COutPoint(uint256{11}, 1);
    ApplyCoinbase(paid, NETWORK, uint256{11}, approval + 1, {fresh}, {id});
    BOOST_CHECK(!settled.authorized && settled.pending.empty());
    CheckUndo(state, paid);
    ApplyCoinbase(paid, NETWORK, uint256{12}, approval + 2, {Output(losing), fresh});
    BOOST_REQUIRE_EQUAL(settled.pending.size(), 1U);
    BOOST_CHECK_EQUAL(settled.pending[0].origin.index, 1U);

    const State authorized = state;
    const auto last = Output(Withdrawal(id, approval + 1, 3));
    ApplyCoinbase(state, NETWORK, uint256{13}, last_payout, {last});
    BOOST_CHECK(!reg.authorized && reg.pending.empty() && reg.closed.empty());
    CheckUndo(authorized, state);
    ApplyCoinbase(state, NETWORK, uint256{14}, last_payout + 1, {fresh, last});
    BOOST_REQUIRE_EQUAL(reg.pending.size(), 1U);
    BOOST_CHECK_EQUAL(reg.pending[0].origin.index, 1U);
}

BOOST_AUTO_TEST_CASE(capacity_after_early_rejection_and_last_vote)
{
    const uint256 id = RegistrationId(NETWORK, PROFILE.slot, OPENING, 0);
    State state = Funded(id);
    for (uint8_t i = 0; i < 8; ++i) {
        ApplyCoinbase(state, NETWORK, uint256{static_cast<uint8_t>(10 + i)}, 8090 + i,
                      {Output(Withdrawal(id, 8089, i))});
    }
    auto& pending = state.registrations.at(id).pending;
    BOOST_REQUIRE_EQUAL(pending.size(), 8U);
    // Only the oldest proposal needs a positive score at this height.
    constexpr uint32_t cutoff{8090 + VOTING_WINDOW - APPROVAL_SCORE + 1};
    const auto next = Output(Withdrawal(id, cutoff - 1, 9));
    pending.front().score = 1;
    State fork = state;
    ApplyCoinbase(state, NETWORK, uint256{20}, cutoff, {next});
    BOOST_CHECK_EQUAL(pending.back().origin.height, 8097U);
    ApplyCoinbase(fork, NETWORK, uint256{20}, cutoff, {next, Output(Vote{id, Choice::OPPOSE, std::nullopt})});
    const auto& replacement = fork.registrations.at(id).pending;
    BOOST_REQUIRE_EQUAL(replacement.size(), 8U);
    BOOST_CHECK_EQUAL(replacement.back().origin.height, cutoff);

    // At the last possible vote, support wins before expiry.
    pending.resize(1);
    pending.front().score = APPROVAL_SCORE - 1;
    const auto final_vote = Output(Vote{id, Choice::SUPPORT, pending.front().id});
    const auto fresh = Output(Withdrawal(id, 54169, 10));
    State expired = state;
    ApplyCoinbase(state, NETWORK, uint256{21}, 54170, {fresh, final_vote});
    BOOST_CHECK(state.registrations.at(id).authorized.has_value());
    BOOST_CHECK(pending.empty());
    ApplyCoinbase(expired, NETWORK, uint256{22}, 54170, {fresh});
    const auto& reopened = expired.registrations.at(id);
    BOOST_CHECK(!reopened.authorized);
    BOOST_REQUIRE_EQUAL(reopened.pending.size(), 1U);
    BOOST_CHECK_EQUAL(reopened.pending.front().origin.height, 54170U);
}

BOOST_AUTO_TEST_CASE(saturated_registrations_score_only_undo)
{
    // Construct the post-admission view directly. Spread maximum-size
    // bundles across blocks, respecting the 65,536 byte coinbase budget.
    State state;
    size_t payload_size{0};
    const auto destination = CScript() << OP_0 << std::vector<unsigned char>(32, 0x42);
    for (uint32_t slot = 0; slot < 256; ++slot) {
        const uint256 id = RegistrationId(NETWORK, slot, OPENING, slot);
        auto& reg = state.registrations[id];
        reg = Funded(id).registrations.at(id);
        reg.proposal.slot = slot;
        reg.proposal.genesis = (HashWriter{} << slot).GetHash();
        reg.origin.index = slot;
        reg.outpoint.n = slot;
        for (uint32_t round = 0; round < MAX_PENDING; ++round) {
            const auto height = 8100 + round * 37 + slot / 7;
            const Origin origin{(HashWriter{} << height).GetHash(), slot % 7, height};
            Bundle bundle{id, {}, MAX_REQUESTS * 1000, MAX_REQUESTS};
            for (uint32_t i = 0; i < MAX_REQUESTS; ++i) {
                const Terms terms{uint256{static_cast<uint8_t>(i + 1)}, round, height - 1, destination, 1000, 1};
                bundle.entries.push_back({RequestId(id, terms), terms});
            }
            std::sort(bundle.entries.begin(), bundle.entries.end(), [](const Entry& a, const Entry& b) { return a.id < b.id; });
            payload_size += EncodeMessage(bundle).size();
            reg.pending.push_back({BundleId(id, origin.block, origin.index), origin, std::make_shared<const Bundle>(std::move(bundle))});
        }
    }
    BOOST_CHECK_EQUAL(payload_size, 256U * 8 * 8183);
    State child = RoundTrip(state);
    std::vector<CTxOut> votes;
    for (const auto& [id, reg] : child.registrations) {
        votes.push_back(Output(Vote{id, Choice::SUPPORT, reg.pending.front().id}));
    }
    ApplyCoinbase(child, NETWORK, (HashWriter{} << uint32_t{8500}).GetHash(), 8500, votes);
    const auto undo = MakeUndo(state, child);
    BOOST_REQUIRE_EQUAL(undo.changed.size(), 256U);
    for (const auto& [id, delta] : undo.changed) {
        BOOST_CHECK(!delta.contest);
        BOOST_CHECK_EQUAL(delta.scores.size(), 1U);
        BOOST_CHECK_EQUAL(child.registrations.at(id).pending.front().score, 1U);
    }
    BOOST_CHECK_LT(GetSerializeSize(undo), 256U * 100);

    // Keep a run of score changes dirty. The encoded deltas omit both
    // the map nodes and the unused inline fields of RegistrationUndo.
    size_t per_block = memusage::DynamicUsage(undo.changed);
    for (const auto& [id, delta] : undo.changed) per_block += memusage::DynamicUsage(delta.scores);
    Batch changes;
    changes.tip = std::make_shared<const Snapshot>();
    constexpr uint32_t count{128};
    for (uint32_t i = 0; i < count; ++i) {
        changes.SetUndo((HashWriter{} << i).GetHash(), UndoRecord{OPENING, int32_t(8500 + i), undo, {}});
    }
    BOOST_CHECK_EQUAL(changes.undo_usage, count * per_block);
    CCoinsView base;
    CCoinsViewCache cache{&base};
    CCoinsMap coins;
    const size_t initial = cache.DynamicMemoryUsage();
    BOOST_REQUIRE(cache.BatchWrite(coins, changes.tip->block, nullptr, &changes));
    const size_t peak = cache.DynamicMemoryUsage();
    BOOST_CHECK_GE(peak - initial, count * per_block + memusage::DynamicUsage(changes.undo));
    for (const auto& [block, value] : changes.undo) cache.PruneLIP005Undo(block);
    BOOST_CHECK_EQUAL(peak - cache.DynamicMemoryUsage(), count * per_block);

    BOOST_REQUIRE(ApplyUndo(child, undo));
    BOOST_CHECK(MakeUndo(state, child).changed.empty());
}

BOOST_AUTO_TEST_CASE(undo_allocations_replaced_and_erased)
{
    const uint256 id{3};
    UndoRecord record;
    auto& change = record.undo.changed[id];
    change.closed[8000].insert(uint256{4});
    auto& contest = change.contest.emplace();
    const auto bundle = std::make_shared<const Bundle>(Withdrawal(id, 8100, 0));
    contest.pending.reserve(MAX_PENDING);
    contest.pending.emplace_back(uint256{5}, 1);
    contest.removed.push_back({uint256{5}, {}, bundle});
    const size_t nested = memusage::DynamicUsage(record.undo.changed) +
                          memusage::DynamicUsage(change.closed) + memusage::DynamicUsage(change.closed.at(8000)) +
                          memusage::DynamicUsage(contest.pending) + memusage::DynamicUsage(contest.removed) +
                          memusage::DynamicUsage(bundle) + memusage::DynamicUsage(bundle->entries);
    Batch batch;
    batch.SetUndo(OPENING, std::move(record));
    BOOST_CHECK_GE(batch.undo_usage, nested);

    UndoRecord replacement;
    replacement.undo.removed = Funded(id).registrations;
    auto& reg = replacement.undo.removed.at(id);
    reg.authorized = BundleState{uint256{6}, {}, bundle};
    const size_t removed = memusage::DynamicUsage(replacement.undo.removed) +
                           memusage::DynamicUsage(bundle) + memusage::DynamicUsage(bundle->entries);
    batch.SetUndo(OPENING, std::move(replacement));
    BOOST_CHECK_GE(batch.undo_usage, removed);
    batch.SetUndo(OPENING, std::nullopt);
    batch.SetUndo(OPENING, std::nullopt);
    BOOST_CHECK_EQUAL(batch.undo_usage, 0U);
}

BOOST_AUTO_TEST_SUITE_END()
