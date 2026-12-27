// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <consensus/lip005_tx.h>
#include <core_io.h>
#include <hash.h>
#include <interfaces/chain.h>
#include <key.h>
#include <node/psbt.h>
#include <psbt.h>
#include <script/standard.h>
#include <streams.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>

namespace {
using namespace lip005;

// All identifiers and scripts below use the wire byte order in doc/lips/vectors.json.
const uint256 ID{ParseHex("1db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e7998577")};
const uint256 RECIPIENT{ParseHex("1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262")};
const uint256 NETWORK{ParseHex("f916c456fc51df627885d7d674ed02dc88a225adb3f02ad13eb4938ff3270853")};
const uint256 FUNDING_TXID{std::vector<unsigned char>(32, 5)};
const CScript P2WSH = CScript() << OP_0 << ParseHex("4ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260");
const CScript P2WPKH = CScript() << OP_0 << std::vector<unsigned char>(20, 1);
constexpr CAmount DEBIT{10 * COIN + COIN / 100};
const uint256 BUNDLE_BLOCK{ParseHex("f4b9182f5e6a2825da1450792643bf0d04e1a50de09b0622dc23cac8fe92f47d")};

uint256 BlockId(uint32_t height)
{
    // Use the fixture hashes at the reference heights and distinct synthetic
    // blocks elsewhere. This test drives the peg view, without mining headers.
    switch (height) {
    case 1: return uint256{ParseHex("9e5adff48121c5ff038ed3d00ae338fc0de6376ebe764fea7db1c306d6f02666")};
    case 8089: return uint256{ParseHex("958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f9")};
    case 8090: return BUNDLE_BLOCK;
    case 60691: return uint256{ParseHex("d8dadf916758a036943411f00ded396c7e854de65050b7f00c90ec50e04100c5")};
    default: return (HashWriter{} << height).GetHash();
    }
}

CTxOut Proposal(uint32_t reference)
{
    const CScript destination = CScript() << OP_0 << ParseHex("e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca93564");
    const Terms terms{RECIPIENT, 0, reference, destination, 10 * COIN, COIN / 100};
    return CTxOut(0, EncodeScript(Bundle{ID, {{RequestId(ID, terms), terms}}, terms.net, terms.share}));
}

struct TreasurySetup : BasicTestingSetup {
    CCoinsView base;
    CCoinsViewCache inputs{&base};
    State active;

    TreasurySetup()
    {
        auto& reg = active.registrations[ID];
        reg.proposal = Register{7, "Regtest", uint256{3}, uint256{4}, 1, true};
        reg.origin = {BlockId(1), 1, 1};
        reg.status = Status::ACTIVE;
        reg.activation = uint256{5};
        reg.activation_height = 8065;
    }

    CTxIn Fund(uint32_t index, const CScript& script = P2WSH, CAmount amount = 100 * COIN + 1000)
    {
        CTxIn input{COutPoint(FUNDING_TXID, index)};
        input.scriptWitness.stack = {{OP_TRUE}};
        inputs.AddCoin(input.prevout, Coin(CTxOut(amount, script), 1, false), false);
        return input;
    }

    CMutableTransaction MakeDeposit(uint32_t index, CAmount balance, const COutPoint& previous = {},
                                    const uint256& id = ID)
    {
        CMutableTransaction tx;
        if (!previous.IsNull()) tx.vin.emplace_back(previous);
        tx.vin.push_back(Fund(index));
        tx.vout.emplace_back(balance, TreasuryScript(id));
        tx.vout.emplace_back(0, EncodeScript(Deposit{id, RECIPIENT}));
        return tx;
    }

    void Authorize(State& state)
    {
        ApplyCoinbase(state, NETWORK, BUNDLE_BLOCK, 8090, {CTxOut(1, P2WSH), Proposal(8089)});
        auto& reg = state.registrations.at(ID);
        BOOST_REQUIRE_EQUAL(reg.pending.size(), 1U);
        auto& bundle = reg.pending.front();
        BOOST_CHECK_EQUAL(HexStr(bundle.id), "a8955f6b06291adaca2acab24cdf56274645c3d3013720c0aa532b969aa5834b");
        bundle.score = APPROVAL_SCORE - 1;
        const Vote vote{ID, Choice::SUPPORT, bundle.id};
        ApplyCoinbase(state, NETWORK, uint256{6}, 60690, {CTxOut(0, EncodeScript(vote))});
        BOOST_REQUIRE(reg.authorized.has_value());
    }
};

BOOST_FIXTURE_TEST_SUITE(lip005_tx_tests, TreasurySetup)

BOOST_AUTO_TEST_CASE(v3_deposit_and_payout)
{
    State lifecycle;
    const Register proposal{7, "Regtest",
        uint256{ParseHex("d7a9d7fffaab69d7089426c1c8c69500c532714adf7b262ec62cecf575dc8c3e")},
        uint256{ParseHex("52c16d6f14cbe2c3dafc2b3b60ef175498e01e52303bd4fc9b2e24ad2e519c97")}, 1, true};
    const CTxOut reward{1, P2WSH};
    ApplyCoinbase(lifecycle, NETWORK, BlockId(1), 1, {reward, CTxOut(0, EncodeScript(proposal))});
    BOOST_REQUIRE(lifecycle.registrations.count(ID));
    const auto acknowledgment = Acknowledge{LifecycleId(Action::ACTIVATE, ID, BlockId(1), 1)};
    const std::vector<CTxOut> ack{reward, CTxOut(0, EncodeScript(acknowledgment))};
    const std::vector<CTxOut> quiet{reward};
    for (uint32_t h = 2; h <= 8064; ++h) ApplyCoinbase(lifecycle, NETWORK, BlockId(h), h, h <= 4034 ? ack : quiet);
    BOOST_REQUIRE(lifecycle.registrations.at(ID).vote);
    BOOST_CHECK_EQUAL(lifecycle.registrations.at(ID).vote->approvals, 4033U);
    BOOST_CHECK(lifecycle.registrations.at(ID).status == Status::PROPOSED);
    ApplyCoinbase(lifecycle, NETWORK, BlockId(8065), 8065, quiet);
    BOOST_REQUIRE(lifecycle.registrations.at(ID).status == Status::ACTIVE);
    BOOST_CHECK_EQUAL(lifecycle.registrations.at(ID).activation_height, 8065U);

    const CTransaction deposit{MakeDeposit(0, 100 * COIN)};
    BOOST_CHECK_EQUAL(EncodeHexTx(deposit),
        "0200000000010105050505050505050505050505050505050505050505050505050505050505050000000000ffffffff0200e40b540200000024b7201db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e799857775510000000000000000486a464c49503501041db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e79985771863143c14c5166804bd19203356da136c985678cd4d27a1b8c632960490326201015100000000");
    BOOST_CHECK_EQUAL(HexStr(deposit.GetHash()), "a22e77146e3ff0566bc81f8c55312aabc03cb8406c5be11842ce723897380f5c");
    BlockView first(lifecycle, 8066);
    std::optional<uint256> operation;
    BOOST_REQUIRE(first.Apply(deposit, &inputs, &operation));
    BOOST_CHECK(operation == ID);
    State funded = std::move(first).Finish(NETWORK, BlockId(8066), quiet);
    BOOST_CHECK(lifecycle.registrations.at(ID).outpoint.IsNull());
    BOOST_REQUIRE(inputs.SpendCoin(deposit.vin.front().prevout));
    const auto& reg = funded.registrations.at(ID);
    BOOST_CHECK(reg.outpoint == COutPoint(deposit.GetHash(), 0));
    BOOST_CHECK_EQUAL(reg.escrow, 100 * COIN);
    BOOST_CHECK(!CheckTreasuries(funded, inputs));
    inputs.AddCoin(reg.outpoint, Coin(deposit.vout[0], 8066, false), false);
    BOOST_CHECK(CheckTreasuries(funded, inputs));
    BOOST_CHECK(!CreatePayout(ID, reg, 60691));

    for (uint32_t h = 8067; h <= 8089; ++h) ApplyCoinbase(funded, NETWORK, BlockId(h), h, quiet);
    ApplyCoinbase(funded, NETWORK, BlockId(8090), 8090, {reward, Proposal(8089)});
    BOOST_REQUIRE_EQUAL(reg.pending.size(), 1U);
    const State admitted = funded;
    const uint256 bundle_id = reg.pending.front().id;
    BOOST_CHECK_EQUAL(HexStr(bundle_id), "a8955f6b06291adaca2acab24cdf56274645c3d3013720c0aa532b969aa5834b");
    const std::vector<CTxOut> support{reward, CTxOut(0, EncodeScript(Vote{ID, Choice::SUPPORT, bundle_id}))};
    BOOST_CHECK_EQUAL(HexStr(support.back().scriptPubKey),
        "6a474c49503501061db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e799857701a8955f6b06291adaca2acab24cdf56274645c3d3013720c0aa532b969aa5834b");

    // Keep the actual serialized journal through every single-score change.
    // Two IDs, one uint32 and eight one-byte lengths/presence flags.
    constexpr size_t SCORE_UNDO_BYTES{76};
    CDataStream journal{SER_DISK, 0};
    journal.reserve(52599 * SCORE_UNDO_BYTES);
    for (uint32_t h = 8091; h <= 60689; ++h) {
        const State parent = funded;
        ApplyCoinbase(funded, NETWORK, BlockId(h), h, support);
        if (reg.authorized || reg.pending.size() != 1 || reg.pending[0].score != h - 8090) {
            BOOST_FAIL("Unexpected pending score at Litecoin height " << h);
        }
        journal << MakeUndo(parent, funded);
    }
    BOOST_REQUIRE_EQUAL(journal.size(), 52599 * SCORE_UNDO_BYTES);
    const State before_approval = funded;
    BOOST_CHECK(!CreatePayout(ID, reg, 60690));
    ApplyCoinbase(funded, NETWORK, BlockId(60690), 60690, support);
    BOOST_REQUIRE(reg.authorized);
    BOOST_CHECK(reg.pending.empty());
    BOOST_CHECK(reg.authorized->id == bundle_id);
    BOOST_CHECK_EQUAL(reg.authorized->score, 52600U);
    BOOST_CHECK_EQUAL(reg.authorized->approved_height, 60690U);
    BOOST_CHECK(!CreatePayout(ID, reg, 60690));
    BOOST_CHECK(CreatePayout(ID, reg, 68754).has_value());
    BOOST_CHECK(!CreatePayout(ID, reg, 68755));
    const auto tx = CreatePayout(ID, reg, 60691);
    BOOST_REQUIRE(tx.has_value());
    const CTransaction payout{*tx};
    BOOST_CHECK_EQUAL(EncodeHexTx(payout),
        "0200000001a22e77146e3ff0566bc81f8c55312aabc03cb8406c5be11842ce723897380f5c0000000000ffffffff0200ca9a3b00000000220020e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca93564c0d761180200000024b7201db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e7998577755100000000");
    BOOST_CHECK_EQUAL(HexStr(payout.GetHash()), "5188ec478ed8295596be1d6b2af0493df55e1a0f09220cfbc9c76e99275e7c71");

    BlockView settlement(funded, 60691);
    BOOST_REQUIRE(settlement.Apply(payout, &inputs, &operation));
    BOOST_CHECK(operation == ID);
    std::vector<uint32_t> accepted;
    const State paid = std::move(settlement).Finish(NETWORK, BlockId(60691), {reward, Proposal(60690)}, &accepted);
    BOOST_REQUIRE(inputs.SpendCoin(reg.outpoint));
    BOOST_CHECK(accepted.empty()); // Authorization at block start excludes a replacement proposal.
    const auto& result = paid.registrations.at(ID);
    BOOST_CHECK_EQUAL(result.escrow, 8999000000LL);
    BOOST_CHECK(result.outpoint == COutPoint(payout.GetHash(), 1));
    BOOST_CHECK(!result.authorized && result.pending.empty());
    BOOST_CHECK(reg.authorized.has_value());
    BOOST_CHECK_EQUAL(reg.escrow - payout.GetValueOut(), COIN / 100);
    inputs.AddCoin(result.outpoint, Coin(CTxOut(result.escrow - 1, TreasuryScript(ID)), 60691, false), false);
    BOOST_CHECK(!CheckTreasuries(paid, inputs));
    inputs.AddCoin(result.outpoint, Coin(CTxOut(result.escrow, TreasuryScript(uint256{9})), 60691, false), true);
    BOOST_CHECK(!CheckTreasuries(paid, inputs));
    inputs.AddCoin(result.outpoint, Coin(payout.vout[1], 60691, false), true);
    BOOST_CHECK(CheckTreasuries(paid, inputs));

    // Disconnect the payout and restore its authorization, then disconnect
    // the approving block and every earlier vote back to the original bundle.
    State restored = paid;
    CDataStream structural{SER_DISK, 0};
    structural << MakeUndo(funded, paid) << MakeUndo(before_approval, funded);
    Undo undo;
    structural >> undo;
    BOOST_REQUIRE(ApplyUndo(restored, undo));
    BOOST_REQUIRE(inputs.SpendCoin(result.outpoint));
    inputs.AddCoin(reg.outpoint, Coin(deposit.vout[0], 8066, false), false);
    BOOST_CHECK(CheckTreasuries(restored, inputs));
    BOOST_CHECK((HashWriter{} << restored).GetHash() == (HashWriter{} << funded).GetHash());
    BOOST_CHECK(BlockView(restored, 60691).Apply(payout, &inputs));
    structural >> undo;
    BOOST_REQUIRE(structural.empty());
    BOOST_REQUIRE(ApplyUndo(restored, undo));
    BOOST_CHECK((HashWriter{} << restored).GetHash() == (HashWriter{} << before_approval).GetHash());
    while (!journal.empty()) {
        const size_t offset = journal.size() - SCORE_UNDO_BYTES;
        SpanReader record{SER_DISK, 0, {UCharCast(journal.data() + offset), SCORE_UNDO_BYTES}};
        record >> undo;
        if (!record.empty() || !ApplyUndo(restored, undo) ||
            restored.registrations.at(ID).pending.at(0).score != offset / SCORE_UNDO_BYTES) {
            BOOST_FAIL("Invalid score undo at byte offset " << offset);
        }
        journal.resize(offset);
    }
    BOOST_CHECK((HashWriter{} << restored).GetHash() == (HashWriter{} << admitted).GetHash());

    // An alternative branch withholds the deciding vote until the final
    // voting block, 8,090 + 105,200. One more abstention must expire it.
    State delayed = before_approval;
    const auto alternate = [](uint32_t h) { return (HashWriter{} << uint8_t{1} << h).GetHash(); };
    for (uint32_t h = 60690; h < 113290; ++h) ApplyCoinbase(delayed, NETWORK, alternate(h), h, quiet);
    BOOST_REQUIRE_EQUAL(delayed.registrations.at(ID).pending.at(0).score, 52599U);
    State expired = delayed;
    ApplyCoinbase(expired, NETWORK, alternate(113290), 113290, quiet);
    BOOST_CHECK(expired.registrations.at(ID).pending.empty());
    BOOST_CHECK(!expired.registrations.at(ID).authorized);
    ApplyCoinbase(delayed, NETWORK, BlockId(113290), 113290, support);
    const auto& last = delayed.registrations.at(ID);
    BOOST_REQUIRE(last.authorized);
    BOOST_CHECK_EQUAL(last.authorized->approved_height, 113290U);
    BOOST_CHECK(!CreatePayout(ID, last, 113290));
    BOOST_CHECK(CreatePayout(ID, last, 113291).has_value());
}

BOOST_AUTO_TEST_CASE(deposit_template_and_registration)
{
    const auto good = MakeDeposit(0, 100 * COIN);
    const CTransaction deposit{good};
    BOOST_CHECK(!BlockView(State{}, 8066).Apply(deposit, &inputs));
    for (auto status : {Status::PROPOSED, Status::RETIRING}) {
        auto closed = active;
        closed.registrations.at(ID).status = status;
        BOOST_CHECK(!BlockView(closed, 8066).Apply(deposit, &inputs));
    }

    BlockView view(active, 8066);
    auto accepts = [&](auto change) {
        auto tx = good;
        change(tx);
        return view.Apply(CTransaction{tx}, &inputs);
    };
    BOOST_CHECK(!accepts([](auto& tx) { tx.nVersion = 1; }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.nLockTime = 1; }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.m_hogEx = true; }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vin[0].prevout.SetNull(); }));
    BOOST_CHECK(!accepts([](auto& tx) { --tx.vin[0].nSequence; }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vin[0].scriptSig << OP_TRUE; }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vin[0].scriptWitness.stack.clear(); }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vin[0].prevout.n = 90; })); // Absent funding coin.
    BOOST_CHECK(!accepts([&](auto& tx) { tx.vin[0] = Fund(91, CScript() << OP_TRUE); }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout[0].nValue = 0; }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout[1].nValue = 1; }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout[1].scriptPubKey = EncodeScript(Deposit{uint256{9}, RECIPIENT}); }));
    BOOST_CHECK(!accepts([](auto& tx) { std::fill_n(tx.vout[1].scriptPubKey.end() - 32, 32, 0); }));
    BOOST_CHECK(!accepts([](auto& tx) { std::swap(tx.vout[0], tx.vout[1]); }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout.push_back(tx.vout[0]); }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout.emplace_back(0, P2WPKH); }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout.emplace_back(1, CScript() << OP_TRUE); }));

    auto tx = good;
    tx.vout.emplace_back(500, P2WPKH);
    for (uint32_t i = 1; i <= 16; ++i) tx.vin.push_back(Fund(i, P2WPKH));
    BOOST_CHECK(!view.Apply(CTransaction{tx}, &inputs));
    tx.vin.pop_back();
    BOOST_REQUIRE(view.Apply(CTransaction{tx}, &inputs));
    // The other first deposit has no shared inputs, but now needs the current treasury.
    BOOST_CHECK(!view.Apply(CTransaction{MakeDeposit(17, 100 * COIN)}, &inputs));
}

BOOST_AUTO_TEST_CASE(unauthorized_and_ordered_spends)
{
    auto& reg = active.registrations.at(ID);
    reg.outpoint = COutPoint(uint256{10}, 0);
    reg.escrow = 100 * COIN;
    inputs.AddCoin(reg.outpoint, Coin(CTxOut(reg.escrow, TreasuryScript(ID)), 8066, false), false);
    CMutableTransaction ordinary;
    ordinary.vin.emplace_back(reg.outpoint);
    ordinary.vout.emplace_back(COIN, P2WPKH);
    std::optional<uint256> operation{ID};
    BOOST_CHECK(BlockView(State{}, 60691).Apply(CTransaction{ordinary}, &inputs, &operation));
    BOOST_CHECK(!operation); // Untracked preactivation lookalike.
    BOOST_CHECK(!BlockView(active, 60691).Apply(CTransaction{ordinary}, &inputs));

    const State unauthorized = active;
    Authorize(active);
    const auto payout = CreatePayout(ID, reg, 60691);
    BOOST_REQUIRE(payout.has_value());
    const CTransaction original{*payout};
    BOOST_CHECK(!BlockView(unauthorized, 60691).Apply(original, &inputs));
    BOOST_CHECK(!BlockView(active, 60690).Apply(original, &inputs));
    BOOST_CHECK(!BlockView(active, 68755).Apply(original, &inputs));
    BOOST_CHECK(BlockView(active, 68754).Apply(original, &inputs));

    BlockView view(active, 60691);
    auto accepts = [&](auto change) {
        auto tx = *payout;
        change(tx);
        return view.Apply(CTransaction{tx}, &inputs);
    };
    BOOST_CHECK(!accepts([](auto& tx) { --tx.vout[0].nValue; }));
    BOOST_CHECK(!accepts([](auto& tx) { --tx.vout[1].nValue; }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout[0].scriptPubKey = P2WPKH; }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout[1].scriptPubKey = TreasuryScript(uint256{9}); }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout.pop_back(); }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vout.emplace_back(1, P2WSH); }));
    BOOST_CHECK(!accepts([](auto& tx) { tx.vin[0].scriptWitness.stack = {{OP_TRUE}}; }));
    BOOST_CHECK(!accepts([&](auto& tx) { tx.vin.push_back(Fund(1)); }));

    const auto topup = MakeDeposit(2, 110 * COIN, reg.outpoint);
    auto bad = topup;
    std::swap(bad.vin[0], bad.vin[1]);
    BOOST_CHECK(!view.Apply(CTransaction{bad}, &inputs));
    bad = topup;
    bad.vout[0].nValue = reg.escrow;
    BOOST_CHECK(!view.Apply(CTransaction{bad}, &inputs));
    BOOST_REQUIRE(view.Apply(CTransaction{topup}, &inputs));
    BOOST_CHECK(!view.Apply(original, &inputs)); // Stale treasury and balance.
    auto updated = *payout;
    updated.vin[0].prevout = COutPoint(topup.GetHash(), 0);
    updated.vout[1].nValue += 10 * COIN;
    BOOST_REQUIRE(view.Apply(CTransaction{updated}, &inputs));
    const COutPoint last(updated.GetHash(), 1);
    updated.vin[0].prevout = last;
    updated.vout[1].nValue -= DEBIT;
    BOOST_CHECK(!view.Apply(CTransaction{updated}, &inputs)); // Same authorization, new outpoint.
    auto settled = std::move(view).Finish(NETWORK, uint256{11}, {});
    BOOST_CHECK_EQUAL(settled.registrations.at(ID).escrow, 110 * COIN - DEBIT);
    BOOST_CHECK(settled.registrations.at(ID).outpoint == last);
    BOOST_REQUIRE(ApplyUndo(settled, MakeUndo(active, settled)));
    BOOST_CHECK(settled.registrations.at(ID).outpoint == reg.outpoint);
    BOOST_CHECK_EQUAL(settled.registrations.at(ID).escrow, reg.escrow);
    BOOST_CHECK(settled.registrations.at(ID).authorized.has_value());
}

BOOST_AUTO_TEST_CASE(payout_during_retirement_vote)
{
    auto& reg = active.registrations.at(ID);
    reg.outpoint = COutPoint(uint256{10}, 0);
    reg.escrow = 100 * COIN;
    Authorize(active);
    ApplyCoinbase(active, NETWORK, BlockId(60691), 60691, {CTxOut(0, EncodeScript(Retire{ID}))});
    BOOST_REQUIRE(reg.vote);
    const auto vote = reg.vote->id;
    const auto payout = CreatePayout(ID, reg, 60692);
    BOOST_REQUIRE(payout);
    BlockView view(active, 60692);
    BOOST_REQUIRE(view.Apply(CTransaction{*payout}, &inputs));
    const auto after = std::move(view).Finish(NETWORK, BlockId(60692), {CTxOut(0, EncodeScript(Acknowledge{vote}))});
    const auto& paid = after.registrations.at(ID);
    BOOST_REQUIRE(paid.vote);
    BOOST_CHECK(paid.vote->id == vote);
    BOOST_CHECK_EQUAL(paid.vote->approvals, 1U);
    BOOST_CHECK(paid.status == Status::ACTIVE);
    BOOST_CHECK(!paid.authorized);
    BOOST_CHECK_EQUAL(paid.escrow, 100 * COIN - DEBIT);
}

BOOST_AUTO_TEST_CASE(empty_treasury_and_per_registration_deposit_limit)
{
    auto& reg = active.registrations.at(ID);
    reg.outpoint = COutPoint(uint256{10}, 0);
    reg.escrow = DEBIT;
    Authorize(active);
    const auto payout = CreatePayout(ID, reg, 60691);
    BOOST_REQUIRE(payout.has_value());
    BOOST_REQUIRE_EQUAL(payout->vout.size(), 1U);
    auto zero = *payout;
    zero.vout.emplace_back(0, TreasuryScript(ID));
    BOOST_CHECK(!BlockView(active, 60691).Apply(CTransaction{zero}, &inputs));

    auto retiring = active;
    retiring.registrations.at(ID).status = Status::RETIRING;
    BlockView closing(retiring, 60691);
    BOOST_REQUIRE(closing.Apply(CTransaction{*payout}, &inputs));
    BOOST_CHECK(std::move(closing).Finish(NETWORK, uint256{11}, {}).registrations.empty());

    const uint256 other{9};
    auto& second = active.registrations[other];
    second.status = Status::ACTIVE;
    second.proposal = Register{8, "Second", uint256{10}, uint256{4}, 1, false};
    BlockView view(active, 60691);
    BOOST_REQUIRE(view.Apply(CTransaction{*payout}, &inputs));
    COutPoint previous;
    for (uint32_t i = 1; i <= 64; ++i) {
        const CTransaction deposit{MakeDeposit(i, i * COIN, previous)};
        BOOST_REQUIRE(view.Apply(deposit, &inputs));
        previous = COutPoint(deposit.GetHash(), 0);
        if (i == 32) BOOST_REQUIRE(view.Apply(CTransaction{MakeDeposit(0, COIN, {}, other)}, &inputs));
    }
    const CTransaction excess{MakeDeposit(65, 65 * COIN, previous)};
    BOOST_CHECK(!view.Apply(excess, &inputs));
    const State after = std::move(view).Finish(NETWORK, uint256{11}, {});
    BOOST_CHECK_EQUAL(after.registrations.at(ID).escrow, 64 * COIN);
    BOOST_CHECK_EQUAL(after.registrations.at(other).escrow, COIN);
    BOOST_CHECK(!after.registrations.at(ID).authorized);
    BOOST_CHECK(BlockView(after, 60692).Apply(excess, &inputs));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(lip005_signing_tests)

BOOST_AUTO_TEST_CASE(raw_and_psbt_topup)
{
    TestChain100Setup setup{CBaseChainParams::REGTEST, {"-lip005height=1"}};
    auto* chain = setup.m_node.chain.get();
    auto& manager = *setup.m_node.chainman;
    CKey key;
    key.MakeNewKey(true);
    FillableSigningProvider keys;
    BOOST_REQUIRE(keys.AddKey(key));

    const COutPoint treasury{uint256{8}, 0};
    const CTxOut old(100 * COIN, TreasuryScript(ID));
    const CTxOut contribution(12 * COIN + 1000, GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey())));
    CMutableTransaction source;
    source.vin.emplace_back(COutPoint{uint256{9}, 1});
    source.vout.push_back(contribution);
    const COutPoint funding{source.GetHash(), 0};
    std::map<AnyOutputID, AnyCoin> coins;
    coins.emplace(treasury, AnyCoin(treasury, Coin(old, 3, false)));
    coins.emplace(funding, AnyCoin(funding, Coin(contribution, 3, false)));
    State state;
    auto& reg = state.registrations[ID];
    reg.proposal = {7, "Test", uint256{3}, uint256{4}, 1, true};
    reg.status = Status::ACTIVE;
    reg.outpoint = treasury;
    reg.escrow = old.nValue;
    const auto install = [&]() {
        LOCK(cs_main);
        auto& view = manager.ActiveChainstate().CoinsTip();
        const auto* tip = manager.ActiveTip();
        view.SetLIP005State(state, manager.GetConsensus().hashGenesisBlock, 1, tip->nHeight,
                            tip->GetBlockHash(), tip->pprev->GetBlockHash());
        view.AddCoin(reg.outpoint, Coin(old, 3, false), true);
        view.AddCoin(funding, Coin(contribution, 3, false), true);
    };
    install();

    CMutableTransaction tx;
    tx.vin.emplace_back(treasury);
    tx.vin.emplace_back(funding);
    tx.vout.emplace_back(110 * COIN, TreasuryScript(ID));
    tx.vout.emplace_back(0, EncodeScript(Deposit{ID, RECIPIENT}));
    tx.vout.emplace_back(2 * COIN, P2WPKH);
    std::map<int, bilingual_str> errors;
    BOOST_CHECK(!CheckLIP005RawDeposit(tx, chain, coins, SIGHASH_SINGLE, errors, false));
    BOOST_CHECK(CheckLIP005RawDeposit(tx, chain, coins, SIGHASH_ALL, errors, false));
    BOOST_CHECK(!CheckLIP005RawDeposit(tx, chain, coins, SIGHASH_ALL, errors, true));
    auto raw = tx;
    BOOST_CHECK(!SignTransaction(raw, &keys, coins, SIGHASH_ALL, errors));
    BOOST_CHECK_EQUAL(errors.size(), 1U);
    BOOST_REQUIRE(CheckLIP005RawDeposit(raw, chain, coins, SIGHASH_ALL, errors, true));
    BOOST_CHECK(errors.empty());
    BOOST_CHECK(raw.vin[0].scriptSig.empty() && raw.vin[0].scriptWitness.IsNull());
    BOOST_CHECK(!raw.vin[1].scriptWitness.IsNull());

    for (uint32_t version : {0U, 2U}) {
        PartiallySignedTransaction psbt(tx, version);
        BOOST_REQUIRE(PrepareLIP005PSBT(psbt, chain) == TransactionError::OK);
        BOOST_CHECK(psbt.inputs[0].witness_utxo == old);
        BOOST_CHECK(psbt.inputs[1].witness_utxo == contribution);
        BOOST_CHECK(!FinalizePSBT(psbt, chain));
        const auto partial = node::AnalyzePSBT(psbt, chain);
        BOOST_REQUIRE_EQUAL(partial.inputs.size(), 2U);
        BOOST_CHECK(!partial.inputs[0].is_final);
        BOOST_CHECK(partial.next != PSBTRole::EXTRACTOR);
        const auto txdata = PrecomputePSBTData(psbt);
        // An external signer can finalize an ordinary input without setting
        // the optional sighash field. Re-finalizing cannot change that witness.
        auto external = psbt;
        BOOST_REQUIRE(SignPSBTInput(keys, external, 1, &txdata, SIGHASH_NONE));
        BOOST_REQUIRE(!external.inputs[1].sighash_type);
        BOOST_REQUIRE(PSBTInputSignedAndVerified(external, 1, &txdata));
        const auto rejected = node::AnalyzePSBT(external, chain);
        BOOST_CHECK(rejected.next == PSBTRole::CREATOR);
        BOOST_CHECK(rejected.error.find("SIGHASH_ALL") != std::string::npos);
        BOOST_CHECK(!FinalizePSBT(external, chain));

        BOOST_CHECK(!SignPSBTInput(keys, psbt, 0, &txdata));
        BOOST_REQUIRE(SignPSBTInput(keys, psbt, 1, &txdata));
        BOOST_CHECK(!PSBTInputSigned(psbt.inputs[0]));
        BOOST_CHECK(!psbt.IsComplete());
        BOOST_CHECK(!FinalizePSBT(psbt));
        BOOST_CHECK(node::AnalyzePSBT(psbt).next != PSBTRole::EXTRACTOR);
        const auto analysis = node::AnalyzePSBT(psbt, chain);
        BOOST_REQUIRE_EQUAL(analysis.inputs.size(), 2U);
        BOOST_CHECK(analysis.inputs[0].is_final && analysis.inputs[1].is_final);
        BOOST_CHECK(analysis.next == PSBTRole::EXTRACTOR);
        BOOST_CHECK(analysis.estimated_vsize.has_value());
        const auto result = FinalizePSBT(psbt, chain);
        BOOST_REQUIRE(result.has_value());
        BOOST_CHECK_EQUAL(EncodeHexTx(CTransaction{*result}), EncodeHexTx(CTransaction{raw}));
        auto changed = psbt;
        --changed.inputs[0].witness_utxo.nValue;
        BOOST_CHECK(PrepareLIP005PSBT(changed, chain) == TransactionError::INVALID_PSBT);
        BOOST_CHECK(!FinalizePSBT(changed, chain));
        changed = psbt;
        changed.inputs[1].witness_utxo.SetNull();
        BOOST_CHECK(!FinalizePSBT(changed, chain));
        BOOST_CHECK(node::AnalyzePSBT(changed, chain).next == PSBTRole::UPDATER);

        // The original witness cannot finalize the revised fee, with either
        // representation of the previous output. A fresh signature can.
        auto revised_tx = tx;
        --revised_tx.vout[2].nValue;
        PartiallySignedTransaction revised(revised_tx, version);
        BOOST_REQUIRE(PrepareLIP005PSBT(revised, chain) == TransactionError::OK);
        auto stale_witness = revised;
        stale_witness.inputs[1].final_script_witness = psbt.inputs[1].final_script_witness;
        for (bool full : {false, true}) {
            if (full) {
                stale_witness.inputs[1].non_witness_utxo = MakeTransactionRef(source);
                stale_witness.inputs[1].witness_utxo.SetNull();
            }
            const auto retry = node::AnalyzePSBT(stale_witness, chain);
            BOOST_CHECK(retry.next == PSBTRole::CREATOR);
            BOOST_CHECK(retry.error.find("SIGHASH_ALL") != std::string::npos);
            BOOST_CHECK(!FinalizePSBT(stale_witness, chain));
        }
        const auto revised_data = PrecomputePSBTData(revised);
        BOOST_REQUIRE(SignPSBTInput(keys, revised, 1, &revised_data));
        BOOST_CHECK(node::AnalyzePSBT(revised, chain).next == PSBTRole::EXTRACTOR);
        BOOST_CHECK(FinalizePSBT(revised, chain).has_value());
        changed = psbt;
        changed.inputs[0].final_script_witness.stack = {{}};
        BOOST_CHECK(!FinalizePSBT(changed, chain));
        changed = psbt;
        changed.inputs[1].final_script_witness.stack.front().back() = SIGHASH_NONE;
        BOOST_CHECK(!FinalizePSBT(changed, chain));

        // A competing deposit invalidates even an already finalized top-up.
        reg.outpoint = COutPoint(uint256{10}, 0);
        install();
        const auto tip = WITH_LOCK(cs_main, return manager.ActiveTip()->GetBlockHash());
        BOOST_CHECK(chain->checkLIP005DepositHistory(ID, treasury, tip) == interfaces::Chain::LIP005DepositStatus::HOLD);
        const auto stale = node::AnalyzePSBT(psbt, chain);
        BOOST_CHECK(stale.next == PSBTRole::CREATOR);
        BOOST_CHECK(!stale.error.empty());
        BOOST_CHECK(!FinalizePSBT(psbt, chain));
        BOOST_CHECK(!CheckLIP005RawDeposit(raw, chain, coins, SIGHASH_ALL, errors, true));
        reg.outpoint = treasury;
        install();
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace
