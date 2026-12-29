// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip007_accounts.h>

#include <consensus/lip005_tx.h>
#include <primitives/block.h>
#include <streams.h>
#include <test/util/lip007.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <set>

namespace {
using namespace lip007;
using Status = AccountStatus;

constexpr uint32_t ACTIVATION{8065}, CREDIT{8089}, DEADLINE{16153}, APPROVAL{42650}, PAYMENT{42651};
constexpr CAmount INITIAL{100 * COIN}, DEBIT{1'001'000'000};

// Synthetic Litecoin links except at references frozen by vectors.json.
uint256 Reference(uint32_t height)
{
    if (height == CREDIT) return uint256{ParseHex("84fa9ffdbc8954d962fa2ba00daaf601faaa01d309dea758409efd3e65c62d5e")};
    if (height == PAYMENT) return uint256{ParseHex("ff2c5f7a0dce2feb7594702c3b7956b5818df43f48b8a908431372426fd24d18")};
    if (height == DEADLINE) return uint256{ParseHex("744f99cf911e6a38540202f1388e06cdef1742e01a5c54af7cff1d6b44593b8b")};
    uint256 hash;
    WriteLE32(hash.begin(), height);
    return hash;
}

using lip007_test::Sign;
using lip007_test::Send;

struct AccountFixture : BasicTestingSetup {
    const uint256 network{ParseHex("f916c456fc51df627885d7d674ed02dc88a225adb3f02ad13eb4938ff3270853")};
    const uint256 reg{ParseHex("33015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e07")};
    const uint256 owner{ParseHex("1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262")};
    const uint256 miner{ParseHex("b2bdf88daa94f78127b885d6e96e04c2a438d04e2c3d7dcb335c561caeca2467")};
    const uint256 request_id{ParseHex("5277d0cd6d168f3e5450a87cbfa93ad01775c8b3c9406788f23f95bfea9593aa")};
    const uint256 bundle_id{ParseHex("cca6873273f349db4828ad398d18074c3241b472ace53adb2011c30ba0fd2c3e")};
    const COutPoint deposit{uint256{ParseHex("34e5d3e331aa8208ec14bd0204463889d2de4a31c3f299a80e58933bad93955e")}, 0};
    const Bytes request = ParseHex(
        "0133015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e070279be667ef9dcbbac55a06295ce870b07029bfcdb2dce"
        "28d959f2815b16f817980000000000000000e80300000000000085004c495035010733015f2b58bd61f3400730de1c4e12ca74757d9c6e72"
        "741b1e5077e4ee630e071863143c14c5166804bd19203356da136c985678cd4d27a1b8c63296049032620000000000000000991f00002200"
        "20e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca9356400ca9a3b0000000040420f0000000000473045022100d5"
        "7701a65cca7203e276dcbed8b77feda69ee26166a6893aba2bef86003028cd02204373f1372a8b7e8d2a6f6385646e09709f183c93510a92"
        "4619a7a4c7f1dc4364");
    const Bytes cancel = ParseHex(
        "0133015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e070279be667ef9dcbbac55a06295ce870b07029bfcdb2dce"
        "28d959f2815b16f817980100000000000000000000000000000046004c495035010833015f2b58bd61f3400730de1c4e12ca74757d9c6e72"
        "741b1e5077e4ee630e075277d0cd6d168f3e5450a87cbfa93ad01775c8b3c9406788f23f95bfea9593aa46304402202e2d1dc2fd29f34fc7"
        "7a89c206b3a531a62f66d46b16f2f933653f725518658f0220474bb043de37ae9bd3abfa5835530d866be7795bb3036f2c4e8450cf8c9b9a"
        "c6");

    lip005::State activation;
    AccountState genesis;
    Profile profile;
    std::shared_ptr<const lip005::Bundle> bundle;

    AccountFixture()
    {
        auto& registration = activation.registrations[reg];
        registration.proposal = lip005::Register{7, "Regtest",
            uint256{ParseHex("eafb96f7901eddbcb5bca63d2492db06b6eafc645dfe4e275708935aacb8caa9")},
            uint256{ParseHex("7ea739c3993e11da2d30ce8111c0663b5c72ac33bb4d293cccd84fdac24e3fe9")}, 1, true};
        registration.status = lip005::Status::ACTIVE;
        registration.origin = {uint256{ParseHex("b237f9f0699d5955ffc2f79dddaa00ae862aecfd4bed9a50ac1a3cd1ded00207")}, 1, 1};
        registration.activation = Reference(ACTIVATION);
        registration.activation_height = ACTIVATION;
        const auto spec = ProfileSpec::Regtest(network);
        profile = spec.Bind(reg);
        genesis = GenesisState(spec, reg, activation).value();
        const auto tx = DecodeTransaction(request, reg).value();
        const auto& terms = std::get<lip005::Request>(tx.action).terms;
        bundle = std::make_shared<const lip005::Bundle>(
            lip005::Bundle{reg, {{request_id, terms}}, terms.net, terms.share});
    }

    PegBlock Funded(const uint256& registration, uint32_t height) const
    {
        PegBlock peg;
        peg.registration = registration;
        peg.height = height;
        peg.previous = Reference(height - 1);
        peg.hash = Reference(height);
        peg.escrow = INITIAL;
        if (height == ACTIVATION + 1) peg.operations.emplace_back(DepositCredit{deposit, owner, INITIAL});
        return peg;
    }

    const PegReader history = [this](const uint256& r, uint32_t h) { return Funded(r, h); };

    const PegReader approved = [this](const uint256& r, uint32_t h) {
        PegBlock peg = Funded(r, h);
        if (h > CREDIT && h < APPROVAL + lip005::PAYOUT_WINDOW) {
            peg.live.emplace(bundle_id, bundle);
            if (h >= APPROVAL) peg.authorized = bundle_id;
        }
        return peg;
    };

    const PegReader paid = [this](const uint256& r, uint32_t h) {
        if (h < PAYMENT) return *approved(r, h);
        PegBlock peg = Funded(r, h);
        if (h == PAYMENT) peg.operations.emplace_back(Settlement{bundle_id});
        peg.escrow -= DEBIT;
        return peg;
    };

    // These tests isolate the account stage. lip007_tests checks framing and PoW.
    Block Child(const AccountState& parent, uint32_t ref, const Transactions& txs = {}, CAmount fees = 0) const
    {
        Block block;
        block.transactions = txs;
        auto& h = block.header;
        h.registration = reg;
        h.previous = parent.id;
        h.height = parent.height + 1;
        h.time = uint64_t{h.height} * 60;
        h.target = profile.limit;
        h.reference_height = ref;
        h.reference = Reference(ref);
        h.commitment = TransactionCommitment(txs);
        h.miner = miner;
        h.fees = fees;
        return block;
    }

    Block FirstRequest(uint8_t mode = 0) const
    {
        auto first = Child(genesis, CREDIT, {request}, 1000);
        first.header.mode = mode;
        first.header.nonce = mode == 0 ? 1 : 0; // Native and AuxPoW fixtures in vectors.json.
        return first;
    }

    AccountState Connect(const AccountState& parent, const Block& block, const PegReader& reader) const
    {
        AccountState next;
        BOOST_REQUIRE(ConnectAccounts(parent, block, reader, next) == Status::VALID);
        BOOST_REQUIRE(next.Balanced());
        return next;
    }
};

BOOST_FIXTURE_TEST_SUITE(lip007_accounts_tests, AccountFixture)

BOOST_AUTO_TEST_CASE(production_manifest_and_bounds)
{
    // Independent wire-order example. These are synthetic test values.
    const uint256 net{ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")};
    const ProfileParams params{1, true, 1000, uint256S("0100"), uint256S("0fff"), 12, 2};
    const auto spec = ProfileSpec::Production(net, params);
    BOOST_REQUIRE(spec);
    BOOST_CHECK_EQUAL(spec->manifest,
        "LIP-production-v1 network=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        " lip005=1 lip007=1 accounts=v3 algorithm=1 aux=1 time=1000"
        " target=0001000000000000000000000000000000000000000000000000000000000000"
        " limit=ff0f000000000000000000000000000000000000000000000000000000000000"
        " spacing=12 epoch=2 maturity=100 request=owner-sequence minref=deciding-block nonce=branch closure=empty history=full vault-out=34560/46080");
    BOOST_CHECK_EQUAL(HexStr(spec->rules), "4a283aaa409c0410a077dc2fc3982e2e3278ca4b9412146efd0abf3f848b3d96");
    BOOST_CHECK_EQUAL(HexStr(spec->genesis), "66b28499e30ef3dbba5cdce72056845588537d84b187db35fdae58300f73f38d");
    const auto other = ProfileSpec::Production(network, params);
    BOOST_REQUIRE(other);
    BOOST_CHECK(other->rules != spec->rules && other->genesis != spec->genesis);
    auto revised = params;
    ++revised.spacing;
    const auto changed = ProfileSpec::Production(net, revised);
    BOOST_REQUIRE(changed);
    BOOST_CHECK(changed->rules != spec->rules && changed->genesis != spec->genesis);

    const auto v3 = ProfileSpec::Regtest(network);
    const auto same_work = ProfileSpec::Production(network, v3.params);
    BOOST_REQUIRE(same_work);
    BOOST_CHECK(same_work->rules != v3.rules && same_work->genesis != v3.genesis);
    BOOST_CHECK(!same_work->Matches(activation.registrations.at(reg).proposal));

    BOOST_CHECK(!ProfileSpec::Production({}, params));
    const auto invalid = [&](ProfileParams p) { return !ProfileSpec::Production(net, p); };
    auto p = params;
    p.algorithm = 3;
    BOOST_CHECK(invalid(p));
    p.algorithm = 2; // AuxPoW is only available with Scrypt.
    BOOST_CHECK(invalid(p));
    p = params;
    p.initial_target.SetNull();
    BOOST_CHECK(invalid(p));
    p = params;
    p.limit = uint256{1};
    BOOST_CHECK(invalid(p));
    p = params;
    p.epoch = 1;
    BOOST_CHECK(invalid(p));
    p = params;
    p.spacing = 3;
    BOOST_CHECK(invalid(p));
    p.spacing = 4;
    BOOST_CHECK(ProfileSpec::Production(net, p));
    p.genesis_time = std::numeric_limits<uint64_t>::max();
    BOOST_CHECK(invalid(p));
}

BOOST_AUTO_TEST_CASE(registration_and_signed_envelope)
{
    BOOST_CHECK_EQUAL(profile.spacing, 60U);
    BOOST_CHECK(profile.aux && profile.algorithm == 1);
    BOOST_CHECK(!GenesisState(ProfileSpec::Regtest(uint256{2}), reg, activation));
    auto& registered = activation.registrations.at(reg);
    registered.proposal.aux = false;
    BOOST_CHECK(!GenesisState(ProfileSpec::Regtest(network), reg, activation));
    registered.proposal.aux = true;
    registered.proposal.rules.SetNull();
    BOOST_CHECK(!GenesisState(ProfileSpec::Regtest(network), reg, activation));
    const auto tx = DecodeTransaction(request, reg);
    BOOST_REQUIRE(tx);
    BOOST_CHECK_EQUAL(HexStr(tx->id), "ff62b87df6d9ae9fb43da6d70c0eea0688774caafc85bbaf937841e74d40c68c");
    BOOST_CHECK(tx->owner == owner && tx->fee == 1000 && tx->sequence == 0);
    BOOST_CHECK(!DecodeTransaction(request, uint256{42}));
    for (size_t n = 0; n < request.size(); ++n) {
        BOOST_CHECK(!DecodeTransaction(Span<const unsigned char>{request}.first(n), reg));
    }
    Bytes bad = request;
    bad.back() ^= 1;
    BOOST_CHECK(!DecodeTransaction(bad, reg));
    bad = request;
    bad.push_back(1);
    BOOST_CHECK(!DecodeTransaction(bad, reg));
    ++bad[217]; // Matching envelope length, forbidden trailing sighash byte.
    BOOST_CHECK(!DecodeTransaction(bad, reg));
    bad = request;
    bad[33] = 4;
    BOOST_CHECK(!DecodeTransaction(bad, reg));
    const auto terms = bundle->entries[0].terms;
    for (const auto& invalid : {
            Sign(reg, 2, 0, 0, lip005::EncodeMessage(lip005::Request{reg, terms})),
            Sign(reg, 1, 1, 0, lip005::EncodeMessage(lip005::Request{reg, terms})),
            Sign(reg, 1, 0, 0, lip005::EncodeMessage(lip005::Request{uint256{9}, terms})),
            Sign(reg, 1, 0, 0, lip005::EncodeMessage(lip005::Deposit{reg, owner})),
            Sign(reg, 1, 0, 0, Send({}, 1)), Sign(reg, 1, 0, -1, Send(owner, 1)),
            Sign(reg, 1, 0, 1, Send(owner, MAX_MONEY)), Sign(reg, 1, 0, 0, Send(owner, 0)),
            Sign(reg, 1, std::numeric_limits<uint64_t>::max(), 0, Send(owner, 1))}) {
        BOOST_CHECK(!DecodeTransaction(invalid, reg));
    }
}

BOOST_AUTO_TEST_CASE(history_pages_reuse_and_isolation)
{
    auto funded = Connect(genesis, Child(genesis, CREDIT), history);
    // The owner's page is initially full. Sending to a new account splits it
    // and relocates the sender's node before Execute increments its sequence.
    for (uint32_t i = 1; i < 64; ++i) {
        uint256 id;
        WriteLE32(id.begin() + 1, i);
        funded.accounts[id].sequence = i;
    }
    const auto transfer = Sign(reg, 1, 0, 0, Send(miner, 1));
    const auto sent = Connect(funded, Child(funded, CREDIT, {transfer}), {});
    BOOST_CHECK_EQUAL(sent.accounts.at(owner).sequence, 1U);
    BOOST_CHECK_EQUAL(sent.accounts.at(owner).spendable, INITIAL - 1);
    BOOST_CHECK_EQUAL(sent.accounts.at(miner).spendable, 1);
    BOOST_CHECK_EQUAL(funded.accounts.at(owner).sequence, 0U);
    BOOST_CHECK(!funded.accounts.count(miner));

    for (uint32_t i = 1; i <= 1024; ++i) {
        uint256 id;
        WriteLE32(id.begin(), i);
        funded.accounts[id].sequence = i;
    }
    const auto idle = Connect(funded, Child(funded, CREDIT), {});
    Balances projected;
    BOOST_REQUIRE(ProjectAccounts(funded, CREDIT, Reference(CREDIT), {}, projected) == Status::VALID);
    const auto requested = Connect(funded, Child(funded, CREDIT, {request}, 1000), {});
    size_t detached{0};
    for (const auto& [id, value] : funded.accounts) {
        BOOST_CHECK(&idle.accounts.at(id) == &value);
        BOOST_CHECK(&projected.accounts.at(id) == &value);
        if (&requested.accounts.at(id) != &value) ++detached;
    }
    BOOST_CHECK(detached > 0 && detached <= 64);
    BOOST_CHECK_EQUAL(requested.accounts.at(owner).sequence, 1U);
    BOOST_CHECK_EQUAL(funded.accounts.at(owner).spendable, INITIAL);
    BOOST_CHECK_EQUAL(idle.accounts.at(owner).sequence, 0U);
    BOOST_CHECK_EQUAL(projected.accounts.at(owner).sequence, 0U);
    BOOST_CHECK_EQUAL(sent.accounts.size(), 65U);
}

BOOST_AUTO_TEST_CASE(history_order_and_deposit_encoding)
{
    Balances parent;
    std::set<COutPoint> ordered;
    std::set<uint256> keys;
    for (uint32_t i = 1024; i > 0; --i) {
        uint256 id;
        WriteLE32(id.begin(), i);
        const COutPoint outpoint{id, i};
        ordered.insert(outpoint);
        keys.insert(id);
        BOOST_REQUIRE(parent.deposits.Insert(outpoint));
        BOOST_REQUIRE(parent.closed.Insert({id, ClosedRequest{{}, true}}));
    }
    auto child = parent;
    BOOST_CHECK(&*child.deposits.begin() == &*parent.deposits.begin());
    BOOST_CHECK(&*child.closed.begin() == &*parent.closed.begin());
    BOOST_CHECK(!child.deposits.Insert(*ordered.begin()));
    BOOST_CHECK(!child.closed.Insert({*keys.begin(), ClosedRequest{}}));
    BOOST_CHECK(child.closed.at(*keys.begin()).paid);
    BOOST_CHECK(child.deposits.Insert(deposit));
    BOOST_CHECK(child.closed.Insert({request_id, ClosedRequest{}}));
    BOOST_CHECK(!parent.deposits.count(deposit));
    BOOST_CHECK(!parent.closed.count(request_id));
    BOOST_CHECK_EQUAL(child.deposits.size(), ordered.size() + 1);
    BOOST_CHECK_EQUAL(child.closed.size(), keys.size() + 1);
    BOOST_CHECK(std::equal(parent.closed.begin(), parent.closed.end(), keys.begin(), keys.end(),
                          [](const auto& item, const auto& id) { return item.first == id; }));
    CDataStream expected(SER_DISK, 0), encoded(SER_DISK, 0);
    expected << ordered;
    encoded << parent.deposits;
    BOOST_CHECK_EQUAL_COLLECTIONS(encoded.begin(), encoded.end(), expected.begin(), expected.end());
}

BOOST_AUTO_TEST_CASE(deposit_maturity_history_and_projection)
{
    const auto pending = Connect(genesis, Child(genesis, CREDIT - 1), history);
    BOOST_CHECK_EQUAL(pending.pending.at(CREDIT).size(), 1U);
    BOOST_CHECK(pending.accounts.empty());
    Balances projected;
    BOOST_REQUIRE(ProjectAccounts(pending, CREDIT, Reference(CREDIT), history, projected) == Status::VALID);
    BOOST_CHECK_EQUAL(projected.accounts.at(owner).spendable, INITIAL);
    BOOST_CHECK(pending.accounts.empty());
    const auto transfer = Sign(reg, 1, 0, 0, Send(miner, 1));
    AccountState child;
    BOOST_CHECK(ConnectAccounts(pending, Child(pending, CREDIT - 1, {transfer}), {}, child) == Status::INVALID);
    BOOST_CHECK(ConnectAccounts(pending, Child(pending, CREDIT), {}, child) == Status::DEFERRED);
    BOOST_CHECK(ConnectAccounts(pending, Child(pending, CREDIT, {transfer}), history, child) == Status::VALID);
    BOOST_CHECK_EQUAL(child.accounts.at(owner).spendable, INITIAL - 1);
    BOOST_CHECK_EQUAL(child.accounts.at(miner).spendable, 1);
    BOOST_CHECK(child.pending.empty());
    const auto repeated = Connect(child, Child(child, CREDIT), {});
    BOOST_CHECK_EQUAL(repeated.accounts.at(owner).spendable, INITIAL - 1);
    BOOST_CHECK(ProjectAccounts(child, CREDIT, uint256{123}, history, projected) == Status::DEFERRED);
    const PegReader disconnected = [&](const uint256& r, uint32_t h) {
        auto peg = Funded(r, h);
        peg.previous = uint256{123};
        return peg;
    };
    BOOST_CHECK(ProjectAccounts(pending, CREDIT, Reference(CREDIT), disconnected, projected) == Status::DEFERRED);
    const PegReader duplicate = [&](const uint256& r, uint32_t h) {
        auto peg = Funded(r, h);
        peg.operations.emplace_back(DepositCredit{deposit, owner, 10});
        peg.escrow += 10;
        return peg;
    };
    BOOST_CHECK(ProjectAccounts(child, CREDIT + 1, Reference(CREDIT + 1), duplicate, projected) == Status::INCONSISTENT);
    BOOST_CHECK_EQUAL(projected.reference_height, CREDIT);
}

BOOST_AUTO_TEST_CASE(request_cancel_release_and_deadline)
{
    const auto first = Connect(genesis, FirstRequest(), history);
    BOOST_CHECK_EQUAL(HexStr(first.id), "88395f6b1a68c2468a9f24d1957f7cdf2193fee54c7deb6d8ac79d6d4bab2bad");
    BOOST_CHECK_EQUAL(first.accounts.at(owner).spendable, INITIAL - DEBIT - 1000);
    BOOST_CHECK(first.accounts.at(owner).last_nonce == 0);
    BOOST_CHECK_EQUAL(first.accounts.at(owner).sequence, 1U);
    auto cancellation = Child(first, CREDIT, {cancel});
    cancellation.header.nonce = 3;
    const auto cancelled = Connect(first, cancellation, {});
    BOOST_CHECK_EQUAL(HexStr(cancelled.id), "159700fa876118e17783a8774614dc71645b13d253c6f40fb8a8e0611ec3bef8");
    BOOST_CHECK(!first.reservations.at(request_id).cancelled);
    BOOST_CHECK(cancelled.reservations.at(request_id).cancelled);
    BOOST_CHECK_EQUAL(cancelled.accounts.at(owner).sequence, 2U);
    const auto action = lip005::EncodeMessage(lip005::Cancel{reg, request_id});
    AccountState bad;
    BOOST_CHECK(ConnectAccounts(first, Child(first, CREDIT, {Sign(reg, 2, 0, 0, action)}), {}, bad) == Status::INVALID);
    BOOST_CHECK(ConnectAccounts(cancelled, Child(cancelled, CREDIT, {Sign(reg, 1, 2, 0, action)}), {}, bad) == Status::INVALID);
    BOOST_CHECK(ConnectAccounts(first, Child(first, CREDIT + 1, {cancel}), approved, bad) == Status::INVALID);
    BOOST_CHECK(ConnectAccounts(first, Child(first, DEADLINE, {cancel}), history, bad) == Status::INVALID);
    auto release = Child(cancelled, DEADLINE);
    release.header.nonce = 3;
    const auto released = Connect(cancelled, release, history);
    BOOST_CHECK_EQUAL(HexStr(released.id), "123bf96fe89d1c77c383e103d6e3aaaf612ab09a9db099535f93c4d0a39e94e9");
    BOOST_CHECK(released.reservations.empty());
    BOOST_CHECK(!released.closed.at(request_id).paid && released.closed.at(request_id).request.cancelled);
    BOOST_CHECK(released.closed.at(request_id).request.block == first.id);
    BOOST_CHECK_EQUAL(released.accounts.at(owner).spendable, INITIAL - 1000);
    BOOST_CHECK(released.accounts.at(owner).last_nonce == 0);
    BOOST_CHECK_EQUAL(released.accounts.at(owner).sequence, 2U);
    const PegReader last = [&](const uint256& r, uint32_t h) {
        return h == DEADLINE ? *approved(r, h) : Funded(r, h);
    };
    const auto covered = Connect(cancelled, release, last);
    BOOST_CHECK(covered.reservations.at(request_id).covering.count(bundle_id));
    BOOST_CHECK_EQUAL(covered.accounts.at(owner).spendable, INITIAL - DEBIT - 1000);
}

BOOST_AUTO_TEST_CASE(sequential_actions_and_atomic_failures)
{
    const auto funded = Connect(genesis, Child(genesis, CREDIT), history);
    const auto send = Sign(reg, 1, 0, 11, Send(miner, 5000));
    auto terms = bundle->entries[0].terms;
    terms.nonce = 1;
    const auto reserve = Sign(reg, 1, 1, 23, lip005::EncodeMessage(lip005::Request{reg, terms}));
    const auto id = lip005::RequestId(reg, terms);
    const auto undo = Sign(reg, 1, 2, 7, lip005::EncodeMessage(lip005::Cancel{reg, id}));
    const auto block = Child(funded, CREDIT, {send, reserve, undo}, 41);
    const auto next = Connect(funded, block, {});
    BOOST_CHECK_EQUAL(next.accounts.at(owner).spendable, INITIAL - DEBIT - 5041);
    BOOST_CHECK_EQUAL(next.accounts.at(owner).sequence, 3U);
    BOOST_CHECK(next.accounts.at(owner).last_nonce == 1);
    BOOST_CHECK(next.reservations.at(id).cancelled);
    BOOST_CHECK_EQUAL(next.immature.begin()->second.amount, 41);
    BOOST_CHECK_EQUAL(next.accounts.at(miner).spendable, 5000);
    BOOST_CHECK_EQUAL(funded.accounts.at(owner).sequence, 0U);
    AccountState unchanged = next;
    for (const auto& invalid : {
            Child(funded, CREDIT, {reserve}, 23),
            Child(funded, CREDIT, {send, request}, 1011),
            Child(funded, CREDIT, {Sign(reg, 1, 0, 1, Send(owner, INITIAL))}, 1),
            Child(funded, CREDIT, {request}, 999),
            Child(funded, CREDIT, {request}, 1001),
            Child(funded, CREDIT + 1, {request}, 1000),
            Child(funded, CREDIT, {}, 1)}) {
        BOOST_CHECK(ConnectAccounts(funded, invalid, history, unchanged) == Status::INVALID);
        BOOST_CHECK(unchanged.id == next.id);
    }
    Block bad = block;
    bad.header.miner.SetNull();
    BOOST_CHECK(ConnectAccounts(funded, bad, {}, unchanged) == Status::INVALID);
    bad = block;
    bad.transactions.push_back(send);
    BOOST_CHECK(ConnectAccounts(funded, bad, {}, unchanged) == Status::INVALID);
    BOOST_CHECK_EQUAL(funded.accounts.at(owner).spendable, INITIAL);
}

BOOST_AUTO_TEST_CASE(fee_only_maturity_and_retiring_exit)
{
    for (unsigned char mode : {0, 1}) {
        const auto first = FirstRequest(mode);
        auto state = Connect(genesis, first, history);
        BOOST_REQUIRE_EQUAL(state.immature.size(), 1U);
        const auto& [id, reward] = *state.immature.begin();
        BOOST_CHECK_EQUAL(HexStr(id), mode ? "b96a8dc15c80d874db7cc7db5f94a399d96c7614ba555565b8b7cd92ebf4c5f3"
                                          : "e89c75130047798640c79ab209686e60de9e07ff368feacafaa2da0c9f743b86");
        BOOST_CHECK(reward.miner == miner && reward.maturity == 101 && reward.amount == 1000);
        while (state.height < 99) state = Connect(state, Child(state, CREDIT), {});
        const auto spend = Sign(reg, 2, 0, 0, Send(owner, 1000));
        const lip005::Terms terms{miner, 0, CREDIT + 1, bundle->entries[0].terms.destination, 900, 100};
        const auto exit = Sign(reg, 2, 0, 0, lip005::EncodeMessage(lip005::Request{reg, terms}));
        const PegReader retiring = [&](const uint256& r, uint32_t h) {
            auto peg = Funded(r, h);
            peg.phase = Phase::RETIRING;
            return peg;
        };
        AccountState too_early;
        BOOST_CHECK(ConnectAccounts(state, Child(state, CREDIT, {spend}), {}, too_early) == Status::INVALID);
        BOOST_CHECK(ConnectAccounts(state, Child(state, CREDIT + 1, {exit}), retiring, too_early) == Status::INVALID);
        const auto parent = Connect(state, Child(state, CREDIT), {});
        const auto mature = Connect(parent, Child(parent, CREDIT, {spend}), {});
        BOOST_CHECK_EQUAL(mature.accounts.at(owner).spendable, INITIAL - DEBIT);
        BOOST_CHECK(mature.immature.empty());
        const auto withdrawn = Connect(parent, Child(parent, CREDIT + 1, {exit}), retiring);
        BOOST_CHECK(withdrawn.phase == Phase::RETIRING && withdrawn.immature.empty());
        BOOST_CHECK_EQUAL(withdrawn.accounts.at(miner).spendable, 0);
        BOOST_CHECK(withdrawn.reservations.count(lip005::RequestId(reg, terms)));
        BOOST_CHECK(!parent.immature.empty() && !parent.accounts.count(miner));
    }
}

BOOST_AUTO_TEST_CASE(historical_projection_authorization_and_payment)
{
    auto first = Connect(genesis, FirstRequest(), history);
    Block aux = Child(first, CREDIT);
    aux.header.mode = 1;
    const auto second = Connect(first, aux, {});
    BOOST_CHECK_EQUAL(HexStr(second.id), "f5e5a5bf55d43f241bc3d84254563df5dc154f2dbd36eb7159ca5260f82b1f03");
    auto payout = Child(second, PAYMENT);
    payout.header.nonce = 1;
    const auto final = Connect(second, payout, paid);
    BOOST_CHECK_EQUAL(HexStr(final.id), "4424d6f0e931c6254bebd1db4ed9dbe92e966a957e2590f01d5fe8ee11f36fb4");
    BOOST_CHECK_EQUAL(final.escrow, INITIAL - DEBIT);
    BOOST_CHECK(final.reservations.empty() && second.reservations.count(request_id));
    BOOST_CHECK(final.closed.at(request_id).paid && final.closed.at(request_id).request.block == first.id);
    BOOST_CHECK(second.closed.empty());
    BOOST_CHECK_EQUAL(final.accounts.at(owner).spendable, INITIAL - DEBIT - 1000);
    const auto repeated = Connect(final, Child(final, PAYMENT), {});
    BOOST_CHECK_EQUAL(repeated.escrow, final.escrow);

    const auto missing = Connect(genesis, Child(genesis, CREDIT), history);
    Balances projection;
    BOOST_CHECK(ProjectAccounts(missing, CREDIT + 1, Reference(CREDIT + 1), paid, projection) == Status::VALID);
    BOOST_CHECK(ProjectAccounts(missing, APPROVAL, Reference(APPROVAL), paid, projection) == Status::UNMATCHED_APPROVAL);
    BOOST_CHECK(ProjectAccounts(missing, PAYMENT, Reference(PAYMENT), paid, projection) == Status::UNMATCHED_PAYMENT);
    constexpr uint32_t expiry{APPROVAL + lip005::PAYOUT_WINDOW};
    BOOST_CHECK(ProjectAccounts(missing, expiry, Reference(expiry), approved, projection) == Status::VALID);
    BOOST_CHECK_EQUAL(projection.accounts.at(owner).spendable, INITIAL);
    // The parent's projected ineligibility does not remove its historical work.
    const auto supplied = Connect(missing, Child(missing, CREDIT, {request}, 1000), {});
    BOOST_CHECK(ProjectAccounts(supplied, PAYMENT, Reference(PAYMENT), paid, projection) == Status::VALID);
    BOOST_CHECK_EQUAL(projection.escrow, INITIAL - DEBIT);
    BOOST_CHECK_EQUAL(supplied.escrow, INITIAL);
    const auto locked = Connect(supplied, Child(supplied, APPROVAL), paid);
    BOOST_CHECK(locked.authorized == bundle_id && locked.AuthorizationMatched());
    const auto expired = Connect(locked, Child(locked, expiry), approved);
    BOOST_CHECK(expired.reservations.empty());
    BOOST_CHECK_EQUAL(expired.accounts.at(owner).spendable, INITIAL - 1000);
    BOOST_CHECK(expired.accounts.at(owner).last_nonce == 0);
}

BOOST_AUTO_TEST_CASE(rivals_and_shared_reservations)
{
    const auto first = Connect(genesis, FirstRequest(), history);
    auto alternative = bundle->entries[0].terms;
    ++alternative.net; // Same owner and nonce, different request.
    auto rival = std::make_shared<lip005::Bundle>();
    rival->registration = reg;
    rival->entries.push_back({lip005::RequestId(reg, alternative), alternative});
    rival->payout = alternative.net;
    rival->fee = alternative.share;
    const PegReader contest = [&](const uint256& r, uint32_t h) {
        auto peg = Funded(r, h);
        if (h <= CREDIT + 2) peg.live.emplace(bundle_id, bundle);
        if (h >= CREDIT + 2) peg.live.emplace(uint256{2}, rival);
        if (h >= CREDIT + 3) peg.authorized = uint256{2};
        return peg;
    };
    Balances projection;
    BOOST_CHECK(ProjectAccounts(first, CREDIT + 3, Reference(CREDIT + 3), contest, projection) ==
                Status::UNMATCHED_APPROVAL);
    const auto incompatible = Connect(first, Child(first, CREDIT + 3), contest);
    BOOST_CHECK(incompatible.reservations.empty() && !incompatible.AuthorizationMatched());
    BOOST_CHECK_EQUAL(incompatible.accounts.at(owner).spendable, INITIAL - 1000);
    // A second proposal shares the original request with a different entry.
    auto other = alternative;
    other.owner = miner;
    rival->entries = {{request_id, bundle->entries[0].terms}, {lip005::RequestId(reg, other), other}};
    rival->payout += bundle->payout;
    rival->fee += bundle->fee;
    const auto shared = Connect(first, Child(first, CREDIT + 2), contest);
    BOOST_CHECK_EQUAL(shared.reservations.at(request_id).covering.size(), 2U);
    const auto surviving = Connect(shared, Child(shared, CREDIT + 3), contest);
    BOOST_CHECK_EQUAL(surviving.reservations.at(request_id).covering.size(), 1U);
    BOOST_CHECK(!surviving.AuthorizationMatched());

    // On an alternate history both proposals lose. Release only on the
    // transition from one covering claim to none, including on replay.
    const PegReader losing = [&](const uint256& r, uint32_t h) {
        auto peg = Funded(r, h);
        if (h == CREDIT + 3) peg.live.emplace(uint256{2}, rival);
        return peg;
    };
    const auto one = Connect(shared, Child(shared, CREDIT + 3), losing);
    BOOST_CHECK_EQUAL(one.reservations.at(request_id).covering.size(), 1U);
    BOOST_CHECK_EQUAL(one.accounts.at(owner).spendable, INITIAL - 1000 - DEBIT);
    const auto released = Connect(one, Child(one, CREDIT + 4), losing);
    BOOST_CHECK(released.reservations.empty());
    BOOST_CHECK_EQUAL(released.accounts.at(owner).spendable, INITIAL - 1000);
    const auto next = Connect(released, Child(released, CREDIT + 5), losing);
    BOOST_CHECK(next.reservations.empty());
    BOOST_CHECK_EQUAL(next.accounts.at(owner).spendable, INITIAL - 1000);
}

BOOST_AUTO_TEST_CASE(closure_settles_then_allows_empty_successors)
{
    auto terms = bundle->entries[0].terms;
    terms.net = INITIAL - terms.share;
    const auto withdrawal = Sign(reg, 1, 0, 0, lip005::EncodeMessage(lip005::Request{reg, terms}));
    const auto first = Connect(genesis, Child(genesis, CREDIT, {withdrawal}), history);
    BOOST_CHECK_EQUAL(first.accounts.at(owner).spendable, 0);
    const auto last = std::make_shared<const lip005::Bundle>(lip005::Bundle{
        reg, {{lip005::RequestId(reg, terms), terms}}, terms.net, terms.share});
    const PegReader retiring = [&](const uint256& r, uint32_t h) {
        auto peg = Funded(r, h);
        if (h < PAYMENT) {
            peg.phase = Phase::RETIRING;
            peg.live.emplace(bundle_id, last);
            if (h >= APPROVAL) peg.authorized = bundle_id;
        } else {
            peg.phase = Phase::RETIRED;
            peg.escrow = 0;
            if (h == PAYMENT) peg.operations.emplace_back(Settlement{bundle_id});
        }
        return peg;
    };
    const auto last_live = Connect(first, Child(first, APPROVAL), retiring);
    BOOST_CHECK(last_live.phase == Phase::RETIRING && last_live.escrow == INITIAL);
    Balances projection;
    BOOST_CHECK(ProjectAccounts(last_live, PAYMENT, Reference(PAYMENT), retiring, projection) == Status::VALID);
    BOOST_CHECK(projection.phase == Phase::RETIRED && projection.escrow == 0);
    const auto closed = Connect(last_live, Child(last_live, PAYMENT), retiring);
    BOOST_CHECK(closed.phase == Phase::RETIRED && closed.reservations.empty() && closed.immature.empty());
    BOOST_CHECK_EQUAL(closed.accounts.at(owner).sequence, 1U);
    AccountState bad;
    BOOST_CHECK(ConnectAccounts(last_live, Child(last_live, PAYMENT, {cancel}), retiring, bad) == Status::INVALID);
    BOOST_CHECK(ConnectAccounts(closed, Child(closed, PAYMENT, {}, 1), {}, bad) == Status::INVALID);
    const auto empty = Connect(closed, Child(closed, PAYMENT), {});
    const auto later = Connect(empty, Child(empty, PAYMENT + 1), retiring);
    BOOST_CHECK(later.phase == Phase::RETIRED && later.escrow == 0);
}

BOOST_AUTO_TEST_CASE(extract_validated_litecoin_events)
{
    auto before = activation;
    auto& registered = before.registrations.at(reg);
    registered.escrow = INITIAL;
    registered.outpoint = deposit;
    registered.authorized = lip005::BundleState{bundle_id, {Reference(CREDIT + 1), 1, CREDIT + 1},
                                               bundle, lip005::APPROVAL_SCORE, APPROVAL};
    const auto payout = lip005::CreatePayout(reg, registered, PAYMENT);
    BOOST_REQUIRE(payout);
    CBlock block;
    block.hashPrevBlock = Reference(APPROVAL);
    block.vtx.push_back(MakeTransactionRef(*payout));
    CMutableTransaction topup;
    topup.vin.emplace_back(COutPoint{block.vtx[0]->GetHash(), 1});
    topup.vin.emplace_back(COutPoint{uint256{19}, 0});
    topup.vin[1].scriptWitness.stack.push_back({1});
    topup.vout.emplace_back(INITIAL - DEBIT + 200, lip005::TreasuryScript(reg));
    topup.vout.emplace_back(0, lip005::EncodeScript(lip005::Deposit{reg, miner}));
    block.vtx.push_back(MakeTransactionRef(topup));
    lip005::BlockView view{before, PAYMENT};
    for (const auto& tx : block.vtx) BOOST_REQUIRE(view.Apply(*tx, nullptr));
    const auto after = std::move(view).Finish(network, block.GetHash(), {});
    const auto peg = ExtractPegBlock(reg, PAYMENT, block, before, after);
    BOOST_REQUIRE(peg);
    BOOST_REQUIRE_EQUAL(peg->operations.size(), 2U);
    BOOST_CHECK(std::get<Settlement>(peg->operations[0]).bundle == bundle_id);
    const auto& added = std::get<DepositCredit>(peg->operations[1]);
    BOOST_CHECK(added.outpoint.hash == block.vtx.back()->GetHash() && added.recipient == miner);
    BOOST_CHECK_EQUAL(added.amount, 200);
    BOOST_CHECK_EQUAL(peg->escrow, INITIAL - DEBIT + 200);
    BOOST_CHECK(!peg->authorized && peg->live.empty());
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace
