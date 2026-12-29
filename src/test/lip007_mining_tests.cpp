// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/lip007_mining.h>
#include <test/util/lip007.h>

namespace {
using namespace lip007_test;

struct JobFixture : ForkFixture {
    const uint256 request_id{ParseHex("5277d0cd6d168f3e5450a87cbfa93ad01775c8b3c9406788f23f95bfea9593aa")};
    const LitecoinSnapshot tip = At(CREDIT);
    Mining mining;

    JobFixture()
    {
        BOOST_REQUIRE(chain.Refresh(tip) == ViewStatus::VALID);
    }

    void Enqueue()
    {
        const auto result = mining.SubmitTransaction(chain, tip, request);
        BOOST_REQUIRE(result.status == QueueStatus::QUEUED);
        BOOST_REQUIRE(result.txid && result.request == request_id);
        BOOST_CHECK_EQUAL(HexStr(*result.txid), "ff62b87df6d9ae9fb43da6d70c0eea0688774caafc85bbaf937841e74d40c68c");
    }
};

BOOST_FIXTURE_TEST_SUITE(lip007_mining_tests, JobFixture)

BOOST_AUTO_TEST_CASE(production_profile_registration_and_jobs)
{
    // Synthetic network and short epochs for exercising profile selection.
    const uint256 other_network{42};
    const auto initial = uint256S("3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    const auto limit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    const auto adjusted = uint256S("1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    const auto check = [&](uint16_t algorithm, bool allow_aux) {
        const ProfileParams params{algorithm, allow_aux, 1000, initial, limit, 12, 2};
        const auto spec = ProfileSpec::Production(other_network, params);
        BOOST_REQUIRE(spec);
        const auto id = lip005::RegistrationId(other_network, 7, Ref(1), 1);
        lip005::State activation;
        auto& reg = activation.registrations[id];
        reg.origin = {Ref(1), 1, 1};
        reg.activation = Ref(ACTIVATION);
        reg.activation_height = ACTIVATION;
        reg.status = lip005::Status::ACTIVE;
        reg.proposal = {7, "Synthetic", spec->genesis, spec->rules, algorithm, allow_aux};

        auto instance = Chain::Create(*spec, id, activation);
        BOOST_REQUIRE(instance);
        BOOST_CHECK(!Chain::Create(ProfileSpec::Regtest(other_network), id, activation));
        const auto proposal = reg.proposal;
        reg.proposal.genesis = chain.Genesis();
        BOOST_CHECK(!Chain::Create(*spec, id, activation));
        reg.proposal = proposal;
        reg.proposal.rules.SetNull();
        BOOST_CHECK(!Chain::Create(*spec, id, activation));
        reg.proposal = proposal;
        reg.proposal.aux = !allow_aux;
        BOOST_CHECK(!Chain::Create(*spec, id, activation));
        reg.proposal = proposal;
        reg.proposal.algorithm = algorithm == 1 ? 2 : 1;
        BOOST_CHECK(!Chain::Create(*spec, id, activation));
        reg.proposal = proposal;
        ++reg.origin.index;
        BOOST_CHECK(!Chain::Create(*spec, id, activation));

        BOOST_REQUIRE(instance->Refresh(tip) == ViewStatus::VALID);
        BOOST_CHECK(instance->Network() == other_network && instance->Genesis() == spec->genesis);
        BOOST_CHECK_EQUAL(instance->Selected()->tip.time, 1000U);
        BOOST_CHECK_EQUAL(instance->GetProfile().algorithm, algorithm);
        BOOST_CHECK(instance->GetProfile().limit == limit);
        Mining jobs;
        BOOST_CHECK_EQUAL(jobs.Issue(*instance, tip, 1, miner, 1000).has_value(), allow_aux);
        const auto payment = Sign(id, 1, 0, 1000, Send(miner, 10));
        BOOST_REQUIRE(jobs.SubmitTransaction(*instance, tip, payment).status == QueueStatus::QUEUED);

        // A child must follow genesis strictly. The two-block epoch spans
        // six seconds instead of twelve, so the next target halves.
        const auto mine = [&](uint32_t height, uint64_t now, uint64_t timestamp, const uint256& target, CAmount fees) {
            const auto job = jobs.Issue(*instance, tip, 0, miner, now);
            BOOST_REQUIRE(job);
            BOOST_CHECK(job->header.registration == id);
            BOOST_CHECK_EQUAL(job->header.height, height);
            BOOST_CHECK_EQUAL(job->header.time, timestamp);
            BOOST_CHECK(job->header.target == target);
            BOOST_CHECK_EQUAL(job->header.fees, fees);
            Bytes solution(8);
            for (uint64_t nonce = 0; nonce < 1000; ++nonce) {
                WriteLE64(solution.data(), nonce);
                const auto status = jobs.SubmitWork(*instance, tip, job->id, solution, now).status;
                if (status == SubmitStatus::ACCEPTED) break;
                BOOST_REQUIRE(status == SubmitStatus::INVALID);
            }
            BOOST_REQUIRE_EQUAL(instance->Selected()->tip.height, height);
        };
        mine(1, 1000, 1001, initial, 1000);
        mine(2, 1007, 1007, initial, 0);
        mine(3, 1019, 1019, adjusted, 0);
        const auto& balances = instance->Selected()->accounts;
        BOOST_CHECK_EQUAL(balances.accounts.at(owner).spendable, INITIAL - 1010);
        BOOST_CHECK_EQUAL(balances.accounts.at(miner).spendable, 10);
        BOOST_REQUIRE_EQUAL(balances.immature.size(), 1U);
        BOOST_CHECK_EQUAL(balances.immature.begin()->second.amount, 1000);
        BOOST_CHECK(balances.immature.begin()->second.miner == miner);
    };
    check(1, false);
    check(1, true);
    check(2, false);
}

BOOST_AUTO_TEST_CASE(queue_ownership_conflicts_and_revalidation)
{
    Enqueue();
    const auto* queued = mining.Queued(owner);
    BOOST_REQUIRE(queued);
    BOOST_CHECK(mining.QueuedRequest(request_id) == queued);
    BOOST_CHECK(mining.FindTx(queued->tx.id) == queued);
    BOOST_CHECK(queued->bytes == request && queued->tx.sequence == 0);
    BOOST_CHECK(chain.Selected()->accounts.accounts.empty());
    BOOST_CHECK_EQUAL(chain.Projected()->accounts.at(owner).spendable, INITIAL);
    BOOST_CHECK(mining.LookupRequest(chain.Selected()->accounts, request_id).phase == RequestPhase::QUEUED);
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, request).status == QueueStatus::DUPLICATE);
    const auto terms = bundle->entries.at(0).terms;
    const auto higher = Sign(registration, 1, 0, 1001, lip005::EncodeMessage(lip005::Request{registration, terms}));
    const auto conflict = mining.SubmitTransaction(chain, tip, higher);
    BOOST_CHECK(conflict.status == QueueStatus::CONFLICT && conflict.request == request_id);
    BOOST_CHECK(conflict.txid != queued->tx.id);
    const auto gap = Sign(registration, 1, 1, 0, Send(miner, 10));
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, gap).status == QueueStatus::INVALID);
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, aux).status == QueueStatus::INVALID);
    BOOST_CHECK(mining.Queued(owner)->bytes == request);

    const auto id = queued->tx.id;
    const auto advanced = At(CREDIT + 1);
    BOOST_REQUIRE(chain.Refresh(advanced) == ViewStatus::VALID);
    mining.Refresh(chain, advanced);
    BOOST_CHECK(!mining.Queued(owner) && !mining.FindTx(id) && !mining.QueuedRequest(request_id));
    BOOST_CHECK(mining.SubmitTransaction(chain, advanced, request).status == QueueStatus::INVALID);
    BOOST_REQUIRE(chain.Refresh(tip) == ViewStatus::VALID);
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, higher).status == QueueStatus::QUEUED);
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, request).status == QueueStatus::CONFLICT);
}

BOOST_AUTO_TEST_CASE(skipped_litecoin_tip_drops_only_height_bound_requests)
{
    // Fund a second owner, then queue a transfer alongside a withdrawal.
    const auto payment = Sign(registration, 1, 0, 0, Send(miner, 10));
    const auto block = Mine(*chain.Selected(), tip, 60, {payment});
    BOOST_REQUIRE(chain.Submit(EncodeBlock(block), tip, 60) == SubmitStatus::ACCEPTED);
    auto terms = bundle->entries.front().terms;
    terms.nonce = 1;
    const auto withdraw = Sign(registration, 1, 1, 0, lip005::EncodeMessage(lip005::Request{registration, terms}));
    const auto transfer = Sign(registration, 2, 0, 0, Send(owner, 10));
    const auto queued = mining.SubmitTransaction(chain, tip, withdraw);
    const auto other = mining.SubmitTransaction(chain, tip, transfer);
    BOOST_REQUIRE(queued.status == QueueStatus::QUEUED && queued.txid && queued.request);
    BOOST_REQUIRE(other.status == QueueStatus::QUEUED && other.txid);
    const auto revision = mining.Revision();
    mining.DropHeightBoundRequests();
    BOOST_CHECK(mining.Revision() != revision);
    BOOST_CHECK(!mining.Queued(owner) && !mining.FindTx(*queued.txid) && !mining.QueuedRequest(*queued.request));
    BOOST_CHECK(mining.LookupRequest(*chain.Projected(), *queued.request).phase == RequestPhase::UNKNOWN);
    BOOST_CHECK(mining.FindTx(*other.txid) && mining.FindTx(*other.txid) == mining.Queued(miner));
    BOOST_CHECK_EQUAL(mining.Inventory().size(), 1U);
    const auto clean = mining.Revision();
    mining.DropHeightBoundRequests();
    BOOST_CHECK_EQUAL(mining.Revision(), clean);
    const auto job = mining.Issue(chain, tip, 0, miner, 120);
    BOOST_REQUIRE(job);
    BOOST_CHECK_EQUAL(ReadLE32(job->body.data()), 1U);
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, withdraw).status == QueueStatus::QUEUED);
}

BOOST_AUTO_TEST_CASE(queue_excludes_unconfirmed_transfers)
{
    const auto payment = Sign(registration, 1, 0, 0, Send(miner, 10));
    const auto spend = Sign(registration, 2, 0, 0, Send(owner, 10));
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, payment).status == QueueStatus::QUEUED);
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, spend).status == QueueStatus::INVALID);
    const auto block = Mine(*chain.Selected(), tip, 60, {payment});
    BOOST_REQUIRE(chain.Submit(EncodeBlock(block), tip, 60) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, spend).status == QueueStatus::QUEUED);
    BOOST_CHECK(!mining.Queued(owner));
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, payment).status == QueueStatus::INVALID);
    const auto next = Sign(registration, 1, 1, 2, Send(miner, 5));
    BOOST_CHECK(mining.SubmitTransaction(chain, tip, next).status == QueueStatus::QUEUED);
    const auto job = mining.Issue(chain, tip, 0, miner, 120);
    BOOST_REQUIRE(job);
    BOOST_CHECK_EQUAL(ReadLE32(job->body.data()), 2U);
    BOOST_CHECK_EQUAL(job->header.fees, 2);
    BOOST_CHECK(job->header.target == NextTarget(chain.GetProfile(), chain.Selected()->tip));
    BOOST_REQUIRE(chain.Refresh({}) == ViewStatus::UNAVAILABLE);
    BOOST_CHECK(mining.SubmitTransaction(chain, {}, spend).status == QueueStatus::UNAVAILABLE);
    BOOST_CHECK(!mining.Queued(miner) && !mining.Queued(owner));
    BOOST_CHECK(!mining.Issue(chain, {}, 0, miner, 120));
}

BOOST_AUTO_TEST_CASE(queue_aggregate_fee_cap)
{
    // Give the second sender a separate deposit that matures alongside the
    // fixture's 100 LTC. Both transfers must be valid before job selection.
    auto funded = tip;
    funded.history = [this](const uint256& reg, uint32_t height) {
        auto block = tip.history(reg, height);
        if (block && height > ACTIVATION) {
            block->escrow += MAX_BLOCK_FEES;
            if (height == ACTIVATION + 1) {
                block->operations.emplace_back(DepositCredit{COutPoint{uint256{5}, 0}, miner, MAX_BLOCK_FEES});
            }
        }
        return block;
    };
    auto funded_chain = Instance();
    BOOST_REQUIRE(funded_chain.Refresh(funded) == ViewStatus::VALID);

    const auto large = Sign(registration, 2, 0, MAX_BLOCK_FEES - 1, Send(owner, 1));
    for (const CAmount fee : {1, 2}) {
        Mining jobs;
        const auto small = Sign(registration, 1, 0, fee, Send(miner, 1));
        BOOST_REQUIRE(jobs.SubmitTransaction(funded_chain, funded, large).status == QueueStatus::QUEUED);
        BOOST_REQUIRE(jobs.SubmitTransaction(funded_chain, funded, small).status == QueueStatus::QUEUED);
        const auto job = jobs.Issue(funded_chain, funded, 0, miner, 120);
        if (fee == 1) {
            BOOST_REQUIRE(job);
            BOOST_CHECK_EQUAL(ReadLE32(job->body.data()), 2U);
            BOOST_CHECK_EQUAL(job->header.fees, MAX_BLOCK_FEES);
        } else {
            BOOST_CHECK(!job);
        }
    }
}

BOOST_AUTO_TEST_CASE(native_jobs_retry_and_expiry)
{
    Enqueue();
    BOOST_CHECK(!mining.Issue(chain, tip, 2, miner, 60));
    BOOST_CHECK(!mining.Issue(chain, tip, 0, {}, 60));
    const auto job = mining.Issue(chain, tip, 0, miner, 60);
    BOOST_REQUIRE(job);
    BOOST_CHECK(job->header.previous == chain.Genesis() && job->header.reference == tip.hash);
    BOOST_CHECK_EQUAL(job->header.fees, 1000);
    auto solved = job->header;
    solved.nonce = 1; // Native fixture in vectors.json.
    Bytes solution(8);
    WriteLE64(solution.data(), solved.nonce);
    BOOST_CHECK_EQUAL(HexStr(solved.GetID()), "88395f6b1a68c2468a9f24d1957f7cdf2193fee54c7deb6d8ac79d6d4bab2bad");
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, Bytes(7), 60).status == SubmitStatus::INVALID);
    const auto work = mining.SubmitWork(chain, tip, job->id, solution, 60);
    BOOST_CHECK(work.status == SubmitStatus::ACCEPTED && work.child == solved.GetID());
    BOOST_CHECK(!mining.Queued(owner));
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, solution, 60).status == SubmitStatus::DUPLICATE);
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, Bytes(8, 1), 60).status == SubmitStatus::STALE);
    BOOST_CHECK(mining.SubmitWork(chain, tip, uint256{123}, Bytes(8), 60).status == SubmitStatus::STALE);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.immature.size(), 1U);
    for (int i = 0; i < 64; ++i) BOOST_REQUIRE(mining.Issue(chain, tip, 0, miner, 120));
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, solution, 60).status == SubmitStatus::STALE);
}

BOOST_AUTO_TEST_CASE(aux_jobs_verify_each_solution)
{
    Enqueue();
    const auto job = mining.Issue(chain, tip, 1, miner, 60);
    BOOST_REQUIRE(job);
    BOOST_CHECK(job->header.GetID() == auxiliary.header.GetID());
    const auto proof = Span<const unsigned char>{aux}.subspan(HEADER_SIZE + job->body.size());
    Bytes bad(proof.begin(), proof.end());
    bad[4] ^= 1;
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, bad, 60).status == SubmitStatus::INVALID);
    BOOST_CHECK(mining.Queued(owner));
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, proof, 60).status == SubmitStatus::ACCEPTED);
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, bad, 60).status == SubmitStatus::INVALID);
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, proof, 60).status == SubmitStatus::DUPLICATE);
    BOOST_CHECK(chain.Selected()->bytes == aux);
    BOOST_CHECK_EQUAL(chain.Accepted().size(), 1U);
}

BOOST_AUTO_TEST_CASE(replaced_tip_stays_stale)
{
    Enqueue();
    const auto job = mining.Issue(chain, tip, 1, miner, 60);
    BOOST_REQUIRE(job);
    const auto proof = Span<const unsigned char>{aux}.subspan(HEADER_SIZE + job->body.size());
    BOOST_REQUIRE(chain.Refresh(At(CREDIT, true)) == ViewStatus::VALID);
    BOOST_REQUIRE(chain.Refresh(tip) == ViewStatus::VALID);
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, proof, 60).status == SubmitStatus::STALE);
    BOOST_CHECK(chain.Submit(aux, tip, 60) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(mining.SubmitWork(chain, tip, job->id, proof, 60).status == SubmitStatus::DUPLICATE);
}

BOOST_AUTO_TEST_CASE(offers_approval_and_projected_settlement)
{
    Enqueue();
    BOOST_REQUIRE(chain.Submit(aux, tip, 60) == SubmitStatus::ACCEPTED);
    mining.Refresh(chain, tip);
    const auto committed = mining.LookupRequest(chain.Selected()->accounts, request_id);
    BOOST_REQUIRE(committed.phase == RequestPhase::UNBUNDLED && committed.reservation);
    BOOST_CHECK(committed.reservation->block == auxiliary.header.GetID());
    BOOST_CHECK_EQUAL(HexStr(committed.reservation->txid), "ff62b87df6d9ae9fb43da6d70c0eea0688774caafc85bbaf937841e74d40c68c");
    lip005::State active;
    auto& reg = active.registrations[registration];
    reg.status = lip005::Status::ACTIVE;
    reg.escrow = INITIAL;
    BOOST_CHECK(!Offers(chain, active, {}, 0) && !Offers(chain, active, {}, 65));
    auto page = Offers(chain, active, {}, 1);
    BOOST_REQUIRE(page && page->admission == Admission::OPEN);
    BOOST_REQUIRE_EQUAL(page->items.size(), 1U);
    BOOST_CHECK(page->items.front() == request_id);
    BOOST_CHECK(Offers(chain, active, request_id, 64)->items.empty());
    const lip005::BundleState pending{bundle_id, {Ref(CREDIT), 1, CREDIT}, bundle, lip005::APPROVAL_SCORE - 1, 0};
    reg.pending.push_back(pending);
    BOOST_CHECK(Offers(chain, active, {}, 64)->admission == Admission::CONDITIONAL);
    BOOST_REQUIRE(chain.Refresh(At(CREDIT + 1)) == ViewStatus::VALID);
    BOOST_CHECK(mining.LookupRequest(*chain.Projected(), request_id).phase == RequestPhase::PENDING);
    BOOST_CHECK(Offers(chain, active, {}, 64)->items.empty());
    BOOST_REQUIRE(chain.Refresh(At(APPROVAL)) == ViewStatus::VALID);
    reg.authorized = pending;
    reg.pending.clear();
    BOOST_CHECK(Offers(chain, active, {}, 64)->admission == Admission::BLOCKED);
    BOOST_CHECK(mining.LookupRequest(*chain.Projected(), request_id).phase == RequestPhase::AUTHORIZED);
    BOOST_REQUIRE(chain.Refresh(At(PAYMENT)) == ViewStatus::VALID);
    BOOST_CHECK(mining.LookupRequest(*chain.Projected(), request_id).phase == RequestPhase::PAID);
    BOOST_CHECK(mining.LookupRequest(chain.Selected()->accounts, request_id).phase == RequestPhase::UNBUNDLED);
    BOOST_REQUIRE(chain.Refresh(tip) == ViewStatus::VALID);
    reg.authorized.reset();
    BOOST_CHECK_EQUAL(Offers(chain, active, {}, 64)->items.size(), 1U);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace
