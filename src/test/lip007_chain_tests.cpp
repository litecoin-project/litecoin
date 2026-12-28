// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dbwrapper.h>
#include <hash.h>
#include <node/lip007_journal.h>
#include <streams.h>
#include <test/util/lip007.h>

namespace {
using namespace lip007_test;

BOOST_FIXTURE_TEST_SUITE(lip007_chain_tests, ForkFixture)

BOOST_AUTO_TEST_CASE(valid_stale_and_unavailable)
{
    const auto tip = At(CREDIT);
    BOOST_CHECK(!chain.Selected() && !chain.Projected());
    BOOST_CHECK(chain.CheckTips(tip.hash, chain.Genesis()) == ViewStatus::UNAVAILABLE);
    BOOST_REQUIRE(chain.Refresh(tip) == ViewStatus::VALID);
    BOOST_CHECK(chain.CheckTips(tip.hash, chain.Genesis()) == ViewStatus::VALID);
    BOOST_CHECK(chain.CheckTips(uint256{123}, chain.Genesis()) == ViewStatus::STALE);
    BOOST_CHECK(chain.Selected()->accounts.accounts.empty());
    BOOST_CHECK_EQUAL(chain.Projected()->accounts.at(owner).spendable, INITIAL);
    const auto generation = chain.Generation();
    BOOST_CHECK(chain.Refresh(At(CREDIT, true)) == ViewStatus::VALID);
    BOOST_CHECK(chain.CheckTips(tip.hash, chain.Genesis()) == ViewStatus::STALE);
    BOOST_CHECK(chain.Refresh(tip) == ViewStatus::VALID);
    BOOST_CHECK_EQUAL(chain.Generation(), generation + 2);
    BOOST_CHECK(chain.Refresh({}) == ViewStatus::UNAVAILABLE);
    BOOST_CHECK(!chain.Selected() && !chain.Projected());
    BOOST_CHECK(chain.Submit(aux, {}, 0) == SubmitStatus::UNAVAILABLE);
    BOOST_CHECK(chain.Refresh(At(ACTIVATION - 1)) == ViewStatus::UNAVAILABLE);
    BOOST_REQUIRE(chain.Refresh(At(ACTIVATION)) == ViewStatus::VALID);
    BOOST_CHECK(chain.Selected()->tip.chainwork == 0);
}

BOOST_AUTO_TEST_CASE(verify_every_submission_and_keep_first_proof)
{
    const auto tip = At(CREDIT);
    auto malformed = auxiliary;
    malformed.proof->parent[4] ^= 1;
    BOOST_CHECK(chain.Submit(EncodeBlock(malformed), tip, 0) == SubmitStatus::INVALID);
    BOOST_CHECK(!chain.Lookup(auxiliary.header.GetID()));
    BOOST_REQUIRE(chain.Submit(aux, tip, 0) == SubmitStatus::ACCEPTED);
    const auto id = auxiliary.header.GetID();
    BOOST_REQUIRE(chain.Selected() && chain.Selected()->tip.id == id);
    BOOST_CHECK(chain.Submit(aux, tip, 0) == SubmitStatus::DUPLICATE);
    BOOST_CHECK(chain.Submit(EncodeBlock(malformed), tip, 0) == SubmitStatus::INVALID);
    BOOST_CHECK(chain.Submit(Span<const unsigned char>{aux}.first(aux.size() - 1), tip, 0) == SubmitStatus::INVALID);
    BOOST_CHECK(chain.Selected()->bytes == aux);
    BOOST_CHECK(chain.Selected()->tip.chainwork == 2);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.immature.size(), 1U);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.accounts.at(owner).spendable, INITIAL - DEBIT - 1000);

    auto altered = auxiliary;
    altered.header.registration = uint256{7};
    BOOST_CHECK(chain.Submit(EncodeBlock(altered), tip, 0) == SubmitStatus::INVALID);
    const auto bad = Mine(*chain.Selected(), tip, 120, {request}, 1000);
    BOOST_CHECK(chain.Submit(EncodeBlock(bad), tip, 0) == SubmitStatus::INVALID);
    BOOST_CHECK(!chain.Lookup(bad.header.GetID()));
    BOOST_CHECK(chain.Selected()->tip.id == id);
}

BOOST_AUTO_TEST_CASE(deferred_blocks_and_parent_first_replay)
{
    const auto tip = At(CREDIT);
    auto producer = Instance();
    BOOST_REQUIRE(producer.Submit(aux, tip, 0) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*producer.Selected(), tip, 120);
    const auto raw = EncodeBlock(child);
    BOOST_CHECK(chain.Submit(raw, tip, 0) == SubmitStatus::DEFERRED);
    BOOST_CHECK(chain.Submit(raw, tip, 0) == SubmitStatus::DEFERRED);
    BOOST_CHECK_EQUAL(chain.DeferredCount(), 1U);
    auto missing = tip;
    missing.history = {};
    BOOST_CHECK(chain.Submit(aux, missing, 0) == SubmitStatus::DEFERRED);
    BOOST_CHECK_EQUAL(chain.DeferredCount(), 2U);
    BOOST_CHECK(!chain.Selected());
    BOOST_CHECK_EQUAL(chain.RetryDeferred(tip, 0), 2U);
    BOOST_REQUIRE_EQUAL(chain.Accepted().size(), 2U);
    BOOST_CHECK(chain.Accepted()[0] == auxiliary.header.GetID());
    BOOST_CHECK(chain.Accepted()[1] == child.header.GetID());
    BOOST_REQUIRE(chain.Selected() && chain.Selected()->tip.id == child.header.GetID());
    BOOST_CHECK(chain.Selected()->tip.chainwork == 4);
    const auto future = Mine(*chain.Selected(), tip, 7201);
    BOOST_CHECK(chain.Submit(EncodeBlock(future), tip, 0) == SubmitStatus::DEFERRED);
    BOOST_CHECK_EQUAL(chain.RetryDeferred(tip, 0), 0U);
    BOOST_CHECK_EQUAL(chain.RetryDeferred(tip, 1), 1U);
    BOOST_CHECK_EQUAL(chain.DeferredCount(), 0U);
    BOOST_CHECK(chain.Selected()->tip.id == future.header.GetID());
}

BOOST_AUTO_TEST_CASE(order_independent_tie_and_heavier_fork)
{
    const auto tip = At(CREDIT);
    const auto native = Mine(*chain.Lookup(chain.Genesis()), tip, 60, {request}, 1000);
    BOOST_CHECK_EQUAL(HexStr(native.header.GetID()), "3b8be69563583de7eedde4063ecf13d3e9cfee49f7acd4699759085bb754be72");
    const auto raw = EncodeBlock(native);
    auto other = Instance();
    BOOST_CHECK(chain.Submit(raw, tip, 0) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(chain.Submit(aux, tip, 0) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(other.Submit(aux, tip, 0) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(other.Submit(raw, tip, 0) == SubmitStatus::ACCEPTED);
    // The native fixture wins in wire order, despite being larger as an integer.
    BOOST_REQUIRE(chain.Selected() && other.Selected());
    BOOST_CHECK(chain.Selected()->tip.id == native.header.GetID());
    BOOST_CHECK(other.Selected()->tip.id == chain.Selected()->tip.id);
    const auto child = Mine(*chain.Lookup(auxiliary.header.GetID()), tip, 120);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, 0) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(chain.Selected()->tip.id == child.header.GetID());
    BOOST_CHECK(chain.Selected()->tip.chainwork == 4);
    BOOST_REQUIRE_EQUAL(chain.Selected()->accounts.immature.size(), 1U);
    BOOST_CHECK_EQUAL(HexStr(chain.Selected()->accounts.immature.begin()->first),
                      "1c73192078a531eb44e7ec8924d286c55563c991b59ebbc5366905bbf9c22c10");
}

BOOST_AUTO_TEST_CASE(displaced_reference_rewinds_to_committed_parent)
{
    const auto early = At(CREDIT - 1);
    const auto tip = At(CREDIT);
    const auto fork = At(CREDIT, true);
    const auto parent = Mine(*chain.Lookup(chain.Genesis()), early, 60);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(parent), tip, 0) == SubmitStatus::ACCEPTED);
    const auto* committed = chain.Selected();
    BOOST_REQUIRE(committed);
    const auto first = Mine(*committed, tip, 120, {request}, 1000);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(first), tip, 0) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*chain.Selected(), tip, 180);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, 0) == SubmitStatus::ACCEPTED);
    BOOST_REQUIRE(chain.Refresh(fork) == ViewStatus::VALID);
    BOOST_CHECK(chain.Selected() == committed);
    BOOST_CHECK(committed->accounts.accounts.empty() && committed->accounts.immature.empty());
    BOOST_CHECK_EQUAL(chain.Projected()->accounts.at(owner).spendable, INITIAL);
    BOOST_CHECK(chain.Submit(EncodeBlock(child), fork, 0) == SubmitStatus::DEFERRED);
    const auto replacement = Mine(*committed, fork, 120);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(replacement), fork, 0) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(chain.Selected()->tip.id == replacement.header.GetID());
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.accounts.at(owner).spendable, INITIAL);
    BOOST_CHECK_EQUAL(chain.RetryDeferred(tip, 0), 0U); // Original valid child is a duplicate.
    BOOST_CHECK_EQUAL(chain.DeferredCount(), 0U);
    BOOST_CHECK(chain.Selected()->tip.id == child.header.GetID());
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.accounts.at(owner).sequence, 1U);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.immature.size(), 1U);
}

BOOST_AUTO_TEST_CASE(historical_parent_can_have_eligible_descendants)
{
    const auto early = At(CREDIT);
    const auto tip = At(PAYMENT);
    const auto parent = Mine(*chain.Lookup(chain.Genesis()), early, 60);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(parent), tip, 0) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(!chain.Selected() && !chain.Projected());
    const auto* historical = chain.Lookup(parent.header.GetID());
    BOOST_REQUIRE(historical && historical->tip.chainwork == 2);
    const auto supplied = Mine(*historical, early, 120, {request}, 1000);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(supplied), tip, 0) == SubmitStatus::ACCEPTED);
    BOOST_REQUIRE(chain.Selected() && chain.Selected()->tip.id == supplied.header.GetID());
    BOOST_CHECK(chain.Selected()->tip.chainwork == 4);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.reservations.size(), 1U);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.escrow, INITIAL);
    BOOST_CHECK(chain.Projected()->reservations.empty());
    BOOST_CHECK_EQUAL(chain.Projected()->escrow, INITIAL - DEBIT);
    const auto commit = Mine(*chain.Selected(), tip, 180);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(commit), tip, 0) == SubmitStatus::ACCEPTED);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.escrow, INITIAL - DEBIT);
    BOOST_CHECK(chain.Selected()->accounts.reservations.empty());
    BOOST_REQUIRE(chain.Refresh(early) == ViewStatus::VALID);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.escrow, INITIAL);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.reservations.size(), 1U);
}

BOOST_AUTO_TEST_CASE(unmatched_branch_after_expiry_and_payment)
{
    // Both histories retain the same authorization through the penultimate
    // block. Only the final Litecoin block differs between expiry and payment.
    constexpr uint32_t end{APPROVAL + lip005::PAYOUT_WINDOW};
    const auto history = [this](uint32_t tip, bool pay = false) {
        const auto hash = [pay](uint32_t h) { return Ref(h, pay && h == end); };
        const ActiveReference active = [tip, hash](uint32_t h, const uint256& id) {
            return h <= tip && id == hash(h);
        };
        const PegReader reader = [this, hash, pay, early = At(APPROVAL).history](const uint256& reg, uint32_t h) {
            if (h <= APPROVAL) return early(reg, h);
            PegBlock block;
            block.registration = reg;
            block.height = h;
            block.previous = hash(h - 1);
            block.hash = hash(h);
            block.escrow = INITIAL;
            if (h < end) {
                block.live.emplace(bundle_id, bundle);
                block.authorized = bundle_id;
            } else if (pay) {
                block.operations.emplace_back(Settlement{bundle_id});
                block.escrow -= DEBIT;
            }
            return std::optional<PegBlock>{std::move(block)};
        };
        return LitecoinSnapshot{tip, hash(tip), active, reader};
    };
    const auto live = history(end - 1);
    const auto expired = history(end);
    const auto paid = history(end, true);
    const auto submit = [&](const Block& block, const LitecoinSnapshot& tip) {
        BOOST_REQUIRE(chain.Submit(EncodeBlock(block), tip, 1000) == SubmitStatus::ACCEPTED);
        return block.header.GetID();
    };

    // The higher-work branch commits the authorization without the request.
    const auto matched = submit(auxiliary, live);
    const auto first = submit(Mine(*chain.Lookup(chain.Genesis()), At(APPROVAL), 61), live);
    const auto rival = submit(Mine(*chain.Lookup(first), live, 121), live);
    BOOST_REQUIRE(chain.Lookup(rival)->tip.chainwork == 4);
    BOOST_REQUIRE(chain.Selected() && chain.Selected()->tip.id == matched);
    BOOST_REQUIRE(chain.Refresh(expired) == ViewStatus::VALID);
    BOOST_REQUIRE(chain.Selected()->tip.id == rival);
    BOOST_CHECK_EQUAL(chain.Projected()->escrow, INITIAL);
    BOOST_CHECK_EQUAL(chain.Projected()->accounts.at(owner).sequence, 0U);
    BOOST_CHECK(!chain.Projected()->accounts.at(owner).last_nonce);

    // Switching the Litecoin tip restores the matched branch. A child that
    // commits the projected debit must not charge it a second time.
    BOOST_REQUIRE(chain.Refresh(paid) == ViewStatus::VALID);
    BOOST_REQUIRE(chain.Selected()->tip.id == matched);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.escrow, INITIAL);
    BOOST_CHECK_EQUAL(chain.Projected()->escrow, INITIAL - DEBIT);
    BOOST_CHECK_EQUAL(chain.Projected()->accounts.at(owner).sequence, 1U);
    const auto debit = submit(Mine(*chain.Selected(), paid, 122), paid);
    BOOST_REQUIRE(chain.Selected()->tip.id == debit);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.escrow, INITIAL - DEBIT);
    BOOST_CHECK_EQUAL(chain.Projected()->escrow, INITIAL - DEBIT);

    BOOST_REQUIRE(chain.Refresh(expired) == ViewStatus::VALID);
    BOOST_REQUIRE(chain.Selected()->tip.id == rival);
    const auto restored = submit(Mine(*chain.Selected(), expired, 181), expired);
    BOOST_REQUIRE(chain.Selected()->tip.id == restored && chain.Selected()->tip.chainwork == 6);
    // Re-sign the same nonce at the new reference. Only the never-used
    // branch accepts it, and the payment fork still excludes that branch.
    auto action = std::get<lip005::Request>(DecodeTransaction(request, registration)->action);
    action.terms.reference = end;
    const auto renewed = Sign(registration, 1, 0, 1000, lip005::EncodeMessage(action));
    const auto reuse = [&](const uint256& parent, const LitecoinSnapshot& tip) {
        const auto block = Mine(*chain.Lookup(parent), tip, 241, {renewed}, 1000);
        return chain.Submit(EncodeBlock(block), tip, 1000);
    };
    BOOST_CHECK(reuse(matched, expired) == SubmitStatus::INVALID);
    BOOST_REQUIRE(reuse(restored, expired) == SubmitStatus::ACCEPTED);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.reservations.size(), 1U);
    BOOST_REQUIRE(chain.Refresh(paid) == ViewStatus::VALID);
    BOOST_REQUIRE(chain.Selected()->tip.id == debit);
    BOOST_CHECK(reuse(debit, paid) == SubmitStatus::INVALID);
    BOOST_CHECK_EQUAL(chain.Projected()->escrow, INITIAL - DEBIT);
}

BOOST_AUTO_TEST_CASE(journal_validation_defers_publication)
{
    const auto tip = At(CREDIT);
    BOOST_CHECK(chain.ReplayBlock(aux, At(CREDIT - 1), 60) == SubmitStatus::DEFERRED);
    BOOST_CHECK(chain.DeferredCount() == 0 && chain.Accepted().empty());
    BOOST_CHECK(chain.ReplayBlock(aux, tip, 60) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(chain.ReplayBlock(aux, tip, 60) == SubmitStatus::DUPLICATE);
    auto bad = auxiliary;
    bad.proof->parent[4] ^= 1;
    BOOST_CHECK(chain.ReplayBlock(EncodeBlock(bad), tip, 60) == SubmitStatus::INVALID);
    const auto* parent = chain.Lookup(auxiliary.header.GetID());
    BOOST_REQUIRE(parent);
    const auto child = Mine(*parent, tip, 120);
    BOOST_CHECK(chain.ReplayBlock(EncodeBlock(child), tip, 120) == SubmitStatus::ACCEPTED);
    BOOST_CHECK(!chain.Selected() && !chain.Projected());
    BOOST_REQUIRE_EQUAL(chain.Accepted().size(), 2U);
    BOOST_REQUIRE(chain.Refresh(tip) == ViewStatus::VALID);
    BOOST_CHECK(chain.Selected()->tip.id == child.header.GetID());
    BOOST_CHECK(chain.Selected()->tip.chainwork == 4);
}

BOOST_AUTO_TEST_CASE(first_event_after_activation_only_restart)
{
    const auto path = m_args.GetDataDirBase() / "lip007-first-event";
    const auto activation = ActivationState();
    {
        CDBWrapper db{path, 1 << 20};
        PegJournal history{db, registration};
        history.Append(1, &activation.registrations.at(registration), nullptr, {});
    }
    CDBWrapper db{path, 1 << 20};
    PegJournal history{db, registration};
    const auto height = ACTIVATION + 1;
    const auto snapshot = At(height);
    const auto event = *snapshot.history(registration, height);
    auto invalid = event;
    invalid.previous.SetNull();
    BOOST_CHECK_THROW(history.Append(1, nullptr, nullptr, {{height, invalid}}), std::runtime_error);
    BOOST_CHECK(!history.Load(height, event.hash, event.previous, nullptr));
    history.Append(1, nullptr, nullptr, {{height, event}});
    BOOST_CHECK(history.Load(height, event.hash, event.previous, nullptr));
}

BOOST_AUTO_TEST_CASE(journal_activation_requires_matching_deployment)
{
    CDBWrapper db{m_args.GetDataDirBase() / "lip007-deployment", 1 << 20};
    PegJournal history{db, registration};
    auto reg = ActivationState().registrations.at(registration);
    reg.origin.height = 2;
    reg.activation_height = ACTIVATION + 1;
    reg.activation = Ref(reg.activation_height);
    const auto snapshot = At(reg.activation_height);
    history.Append(2, &reg, nullptr, {});
    BOOST_CHECK(history.Activation(snapshot, 2));
    // The same proposal and activation hashes can survive reindexing even
    // though an earlier deployment changes who first claimed the slot.
    BOOST_CHECK(!history.Activation(snapshot, 1));
    BOOST_CHECK(!history.Activation(snapshot, 1, reg.activation));

    // A legacy record has no deployment field. With no closure undo,
    // ancestry alone is insufficient. Confirmation upgrades the record.
    const uint8_t key{'A'};
    Bytes data;
    CVectorWriter{SER_DISK, 0, data, 0, uint8_t{1}, reg};
    const auto checksum = (HashWriter{} << key << registration << data).GetHash();
    BOOST_REQUIRE(db.Write(key, std::make_pair(checksum, data)));
    BOOST_CHECK(!history.Activation(snapshot, 2));
    BOOST_CHECK(!history.Activation(snapshot, 2, uint256{3}));
    BOOST_CHECK(history.Activation(snapshot, 2, reg.activation));
    BOOST_CHECK(history.Activation(snapshot, 2));
    BOOST_CHECK(!history.Activation(snapshot, 1));
}

BOOST_AUTO_TEST_CASE(checkpoint_with_retained_peg_events)
{
    const auto path = m_args.GetDataDirBase() / "lip007-retained";
    const auto snapshot = At(CREDIT + 2);
    const auto activation = ActivationState();
    std::map<uint32_t, PegBlock> events;
    for (uint32_t h = ACTIVATION + 1; h <= snapshot.height; ++h) {
        events.emplace(h, *snapshot.history(registration, h));
    }
    BOOST_REQUIRE(chain.Submit(aux, snapshot, 60) == SubmitStatus::ACCEPTED);
    BOOST_REQUIRE(chain.Selected());
    {
        CDBWrapper db{path, 1 << 20};
        PegJournal history{db, registration};
        history.Append(1, &activation.registrations.at(registration), nullptr, events);
        history.Checkpoint(*chain.Selected());
    }

    // Cold start: serve the validated Litecoin prefix exclusively from disk.
    // No block reader, original event map, account state or UTXO undo is used.
    events.clear();
    CDBWrapper db{path, 1 << 20};
    PegJournal history{db, registration};
    auto saved = history.Activation(snapshot, 1);
    BOOST_REQUIRE(saved);
    BOOST_CHECK(!history.Activation(snapshot, 2));
    BOOST_CHECK(!history.Activation(At(ACTIVATION - 1), 1));
    lip005::State initial;
    initial.registrations.emplace(registration, *saved);
    auto recovered = Chain::Create(ProfileSpec::Regtest(network), registration, initial);
    BOOST_REQUIRE(recovered);
    for (uint32_t h = ACTIVATION + 1; h <= snapshot.height; ++h) {
        const auto* previous = events.empty() ? nullptr : &events.rbegin()->second;
        auto block = history.Load(h, Ref(h), Ref(h - 1), previous);
        BOOST_REQUIRE(block);
        events.emplace(h, std::move(*block));
    }
    BOOST_CHECK(events.at(CREDIT + 1).live.at(bundle_id) == events.at(CREDIT + 2).live.at(bundle_id));
    auto retained = snapshot;
    retained.history = [&](const uint256& id, uint32_t h) -> std::optional<PegBlock> {
        if (id != registration || !events.count(h)) return {};
        return events.at(h);
    };
    // An active checkpoint cannot silently fall back to genesis. Only a
    // physically present and explicitly deferred block may await replay.
    BOOST_CHECK_THROW(history.VerifyCheckpoint(*recovered, retained), std::runtime_error);
    BOOST_CHECK(!history.VerifyCheckpoint(*recovered, retained, {auxiliary.header.GetID()}));
    BOOST_REQUIRE(recovered->Submit(aux, retained, 60) == SubmitStatus::ACCEPTED);
    BOOST_REQUIRE(recovered->Selected());
    BOOST_CHECK(history.VerifyCheckpoint(*recovered, retained));
    const auto& balances = recovered->Selected()->accounts;
    BOOST_CHECK_EQUAL(balances.accounts.at(owner).spendable, INITIAL - DEBIT - 1000);
    BOOST_CHECK_EQUAL(balances.accounts.at(owner).sequence, 1U);
    BOOST_CHECK_EQUAL(balances.immature.size(), 1U);
    BOOST_CHECK_EQUAL(balances.reservations.size(), 1U);
    BOOST_CHECK(balances.reservations.begin()->second.covering.empty());
    BOOST_CHECK_EQUAL(recovered->Projected()->reservations.begin()->second.covering.count(bundle_id), 1U);

    // A same-height replacement cannot borrow the old event. Both branches
    // remain independently recoverable after changing the active Litecoin tip.
    const auto fork = At(CREDIT, true);
    const auto* parent = &events.at(CREDIT - 1);
    BOOST_CHECK(!history.Load(CREDIT, fork.hash, parent->hash, parent));
    history.Append(1, nullptr, parent, {{CREDIT, *fork.history(registration, CREDIT)}});
    BOOST_REQUIRE(history.Load(CREDIT, fork.hash, parent->hash, parent));
    BOOST_CHECK_THROW(history.Load(CREDIT, fork.hash, uint256{}, parent), std::runtime_error);
    BOOST_REQUIRE(recovered->Refresh(fork) == ViewStatus::VALID);
    BOOST_CHECK(recovered->Selected()->tip.id == recovered->Genesis());
    BOOST_REQUIRE(recovered->Refresh(retained) == ViewStatus::VALID);
    BOOST_CHECK_NO_THROW(history.VerifyCheckpoint(*recovered, retained));

    // A large historical image uses a local DB length, independent of the
    // network vector limit. Simulate a displaced checkpoint's opaque payload.
    Bytes image;
    CVectorWriter{SER_DISK, 0, image, 0, uint8_t{1}, auxiliary.header.GetID(), CREDIT, fork.hash};
    image.resize(MAX_SIZE + 1);
    const auto checksum = (HashWriter{} << uint8_t{'C'} << registration << image).GetHash();
    BOOST_REQUIRE(db.Write(uint8_t{'C'}, std::make_pair(checksum, std::move(image))));
    BOOST_CHECK(history.VerifyCheckpoint(*recovered, retained));

    // Checksum failures are not an empty balance or a history miss.
    BOOST_REQUIRE(db.Write(uint8_t{'C'}, Bytes{0}));
    BOOST_CHECK_THROW(history.VerifyCheckpoint(*recovered, retained), std::runtime_error);
    BOOST_REQUIRE(db.Write(std::make_pair(uint8_t{'E'}, Ref(CREDIT)), Bytes{0}));
    BOOST_CHECK_THROW(history.Load(CREDIT, Ref(CREDIT), parent->hash, parent), std::runtime_error);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace
