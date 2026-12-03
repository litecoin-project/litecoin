// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Tests for the PSBTFiller orchestration, driven through CWallet::FillPSBT
// (the thin delegator). The MWEB resolve/sign stages have direct coverage in
// mweb_psbt_tests.cpp; these tests verify the orchestration contract:
// updater-vs-signer behavior, the finalize flag, sighash handling, signed
// input accounting, and the MWEB-before-script signing order that the peg-in
// script rewrite requires.

#include <key_io.h>
#include <psbt.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/signingprovider.h>
#include <script/standard.h>
#include <uint256.h>
#include <test/util/psbt.h>
#include <util/strencodings.h>
#include <wallet/psbt_filler.h>
#include <wallet/test/psbt_test_utils.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>
#include <test/util/setup_common.h>

#include <algorithm>

namespace wallet {

using test::MWEBTestKeys;
using test::PeginTx;
using test::SignableMWEBPSBT;
using test::TestSecret;

BOOST_FIXTURE_TEST_SUITE(psbt_filler_tests, WalletTestingSetup)

namespace {

void ImportDescriptor(CWallet& wallet, const std::string& descriptor)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    FlatSigningProvider provider;
    std::string error;
    std::unique_ptr<Descriptor> desc = Parse(descriptor, provider, error, /*require_checksum=*/false);
    assert(desc);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 10, 0);
    wallet.AddWalletDescriptor(w_desc, provider, "", false);
}

//! A mixed peg-in PSBT: one canonical wpkh input funding the peg-in vout
//! (placeholder script), one MWEB output, one peg-in kernel.
PartiallySignedTransaction MixedPeginPSBT(const CKey& canonical_key, const StealthAddress& recipient)
{
    CMutableTransaction mtx = PeginTx(recipient);
    mtx.vin.emplace_back(COutPoint(uint256::ONE, 0));

    PartiallySignedTransaction psbt(mtx, 2);
    psbt.inputs[0].witness_utxo = CTxOut(110'000, GetScriptForDestination(WitnessV0KeyHash(canonical_key.GetPubKey())));
    return psbt;
}

} // namespace

//! MWEB signing driven purely by descriptor-carried private keys: the wallet
//! holds no keys of its own, all key material rides in the PSBT.
BOOST_AUTO_TEST_CASE(fill_sign_mweb_via_descriptor_keys)
{
    const MWEBTestKeys keys = MWEBTestKeys::Create();
    const mw::Hash output_id = mw::Hash::ValueOf(1);
    const SecretKey shared_secret = TestSecret('b');

    PartiallySignedTransaction psbt = SignableMWEBPSBT(output_id, shared_secret, keys.Address(0));
    psbt.inputs[0].mweb_address_descriptor = keys.Descriptor(0);
    psbt.inputs[0].mweb_output_pubkey = keys.OutputPubKey(0, shared_secret);

    LOCK(m_wallet.cs_wallet);
    bool complete = false;
    size_t n_signed = 0;
    BOOST_REQUIRE_EQUAL(TransactionError::OK,
                        m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, &n_signed, /*finalize=*/true));

    BOOST_CHECK(complete);
    BOOST_CHECK(psbt.IsComplete());
    BOOST_CHECK(PSBTInputSignedAndVerified(psbt, 0, nullptr));
    BOOST_CHECK(psbt.outputs[0].mweb_rangeproof.has_value());
    BOOST_CHECK(psbt.outputs[0].mweb_sig.has_value());
    BOOST_CHECK(psbt.kernels[0].sig.has_value());
    BOOST_CHECK(psbt.mweb_tx_offset.has_value());
    BOOST_CHECK(psbt.mweb_stealth_offset.has_value());

    // The MWEB input signed by the MWEB stage counts toward n_signed.
    BOOST_CHECK_EQUAL(n_signed, 1U);
}

//! An MWEB-only Creator PSBT does not need to know the confidential input
//! amount up front. Once updater metadata is present, the selected inputs and
//! requested outputs uniquely determine the kernel fee.
BOOST_AUTO_TEST_CASE(fill_infers_mweb_creator_kernel_fee)
{
    const MWEBTestKeys keys = MWEBTestKeys::Create();
    const mw::Hash output_id = mw::Hash::ValueOf(11);
    const SecretKey shared_secret = TestSecret('b');

    PartiallySignedTransaction psbt = SignableMWEBPSBT(output_id, shared_secret, keys.Address(0));
    psbt.kernels.clear();
    psbt.inputs[0].mweb_address_descriptor = keys.Descriptor(0);
    psbt.inputs[0].mweb_output_pubkey = keys.OutputPubKey(0, shared_secret);

    LOCK(m_wallet.cs_wallet);
    bool complete = true;
    BOOST_REQUIRE_EQUAL(TransactionError::OK,
                        m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/false, /*bip32derivs=*/false));
    BOOST_CHECK(!complete);
    BOOST_REQUIRE_EQUAL(psbt.kernels.size(), 1U);
    BOOST_CHECK(psbt.kernels[0].fee == std::optional<CAmount>{10'000});
    BOOST_REQUIRE(psbt.kernels[0].features.has_value());
    BOOST_CHECK(*psbt.kernels[0].features & mw::Kernel::FEE_FEATURE_BIT);

    BOOST_REQUIRE_EQUAL(TransactionError::OK,
                        m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false));
    BOOST_CHECK(complete);
    BOOST_CHECK(psbt.IsComplete());
}

BOOST_AUTO_TEST_CASE(fill_infers_mweb_creator_pegout_fee)
{
    const MWEBTestKeys keys = MWEBTestKeys::Create();
    const CKey recipient_key = MWEBTestKeys::ToCKey(TestSecret('7'));
    const mw::Hash output_id = mw::Hash::ValueOf(12);
    const SecretKey shared_secret = TestSecret('b');

    PartiallySignedTransaction psbt;
    psbt.m_psbt_version = 2;
    psbt.tx_version = 2;

    PSBTInput input(2);
    input.mweb_output_id = output_id;
    input.mweb_amount = 100'000;
    input.mweb_shared_secret = shared_secret;
    input.mweb_output_pubkey = keys.OutputPubKey(0, shared_secret);
    input.mweb_address_descriptor = keys.Descriptor(0);
    psbt.inputs.push_back(std::move(input));

    PSBTKernel kernel;
    kernel.pegouts.emplace_back(90'000, GetScriptForDestination(WitnessV0KeyHash(recipient_key.GetPubKey())));
    psbt.kernels.push_back(std::move(kernel));

    LOCK(m_wallet.cs_wallet);
    bool complete = false;
    BOOST_REQUIRE_EQUAL(TransactionError::OK,
                        m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false));
    BOOST_CHECK(complete);
    BOOST_CHECK(psbt.kernels[0].fee == std::optional<CAmount>{10'000});
    BOOST_CHECK(psbt.IsComplete());
}

BOOST_AUTO_TEST_CASE(fill_rejects_mweb_creator_outputs_above_inputs)
{
    const MWEBTestKeys keys = MWEBTestKeys::Create();
    PartiallySignedTransaction psbt = SignableMWEBPSBT(mw::Hash::ValueOf(13), TestSecret('b'), keys.Address(0));
    psbt.kernels.clear();
    psbt.inputs[0].mweb_amount = 80'000;

    LOCK(m_wallet.cs_wallet);
    bool complete = false;
    BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/false, /*bip32derivs=*/false) == TransactionError::INVALID_PSBT);
}

//! The stage-ordering contract: MWEB signing rewrites the peg-in script, and
//! the canonical signature (produced afterwards) commits to the rewrite.
BOOST_AUTO_TEST_CASE(fill_mixed_counts_n_signed)
{
    const MWEBTestKeys keys = MWEBTestKeys::Create();
    const CKey key = MWEBTestKeys::ToCKey(TestSecret('7'));

    LOCK(m_wallet.cs_wallet);
    m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    ImportDescriptor(m_wallet, strprintf("wpkh(%s)", EncodeSecret(key)));

    PartiallySignedTransaction psbt = MixedPeginPSBT(key, keys.Address(0));

    bool complete = false;
    size_t n_signed = 0;
    BOOST_REQUIRE_EQUAL(TransactionError::OK,
                        m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, &n_signed, /*finalize=*/true));

    BOOST_CHECK(complete);
    BOOST_CHECK_EQUAL(n_signed, 1U); // the canonical wpkh input

    // The placeholder peg-in script was rewritten to the final kernel ID...
    mw::Hash script_kernel_id;
    BOOST_REQUIRE(psbt.outputs[0].script.has_value());
    BOOST_REQUIRE(psbt.outputs[0].script->IsMWEBPegin(&script_kernel_id));
    BOOST_CHECK(!script_kernel_id.IsZero());

    // ...and the canonical witness verifies against the REWRITTEN transaction:
    // the signature was necessarily produced after the MWEB stage.
    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbt);
    BOOST_CHECK(PSBTInputSignedAndVerified(psbt, 0, &txdata));

    // End to end: the finalized transaction carries both sides.
    const util::Result<CMutableTransaction> final_tx = FinalizePSBT(psbt);
    BOOST_REQUIRE(bool{final_tx});
    BOOST_CHECK(!final_tx->vin[0].scriptWitness.IsNull());
    BOOST_CHECK(!final_tx->mweb_tx.IsNull());
}

BOOST_AUTO_TEST_CASE(fill_finalize_false_yields_partial_sigs)
{
    const CKey key = MWEBTestKeys::ToCKey(TestSecret('7'));
    const CScript wpkh_script = GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey()));

    LOCK(m_wallet.cs_wallet);
    m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    ImportDescriptor(m_wallet, strprintf("wpkh(%s)", EncodeSecret(key)));

    const auto make_psbt = [&] {
        PartiallySignedTransaction psbt;
        psbt.m_psbt_version = 2;
        psbt.tx_version = 2;
        PSBTInput input(2);
        input.prev_txid = uint256::ONE;
        input.prev_out = 0;
        input.witness_utxo = CTxOut(110'000, wpkh_script);
        psbt.inputs.push_back(input);
        PSBTOutput output(2);
        output.amount = 100'000;
        output.script = wpkh_script;
        psbt.outputs.push_back(output);
        return psbt;
    };

    // finalize=false: a partial signature only; FinalizePSBT completes it later.
    {
        PartiallySignedTransaction psbt = make_psbt();
        bool complete = true;
        BOOST_REQUIRE_EQUAL(TransactionError::OK,
                            m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, nullptr, /*finalize=*/false));
        BOOST_CHECK(!complete);
        BOOST_CHECK_EQUAL(psbt.inputs[0].partial_sigs.size(), 1U);
        BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull());

        BOOST_CHECK(bool{FinalizePSBT(psbt)});
        BOOST_CHECK(psbt.IsComplete());
    }
    // finalize=true: the final witness is produced directly.
    {
        PartiallySignedTransaction psbt = make_psbt();
        bool complete = false;
        BOOST_REQUIRE_EQUAL(TransactionError::OK,
                            m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, nullptr, /*finalize=*/true));
        BOOST_CHECK(complete);
        BOOST_CHECK(!psbt.inputs[0].final_script_witness.IsNull());
    }
}

//! sign=false is a pure Updater pass: metadata may be attached but no
//! signatures are produced and the peg-in placeholder is left untouched.
BOOST_AUTO_TEST_CASE(fill_sign_false_is_pure_updater)
{
    const MWEBTestKeys keys = MWEBTestKeys::Create();
    const CKey key = MWEBTestKeys::ToCKey(TestSecret('7'));

    LOCK(m_wallet.cs_wallet);
    m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    ImportDescriptor(m_wallet, strprintf("wpkh(%s)", EncodeSecret(key)));

    PartiallySignedTransaction psbt = MixedPeginPSBT(key, keys.Address(0));

    bool complete = true;
    BOOST_REQUIRE_EQUAL(TransactionError::OK,
                        m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/false, /*bip32derivs=*/false, nullptr, /*finalize=*/true));

    BOOST_CHECK(!complete);
    BOOST_CHECK(psbt.inputs[0].partial_sigs.empty());
    BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull());
    BOOST_CHECK(!psbt.outputs[1].mweb_sig.has_value());
    BOOST_CHECK(!psbt.kernels[0].sig.has_value());
    BOOST_CHECK(!psbt.mweb_tx_offset.has_value());

    // The peg-in script is still the placeholder: no rewrite without signing.
    mw::Hash script_kernel_id;
    BOOST_REQUIRE(psbt.outputs[0].script.has_value());
    BOOST_REQUIRE(psbt.outputs[0].script->IsMWEBPegin(&script_kernel_id));
    BOOST_CHECK(script_kernel_id.IsZero());
}

BOOST_AUTO_TEST_CASE(fill_sighash_types)
{
    const CKey key = MWEBTestKeys::ToCKey(TestSecret('7'));
    const CScript wpkh_script = GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey()));

    LOCK(m_wallet.cs_wallet);
    m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    ImportDescriptor(m_wallet, strprintf("wpkh(%s)", EncodeSecret(key)));

    PartiallySignedTransaction psbt;
    psbt.m_psbt_version = 2;
    psbt.tx_version = 2;
    PSBTInput input(2);
    input.prev_txid = uint256::ONE;
    input.prev_out = 0;
    input.witness_utxo = CTxOut(110'000, wpkh_script);
    psbt.inputs.push_back(input);
    PSBTOutput output(2);
    output.amount = 100'000;
    output.script = wpkh_script;
    psbt.outputs.push_back(output);

    const int sighash = SIGHASH_SINGLE | SIGHASH_ANYONECANPAY;
    bool complete = false;
    BOOST_REQUIRE_EQUAL(TransactionError::OK,
                        m_wallet.FillPSBT(psbt, complete, sighash, /*sign=*/true, /*bip32derivs=*/false, nullptr, /*finalize=*/true));
    BOOST_CHECK(complete);

    // The produced signature's trailing hashtype byte reflects the request.
    BOOST_REQUIRE(!psbt.inputs[0].final_script_witness.IsNull());
    const std::vector<unsigned char>& sig = psbt.inputs[0].final_script_witness.stack.at(0);
    BOOST_REQUIRE(!sig.empty());
    BOOST_CHECK_EQUAL(sig.back(), static_cast<unsigned char>(sighash));
}

BOOST_AUTO_TEST_CASE(fill_error_paths)
{
    // An MWEB descriptor inconsistent with the input's output pubkey is an
    // invalid PSBT; nothing is signed.
    {
        const MWEBTestKeys keys = MWEBTestKeys::Create();
        const SecretKey shared_secret = TestSecret('b');
        PartiallySignedTransaction psbt = SignableMWEBPSBT(mw::Hash::ValueOf(1), shared_secret, keys.Address(0));
        psbt.inputs[0].mweb_address_descriptor = keys.Descriptor(0);
        psbt.inputs[0].mweb_output_pubkey = keys.OutputPubKey(5, shared_secret); // wrong subaddress

        LOCK(m_wallet.cs_wallet);
        bool complete = true;
        size_t n_signed = 0;
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, &n_signed, /*finalize=*/true) == TransactionError::INVALID_PSBT);
        BOOST_CHECK_EQUAL(n_signed, 0U);
        BOOST_CHECK(!psbt.inputs[0].mweb_sig.has_value());
    }

    // A canonical input whose previous transaction is unknown to the wallet
    // simply stays unsigned: not an error, just incomplete.
    {
        PartiallySignedTransaction psbt;
        psbt.m_psbt_version = 2;
        psbt.tx_version = 2;
        PSBTInput input(2);
        input.prev_txid = uint256::ONE;
        input.prev_out = 0;
        psbt.inputs.push_back(input);

        LOCK(m_wallet.cs_wallet);
        bool complete = true;
        BOOST_REQUIRE_EQUAL(TransactionError::OK,
                            m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, nullptr, /*finalize=*/true));
        BOOST_CHECK(!complete);
        BOOST_CHECK(!PSBTInputSigned(psbt.inputs[0]));
    }
}

// A peg-in output moves value into the MWEB under whichever kernel its script
// names. The canonical signature covers that script but none of the MWEB data,
// so a PSBT naming a kernel it does not carry could be completed after signing
// with any MWEB transaction the kernel's author likes. The wallet must not sign.
BOOST_AUTO_TEST_CASE(fill_rejects_pegin_without_kernel)
{
    const CKey key = MWEBTestKeys::ToCKey(TestSecret('7'));
    const CScript wpkh_script = GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey()));

    LOCK(m_wallet.cs_wallet);
    m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    ImportDescriptor(m_wallet, strprintf("wpkh(%s)", EncodeSecret(key)));

    for (const uint32_t version : {0U, 2U}) {
        CMutableTransaction mtx;
        mtx.vin.emplace_back(COutPoint(uint256::ONE, 0));
        mtx.vout.emplace_back(10'000, wpkh_script);
        mtx.vout.emplace_back(99'000, GetScriptForPegin(mw::Hash::ValueOf(7)));

        PartiallySignedTransaction psbt(mtx, version);
        psbt.inputs[0].witness_utxo = CTxOut(110'000, wpkh_script);

        bool complete = true;
        size_t n_signed = 0;
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, &n_signed, /*finalize=*/true) == TransactionError::INVALID_PSBT);
        BOOST_CHECK_EQUAL(n_signed, 0U);
        BOOST_CHECK(!PSBTInputSigned(psbt.inputs[0]));
        BOOST_CHECK(psbt.inputs[0].partial_sigs.empty());
    }
}

// A wallet with only canonical inputs may be handed a PSBT whose MWEB side
// others have already signed, and be told to trust them. It cannot open their
// outputs, but it does review a single fee across both layers, so the amounts
// stated for the MWEB side have to add up at least. When they do, co-signing
// works; when they do not, the wallet must not sign its canonical inputs,
// however much the other signer is trusted.
BOOST_AUTO_TEST_CASE(fill_rejects_unbalanced_mweb_amounts)
{
    const CKey key = MWEBTestKeys::ToCKey(TestSecret('7'));
    const CScript wpkh_script = GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey()));

    LOCK(m_wallet.cs_wallet);
    m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    ImportDescriptor(m_wallet, strprintf("wpkh(%s)", EncodeSecret(key)));

    // A complete peg-in of 100k: an output of 90k and a kernel paying a fee of 10k.
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(uint256::ONE, 0));
    test::AddPresignedOutputAndKernel(mtx.mweb_tx, StealthAddress::Random(), 90'000, /*fee=*/10'000, /*pegin=*/100'000);
    mtx.vout.emplace_back(100'000, GetScriptForPegin(*mtx.mweb_tx.kernels[0].GetKernelID()));

    for (const CAmount stated_amount : {CAmount{90'000}, CAmount{50'000}}) {
        PartiallySignedTransaction psbt(mtx, 2);
        psbt.inputs[0].witness_utxo = CTxOut(100'000, wpkh_script);
        const auto mweb_output = std::find_if(psbt.outputs.begin(), psbt.outputs.end(), [](const PSBTOutput& output) { return output.IsMWEB(); });
        BOOST_REQUIRE(mweb_output != psbt.outputs.end());
        mweb_output->amount = stated_amount;

        bool complete = false;
        size_t n_signed = 0;
        const TransactionError result = m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, &n_signed, /*finalize=*/true, /*trust_mweb_signer=*/true);
        if (stated_amount == 90'000) {
            BOOST_CHECK(result == TransactionError::OK);
            BOOST_CHECK_EQUAL(n_signed, 1U);
            BOOST_CHECK(PSBTInputSigned(psbt.inputs[0]));
        } else {
            BOOST_CHECK(result == TransactionError::INVALID_PSBT);
            BOOST_CHECK_EQUAL(n_signed, 0U);
            BOOST_CHECK(!PSBTInputSigned(psbt.inputs[0]));
            BOOST_CHECK(psbt.inputs[0].partial_sigs.empty());
        }
    }
}

// The property that makes a peg-in through someone else's kernel unsafe to sign
// for. One kernel is completed into two valid MWEB transactions, paying
// different recipients, and a signature on the canonical input that funds the
// peg-in is the same for both: it covers the script naming the kernel and
// nothing else of the MWEB side. Whoever created the kernel can therefore show
// one set of outputs for review and broadcast another.
BOOST_AUTO_TEST_CASE(pegin_kernel_creator_can_replace_mweb_outputs)
{
    const CKey key = MWEBTestKeys::ToCKey(TestSecret('7'));
    const test::PeginKernelCreator creator(/*pegin=*/100'000, /*fee=*/10'000);

    const auto tx_paying = [&](const StealthAddress& recipient) {
        CMutableTransaction mtx;
        mtx.vin.emplace_back(COutPoint(uint256::ONE, 0));
        mtx.vout.emplace_back(100'000, GetScriptForPegin(creator.kernel.GetKernelID()));
        mtx.mweb_tx = creator.PayTo(recipient, 90'000);
        return mtx;
    };
    const CMutableTransaction reviewed = tx_paying(StealthAddress::Random());
    const CMutableTransaction broadcast = tx_paying(StealthAddress::Random());

    for (const CMutableTransaction& mtx : {reviewed, broadcast}) {
        const CTransaction tx(mtx);
        BOOST_REQUIRE(!tx.mweb_tx.IsNull());
        BOOST_CHECK(!tx.mweb_tx.m_transaction->Validate().has_value());
        BOOST_REQUIRE_EQUAL(tx.mweb_tx.m_transaction->GetKernels().size(), 1U);
        BOOST_CHECK(tx.mweb_tx.m_transaction->GetKernels()[0].GetKernelID() == creator.kernel.GetKernelID());
    }
    BOOST_CHECK(reviewed.mweb_tx.outputs[0].CalcOutputID() != broadcast.mweb_tx.outputs[0].CalcOutputID());

    const CScript script_code = GetScriptForDestination(PKHash(key.GetPubKey()));
    BOOST_CHECK(SignatureHash(script_code, reviewed, 0, SIGHASH_ALL, 110'000, SigVersion::WITNESS_V0) ==
                SignatureHash(script_code, broadcast, 0, SIGHASH_ALL, 110'000, SigVersion::WITNESS_V0));
}

// A PSBT whose MWEB side arrives signed pegs in through a kernel of the party
// that signed it, so signing the canonical input hands that party the peg-in
// (see pegin_kernel_creator_can_replace_mweb_outputs). The wallet must refuse
// with an error that says so, sign once it is told to trust that party, and
// not get in the way of anything short of signing: updating the PSBT,
// processing it once nothing is left to sign, or a watch-only wallet.
BOOST_AUTO_TEST_CASE(fill_refuses_pegin_through_foreign_kernel)
{
    const CKey key = MWEBTestKeys::ToCKey(TestSecret('7'));
    const CScript wpkh_script = GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey()));

    // A complete peg-in of 100k, signed by someone else.
    const test::PeginKernelCreator counterparty(/*pegin=*/100'000, /*fee=*/10'000);
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(uint256::ONE, 0));
    mtx.vout.emplace_back(100'000, GetScriptForPegin(counterparty.kernel.GetKernelID()));
    mtx.mweb_tx = counterparty.PayTo(StealthAddress::Random(), 90'000);
    const auto make_psbt = [&] {
        PartiallySignedTransaction psbt(mtx, 2);
        psbt.inputs[0].witness_utxo = CTxOut(100'000, wpkh_script);
        const auto mweb_output = std::find_if(psbt.outputs.begin(), psbt.outputs.end(), [](const PSBTOutput& output) { return output.IsMWEB(); });
        BOOST_REQUIRE(mweb_output != psbt.outputs.end());
        mweb_output->amount = 90'000;
        return psbt;
    };

    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        ImportDescriptor(m_wallet, strprintf("wpkh(%s)", EncodeSecret(key)));

        PartiallySignedTransaction psbt = make_psbt();
        BOOST_CHECK(PegsInThroughForeignKernel(m_wallet, psbt));

        // Signing is refused, for either way of leaving a signature in the PSBT.
        for (const bool finalize : {true, false}) {
            bool complete = true;
            size_t n_signed = 0;
            BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, &n_signed, finalize) == TransactionError::MWEB_SIGNER_NOT_TRUSTED);
            BOOST_CHECK_EQUAL(n_signed, 0U);
            BOOST_CHECK(!PSBTInputSigned(psbt.inputs[0]));
            BOOST_CHECK(psbt.inputs[0].partial_sigs.empty());
        }

        // Updating is not.
        bool complete = true;
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/false, /*bip32derivs=*/true) == TransactionError::OK);
        BOOST_CHECK(!complete);
        BOOST_CHECK(!PSBTInputSigned(psbt.inputs[0]));
        BOOST_CHECK(psbt.inputs[0].partial_sigs.empty());

        // Told to trust the signer of the MWEB side, the wallet signs.
        size_t n_signed = 0;
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, &n_signed, /*finalize=*/true, /*trust_mweb_signer=*/true) == TransactionError::OK);
        BOOST_CHECK(complete);
        BOOST_CHECK_EQUAL(n_signed, 1U);
        const PrecomputedTransactionData txdata = PrecomputePSBTData(psbt);
        BOOST_CHECK(PSBTInputSignedAndVerified(psbt, 0, &txdata));

        // That did not make the kernel the wallet's own, but with every input
        // signed there is nothing left to refuse.
        BOOST_CHECK(PegsInThroughForeignKernel(m_wallet, psbt));
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false) == TransactionError::OK);
        BOOST_CHECK(complete);
    }

    // A wallet without private keys is asked to sign by default too, but can
    // only ever update.
    {
        CWallet watch_only(m_node.chain.get(), "", m_args, CreateMockWalletDatabase());
        BOOST_REQUIRE(watch_only.LoadWallet() == DBErrors::LOAD_OK);
        LOCK(watch_only.cs_wallet);
        watch_only.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        watch_only.SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        ImportDescriptor(watch_only, strprintf("wpkh(%s)", HexStr(key.GetPubKey())));

        PartiallySignedTransaction psbt = make_psbt();
        bool complete = true;
        BOOST_CHECK(watch_only.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/true) == TransactionError::OK);
        BOOST_CHECK(!complete);
        BOOST_CHECK(!PSBTInputSigned(psbt.inputs[0]));
    }
}

// A wallet that created the MWEB side of a peg-in is the only one able to
// change it, so it goes on to sign the canonical input that funds the peg-in
// in a later pass as well, without being told to trust anybody. Another wallet
// holding the same canonical key did not create the kernel, and must refuse the
// very same PSBT.
BOOST_AUTO_TEST_CASE(fill_signs_pegin_through_own_kernel_in_later_pass)
{
    const MWEBTestKeys keys = MWEBTestKeys::Create();
    const CKey key = MWEBTestKeys::ToCKey(TestSecret('7'));

    PartiallySignedTransaction psbt = MixedPeginPSBT(key, keys.Address(0));
    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        ImportDescriptor(m_wallet, strprintf("wpkh(%s)", EncodeSecret(key)));

        BOOST_CHECK(!PegsInThroughForeignKernel(m_wallet, psbt)); // only a placeholder so far

        bool complete = false;
        BOOST_REQUIRE_EQUAL(TransactionError::OK, m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false));
        BOOST_REQUIRE(complete);
        BOOST_REQUIRE(psbt.kernels[0].IsSigned());
        BOOST_CHECK(!PegsInThroughForeignKernel(m_wallet, psbt));
    }

    // The PSBT as it stands when the MWEB side is signed and the canonical input is not.
    psbt.inputs[0].final_script_witness.SetNull();
    BOOST_REQUIRE(!PSBTInputSigned(psbt.inputs[0]));

    {
        CWallet other(m_node.chain.get(), "", m_args, CreateMockWalletDatabase());
        BOOST_REQUIRE(other.LoadWallet() == DBErrors::LOAD_OK);
        LOCK(other.cs_wallet);
        other.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        ImportDescriptor(other, strprintf("wpkh(%s)", EncodeSecret(key)));

        PartiallySignedTransaction copy = psbt;
        bool complete = true;
        BOOST_CHECK(PegsInThroughForeignKernel(other, copy));
        BOOST_CHECK(other.FillPSBT(copy, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false) == TransactionError::MWEB_SIGNER_NOT_TRUSTED);
        BOOST_CHECK(!PSBTInputSigned(copy.inputs[0]));
    }

    LOCK(m_wallet.cs_wallet);
    bool complete = false;
    size_t n_signed = 0;
    BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, &n_signed) == TransactionError::OK);
    BOOST_CHECK(complete);
    BOOST_CHECK_EQUAL(n_signed, 1U);
    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbt);
    BOOST_CHECK(PSBTInputSignedAndVerified(psbt, 0, &txdata));
}

//! The signing-key sources must yield usable values even for a wallet without
//! an MWEB keychain (the documented random fallback), so descriptor-key
//! signing works on key-less wallets.
BOOST_AUTO_TEST_CASE(rewind_and_sender_key_sources)
{
    const SecretKey rewind = GetMWEBRewindKeyForSigning(m_wallet);
    BOOST_CHECK_EQUAL(rewind.size(), 32U);

    const mw::SenderKeyGenerator generate = GetMWEBSenderKeyGeneratorForSigning(m_wallet);
    const util::Result<SecretKey> sender_key = generate();
    BOOST_REQUIRE(bool{sender_key});
    BOOST_CHECK_EQUAL(sender_key->size(), 32U);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
