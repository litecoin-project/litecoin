#include <consensus/validation.h>
#include <mweb/mweb_node.h>
#include <mw/crypto/Pedersen.h>
#include <mw/models/tx/Kernel.h>
#include <mw/models/tx/Output.h>
#include <mw/models/wallet/StealthAddress.h>
#include <mw/wallet/sign.h>
#include <primitives/transaction.h>
#include <script/standard.h>
#include <test_framework/TestMWEB.h>

#include <set>
#include <string>

BOOST_FIXTURE_TEST_SUITE(TestSign, MWEBTestingSetup)

namespace
{
static void CheckPegInScriptsMatchKernelIDs(const CMutableTransaction& tx)
{
    std::set<mw::Hash> output_kernel_ids;
    for (const CTxOut& out : tx.vout) {
        mw::Hash kernel_id;
        BOOST_REQUIRE(out.scriptPubKey.IsMWEBPegin(&kernel_id));
        output_kernel_ids.insert(kernel_id);
    }

    BOOST_REQUIRE_EQUAL(output_kernel_ids.size(), tx.mweb_tx.kernels.size());

    for (const mw::MutableKernel& kernel : tx.mweb_tx.kernels) {
        const std::optional<mw::Hash> kernel_id = kernel.GetKernelID();
        BOOST_REQUIRE(kernel_id.has_value());
        BOOST_CHECK(output_kernel_ids.count(*kernel_id) == 1);
    }

    TxValidationState state;
    BOOST_CHECK(MWEB::Node::CheckTransaction(CTransaction(tx), state));
}
} // namespace

BOOST_AUTO_TEST_CASE(MultiplePegInsSameAmount)
{
    static constexpr CAmount PEG_IN_AMOUNT{10'000'000};

    CMutableTransaction tx;
    tx.vout = {
        CTxOut{PEG_IN_AMOUNT, GetScriptForPegin(mw::Hash{})},
        CTxOut{PEG_IN_AMOUNT, GetScriptForPegin(mw::Hash{})}
    };

    for (size_t i = 0; i < 2; ++i) {
        mw::MutableOutput output;
        output.amount = PEG_IN_AMOUNT;
        output.address = StealthAddress::Random();
        tx.mweb_tx.outputs.push_back(std::move(output));

        mw::MutableKernel kernel;
        kernel.pegin = PEG_IN_AMOUNT;
        tx.mweb_tx.kernels.push_back(std::move(kernel));
    }

    const auto sign_result = mw::SignTx(tx, SecretKey::Random(), []() -> util::Result<SecretKey> {
        return SecretKey::Random();
    });
    BOOST_REQUIRE(sign_result);

    CheckPegInScriptsMatchKernelIDs(tx);
}

// The offsets SignTx computes cover only the components it signs itself, and
// they are all that ties the inputs it signs to particular outputs. An output
// or kernel that arrives already signed could have been built to soak up value
// its plaintext does not mention, so SignTx must refuse to complete such a
// transaction, and must leave the unsigned components unsigned.
BOOST_AUTO_TEST_CASE(RejectsPartiallySignedTx)
{
    static constexpr CAmount PEG_IN_AMOUNT{10'000'000};

    const SecretKey sender_key = SecretKey::Random();
    BlindingFactor raw_blind;
    const mw::Output signed_output = mw::Output::Create(&raw_blind, sender_key, SecretKey::Random(), StealthAddress::Random(), PEG_IN_AMOUNT, {});
    const mw::Kernel signed_kernel = mw::Kernel::Create(Pedersen::BlindSwitch(raw_blind, PEG_IN_AMOUNT), sender_key, std::nullopt, PEG_IN_AMOUNT, {}, std::nullopt, {});

    for (const bool presigned_output : {true, false}) {
        CMutableTransaction tx;
        tx.vout = {
            CTxOut{PEG_IN_AMOUNT, GetScriptForPegin(mw::Hash{})},
            CTxOut{PEG_IN_AMOUNT, GetScriptForPegin(mw::Hash{})}
        };

        // One peg-in is left for SignTx to build.
        mw::MutableOutput output;
        output.amount = PEG_IN_AMOUNT;
        output.address = StealthAddress::Random();
        tx.mweb_tx.outputs.push_back(output);

        mw::MutableKernel kernel;
        kernel.pegin = PEG_IN_AMOUNT;
        tx.mweb_tx.kernels.push_back(kernel);

        // Of the other, either the output or the kernel is already signed.
        if (presigned_output) {
            output.Update(signed_output);
        } else {
            kernel.Update(signed_kernel);
        }
        tx.mweb_tx.outputs.push_back(output);
        tx.mweb_tx.kernels.push_back(kernel);

        const auto sign_result = mw::SignTx(tx, SecretKey::Random(), []() -> util::Result<SecretKey> {
            return SecretKey::Random();
        });
        BOOST_REQUIRE(!sign_result);
        BOOST_CHECK(util::ErrorString(sign_result).original.find("partially signed") != std::string::npos);
        BOOST_CHECK(!tx.mweb_tx.outputs[0].IsFinal());
        BOOST_CHECK(!tx.mweb_tx.kernels[0].IsFinal());
        BOOST_CHECK(tx.mweb_tx.kernel_offset.IsNull());
        BOOST_CHECK(tx.mweb_tx.stealth_offset.IsNull());
    }
}

// Callers decide whom to trust with a peg-in by whether its kernel is their
// own, so SignTx must report exactly the peg-in kernels it creates: the ones
// the peg-in scripts now name when it signs, and none when the transaction
// arrives fully signed and is left as it is.
BOOST_AUTO_TEST_CASE(ReportsCreatedPeginKernels)
{
    static constexpr CAmount PEG_IN_AMOUNT{10'000'000};
    const mw::SenderKeyGenerator generate_sender_key = []() -> util::Result<SecretKey> { return SecretKey::Random(); };

    CMutableTransaction tx;
    tx.vout = {
        CTxOut{PEG_IN_AMOUNT, GetScriptForPegin(mw::Hash{})},
        CTxOut{PEG_IN_AMOUNT, GetScriptForPegin(mw::Hash{})}
    };
    for (size_t i = 0; i < 2; ++i) {
        mw::MutableOutput output;
        output.amount = PEG_IN_AMOUNT;
        output.address = StealthAddress::Random();
        tx.mweb_tx.outputs.push_back(std::move(output));

        mw::MutableKernel kernel;
        kernel.pegin = PEG_IN_AMOUNT;
        tx.mweb_tx.kernels.push_back(std::move(kernel));
    }

    const auto sign_result = mw::SignTx(tx, SecretKey::Random(), generate_sender_key);
    BOOST_REQUIRE(sign_result);

    std::set<mw::Hash> script_kernel_ids;
    for (const CTxOut& out : tx.vout) {
        mw::Hash kernel_id;
        BOOST_REQUIRE(out.scriptPubKey.IsMWEBPegin(&kernel_id));
        script_kernel_ids.insert(kernel_id);
    }
    BOOST_CHECK_EQUAL(script_kernel_ids.size(), 2U);
    BOOST_CHECK(std::set<mw::Hash>(sign_result->pegin_kernel_ids.begin(), sign_result->pegin_kernel_ids.end()) == script_kernel_ids);

    // Signing again finds nothing left to do, and creates no kernel.
    const auto resign_result = mw::SignTx(tx, SecretKey::Random(), generate_sender_key);
    BOOST_REQUIRE(resign_result);
    BOOST_CHECK(resign_result->pegin_kernel_ids.empty());
}

BOOST_AUTO_TEST_SUITE_END()
