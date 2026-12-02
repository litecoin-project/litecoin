// Copyright (c) 2021 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <mw/crypto/MuSig.h>
#include <mw/crypto/PublicKeys.h>
#include <mw/crypto/Schnorr.h>

#include <secp256k1.h>
#include <secp256k1_aggsig.h>

#include <test_framework/TestMWEB.h>

#include <algorithm>
#include <array>
#include <vector>

namespace {

struct TestSignature {
    SecretKey secret_key;
    PublicKey public_key;
    mw::Hash message;
    Signature signature;
};

TestSignature RandomSignature()
{
    TestSignature test;
    test.secret_key = SecretKey::Random();
    test.public_key = PublicKey::From(test.secret_key);
    test.message = SecretKey::Random().GetBigInt();
    test.signature = Schnorr::Sign(test.secret_key.data(), test.message);
    return test;
}

Signature WithZeroNonce(Signature signature)
{
    std::fill_n(signature.data(), 32, 0x00);
    return signature;
}

// Replaces s with e*x, so that s*G - e*P is the point at infinity instead of R.
Signature WithNonceAtInfinity(const TestSignature& test)
{
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> challenge;
    CSHA256()
        .Write(test.signature.data(), 32)
        .Write(test.public_key.data(), test.public_key.size())
        .Write(test.message.data(), 32)
        .Finalize(challenge.data());

    Signature signature = test.signature;
    std::copy_n(test.secret_key.data(), 32, signature.data() + 32);
    BOOST_REQUIRE(secp256k1_ec_seckey_tweak_mul(secp256k1_context_no_precomp, signature.data() + 32, challenge.data()) == 1);
    return signature;
}

void CountIllegalArgument(const char*, void* data)
{
    ++*static_cast<int*>(data);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(TestAggSig, MWEBTestingSetup)

BOOST_AUTO_TEST_CASE(AggSigInteraction)
{
    mw::Hash message = SecretKey::Random().GetBigInt();

    // Generate sender keypairs
    SecretKey secretKeySender = SecretKey::Random();
    PublicKey publicKeySender = PublicKey::From(secretKeySender);
    SecretKey secretNonceSender = MuSig::GenerateSecureNonce();
    PublicKey publicNonceSender = PublicKey::From(secretNonceSender);

    // Generate receiver keypairs
    SecretKey secretKeyReceiver = SecretKey::Random();
    PublicKey publicKeyReceiver = PublicKey::From(secretKeyReceiver);
    SecretKey secretNonceReceiver = MuSig::GenerateSecureNonce();
    PublicKey publicNonceReceiver = PublicKey::From(secretNonceReceiver);

    // Add pubKeys and pubNonces
    PublicKey sumPubKeys = PublicKeys::Add(
        std::vector<PublicKey>({ publicKeySender, publicKeyReceiver })
    );

    PublicKey sumPubNonces = PublicKeys::Add(
        std::vector<PublicKey>({ publicNonceSender, publicNonceReceiver })
    );

    // Generate partial signatures
    CompactSignature senderPartialSignature = MuSig::CalculatePartial(
        secretKeySender,
        secretNonceSender,
        sumPubKeys,
        sumPubNonces,
        message
    );
    CompactSignature receiverPartialSignature = MuSig::CalculatePartial(
        secretKeyReceiver,
        secretNonceReceiver,
        sumPubKeys,
        sumPubNonces,
        message
    );

    // Validate partial signatures
    const bool senderSigValid = MuSig::VerifyPartial(
        senderPartialSignature,
        publicKeySender,
        sumPubKeys,
        sumPubNonces,
        message
    );
    BOOST_REQUIRE(senderSigValid == true);

    const bool receiverSigValid = MuSig::VerifyPartial(
        receiverPartialSignature,
        publicKeyReceiver,
        sumPubKeys,
        sumPubNonces,
        message
    );
    BOOST_REQUIRE(receiverSigValid == true);

    // Aggregate signature and validate
    Signature aggregateSignature = MuSig::Aggregate(
        std::vector<CompactSignature>({ senderPartialSignature, receiverPartialSignature }),
        sumPubNonces
    );
    const bool aggSigValid = Schnorr::Verify(
        aggregateSignature,
        sumPubKeys,
        message
    );
    BOOST_REQUIRE(aggSigValid == true);
}

BOOST_AUTO_TEST_CASE(SingleSchnorrSig)
{
    mw::Hash message = SecretKey::Random().GetBigInt();
    SecretKey secret_key = SecretKey::Random();
    PublicKey public_key = PublicKey::From(secret_key);
    Signature signature = Schnorr::Sign(secret_key.data(), message);

    const bool valid = Schnorr::Verify(signature, public_key, message);
    BOOST_REQUIRE(valid == true);
}

// Regression test: no curve point has x = 0, so a signature whose nonce x-coordinate
// (its first 32 bytes) is zero cannot be valid. Verifying one used to abort the process
// in the single verifier, which is reachable from an untrusted PSBT. It must be rejected.
BOOST_AUTO_TEST_CASE(ZeroNonceSignatureIsRejected)
{
    const TestSignature test = RandomSignature();
    const Signature zero_nonce = WithZeroNonce(test.signature);

    BOOST_CHECK(!Schnorr::Verify(zero_nonce, test.public_key, test.message));
    BOOST_CHECK(!Schnorr::BatchVerify({SignedMessage(test.message, test.public_key, zero_nonce)}));

    // The genuine signature is unaffected.
    BOOST_CHECK(Schnorr::Verify(test.signature, test.public_key, test.message));
}

// Schnorr::Verify (PSBT finalization) and Schnorr::BatchVerify (consensus) must reach the
// same verdict: both accept a genuine signature, and both reject, without throwing, every
// malformed or mismatched one, including encodings that are out of range for R.x or s.
BOOST_AUTO_TEST_CASE(SingleAndBatchVerifyAgree)
{
    // Valid signatures are cached once accepted, so each verifier gets a fresh one.
    const TestSignature single_first = RandomSignature();
    BOOST_CHECK(Schnorr::Verify(single_first.signature, single_first.public_key, single_first.message));
    const TestSignature batch_first = RandomSignature();
    BOOST_CHECK(Schnorr::BatchVerify({SignedMessage(batch_first.message, batch_first.public_key, batch_first.signature)}));
    BOOST_CHECK(Schnorr::Verify(batch_first.signature, batch_first.public_key, batch_first.message));

    const TestSignature test = RandomSignature();
    const TestSignature other = RandomSignature();

    std::vector<SignedMessage> invalid;
    const auto add_invalid = [&](const Signature& signature) {
        invalid.emplace_back(test.message, test.public_key, signature);
    };

    add_invalid(WithZeroNonce(test.signature));
    add_invalid(WithNonceAtInfinity(test));
    add_invalid(other.signature);

    Signature mutated = test.signature;
    std::fill_n(mutated.data(), 32, 0xff); // R.x is not a field element
    add_invalid(mutated);

    mutated = test.signature;
    std::fill_n(mutated.data() + 32, 32, 0xff); // s is not below the group order
    add_invalid(mutated);

    mutated = test.signature;
    std::fill_n(mutated.data() + 32, 32, 0x00); // s = 0
    add_invalid(mutated);

    // Single-bit corruption of R.x (which may or may not remain on the curve) and of s.
    for (const size_t byte : {0, 15, 31, 32, 47, 63}) {
        for (const uint8_t bit : {0x01, 0x80}) {
            mutated = test.signature;
            mutated.data()[byte] ^= bit;
            add_invalid(mutated);
        }
    }

    invalid.emplace_back(other.message, test.public_key, test.signature);
    invalid.emplace_back(test.message, other.public_key, test.signature);

    for (const SignedMessage& signed_message : invalid) {
        BOOST_CHECK(!Schnorr::Verify(signed_message.GetSignature(), signed_message.GetPublicKey(), signed_message.GetMsgHash()));
        BOOST_CHECK(!Schnorr::BatchVerify({signed_message}));
    }

    // One bad signature fails a whole batch.
    BOOST_CHECK(!Schnorr::BatchVerify({
        SignedMessage(test.message, test.public_key, test.signature),
        SignedMessage(test.message, test.public_key, WithZeroNonce(test.signature)),
    }));
    BOOST_CHECK(Schnorr::Verify(test.signature, test.public_key, test.message));
}

// libsecp256k1's aggsig single verifier is no longer on the Schnorr::Verify path, but it
// remains part of the library. Without an explicit public nonce it rebuilds R from the
// signature, and must report failure when R.x is not on the curve (x = 0 in particular)
// rather than handing an invalid point to the illegal-argument callback and aborting.
BOOST_AUTO_TEST_CASE(AggSigVerifySingleRejectsZeroNonce)
{
    const TestSignature test = RandomSignature();

    secp256k1_context* context = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    int illegal_arguments = 0;
    secp256k1_context_set_illegal_callback(context, CountIllegalArgument, &illegal_arguments);

    secp256k1_pubkey pubkey;
    BOOST_REQUIRE(secp256k1_ec_pubkey_parse(context, &pubkey, test.public_key.data(), test.public_key.size()) == 1);

    const auto verify = [&](const Signature& signature) {
        return secp256k1_aggsig_verify_single(context, signature.data(), test.message.data(), nullptr, &pubkey, &pubkey, nullptr, 0);
    };

    BOOST_CHECK_EQUAL(verify(test.signature), 1);
    BOOST_CHECK_EQUAL(verify(WithZeroNonce(test.signature)), 0);
    BOOST_CHECK_EQUAL(verify(WithNonceAtInfinity(test)), 0);
    BOOST_CHECK_EQUAL(illegal_arguments, 0);

    secp256k1_context_destroy(context);
}

BOOST_AUTO_TEST_SUITE_END()