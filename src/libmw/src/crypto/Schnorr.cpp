#include <mw/crypto/Schnorr.h>
#include "Context.h"
#include "ConversionUtil.h"

#include <caches/Cache.h>
#include <mw/exceptions/CryptoException.h>
#include <mw/util/VectorUtil.h>

static Locked<LRUCache<SignedMessage, bool>> CACHE(std::make_shared<LRUCache<SignedMessage, bool>>(3000));
static Locked<Context> SCHNORR_CONTEXT(std::make_shared<Context>());

static constexpr uint64_t MAX_WIDTH = 1 << 20;
static constexpr size_t SCRATCH_SPACE_SIZE = 256 * MAX_WIDTH;

// A lone signature is a two-point multiplication, which needs under 5 KB of scratch space.
// The amount of space only selects the multiplication algorithm, never the result.
static constexpr size_t SINGLE_SCRATCH_SPACE_SIZE = 64 * 1024;

Signature Schnorr::Sign(const uint8_t* secretKey, const mw::Hash& message)
{    
    Signature signature;
    const int signedResult = secp256k1_schnorrsig_sign_mweb(
        SCHNORR_CONTEXT.Write()->Randomized(),
        signature.data(),
        nullptr,
        message.data(),
        secretKey,
        nullptr,
        nullptr
    );
    if (signedResult != 1) {
        ThrowCrypto("Failed to sign message.");
    }

    return signature;
}

// Verifies the signatures that are not already cached as a single batch.
static bool VerifyUncached(const std::vector<SignedMessage>& signatures, const size_t scratch_space_size)
{
    std::vector<SignedMessage> unverified_messages;
    std::vector<secp256k1_pubkey> parsedPubKeys;
    std::vector<const uint8_t*> signaturePtrs;
    std::vector<const uint8_t*> messageData;

    for (const SignedMessage& signed_message : signatures) {
        if (CACHE.Read()->Cached(signed_message)) {
            continue;
        }

        unverified_messages.push_back(signed_message);
        parsedPubKeys.push_back(ConversionUtil::ToSecp256k1(signed_message.GetPublicKey()));
        signaturePtrs.push_back(signed_message.GetSignature().data());
        messageData.push_back(signed_message.GetMsgHash().data());
    }

    if (unverified_messages.empty()) {
        return true;
    }

    std::vector<secp256k1_pubkey*> pubKeyPtrs = VectorUtil::ToPointerVec(parsedPubKeys);

    secp256k1_scratch_space* pScratchSpace = secp256k1_scratch_space_create(
        SCHNORR_CONTEXT.Read()->Get(),
        scratch_space_size
    );
    const int verifyResult = secp256k1_schnorrsig_verify_batch(
        SCHNORR_CONTEXT.Read()->Get(),
        pScratchSpace,
        signaturePtrs.data(),
        messageData.data(),
        pubKeyPtrs.data(),
        unverified_messages.size()
    );
    secp256k1_scratch_space_destroy(SCHNORR_CONTEXT.Read()->Get(), pScratchSpace);

    if (verifyResult == 1) {
        for (const SignedMessage& message : unverified_messages) {
            CACHE.Write()->Put(message, true);
        }
    }

    return verifyResult == 1;
}

bool Schnorr::Verify(const Signature& signature, const PublicKey& sumPubKeys, const mw::Hash& message)
{
    // A single signature is verified as a batch of one, so that the verifier which
    // enforces consensus is the only one deciding what a valid signature is.
    return VerifyUncached({SignedMessage(message, sumPubKeys, signature)}, SINGLE_SCRATCH_SPACE_SIZE);
}

bool Schnorr::BatchVerify(const std::vector<SignedMessage>& signatures)
{
    return VerifyUncached(signatures, SCRATCH_SPACE_SIZE);
}
