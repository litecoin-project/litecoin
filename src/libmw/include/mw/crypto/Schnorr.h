#pragma once

#include <mw/models/crypto/Commitment.h>
#include <mw/models/crypto/SecretKey.h>
#include <mw/models/crypto/Signature.h>
#include <mw/models/crypto/PublicKey.h>
#include <mw/models/crypto/Hash.h>
#include <mw/models/crypto/SignedMessage.h>

class Schnorr
{
public:
    //
    // Signs the message hash with the given key.
    // Returns a valid schnorr signature on success.
    // Throws CryptoException on failure.
    //
    static Signature Sign(const uint8_t* secretKey, const mw::Hash& message);

    //
    // Verifies the given signature against the provided public key and message hash.
    // Returns true if the signature is valid, false otherwise.
    //
    static bool Verify(const Signature& signature, const PublicKey& sumPubKeys, const mw::Hash& message);

    //
    // Verifies a batch of signed messages.
    // Returns true if all signatures are valid, false otherwise.
    //
    static bool BatchVerify(const std::vector<SignedMessage>& signatures);
};