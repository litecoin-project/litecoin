#include <mw/crypto/Bulletproofs.h>
#include "Context.h"
#include "ConversionUtil.h"

#include <caches/Cache.h>
#include <mw/crypto/Hasher.h>
#include <mw/exceptions/CryptoException.h>
#include <mw/util/VectorUtil.h>

static constexpr uint64_t MAX_WIDTH = 1 << 20;
static constexpr size_t SCRATCH_SPACE_SIZE = 256 * MAX_WIDTH;
static constexpr size_t PROOF_LEN = 675;
static constexpr size_t NUM_BITS_PROVEN = 64;

// The cache is capped by entry count, not bytes, and the extra data of a proof
// is chosen by the sender (up to several MB per output), so cache a fixed-size
// digest of each verified proof instead of a copy of the proof itself.
static mw::Hash ProofDigest(const ProofData& proof)
{
    Hasher hasher;
    hasher
        .Append(proof.commitment)
        .Append(*proof.pRangeProof)
        .Append(proof.extraData);
    return hasher.hash();
}

static Locked<LRUCache<Commitment, mw::Hash>> CACHE(std::make_shared<LRUCache<Commitment, mw::Hash>>(3000));
static Locked<Context> BP_CONTEXT(std::make_shared<Context>());

bool Bulletproofs::BatchVerify(const std::vector<ProofData>& proofs)
{
    std::vector<secp256k1_pedersen_commitment> secpCommitments;
    secpCommitments.reserve(proofs.size());

    std::vector<const uint8_t*> bulletproofPointers;
    bulletproofPointers.reserve(proofs.size());

    std::vector<const uint8_t*> extraData;
    extraData.reserve(proofs.size());

    std::vector<size_t> extraDataLen;
    extraDataLen.reserve(proofs.size());

    for (const auto& proof : proofs)
    {
        auto cache_writer = CACHE.Write();
        if (!cache_writer->Cached(proof.commitment) || ProofDigest(proof) != cache_writer->Get(proof.commitment)) {
            secpCommitments.push_back(ConversionUtil::ToSecp256k1(proof.commitment));
            bulletproofPointers.emplace_back(proof.pRangeProof->data());

            if (!proof.extraData.empty()) {
                extraData.push_back(proof.extraData.data());
                extraDataLen.push_back(proof.extraData.size());
            } else {
                extraData.push_back(nullptr);
                extraDataLen.push_back(0);
            }
        }
    }

    if (secpCommitments.empty()) {
        return true;
    }

    // array of generator multiplied by value in pedersen commitments (cannot be NULL)
    std::vector<secp256k1_generator> valueGenerators;
    for (size_t i = 0; i < secpCommitments.size(); i++)
    {
        valueGenerators.push_back(secp256k1_generator_const_h);
    }

    std::vector<secp256k1_pedersen_commitment*> commitmentPointers = VectorUtil::ToPointerVec(secpCommitments);

    // Only lock once. If a thread that already has the read lock asks for it again while Generate() waits for the write
    // lock, both can wait for each other forever.
    const auto context_reader = BP_CONTEXT.Read();
    secp256k1_scratch_space* pScratchSpace = secp256k1_scratch_space_create(
        context_reader->Get(),
        SCRATCH_SPACE_SIZE
    );
    const int result = secp256k1_bulletproof_rangeproof_verify_multi(
        context_reader->Get(),
        pScratchSpace,
        context_reader->GetGenerators(),
        bulletproofPointers.data(),
        secpCommitments.size(),
        PROOF_LEN,
        nullptr,
        commitmentPointers.data(),
        1,
        NUM_BITS_PROVEN,
        valueGenerators.data(),
        extraData.data(),
        extraDataLen.data()
    );
    secp256k1_scratch_space_destroy(context_reader->Get(), pScratchSpace);

    if (result == 1) {
        auto cache_writer = CACHE.Write();
        for (const auto& proof : proofs)
        {
            cache_writer->Put(proof.commitment, ProofDigest(proof));
        }
    }

    return result == 1;
}

RangeProof::CPtr Bulletproofs::Generate(
    const uint64_t amount,
    const SecretKey& key,
    const SecretKey& nonce,
    const BigInt<32>& message,
    const std::vector<uint8_t>& extraData)
{
    auto contextWriter = BP_CONTEXT.Write();
    secp256k1_context* pContext = contextWriter->Randomized();

    std::vector<uint8_t> proofBytes(RangeProof::SIZE, 0);
    size_t proofLen = RangeProof::SIZE;

    secp256k1_scratch_space* pScratchSpace = secp256k1_scratch_space_create(pContext, SCRATCH_SPACE_SIZE);

    std::vector<const uint8_t*> blindingFactors({ key.data() });
    int result = secp256k1_bulletproof_rangeproof_prove(
        pContext,
        pScratchSpace,
        contextWriter->GetGenerators(),
        &proofBytes[0],
        &proofLen,
        nullptr,
        nullptr,
        nullptr,
        &amount,
        nullptr,
        blindingFactors.data(),
        nullptr,
        1,
        &secp256k1_generator_const_h,
        NUM_BITS_PROVEN,
        nonce.data(),
        nullptr,
        extraData.data(),
        extraData.size(),
        message.data()
    );
    secp256k1_scratch_space_destroy(pContext, pScratchSpace);

    if (result != 1) {
        ThrowCrypto_F("secp256k1_bulletproof_rangeproof_prove failed with error: {}", result);
    }

    proofBytes.resize(proofLen);
    return std::make_shared<RangeProof>(std::move(proofBytes));
}

BigInt<32> Bulletproofs::Rewind(
    const Commitment& commitment,
    const RangeProof& rangeProof,
    const std::vector<uint8_t>& extraData,
    const SecretKey& nonce)
{
    secp256k1_pedersen_commitment secpCommitment = ConversionUtil::ToSecp256k1(commitment);

    BigInt<32> message;

    size_t message_len = message.size();
    int result = secp256k1_bulletproof_rangeproof_rewind(
        BP_CONTEXT.Read()->Get(),
        message.data(),
        &message_len,
        nullptr,
        nullptr,
        rangeProof.data(),
        rangeProof.size(),
        0,
        &secpCommitment,
        &secp256k1_generator_const_h,
        nonce.data(),
        nullptr,
        extraData.data(),
        extraData.size()
    );

    if (result != 1 || message_len != message.size()) {
        return BigInt<32>{};
    }

    return message;
}
