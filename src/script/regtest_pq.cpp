// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <script/regtest_pq.h>

#include <hash.h>
#include <pubkey.h>
#include <script/script.h>

#include <algorithm>
#include <stdexcept>
#include <string_view>

#ifdef ENABLE_REGTEST_PQ
#include <oqs/oqs.h>
#include <script/regtest_falcon.h>
#endif

namespace regtest_pq {
void Initialize()
{
#ifdef ENABLE_REGTEST_PQ
    if (std::string_view{OQS_version()} != "0.17.0") throw std::runtime_error("-regtestpq requires liboqs 0.17.0");
    OQS_init();
#else
    throw std::runtime_error("-regtestpq requires a build with --enable-regtest-pq");
#endif
}

unsigned int SigOpCost(const CScriptWitness& witness)
{
    // Reserve more of the experimental block budget for SQIsign verification.
    if (witness.stack.size() < 2 || witness.stack[1].empty()) return 257;
    const uint8_t suite{witness.stack[1][0]};
    if (suite == (FALCON_RECOVER | HYBRID)) return 65;
    const unsigned int base{(suite & ~HYBRID) == SQISIGN_I ? 256U : 32U};
    return base + ((suite & HYBRID) != 0);
}

#ifdef ENABLE_REGTEST_PQ
namespace {
struct Scheme {
    size_t key_size;
    size_t sig_size;
    decltype(&OQS_SIG_ml_dsa_44_verify) verify;
};

/** Pin the three wire formats independently of liboqs defaults. */
const Scheme* GetScheme(uint8_t id)
{
    static_assert(OQS_SIG_ml_dsa_44_length_public_key == 1312 && OQS_SIG_ml_dsa_44_length_signature == 2420);
    static_assert(OQS_SIG_falcon_padded_512_length_public_key == 897 && OQS_SIG_falcon_padded_512_length_signature == 666);
    static_assert(OQS_SIG_sqisign_p324_3_length_public_key == 83 && OQS_SIG_sqisign_p324_3_length_signature == 200);
    static const Scheme ml_dsa{1312, 2420, OQS_SIG_ml_dsa_44_verify};
    static const Scheme falcon{897, 666, OQS_SIG_falcon_padded_512_verify};
    static const Scheme sqisign{83, 200, OQS_SIG_sqisign_p324_3_verify};
    switch (id) {
    case ML_DSA_44: return &ml_dsa;
    case FALCON_512: return &falcon;
    case SQISIGN_I: return &sqisign;
    default: return nullptr;
    }
}
/** Reconstruct the public key, check its commitment, then run both ordinary verifiers. */
bool VerifyRecovered(const CScriptWitness& witness, Span<const unsigned char> program, const uint256& sighash)
{
    const auto& stack{witness.stack};
    if (stack.size() != 4 || stack[2].size() != 64 || stack[3].size() != 32) return false;
    HashWriter spend{TaggedHash("Litecoin/Regtest/PQ/GroupSpend")};
    spend.write(MakeByteSpan(program));
    const uint256 message{(spend << sighash).GetSHA256()};
    falcon::PublicKey key;
    if (!falcon::Recover(key, stack[0], Span<const unsigned char>{stack[1]}.subspan(1), message)) return false;
    HashWriter writer{TaggedHash("Litecoin/Regtest/PQ/GroupKey")};
    writer << stack[1][0];
    writer.write(MakeByteSpan(key));
    writer.write(MakeByteSpan(stack[3]));
    const uint256 commitment{writer.GetSHA256()};
    if (!std::equal(commitment.begin(), commitment.end(), program.begin())) return false;
    if (!XOnlyPubKey{stack[3]}.VerifySchnorr(message, stack[2])) return false;
    return OQS_SIG_falcon_padded_512_verify(message.data(), message.size(), stack[0].data(), stack[0].size(), key.data()) == OQS_SUCCESS;
}
} // namespace
#endif

bool Verify(const CScriptWitness& witness, Span<const unsigned char> program, const uint256& sighash, bool grouped)
{
#ifdef ENABLE_REGTEST_PQ
    const auto& stack{witness.stack};
    if (program.size() != 32 || stack.size() < 2 || stack[1].empty()) return false;
    const uint8_t suite{stack[1][0]};
    if (grouped && suite == (FALCON_RECOVER | HYBRID)) return VerifyRecovered(witness, program, sighash);
    const bool hybrid{(suite & HYBRID) != 0};
    if (grouped && suite != (ML_DSA_44 | HYBRID) && suite != (FALCON_512 | HYBRID)) return false;
    const Scheme* scheme{GetScheme(suite & ~HYBRID)};
    if (!scheme || stack.size() != (hybrid ? 4U : 2U)) return false;
    if (stack[0].size() != scheme->sig_size || stack[1].size() != 1 + scheme->key_size) return false;
    if (hybrid && (stack[2].size() != 64 || stack[3].size() != 32)) return false;

    // Fixed lengths make the concatenation of the suite and public keys unambiguous.
    HashWriter writer{TaggedHash(grouped ? "Litecoin/Regtest/PQ/GroupKey" : "Litecoin/Regtest/PQ/Key")};
    writer.write(MakeByteSpan(stack[1]));
    if (hybrid) writer.write(MakeByteSpan(stack[3]));
    const uint256 commitment{writer.GetSHA256()};
    if (!std::equal(commitment.begin(), commitment.end(), program.begin())) return false;

    const auto tag{grouped ? "Litecoin/Regtest/PQ/GroupSpend" : "Litecoin/Regtest/PQ/Spend"};
    const uint256 message{(TaggedHash(tag) << commitment << sighash).GetSHA256()};
    if (hybrid && !XOnlyPubKey{stack[3]}.VerifySchnorr(message, stack[2])) return false;
    return scheme->verify(message.data(), message.size(), stack[0].data(), stack[0].size(), stack[1].data() + 1) == OQS_SUCCESS;
#else
    return false;
#endif
}
} // namespace regtest_pq
