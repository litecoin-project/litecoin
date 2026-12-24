// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_REGTEST_PQ_H
#define BITCOIN_SCRIPT_REGTEST_PQ_H

#include <span.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>

struct CScriptWitness;

namespace regtest_pq {
constexpr uint8_t ML_DSA_44{1};
constexpr uint8_t FALCON_512{2};
constexpr uint8_t SQISIGN_I{3};
constexpr uint8_t FALCON_RECOVER{4};
constexpr uint8_t HYBRID{0x80};

/** Fixed v4 public key and signature lengths, excluding the suite byte. */
struct WireFormat {
    uint8_t id;
    size_t key_size;
    size_t sig_size;
};
constexpr WireFormat V4_FORMATS[]{
    {ML_DSA_44, 1312, 2420},
    {FALCON_512, 897, 666},
    {SQISIGN_I, 83, 200},
};

/** Initialize the pinned provider before starting script-check threads. */
void Initialize();

/** Provisional budget for one full v4 or v5 proof. */
unsigned int SigOpCost(const CScriptWitness& witness);

/** Verify the committed suite and every signature required by its mode. */
bool Verify(const CScriptWitness& witness, Span<const unsigned char> program, const uint256& sighash, bool grouped = false);
} // namespace regtest_pq

#endif // BITCOIN_SCRIPT_REGTEST_PQ_H
