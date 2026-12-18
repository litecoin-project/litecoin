/* Copyright (c) 2026 The Litecoin Core developers
 * Distributed under the MIT software license, see the accompanying file COPYING. */

/* Use the pinned low-memory sampler with Falcon's original message format. */
#include "sign.c"
_Static_assert(FNDSA_SIGNATURE_SIZE(9) == 666, "Unexpected padded length");

/* The emulator must explicitly supply fresh random bytes for every signature. */
int sysrng(void *dst, size_t len) {
    (void)dst;
    (void)len;
    return 0;
}

int compact_sign(const uint8_t *sk, const uint8_t *digest, const uint8_t *random, uint8_t *sig) {
    uint8_t work[20 * 512 + 31];
    uint8_t mu[64] = {0};
    if (sk[0] != 0x59) return 1;
    memcpy(mu, digest, 32);
    /* Separate this fixture's hedging input from upstream FN-DSA. */
    memcpy(mu + 32, "Litecoin/Regtest/Falcon/v1", sizeof("Litecoin/Regtest/Falcon/v1") - 1);
    return sign_step1(9, sk, mu, random, 48, sig, work) != 666;
}
