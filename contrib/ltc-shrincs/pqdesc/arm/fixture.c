/* Copyright (c) 2026 The Litecoin Core developers
 * Distributed under the MIT software license, see the accompanying file COPYING. */

/* Freestanding public regtest fixture. No persistent storage or device I/O. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#ifdef REVIEW
#define STEP static __attribute__((noinline))
#else
#define STEP
#endif
#ifdef COMPACT
#include "falcon-padded-512/clean/inner.h"
#endif
#ifdef HYBRID
#include "secp256k1.h"
#include "secp256k1_preallocated.h"
#include "secp256k1_schnorrsig.h"
#endif

#ifdef FALCON
#define PQ(name) PQCLEAN_FALCONPADDED512_CLEAN_##name
#define SEED_BYTES 48
#define RANDOM_BYTES 88
#else
#define PQ(name) PQCLEAN_MLDSA44_CLEAN_##name
#define SEED_BYTES 32
#define RANDOM_BYTES 32
#endif

uint8_t pk[PQ(CRYPTO_PUBLICKEYBYTES)];
uint8_t sk[PQ(CRYPTO_SECRETKEYBYTES)];
uint8_t sig[PQ(CRYPTO_BYTES)];
uint8_t digest[32], coins[96];
static uint32_t used;

/* Only the SHAKE contexts in PQClean's common/fips202.c need heap storage. */
static uint64_t contexts[4][26];
static unsigned occupied;

void *malloc(size_t n) {
    if (n > sizeof contexts[0]) __builtin_trap();
    for (unsigned i = 0; i < 4; ++i) {
        if (!(occupied & (1u << i))) {
            occupied |= 1u << i;
            return contexts[i];
        }
    }
    __builtin_trap();
}

void free(void *p) {
    for (unsigned i = 0; i < 4; ++i) {
        if (p == contexts[i] && (occupied & (1u << i))) {
            occupied &= ~(1u << i);
            return;
        }
    }
    __builtin_trap();
}

void exit(int status) { (void)status; __builtin_trap(); }
void abort(void) { __builtin_trap(); }

void *memcpy(void *dst, const void *src, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dst)[i] = ((const uint8_t *)src)[i];
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    if ((uintptr_t)dst <= (uintptr_t)src) return memcpy(dst, src, n);
    while (n > 0) {
        --n;
        ((uint8_t *)dst)[n] = ((const uint8_t *)src)[n];
    }
    return dst;
}

void *memset(void *dst, int value, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dst)[i] = (uint8_t)value;
    return dst;
}

/* The host supplies the public derivation input, then fresh signing randomness. */
int PQCLEAN_randombytes(uint8_t *out, size_t n) {
    if (n > sizeof coins - used) __builtin_trap();
    memcpy(out, coins + used, n);
    used += n;
    return 0;
}

STEP int create_key(void) {
    used = 0;
    return PQ(crypto_sign_keypair)(pk, sk) || used != SEED_BYTES || occupied;
}

#ifdef COMPACT
/* Decode the original MSB-first private coefficients and pad the original witness. */
size_t fndsa_trim_i8_decode(unsigned logn, const uint8_t *d, int8_t *f, unsigned bits) {
    size_t len = ((size_t)bits << logn) >> 3;
    if (PQCLEAN_FALCONPADDED512_CLEAN_trim_i8_decode(f, logn, bits, d, len) != len) __builtin_trap();
    return len;
}

int fndsa_comp_encode(unsigned logn, const int16_t *s, uint8_t *out, size_t capacity) {
    size_t n = PQCLEAN_FALCONPADDED512_CLEAN_comp_encode(out, capacity, s, logn);
    if (!n) return 0;
    memset(out + n, 0, capacity - n);
    return 1;
}

/* Keep the original padded Falcon hash-to-point input and encoding. */
void fndsa_hash_to_point(unsigned logn, const uint8_t *nonce, const uint8_t *msg, uint16_t *out) {
    inner_shake256_context sc;
    uint64_t scratch[128];
    if (logn != 9) __builtin_trap();
    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, nonce, 40);
    inner_shake256_inject(&sc, msg, 32);
    inner_shake256_flip(&sc);
    PQCLEAN_FALCONPADDED512_CLEAN_hash_to_point_ct(&sc, out, logn, (uint8_t *)scratch);
    inner_shake256_ctx_release(&sc);
}

int compact_sign(const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *);

STEP int sign_pq(void) {
    return compact_sign(sk, digest, coins, sig) || occupied;
}
#else
STEP int sign_pq(void) {
    size_t size = 0;
    used = 0;
    return PQ(crypto_sign_signature)(sig, &size, digest, sizeof digest, sk)
        || size != sizeof sig || used != RANDOM_BYTES || occupied;
}
#endif

#ifdef HYBRID
uint8_t scalar[32], cosignature[64], xonly[32];

STEP int sign_schnorr(void) {
    uint64_t storage[64];
    secp256k1_keypair pair;
    secp256k1_xonly_pubkey pub;
    if (secp256k1_context_preallocated_size(SECP256K1_CONTEXT_NONE) > sizeof storage) return 1;
    secp256k1_context *ctx = secp256k1_context_preallocated_create(storage, SECP256K1_CONTEXT_NONE);
    int ok = ctx && secp256k1_context_randomize(ctx, coins)
        && secp256k1_keypair_create(ctx, &pair, scalar)
        && secp256k1_keypair_xonly_pub(ctx, &pub, NULL, &pair)
        && secp256k1_xonly_pubkey_serialize(ctx, xonly, &pub)
        && secp256k1_schnorrsig_sign32(ctx, cosignature, digest, &pair, coins + 32);
    if (ctx) secp256k1_context_preallocated_destroy(ctx);
    return !ok;
}
#endif
