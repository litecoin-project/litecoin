/* Copyright (c) 2026 The Litecoin Core developers
 * Distributed under the MIT software license, see the accompanying file COPYING. */

/* One parent, up to eight v4 inputs and one v4 output on private regtest. */
#include "fixture.c"
#include "secp256k1.h"
#include "hash_impl.h"

#define MAX_INPUTS 8
#define MAX_FEE 100000
#define MAX_AMOUNT 8400000000000000ULL
#define HASH_INIT(h, tag) secp256k1_sha256_initialize_tagged(&(h), (const uint8_t *)(tag), sizeof(tag) - 1)

typedef secp256k1_sha256 Hash;
typedef struct {
    const uint8_t *input[MAX_INPUTS], *spent[MAX_INPUTS], *output;
    uint64_t amount, fee;
    unsigned count;
} Payment;

/* Mailbox for a parent and an unsigned transaction, each prefixed by a 16-bit length. */
uint8_t packet[2304], key_input[SEED_BYTES], entropy[160];
uint32_t packet_length;
char screen[208];
static uint8_t approved_hash[32];
static unsigned cursor;
static enum { IDLE, DISPLAYED, APPROVED } state;

static uint64_t read_le(const uint8_t *p, unsigned length) {
    uint64_t v = 0;
    while (length) v = (v << 8) | p[--length];
    return v;
}

static int equal32(const uint8_t *a, const uint8_t *b) {
    unsigned diff = 0;
    for (unsigned i = 0; i < 32; ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}

static void hash256(const uint8_t *data, size_t size, uint8_t out[32]) {
    Hash h;
    secp256k1_sha256_initialize(&h);
    secp256k1_sha256_write(&h, data, size);
    secp256k1_sha256_finalize(&h, out);
}

static int valid_output(const uint8_t *out) {
    uint64_t value = read_le(out, 8);
    return value > 0 && value <= MAX_AMOUNT && out[8] == 34 && out[9] == 0x54 && out[10] == 32;
}

/* Authenticate previous amounts and programs against each input's funding txid. */
static int parse(Payment *p) {
    if (packet_length < 4 || packet_length > sizeof packet) return 0;
    unsigned plen = read_le(packet, 2);
    if (plen < 52 || plen + 4 > packet_length) return 0;
    const uint8_t *parent = packet + 2;
    const uint8_t *tx = parent + plen + 2;
    unsigned len = read_le(tx - 2, 2);
    if (plen + 4 + len != packet_length || len < 94) return 0;

    /* Only the stripped, single-input funding coinbase used in this experiment. */
    if (read_le(parent, 4) != 2 || parent[4] != 1 || read_le(parent + 37, 4) != 0xffffffff) return 0;
    for (unsigned i = 5; i < 37; ++i) if (parent[i]) return 0;
    unsigned script_len = parent[41], pos = 46 + script_len;
    if (script_len < 2 || script_len > 100 || pos + 5 > plen) return 0;
    unsigned outputs = parent[pos++];
    if (!outputs || outputs > 48 || pos + 43 * outputs + 4 != plen) return 0;
    for (unsigned i = 0; i < outputs; ++i) if (!valid_output(parent + pos + 43 * i)) return 0;
    uint8_t id[32];
    hash256(parent, plen, id);
    hash256(id, 32, id);

    p->count = tx[4];
    if (read_le(tx, 4) != 2 || !p->count || p->count > MAX_INPUTS ||
        len != 53 + 41 * p->count || read_le(tx + len - 4, 4) != 0) return 0;
    uint64_t total = 0, seen = 0;
    for (unsigned i = 0; i < p->count; ++i) {
        const uint8_t *in = tx + 5 + 41 * i;
        uint32_t n = read_le(in + 32, 4);
        if (!equal32(in, id) || n >= outputs || (seen & (1ULL << n)) ||
            in[36] || read_le(in + 37, 4) != 0xfffffffd) return 0;
        seen |= 1ULL << n;
        p->input[i] = in;
        p->spent[i] = parent + pos + 43 * n;
        total += read_le(p->spent[i], 8);
        if (total > MAX_AMOUNT) return 0;
    }
    p->output = tx + 6 + 41 * p->count;
    if (p->output[-1] != 1 || !valid_output(p->output)) return 0;
    p->amount = read_le(p->output, 8);
    if (p->amount >= total) return 0;
    p->fee = total - p->amount;
    return p->fee <= MAX_FEE;
}

/* Encode a full rltc witness-v4 destination for the trusted display. */
static uint32_t polymod(uint32_t c, unsigned value) {
    static const uint32_t gen[] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    uint32_t high = c >> 25;
    c = ((c & 0x1ffffff) << 5) ^ value;
    for (unsigned i = 0; i < 5; ++i) if ((high >> i) & 1) c ^= gen[i];
    return c;
}

static char *address(char *out, const uint8_t *program) {
    static const char alphabet[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    static const char hrp[] = "rltc";
    uint32_t c = 1;
    for (unsigned i = 0; i < 4; ++i) c = polymod(c, hrp[i] >> 5);
    c = polymod(c, 0);
    for (unsigned i = 0; i < 4; ++i) c = polymod(c, hrp[i] & 31);
    memcpy(out, "rltc1", 5);
    out += 5;
    c = polymod(c, 4);
    *out++ = alphabet[4];
    uint32_t acc = 0;
    unsigned bits = 0;
    for (unsigned i = 0; i < 32; ++i) {
        acc = (acc << 8) | program[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            unsigned digit = (acc >> bits) & 31;
            c = polymod(c, digit);
            *out++ = alphabet[digit];
        }
    }
    unsigned last = (acc << (5 - bits)) & 31;
    *out++ = alphabet[last];
    c = polymod(c, last);
    for (unsigned i = 0; i < 6; ++i) c = polymod(c, 0);
    c ^= 0x2bc830a3;
    for (int i = 25; i >= 0; i -= 5) *out++ = alphabet[(c >> i) & 31];
    return out;
}

static char *amount(char *out, uint64_t value) {
    char digits[16];
    for (int i = 15; i >= 0; --i) {
        digits[i] = '0' + value % 10;
        value /= 10;
    }
    unsigned start = 0;
    while (start < 7 && digits[start] == '0') ++start;
    memcpy(out, digits + start, 8 - start);
    out += 8 - start;
    *out++ = '.';
    memcpy(out, digits + 8, 8);
    return out + 8;
}

static void render(const Payment *p) {
    char *s = screen;
#define TEXT(lit) do { memcpy(s, lit, sizeof(lit)-1); s += sizeof(lit)-1; } while (0)
    TEXT("REGTEST\nSend ");
    s = amount(s, p->amount);
    TEXT(" LTC\nFee ");
    s = amount(s, p->fee);
    TEXT(" LTC\nInputs ");
    *s++ = '0' + p->count;
    TEXT("\nTo ");
    s = address(s, p->output + 11);
    TEXT("\nApprove or reject");
    *s = 0;
#undef TEXT
}

/* Derive SIGHASH_DEFAULT from the parsed inputs, prevouts, amounts and output. */
static void spend_digest(const Payment *p, unsigned index) {
    const uint8_t header[10] = {0, 0, 2};
    const uint8_t tail[5] = {0, (uint8_t)index, 0, 0, 0};
    uint8_t h[32];
    Hash message, part;
    HASH_INIT(message, "TapSighash");
    secp256k1_sha256_write(&message, header, sizeof header);
    for (unsigned field = 0; field < 5; ++field) {
        secp256k1_sha256_initialize(&part);
        if (field == 4) {
            secp256k1_sha256_write(&part, p->output, 43);
        } else {
            for (unsigned i = 0; i < p->count; ++i) {
                switch (field) {
                case 0: secp256k1_sha256_write(&part, p->input[i], 36); break;
                case 1: secp256k1_sha256_write(&part, p->spent[i], 8); break;
                case 2: secp256k1_sha256_write(&part, p->spent[i] + 8, 35); break;
                case 3: secp256k1_sha256_write(&part, p->input[i] + 37, 4); break;
                }
            }
        }
        secp256k1_sha256_finalize(&part, h);
        secp256k1_sha256_write(&message, h, 32);
    }
    secp256k1_sha256_write(&message, tail, sizeof tail);
    secp256k1_sha256_finalize(&message, h);
    HASH_INIT(message, "Litecoin/Regtest/PQ/Spend");
    secp256k1_sha256_write(&message, p->spent[index] + 11, 32);
    secp256k1_sha256_write(&message, h, 32);
    secp256k1_sha256_finalize(&message, digest);
}

static int owns(const uint8_t *program) {
    const uint8_t mode =
#ifdef FALCON
        2
#else
        1
#endif
#ifdef HYBRID
        | 0x80
#endif
        ;
    uint8_t result[32];
    Hash h;
    HASH_INIT(h, "Litecoin/Regtest/PQ/Key");
    secp256k1_sha256_write(&h, &mode, 1);
    secp256k1_sha256_write(&h, pk, sizeof pk);
#ifdef HYBRID
    secp256k1_sha256_write(&h, xonly, sizeof xonly);
#endif
    secp256k1_sha256_finalize(&h, result);
    return equal32(program, result);
}

static void clear_signatures(void) {
    memset(sig, 0, sizeof sig);
#ifdef HYBRID
    memset(cosignature, 0, sizeof cosignature);
#endif
}

int reject(void) {
    state = IDLE;
    cursor = 0;
    memset(screen, 0, sizeof screen);
    memset(approved_hash, 0, sizeof approved_hash);
    clear_signatures();
    return 0;
}

int begin_review(void) {
    Payment payment;
    reject();
    if (!parse(&payment)) return 1;
    render(&payment);
    hash256(packet, packet_length, approved_hash);
    state = DISPLAYED;
    return 0;
}

static int unchanged(void) {
    uint8_t h[32];
    if (packet_length > sizeof packet) return 0;
    hash256(packet, packet_length, h);
    return equal32(approved_hash, h);
}

/* This call models a local button event. No host field grants approval. */
int approve(void) {
    if (state != DISPLAYED || !unchanged()) {
        reject();
        return 1;
    }
    state = APPROVED;
    return 0;
}

int sign_next(void) {
    Payment p;
    clear_signatures();
    if (state != APPROVED || !unchanged() || !parse(&p) || cursor >= p.count) goto fail;
    spend_digest(&p, cursor);
    memcpy(coins, key_input, sizeof key_input);
    if (create_key()) goto fail;
#ifdef HYBRID
    memcpy(coins, entropy + 96, 64);
    if (sign_schnorr()) goto fail;
#endif
    if (!owns(p.spent[cursor] + 11)) goto fail;
    memcpy(coins, entropy, 96);
    if (sign_pq()) goto fail;
    if (++cursor == p.count) state = IDLE;
    return 0;
fail:
    reject();
    return 1;
}
