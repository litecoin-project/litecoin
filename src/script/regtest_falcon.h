// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_REGTEST_FALCON_H
#define BITCOIN_SCRIPT_REGTEST_FALCON_H

#include <crypto/common.h>
#include <crypto/sha3.h>
#include <span.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

// Public verification data only. Never use these variable-time helpers for private keys.
namespace regtest_pq::falcon {
constexpr size_t N{512};
constexpr uint32_t Q{12289};
constexpr uint32_t ROOT{10302};
using Polynomial = std::array<uint32_t, N>;
using PublicKey = std::array<unsigned char, 897>;

constexpr uint32_t Power(uint32_t x, uint32_t exponent)
{
    uint32_t result{1};
    while (exponent) {
        if (exponent & 1) result = result * x % Q;
        x = x * x % Q;
        exponent >>= 1;
    }
    return result;
}

static_assert(Power(ROOT, N) == Q - 1);

/** Evaluate at the odd powers of ROOT, or interpolate back to coefficients. */
inline void Transform(Polynomial& values, bool inverse)
{
    const uint32_t root{inverse ? Power(ROOT, Q - 2) : ROOT};
    uint32_t twist{1};
    if (!inverse) {
        for (auto& value : values) {
            value = value * twist % Q;
            twist = twist * root % Q;
        }
    }
    for (size_t i{1}, j{0}; i < N; ++i) {
        size_t bit{N >> 1};
        while (j & bit) {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if (i < j) std::swap(values[i], values[j]);
    }
    for (size_t len{2}; len <= N; len <<= 1) {
        const uint32_t stride{Power(root, 2 * N / len)};
        for (size_t i{0}; i < N; i += len) {
            uint32_t factor{1};
            for (size_t j{i}; j < i + len / 2; ++j) {
                const uint32_t a{values[j]};
                const uint32_t b{values[j + len / 2] * factor % Q};
                values[j] = (a + b) % Q;
                values[j + len / 2] = (a + Q - b) % Q;
                factor = factor * stride % Q;
            }
        }
    }
    if (inverse) {
        twist = Power(N, Q - 2);
        for (auto& value : values) {
            value = value * twist % Q;
            twist = twist * root % Q;
        }
    }
}

/** SHAKE256 over the fixed 40-byte nonce and 32-byte message, bounded as in the pinned provider. */
inline bool Challenge(Polynomial& point, Span<const unsigned char> nonce, const uint256& message)
{
    if (nonce.size() != 40) return false;
    uint64_t state[25]{};
    for (size_t i{0}; i < 5; ++i) state[i] = ReadLE64(nonce.data() + 8 * i);
    for (size_t i{0}; i < 4; ++i) state[5 + i] = ReadLE64(message.data() + 8 * i);
    state[9] = 0x1f;
    state[16] = uint64_t{1} << 63;
    unsigned char block[136];
    size_t count{0};
    for (size_t i{0}; i < N + 205; ++i) {
        if (i % 68 == 0) {
            KeccakF(state);
            for (size_t j{0}; j < 17; ++j) WriteLE64(block + 8 * j, state[j]);
        }
        const uint32_t value{ReadBE16(block + 2 * (i % 68))};
        if (value >= 5 * Q) continue;
        point[count++] = value % Q;
        if (count == N) return true;
    }
    return false;
}

/** Decode sign, seven low bits and a unary quotient. Only s2 permits zero-byte padding. */
inline bool Decode(Polynomial& poly, Span<const unsigned char> data, bool padded)
{
    size_t pos{0};
    const size_t bits{data.size() * 8};
    auto next = [&]() {
        const size_t index{pos++};
        return (data[index / 8] >> (7 - index % 8)) & 1U;
    };
    for (auto& value : poly) {
        if (bits - pos < 9) return false;
        const bool negative{next() != 0};
        uint32_t magnitude{0};
        for (int i{0}; i < 7; ++i) magnitude = 2 * magnitude + next();
        while (pos < bits && next() == 0) {
            magnitude += 128;
            if (magnitude > Q / 2 || pos == bits) return false;
        }
        if (negative && magnitude == 0) return false;
        value = negative ? Q - magnitude : magnitude;
    }
    if (!padded && (pos + 7) / 8 != data.size()) return false;
    while (pos < bits) {
        if (next()) return false;
    }
    return true;
}

/** Recover h = (c - s1) / s2 in F_q[x]/(x^512 + 1), with a unique full-key fallback. */
inline bool Recover(PublicKey& key, Span<const unsigned char> signature, Span<const unsigned char> proof, const uint256& message)
{
    if (signature.size() != 666 || signature[0] != 0x39) return false;
    // At most 512 * 9 + floor(sqrt(512 * 34034726) / 128) bits by the Falcon norm bound.
    const bool full{proof.size() == key.size()};
    if (!full && (proof.size() < 576 || proof.size() > 705)) return false;
    Polynomial s2;
    if (!Decode(s2, signature.subspan(41), true)) return false;
    Transform(s2, false);
    const bool singular{std::find(s2.begin(), s2.end(), 0) != s2.end()};
    if (full != singular) return false;
    if (full) {
        std::copy(proof.begin(), proof.end(), key.begin());
        return true;
    }

    Polynomial point, s1;
    if (!Decode(s1, proof, false) || !Challenge(point, signature.subspan(1, 40), message)) return false;
    for (size_t i{0}; i < N; ++i) point[i] = (point[i] + Q - s1[i]) % Q;
    Transform(point, false);

    // Batch the nonzero field inverses with one exponentiation.
    Polynomial prefix;
    uint32_t product{1};
    for (size_t i{0}; i < N; ++i) {
        prefix[i] = product;
        product = product * s2[i] % Q;
    }
    uint32_t inverse{Power(product, Q - 2)};
    for (size_t i{N}; i-- > 0;) {
        point[i] = point[i] * prefix[i] % Q * inverse % Q;
        inverse = inverse * s2[i] % Q;
    }
    Transform(point, true);

    // Falcon-512 encodes its public polynomial as 512 big-endian 14-bit values.
    key[0] = 0x09;
    size_t out{1};
    uint32_t acc{0};
    int used{0};
    for (uint32_t value : point) {
        acc = (acc << 14) | value;
        used += 14;
        while (used >= 8) {
            used -= 8;
            key[out++] = static_cast<unsigned char>(acc >> used);
        }
    }
    return out == key.size() && used == 0;
}
} // namespace regtest_pq::falcon

#endif // BITCOIN_SCRIPT_REGTEST_FALCON_H
