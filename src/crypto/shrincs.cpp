// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Independent implementation of draft BIP 363 (CC0-1.0 OR MIT).
// https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md

#include <crypto/shrincs.h>

#include <crypto/common.h>
#include <crypto/sha256.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <initializer_list>

namespace shrincs {
namespace {
using Bytes = Span<const unsigned char>;
using Node = std::array<unsigned char, 16>;
using Digest = std::array<unsigned char, 32>;
using Address = std::array<unsigned char, 22>;
constexpr unsigned char ZEROES[48]{};
constexpr unsigned char STATELESS{255};
constexpr size_t FORS_TREES{10};
constexpr size_t FORS_HEIGHT{13};
constexpr size_t XMSS_LAYERS{5};
constexpr size_t XMSS_HEIGHT{9};
constexpr size_t WOTS_C_CHAINS{32};
constexpr size_t WOTS_TW_CHAINS{35};
constexpr size_t FORS_TREE_SIZE{16 * (1 + FORS_HEIGHT)};
constexpr size_t XMSS_SIZE{16 * (WOTS_TW_CHAINS + XMSS_HEIGHT)};
static_assert(MAX_SIGNATURE_SIZE == 17 + FORS_TREES * FORS_TREE_SIZE + XMSS_LAYERS * XMSS_SIZE);
static_assert(MIN_SIGNATURE_SIZE == 17 + 1 + 2 + 16 * (WOTS_C_CHAINS + 1));

enum Domain : uint8_t {
    WOTS_TW_HASH = 0, WOTS_TW_PK = 1, XMSS_TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4,
    WOTS_C_HASH = 16, WOTS_C_PK = 17, FXMSS_TREE = 18, WOTS_C_GRIND = 22,
};

/** Encode the compressed address used by the draft's tweaked hashes. */
Address Addr(uint8_t height, uint64_t index, Domain domain, uint32_t key = 0, uint32_t word2 = 0, uint32_t word3 = 0)
{
    Address addr{};
    addr[0] = height;
    WriteBE64(addr.data() + 1, index);
    addr[9] = domain;
    WriteBE32(addr.data() + 10, key);
    WriteBE32(addr.data() + 14, word2);
    WriteBE32(addr.data() + 18, word3);
    return addr;
}

Digest Hash(std::initializer_list<Bytes> parts, CSHA256 hash = {})
{
    for (Bytes part : parts) {
        hash.Write(part.data(), part.size());
    }
    Digest digest;
    hash.Finalize(digest.data());
    return digest;
}

/** Reuse SHA256's first block (padded public seed), then truncate to 16 bytes. */
Node Tweak(const CSHA256& seed, std::initializer_list<Bytes> parts)
{
    const Digest digest{Hash(parts, seed)};
    Node result;
    std::copy_n(digest.begin(), result.size(), result.begin());
    return result;
}

/** Reconstruct one Merkle parent with children ordered by the index bit. */
Node Parent(const CSHA256& seed, const Address& addr, uint64_t index, const Node& node, Bytes sibling)
{
    if (index & 1) return Tweak(seed, {addr, sibling, node});
    return Tweak(seed, {addr, node, sibling});
}

/** Read the 32 base-16 message digits, most significant first. */
unsigned Digits(const Node& message, Span<unsigned char> digits)
{
    unsigned sum{0};
    for (size_t i = 0; i < message.size(); ++i) {
        digits[2 * i] = message[i] >> 4;
        digits[2 * i + 1] = message[i] & 15;
        sum += digits[2 * i] + digits[2 * i + 1];
    }
    return sum;
}

/** Complete each Winternitz chain and compress the resulting endpoints. */
Node Wots(const CSHA256& seed, Address chain, const Address& pk, Bytes signature, Bytes digits)
{
    CSHA256 endpoints{seed};
    endpoints.Write(pk.data(), pk.size());
    for (uint32_t i = 0; i < digits.size(); ++i) {
        WriteBE32(chain.data() + 14, i);
        Node node;
        std::copy_n(signature.data() + 16 * i, node.size(), node.begin());
        for (uint32_t j = digits[i]; j < 15; ++j) {
            WriteBE32(chain.data() + 18, j);
            node = Tweak(seed, {chain, node});
        }
        endpoints.Write(node.data(), node.size());
    }
    return Tweak(endpoints, {});
}

/** Authenticate the constant-sum WOTS+C signature along its variable-depth FXMSS path. */
bool VerifyStateful(const CSHA256& seed, Bytes pk, Bytes sig, Bytes message)
{
    const uint8_t height{sig[0]};
    const unsigned depth{STATELESS - static_cast<unsigned>(height)};
    // BIP 363 caps the encoded index at 32 bits. Addr still hashes eight bytes.
    const unsigned width{std::min(4U, (depth + 7) / 8)};
    if (sig.size() != 17 + width + 2 + 16 * (WOTS_C_CHAINS + depth)) return false;
    uint32_t index{0};
    for (unsigned char byte : sig.subspan(17, width)) index = (index << 8) | byte;
    if (depth < 32 && index >= (uint32_t{1} << depth)) return false;

    const Bytes randomizer{sig.subspan(1, 16)};
    const Bytes pub_seed{pk.first(16)}, sl_root{pk.subspan(16, 16)}, sf_root{pk.last(16)};
    const Address grind{Addr(height, index, WOTS_C_GRIND)};
    const Bytes position{Bytes{grind}.first(9)};
    const Digest inner{Hash({randomizer, pub_seed, sf_root, position, Bytes{ZEROES}.first(2), sl_root, message})};
    const Digest digest{Hash({randomizer, pub_seed, inner, position})};
    const Bytes counter{sig.subspan(17 + width, 2)};
    const Node mapped{Tweak(seed, {Bytes{grind}.first(10), digest, Bytes{ZEROES}.first(8), counter})};
    std::array<unsigned char, WOTS_C_CHAINS> digits;
    if (Digits(mapped, digits) != 240) return false;

    Node node{Wots(seed, Addr(height, index, WOTS_C_HASH), Addr(height, index, WOTS_C_PK),
                   sig.subspan(19 + width, 16 * WOTS_C_CHAINS), digits)};
    const Bytes path{sig.last(16 * depth)};
    for (unsigned i = 0; i < depth; ++i) {
        const auto parent{Addr(static_cast<uint8_t>(height + i + 1), index >> 1, FXMSS_TREE)};
        node = Parent(seed, parent, index, node, path.subspan(16 * i, 16));
        index >>= 1;
    }
    return sf_root == node;
}

/** The ten 13-bit FORS indices occupy the high 130 bits of the digest. */
Node Fors(const CSHA256& seed, const Digest& digest, uint64_t tree, uint32_t leaf, Bytes signature)
{
    CSHA256 roots{seed};
    const Address pk{Addr(0, tree, FORS_ROOTS, leaf)};
    roots.Write(pk.data(), pk.size());
    for (uint32_t i = 0; i < FORS_TREES; ++i) {
        uint32_t index{i};
        for (size_t bit = i * FORS_HEIGHT; bit < (i + 1) * FORS_HEIGHT; ++bit) {
            index = (index << 1) | ((digest[bit / 8] >> (7 - bit % 8)) & 1);
        }
        const Bytes proof{signature.subspan(i * FORS_TREE_SIZE, FORS_TREE_SIZE)};
        Node node{Tweak(seed, {Addr(0, tree, FORS_TREE, leaf, 0, index), proof.first(16)})};
        for (uint32_t level = 1; level <= FORS_HEIGHT; ++level) {
            const auto parent{Addr(0, tree, FORS_TREE, leaf, level, index >> 1)};
            node = Parent(seed, parent, index, node, proof.subspan(16 * level, 16));
            index >>= 1;
        }
        roots.Write(node.data(), node.size());
    }
    return Tweak(roots, {});
}

/** Recover the FORS key and authenticate it through five WOTS-TW/XMSS layers. */
bool VerifyStateless(const CSHA256& seed, Bytes pk, Bytes sig, Bytes message)
{
    if (sig.size() != MAX_SIGNATURE_SIZE) return false;
    const Bytes randomizer{sig.subspan(1, 16)};
    const Bytes pub_seed{pk.first(16)}, sl_root{pk.subspan(16, 16)}, sf_root{pk.last(16)};
    const Digest inner{Hash({randomizer, pub_seed, sl_root, Bytes{ZEROES}.first(2), sf_root, message})};
    const Digest digest{Hash({randomizer, pub_seed, inner, Bytes{ZEROES}.first(4)})};
    // Low 36 bits of bytes [17,22), then low 9 bits of bytes [22,24).
    uint64_t tree{(uint64_t{digest[17] & 15U} << 32) | ReadBE32(digest.data() + 18)};
    uint32_t leaf{ReadBE16(digest.data() + 22) & 511U};
    Node node{Fors(seed, digest, tree, leaf, sig.subspan(17, FORS_TREES * FORS_TREE_SIZE))};
    const Bytes hypertree{sig.last(XMSS_LAYERS * XMSS_SIZE)};
    for (uint8_t layer = 0; layer < XMSS_LAYERS; ++layer) {
        const Bytes proof{hypertree.subspan(layer * XMSS_SIZE, XMSS_SIZE)};
        std::array<unsigned char, WOTS_TW_CHAINS> digits;
        const unsigned checksum{480 - Digits(node, digits)};
        digits[32] = (checksum >> 8) & 15;
        digits[33] = (checksum >> 4) & 15;
        digits[34] = checksum & 15;
        node = Wots(seed, Addr(layer, tree, WOTS_TW_HASH, leaf), Addr(layer, tree, WOTS_TW_PK, leaf),
                    proof.first(16 * WOTS_TW_CHAINS), digits);
        for (uint32_t level = 1; level <= XMSS_HEIGHT; ++level) {
            const auto parent{Addr(layer, tree, XMSS_TREE, 0, level, leaf >> 1)};
            node = Parent(seed, parent, leaf, node, proof.subspan(16 * (WOTS_TW_CHAINS + level - 1), 16));
            leaf >>= 1;
        }
        leaf = tree & 511U;
        tree >>= XMSS_HEIGHT;
    }
    return sl_root == node;
}
} // namespace

bool Verify(Bytes public_key, Bytes signature, Bytes message)
{
    if (public_key.size() != PUBLIC_KEY_SIZE || message.size() != 32 ||
        signature.size() < MIN_SIGNATURE_SIZE || signature.size() > MAX_SIGNATURE_SIZE) {
        return false;
    }
    CSHA256 seed;
    seed.Write(public_key.data(), 16).Write(ZEROES, sizeof(ZEROES));
    if (signature[0] == STATELESS) return VerifyStateless(seed, public_key, signature, message);
    return VerifyStateful(seed, public_key, signature, message);
}
} // namespace shrincs
