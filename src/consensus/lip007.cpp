// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip007.h>

#include <crypto/common.h>
#include <crypto/scrypt.h>
#include <hash.h>
#include <streams.h>

#include <algorithm>
#include <ios>
#include <limits>
#include <set>
#include <stdexcept>
#include <string_view>

namespace lip007 {
namespace {

constexpr size_t AUX_PREFIX_BYTES{80 + 4 + 1};
constexpr size_t COMMITMENT_PREFIX{2 + 4 + 32}; // OP_RETURN, push, LIP7, registration

Work ToNumber(const uint256& raw)
{
    Work number{0};
    for (int i = 3; i >= 0; --i) {
        number <<= 64;
        number += raw.GetUint64(i);
    }
    return number;
}

uint256 ToTarget(Work value)
{
    uint256 output;
    for (size_t i = 0; i < output.size(); i += 8) {
        WriteLE64(output.begin() + i, static_cast<uint64_t>(value));
        value >>= 64;
    }
    return output;
}

bool ValidHeader(const Header& header)
{
    return header.version == 1 && header.mode <= 1 && header.height != 0 && !header.target.IsNull() &&
           MoneyRange(header.fees) && (header.fees == 0 || !header.miner.IsNull());
}

bool ValidBody(const Transactions& txs, size_t budget)
{
    if (txs.size() > MAX_TRANSACTIONS || budget < 4) return false;
    budget -= 4;
    // Identical bytes duplicate a transaction in every profile. The registered
    // transaction validator additionally checks IDs under its own rules.
    std::set<Span<const unsigned char>> seen;
    for (const auto& tx : txs) {
        if (tx.empty() || tx.size() > MAX_TRANSACTION_BYTES || tx.size() + 4 > budget ||
            !seen.emplace(tx).second) return false;
        budget -= 4 + tx.size();
    }
    return true;
}

template <typename Stream>
void WriteBody(Stream& out, const Transactions& txs)
{
    out << static_cast<uint32_t>(txs.size());
    for (const auto& tx : txs) {
        out << static_cast<uint32_t>(tx.size());
        out.write(MakeByteSpan(tx));
    }
}

uint256 BodyHash(const Transactions& txs)
{
    HashWriter out;
    out.write(MakeByteSpan(std::string_view{"LIP7/tx"}));
    WriteBody(out, txs);
    return out.GetHash();
}

bool ValidFraming(const Block& block)
{
    if (!ValidHeader(block.header) || block.proof.has_value() != (block.header.mode == 1)) return false;
    size_t budget{MAX_BLOCK_BYTES - HEADER_SIZE};
    if (block.proof) {
        const auto& proof = *block.proof;
        if (proof.coinbase.empty() || proof.coinbase.size() > MAX_COINBASE_BYTES ||
            proof.siblings.size() > MAX_BRANCH_DEPTH) return false;
        budget -= AUX_PREFIX_BYTES + proof.coinbase.size() + 32 * proof.siblings.size();
    }
    return ValidBody(block.transactions, budget) && BodyHash(block.transactions) == block.header.commitment;
}

uint256 Scrypt(Span<const unsigned char> bytes)
{
    // The native child and the auxiliary parent have different header lengths.
    uint256 digest;
    scrypt_1024_1_1_256_bytes(bytes.data(), bytes.size(), digest.begin());
    return digest;
}

bool CheckCoinbase(const Bytes& coinbase, const CScript& commitment)
{
    // Parse the txid serialization directly, bounding lengths by the actual
    // coinbase. ReadCompactSize enforces minimal lengths throughout.
    SpanReader in{SER_NETWORK, 0, coinbase};
    try {
        uint32_t version, index, sequence, locktime;
        uint256 prevout;
        in >> version;
        if (ReadCompactSize(in) != 1) return false;
        in >> prevout >> index;
        if (!prevout.IsNull() || index != 0xffffffff) return false;
        const auto sig_size = ReadCompactSize(in);
        if (sig_size < 2 || sig_size > 100) return false;
        Bytes script(sig_size);
        in.read(MakeWritableByteSpan(script));
        in >> sequence;
        const auto count = ReadCompactSize(in);
        if (count > in.size() / 9) return false;
        bool found{false};
        for (uint64_t i = 0; i < count; ++i) {
            uint64_t value;
            in >> value;
            const auto size = ReadCompactSize(in);
            if (size > in.size()) return false;
            script.resize(size);
            in.read(MakeWritableByteSpan(script));
            if (size >= COMMITMENT_PREFIX &&
                std::equal(script.begin(), script.begin() + COMMITMENT_PREFIX, commitment.begin())) {
                if (found || value != 0 || !std::equal(script.begin(), script.end(), commitment.begin(), commitment.end())) {
                    return false;
                }
                found = true;
            }
        }
        in >> locktime;
        return found && in.empty();
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

bool CheckAuxProof(const Header& header, const AuxProof& proof)
{
    if (!std::equal(header.reference.begin(), header.reference.end(), proof.parent.begin() + 4)) return false;
    if (!CheckCoinbase(proof.coinbase, CommitmentScript(header))) return false;
    uint256 root = Hash(proof.coinbase);
    for (const auto& sibling : proof.siblings) root = Hash(root, sibling);
    if (!std::equal(root.begin(), root.end(), proof.parent.begin() + 36)) return false;
    return ToNumber(Scrypt(proof.parent)) <= ToNumber(header.target);
}

} // namespace

uint256 Header::GetID() const
{
    HashWriter out;
    out.write(MakeByteSpan(std::string_view{"LIP7/id"}));
    out << *this;
    return out.GetHash();
}

uint256 TransactionCommitment(const Transactions& transactions)
{
    if (!ValidBody(transactions, MAX_BLOCK_BYTES - HEADER_SIZE)) throw std::invalid_argument("Invalid LIP007 body");
    return BodyHash(transactions);
}

CScript CommitmentScript(const Header& header)
{
    const auto id = header.GetID();
    Bytes bytes{'L', 'I', 'P', '7'};
    bytes.insert(bytes.end(), header.registration.begin(), header.registration.end());
    bytes.insert(bytes.end(), id.begin(), id.end());
    return CScript{} << OP_RETURN << bytes;
}

Bytes EncodeBlock(const Block& block)
{
    if (!ValidFraming(block)) throw std::invalid_argument("Invalid LIP007 block framing");
    Bytes bytes;
    CVectorWriter out{SER_NETWORK, 0, bytes, 0};
    out << block.header;
    WriteBody(out, block.transactions);
    if (block.proof) {
        const auto& proof = *block.proof;
        out.write(MakeByteSpan(proof.parent));
        out << static_cast<uint32_t>(proof.coinbase.size());
        out.write(MakeByteSpan(proof.coinbase));
        out << static_cast<uint8_t>(proof.siblings.size());
        for (const auto& sibling : proof.siblings) out << sibling;
    }
    return bytes;
}

std::optional<Block> DecodeBlock(Span<const unsigned char> bytes)
{
    if (bytes.size() < HEADER_SIZE + 4 || bytes.size() > MAX_BLOCK_BYTES) return std::nullopt;
    SpanReader in{SER_NETWORK, 0, bytes};
    try {
        Block block;
        uint32_t count;
        in >> block.header >> count;
        if (!ValidHeader(block.header) || count > MAX_TRANSACTIONS || count > in.size() / 5) return std::nullopt;
        block.transactions.resize(count);
        for (auto& tx : block.transactions) {
            uint32_t size;
            in >> size;
            if (!size || size > MAX_TRANSACTION_BYTES || size > in.size()) return std::nullopt;
            tx.resize(size);
            in.read(MakeWritableByteSpan(tx));
        }
        if (block.header.mode == 1) {
            auto& proof = block.proof.emplace();
            in.read(MakeWritableByteSpan(proof.parent));
            uint32_t size;
            in >> size;
            if (!size || size > MAX_COINBASE_BYTES || size > in.size()) return std::nullopt;
            proof.coinbase.resize(size);
            in.read(MakeWritableByteSpan(proof.coinbase));
            uint8_t depth;
            in >> depth;
            if (depth > MAX_BRANCH_DEPTH || in.size() != 32U * depth) return std::nullopt;
            proof.siblings.resize(depth);
            for (auto& sibling : proof.siblings) in >> sibling;
        }
        if (!in.empty() || !ValidFraming(block)) return std::nullopt;
        return block;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

std::optional<uint256> NextTarget(const Profile& profile, const ChainTip& parent)
{
    if (parent.height == std::numeric_limits<uint32_t>::max() || profile.epoch < 2 ||
        profile.initial_target.IsNull() || ToNumber(profile.initial_target) > ToNumber(profile.limit)) {
        return std::nullopt;
    }
    const Work expected = Work{profile.epoch - 1} * profile.spacing;
    if (expected < 4) return std::nullopt;
    if (parent.height < profile.epoch) return profile.initial_target;
    if (parent.target.IsNull() || ToNumber(parent.target) > ToNumber(profile.limit)) return std::nullopt;
    if (parent.height % profile.epoch != 0) return parent.target;
    if (parent.time <= parent.epoch_start_time) return std::nullopt;
    const Work elapsed{parent.time - parent.epoch_start_time};
    const Work scaled = std::clamp(4 * elapsed, expected, 16 * expected);
    const Work adjusted = ToNumber(parent.target) * scaled / (4 * expected);
    return ToTarget(std::clamp(adjusted, Work{1}, ToNumber(profile.limit)));
}

Work BlockWork(const uint256& target)
{
    if (target.IsNull()) throw std::invalid_argument("Zero LIP007 target");
    return (Work{1} << 256) / (ToNumber(target) + 1);
}

bool BetterTip(const ChainTip& candidate, const ChainTip& current)
{
    return candidate.chainwork > current.chainwork ||
           (candidate.chainwork == current.chainwork && candidate.id < current.id);
}

ProofStatus CheckWork(const Block& block, const Profile& profile, const ChainTip& parent,
                      const ActiveReference& active, uint64_t now, ChainTip& next)
{
    const auto& h = block.header;
    if (!ValidFraming(block) || h.registration != profile.registration || h.previous != parent.id ||
        h.height != uint64_t{parent.height} + 1 || h.time <= parent.time ||
        h.reference_height < parent.reference_height ||
        (profile.algorithm != 1 && profile.algorithm != 2) ||
        (profile.aux && profile.algorithm != 1) || (h.mode == 1 && !profile.aux)) {
        return ProofStatus::INVALID;
    }
    const auto expected = NextTarget(profile, parent);
    if (!expected || *expected != h.target) return ProofStatus::INVALID;
    if ((h.time > now && h.time - now > MAX_FUTURE_SECONDS) ||
        !active(parent.reference_height, parent.reference) || !active(h.reference_height, h.reference)) {
        return ProofStatus::DEFERRED;
    }
    if (h.reference_height == parent.reference_height && h.reference != parent.reference) return ProofStatus::INVALID;
    if (block.proof) {
        if (!CheckAuxProof(h, *block.proof)) return ProofStatus::INVALID;
    } else {
        Bytes bytes;
        CVectorWriter{SER_NETWORK, 0, bytes, 0, h};
        const auto digest = profile.algorithm == 1 ? Scrypt(bytes) : Hash(bytes);
        if (ToNumber(digest) > ToNumber(h.target)) return ProofStatus::INVALID;
    }

    next = ChainTip{h.GetID(), h.height, h.reference_height, h.reference, h.time, h.target,
                    parent.height % profile.epoch == 0 ? h.time : parent.epoch_start_time,
                    parent.chainwork + BlockWork(h.target)};
    return ProofStatus::VALID;
}

} // namespace lip007
