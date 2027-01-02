// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_LIP007_H
#define BITCOIN_CONSENSUS_LIP007_H

#include <consensus/amount.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <boost/multiprecision/cpp_int.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

namespace lip007 {

using Bytes = std::vector<unsigned char>;
using Transactions = std::vector<Bytes>;
// v1 needs up to 288 bits for chainwork and wider intermediates for retargets.
using Work = boost::multiprecision::uint512_t;

constexpr size_t HEADER_SIZE{227};
constexpr size_t MAX_BLOCK_BYTES{4'000'000};
constexpr size_t MAX_TRANSACTIONS{10'000};
constexpr size_t MAX_TRANSACTION_BYTES{100'000};
constexpr size_t MAX_COINBASE_BYTES{65'536};
constexpr size_t MAX_BRANCH_DEPTH{32};
constexpr uint64_t MAX_FUTURE_SECONDS{7200};

// Plausibility cap on the aggregate miner fees of one block. Each queued
// transaction may carry up to MAX_MONEY on its own, so the aggregate needs a
// tighter bound to keep miner payouts and block IDs sane under queue spam.
constexpr CAmount MAX_BLOCK_FEES{MAX_MONEY / MAX_TRANSACTIONS};

struct Header {
    uint16_t version{1};
    uint8_t mode{0};
    uint256 registration;
    uint32_t height{0};
    uint256 previous;
    uint32_t reference_height{0};
    uint256 reference;
    uint64_t time{0};
    uint256 target;
    uint256 commitment;
    uint256 miner;
    CAmount fees{0};
    uint64_t nonce{0};

    SERIALIZE_METHODS(Header, obj)
    {
        READWRITE(obj.version, obj.mode, obj.registration, obj.height, obj.previous,
                  obj.reference_height, obj.reference, obj.time, obj.target, obj.commitment,
                  obj.miner, obj.fees, obj.nonce);
    }

    uint256 GetID() const;
};

struct AuxProof {
    std::array<unsigned char, 80> parent{}; //!< Litecoin header in wire order
    Bytes coinbase; //!< Stripped serialization
    std::vector<uint256> siblings; //!< Leaf to root, coinbase at index zero
};

struct Block {
    Header header;
    Transactions transactions;
    std::optional<AuxProof> proof;
};

/** Parameters from an independently verified registration and rules manifest. */
struct Profile {
    uint256 registration;
    uint16_t algorithm{0};
    bool aux{false};
    uint256 initial_target;
    uint256 limit;
    uint64_t spacing{0};
    uint32_t epoch{0};
};

/** A branch-specific checkpoint. At height zero set id and time from the
 * registered genesis and reference_height/reference from its activation. */
struct ChainTip {
    uint256 id;
    uint32_t height{0};
    uint32_t reference_height{0};
    uint256 reference;
    uint64_t time{0};
    uint256 target;
    uint64_t epoch_start_time{0};
    Work chainwork{0};
};

/** Framing and body commitment only. Input data is bounded before allocation.
 * Construction errors in EncodeBlock and TransactionCommitment throw std::invalid_argument. */
std::optional<Block> DecodeBlock(Span<const unsigned char> bytes);
Bytes EncodeBlock(const Block& block);
uint256 TransactionCommitment(const Transactions& transactions);
CScript CommitmentScript(const Header& header);

std::optional<uint256> NextTarget(const Profile& profile, const ChainTip& parent);
Work BlockWork(const uint256& target);
bool BetterTip(const ChainTip& candidate, const ChainTip& current);

enum class ProofStatus { VALID, INVALID, DEFERRED };
using ActiveReference = std::function<bool(uint32_t, const uint256&)>;

/** Check one block against a validated parent and a single Litecoin snapshot.
 * On success, next is a provisional tip. Validate the peg and transactions
 * before recording work, then compare only eligible tips of this registration.
 * A local Scrypt provider failure throws rather than rejecting the block. */
ProofStatus CheckWork(const Block& block, const Profile& profile, const ChainTip& parent,
                      const ActiveReference& active, uint64_t now, ChainTip& next);

} // namespace lip007

#endif // BITCOIN_CONSENSUS_LIP007_H
