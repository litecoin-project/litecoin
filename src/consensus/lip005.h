// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_LIP005_H
#define BITCOIN_CONSENSUS_LIP005_H

#include <consensus/amount.h>
#include <script/script.h>
#include <span.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

class CTxOut;

namespace lip005 {

constexpr size_t MAX_MESSAGE_SIZE{8192};
constexpr size_t MAX_COINBASE_BYTES{65536};
constexpr size_t MAX_REQUESTS{64};

enum class Action : uint8_t { ACTIVATE = 1, RETIRE = 2 };
enum class Choice : uint8_t { ABSTAIN = 0, SUPPORT = 1, OPPOSE = 2 };

struct Register {
    uint8_t slot{0};
    std::string name;
    uint256 genesis;
    uint256 rules;
    uint16_t algorithm{0};
    bool aux{false};
};

struct Retire {
    uint256 registration;
};

struct Acknowledge {
    uint256 vote;
};

struct Deposit {
    uint256 registration;
    uint256 recipient;
};

struct Terms {
    uint256 owner;
    uint64_t nonce{0};
    uint32_t reference{0};
    CScript destination;
    CAmount net{0};
    CAmount share{0};
};

struct Entry {
    uint256 id;
    Terms terms;
};

struct Bundle {
    uint256 registration;
    std::vector<Entry> entries;
    CAmount payout{0};
    CAmount fee{0};
};

struct Vote {
    uint256 registration;
    Choice choice{Choice::ABSTAIN};
    std::optional<uint256> bundle;
};

struct Request {
    uint256 registration;
    Terms terms;
};

struct Cancel {
    uint256 registration;
    uint256 request;
};

using Message = std::variant<Register, Retire, Acknowledge, Deposit, Bundle, Vote, Request, Cancel>;

struct CoinbaseMessage {
    uint32_t index;
    Message message;
};

/** All identifiers use raw digest bytes and fixed-width little-endian integers. */
uint256 RegistrationId(const uint256& network, uint8_t slot, const uint256& block, uint32_t index);
uint256 LifecycleId(Action action, const uint256& registration, const uint256& block, uint32_t index);
uint256 BundleId(const uint256& registration, const uint256& block, uint32_t index);
uint256 RequestId(const uint256& registration, const Terms& terms);
uint256 RulesDigest(Span<const unsigned char> manifest);

/** Raw LIP005 v1 payloads. Encoders throw std::invalid_argument for invalid fields.
 * Decoders check the complete payload including IDs, order and sums. Heights,
 * registration state and available escrow are checked by the caller. */
std::vector<unsigned char> EncodeMessage(const Message& message);
std::optional<Message> DecodeMessage(Span<const unsigned char> payload);

/** Single-push OP_RETURN envelopes for Litecoin message types 01 through 06. */
CScript EncodeScript(const Message& message);
/** Recognize a canonical v1 envelope before validating its body. */
bool IsMessageScript(const CScript& script);
std::optional<Message> DecodeScript(const CScript& script);

/** Charge canonical coinbase envelopes before checking their bodies. */
std::vector<CoinbaseMessage> ScanCoinbase(const std::vector<CTxOut>& outputs);

/** Script recognition is independent of whether this is a tracked treasury. */
CScript TreasuryScript(const uint256& registration);
std::optional<uint256> DecodeTreasury(const CScript& script);

} // namespace lip005

#endif // BITCOIN_CONSENSUS_LIP005_H
