// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip005.h>

#include <crypto/common.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <util/overloaded.h>

#include <algorithm>
#include <ios>
#include <set>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace lip005 {
namespace {

constexpr unsigned char PREFIX[]{'L', 'I', 'P', '5', 1};
constexpr size_t HEADER_SIZE{sizeof(PREFIX) + 1};

enum Type : uint8_t {
    MSG_REGISTER = 1,
    MSG_RETIRE = 2,
    MSG_ACK = 3,
    MSG_DEPOSIT = 4,
    MSG_BUNDLE = 5,
    MSG_VOTE = 6,
    MSG_REQUEST = 7,
    MSG_CANCEL = 8,
};

bool ValidTerms(const Terms& terms)
{
    const auto& dest = terms.destination;
    return !terms.owner.IsNull() && terms.net > 0 && MoneyRange(terms.share) &&
           terms.net <= MAX_MONEY - terms.share &&
           (dest.size() == 22 || dest.size() == 34) && dest[0] == OP_0 && dest[1] == dest.size() - 2 &&
           std::any_of(dest.begin() + 2, dest.end(), [](unsigned char c) { return c != 0; });
}

template <typename Stream>
void WriteTerms(Stream& out, const Terms& terms)
{
    out << terms.owner << terms.nonce << terms.reference << static_cast<uint8_t>(terms.destination.size());
    out.write(MakeByteSpan(terms.destination));
    out << static_cast<uint64_t>(terms.net) << static_cast<uint64_t>(terms.share);
}

bool ReadAmounts(SpanReader& in, CAmount& first, CAmount& second)
{
    uint64_t a, b;
    in >> a >> b;
    if (a > MAX_MONEY || b > MAX_MONEY - a) return false;
    first = static_cast<CAmount>(a);
    second = static_cast<CAmount>(b);
    return true;
}

bool ReadTerms(SpanReader& in, Terms& terms)
{
    uint8_t length;
    in >> terms.owner >> terms.nonce >> terms.reference >> length;
    if (length != 22 && length != 34) return false;
    terms.destination.resize(length);
    in.read(MakeWritableByteSpan(terms.destination));
    return ReadAmounts(in, terms.net, terms.share);
}

bool ValidBundle(const Bundle& bundle)
{
    if (bundle.entries.empty() || bundle.entries.size() > MAX_REQUESTS) return false;
    CAmount payout{0}, fee{0};
    std::set<std::pair<uint256, uint64_t>> nonces;
    const uint256* previous{nullptr};
    for (const auto& entry : bundle.entries) {
        const Terms& t = entry.terms;
        if (!ValidTerms(t) || (previous && !(*previous < entry.id)) ||
            !nonces.emplace(t.owner, t.nonce).second || RequestId(bundle.registration, t) != entry.id) {
            return false;
        }
        // Keep every intermediate sum within MoneyRange.
        if (t.net + t.share > MAX_MONEY - payout - fee) return false;
        payout += t.net;
        fee += t.share;
        previous = &entry.id;
    }
    return payout == bundle.payout && fee == bundle.fee;
}

bool ValidMessage(const Message& message)
{
    return std::visit(util::Overloaded{
        [](const Register& reg) {
            return !reg.name.empty() && reg.name.size() <= 32 &&
                   std::all_of(reg.name.begin(), reg.name.end(), [](unsigned char c) { return c >= 0x20 && c <= 0x7e; }) &&
                   !reg.genesis.IsNull() && !reg.rules.IsNull() &&
                   (reg.algorithm == 1 || (reg.algorithm == 2 && !reg.aux));
        },
        [](const Retire&) { return true; },
        [](const Acknowledge&) { return true; },
        [](const Deposit& deposit) { return !deposit.recipient.IsNull(); },
        [](const Bundle& bundle) { return ValidBundle(bundle); },
        [](const Vote& vote) {
            return vote.choice == Choice::SUPPORT ? vote.bundle.has_value() :
                   !vote.bundle && (vote.choice == Choice::ABSTAIN || vote.choice == Choice::OPPOSE);
        },
        [](const Request& request) { return ValidTerms(request.terms); },
        [](const Cancel&) { return true; },
    }, message);
}

std::optional<Message> ReadBody(uint8_t type, SpanReader& in)
{
    switch (type) {
    case MSG_REGISTER: {
        Register reg;
        uint8_t size, aux;
        in >> reg.slot >> size;
        if (size == 0 || size > 32) return std::nullopt;
        reg.name.resize(size);
        in.read(MakeWritableByteSpan(reg.name));
        in >> reg.genesis >> reg.rules >> reg.algorithm >> aux;
        if (aux > 1) return std::nullopt;
        reg.aux = aux != 0;
        return reg;
    }
    case MSG_RETIRE: {
        Retire retire;
        in >> retire.registration;
        return retire;
    }
    case MSG_ACK: {
        Acknowledge ack;
        in >> ack.vote;
        return ack;
    }
    case MSG_DEPOSIT: {
        Deposit deposit;
        in >> deposit.registration >> deposit.recipient;
        return deposit;
    }
    case MSG_BUNDLE: {
        Bundle bundle;
        uint8_t count;
        in >> bundle.registration >> count;
        if (count == 0 || count > MAX_REQUESTS) return std::nullopt;
        bundle.entries.resize(count);
        for (Entry& entry : bundle.entries) {
            in >> entry.id;
            if (!ReadTerms(in, entry.terms)) return std::nullopt;
        }
        if (!ReadAmounts(in, bundle.payout, bundle.fee)) return std::nullopt;
        return bundle;
    }
    case MSG_VOTE: {
        Vote vote;
        uint8_t choice;
        in >> vote.registration >> choice;
        vote.choice = static_cast<Choice>(choice);
        if (vote.choice == Choice::SUPPORT) in >> vote.bundle.emplace();
        return vote;
    }
    case MSG_REQUEST: {
        Request request;
        in >> request.registration;
        if (!ReadTerms(in, request.terms)) return std::nullopt;
        return request;
    }
    case MSG_CANCEL: {
        Cancel cancel;
        in >> cancel.registration >> cancel.request;
        return cancel;
    }
    default:
        return std::nullopt;
    }
}

bool HasPrefix(Span<const unsigned char> payload)
{
    return payload.size() >= HEADER_SIZE && payload.size() <= MAX_MESSAGE_SIZE &&
           payload.first(sizeof(PREFIX)) == Span<const unsigned char>{PREFIX};
}

/** Recognize canonical Litecoin envelopes only. This step deliberately leaves
 * the body unchecked so malformed bodies still consume the coinbase budget. */
Span<const unsigned char> ScriptPayload(Span<const unsigned char> script)
{
    if (script.size() < 2 + HEADER_SIZE || script[0] != OP_RETURN) return {};
    size_t start{2};
    size_t size{script[1]};
    if (script[1] == OP_PUSHDATA1) {
        start = 3;
        size = script[2];
        if (size < OP_PUSHDATA1) return {};
    } else if (script[1] == OP_PUSHDATA2) {
        start = 4;
        size = ReadLE16(script.data() + 2);
        if (size <= 255) return {};
    } else if (script[1] > OP_PUSHDATA2) {
        return {};
    }
    if (size != script.size() - start) return {};
    const auto payload = script.subspan(start);
    if (!HasPrefix(payload) || payload[5] < MSG_REGISTER || payload[5] > MSG_VOTE) return {};
    return payload;
}

} // namespace

uint256 RegistrationId(const uint256& network, uint8_t slot, const uint256& block, uint32_t index)
{
    HashWriter out;
    out.write(MakeByteSpan(std::string_view{"LIP5/reg"}));
    out << network << slot << block << index;
    return out.GetHash();
}

uint256 LifecycleId(Action action, const uint256& registration, const uint256& block, uint32_t index)
{
    if (action != Action::ACTIVATE && action != Action::RETIRE) throw std::invalid_argument("Invalid lifecycle action");
    HashWriter out;
    out.write(MakeByteSpan(std::string_view{"LIP5/life"}));
    out << static_cast<uint8_t>(action) << registration << block << index;
    return out.GetHash();
}

uint256 BundleId(const uint256& registration, const uint256& block, uint32_t index)
{
    HashWriter out;
    out.write(MakeByteSpan(std::string_view{"LIP5/bundle"}));
    out << registration << block << index;
    return out.GetHash();
}

uint256 RequestId(const uint256& registration, const Terms& terms)
{
    if (!ValidTerms(terms)) throw std::invalid_argument("Invalid withdrawal terms");
    HashWriter out;
    out.write(MakeByteSpan(std::string_view{"LIP5/request"}));
    out << registration;
    WriteTerms(out, terms);
    return out.GetHash();
}

uint256 RulesDigest(Span<const unsigned char> manifest)
{
    return Hash(std::string_view{"LIP5/rules"}, manifest);
}

std::vector<unsigned char> EncodeMessage(const Message& message)
{
    if (!ValidMessage(message)) throw std::invalid_argument("Invalid LIP005 message");
    std::vector<unsigned char> bytes;
    CVectorWriter out{SER_NETWORK, 0, bytes, 0};
    out.write(MakeByteSpan(PREFIX));
    std::visit(util::Overloaded{
        [&](const Register& reg) {
            out << uint8_t{MSG_REGISTER} << reg.slot << static_cast<uint8_t>(reg.name.size());
            out.write(MakeByteSpan(reg.name));
            out << reg.genesis << reg.rules << reg.algorithm << static_cast<uint8_t>(reg.aux);
        },
        [&](const Retire& retire) { out << uint8_t{MSG_RETIRE} << retire.registration; },
        [&](const Acknowledge& ack) { out << uint8_t{MSG_ACK} << ack.vote; },
        [&](const Deposit& deposit) { out << uint8_t{MSG_DEPOSIT} << deposit.registration << deposit.recipient; },
        [&](const Bundle& bundle) {
            out << uint8_t{MSG_BUNDLE} << bundle.registration << static_cast<uint8_t>(bundle.entries.size());
            for (const auto& entry : bundle.entries) {
                out << entry.id;
                WriteTerms(out, entry.terms);
            }
            out << static_cast<uint64_t>(bundle.payout) << static_cast<uint64_t>(bundle.fee);
        },
        [&](const Vote& vote) {
            out << uint8_t{MSG_VOTE} << vote.registration << static_cast<uint8_t>(vote.choice);
            if (vote.bundle) out << *vote.bundle;
        },
        [&](const Request& request) {
            out << uint8_t{MSG_REQUEST} << request.registration;
            WriteTerms(out, request.terms);
        },
        [&](const Cancel& cancel) { out << uint8_t{MSG_CANCEL} << cancel.registration << cancel.request; },
    }, message);
    return bytes;
}

std::optional<Message> DecodeMessage(Span<const unsigned char> payload)
{
    if (!HasPrefix(payload)) return std::nullopt;
    SpanReader in{SER_NETWORK, 0, payload.subspan(HEADER_SIZE)};
    try {
        auto message = ReadBody(payload[5], in);
        if (!message || !in.empty() || !ValidMessage(*message)) return std::nullopt;
        return message;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

CScript EncodeScript(const Message& message)
{
    if (std::holds_alternative<Request>(message) || std::holds_alternative<Cancel>(message)) {
        throw std::invalid_argument("Sidechain message in Litecoin output");
    }
    return CScript{} << OP_RETURN << EncodeMessage(message);
}

bool IsMessageScript(const CScript& script)
{
    return !ScriptPayload(script).empty();
}

std::optional<Message> DecodeScript(const CScript& script)
{
    return DecodeMessage(ScriptPayload(script));
}

std::vector<CoinbaseMessage> ScanCoinbase(const std::vector<CTxOut>& outputs)
{
    std::vector<CoinbaseMessage> messages;
    size_t remaining{MAX_COINBASE_BYTES};
    for (size_t i = 0; i < outputs.size(); ++i) {
        const auto& output = outputs[i];
        if (output.nValue != 0) continue;
        const auto payload = ScriptPayload(output.scriptPubKey);
        if (payload.empty() || payload[5] == MSG_DEPOSIT) continue;
        if (output.scriptPubKey.size() > remaining) break;
        remaining -= output.scriptPubKey.size();
        if (auto message = DecodeMessage(payload)) {
            messages.push_back({static_cast<uint32_t>(i), std::move(*message)});
        }
    }
    return messages;
}

CScript TreasuryScript(const uint256& registration)
{
    const std::vector<unsigned char> id{registration.begin(), registration.end()};
    return CScript{} << OP_NOP8 << id << OP_DROP << OP_TRUE;
}

std::optional<uint256> DecodeTreasury(const CScript& script)
{
    if (script.size() != 36 || script[0] != OP_NOP8 || script[1] != 32 ||
        script[34] != OP_DROP || script[35] != OP_TRUE) {
        return std::nullopt;
    }
    uint256 registration;
    std::copy_n(script.begin() + 2, registration.size(), registration.begin());
    return registration;
}

} // namespace lip005
