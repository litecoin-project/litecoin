// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/context.h>
#include <node/lip007_service.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <streams.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>

namespace {
using namespace lip007;

constexpr auto REQUIRED = RPCArg::Optional::NO;
const RPCArg SCOPE{"scope", RPCArg::Type::OBJ, REQUIRED, "Configured instance in wire byte order", {
    {"networkgenesis", RPCArg::Type::STR_HEX, REQUIRED, "Litecoin genesis"},
    {"registration", RPCArg::Type::STR_HEX, REQUIRED, "Registration ID"},
}};
const RPCArg TIPS{"tips", RPCArg::Type::OBJ, REQUIRED, "Tip pair from getlip007info", {
    {"litecoin", RPCArg::Type::STR_HEX, REQUIRED, "Litecoin tip in display order"},
    {"sidechain", RPCArg::Type::STR_HEX, REQUIRED, "Sidechain tip in wire order"},
}};
const RPCArg HEX{"hex", RPCArg::Type::STR_HEX, REQUIRED, "Complete serialized bytes"};

Bytes ParseBytes(const UniValue& value, size_t limit)
{
    if (!value.isStr() || value.get_str().size() > 2 * limit || !IsHex(value.get_str()) ||
        value.get_str().find_first_of("ABCDEF") != std::string::npos) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Expected bounded lowercase hexadecimal bytes");
    }
    return ParseHex(value.get_str());
}

uint256 ParseID(const UniValue& value, bool program = false)
{
    if (!value.isStr() || value.get_str().size() != 64 || !IsHex(value.get_str()) ||
        value.get_str().find_first_of("ABCDEF") != std::string::npos) {
        throw JSONRPCError(program ? RPC_INVALID_PARAMETER : RPC_DESERIALIZATION_ERROR, "Expected a 32-byte ID");
    }
    const uint256 id{ParseHex(value.get_str())};
    if (program && id.IsNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, "A nonzero owner program is required");
    return id;
}

UniValue Reference(const uint256& hash, uint32_t height)
{
    UniValue result{UniValue::VOBJ};
    result.pushKV("hash", hash.GetHex());
    result.pushKV("height", height);
    return result;
}

UniValue Response(const UniValue& scope, const LitecoinSnapshot& snapshot, const Chain* chain)
{
    UniValue result{UniValue::VOBJ}, tips{UniValue::VOBJ};
    result.pushKV("scope", scope);
    tips.pushKV("litecoin", snapshot.active ? UniValue{snapshot.hash.GetHex()} : UniValue{});
    const Branch* best = chain ? chain->Selected() : nullptr;
    tips.pushKV("sidechain", best ? UniValue{HexStr(best->tip.id)} : UniValue{});
    result.pushKV("tips", tips);
    return result;
}

UniValue AccountResult(const Balances& view, const Mining& mining, const uint256& owner)
{
    UniValue result{UniValue::VOBJ};
    const auto it = view.accounts.find(owner);
    const Account account = it == view.accounts.end() ? Account{} : it->second;
    CAmount reserved{0}, pending{0}, immature{0};
    for (const auto& [id, item] : view.reservations) {
        if (item.terms.owner == owner) reserved += item.terms.net + item.terms.share;
    }
    for (const auto& [height, credits] : view.pending) {
        for (const auto& item : credits) if (item.recipient == owner) pending += item.amount;
    }
    for (const auto& [id, reward] : view.immature) {
        if (reward.miner == owner) immature += reward.amount;
    }
    UniValue queued;
    if (const auto* entry = mining.Queued(owner)) {
        queued.setObject();
        queued.pushKV("sequence", entry->tx.sequence);
        queued.pushKV("txid", HexStr(entry->tx.id));
    }
    result.pushKV("owner", HexStr(owner));
    result.pushKV("spendable", account.spendable);
    result.pushKV("reserved", reserved);
    result.pushKV("pending", pending);
    result.pushKV("immature", immature);
    result.pushKV("nextsequence", account.sequence);
    result.pushKV("lastnonce", account.last_nonce ? UniValue{*account.last_nonce} : UniValue{});
    result.pushKV("queued", queued);
    return result;
}

UniValue RequestResult(const uint256& registration, const uint256& request, const RequestInfo& info)
{
    UniValue result{UniValue::VOBJ};
    const char* phase{"unknown"};
    switch (info.phase) {
    case RequestPhase::UNKNOWN: break;
    case RequestPhase::QUEUED: phase = "queued"; break;
    case RequestPhase::UNBUNDLED: phase = "unbundled"; break;
    case RequestPhase::PENDING: phase = "pending"; break;
    case RequestPhase::AUTHORIZED: phase = "authorized"; break;
    case RequestPhase::PAID: phase = "paid"; break;
    case RequestPhase::RELEASED: phase = "released"; break;
    }
    result.pushKV("request", HexStr(request));
    result.pushKV("phase", phase);
    if (!info.reservation) return result;
    const auto& item = *info.reservation;
    result.pushKV("cancelled", item.cancelled);
    result.pushKV("owner", HexStr(item.terms.owner));
    auto bytes = lip005::EncodeMessage(lip005::Request{registration, item.terms});
    // Strip the LIP5 magic, version, kind and registration.
    result.pushKV("terms", HexStr(Span<const unsigned char>{bytes}.subspan(38)));
    result.pushKV("block", item.block.IsNull() ? UniValue{} : UniValue{HexStr(item.block)});
    result.pushKV("txid", HexStr(item.txid));
    const bool locked = info.phase == RequestPhase::UNBUNDLED || info.phase == RequestPhase::PENDING ||
                        info.phase == RequestPhase::AUTHORIZED;
    result.pushKV("reserved", locked ? item.terms.net + item.terms.share : 0);
    result.pushKV("lastadmission", item.terms.reference + lip005::ADMISSION_WINDOW);
    UniValue bundles{UniValue::VARR};
    for (const auto& bundle : item.covering) bundles.push_back(HexStr(bundle));
    result.pushKV("bundles", bundles);
    return result;
}

UniValue JobResult(const Job& job, const Profile& profile)
{
    UniValue result{UniValue::VOBJ};
    const auto& header = job.header;
    Bytes bytes;
    CVectorWriter{SER_NETWORK, 0, bytes, 0, header};
    result.pushKV("jobid", HexStr(job.id));
    result.pushKV("mode", header.mode);
    result.pushKV("height", header.height);
    result.pushKV("algorithm", profile.algorithm);
    result.pushKV("reference", Reference(header.reference, header.reference_height));
    result.pushKV("parent", HexStr(header.previous));
    result.pushKV("target", HexStr(header.target));
    result.pushKV("header", HexStr(bytes));
    result.pushKV("body", HexStr(job.body));
    result.pushKV("miner", HexStr(header.miner));
    result.pushKV("fees", header.fees);
    if (header.mode == 1) {
        result.pushKV("child", HexStr(header.GetID()));
        result.pushKV("commitment", HexStr(CommitmentScript(header)));
    }
    return result;
}

enum class Action { INFO, ACCOUNT, REQUEST, LIST, TRANSACTION, JOB, WORK, BLOCK };

UniValue Handle(Action action, const JSONRPCRequest& request)
{
    auto& node = EnsureAnyNodeContext(request.context);
    auto& manager = EnsureAnyChainman(request.context);
    const auto& args = request.params;
    const auto& scope = args[0];
    LOCK(cs_main);
    const auto& service = node.sidechain;
    if (!service || !scope.isObject() || scope.size() != 2 ||
        !scope["networkgenesis"].isStr() || scope["networkgenesis"].get_str() != HexStr(service->network) ||
        !scope["registration"].isStr() || scope["registration"].get_str() != HexStr(service->registration)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unconfigured LIP007 scope");
    }
    const uint64_t now = GetTime();
    const auto snapshot = service->Refresh(manager, now);
    auto* chain = service->GetChain();
    const auto* published = service->Syncing() ? nullptr : chain;
    const auto* best = published ? published->Selected() : nullptr;
    auto result = Response(scope, snapshot, published);
    if (action == Action::INFO) {
        UniValue heights{UniValue::VOBJ}, state;
        heights.pushKV("litecoin", snapshot.active ? UniValue{snapshot.height} : UniValue{});
        heights.pushKV("sidechain", best ? UniValue{best->tip.height} : UniValue{});
        if (snapshot.active && manager.ActiveChainstate().LIP005Ready()) {
            const auto& regs = manager.ActiveChainstate().CoinsTip().GetLIP005State().registrations;
            const auto it = regs.find(service->registration);
            if (it != regs.end()) {
                switch (it->second.status) {
                case lip005::Status::PROPOSED: state = "proposed"; break;
                case lip005::Status::ACTIVE: state = "active"; break;
                case lip005::Status::RETIRING: state = "retiring"; break;
                }
            } else if (service->HasKnownActivation(snapshot)) {
                // The registration activated on this branch and is no longer
                // in the peg view. Its lifecycle is independent of local replay.
                state = "retired";
            }
        }
        UniValue lag;
        if (best && snapshot.active && best->tip.reference_height <= snapshot.height) {
            lag = UniValue{snapshot.height - best->tip.reference_height};
        }
        result.pushKV("heights", heights);
        result.pushKV("reference", best ? Reference(best->tip.reference, best->tip.reference_height) : UniValue{});
        result.pushKV("litecoinlag", lag);
        result.pushKV("eligible", best != nullptr);
        result.pushKV("state", state);
        result.pushKV("syncing", service->Syncing());
        if (service->UnsupportedProfile()) result.pushKV("reason", "unsupported-profile");
        return result;
    }

    auto& mining = service->Miner();
    const bool submission = action == Action::BLOCK || action == Action::WORK;
    // Continue accepting complete history during catch-up. Work against a
    // partial selection, including solutions to old jobs, remains unavailable.
    if (!chain || (!best && !submission) || (service->Syncing() && action == Action::WORK)) {
        throw JSONRPCError(RPC_IN_WARMUP, "LIP007 view unavailable");
    }
    if (submission) {
        WorkResult solved{SubmitStatus::INVALID, {}};
        if (action == Action::WORK) {
            solved = mining.SubmitWork(*chain, snapshot, ParseID(args[1]), ParseBytes(args[2], MAX_BLOCK_BYTES), now);
        } else {
            const auto bytes = ParseBytes(args[1], MAX_BLOCK_BYTES);
            if (const auto block = DecodeBlock(bytes)) solved.child = block->header.GetID();
            solved.status = chain->Submit(bytes, snapshot, now);
        }
        if (solved.status == SubmitStatus::UNAVAILABLE) throw JSONRPCError(RPC_IN_WARMUP, "LIP007 history unavailable");
        service->Commit(snapshot);
        auto reply = Response(scope, snapshot, service->Syncing() ? nullptr : chain);
        if (solved.child) reply.pushKV("child", HexStr(*solved.child));
        switch (solved.status) {
        case SubmitStatus::ACCEPTED: reply.pushKV("status", "accepted"); break;
        case SubmitStatus::DUPLICATE: reply.pushKV("status", "duplicate"); break;
        case SubmitStatus::STALE:
            reply.pushKV("status", "stale");
            reply.pushKV("reason", "Unknown job or changed parent");
            break;
        case SubmitStatus::DEFERRED:
            reply.pushKV("status", "deferred");
            reply.pushKV("reason", "Waiting for parent, Litecoin history or timestamp");
            break;
        case SubmitStatus::INVALID:
            reply.pushKV("status", "invalid");
            reply.pushKV("reason", "Invalid block or solution");
            break;
        case SubmitStatus::UNAVAILABLE: break;
        }
        return reply;
    }

    const auto& tips = args[1];
    if (!tips.isObject() || tips.size() != 2 || !tips["litecoin"].isStr() || !tips["sidechain"].isStr()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected both tip hashes");
    }
    // Litecoin hashes use Core display order. Keep LIP007's malformed-hex
    // error consistent with the wire-order sidechain ID.
    const auto& litecoin_tip = tips["litecoin"].get_str();
    if (litecoin_tip.size() != 64 || !IsHex(litecoin_tip)) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Expected a 32-byte Litecoin tip hash");
    }
    if (chain->CheckTips(uint256S(litecoin_tip), ParseID(tips["sidechain"])) != ViewStatus::VALID) {
        result.pushKV("status", "stale");
        return result;
    }

    switch (action) {
    case Action::ACCOUNT:
        result.pushKVs(AccountResult(best->accounts, mining, ParseID(args[2], true)));
        break;
    case Action::REQUEST: {
        const auto id = ParseID(args[2]);
        result.pushKVs(RequestResult(service->registration, id, mining.LookupRequest(best->accounts, id)));
        result.pushKV("projected", RequestResult(service->registration, id, mining.LookupRequest(*chain->Projected(), id)));
        break;
    }
    case Action::LIST: {
        const int limit = args[3].getInt<int>();
        if (limit < 1 || limit > 64) throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit must be between 1 and 64");
        std::optional<uint256> after;
        if (!args[2].isNull()) after = ParseID(args[2]);
        const auto page = Offers(*chain, manager.ActiveChainstate().CoinsTip().GetLIP005State(), after, limit);
        if (!page) throw JSONRPCError(RPC_IN_WARMUP, "LIP007 admission unavailable");
        result.pushKV("admission", page->admission == Admission::OPEN ? "open" :
                      page->admission == Admission::BLOCKED ? "blocked" : "conditional");
        UniValue items{UniValue::VARR};
        for (const auto& id : page->items) {
            items.push_back(RequestResult(service->registration, id, mining.LookupRequest(best->accounts, id)));
        }
        result.pushKV("items", items);
        break;
    }
    case Action::TRANSACTION: {
        auto tx = mining.SubmitTransaction(*chain, snapshot, ParseBytes(args[2], MAX_TRANSACTION_BYTES));
        switch (tx.status) {
        case QueueStatus::QUEUED: result.pushKV("status", "queued"); break;
        case QueueStatus::DUPLICATE: result.pushKV("status", "duplicate"); break;
        case QueueStatus::CONFLICT: result.pushKV("status", "conflict"); break;
        case QueueStatus::INVALID: result.pushKV("status", "invalid"); break;
        case QueueStatus::UNAVAILABLE: throw JSONRPCError(RPC_IN_WARMUP, "LIP007 admission unavailable");
        }
        if (tx.txid) result.pushKV("txid", HexStr(*tx.txid));
        if (tx.request) result.pushKV("request", HexStr(*tx.request));
        break;
    }
    case Action::JOB: {
        const int mode = args[2].getInt<int>();
        if (mode < 0 || mode > 1) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown proof mode");
        const auto job = mining.Issue(*chain, snapshot, mode, ParseID(args[3]), now);
        if (!job) throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot issue work for this miner and mode");
        result.pushKVs(JobResult(*job, chain->GetProfile()));
        break;
    }
    case Action::INFO:
    case Action::BLOCK:
    case Action::WORK:
        break; // Handled above without a tip precondition.
    }
    return result;
}

RPCHelpMan Method(Action action, std::string name, std::string description, std::vector<RPCArg> args, std::string fields)
{
    return RPCHelpMan{std::move(name), std::move(description), std::move(args),
        RPCResult{RPCResult::Type::OBJ, "", "All amounts are integer litoshis. Refresh tips after a stale response.", {
            {RPCResult::Type::ELISION, "", fields},
            {RPCResult::Type::OBJ, "scope", "Configured instance", {
                {RPCResult::Type::STR_HEX, "networkgenesis", "Wire-order Litecoin genesis"},
                {RPCResult::Type::STR_HEX, "registration", "Wire-order registration ID"},
            }},
            {RPCResult::Type::OBJ, "tips", "Reconciled chain tips", {
                {RPCResult::Type::STR_HEX, "litecoin", "Litecoin hash or null during recovery", {}, true},
                {RPCResult::Type::STR_HEX, "sidechain", "Sidechain ID or null without an eligible branch", {}, true},
            }},
        }},
        RPCExamples{""}, [action](const RPCHelpMan&, const JSONRPCRequest& request) {
            return Handle(action, request);
        }};
}

RPCHelpMan getlip007info()
{
    return Method(Action::INFO, "getlip007info",
                  "Inspect the selected sidechain and its committed Litecoin reference.\n"
                  "litecoinlag is the number of Litecoin blocks between the committed reference and the validated tip "
                  "(heights.litecoin - reference.height), or null if either is unavailable. "
                  "An incompatible registration reports reason=unsupported-profile with syncing and eligible both false.",
                  {SCOPE}, "heights, reference, litecoinlag, state, eligible, syncing and optional reason");
}

RPCHelpMan getlip007account()
{
    return Method(Action::ACCOUNT, "getlip007account", "Read committed account balances and the local queue separately.",
                  {SCOPE, TIPS, {"owner", RPCArg::Type::STR_HEX, REQUIRED, "Nonzero P2WSH program"}},
                  "owner, spendable, reserved, pending, immature, nextsequence, lastnonce and queued");
}

RPCHelpMan getlip007request()
{
    return Method(Action::REQUEST, "getlip007request", "Read committed and projected withdrawal status.",
                  {SCOPE, TIPS, {"request", RPCArg::Type::STR_HEX, REQUIRED, "Request ID"}},
                  "request, phase, projected and any known terms, cancellation, reservation and covering bundles");
}

RPCHelpMan listlip007requests()
{
    return Method(Action::LIST, "listlip007requests", "List withdrawal candidates and next-block admission capacity.",
                  {SCOPE, TIPS, {"after", RPCArg::Type::STR_HEX, RPCArg::Default{UniValue{}}, "Exclusive request ID or null to start"},
                   {"limit", RPCArg::Type::NUM, REQUIRED, "Page size from 1 through 64"}},
                  "admission and items in ascending request ID order");
}

RPCHelpMan submitlip007transaction()
{
    return Method(Action::TRANSACTION, "submitlip007transaction", "Submit a signed transaction at the next account sequence.",
                  {SCOPE, TIPS, HEX}, "status, txid when decoded and request if applicable");
}

RPCHelpMan getlip007job()
{
    return Method(Action::JOB, "getlip007job", "Create a native Scrypt or auxiliary work template for these tips.",
                  {SCOPE, TIPS, {"mode", RPCArg::Type::NUM, REQUIRED, "0 for native or 1 for auxiliary"},
                   {"miner", RPCArg::Type::STR_HEX, REQUIRED, "32-byte reward program"}},
                  "jobid, mode, height, algorithm, reference, parent, target, header, body, miner, fees and auxiliary child and commitment");
}

RPCHelpMan submitlip007work()
{
    return Method(Action::WORK, "submitlip007work", "Submit a nonce or auxiliary proof for a retained job.",
                  {SCOPE, {"jobid", RPCArg::Type::STR_HEX, REQUIRED, "Opaque job handle"},
                   {"solution", RPCArg::Type::STR_HEX, REQUIRED, "Eight little-endian nonce bytes or one complete auxiliary proof"}},
                  "status, child if known and reason on failure");
}

RPCHelpMan submitlip007block()
{
    return Method(Action::BLOCK, "submitlip007block", "Validate a complete block against its own parent and reference.",
                  {SCOPE, HEX}, "status, child if known and reason on failure");
}
} // namespace

void RegisterLIP007RPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[]{
        {"sidechain", &getlip007info},
        {"sidechain", &getlip007account},
        {"sidechain", &getlip007request},
        {"sidechain", &listlip007requests},
        {"sidechain", &submitlip007transaction},
        {"sidechain", &getlip007job},
        {"sidechain", &submitlip007work},
        {"sidechain", &submitlip007block},
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
