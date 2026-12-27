// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/lip005.h>

#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/lip005_state.h>
#include <consensus/lip005_tx.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <node/blockstorage.h>
#include <node/miner.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <sync.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <validation.h>

#include <array>
#include <cassert>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

const RPCArg ID{"id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Registration ID in wire order"};
const RPCArg BUNDLE{"bundle", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Bundle ID in wire order"};
const RPCArg TIP{"tip", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Expected bestblock from getlip005info"};
const RPCResult BESTBLOCK{RPCResult::Type::STR_HEX, "bestblock", "Litecoin block hash"};
const RPCResult HEIGHT{RPCResult::Type::NUM, "height", "Litecoin block height"};
const RPCResult ORIGIN{RPCResult::Type::OBJ, "origin", "Opening coinbase output", {
    {RPCResult::Type::STR_HEX, "blockhash", "Litecoin block hash"},
    {RPCResult::Type::NUM, "vout", "Output index"},
}};

RPCResult OutpointResult(const std::string& key)
{
    return {RPCResult::Type::OBJ, key, "Current treasury output, or null if empty", {
        {RPCResult::Type::STR_HEX, "txid", "Litecoin transaction ID"},
        {RPCResult::Type::NUM, "vout", "Output index"},
    }, /*skip_type_check=*/true};
}

// Identifiers and programs are raw bytes. Only Litecoin block hashes and txids
// use the reversed display order accepted by ParseHashV.
uint256 ParseID(const UniValue& value, const std::string& name)
{
    if (!value.isStr() || value.get_str().size() != 64 || !IsHex(value.get_str()) ||
        value.get_str().find_first_of("ABCDEF") != std::string::npos) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, name + " must be 32 bytes of lowercase hex in wire order");
    }
    return uint256{ParseHex(value.get_str())};
}

UniValue TipResult(ChainstateManager& chainman, const UniValue* expected = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto* tip = chainman.ActiveTip();
    if (!tip) throw JSONRPCError(RPC_IN_WARMUP, "Chainstate not ready");
    if (expected) {
        if (!expected->isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "tip must be a block hash");
        if (ParseHashV(*expected, "tip") != tip->GetBlockHash()) {
            throw JSONRPCError(RPC_VERIFY_ERROR, "Stale Litecoin tip");
        }
    }
    RequireLIP005Ready(chainman.ActiveChainstate());
    UniValue result{UniValue::VOBJ};
    result.pushKV("bestblock", tip->GetBlockHash().GetHex());
    result.pushKV("height", tip->nHeight);
    return result;
}

const lip005::State& PegState(ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    static const lip005::State empty;
    if (!chainman.GetParams().GetConsensus().IsLIP005Active(chainman.ActiveHeight())) return empty;
    return chainman.ActiveChainstate().CoinsTip().GetLIP005State();
}

const lip005::RegistrationState& Registration(ChainstateManager& chainman, const uint256& id) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto& registrations = PegState(chainman).registrations;
    auto it = registrations.find(id);
    if (it == registrations.end()) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown LIP005 registration");
    return it->second;
}

const lip005::BundleState& LiveBundle(const lip005::RegistrationState& reg, const uint256& id)
{
    if (reg.authorized && reg.authorized->id == id) return *reg.authorized;
    for (const auto& bundle : reg.pending) {
        if (bundle.id == id) return bundle;
    }
    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown or non-live LIP005 bundle");
}

UniValue OriginToJSON(const lip005::Origin& origin)
{
    UniValue result{UniValue::VOBJ};
    result.pushKV("blockhash", origin.block.GetHex());
    result.pushKV("vout", origin.index);
    return result;
}

UniValue EscrowToJSON(const COutPoint& outpoint)
{
    if (outpoint.IsNull()) return NullUniValue;
    UniValue result{UniValue::VOBJ};
    result.pushKV("txid", outpoint.hash.GetHex());
    result.pushKV("vout", outpoint.n);
    return result;
}

RPCHelpMan getlip005info()
{
    return RPCHelpMan{"getlip005info",
        "Return the current LIP005 deployment and occupied registration slots.",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT,
            {RPCResult::Type::STR, "network", "Litecoin network name"},
            {RPCResult::Type::BOOL, "nextactive", "Whether the next block enforces LIP005"},
            {RPCResult::Type::ARR, "slots", "256 entries in slot order", {
                {RPCResult::Type::STR_HEX, "", "Registration ID or null", {}, /*skip_type_check=*/true},
            }},
        }},
        RPCExamples{HelpExampleCli("getlip005info", "")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman);
            result.pushKV("network", chainman.GetParams().NetworkIDString());
            result.pushKV("nextactive", chainman.GetParams().GetConsensus().IsLIP005Active(chainman.ActiveHeight() + 1));
            std::array<UniValue, 256> slots;
            for (const auto& [id, reg] : PegState(chainman).registrations) {
                slots[reg.proposal.slot] = HexStr(id);
            }
            UniValue array{UniValue::VARR};
            array.push_backV(slots.begin(), slots.end());
            result.pushKV("slots", std::move(array));
            return result;
        }};
}

RPCHelpMan getlip005registration()
{
    return RPCHelpMan{"getlip005registration",
        "Return the registration, lifecycle vote and escrow at the specified tip.",
        {ID, TIP},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT,
            {RPCResult::Type::NUM, "slot", "Slot number"},
            {RPCResult::Type::STR, "state", "proposed, active or retiring"},
            {RPCResult::Type::STR_HEX, "proposal", "Registration coinbase script"},
            ORIGIN,
            {RPCResult::Type::STR_HEX, "activation", "Deciding block hash or null", {}, /*skip_type_check=*/true},
            {RPCResult::Type::OBJ, "vote", "Open lifecycle vote or null", {
                {RPCResult::Type::STR, "action", "activate or retire"},
                ORIGIN,
                {RPCResult::Type::NUM, "approvals", "Acknowledgment count"},
                {RPCResult::Type::NUM, "lastvote", "Inclusive voting deadline"},
                {RPCResult::Type::STR_HEX, "ackscript", "Acknowledgment coinbase script"},
            }, /*skip_type_check=*/true},
            {RPCResult::Type::NUM, "vaultbalance", "Treasury balance in litoshis"},
            OutpointResult("outpoint"),
            {RPCResult::Type::ARR, "pending", "Pending proposals in admission order", {
                {RPCResult::Type::STR_HEX, "", "Bundle ID"},
            }},
            {RPCResult::Type::STR_HEX, "authorized", "Authorized bundle ID or null", {}, /*skip_type_check=*/true},
        }},
        RPCExamples{HelpExampleCli("getlip005registration", "\"id\" \"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[1]);
            const auto& reg = Registration(chainman, id);
            result.pushKV("slot", reg.proposal.slot);
            switch (reg.status) {
            case lip005::Status::PROPOSED: result.pushKV("state", "proposed"); break;
            case lip005::Status::ACTIVE: result.pushKV("state", "active"); break;
            case lip005::Status::RETIRING: result.pushKV("state", "retiring"); break;
            }
            result.pushKV("proposal", HexStr(lip005::EncodeScript(reg.proposal)));
            result.pushKV("origin", OriginToJSON(reg.origin));
            result.pushKV("activation", reg.activation_height ? UniValue{reg.activation.GetHex()} : NullUniValue);
            UniValue vote;
            if (reg.vote) {
                vote.setObject();
                vote.pushKV("action", reg.status == lip005::Status::PROPOSED ? "activate" : "retire");
                vote.pushKV("origin", OriginToJSON(reg.vote->origin));
                vote.pushKV("approvals", reg.vote->approvals);
                vote.pushKV("lastvote", reg.vote->origin.height + lip005::LIFECYCLE_WINDOW);
                vote.pushKV("ackscript", HexStr(lip005::EncodeScript(lip005::Acknowledge{reg.vote->id})));
            }
            result.pushKV("vote", std::move(vote));
            result.pushKV("vaultbalance", reg.escrow);
            result.pushKV("outpoint", EscrowToJSON(reg.outpoint));
            UniValue pending{UniValue::VARR};
            for (const auto& bundle : reg.pending) pending.push_back(HexStr(bundle.id));
            result.pushKV("pending", std::move(pending));
            result.pushKV("authorized", reg.authorized ? UniValue{HexStr(reg.authorized->id)} : NullUniValue);
            return result;
        }};
}

RPCHelpMan getlip005bundle()
{
    return RPCHelpMan{"getlip005bundle",
        "Return a pending or authorized withdrawal proposal at the specified tip.",
        {ID, BUNDLE, TIP},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT,
            {RPCResult::Type::STR_HEX, "proposal", "Bundle coinbase script containing the ordered requests"},
            ORIGIN,
            {RPCResult::Type::NUM, "heightproposed", "Proposal height"},
            {RPCResult::Type::NUM, "score", "Current score"},
            {RPCResult::Type::NUM, "lastvote", "Inclusive voting deadline"},
            {RPCResult::Type::NUM, "approvedheight", "Approval height or null", {}, /*skip_type_check=*/true},
            {RPCResult::Type::NUM, "lastpayout", "Inclusive payout deadline or null", {}, /*skip_type_check=*/true},
            {RPCResult::Type::NUM, "payout", "Total payout in litoshis"},
            {RPCResult::Type::NUM, "fee", "Total Litecoin miner fee in litoshis"},
        }},
        RPCExamples{HelpExampleCli("getlip005bundle", "\"id\" \"bundle\" \"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            const uint256 bundle_id = ParseID(request.params[1], "bundle");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[2]);
            const auto& bundle = LiveBundle(Registration(chainman, id), bundle_id);
            result.pushKV("proposal", HexStr(lip005::EncodeScript(*bundle.payload)));
            result.pushKV("origin", OriginToJSON(bundle.origin));
            result.pushKV("heightproposed", bundle.origin.height);
            result.pushKV("score", bundle.score);
            result.pushKV("lastvote", bundle.origin.height + lip005::VOTING_WINDOW);
            result.pushKV("approvedheight", bundle.approved_height ? UniValue{bundle.approved_height} : NullUniValue);
            result.pushKV("lastpayout", bundle.approved_height ? UniValue{bundle.approved_height + lip005::PAYOUT_WINDOW} : NullUniValue);
            result.pushKV("payout", bundle.payload->payout);
            result.pushKV("fee", bundle.payload->fee);
            return result;
        }};
}

RPCHelpMan getlip005request()
{
    return RPCHelpMan{"getlip005request",
        "Return coverage by live bundles or a retained closure. This cannot prove a sidechain reservation or consent.",
        {ID, {"request", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Request ID in wire order"}, TIP},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT,
            {RPCResult::Type::STR, "status", "covered, closed or unknown"},
            {RPCResult::Type::ARR, "bundles", "Live proposals covering this request", {
                {RPCResult::Type::STR_HEX, "", "Bundle ID"},
            }},
            {RPCResult::Type::NUM, "lastadmission", "Inclusive admission deadline or null", {}, /*skip_type_check=*/true},
        }},
        RPCExamples{HelpExampleCli("getlip005request", "\"id\" \"request\" \"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            const uint256 request_id = ParseID(request.params[1], "request");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[2]);
            const auto& reg = Registration(chainman, id);
            UniValue bundles{UniValue::VARR};
            UniValue deadline;
            auto collect = [&](const lip005::BundleState& bundle) {
                for (const auto& entry : bundle.payload->entries) {
                    if (entry.id == request_id) {
                        bundles.push_back(HexStr(bundle.id));
                        deadline = entry.terms.reference + lip005::ADMISSION_WINDOW;
                        break;
                    }
                }
            };
            for (const auto& bundle : reg.pending) collect(bundle);
            if (reg.authorized) collect(*reg.authorized);
            if (bundles.empty()) {
                for (const auto& [height, requests] : reg.closed) {
                    if (requests.count(request_id)) {
                        deadline = height;
                        break;
                    }
                }
            }
            result.pushKV("status", !bundles.empty() ? "covered" : deadline.isNull() ? "unknown" : "closed");
            result.pushKV("bundles", std::move(bundles));
            result.pushKV("lastadmission", std::move(deadline));
            return result;
        }};
}

RPCResult BuilderResult(const std::string& description)
{
    return {RPCResult::Type::OBJ, "", "", {
        BESTBLOCK, HEIGHT,
        {RPCResult::Type::STR_HEX, "hex", description},
        OutpointResult("vaultinput"),
        {RPCResult::Type::NUM, "vaultbalanceafter", "Resulting balance in litoshis"},
        {RPCResult::Type::NUM, "fee", "Litecoin miner fee in litoshis"},
    }};
}

CAmount ParseLitoshis(const UniValue& value, const std::string& name)
{
    const auto amount = ToIntegral<CAmount>(value.getValStr());
    if (!value.isNum() || !amount || !MoneyRange(*amount)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, name + " must be an integer number of litoshis in range");
    }
    return *amount;
}

std::vector<COutPoint> ParseFunding(const UniValue& inputs)
{
    if (!inputs.isArray() || inputs.empty() || inputs.size() > 16) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Provide 1 to 16 funding inputs");
    }
    std::set<COutPoint> seen;
    std::vector<COutPoint> funding;
    for (const auto& input : inputs.getValues()) {
        if (!input.isObject() || input.size() != 2 || !input["txid"].isStr() || !input["vout"].isNum()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Each funding input must have a txid and a vout");
        }
        const auto index = ToIntegral<uint32_t>(input["vout"].getValStr());
        if (!index) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid funding output index");
        const COutPoint outpoint{ParseHashV(input["txid"], "txid"), *index};
        if (outpoint.IsNull() || !seen.insert(outpoint).second) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Funding inputs must be non-null and distinct");
        }
        funding.push_back(outpoint);
    }
    return funding;
}

bool NativeV0(const CScript& script)
{
    int version;
    std::vector<unsigned char> program;
    return script.IsWitnessProgram(version, program) && version == 0 && (program.size() == 20 || program.size() == 32);
}

CScript ParseChange(const UniValue& change)
{
    if (change.isNull()) return {};
    if (!change.isStr() || (change.get_str().size() != 44 && change.get_str().size() != 68) || !IsHex(change.get_str())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid change script hex");
    }
    const auto bytes = ParseHex(change.get_str());
    CScript script{bytes.begin(), bytes.end()};
    if (!NativeV0(script)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Change must use native P2WPKH or P2WSH");
    return script;
}

// Check the confirmed UTXO amounts and maturity for the next block. No wallet
// or mempool view is consulted and no inputs are reserved.
void AddTransaction(UniValue& result, ChainstateManager& chainman, const CMutableTransaction& tx,
                    const lip005::RegistrationState& reg, CAmount escrow_after, CAmount fee) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const CTransaction transaction{tx};
    const auto& coins = chainman.ActiveChainstate().CoinsTip();
    TxValidationState state;
    CAmount actual_fee{0};
    if (!Consensus::CheckTxInputs(transaction, state, coins, chainman.ActiveHeight() + 1, actual_fee) || actual_fee != fee) {
        throw JSONRPCError(RPC_VERIFY_ERROR, "Unavailable or immature LIP005 transaction inputs");
    }
    result.pushKV("hex", EncodeHexTx(transaction, SERIALIZE_TRANSACTION_NO_WITNESS));
    result.pushKV("vaultinput", EscrowToJSON(reg.outpoint));
    result.pushKV("vaultbalanceafter", escrow_after);
    result.pushKV("fee", fee);
}

RPCHelpMan createlip005deposit()
{
    return RPCHelpMan{"createlip005deposit",
        "Build a stripped unsigned deposit using confirmed inputs. This does not reserve, sign or submit it.",
        {
            ID, TIP,
            {"recipient", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Nonzero 32-byte sidechain recipient program"},
            {"amount", RPCArg::Type::NUM, RPCArg::Optional::NO, "Positive net deposit in litoshis"},
            {"inputs", RPCArg::Type::ARR, RPCArg::Optional::NO, "1 to 16 distinct native P2WPKH or P2WSH funding inputs", {
                {"", RPCArg::Type::OBJ, RPCArg::Optional::NO, "", {
                    {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Litecoin transaction ID"},
                    {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "Output index"},
                }},
            }},
            {"fee", RPCArg::Type::NUM, RPCArg::Optional::NO, "Exact nonnegative fee in litoshis"},
            {"change", RPCArg::Type::STR_HEX, RPCArg::Default{UniValue::VNULL}, "Native v0 change script, or null for exact funding"},
        },
        BuilderResult("Unsigned transaction without a witness marker or flag"),
        RPCExamples{HelpExampleCli("createlip005deposit", "\"id\" \"tip\" \"recipient\" 100000 '[{\"txid\":\"txid\",\"vout\":0}]' 1000")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            const uint256 recipient = ParseID(request.params[2], "recipient");
            if (recipient.IsNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid zero recipient");
            const CAmount amount = ParseLitoshis(request.params[3], "amount");
            if (!amount) throw JSONRPCError(RPC_INVALID_PARAMETER, "Deposit amount must be positive");
            const auto funding = ParseFunding(request.params[4]);
            const CAmount fee = ParseLitoshis(request.params[5], "fee");
            if (!MoneyRange(amount + fee)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Deposit plus fee out of range");
            const CScript change = ParseChange(request.params[6]);

            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[1]);
            const auto& reg = Registration(chainman, id);
            if (reg.status != lip005::Status::ACTIVE) {
                throw JSONRPCError(RPC_VERIFY_ERROR, "Registration is not accepting deposits");
            }
            const auto& coins = chainman.ActiveChainstate().CoinsTip();
            CMutableTransaction tx;
            tx.nVersion = 2;
            if (!reg.outpoint.IsNull()) tx.vin.emplace_back(reg.outpoint);
            CAmount total{0};
            for (const auto& outpoint : funding) {
                const auto& coin = coins.AccessCoin(outpoint);
                if (coin.IsSpent() || !NativeV0(coin.out.scriptPubKey)) {
                    throw JSONRPCError(RPC_VERIFY_ERROR, "Funding requires unspent native P2WPKH or P2WSH outputs");
                }
                total += coin.out.nValue;
                if (!MoneyRange(total + reg.escrow)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Input total out of range");
                tx.vin.emplace_back(outpoint);
            }
            const CAmount remainder = total - amount - fee;
            if (remainder < 0) throw JSONRPCError(RPC_VERIFY_ERROR, "Insufficient funding");
            if (change.empty() != (remainder == 0)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Supply a change script exactly when the remainder is positive");
            }
            const CAmount after = reg.escrow + amount;
            tx.vout.emplace_back(after, lip005::TreasuryScript(id));
            tx.vout.emplace_back(0, lip005::EncodeScript(lip005::Deposit{id, recipient}));
            if (remainder) tx.vout.emplace_back(remainder, change);
            AddTransaction(result, chainman, tx, reg, after, fee);
            return result;
        }};
}

RPCHelpMan createlip005payout()
{
    return RPCHelpMan{"createlip005payout",
        "Build the authorized settlement against the current treasury without submitting it.",
        {ID, BUNDLE, TIP},
        BuilderResult("Complete settlement transaction"),
        RPCExamples{HelpExampleCli("createlip005payout", "\"id\" \"bundle\" \"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            const uint256 bundle_id = ParseID(request.params[1], "bundle");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[2]);
            const auto& reg = Registration(chainman, id);
            const auto& bundle = LiveBundle(reg, bundle_id);
            const auto tx = lip005::CreatePayout(id, reg, chainman.ActiveHeight() + 1);
            if (!bundle.approved_height || !tx) {
                throw JSONRPCError(RPC_VERIFY_ERROR, "Bundle is not payable in the next block");
            }
            const auto& payload = *bundle.payload;
            AddTransaction(result, chainman, *tx, reg, reg.escrow - payload.payout - payload.fee, payload.fee);
            return result;
        }};
}

} // namespace

void RequireLIP005Ready(Chainstate& chainstate)
{
    switch (chainstate.GetLIP005Readiness()) {
    case LIP005Readiness::READY: return;
    case LIP005Readiness::RECOVERING:
        throw JSONRPCError(RPC_IN_WARMUP, "LIP005 chainstate not ready");
    case LIP005Readiness::DATABASE_ERROR:
        throw JSONRPCError(RPC_DATABASE_ERROR, node::fPruneMode ?
            "LIP005 chainstate unavailable, rebuild with -reindex and redownload missing blocks" :
            "LIP005 chainstate unavailable, rebuild with -reindex-chainstate");
    }
    assert(false);
}

node::LIP005Job ParseLIP005Job(const UniValue& value, bool proposal)
{
    const bool extra_weight = !proposal && value.exists("extraweight");
    if (!value.isObject() || value.size() != (extra_weight ? 4U : 3U) || !value["tip"].isStr() ||
        !value["scripts"].isArray() || !value["payouts"].isArray() || value["payouts"].size() > 256) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lip005 job, expected tip, scripts and payouts");
    }
    node::LIP005Job job;
    job.tip = ParseHashV(value["tip"], "lip005 tip");
    if (extra_weight) {
        const auto weight = ToIntegral<uint32_t>(value["extraweight"].getValStr());
        if (!value["extraweight"].isNum() || !weight) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lip005 extraweight");
        job.extra_weight = *weight;
    }

    size_t remaining = lip005::MAX_COINBASE_BYTES;
    for (const auto& script : value["scripts"].getValues()) {
        if (!script.isStr() || script.get_str().size() > 2 * (lip005::MAX_MESSAGE_SIZE + 4) ||
            script.get_str().size() > 2 * remaining || !IsHex(script.get_str()) ||
            script.get_str().find_first_of("ABCDEF") != std::string::npos) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed or over-limit lip005 script");
        }
        const auto bytes = ParseHex(script.get_str());
        remaining -= bytes.size();
        job.scripts.emplace_back(bytes.begin(), bytes.end());
        const auto message = lip005::DecodeScript(job.scripts.back());
        if (!message || std::holds_alternative<lip005::Deposit>(*message)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lip005 coinbase instruction");
        }
    }

    std::set<uint256> registrations;
    for (const auto& payout : value["payouts"].getValues()) {
        if (!payout.isObject() || payout.size() != (proposal ? 3U : 2U) || (proposal && !payout["txid"].isStr())) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed lip005 payout");
        }
        node::LIP005Payout item{ParseID(payout["id"], "id"), ParseID(payout["bundle"], "bundle"), std::nullopt};
        if (!registrations.insert(item.id).second) throw JSONRPCError(RPC_INVALID_PARAMETER, "Duplicate lip005 payout");
        if (proposal) item.txid = ParseHashV(payout["txid"], "txid");
        job.payouts.push_back(item);
    }
    return job;
}

void RegisterLIP005RPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[]{
        {"blockchain", &getlip005info},
        {"blockchain", &getlip005registration},
        {"blockchain", &getlip005bundle},
        {"blockchain", &getlip005request},
        {"rawtransactions", &createlip005deposit},
        {"rawtransactions", &createlip005payout},
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
