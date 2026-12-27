// Copyright (c) 2011-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip005.h>
#include <core_io.h>
#include <hash.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <rpc/protocol.h>
#include <rpc/util.h>
#include <streams.h>
#include <util/bip32.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <limits>
#include <string_view>
#include <univalue.h>

namespace wallet {
namespace {
std::vector<unsigned char> LIP007Bytes(const UniValue& value, size_t size)
{
    if (!value.isStr() || value.get_str().size() != 2 * size || !IsHex(value.get_str()) ||
        value.get_str().find_first_of("ABCDEF") != std::string::npos) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected fixed-length lowercase hexadecimal bytes");
    }
    return ParseHex(value.get_str());
}

std::pair<uint256, uint256> LIP007Scope(const UniValue& scope)
{
    if (!scope.isObject() || scope.size() != 2) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid LIP007 scope");
    return {uint256{LIP007Bytes(scope["networkgenesis"], 32)}, uint256{LIP007Bytes(scope["registration"], 32)}};
}

CPubKey LIP007PubKey(const UniValue& witness, const uint256& program)
{
    const auto script = LIP007Bytes(witness, 35);
    const CPubKey pubkey{script.begin() + 1, script.end() - 1};
    if (script.front() != CPubKey::COMPRESSED_SIZE || script.back() != OP_CHECKSIG ||
        !pubkey.IsCompressed() || !pubkey.IsFullyValid()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unsupported LIP007 witness script");
    }
    if (program.IsNull() || WitnessV0ScriptHash{CScript{script.begin(), script.end()}} != WitnessV0ScriptHash{program}) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "LIP007 witness program mismatch");
    }
    return pubkey;
}

CAmount LIP007Amount(const UniValue& value)
{
    const auto amount = value.isNum() ? ToIntegral<CAmount>(value.getValStr()) : std::nullopt;
    if (!amount || !MoneyRange(*amount)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected nonnegative integer litoshis in range");
    return *amount;
}

std::vector<unsigned char> LIP007Payload(const UniValue& action, const uint256& registration, const uint256& owner,
                                         uint64_t sequence, CAmount fee, uint32_t reference, std::optional<uint256>& request)
{
    if (!action.isObject() || !action["type"].isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a LIP007 action");
    const auto& type = action["type"].get_str();
    if (type == "transfer" && action.size() == 4) {
        const uint256 recipient{LIP007Bytes(action["program"], 32)};
        LIP007PubKey(action["witnessscript"], recipient);
        const CAmount amount = LIP007Amount(action["amount"]);
        if (!amount || amount > MAX_MONEY - fee) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid transfer amount or fee");
        std::vector<unsigned char> payload;
        CVectorWriter{SER_NETWORK, 0, payload, 0, uint8_t{0}, recipient, amount};
        return payload;
    }
    if (type == "request" && action.size() == 4) {
        const auto& destination = action["destination"];
        const auto script = LIP007Bytes(destination, destination.isStr() && destination.get_str().size() == 44 ? 22 : 34);
        const CAmount net = LIP007Amount(action["net"]);
        const CAmount share = LIP007Amount(action["share"]);
        if (!net || net > MAX_MONEY - fee - share) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid withdrawal amount or fees");
        const lip005::Terms terms{owner, sequence, reference, CScript{script.begin(), script.end()}, net, share};
        try {
            request = lip005::RequestId(registration, terms);
            return lip005::EncodeMessage(lip005::Request{registration, terms});
        } catch (const std::invalid_argument&) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid withdrawal destination");
        }
    }
    if (type == "cancel" && action.size() == 2) {
        request = uint256{LIP007Bytes(action["request"], 32)};
        return lip005::EncodeMessage(lip005::Cancel{registration, *request});
    }
    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid LIP007 action or fields");
}
} // namespace

RPCHelpMan verifylip007destination()
{
    constexpr auto REQUIRED = RPCArg::Optional::NO;
    return RPCHelpMan{"verifylip007destination",
        "Check a v3 regtest recipient before funding, transferring or selecting a miner reward.\n"
        "Use the returned program only at the checked Litecoin tip. No transaction is created.\n",
        {
            {"scope", RPCArg::Type::OBJ, REQUIRED, "Registration in wire byte order", {
                {"networkgenesis", RPCArg::Type::STR_HEX, REQUIRED, "Litecoin genesis"},
                {"registration", RPCArg::Type::STR_HEX, REQUIRED, "Registration ID"},
            }},
            {"tip", RPCArg::Type::STR_HEX, REQUIRED, "Current Litecoin tip in display order"},
            {"witnessscript", RPCArg::Type::STR_HEX, REQUIRED, "Exact 35-byte compressed public key CHECKSIG script"},
            {"program", RPCArg::Type::STR_HEX, REQUIRED, "Expected SHA256 of the witness script in wire order"},
            {"purpose", RPCArg::Type::STR, REQUIRED, "deposit or transfer for an external recipient. selfdeposit, receive and reward require a local signing key."},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "program", "Validated witness program"},
            {RPCResult::Type::STR_HEX, "bestblock", "Checked Litecoin tip"},
            {RPCResult::Type::STR, "purpose", "Verified use"},
        }},
        RPCExamples{HelpExampleCli("verifylip007destination", "'{\"networkgenesis\":\"...\",\"registration\":\"...\"}' tip witnessscript program deposit")},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;

            const auto [network, registration] = LIP007Scope(request.params[0]);
            const auto tip = ParseHashV(request.params[1], "tip");
            const uint256 program{LIP007Bytes(request.params[3], 32)};
            const CPubKey pubkey = LIP007PubKey(request.params[2], program);
            const auto& purpose = request.params[4].get_str();
            const bool deposit = purpose == "deposit" || purpose == "selfdeposit";
            const bool local = purpose == "selfdeposit" || purpose == "receive" || purpose == "reward";
            if (!deposit && !local && purpose != "transfer") throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown LIP007 purpose");

            wallet->BlockUntilSyncedToCurrentChain();
            LOCK(wallet->cs_wallet);
            if (local) {
                EnsureWalletIsUnlocked(*wallet);
                const auto managers = wallet->GetAllScriptPubKeyMans();
                if (std::none_of(managers.begin(), managers.end(), [&](const auto* man) { return man->CanSignLIP007(pubkey); })) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "No matching local signing key");
                }
            }

            using Profile = interfaces::Chain::LIP007Profile;
            switch (wallet->chain().checkLIP007Profile(network, registration, tip, deposit)) {
            case Profile::STALE: throw JSONRPCError(RPC_VERIFY_ERROR, "Stale Litecoin tip");
            case Profile::UNAVAILABLE: throw JSONRPCError(RPC_IN_WARMUP, "LIP005 state unavailable");
            case Profile::UNSUPPORTED: throw JSONRPCError(RPC_INVALID_PARAMETER, "Unsupported LIP007 registration or profile");
            case Profile::VALID: break;
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("program", HexStr(program));
            result.pushKV("bestblock", tip.GetHex());
            result.pushKV("purpose", purpose);
            return result;
        }};
}

RPCHelpMan signlip007transaction()
{
    constexpr auto REQUIRED = RPCArg::Optional::NO;
    constexpr auto OPTIONAL = RPCArg::Optional::OMITTED;
    return RPCHelpMan{"signlip007transaction",
        "Sign a v3 regtest transaction with a local wallet key. All amounts are integer litoshis.\n"
        "Both tips must be current. Submit the returned hex separately with submitlip007transaction.\n"
        "Cancellation leaves the funds reserved through the admission window." + HELP_REQUIRING_PASSPHRASE,
        {
            {"scope", RPCArg::Type::OBJ, REQUIRED, "Configured instance in wire order", {
                {"networkgenesis", RPCArg::Type::STR_HEX, REQUIRED, "Litecoin genesis"},
                {"registration", RPCArg::Type::STR_HEX, REQUIRED, "Registration ID"},
            }},
            {"tips", RPCArg::Type::OBJ, REQUIRED, "Tip pair from getlip007info", {
                {"litecoin", RPCArg::Type::STR_HEX, REQUIRED, "Litecoin tip in display order"},
                {"sidechain", RPCArg::Type::STR_HEX, REQUIRED, "Sidechain tip in wire order"},
            }},
            {"witnessscript", RPCArg::Type::STR_HEX, REQUIRED, "Owner's 35-byte compressed public key CHECKSIG script"},
            {"owner", RPCArg::Type::STR_HEX, REQUIRED, "Expected SHA256 of the owner's witness script"},
            {"sequence", RPCArg::Type::NUM, REQUIRED, "Next sequence from getlip007account"},
            {"fee", RPCArg::Type::NUM, REQUIRED, "Sidechain miner fee"},
            {"operation", RPCArg::Type::OBJ, REQUIRED, "Supply exactly the fields for one action", {
                {"type", RPCArg::Type::STR, REQUIRED, "transfer, request or cancel"},
                {"witnessscript", RPCArg::Type::STR_HEX, OPTIONAL, "Transfer recipient's witness script"},
                {"program", RPCArg::Type::STR_HEX, OPTIONAL, "Transfer recipient's expected witness program"},
                {"amount", RPCArg::Type::NUM, OPTIONAL, "Positive transfer amount"},
                {"destination", RPCArg::Type::STR_HEX, OPTIONAL, "Withdrawal output script (P2WPKH or P2WSH)"},
                {"net", RPCArg::Type::NUM, OPTIONAL, "Positive net withdrawal amount"},
                {"share", RPCArg::Type::NUM, OPTIONAL, "Withdrawal share of the Litecoin miner fee"},
                {"request", RPCArg::Type::STR_HEX, OPTIONAL, "ID of the owner's unbundled withdrawal to cancel"},
            }},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::OBJ, "scope", "Checked registration", {
                {RPCResult::Type::STR_HEX, "networkgenesis", "Litecoin genesis"},
                {RPCResult::Type::STR_HEX, "registration", "Registration ID"},
            }},
            {RPCResult::Type::OBJ, "tips", "Checked tips", {
                {RPCResult::Type::STR_HEX, "litecoin", "Litecoin tip"},
                {RPCResult::Type::STR_HEX, "sidechain", "Sidechain tip"},
            }},
            {RPCResult::Type::STR_HEX, "owner", "Owner program"},
            {RPCResult::Type::NUM, "sequence", "Signed sequence"},
            {RPCResult::Type::NUM, "fee", "Sidechain miner fee in litoshis"},
            {RPCResult::Type::STR_HEX, "hex", "Complete signed transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction ID in wire order"},
            {RPCResult::Type::STR_HEX, "request", /*optional=*/true, "Request ID for a withdrawal or cancellation"},
        }},
        RPCExamples{HelpExampleCli("signlip007transaction",
            "'{\"networkgenesis\":\"...\",\"registration\":\"...\"}' '{\"litecoin\":\"...\",\"sidechain\":\"...\"}' "
            "witnessscript owner 0 100 '{\"type\":\"request\",\"destination\":\"...\",\"net\":10000,\"share\":500}'")},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto& args = request.params;
            const auto scope = LIP007Scope(args[0]);
            const auto& tips = args[1];
            if (!tips.isObject() || tips.size() != 2 || !tips["litecoin"].isStr()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected both tip hashes");
            }
            const auto tip = ParseHashV(tips["litecoin"], "litecoin");
            const uint256 sidechain{LIP007Bytes(tips["sidechain"], 32)};
            const uint256 owner{LIP007Bytes(args[3], 32)};
            const auto pubkey = LIP007PubKey(args[2], owner);
            const auto sequence = args[4].isNum() ? ToIntegral<uint64_t>(args[4].getValStr()) : std::nullopt;
            if (!sequence || *sequence == std::numeric_limits<uint64_t>::max()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid LIP007 sequence");
            }
            const CAmount fee = LIP007Amount(args[5]);

            wallet->BlockUntilSyncedToCurrentChain();
            std::vector<unsigned char> tx;
            uint32_t reference{0};
            const auto check = [&] {
                using Status = interfaces::Chain::LIP007Signing;
                switch (wallet->chain().checkLIP007Transaction(scope.first, scope.second, tip, sidechain, reference, tx)) {
                case Status::STALE: throw JSONRPCError(RPC_VERIFY_ERROR, "Stale Litecoin or LIP007 tip");
                case Status::UNAVAILABLE: throw JSONRPCError(RPC_IN_WARMUP, "LIP007 view unavailable");
                case Status::UNSUPPORTED: throw JSONRPCError(RPC_INVALID_PARAMETER, "Unsupported LIP007 registration or profile");
                case Status::INVALID: throw JSONRPCError(RPC_VERIFY_ERROR, "Invalid LIP007 sequence, balance or withdrawal state");
                case Status::VALID: break;
                }
            };
            check();
            std::optional<uint256> request_id;
            const auto payload = LIP007Payload(args[6], scope.second, owner, *sequence, fee, reference, request_id);
            CVectorWriter out{SER_NETWORK, 0, tx, 0, uint8_t{1}, scope.second};
            out.write(MakeByteSpan(pubkey));
            out << *sequence << fee << static_cast<uint16_t>(payload.size());
            out.write(MakeByteSpan(payload));
            {
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                const auto managers = wallet->GetAllScriptPubKeyMans();
                if (std::none_of(managers.begin(), managers.end(), [&](const auto* man) { return man->SignLIP007(pubkey, tx); })) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "No matching local signing key");
                }
            }
            // Recheck the pair after signing and validate the completed bytes.
            check();
            UniValue result{UniValue::VOBJ};
            result.pushKV("scope", args[0]);
            result.pushKV("tips", tips);
            result.pushKV("owner", HexStr(owner));
            result.pushKV("sequence", *sequence);
            result.pushKV("fee", fee);
            result.pushKV("hex", HexStr(tx));
            result.pushKV("txid", HexStr(Hash(std::string_view{"LIP7/regtest/tx"}, tx)));
            if (request_id) result.pushKV("request", HexStr(*request_id));
            return result;
        }};
}

RPCHelpMan getnewaddress()
{
    return RPCHelpMan{"getnewaddress",
                "\nReturns a new Litecoin address for receiving payments.\n"
                "If 'label' is specified, it is added to the address book \n"
                "so payments received with the address will be associated with 'label'.\n",
                {
                    {"label", RPCArg::Type::STR, RPCArg::Default{""}, "The label name for the address to be linked to. It can also be set to the empty string \"\" to represent the default label. The label does not need to exist, it will be created if there is no label by the given name."},
                    {"address_type", RPCArg::Type::STR, RPCArg::DefaultHint{"set by -addresstype"}, "The address type to use. Options are \"legacy\", \"p2sh-segwit\", \"bech32\", \"bech32m\", and \"mweb\"."},
                },
                RPCResult{
                    RPCResult::Type::STR, "address", "The new litecoin address"
                },
                RPCExamples{
                    HelpExampleCli("getnewaddress", "")
            + HelpExampleRpc("getnewaddress", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);

    if (!pwallet->CanGetAddresses()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: This wallet has no available keys");
    }

    // Parse the label first so we don't generate a key if there's an error
    std::string label;
    if (!request.params[0].isNull())
        label = LabelFromValue(request.params[0]);

    OutputType output_type = pwallet->m_default_address_type;
    if (!request.params[1].isNull()) {
        std::optional<OutputType> parsed = ParseOutputType(request.params[1].get_str());
        if (!parsed) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Unknown address type '%s'", request.params[1].get_str()));
        } else if (parsed.value() == OutputType::BECH32M && pwallet->GetLegacyScriptPubKeyMan()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Legacy wallets cannot provide bech32m addresses");
        }
        output_type = parsed.value();
    }

    if (output_type == OutputType::MWEB && pwallet->IsMWEBExitOnly()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "MWEB is pegout-only. New MWEB addresses are disabled.");
    }
    auto op_dest = pwallet->GetNewDestination(output_type, label);
    if (!op_dest) {
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
    }

    return EncodeDestination(*op_dest);
},
    };
}

RPCHelpMan getrawchangeaddress()
{
    return RPCHelpMan{"getrawchangeaddress",
                "\nReturns a new Litecoin address, for receiving change.\n"
                "This is for use with raw transactions, NOT normal use.\n",
                {
                    {"address_type", RPCArg::Type::STR, RPCArg::DefaultHint{"set by -changetype"}, "The address type to use. Options are \"legacy\", \"p2sh-segwit\", \"bech32\", \"bech32m\", and \"mweb\"."},
                },
                RPCResult{
                    RPCResult::Type::STR, "address", "The address"
                },
                RPCExamples{
                    HelpExampleCli("getrawchangeaddress", "")
            + HelpExampleRpc("getrawchangeaddress", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);

    if (!pwallet->CanGetAddresses(true)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: This wallet has no available keys");
    }

    OutputType output_type = pwallet->m_default_change_type.value_or(pwallet->m_default_address_type);
    if (!request.params[0].isNull()) {
        std::optional<OutputType> parsed = ParseOutputType(request.params[0].get_str());
        if (!parsed) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Unknown address type '%s'", request.params[0].get_str()));
        } else if (parsed.value() == OutputType::BECH32M && pwallet->GetLegacyScriptPubKeyMan()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Legacy wallets cannot provide bech32m addresses");
        }
        output_type = parsed.value();
    }

    if (output_type == OutputType::MWEB && pwallet->IsMWEBExitOnly()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "MWEB is pegout-only. New MWEB addresses are disabled.");
    }
    auto op_dest = pwallet->GetNewChangeDestination(output_type);
    if (!op_dest) {
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
    }
    return EncodeDestination(*op_dest);
},
    };
}


RPCHelpMan setlabel()
{
    return RPCHelpMan{"setlabel",
                "\nSets the label associated with the given address.\n",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The litecoin address to be associated with a label."},
                    {"label", RPCArg::Type::STR, RPCArg::Optional::NO, "The label to assign to the address."},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("setlabel", "\"" + EXAMPLE_ADDRESS[0] + "\" \"tabby\"")
            + HelpExampleRpc("setlabel", "\"" + EXAMPLE_ADDRESS[0] + "\", \"tabby\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);

    CTxDestination dest = DecodeDestination(request.params[0].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Litecoin address");
    }

    std::string label = LabelFromValue(request.params[1]);

    if (pwallet->IsMine(dest)) {
        pwallet->SetAddressBook(dest, label, "receive");
    } else {
        pwallet->SetAddressBook(dest, label, "send");
    }

    return UniValue::VNULL;
},
    };
}

RPCHelpMan listaddressgroupings()
{
    return RPCHelpMan{"listaddressgroupings",
                "\nLists groups of addresses which have had their common ownership\n"
                "made public by common use as inputs or as the resulting change\n"
                "in past transactions\n",
                {},
                RPCResult{
                    RPCResult::Type::ARR, "", "",
                    {
                        {RPCResult::Type::ARR, "", "",
                        {
                            {RPCResult::Type::ARR_FIXED, "", "",
                            {
                                {RPCResult::Type::STR, "address", "The litecoin address"},
                                {RPCResult::Type::STR_AMOUNT, "amount", "The amount in " + CURRENCY_UNIT},
                                {RPCResult::Type::STR, "label", /*optional=*/true, "The label"},
                            }},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("listaddressgroupings", "")
            + HelpExampleRpc("listaddressgroupings", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    UniValue jsonGroupings(UniValue::VARR);
    std::map<CTxDestination, CAmount> balances = GetAddressBalances(*pwallet);
    for (const std::set<CTxDestination>& grouping : GetAddressGroupings(*pwallet)) {
        UniValue jsonGrouping(UniValue::VARR);
        for (const CTxDestination& address : grouping)
        {
            UniValue addressInfo(UniValue::VARR);
            addressInfo.push_back(EncodeDestination(address));
            addressInfo.push_back(ValueFromAmount(balances[address]));
            {
                const auto* address_book_entry = pwallet->FindAddressBookEntry(address);
                if (address_book_entry) {
                    addressInfo.push_back(address_book_entry->GetLabel());
                }
            }
            jsonGrouping.push_back(addressInfo);
        }
        jsonGroupings.push_back(jsonGrouping);
    }
    return jsonGroupings;
},
    };
}

RPCHelpMan addmultisigaddress()
{
    return RPCHelpMan{"addmultisigaddress",
                "\nAdd an nrequired-to-sign multisignature address to the wallet. Requires a new wallet backup.\n"
                "Each key is a Litecoin address or hex-encoded public key.\n"
                "This functionality is only intended for use with non-watchonly addresses.\n"
                "See `importaddress` for watchonly p2sh address support.\n"
                "If 'label' is specified, assign address to that label.\n",
                {
                    {"nrequired", RPCArg::Type::NUM, RPCArg::Optional::NO, "The number of required signatures out of the n keys or addresses."},
                    {"keys", RPCArg::Type::ARR, RPCArg::Optional::NO, "The litecoin addresses or hex-encoded public keys",
                        {
                            {"key", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "litecoin address or hex-encoded public key"},
                        },
                        },
                    {"label", RPCArg::Type::STR, RPCArg::Optional::OMITTED_NAMED_ARG, "A label to assign the addresses to."},
                    {"address_type", RPCArg::Type::STR, RPCArg::DefaultHint{"set by -addresstype"}, "The address type to use. Options are \"legacy\", \"p2sh-segwit\", and \"bech32\"."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "address", "The value of the new multisig address"},
                        {RPCResult::Type::STR_HEX, "redeemScript", "The string value of the hex-encoded redemption script"},
                        {RPCResult::Type::STR, "descriptor", "The descriptor for this multisig"},
                        {RPCResult::Type::ARR, "warnings", /*optional=*/true, "Any warnings resulting from the creation of this multisig",
                        {
                            {RPCResult::Type::STR, "", ""},
                        }},
                    }
                },
                RPCExamples{
            "\nAdd a multisig address from 2 addresses\n"
            + HelpExampleCli("addmultisigaddress", "2 \"[\\\"" + EXAMPLE_ADDRESS[0] + "\\\",\\\"" + EXAMPLE_ADDRESS[1] + "\\\"]\"") +
            "\nAs a JSON-RPC call\n"
            + HelpExampleRpc("addmultisigaddress", "2, \"[\\\"" + EXAMPLE_ADDRESS[0] + "\\\",\\\"" + EXAMPLE_ADDRESS[1] + "\\\"]\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LegacyScriptPubKeyMan& spk_man = EnsureLegacyScriptPubKeyMan(*pwallet);

    LOCK2(pwallet->cs_wallet, spk_man.cs_KeyStore);

    std::string label;
    if (!request.params[2].isNull())
        label = LabelFromValue(request.params[2]);

    int required = request.params[0].getInt<int>();

    // Get the public keys
    const UniValue& keys_or_addrs = request.params[1].get_array();
    std::vector<CPubKey> pubkeys;
    for (unsigned int i = 0; i < keys_or_addrs.size(); ++i) {
        if (IsHex(keys_or_addrs[i].get_str()) && (keys_or_addrs[i].get_str().length() == 66 || keys_or_addrs[i].get_str().length() == 130)) {
            pubkeys.push_back(HexToPubKey(keys_or_addrs[i].get_str()));
        } else {
            pubkeys.push_back(AddrToPubKey(spk_man, keys_or_addrs[i].get_str()));
        }
    }

    OutputType output_type = pwallet->m_default_address_type;
    if (!request.params[3].isNull()) {
        std::optional<OutputType> parsed = ParseOutputType(request.params[3].get_str());
        if (!parsed) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Unknown address type '%s'", request.params[3].get_str()));
        } else if (parsed.value() == OutputType::BECH32M) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Bech32m multisig addresses cannot be created with legacy wallets");
        } else if (parsed.value() == OutputType::MWEB) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Cannot create MWEB multisig addresses");
        }
        output_type = parsed.value();
    }

    // Construct using pay-to-script-hash:
    CScript inner;
    CTxDestination dest = AddAndGetMultisigDestination(required, pubkeys, output_type, spk_man, inner);
    pwallet->SetAddressBook(dest, label, "send");

    // Make the descriptor
    std::unique_ptr<Descriptor> descriptor = InferDescriptor(GetScriptForDestination(dest), spk_man);

    UniValue result(UniValue::VOBJ);
    result.pushKV("address", EncodeDestination(dest));
    result.pushKV("redeemScript", HexStr(inner));
    result.pushKV("descriptor", descriptor->ToString());

    UniValue warnings(UniValue::VARR);
    if (descriptor->GetOutputType() != output_type) {
        // Only warns if the user has explicitly chosen an address type we cannot generate
        warnings.push_back("Unable to make chosen address type, please ensure no uncompressed public keys are present.");
    }
    if (!warnings.empty()) result.pushKV("warnings", warnings);

    return result;
},
    };
}

RPCHelpMan keypoolrefill()
{
    return RPCHelpMan{"keypoolrefill",
                "\nFills the keypool."+
        HELP_REQUIRING_PASSPHRASE,
                {
                    {"newsize", RPCArg::Type::NUM, RPCArg::DefaultHint{strprintf("%u, or as set by -keypool", DEFAULT_KEYPOOL_SIZE)}, "The new keypool size"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("keypoolrefill", "")
            + HelpExampleRpc("keypoolrefill", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    if (pwallet->IsLegacy() && pwallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Private keys are disabled for this wallet");
    }

    LOCK(pwallet->cs_wallet);

    // 0 is interpreted by TopUpKeyPool() as the default keypool size given by -keypool
    unsigned int kpSize = 0;
    if (!request.params[0].isNull()) {
        if (request.params[0].getInt<int>() < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected valid size.");
        kpSize = (unsigned int)request.params[0].getInt<int>();
    }

    EnsureWalletIsUnlocked(*pwallet);
    pwallet->TopUpKeyPool(kpSize);

    if (pwallet->GetKeyPoolSize() < kpSize) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error refreshing keypool.");
    }

    return UniValue::VNULL;
},
    };
}

RPCHelpMan newkeypool()
{
    return RPCHelpMan{"newkeypool",
                "\nEntirely clears and refills the keypool.\n"
                "WARNING: On non-HD wallets, this will require a new backup immediately, to include the new keys.\n"
                "When restoring a backup of an HD wallet created before the newkeypool command is run, funds received to\n"
                "new addresses may not appear automatically. They have not been lost, but the wallet may not find them.\n"
                "This can be fixed by running the newkeypool command on the backup and then rescanning, so the wallet\n"
                "re-generates the required keys." +
            HELP_REQUIRING_PASSPHRASE,
                {},
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
            HelpExampleCli("newkeypool", "")
            + HelpExampleRpc("newkeypool", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);

    LegacyScriptPubKeyMan& spk_man = EnsureLegacyScriptPubKeyMan(*pwallet, true);
    spk_man.NewKeyPool();

    return UniValue::VNULL;
},
    };
}


class DescribeWalletAddressVisitor
{
public:
    const SigningProvider * const provider;

    void ProcessSubScript(const CScript& subscript, UniValue& obj) const
    {
        // Always present: script type and redeemscript
        std::vector<std::vector<unsigned char>> solutions_data;
        TxoutType which_type = Solver(subscript, solutions_data);
        obj.pushKV("script", GetTxnOutputType(which_type));
        if (which_type == TxoutType::DRIVECHAIN) obj.pushKV("registration", HexStr(solutions_data.front()));
        obj.pushKV("hex", HexStr(subscript));

        CTxDestination embedded;
        if (ExtractDestination(subscript, embedded)) {
            // Only when the script corresponds to an address.
            UniValue subobj(UniValue::VOBJ);
            UniValue detail = DescribeAddress(embedded);
            subobj.pushKVs(detail);
            UniValue wallet_detail = std::visit(*this, embedded);
            subobj.pushKVs(wallet_detail);
            subobj.pushKV("address", EncodeDestination(embedded));
            subobj.pushKV("scriptPubKey", HexStr(subscript));
            // Always report the pubkey at the top level, so that `getnewaddress()['pubkey']` always works.
            if (subobj.exists("pubkey")) obj.pushKV("pubkey", subobj["pubkey"]);
            obj.pushKV("embedded", std::move(subobj));
        } else if (which_type == TxoutType::MULTISIG) {
            // Also report some information on multisig scripts (which do not have a corresponding address).
            obj.pushKV("sigsrequired", solutions_data[0][0]);
            UniValue pubkeys(UniValue::VARR);
            for (size_t i = 1; i < solutions_data.size() - 1; ++i) {
                CPubKey key(solutions_data[i].begin(), solutions_data[i].end());
                pubkeys.push_back(HexStr(key));
            }
            obj.pushKV("pubkeys", std::move(pubkeys));
        }
    }

    explicit DescribeWalletAddressVisitor(const SigningProvider* _provider) : provider(_provider) {}

    UniValue operator()(const CNoDestination& dest) const { return UniValue(UniValue::VOBJ); }

    UniValue operator()(const PKHash& pkhash) const
    {
        CKeyID keyID{ToKeyID(pkhash)};
        UniValue obj(UniValue::VOBJ);
        CPubKey vchPubKey;
        if (provider && provider->GetPubKey(keyID, vchPubKey)) {
            obj.pushKV("pubkey", HexStr(vchPubKey));
            obj.pushKV("iscompressed", vchPubKey.IsCompressed());
        }
        return obj;
    }

    UniValue operator()(const ScriptHash& scripthash) const
    {
        CScriptID scriptID(scripthash);
        UniValue obj(UniValue::VOBJ);
        CScript subscript;
        if (provider && provider->GetCScript(scriptID, subscript)) {
            ProcessSubScript(subscript, obj);
        }
        return obj;
    }

    UniValue operator()(const WitnessV0KeyHash& id) const
    {
        UniValue obj(UniValue::VOBJ);
        CPubKey pubkey;
        if (provider && provider->GetPubKey(ToKeyID(id), pubkey)) {
            obj.pushKV("pubkey", HexStr(pubkey));
        }
        return obj;
    }

    UniValue operator()(const WitnessV0ScriptHash& id) const
    {
        UniValue obj(UniValue::VOBJ);
        CScript subscript;
        CRIPEMD160 hasher;
        uint160 hash;
        hasher.Write(id.begin(), 32).Finalize(hash.begin());
        if (provider && provider->GetCScript(CScriptID(hash), subscript)) {
            ProcessSubScript(subscript, obj);
        }
        return obj;
    }

    UniValue operator()(const StealthAddress& id) const
    {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("scan_pubkey", id.GetScanPubKey().ToHex());
        obj.pushKV("spend_pubkey", id.GetSpendPubKey().ToHex());
        return obj;
    }

    UniValue operator()(const WitnessV1Taproot& id) const { return UniValue(UniValue::VOBJ); }
    UniValue operator()(const WitnessUnknown& id) const { return UniValue(UniValue::VOBJ); }
};

static UniValue DescribeWalletAddress(const CWallet& wallet, const CTxDestination& dest)
{
    UniValue ret(UniValue::VOBJ);
    UniValue detail = DescribeAddress(dest);
    CScript script = GetScriptForDestination(dest);
    std::unique_ptr<SigningProvider> provider = nullptr;
    provider = wallet.GetSolvingProvider(script);
    ret.pushKVs(detail);
    ret.pushKVs(std::visit(DescribeWalletAddressVisitor(provider.get()), dest));
    return ret;
}

RPCHelpMan getaddressinfo()
{
    return RPCHelpMan{"getaddressinfo",
                "\nReturn information about the given litecoin address.\n"
                "Some of the information will only be present if the address is in the active wallet.\n",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The litecoin address for which to get information."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "address", "The litecoin address validated."},
                        {RPCResult::Type::STR_HEX, "scriptPubKey", /*optional=*/true, "The hex-encoded scriptPubKey generated by the address."},
                        {RPCResult::Type::BOOL, "ismine", "If the address is yours."},
                        {RPCResult::Type::BOOL, "iswatchonly", "If the address is watchonly."},
                        {RPCResult::Type::BOOL, "solvable", "If we know how to spend coins sent to this address, ignoring the possible lack of private keys."},
                        {RPCResult::Type::STR, "desc", /*optional=*/true, "A descriptor for spending coins sent to this address (only when solvable)."},
                        {RPCResult::Type::STR, "parent_desc", /*optional=*/true, "The descriptor used to derive this address if this is a descriptor wallet"},
                        {RPCResult::Type::BOOL, "isscript", "If the key is a script."},
                        {RPCResult::Type::BOOL, "ischange", "If the address was used for change output."},
                        {RPCResult::Type::BOOL, "ismweb", "If the address was an MWEB address."},
                        {RPCResult::Type::BOOL, "iswitness", "If the address is a witness address."},
                        {RPCResult::Type::NUM, "witness_version", /*optional=*/true, "The version number of the witness program."},
                        {RPCResult::Type::STR_HEX, "witness_program", /*optional=*/true, "The hex value of the witness program."},
                        {RPCResult::Type::STR, "script", /*optional=*/true, "The known redeemscript type (one of " + GetAllOutputTypes() + ")"},
                        {RPCResult::Type::STR_HEX, "registration", /*optional=*/true, "LIP005 registration ID in wire order (drivechain scripts only)"},
                        {RPCResult::Type::STR_HEX, "hex", /*optional=*/true, "The redeemscript for the p2sh address."},
                        {RPCResult::Type::ARR, "pubkeys", /*optional=*/true, "Array of pubkeys associated with the known redeemscript (only if script is multisig).",
                        {
                            {RPCResult::Type::STR, "pubkey", ""},
                        }},
                        {RPCResult::Type::NUM, "sigsrequired", /*optional=*/true, "The number of signatures required to spend multisig output (only if script is multisig)."},
                        {RPCResult::Type::STR_HEX, "pubkey", /*optional=*/true, "The hex value of the raw public key for single-key addresses (possibly embedded in P2SH or P2WSH)."},
                        {RPCResult::Type::OBJ, "embedded", /*optional=*/true, "Information about the address embedded in P2SH or P2WSH, if relevant and known.",
                        {
                            {RPCResult::Type::ELISION, "", "Includes all getaddressinfo output fields for the embedded address, excluding metadata (timestamp, hdkeypath, hdseedid)\n"
                            "and relation to the wallet (ismine, iswatchonly)."},
                        }},
                        {RPCResult::Type::BOOL, "iscompressed", /*optional=*/true, "If the pubkey is compressed."},
                        {RPCResult::Type::STR_HEX, "scan_pubkey", /*optional=*/true, "The scan pubkey for the stealth address."},
                        {RPCResult::Type::STR_HEX, "spend_pubkey", /*optional=*/true, "The spend pubkey for the stealth address."},
                        {RPCResult::Type::NUM_TIME, "timestamp", /*optional=*/true, "The creation time of the key, if available, expressed in " + UNIX_EPOCH_TIME + "."},
                        {RPCResult::Type::STR, "hdkeypath", /*optional=*/true, "The HD keypath, if the key is HD and available."},
                        {RPCResult::Type::STR_HEX, "hdseedid", /*optional=*/true, "The Hash160 of the HD seed."},
                        {RPCResult::Type::STR_HEX, "hdmasterfingerprint", /*optional=*/true, "The fingerprint of the master key."},
                        {RPCResult::Type::ARR, "labels", "Array of labels associated with the address. Currently limited to one label but returned\n"
                            "as an array to keep the API stable if multiple labels are enabled in the future.",
                        {
                            {RPCResult::Type::STR, "label name", "Label name (defaults to \"\")."},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("getaddressinfo", "\"" + EXAMPLE_ADDRESS[0] + "\"") +
                    HelpExampleRpc("getaddressinfo", "\"" + EXAMPLE_ADDRESS[0] + "\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);

    std::string error_msg;
    CTxDestination dest = DecodeDestination(request.params[0].get_str(), error_msg);

    // Make sure the destination is valid
    if (!IsValidDestination(dest)) {
        // Set generic error message in case 'DecodeDestination' didn't set it
        if (error_msg.empty()) error_msg = "Invalid address";

        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, error_msg);
    }

    UniValue ret(UniValue::VOBJ);

    std::string currentAddress = EncodeDestination(dest);
    ret.pushKV("address", currentAddress);

    GenericAddress address(dest);
    if (!address.IsMWEB()) {
        CScript scriptPubKey = GetScriptForDestination(dest);
        ret.pushKV("scriptPubKey", HexStr(scriptPubKey));
    }

    std::unique_ptr<SigningProvider> provider = pwallet->GetSolvingProvider(address);

    isminetype mine = pwallet->IsMine(dest);
    ret.pushKV("ismine", bool(mine & ISMINE_SPENDABLE));

    if (provider) {
        auto inferred = InferDescriptor(address, *provider);
        bool solvable = inferred->IsSolvable();
        ret.pushKV("solvable", solvable);
        if (solvable) {
            ret.pushKV("desc", inferred->ToString());
        }
    } else {
        ret.pushKV("solvable", false);
    }

    const auto& spk_mans = pwallet->GetScriptPubKeyMans(address);
    // In most cases there is only one matching ScriptPubKey manager and we can't resolve ambiguity in a better way
    ScriptPubKeyMan* spk_man{nullptr};
    if (spk_mans.size()) spk_man = *spk_mans.begin();

    DescriptorScriptPubKeyMan* desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
    if (desc_spk_man) {
        std::string desc_str;
        if (desc_spk_man->GetDescriptorString(desc_str, /*priv=*/false)) {
            ret.pushKV("parent_desc", desc_str);
        }
    }

    ret.pushKV("iswatchonly", bool(mine & ISMINE_WATCH_ONLY));

    UniValue detail = DescribeWalletAddress(*pwallet, dest);
    ret.pushKVs(detail);

    ret.pushKV("ischange", AddressIsChange(*pwallet, address));

    if (spk_man) {
        if (const std::unique_ptr<CKeyMetadata> meta = spk_man->GetMetadata(dest)) {
            ret.pushKV("timestamp", meta->nCreateTime);
            if (meta->has_key_origin) {
                ret.pushKV("hdkeypath", WriteHDKeypath(meta->key_origin.hdkeypath));
                ret.pushKV("hdseedid", meta->hd_seed_id.GetHex());
                ret.pushKV("hdmasterfingerprint", HexStr(meta->key_origin.fingerprint));
            }
        }
    }

    // Return a `labels` array containing the label associated with the address,
    // equivalent to the `label` field above. Currently only one label can be
    // associated with an address, but we return an array so the API remains
    // stable if we allow multiple labels to be associated with an address in
    // the future.
    UniValue labels(UniValue::VARR);
    const auto* address_book_entry = pwallet->FindAddressBookEntry(dest);
    if (address_book_entry) {
        labels.push_back(address_book_entry->GetLabel());
    }
    ret.pushKV("labels", std::move(labels));

    return ret;
},
    };
}

RPCHelpMan getaddressesbylabel()
{
    return RPCHelpMan{"getaddressesbylabel",
                "\nReturns the list of addresses assigned the specified label.\n",
                {
                    {"label", RPCArg::Type::STR, RPCArg::Optional::NO, "The label."},
                },
                RPCResult{
                    RPCResult::Type::OBJ_DYN, "", "json object with addresses as keys",
                    {
                        {RPCResult::Type::OBJ, "address", "json object with information about address",
                        {
                            {RPCResult::Type::STR, "purpose", "Purpose of address (\"send\" for sending address, \"receive\" for receiving address)"},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("getaddressesbylabel", "\"tabby\"")
            + HelpExampleRpc("getaddressesbylabel", "\"tabby\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);

    std::string label = LabelFromValue(request.params[0]);

    // Find all addresses that have the given label
    UniValue ret(UniValue::VOBJ);
    std::set<std::string> addresses;
    pwallet->ForEachAddrBookEntry([&](const CTxDestination& _dest, const std::string& _label, const std::string& _purpose, bool _is_change) {
        if (_is_change) return;
        if (_label == label) {
            std::string address = EncodeDestination(_dest);
            // CWallet::m_address_book is not expected to contain duplicate
            // address strings, but build a separate set as a precaution just in
            // case it does.
            bool unique = addresses.emplace(address).second;
            CHECK_NONFATAL(unique);
            // UniValue::pushKV checks if the key exists in O(N)
            // and since duplicate addresses are unexpected (checked with
            // std::set in O(log(N))), UniValue::__pushKV is used instead,
            // which currently is O(1).
            UniValue value(UniValue::VOBJ);
            value.pushKV("purpose", _purpose);
            ret.__pushKV(address, value);
        }
    });

    if (ret.empty()) {
        throw JSONRPCError(RPC_WALLET_INVALID_LABEL_NAME, std::string("No addresses with label " + label));
    }

    return ret;
},
    };
}

RPCHelpMan listlabels()
{
    return RPCHelpMan{"listlabels",
                "\nReturns the list of all labels, or labels that are assigned to addresses with a specific purpose.\n",
                {
                    {"purpose", RPCArg::Type::STR, RPCArg::Optional::OMITTED_NAMED_ARG, "Address purpose to list labels for ('send','receive'). An empty string is the same as not providing this argument."},
                },
                RPCResult{
                    RPCResult::Type::ARR, "", "",
                    {
                        {RPCResult::Type::STR, "label", "Label name"},
                    }
                },
                RPCExamples{
            "\nList all labels\n"
            + HelpExampleCli("listlabels", "") +
            "\nList labels that have receiving addresses\n"
            + HelpExampleCli("listlabels", "receive") +
            "\nList labels that have sending addresses\n"
            + HelpExampleCli("listlabels", "send") +
            "\nAs a JSON-RPC call\n"
            + HelpExampleRpc("listlabels", "receive")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);

    std::string purpose;
    if (!request.params[0].isNull()) {
        purpose = request.params[0].get_str();
    }

    // Add to a set to sort by label name, then insert into Univalue array
    std::set<std::string> label_set = pwallet->ListAddrBookLabels(purpose);

    UniValue ret(UniValue::VARR);
    for (const std::string& name : label_set) {
        ret.push_back(name);
    }

    return ret;
},
    };
}


#ifdef ENABLE_EXTERNAL_SIGNER
RPCHelpMan walletdisplayaddress()
{
    return RPCHelpMan{
        "walletdisplayaddress",
        "Display address on an external signer for verification.",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "litecoin address to display"},
        },
        RPCResult{
            RPCResult::Type::OBJ,"","",
            {
                {RPCResult::Type::STR, "address", "The address as confirmed by the signer"},
            }
        },
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            CWallet* const pwallet = wallet.get();

            LOCK(pwallet->cs_wallet);

            CTxDestination dest = DecodeDestination(request.params[0].get_str());

            // Make sure the destination is valid
            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
            }

            if (!pwallet->DisplayAddress(dest)) {
                throw JSONRPCError(RPC_MISC_ERROR, "Failed to display address");
            }

            UniValue result(UniValue::VOBJ);
            result.pushKV("address", request.params[0].get_str());
            return result;
        }
    };
}
#endif // ENABLE_EXTERNAL_SIGNER
} // namespace wallet
