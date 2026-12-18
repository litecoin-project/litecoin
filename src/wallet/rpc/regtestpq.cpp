// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <hash.h>
#include <key_io.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <util/rbf.h>
#include <wallet/coincontrol.h>
#include <wallet/db.h>
#include <wallet/fees.h>
#include <wallet/regtestpq.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

#include <univalue.h>

namespace wallet {
namespace {
void RequireRegtestPQ()
{
    if (!Params().GetConsensus().regtest_pq) throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Requires -regtestpq on regtest");
}

pq::Key ParsePQMigrationKey(const UniValue& value)
{
    RequireRegtestPQ();
    const auto& hex = value.get_str();
    if (hex.size() > 2 * (1 + 1312 + 32) || !IsHex(hex)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a hex-encoded hybrid key");
    }
    try {
        return pq::ParseKey(ParseHex(hex));
    } catch (const std::invalid_argument& e) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, e.what());
    }
}

/** Quote the exact same sweep for external and native signers. */
UniValue PrepareMigration(CWallet& wallet, const std::map<CScript, pq::Key>& keys, const pq::Key& dest,
                          int rate, int version, PartiallySignedTransaction& psbt) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (wallet.IsScanning()) throw JSONRPCError(RPC_WALLET_ERROR, "Wait for the wallet rescan to finish");
    const CFeeRate fee_rate{CAmount{rate} * 1000};
    if (rate <= 0 || fee_rate < GetRequiredFeeRate(wallet)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee rate below wallet or relay minimum");
    }
    if (!wallet.IsMine(GenericAddress(dest.script))) throw JSONRPCError(RPC_WALLET_ERROR, "Destination is not watched");
    for (const auto& entry : keys) {
        if (!wallet.IsMine(GenericAddress(entry.first))) throw JSONRPCError(RPC_WALLET_ERROR, "Source is not watched");
    }

    // Stable outpoint order makes repeated previews comparable after a restore.
    CCoinControl control;
    control.m_min_depth = 1;
    std::map<COutPoint, CTxOut> coins;
    for (auto output : AvailableCoinsListUnspent(wallet, &control).All()) {
        if (output.IsMWEB() || !output.IsSafe()) continue;
        const auto& coin = output.GetLTC();
        if (keys.count(coin.txout.scriptPubKey)) coins.emplace(coin.outpoint, coin.txout);
        if (coins.size() > 128) throw JSONRPCError(RPC_WALLET_ERROR, "Too many inputs for one migration");
    }
    if (coins.empty()) throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "No confirmed unlocked outputs for these keys");

    // Price the full fixed-size witnesses, then remove them from the unsigned transaction.
    CMutableTransaction tx;
    tx.vout.emplace_back(0, dest.script);
    CAmount total{0};
    int64_t sigops{0};
    for (const auto& [outpoint, prevout] : coins) {
        const auto& format = keys.at(prevout.scriptPubKey).format;
        total += prevout.nValue;
        auto& witness = tx.vin.emplace_back(outpoint, CScript(), MAX_BIP125_RBF_SEQUENCE).scriptWitness;
        auto& stack = witness.stack;
        stack.emplace_back(format.sig_size);
        stack.emplace_back(1 + format.key_size).front() = format.id | regtest_pq::HYBRID;
        stack.emplace_back(64);
        stack.emplace_back(32);
        sigops += regtest_pq::SigOpCost(witness);
    }
    const auto weight = GetTransactionWeight(CTransaction{tx});
    if (weight > MAX_STANDARD_TX_WEIGHT) throw JSONRPCError(RPC_WALLET_ERROR, "Migration exceeds standard transaction weight");
    const auto vsize = GetVirtualTransactionSize(weight, sigops, nBytesPerSigOp);
    if (vsize > wallet.m_default_max_tx_fee / rate) throw JSONRPCError(RPC_WALLET_ERROR, "Migration exceeds maximum wallet fee");
    const CAmount fee = vsize * rate;
    tx.vout[0].nValue = total - fee;
    if (total <= fee || IsDust(tx.vout[0], wallet.chain().relayDustFee())) {
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Migration leaves no non-dust output");
    }
    for (auto& input : tx.vin) input.scriptWitness.SetNull();
    psbt = PartiallySignedTransaction(tx, version);
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        auto& input = psbt.inputs[i];
        input.witness_utxo = coins.at(tx.vin[i].prevout);
        const auto& key = keys.at(input.witness_utxo.scriptPubKey);
        input.unknown[{0x21, key.format.id}] = key.pk;
        const uint256 digest{Hash(key.pk)};
        input.unknown[{0x23}] = {digest.begin(), digest.end()};
        input.m_proprietary.insert(PSBTProprietary{1, {'l', 't', 'c', '-', 'p', 'q'},
            {PSBT_IN_PROPRIETARY, 6, 'l', 't', 'c', '-', 'p', 'q', 1}, key.xonly});
    }
    CTxDestination address;
    CHECK_NONFATAL(ExtractDestination(dest.script, address));
    UniValue result(UniValue::VOBJ);
    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << psbt;
    result.pushKV("psbt", EncodeBase64(stream.str()));
    result.pushKV("inputs", tx.vin.size());
    result.pushKV("vsize", vsize);
    result.pushKV("fee", ValueFromAmount(fee));
    result.pushKV("amount", ValueFromAmount(tx.vout[0].nValue));
    result.pushKV("address", EncodeDestination(address));
    return result;
}
} // namespace

RPCHelpMan getregtestpqinfo()
{
    return RPCHelpMan{"getregtestpqinfo",
        "Derive a regtest v4 hybrid address and watch descriptor. Verify both keys with the signer before funding.\n",
        {{"key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "81 or 82, the post-quantum public key and the x-only Schnorr public key"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR, "address", "Regtest address"},
            {RPCResult::Type::STR, "descriptor", "Checksummed raw descriptor for importdescriptors"},
        }},
        RPCExamples{HelpExampleCli("getregtestpqinfo", "\"hybridkey\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const auto key = ParsePQMigrationKey(request.params[0]);
            const std::string desc = "raw(" + HexStr(key.script) + ")";
            CTxDestination dest;
            CHECK_NONFATAL(ExtractDestination(key.script, dest));
            UniValue result(UniValue::VOBJ);
            result.pushKV("address", EncodeDestination(dest));
            result.pushKV("descriptor", desc + "#" + GetDescriptorChecksum(desc));
            return result;
        },
    };
}

RPCHelpMan walletcreatepqmigrationpsbt()
{
    return RPCHelpMan{"walletcreatepqmigrationpsbt",
        "Prepare an unsigned v4 regtest sweep from confirmed, unlocked outputs in a watch-only descriptor wallet.\n"
        "Combining payments links their histories. Check the destination and fee with the external signer.\n",
        {
            {"sources", RPCArg::Type::ARR, RPCArg::Optional::NO, "Watched hybrid keys to sweep", {
                {"key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Public key bundle accepted by getregtestpqinfo"},
            }},
            {"destination", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "A different watched hybrid key"},
            {"fee_rate", RPCArg::Type::NUM, RPCArg::Optional::NO, "Whole litoshis per virtual byte"},
            {"psbt_version", RPCArg::Type::NUM, RPCArg::Default{2}, "0 or 2"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR, "psbt", "Unsigned base64 PSBT"},
            {RPCResult::Type::NUM, "inputs", "Number of outputs selected"},
            {RPCResult::Type::NUM, "vsize", "Estimated policy size after signing"},
            {RPCResult::Type::STR_AMOUNT, "fee", "Fee in LTC"},
            {RPCResult::Type::STR_AMOUNT, "amount", "Destination amount in LTC"},
            {RPCResult::Type::STR, "address", "Destination address"},
        }},
        RPCExamples{HelpExampleCli("walletcreatepqmigrationpsbt", "'[\"sourcekey\"]' \"destinationkey\" 10")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const auto dest = ParsePQMigrationKey(request.params[1]);
            const auto& sources = request.params[0].get_array();
            const auto rate = request.params[2].getInt<int>();
            const auto version = request.params[3].isNull() ? 2 : request.params[3].getInt<int>();
            if (version != 0 && version != 2) throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected PSBT version 0 or 2");
            if (sources.empty() || sources.size() > 128) throw JSONRPCError(RPC_INVALID_PARAMETER, "Supply 1 to 128 source keys");
            std::map<CScript, pq::Key> keys;
            for (const auto& source : sources.getValues()) {
                const auto key = ParsePQMigrationKey(source);
                if (key.script == dest.script || !keys.emplace(key.script, key).second) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Source and destination keys must be distinct");
                }
            }

            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            if (!wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) || !wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Use a watch-only descriptor wallet");
            }
            wallet->BlockUntilSyncedToCurrentChain();
            LOCK(wallet->cs_wallet);
            PartiallySignedTransaction psbt;
            return PrepareMigration(*wallet, keys, dest, rate, version, psbt);
        },
    };
}

namespace {
std::shared_ptr<CWallet> CustodyWallet(const JSONRPCRequest& request)
{
    RequireRegtestPQ();
    auto wallet = GetWalletForJSONRPCRequest(request);
    if (!wallet) return {};
    wallet->BlockUntilSyncedToCurrentChain();
    LOCK(wallet->cs_wallet);
    if (!wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) || wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) ||
        wallet->GetDatabase().Format() != "sqlite" || !wallet->HasEncryptionKeys()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Use an encrypted SQLite descriptor wallet with private keys enabled");
    }
    return wallet;
}

std::string HybridAddress(const pq::Key& key)
{
    CTxDestination address;
    CHECK_NONFATAL(ExtractDestination(key.script, address));
    return EncodeDestination(address);
}
} // namespace

RPCHelpMan getnewregtestpqaddress()
{
    return RPCHelpMan{"getnewregtestpqaddress",
        "Derive a hybrid receive key pair. Keep an encrypted wallet backup for recovery.\n",
        {{"suite", RPCArg::Type::STR, RPCArg::Optional::NO, "mldsa44 or falcon512, both with Schnorr"}},
        RPCResult{RPCResult::Type::STR, "", "New regtest address"},
        RPCExamples{HelpExampleCli("getnewregtestpqaddress", "mldsa44")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const auto wallet = CustodyWallet(request);
            if (!wallet) return UniValue::VNULL;
            const auto& suite = request.params[0].get_str();
            if (suite != "mldsa44" && suite != "falcon512") throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected mldsa44 or falcon512");
            LOCK(wallet->cs_wallet);
            EnsureWalletIsUnlocked(*wallet);
            if (wallet->IsScanning()) throw JSONRPCError(RPC_WALLET_ERROR, "Wait for the wallet rescan to finish");
            return HybridAddress(pq::Generate(*wallet, suite == "mldsa44" ? regtest_pq::ML_DSA_44 : regtest_pq::FALCON_512));
        },
    };
}

RPCHelpMan recoverregtestpq()
{
    return RPCHelpMan{"recoverregtestpq",
        "Rebuild the first N derived addresses of each suite and rescan from genesis.\n"
        "Reserves all searched addresses, including unused ones. Older random keys need their original backup.\n",
        {{"count", RPCArg::Type::NUM, RPCArg::Default{20}, "Addresses per suite (1 to 256)"}},
        RPCResult{RPCResult::Type::NUM, "", "Number of addresses checked, including unused ones"},
        RPCExamples{HelpExampleCli("recoverregtestpq", "20")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const auto wallet = CustodyWallet(request);
            if (!wallet) return UniValue::VNULL;
            const int count = request.params[0].isNull() ? 20 : request.params[0].getInt<int>();
            if (count < 1 || count > static_cast<int>(pq::MAX_ADDRESSES)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected 1 to 256 addresses per suite");
            }
            WalletRescanReserver reserver(*wallet);
            if (!reserver.reserve()) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet already rescanning");
            uint256 genesis;
            {
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                const auto& tip = wallet->GetLastBlockHash();
                if (!wallet->chain().hasBlocks(tip, 0, std::nullopt) ||
                    !wallet->chain().findAncestorByHeight(tip, 0, interfaces::FoundBlock().hash(genesis))) {
                    throw JSONRPCError(RPC_WALLET_ERROR, "Recovery requires full regtest history");
                }
                pq::Recover(*wallet, count);
            }
            const auto scan = wallet->ScanForWalletTransactions(genesis, 0, {}, reserver, /*fUpdate=*/true, /*save_progress=*/false);
            if (scan.status != CWallet::ScanResult::SUCCESS) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Addresses registered but rescan incomplete. Repeat recovery");
            }
            return 2 * count;
        },
    };
}

RPCHelpMan listregtestpqaddresses()
{
    return RPCHelpMan{"listregtestpqaddresses",
        "List native regtest hybrid addresses and confirmed unlocked balances.\n", {},
        RPCResult{RPCResult::Type::ARR, "", "", {
            {RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR, "address", "Regtest address"},
                {RPCResult::Type::STR, "suite", "Hybrid suite"},
                {RPCResult::Type::STR_AMOUNT, "amount", "Available LTC"},
            }},
        }},
        RPCExamples{HelpExampleCli("listregtestpqaddresses", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const auto wallet = CustodyWallet(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            CCoinControl control;
            control.m_min_depth = 1;
            std::map<CScript, CAmount> balances;
            for (auto output : AvailableCoinsListUnspent(*wallet, &control).All()) {
                if (!output.IsMWEB() && output.IsSafe()) {
                    const auto& coin = output.GetLTC();
                    balances[coin.txout.scriptPubKey] += coin.txout.nValue;
                }
            }
            UniValue result(UniValue::VARR);
            for (const auto& key : pq::List(*wallet)) {
                UniValue item(UniValue::VOBJ);
                item.pushKV("address", HybridAddress(key));
                item.pushKV("suite", key.format.id == regtest_pq::ML_DSA_44 ? "mldsa44" : "falcon512");
                item.pushKV("amount", ValueFromAmount(balances[key.script]));
                result.push_back(item);
            }
            return result;
        },
    };
}

RPCHelpMan migrateregtestpq()
{
    return RPCHelpMan{"migrateregtestpq",
        "Preview a same-wallet regtest sweep. Repeat with the approved PSBT to sign without broadcasting.\n"
        "Combining payments links their histories. Back up the destination before signing.\n",
        {
            {"source", RPCArg::Type::STR, RPCArg::Optional::NO, "Native hybrid address to sweep"},
            {"destination", RPCArg::Type::STR, RPCArg::Optional::NO, "Another native hybrid address"},
            {"fee_rate", RPCArg::Type::NUM, RPCArg::Optional::NO, "Whole litoshis per virtual byte"},
            {"approved_psbt", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Exact base64 PSBT returned by preview"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR, "psbt", "Unsigned base64 PSBT"},
            {RPCResult::Type::NUM, "inputs", "Number of outputs selected"},
            {RPCResult::Type::NUM, "vsize", "Policy size after signing"},
            {RPCResult::Type::STR_AMOUNT, "fee", "Fee in LTC"},
            {RPCResult::Type::STR_AMOUNT, "amount", "Destination amount in LTC"},
            {RPCResult::Type::STR, "address", "Destination address"},
            {RPCResult::Type::STR_HEX, "hex", true, "Signed transaction if approved"},
        }},
        RPCExamples{HelpExampleCli("migrateregtestpq", "\"source\" \"destination\" 10")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const auto wallet = CustodyWallet(request);
            if (!wallet) return UniValue::VNULL;
            LOCK(wallet->cs_wallet);
            const auto& from = request.params[0].get_str();
            const auto& to = request.params[1].get_str();
            std::map<std::string, pq::Key> keys;
            for (const auto& key : pq::List(*wallet)) keys.emplace(HybridAddress(key), key);
            if (from == to || !keys.count(from) || !keys.count(to)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Choose two distinct native addresses in this wallet");
            }
            const auto& source = keys.at(from);
            const auto& dest = keys.at(to);
            PartiallySignedTransaction psbt;
            auto result = PrepareMigration(*wallet, {{source.script, source}}, dest, request.params[2].getInt<int>(), 2, psbt);
            if (request.params[3].isNull()) return result;
            if (request.params[3].get_str() != result["psbt"].get_str()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Migration changed. Review a new preview");
            }
            EnsureWalletIsUnlocked(*wallet);
            pq::CheckDestination(*wallet, dest);
            const auto tx = psbt.GetUnsignedTx();
            const auto txdata = PrecomputePSBTData(psbt);
            for (unsigned int i = 0; i < psbt.inputs.size(); ++i) {
                auto& input = psbt.inputs[i];
                MutableTransactionSignatureChecker checker{&tx, i, input.witness_utxo.nValue, txdata, MissingDataBehavior::FAIL};
                uint256 sighash;
                if (!checker.GetRegtestSignatureHash(sighash)) throw JSONRPCError(RPC_WALLET_ERROR, "Cannot compute regtest sighash");
                input.final_script_witness = pq::Sign(*wallet, source, sighash);
            }
            auto finalized = FinalizePSBT(psbt);
            if (!finalized.has_value()) throw JSONRPCError(RPC_WALLET_ERROR, "Cannot finalize regtest migration");
            result.pushKV("hex", EncodeHexTx(CTransaction{finalized.value()}));
            return result;
        },
    };
}
} // namespace wallet
