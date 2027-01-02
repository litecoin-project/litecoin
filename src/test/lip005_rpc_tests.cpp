// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <coins.h>
#include <consensus/lip005_tx.h>
#include <consensus/merkle.h>
#include <core_io.h>
#include <dbwrapper.h>
#include <lip005_view.h>
#include <node/miner.h>
#include <pow.h>
#include <rpc/client.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <sync.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <txmempool.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

// Supply synthetic confirmed state in an isolated in-memory test chain. The
// RPCs still read the active tip, check the actual UTXOs and use CLI conversion.
struct LIP005RPCSetup : TestChain100Setup {
    const CScript p2wpkh{CScript{} << OP_0 << std::vector<unsigned char>(20, 1)};
    const CScript p2wsh{CScript{} << OP_0 << std::vector<unsigned char>(32, 2)};
    const COutPoint treasury{uint256{10}, 0};
    const uint256 recipient{11};
    uint256 id;
    std::string tip;
    lip005::RegistrationState reg;

    LIP005RPCSetup() : TestChain100Setup{CBaseChainParams::REGTEST, {"-lip005height=1", "-rpcdoccheck=1"}}
    {
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        LOCK(cs_main);
        const auto& chain = m_node.chainman->ActiveChain();
        tip = chain.Tip()->GetBlockHash().GetHex();
        reg.proposal = {7, "Example", uint256{1}, uint256{2}, 1, true};
        reg.origin = {chain[1]->GetBlockHash(), 1, 1};
        reg.status = lip005::Status::ACTIVE;
        reg.activation = chain[2]->GetBlockHash();
        reg.activation_height = 2;
        id = lip005::RegistrationId(m_node.chainman->GetConsensus().hashGenesisBlock, 7, reg.origin.block, 1);
    }

    void Install()
    {
        LOCK(cs_main);
        auto& manager = *m_node.chainman;
        auto& coins = manager.ActiveChainstate().CoinsTip();
        const auto* block = manager.ActiveTip();
        lip005::State state;
        state.registrations.emplace(id, reg);
        coins.SetLIP005State(std::move(state), manager.GetConsensus(), block->nHeight,
                             block->GetBlockHash(), block->pprev->GetBlockHash());
        if (reg.escrow) {
            coins.AddCoin(treasury, Coin{CTxOut{reg.escrow, lip005::TreasuryScript(id)}, 3, false}, /*possible_overwrite=*/true);
        }
    }

    UniValue Call(const std::string& method, const std::vector<std::string>& args)
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = RPCConvertValues(method, args);
        return tableRPC.execute(request);
    }

    UniValue Deposit(const std::vector<COutPoint>& funding, CAmount amount, CAmount fee, const CScript& change = {})
    {
        UniValue inputs{UniValue::VARR};
        for (const auto& input : funding) {
            UniValue object{UniValue::VOBJ};
            object.pushKV("txid", input.hash.GetHex());
            object.pushKV("vout", input.n);
            inputs.push_back(object);
        }
        std::vector<std::string> args{HexStr(id), tip, HexStr(recipient), std::to_string(amount), inputs.write(), std::to_string(fee)};
        if (!change.empty()) args.push_back(HexStr(change));
        return Call("createlip005deposit", args);
    }
};

bool Recovering(const UniValue& error) { return error["code"].getInt<int>() == RPC_IN_WARMUP; }
bool DatabaseError(const UniValue& error) { return error["code"].getInt<int>() == RPC_DATABASE_ERROR; }
bool FundingError(const UniValue& error) { return error["code"].getInt<int>() == RPC_VERIFY_ERROR; }
bool ParameterError(const UniValue& error) { return error["code"].getInt<int>() == RPC_INVALID_PARAMETER; }

} // namespace

BOOST_FIXTURE_TEST_SUITE(lip005_rpc_tests, LIP005RPCSetup)

BOOST_AUTO_TEST_CASE(nullable_cli_hex)
{
    const std::string digits(64, '1');
    const std::string script{"0014" + std::string(40, '2')};
    for (const std::string& value : {std::string{"null"}, digits}) {
        const auto pos = RPCConvertValues("listlip007requests", {"{}", "{}", value, "64"});
        const auto named = RPCConvertNamedValues("listlip007requests", {"after=" + value});
        BOOST_CHECK_EQUAL(pos[3].getInt<int>(), 64);
        BOOST_CHECK_EQUAL(pos[2].write(), named["after"].write());
        if (value == "null") {
            BOOST_CHECK(pos[2].isNull());
        } else {
            BOOST_CHECK_EQUAL(pos[2].get_str(), digits);
        }
    }
    BOOST_CHECK(RPCConvertValues("createlip005deposit", {"id", "tip", "owner", "1", "[]", "0", "null"})[6].isNull());
    BOOST_CHECK(RPCConvertNamedValues("createlip005deposit", {"change=null"})["change"].isNull());
    BOOST_CHECK_EQUAL(RPCConvertNamedValues("createlip005deposit", {"change=" + script})["change"].get_str(), script);
    BOOST_CHECK_EQUAL(RPCConvertValues("getlip005registration", {"null", "tip"})[0].get_str(), "null");
}

BOOST_AUTO_TEST_CASE(history_and_wallet_cli_arguments)
{
    const auto args = RPCConvertValues("walletcreatefundedlip005psbt",
                                       {"{}", tip, "00", HexStr(recipient), "1000", "10", "true"});
    BOOST_CHECK(args[0].isObject());
    BOOST_CHECK_EQUAL(args[4].getInt<int>(), 1000);
    BOOST_CHECK_EQUAL(args[5].getInt<int>(), 10);
    BOOST_CHECK(args[6].get_bool());
    const auto history = RPCConvertNamedValues("listlip005deposits", {"count=3", "skip=1"});
    BOOST_CHECK_EQUAL(history["count"].getInt<int>(), 3);
    BOOST_CHECK_EQUAL(history["skip"].getInt<int>(), 1);
    const auto info = Call("getlip005info", {});
    BOOST_CHECK_EQUAL(info["activationheight"].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(info["parameters"]["approvalscore"].getInt<int>(), lip005::APPROVAL_SCORE);
    const auto page = Call("getlip005events", {HexStr(id), tip, "10", "0"});
    BOOST_CHECK_EQUAL(page["cursor"].get_str(), tip);
    BOOST_CHECK(page["blocks"].empty());
    BOOST_CHECK(!page["more"].get_bool());
}

BOOST_AUTO_TEST_CASE(history_records_approval_rival_failure_and_expiry)
{
    // Start two votes short so the RPC exercises actual validation and disk
    // replay of the deciding block without mining an entire voting window.
    reg.escrow = 5000;
    reg.outpoint = treasury;
    for (uint32_t height : {10U, 11U}) {
        const lip005::Terms terms{uint256{5}, height, 9, p2wpkh, 4900, 100};
        const lip005::Bundle payload{id, {{lip005::RequestId(id, terms), terms}}, 4900, 100};
        const lip005::Origin origin{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain()[height]->GetBlockHash()), 1, height};
        reg.pending.push_back({lip005::BundleId(id, origin.block, origin.index), origin,
                               std::make_shared<const lip005::Bundle>(payload), lip005::APPROVAL_SCORE - 2, 0});
    }
    Install();
    auto& manager = *m_node.chainman;
    node::LIP005Job job;
    job.tip = uint256S(tip);
    job.scripts.push_back(lip005::EncodeScript(lip005::Vote{id, lip005::Choice::SUPPORT, reg.pending.front().id}));
    for (int i = 0; i < 2; ++i) {
        node::BlockAssembler assembler{manager.ActiveChainstate(), m_node.mempool.get()};
        auto block = std::make_shared<CBlock>(assembler.CreateNewBlock(p2wpkh, &job)->block);
        block->hashMerkleRoot = BlockMerkleRoot(*block);
        while (!CheckProofOfWork(block->GetPoWHash(), block->nBits, manager.GetConsensus())) ++block->nNonce;
        BOOST_REQUIRE(manager.ProcessNewBlock(block, true, true, nullptr));
        job.tip = block->GetHash();
    }
    const auto page = Call("getlip005events", {HexStr(id), tip});
    BOOST_CHECK_EQUAL(page["cursor"].get_str(), job.tip.GetHex());
    const auto& scores = page["blocks"][0]["events"];
    BOOST_REQUIRE_EQUAL(scores.size(), 2U);
    BOOST_CHECK_EQUAL(scores[0]["type"].get_str(), "score");
    BOOST_CHECK_EQUAL(scores[0]["score"].getInt<int>(), lip005::APPROVAL_SCORE - 1);
    BOOST_CHECK_EQUAL(scores[1]["score"].getInt<int>(), lip005::APPROVAL_SCORE - 3);
    const auto& events = page["blocks"][1]["events"];
    BOOST_REQUIRE_EQUAL(events.size(), 2U);
    BOOST_CHECK_EQUAL(events[0]["type"].get_str(), "approved");
    BOOST_CHECK_EQUAL(events[0]["bundle"].get_str(), HexStr(reg.pending.front().id));
    BOOST_CHECK_EQUAL(events[1]["type"].get_str(), "failed");
    BOOST_CHECK_EQUAL(events[1]["bundle"].get_str(), HexStr(reg.pending.back().id));

    MineToHeight(m_node, p2wpkh, 102 + lip005::PAYOUT_WINDOW);
    const auto previous = WITH_LOCK(cs_main, return manager.ActiveTip()->pprev->GetBlockHash());
    const auto expired = Call("getlip005events", {HexStr(id), previous.GetHex()});
    BOOST_REQUIRE_EQUAL(expired["blocks"][0]["events"].size(), 1U);
    BOOST_CHECK_EQUAL(expired["blocks"][0]["events"][0]["type"].get_str(), "expired");
    BOOST_CHECK_EQUAL(expired["blocks"][0]["vaultbalance"].getInt<int>(), 5000);
}

BOOST_AUTO_TEST_CASE(history_closure_and_immediate_slot_reuse)
{
    // At the end of the first empty retiring block the old ID is released.
    // Reopen with the very same script to ensure only the origin separates them.
    reg.status = lip005::Status::RETIRING;
    Install();
    auto& manager = *m_node.chainman;
    MineBlock(m_node, p2wpkh);
    const auto closure = WITH_LOCK(cs_main, return manager.ActiveTip()->GetBlockHash());
    lip005::UndoRecord undo;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(manager.ActiveChainstate().CoinsTip().GetLIP005Undo(closure, undo));
    }
    BOOST_REQUIRE(undo.checksum == undo.Checksum(closure));
    BOOST_REQUIRE(undo.undo.removed.count(id));
    BOOST_CHECK(undo.undo.removed.at(id).status == lip005::Status::RETIRING);
    BOOST_CHECK(undo.undo.removed.at(id).activation == reg.activation);
    BOOST_CHECK(Call("getlip005info", {})["slots"][reg.proposal.slot].isNull());

    node::LIP005Job job;
    job.tip = closure;
    job.scripts.push_back(lip005::EncodeScript(reg.proposal));
    node::BlockAssembler assembler{manager.ActiveChainstate(), m_node.mempool.get()};
    auto block = std::make_shared<CBlock>(assembler.CreateNewBlock(p2wpkh, &job)->block);
    block->hashMerkleRoot = BlockMerkleRoot(*block);
    while (!CheckProofOfWork(block->GetPoWHash(), block->nBits, manager.GetConsensus())) ++block->nNonce;
    BOOST_REQUIRE(manager.ProcessNewBlock(block, true, true, nullptr));
    const auto successor = Call("getlip005info", {})["slots"][reg.proposal.slot].get_str();
    BOOST_REQUIRE_NE(successor, HexStr(id));
    const auto old_page = Call("getlip005events", {HexStr(id), tip});
    BOOST_REQUIRE_EQUAL(old_page["blocks"].size(), 2U);
    BOOST_CHECK_EQUAL(old_page["blocks"][0]["blockhash"].get_str(), closure.GetHex());
    BOOST_CHECK_EQUAL(old_page["cursor"].get_str(), block->GetHash().GetHex());
    for (const auto& row : old_page["blocks"].getValues()) {
        BOOST_CHECK_EQUAL(row["phase"].get_str(), "absent");
        BOOST_CHECK_EQUAL(row["vaultbalance"].getInt<int>(), 0);
        BOOST_CHECK(row["events"].empty());
    }
    const auto new_page = Call("getlip005events", {successor, tip});
    BOOST_REQUIRE_EQUAL(new_page["blocks"].size(), 2U);
    BOOST_CHECK_EQUAL(new_page["blocks"][0]["phase"].get_str(), "absent");
    BOOST_CHECK_EQUAL(new_page["blocks"][1]["phase"].get_str(), "proposed");
}

BOOST_AUTO_TEST_CASE(deposit_and_top_up)
{
    const COutPoint first{uint256{15}, 1}, second{uint256{14}, 2}, immature{uint256{16}, 0}, pegout{uint256{17}, 0};
    {
        LOCK(cs_main);
        auto& coins = m_node.chainman->ActiveChainstate().CoinsTip();
        coins.AddCoin(first, Coin{CTxOut{1000, p2wpkh}, 1, true}, false);
        coins.AddCoin(second, Coin{CTxOut{2000, p2wsh}, 4, false}, false);
        coins.AddCoin(immature, Coin{CTxOut{1000, p2wpkh}, 2, true}, false);
        coins.AddCoin(pegout, Coin{CTxOut{1000, p2wpkh}, 96, false, true}, false);
    }
    Install();
    const auto initial = Deposit({first}, 990, 10);
    BOOST_CHECK(initial["vaultinput"].isNull());
    BOOST_CHECK_EQUAL(initial["vaultbalanceafter"].getInt<int>(), 990);
    BOOST_CHECK_EQUAL(initial["fee"].getInt<int>(), 10);
    CMutableTransaction expected;
    expected.nVersion = 2;
    expected.vin.emplace_back(first);
    expected.vout.emplace_back(990, lip005::TreasuryScript(id));
    expected.vout.emplace_back(0, lip005::EncodeScript(lip005::Deposit{id, recipient}));
    BOOST_CHECK_EQUAL(initial["hex"].get_str(), EncodeHexTx(CTransaction{expected}));

    reg.escrow = 5000;
    reg.outpoint = treasury;
    Install();
    const auto top_up = Deposit({first, second}, 1900, 100, p2wsh);
    BOOST_CHECK_EQUAL(top_up["bestblock"].get_str(), tip);
    BOOST_CHECK_EQUAL(top_up["height"].getInt<int>(), 100);
    BOOST_CHECK_EQUAL(top_up["vaultinput"]["txid"].get_str(), treasury.hash.GetHex());
    BOOST_CHECK_EQUAL(top_up["vaultbalanceafter"].getInt<int>(), 6900);
    BOOST_CHECK_EQUAL(top_up["fee"].getInt<int>(), 100);
    expected.vin.insert(expected.vin.begin(), CTxIn{treasury});
    expected.vin.emplace_back(second);
    expected.vout[0].nValue = 6900;
    expected.vout.emplace_back(1000, p2wsh);
    BOOST_CHECK_EQUAL(top_up["hex"].get_str(), EncodeHexTx(CTransaction{expected}));
    BOOST_CHECK_EQUAL(Call("getlip005registration", {HexStr(id), tip})["vaultbalance"].getInt<int>(), 5000);

    BOOST_CHECK_EXCEPTION(Deposit({immature}, 990, 10), UniValue, FundingError);
    BOOST_CHECK_EXCEPTION(Deposit({pegout}, 990, 10), UniValue, FundingError);
    BOOST_CHECK_EXCEPTION(Deposit({treasury}, 5000, 0), UniValue, FundingError);
    BOOST_CHECK_EXCEPTION(Deposit({first}, 991, 10), UniValue, FundingError);
    BOOST_CHECK_EXCEPTION(Deposit({first}, 990, 10, p2wpkh), UniValue, ParameterError);
    BOOST_CHECK_EXCEPTION(Deposit({first}, 989, 10), UniValue, ParameterError);
    reg.status = lip005::Status::RETIRING;
    Install();
    BOOST_CHECK_EXCEPTION(Deposit({first}, 990, 10), UniValue, FundingError);
}

BOOST_AUTO_TEST_CASE(persisted_lifecycle_boundaries)
{
    CCoinsViewDB db{"lip005", /*nCacheSize=*/1 << 20, /*fMemory=*/true, /*fWipe=*/false};
    const auto& network = m_node.chainman->GetConsensus().hashGenesisBlock;
    lip005::Snapshot view{1, network, 1, 1, reg.origin.block, {}};
    auto& slot = view.state.registrations[id];
    slot.proposal = reg.proposal;
    slot.origin = reg.origin;
    const auto& origin = slot.origin;
    slot.vote = lip005::LifecycleVote{lip005::LifecycleId(lip005::Action::ACTIVATE, id, origin.block, origin.index), origin};
    const auto readable = [&](bool expected) {
        BOOST_REQUIRE(db.GetDB()->Write(uint8_t{'L'}, view, true));
        const auto saved = db.GetLIP005Snapshot();
        BOOST_REQUIRE(saved);
        BOOST_CHECK_EQUAL(saved->version, expected ? 1U : 0U);
        BOOST_CHECK_EQUAL(saved->state.registrations.size(), expected ? 1U : 0U);
    };
    readable(true);
    ++slot.vote->approvals; // No vote on the opening block.
    readable(false);
    view.height = lip005::LIFECYCLE_WINDOW;
    view.block = uint256{4};
    readable(true);
    ++view.height;
    readable(false);

    slot.vote.reset();
    slot.status = lip005::Status::ACTIVE;
    slot.activation_height = view.height;
    slot.activation = view.block;
    readable(true);
    ++view.height;
    view.block = uint256{6};
    slot.escrow = 5000;
    slot.outpoint = treasury;
    const lip005::Terms terms{uint256{5}, 2, slot.activation_height, p2wpkh, 4900, 100};
    const lip005::Bundle payload{id, {{lip005::RequestId(id, terms), terms}}, 4900, 100};
    const lip005::Origin proposed{view.block, 2, uint32_t(view.height)};
    const auto bundle = lip005::BundleId(id, proposed.block, proposed.index);
    slot.pending.push_back({bundle, proposed, std::make_shared<const lip005::Bundle>(payload), 0, 0});
    readable(true);
    slot.pending.front().score = 1;
    readable(false);
    view.block = uint256{7};
    view.height += lip005::VOTING_WINDOW;
    readable(false);
    slot.authorized = slot.pending.front();
    slot.pending.clear();
    slot.authorized->score = lip005::APPROVAL_SCORE;
    slot.authorized->approved_height = view.height;
    readable(true); // Approval can occur on the final voting block.
    ++slot.authorized->approved_height;
    readable(false);
    slot.authorized->approved_height = proposed.height + lip005::APPROVAL_SCORE;
    view.height = slot.authorized->approved_height - 1;
    readable(false); // The approval is still in the future.
    ++view.height;
    readable(true);
    view.height += lip005::PAYOUT_WINDOW - 1;
    readable(true);
    ++view.height;
    readable(false); // Any unspent authorization has now expired.
}

BOOST_AUTO_TEST_CASE(post_flush_payload_read_failure)
{
    // Use a real height for the on-disk view, including all twelve votes.
    constexpr uint32_t activated = 1 + lip005::LIFECYCLE_WINDOW;
    constexpr uint32_t proposed = activated + 1;
    MineToHeight(m_node, p2wpkh, proposed + 12);
    uint256 proposed_block;
    {
        LOCK(cs_main);
        const auto& chain = m_node.chainman->ActiveChain();
        tip = chain.Tip()->GetBlockHash().GetHex();
        reg.activation = chain[activated]->GetBlockHash();
        reg.activation_height = activated;
        proposed_block = chain[proposed]->GetBlockHash();
    }
    reg.escrow = 5000;
    reg.outpoint = treasury;
    const lip005::Terms terms{uint256{5}, 2, activated, p2wpkh, 4900, 100};
    const auto request = lip005::RequestId(id, terms);
    const lip005::Bundle payload{id, {{request, terms}}, 4900, 100};
    const lip005::Origin origin{proposed_block, 2, proposed};
    const auto bundle = lip005::BundleId(id, origin.block, origin.index);
    reg.pending.push_back({bundle, origin, std::make_shared<const lip005::Bundle>(payload), 12, 0});
    Install();

    const std::vector<std::string> args{HexStr(id), HexStr(bundle), tip};
    const std::vector<std::string> rules{R"({"rules":["segwit","mweb","lip005"]})"};
    const auto before = Call("getlip005bundle", args);
    // Prime the shared template. Its parent is unchanged throughout this test.
    BOOST_REQUIRE_EQUAL(Call("getblocktemplate", rules)["previousblockhash"].get_str(), tip);
    LOCK(cs_main);
    auto& state = m_node.chainman->ActiveChainstate();
    auto& coins = state.CoinsTip();
    BOOST_REQUIRE(state.LIP005Ready());
    const auto best = coins.GetBestBlock();
    coins.SetBestBlock(state.m_chain.Tip()->pprev->GetBlockHash());
    BOOST_CHECK_EXCEPTION(Call("getlip005info", {}), UniValue, Recovering);
    BOOST_CHECK_EXCEPTION(Call("getblocktemplate", rules), UniValue, Recovering);
    coins.SetBestBlock(best);
    BOOST_REQUIRE(coins.Flush());

    auto* db = state.CoinsDB().GetDB();
    const auto key = std::make_pair(uint8_t{'L'}, std::make_pair(uint8_t{'P'}, bundle));
    CScript script;
    BOOST_REQUIRE(db->Read(key, script));
    BOOST_REQUIRE(db->Erase(key, true));
    BOOST_CHECK_EXCEPTION(Call("getlip005info", {}), UniValue, DatabaseError);
    BOOST_CHECK_EXCEPTION(Call("getlip005registration", {HexStr(id), tip}), UniValue, DatabaseError);
    BOOST_CHECK_EXCEPTION(Call("getlip005registration", {HexStr(id), uint256{}.GetHex()}), UniValue, FundingError);
    BOOST_CHECK_EXCEPTION(Call("getlip005bundle", args), UniValue, DatabaseError);
    BOOST_CHECK_EXCEPTION(Call("getlip005request", {HexStr(id), HexStr(request), tip}), UniValue, DatabaseError);
    BOOST_CHECK_EXCEPTION(Deposit({treasury}, 5000, 0), UniValue, DatabaseError);
    BOOST_CHECK_EXCEPTION(Call("createlip005payout", args), UniValue, DatabaseError);
    BOOST_CHECK_EXCEPTION(Call("getblocktemplate", rules), UniValue, DatabaseError);
    BOOST_CHECK(!state.LIP005Ready());
    const auto invalid = coins.GetLIP005Snapshot();
    BOOST_REQUIRE(invalid);
    BOOST_CHECK_EQUAL(invalid->version, 0U);
    BOOST_CHECK(invalid->state.registrations.empty());

    // A read-only flush must discard the invalid cache entry without writing it back.
    BOOST_REQUIRE(db->Write(key, CScript{OP_TRUE}, true));
    BOOST_REQUIRE(coins.Flush());
    BOOST_CHECK_EXCEPTION(Call("getlip005info", {}), UniValue, DatabaseError);
    BOOST_REQUIRE(db->Write(key, script, true));
    BOOST_REQUIRE(coins.Flush());
    BOOST_REQUIRE(state.LIP005Ready());
    BOOST_CHECK_EQUAL(Call("getlip005bundle", args).write(), before.write());
    BOOST_CHECK_EQUAL(Call("getblocktemplate", rules)["previousblockhash"].get_str(), tip);
}

BOOST_AUTO_TEST_CASE(bundle_coverage_and_payout)
{
    reg.escrow = 5000;
    reg.outpoint = treasury;
    const lip005::Terms terms{uint256{5}, 2, 9, p2wpkh, 4900, 100};
    const uint256 request = lip005::RequestId(id, terms);
    const lip005::Bundle payload{id, {{request, terms}}, 4900, 100};
    const lip005::Origin origin{uint256{6}, 2, 10};
    const uint256 bundle = lip005::BundleId(id, origin.block, origin.index);
    const uint256 closed{8};
    reg.pending.push_back({bundle, origin, std::make_shared<const lip005::Bundle>(payload), 12, 0});
    reg.closed[8073].insert(closed);
    Install();

    const std::vector<std::string> args{HexStr(id), HexStr(bundle), tip};
    const auto pending = Call("getlip005bundle", args);
    BOOST_CHECK_EQUAL(pending["proposal"].get_str(), HexStr(lip005::EncodeScript(payload)));
    BOOST_CHECK_EQUAL(pending["origin"]["blockhash"].get_str(), origin.block.GetHex());
    BOOST_CHECK_EQUAL(pending["heightproposed"].getInt<int>(), 10);
    BOOST_CHECK_EQUAL(pending["score"].getInt<int>(), 12);
    BOOST_CHECK_EQUAL(pending["lastvote"].getInt<int>(), 46090);
    BOOST_CHECK(pending["approvedheight"].isNull());
    BOOST_CHECK(pending["lastpayout"].isNull());
    BOOST_CHECK_EQUAL(pending["payout"].getInt<int>(), 4900);
    BOOST_CHECK_EQUAL(pending["fee"].getInt<int>(), 100);
    BOOST_CHECK_EXCEPTION(Call("createlip005payout", args), UniValue, FundingError);
    const auto covered = Call("getlip005request", {HexStr(id), HexStr(request), tip});
    BOOST_CHECK_EQUAL(covered["status"].get_str(), "covered");
    BOOST_CHECK_EQUAL(covered["bundles"][0].get_str(), HexStr(bundle));
    BOOST_CHECK_EQUAL(covered["lastadmission"].getInt<int>(), 8073);
    const auto retained = Call("getlip005request", {HexStr(id), HexStr(closed), tip});
    BOOST_CHECK_EQUAL(retained["status"].get_str(), "closed");
    BOOST_CHECK(retained["bundles"].empty());
    BOOST_CHECK_EQUAL(retained["lastadmission"].getInt<int>(), 8073);

    reg.authorized = reg.pending.front();
    reg.authorized->approved_height = 100;
    reg.authorized->score = lip005::APPROVAL_SCORE;
    reg.pending.clear();
    reg.status = lip005::Status::RETIRING;
    Install();
    const auto approved = Call("getlip005bundle", args);
    BOOST_CHECK_EQUAL(approved["approvedheight"].getInt<int>(), 100);
    BOOST_CHECK_EQUAL(approved["lastpayout"].getInt<int>(), 8164);
    BOOST_CHECK_EQUAL(Call("getlip005request", {HexStr(id), HexStr(request), tip}).write(), covered.write());

    const auto payout = Call("createlip005payout", args);
    BOOST_CHECK_EQUAL(payout["vaultinput"]["txid"].get_str(), treasury.hash.GetHex());
    BOOST_CHECK_EQUAL(payout["vaultbalanceafter"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(payout["fee"].getInt<int>(), 100);
    CMutableTransaction expected;
    expected.nVersion = 2;
    expected.vin.emplace_back(treasury);
    expected.vout.emplace_back(4900, p2wpkh);
    BOOST_CHECK_EQUAL(payout["hex"].get_str(), EncodeHexTx(CTransaction{expected}));
    BOOST_CHECK_EQUAL(Call("getlip005registration", {HexStr(id), tip})["authorized"].get_str(), HexStr(bundle));

    const std::string job = R"({"rules":["segwit","mweb","lip005"],"lip005":{"tip":")" + tip +
        R"(","scripts":[],"payouts":[{"id":")" + HexStr(id) + R"(","bundle":")" + HexStr(bundle) + R"("}]}})";
    const auto custom = Call("getblocktemplate", {job});
    BOOST_REQUIRE_EQUAL(custom["transactions"].size(), 1U);
    BOOST_CHECK_EQUAL(custom["transactions"][0]["data"].get_str(), payout["hex"].get_str());
    BOOST_CHECK_EQUAL(custom["lip005"]["payouts"][0]["txid"].get_str(), expected.GetHash().GetHex());
    BOOST_CHECK_EQUAL(custom["coinbasevalue"].getInt<CAmount>(), GetBlockSubsidy(101, m_node.chainman->GetConsensus()) + 100);
    BOOST_CHECK_EQUAL(Call("getblocktemplate", {R"({"rules":["segwit","mweb","lip005"]})"})["transactions"].size(), 0U);

    // An explicit payout already in the mempool is never added or credited twice.
    {
        LOCK2(cs_main, m_node.mempool->cs);
        auto entry = TestMemPoolEntryHelper{}.Fee(100).FromTx(expected);
        entry.m_lip005_registration = id;
        m_node.mempool->addUnchecked(entry);
    }
    const auto repeated = Call("getblocktemplate", {job});
    BOOST_CHECK_EQUAL(repeated["transactions"].write(), custom["transactions"].write());
    BOOST_CHECK_EQUAL(repeated["coinbasevalue"].getInt<CAmount>(), custom["coinbasevalue"].getInt<CAmount>());
    m_node.mempool->clear();

    // A conflicting operation and its high-fee child must both be skipped.
    {
        LOCK2(cs_main, m_node.mempool->cs);
        CMutableTransaction conflict;
        conflict.vin.emplace_back(treasury);
        conflict.vout.emplace_back(4000, p2wpkh);
        auto entry = TestMemPoolEntryHelper{}.Fee(1000).FromTx(conflict);
        entry.m_lip005_registration = id;
        m_node.mempool->addUnchecked(entry);
        CMutableTransaction child;
        child.vin.emplace_back(conflict.GetHash(), 0);
        child.vout.emplace_back(500, p2wpkh);
        m_node.mempool->addUnchecked(TestMemPoolEntryHelper{}.Fee(3500).FromTx(child));
    }
    BOOST_CHECK_EQUAL(Call("getblocktemplate", {job})["transactions"].write(), custom["transactions"].write());
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 2U);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_SUITE_END()
