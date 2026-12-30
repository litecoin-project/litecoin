// Copyright (c) 2023 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <key_io.h>
#include <mweb/mweb_wallet.h>
#include <mw/models/tx/Output.h>
#include <mw/models/wallet/WalletCoin.h>
#include <mw/models/wallet/StealthAddress.h>
#include <psbt.h>
#include <validation.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/txbuilder.h>
#include <test/util/setup_common.h>

#include <algorithm>
#include <boost/test/unit_test.hpp>
#include <numeric>
#include <set>

namespace wallet {

class TxBuilderTestingSetup : public TestChain100Setup
{
public:
    CWallet m_wallet;

    TxBuilderTestingSetup()
        : m_wallet(m_node.chain.get(), "", m_args, CreateMockWalletDatabase())
    {
        m_wallet.LoadWallet();
        m_wallet.LoadMinVersion(FEATURE_MWEB);
        m_wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        m_wallet.SetupDescriptorScriptPubKeyMans();

        FlatSigningProvider provider;
        std::string error;
        WalletDescriptor desc(Parse("combo(" + EncodeSecret(coinbaseKey) + ")", provider, error, false), 0, 0, 1, 1);
        m_wallet.AddWalletDescriptor(desc, provider, "", false);

        m_wallet.SetBroadcastTransactions(true);
        SetMockTime(1601450001);
        mineBlocks(331); // Pre-MWEB activation blocks
        m_build_block_with_mempool = true;
    }

    void mineBlocks(int num_blocks)
    {
        LOCK2(m_node.chainman->GetMutex(), m_wallet.cs_wallet);
        const CChain& cchain = m_node.chainman->ActiveChain();
        uint256 prev_block = cchain.Tip()->GetBlockHash();
        int prev_height = cchain.Height();

        TestChain100Setup::mineBlocks(num_blocks);
        m_wallet.SetLastBlockProcessed(cchain.Height(), cchain.Tip()->GetBlockHash());

        WalletRescanReserver reserver(m_wallet);
        reserver.reserve();
        auto res = m_wallet.ScanForWalletTransactions(prev_block, prev_height, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK(res.status == res.SUCCESS);
    }

    std::pair<CWalletTx*, CMutableTransaction> AddTx(
        const std::vector<CRecipient>& recipients,
        const std::vector<AnyWalletUTXO>& select_coins,
        std::optional<CTxDestination> change_address,
        const std::optional<int32_t>& nVersion = std::nullopt,
        const std::optional<uint32_t>& nLockTime = std::nullopt)
    {
        CCoinControl coin_control;
        if (!select_coins.empty()) {
            for (const auto& coin : select_coins) {
                coin_control.Select(coin.GetID());
            }
        }
        if (change_address) {
            coin_control.destChange = *change_address;
        }

        auto res = WITH_LOCK(m_wallet.cs_wallet, return TxBuilder::New(m_wallet, coin_control, recipients, recipients.size())->Build(nVersion, nLockTime, true));
        BOOST_REQUIRE(res);
        auto tx = MakeTransactionRef(res->tx);
        m_wallet.CommitTransaction(tx, {}, {});
        mineBlocks(1);

        LOCK2(m_node.chainman->GetMutex(), m_wallet.cs_wallet);
        const CChain& cchain = m_node.chainman->ActiveChain();
        auto it = m_wallet.mapWallet.find(tx->GetHash());
        BOOST_REQUIRE(it != m_wallet.mapWallet.end());
        it->second.m_state = TxStateConfirmed{cchain.Tip()->GetBlockHash(), cchain.Height(), /*index=*/1};
        return std::make_pair(&it->second, res->tx);
    }

    util::Result<CreatedTransactionResult> BuildTx(
        const std::vector<CRecipient>& recipients,
        std::optional<CTxDestination> change_address,
        bool sign)
    {
        CCoinControl coin_control;
        if (change_address) {
            coin_control.destChange = *change_address;
        }

        LOCK(m_wallet.cs_wallet);
        return TxBuilder::New(m_wallet, coin_control, recipients, std::nullopt)->Build(std::nullopt, std::nullopt, sign);
    }

    util::Result<CreatedTransactionResult> BuildTx(
        const std::vector<CRecipient>& recipients,
        const std::vector<AnyWalletUTXO>& select_coins,
        std::optional<CTxDestination> change_address,
        bool sign,
        bool allow_other_inputs = false)
    {
        CCoinControl coin_control;
        coin_control.m_allow_other_inputs = allow_other_inputs;
        if (!select_coins.empty()) {
            for (const auto& coin : select_coins) {
                coin_control.Select(coin.GetID());
            }
        }
        if (change_address) {
            coin_control.destChange = *change_address;
        }

        LOCK(m_wallet.cs_wallet);
        return TxBuilder::New(m_wallet, coin_control, recipients, std::nullopt)->Build(std::nullopt, std::nullopt, sign);
    }

    std::vector<AnyWalletUTXO> AvailableCoinsByType(OutputType type)
    {
        LOCK(m_wallet.cs_wallet);
        auto coins = AvailableCoins(m_wallet).coins;
        std::vector<AnyWalletUTXO> coins_by_type = coins[type];
        if (type == OutputType::MWEB) {
            coins_by_type.erase(
                std::remove_if(
                    coins_by_type.begin(), coins_by_type.end(),
                    [this](const AnyWalletUTXO& coin) { return MWEBWallet().IsChange(coin.GetMWEB().coin); }
                ),
                coins_by_type.end()
            );
        }
        return coins_by_type;
    }

    std::vector<AnyWalletUTXO> AvailableLTCCoins()
    {
        LOCK(m_wallet.cs_wallet);
        std::vector<AnyWalletUTXO> coins;
        for (const AnyWalletUTXO& coin : AvailableCoins(m_wallet).All()) {
            if (!coin.IsMWEB()) {
                coins.push_back(coin);
            }
        }
        return coins;
    }

    CTxDestination NewDestination(OutputType type)
    {
        auto dest = m_wallet.GetNewDestination(type, "");
        BOOST_REQUIRE(dest);
        return *dest;
    }

    mw::Keychain::Ptr ActiveMWEBKeychain() const
    {
        auto spk_man = m_wallet.GetScriptPubKeyMan(OutputType::MWEB, false);
        BOOST_REQUIRE(spk_man);
        mw::Keychain::Ptr keychain = spk_man->GetMWEBKeychain();
        BOOST_REQUIRE(keychain);
        return keychain;
    }

    MWEB::Wallet& MWEBWallet() const
    {
        return *m_wallet.GetMWWallet();
    }

    mw::WalletCoin GetMWEBWalletCoin(const mw::Hash& output_id)
    {
        LOCK(m_wallet.cs_wallet);
        mw::WalletCoin coin;
        BOOST_REQUIRE(m_wallet.GetMWEBWalletCoin(output_id, coin));
        return coin;
    }

    TransactionError FillPSBTWithWallet(PartiallySignedTransaction& psbt, bool& complete, bool sign, bool bip32derivs)
    {
        LOCK(m_wallet.cs_wallet);
        return m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, sign, bip32derivs);
    }

    CTxDestination ExtractDestinationForOutput(const CWalletTx& wtx, const mw::Hash& output_id)
    {
        LOCK(m_wallet.cs_wallet);
        CTxDestination dest;
        BOOST_REQUIRE(m_wallet.ExtractOutputDestination(wtx, AnyOutputID{output_id}, dest));
        return dest;
    }

    void ExpectInputs(const CWalletTx& wtx, size_t ltc, size_t mweb)
    {
        const auto& inputs = wtx.GetInputs();
        BOOST_REQUIRE_EQUAL(inputs.size(), ltc + mweb);
        for (size_t i = 0; i < ltc; i++) {
            BOOST_CHECK(!inputs[i].IsMWEB());
        }
        for (size_t i = ltc; i < inputs.size(); i++) {
            BOOST_CHECK(inputs[i].IsMWEB());
        }
    }

    void ExpectOutputs(const CWalletTx& wtx, size_t ltc, size_t mweb)
    {
        const auto& outputs = wtx.GetTxOutputs();
        BOOST_REQUIRE_EQUAL(outputs.size(), ltc + mweb);
        for (size_t i = 0; i < ltc; i++) {
            BOOST_CHECK(!outputs[i].IsMWEB());
        }
        for (size_t i = ltc; i < outputs.size(); i++) {
            BOOST_CHECK(outputs[i].IsMWEB());
        }
    }

    AnyWalletUTXO SmallestCoin(const std::vector<AnyWalletUTXO>& coins)
    {
        BOOST_REQUIRE(!coins.empty());
        return *std::min_element(coins.begin(), coins.end(), [](const AnyWalletUTXO& a, const AnyWalletUTXO& b) { return a.GetValue() < b.GetValue(); });
    }
};

BOOST_FIXTURE_TEST_SUITE(txbuilder_tests, TxBuilderTestingSetup)

// Final amounts retain recipient order, even with duplicate destinations and change to the same address.
BOOST_AUTO_TEST_CASE(RecipientAmountsExcludeChangeAndPreserveOrder)
{
    const CTxDestination mweb_address = NewDestination(OutputType::MWEB);
    const CTxDestination ltc_address = NewDestination(OutputType::BECH32);
    const std::vector<CRecipient> recipients{
        {mweb_address, COIN, true},
        {ltc_address, 3 * COIN, false},
        {mweb_address, 2 * COIN, false},
        {ltc_address, 4 * COIN, true},
    };
    for (bool sign : {false, true}) {
        for (const CTxDestination& change_address : {mweb_address, ltc_address}) {
            auto result = BuildTx(recipients, change_address, sign);
            BOOST_REQUIRE(result);
            BOOST_REQUIRE_EQUAL(result->recipient_amounts.size(), recipients.size());
            BOOST_CHECK_GE(result->recipient_amounts[0], COIN - result->fee / 2 - result->fee % 2);
            BOOST_CHECK_LE(result->recipient_amounts[0], COIN - result->fee / 2);
            BOOST_CHECK_EQUAL(result->recipient_amounts[1], 3 * COIN);
            BOOST_CHECK_EQUAL(result->recipient_amounts[2], 2 * COIN);
            BOOST_CHECK_GE(result->recipient_amounts[3], 4 * COIN - result->fee / 2 - result->fee % 2);
            BOOST_CHECK_LE(result->recipient_amounts[3], 4 * COIN - result->fee / 2);
            BOOST_CHECK_EQUAL(std::accumulate(result->recipient_amounts.begin(), result->recipient_amounts.end(), CAmount{0}),
                10 * COIN - result->fee);
        }
    }
}

// LTC funds one LTC recipient; automatic LTC change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromLTCBuildsLTCTransaction)
{
    const auto recipient = NewDestination(OutputType::BECH32);

    auto tx_result = BuildTx(
        {{recipient, 2 * COIN, false}},
        std::nullopt,
        true);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 2U);
    const auto recipient_output = std::find_if(
        tx.vout.cbegin(), tx.vout.cend(),
        [&recipient](const CTxOut& output) { return GenericAddress(output.scriptPubKey) == recipient; });
    BOOST_REQUIRE(recipient_output != tx.vout.cend());
    BOOST_CHECK_EQUAL(recipient_output->nValue, 2 * COIN);
    BOOST_REQUIRE(tx_result->change_pos.IsLTC());
    BOOST_CHECK(tx.mweb_tx.IsNull());
}

// LTC funds one MWEB recipient; automatic MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromLTCBuildsPegin)
{
    const auto recipient = NewDestination(OutputType::MWEB);

    auto [wtx, tx] = AddTx(
        {{recipient, 5 * COIN, false}},
        {},
        std::nullopt);

    ExpectInputs(*wtx, 1, 0);
    ExpectOutputs(*wtx, 1, 2);

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 2U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient);
    BOOST_CHECK_EQUAL(*tx.mweb_tx.outputs[0].amount, 5 * COIN);
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].amount.has_value());
    const auto change_output_id = tx.mweb_tx.outputs[1].CalcOutputID();
    BOOST_REQUIRE(change_output_id.has_value());
    BOOST_CHECK(MWEBWallet().IsChange(GetMWEBWalletCoin(*change_output_id)));
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        pegins[0].GetAmount(),
        *tx.mweb_tx.outputs[0].amount + *tx.mweb_tx.outputs[1].amount + mweb_fee);
}

// A peg-in that the wallet builds and signs itself is turned into a PSBT by
// the send RPCs, and its canonical inputs are then signed through the PSBT
// path. That path refuses a peg-in through a kernel of another signer, so the
// builder has to put the kernel it creates on record as the wallet's own.
BOOST_AUTO_TEST_CASE(SignedPeginIsSignedAgainAsPSBT)
{
    const auto recipient = NewDestination(OutputType::MWEB);
    auto tx_result = BuildTx({{recipient, 5 * COIN, false}}, std::nullopt, /*sign=*/true);
    BOOST_REQUIRE(tx_result);

    CMutableTransaction tx = tx_result->tx;
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.GetPegIns().size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.IsFinal());
    for (CTxIn& txin : tx.vin) {
        txin.scriptSig.clear();
        txin.scriptWitness.SetNull();
    }

    PartiallySignedTransaction psbt(tx, 2);
    LOCK(m_wallet.cs_wallet);
    bool complete = false;
    size_t n_signed = 0;
    BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false, &n_signed) == TransactionError::OK);
    BOOST_CHECK(complete);
    BOOST_CHECK_EQUAL(n_signed, tx.vin.size());
}

// The GUI signs a transaction before it asks whether to send it or to create a
// PSBT. The copy from before signing has to make a PSBT that can be exported,
// loaded and signed, for every combination of inputs and recipient.
BOOST_AUTO_TEST_CASE(UnsignedCopyOfSignedTransactionMakesPSBT)
{
    const CTxDestination mweb_address = NewDestination(OutputType::MWEB);
    const CTxDestination ltc_address = NewDestination(OutputType::BECH32);
    AddTx({{mweb_address, 5 * COIN, false}}, {}, std::nullopt);
    const AnyWalletUTXO ltc_coin = SmallestCoin(AvailableLTCCoins());
    const AnyWalletUTXO mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));

    for (const std::vector<AnyWalletUTXO>& coins : std::vector<std::vector<AnyWalletUTXO>>{{ltc_coin}, {mweb_coin}, {ltc_coin, mweb_coin}}) {
        for (const CTxDestination& recipient : {ltc_address, mweb_address}) {
            auto tx_result = BuildTx({{recipient, 2 * COIN, false}}, coins, std::nullopt, /*sign=*/true);
            BOOST_REQUIRE(tx_result);

            PartiallySignedTransaction psbt(tx_result->unsigned_tx);
            bool complete = true;
            BOOST_REQUIRE_EQUAL(TransactionError::OK, FillPSBTWithWallet(psbt, complete, /*sign=*/false, /*bip32derivs=*/true));
            BOOST_CHECK(!complete);
            BOOST_REQUIRE_EQUAL(psbt.inputs.size(), coins.size());
            for (const PSBTInput& input : psbt.inputs) BOOST_CHECK(!PSBTInputSigned(input));
            for (const PSBTKernel& kernel : psbt.kernels) BOOST_CHECK(!kernel.IsSigned());

            CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
            stream << psbt;
            PartiallySignedTransaction loaded;
            BOOST_REQUIRE_NO_THROW(stream >> loaded);
            BOOST_REQUIRE_EQUAL(TransactionError::OK, FillPSBTWithWallet(loaded, complete, /*sign=*/true, /*bip32derivs=*/false));
            BOOST_CHECK(complete);
            BOOST_CHECK(FinalizePSBT(loaded));
        }
    }
}

// MWEB funds one MWEB recipient; automatic MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromMWEBBuildsMWEBTransaction)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::MWEB);

    auto [wtx, tx] = AddTx(
        {{recipient, 2 * COIN, false}},
        {mweb_coin},
        std::nullopt);

    ExpectInputs(*wtx, 0, 1);
    ExpectOutputs(*wtx, 0, 2);

    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 2U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient);
    BOOST_CHECK_EQUAL(*tx.mweb_tx.outputs[0].amount, 2 * COIN);
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].amount.has_value());
    const auto change_output_id = tx.mweb_tx.outputs[1].CalcOutputID();
    BOOST_REQUIRE(change_output_id.has_value());
    BOOST_CHECK(MWEBWallet().IsChange(GetMWEBWalletCoin(*change_output_id)));
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue(),
        *tx.mweb_tx.outputs[0].amount + *tx.mweb_tx.outputs[1].amount + mweb_fee);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_CHECK(tx.mweb_tx.GetPegOutCoins().empty());
}

// MWEB funds one LTC recipient; automatic MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromMWEBBuildsPegout)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::BECH32);

    auto [wtx, tx] = AddTx(
        {{recipient, 1 * COIN, false}},
        {mweb_coin},
        std::nullopt);

    ExpectInputs(*wtx, 0, 1);
    ExpectOutputs(*wtx, 0, 1);

    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    const auto change_output_id = tx.mweb_tx.outputs[0].CalcOutputID();
    BOOST_REQUIRE(change_output_id.has_value());
    BOOST_CHECK(MWEBWallet().IsChange(GetMWEBWalletCoin(*change_output_id)));

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient);
    BOOST_CHECK_EQUAL(pegouts[0].GetAmount(), 1 * COIN);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue(),
        *tx.mweb_tx.outputs[0].amount + pegouts[0].GetAmount() + mweb_fee);
}

// LTC and MWEB fund one LTC recipient; automatic MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromLTCAndMWEBBuildsPeginPegout)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::BECH32);

    auto [wtx, tx] = AddTx(
        {{recipient, 1 * COIN, false}},
        {ltc_coin, mweb_coin},
        std::nullopt);

    ExpectInputs(*wtx, 1, 1);
    ExpectOutputs(*wtx, 1, 1);

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient);
    BOOST_CHECK_EQUAL(pegouts[0].GetAmount(), 1 * COIN);

    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    const auto change_output_id = tx.mweb_tx.outputs[0].CalcOutputID();
    BOOST_REQUIRE(change_output_id.has_value());
    BOOST_CHECK(MWEBWallet().IsChange(GetMWEBWalletCoin(*change_output_id)));
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue() + pegins[0].GetAmount(),
        *tx.mweb_tx.outputs[0].amount + pegouts[0].GetAmount() + mweb_fee);
}

// LTC funds two LTC recipients; automatic LTC change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(MultipleLTCRecipientsFromLTCBuildLTCTransaction)
{
    const auto recipient1 = NewDestination(OutputType::BECH32);
    const auto recipient2 = NewDestination(OutputType::BECH32);

    auto tx_result = BuildTx(
        {
            {recipient1, 2 * COIN, false},
            {recipient2, 3 * COIN, false},
        },
        std::nullopt,
        true);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 3U);
    const auto recipient1_output = std::find_if(
        tx.vout.cbegin(), tx.vout.cend(),
        [&recipient1](const CTxOut& output) { return GenericAddress(output.scriptPubKey) == recipient1; });
    BOOST_REQUIRE(recipient1_output != tx.vout.cend());
    BOOST_CHECK_EQUAL(recipient1_output->nValue, 2 * COIN);
    const auto recipient2_output = std::find_if(
        tx.vout.cbegin(), tx.vout.cend(),
        [&recipient2](const CTxOut& output) { return GenericAddress(output.scriptPubKey) == recipient2; });
    BOOST_REQUIRE(recipient2_output != tx.vout.cend());
    BOOST_CHECK_EQUAL(recipient2_output->nValue, 3 * COIN);
    BOOST_REQUIRE(tx_result->change_pos.IsLTC());
    BOOST_CHECK(tx.mweb_tx.IsNull());
}

// LTC funds two MWEB recipients; automatic MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(MultipleMWEBRecipientsFromLTCBuildPegin)
{
    const auto recipient1 = NewDestination(OutputType::MWEB);
    const auto recipient2 = NewDestination(OutputType::MWEB);

    auto [wtx, tx] = AddTx(
        {
            {recipient1, 2 * COIN, false},
            {recipient2, 3 * COIN, false},
        },
        {},
        std::nullopt);

    ExpectInputs(*wtx, 1, 0);
    ExpectOutputs(*wtx, 1, 3);

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 3U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].amount.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[2].amount.has_value());
    const auto change_output_id = tx.mweb_tx.outputs[2].CalcOutputID();
    BOOST_REQUIRE(change_output_id.has_value());
    BOOST_CHECK(MWEBWallet().IsChange(GetMWEBWalletCoin(*change_output_id)));
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient1);
    BOOST_CHECK_EQUAL(*tx.mweb_tx.outputs[0].amount, 2 * COIN);
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[1].address) == recipient2);
    BOOST_CHECK_EQUAL(*tx.mweb_tx.outputs[1].amount, 3 * COIN);
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        pegins[0].GetAmount(),
        *tx.mweb_tx.outputs[0].amount + *tx.mweb_tx.outputs[1].amount + *tx.mweb_tx.outputs[2].amount + mweb_fee);
}

// MWEB funds two MWEB recipients; automatic MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(MultipleMWEBRecipientsFromMWEBBuildMWEBTransaction)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient1 = NewDestination(OutputType::MWEB);
    const auto recipient2 = NewDestination(OutputType::MWEB);

    auto [wtx, tx] = AddTx(
        {
            {recipient1, 1 * COIN, false},
            {recipient2, 2 * COIN, false},
        },
        {mweb_coin},
        std::nullopt);

    ExpectInputs(*wtx, 0, 1);
    ExpectOutputs(*wtx, 0, 3);

    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 3U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].amount.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[2].amount.has_value());
    const auto change_output_id = tx.mweb_tx.outputs[2].CalcOutputID();
    BOOST_REQUIRE(change_output_id.has_value());
    BOOST_CHECK(MWEBWallet().IsChange(GetMWEBWalletCoin(*change_output_id)));
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient1);
    BOOST_CHECK_EQUAL(*tx.mweb_tx.outputs[0].amount, 1 * COIN);
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[1].address) == recipient2);
    BOOST_CHECK_EQUAL(*tx.mweb_tx.outputs[1].amount, 2 * COIN);
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue(),
        *tx.mweb_tx.outputs[0].amount + *tx.mweb_tx.outputs[1].amount + *tx.mweb_tx.outputs[2].amount + mweb_fee);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_CHECK(tx.mweb_tx.GetPegOutCoins().empty());
}

// MWEB funds two LTC recipients; automatic MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(MultipleLTCRecipientsFromMWEBBuildPegout)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient1 = NewDestination(OutputType::BECH32);
    const auto recipient2 = NewDestination(OutputType::BECH32);

    auto [wtx, tx] = AddTx(
        {
            {recipient1, 1 * COIN, false},
            {recipient2, 2 * COIN, false},
        },
        {mweb_coin},
        std::nullopt);

    ExpectInputs(*wtx, 0, 1);
    ExpectOutputs(*wtx, 0, 1);

    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    const auto change_output_id = tx.mweb_tx.outputs[0].CalcOutputID();
    BOOST_REQUIRE(change_output_id.has_value());
    BOOST_CHECK(MWEBWallet().IsChange(GetMWEBWalletCoin(*change_output_id)));

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 2U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient1);
    BOOST_CHECK_EQUAL(pegouts[0].GetAmount(), 1 * COIN);
    BOOST_CHECK(GenericAddress(pegouts[1].GetScriptPubKey()) == recipient2);
    BOOST_CHECK_EQUAL(pegouts[1].GetAmount(), 2 * COIN);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue(),
        *tx.mweb_tx.outputs[0].amount + pegouts[0].GetAmount() + pegouts[1].GetAmount() + mweb_fee);
}

// LTC and MWEB fund two LTC recipients; automatic MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(MultipleLTCRecipientsFromLTCAndMWEBBuildPeginPegout)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient1 = NewDestination(OutputType::BECH32);
    const auto recipient2 = NewDestination(OutputType::BECH32);

    auto [wtx, tx] = AddTx(
        {
            {recipient1, 1 * COIN, false},
            {recipient2, 2 * COIN, false},
        },
        {ltc_coin, mweb_coin},
        std::nullopt);

    ExpectInputs(*wtx, 1, 1);
    ExpectOutputs(*wtx, 1, 1);

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 2U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient1);
    BOOST_CHECK_EQUAL(pegouts[0].GetAmount(), 1 * COIN);
    BOOST_CHECK(GenericAddress(pegouts[1].GetScriptPubKey()) == recipient2);
    BOOST_CHECK_EQUAL(pegouts[1].GetAmount(), 2 * COIN);

    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    const auto change_output_id = tx.mweb_tx.outputs[0].CalcOutputID();
    BOOST_REQUIRE(change_output_id.has_value());
    BOOST_CHECK(MWEBWallet().IsChange(GetMWEBWalletCoin(*change_output_id)));
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue() + pegins[0].GetAmount(),
        *tx.mweb_tx.outputs[0].amount + pegouts[0].GetAmount() + pegouts[1].GetAmount() + mweb_fee);
}

// LTC funds one recipient on each layer; the LTC payment remains canonical
// and the MWEB payment is funded by one peg-in.
BOOST_AUTO_TEST_CASE(MixedRecipientsFromLTCBuildPegin)
{
    const AnyWalletUTXO ltc_coin = SmallestCoin(AvailableLTCCoins());
    const CTxDestination ltc_recipient = NewDestination(OutputType::BECH32);
    const CTxDestination mweb_recipient = NewDestination(OutputType::MWEB);

    auto tx_result = BuildTx(
        {
            {ltc_recipient, 1 * COIN, false},
            {mweb_recipient, 2 * COIN, false},
        },
        {ltc_coin},
        std::nullopt,
        true);
    BOOST_REQUIRE_MESSAGE(tx_result, util::ErrorString(tx_result).original);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.inputs.empty());
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 2U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.GetPegIns().size(), 1U);
    BOOST_CHECK(tx.mweb_tx.GetPegOutCoins().empty());

    const auto ltc_output = std::find_if(
        tx.vout.cbegin(), tx.vout.cend(),
        [&ltc_recipient](const CTxOut& output) { return GenericAddress(output.scriptPubKey) == ltc_recipient; });
    BOOST_REQUIRE(ltc_output != tx.vout.cend());
    BOOST_CHECK_EQUAL(ltc_output->nValue, 1 * COIN);

    const auto mweb_output = std::find_if(
        tx.mweb_tx.outputs.cbegin(), tx.mweb_tx.outputs.cend(),
        [&mweb_recipient](const mw::MutableOutput& output) {
            return output.address && GenericAddress(*output.address) == mweb_recipient;
        });
    BOOST_REQUIRE(mweb_output != tx.mweb_tx.outputs.cend());
    BOOST_REQUIRE(mweb_output->amount);
    BOOST_CHECK_EQUAL(*mweb_output->amount, 2 * COIN);
    BOOST_REQUIRE(tx_result->change_pos.IsMWEB());
}

// When either layer can fund a mixed recipient set, automatic policy prefers
// MWEB: the LTC payment is a pegout and change remains on MWEB.
BOOST_AUTO_TEST_CASE(MixedRecipientsPreferMWEBFundedPegout)
{
    const CTxDestination source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const CTxDestination ltc_recipient = NewDestination(OutputType::BECH32);
    const CTxDestination mweb_recipient = NewDestination(OutputType::MWEB);

    auto tx_result = BuildTx(
        {
            {ltc_recipient, 1 * COIN, false},
            {mweb_recipient, 2 * COIN, false},
        },
        std::nullopt,
        true);
    BOOST_REQUIRE_MESSAGE(tx_result, util::ErrorString(tx_result).original);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.GetPegOutCoins().size(), 1U);
    BOOST_CHECK(GenericAddress(tx.mweb_tx.GetPegOutCoins()[0].GetScriptPubKey()) == ltc_recipient);
    BOOST_CHECK_EQUAL(tx.mweb_tx.GetPegOutCoins()[0].GetAmount(), 1 * COIN);

    const auto mweb_output = std::find_if(
        tx.mweb_tx.outputs.cbegin(), tx.mweb_tx.outputs.cend(),
        [&mweb_recipient](const mw::MutableOutput& output) {
            return output.address && GenericAddress(*output.address) == mweb_recipient;
        });
    BOOST_REQUIRE(mweb_output != tx.mweb_tx.outputs.cend());
    BOOST_REQUIRE(mweb_output->amount);
    BOOST_CHECK_EQUAL(*mweb_output->amount, 2 * COIN);
    BOOST_REQUIRE(tx_result->change_pos.IsMWEB());
}

// Neither layer alone is used when both are explicitly selected for a mixed
// recipient set; LTC enters MWEB and the LTC recipient is paid by pegout.
BOOST_AUTO_TEST_CASE(MixedRecipientsFromCombinedInputsBuildPeginPegout)
{
    const CTxDestination source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const AnyWalletUTXO ltc_coin = SmallestCoin(AvailableLTCCoins());
    const AnyWalletUTXO mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const CTxDestination ltc_recipient = NewDestination(OutputType::BECH32);
    const CTxDestination mweb_recipient = NewDestination(OutputType::MWEB);

    auto tx_result = BuildTx(
        {
            {ltc_recipient, 1 * COIN, false},
            {mweb_recipient, 2 * COIN, false},
        },
        {ltc_coin, mweb_coin},
        std::nullopt,
        true);
    BOOST_REQUIRE_MESSAGE(tx_result, util::ErrorString(tx_result).original);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(tx.vout[0].scriptPubKey.IsMWEBPegin());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.GetPegIns().size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.GetPegOutCoins().size(), 1U);
    BOOST_CHECK(GenericAddress(tx.mweb_tx.GetPegOutCoins()[0].GetScriptPubKey()) == ltc_recipient);
    BOOST_CHECK_EQUAL(tx.mweb_tx.GetPegOutCoins()[0].GetAmount(), 1 * COIN);

    const auto mweb_output = std::find_if(
        tx.mweb_tx.outputs.cbegin(), tx.mweb_tx.outputs.cend(),
        [&mweb_recipient](const mw::MutableOutput& output) {
            return output.address && GenericAddress(*output.address) == mweb_recipient;
        });
    BOOST_REQUIRE(mweb_output != tx.mweb_tx.outputs.cend());
    BOOST_REQUIRE(mweb_output->amount);
    BOOST_CHECK_EQUAL(*mweb_output->amount, 2 * COIN);
    BOOST_REQUIRE(tx_result->change_pos.IsMWEB());
}

// A custom MWEB change address applies to a mixed public recipient list and
// remains identifiable independently of MWEB output ordering.
BOOST_AUTO_TEST_CASE(MixedRecipientsFromLTCUseCustomMWEBChange)
{
    const AnyWalletUTXO ltc_coin = SmallestCoin(AvailableLTCCoins());
    const CTxDestination ltc_recipient = NewDestination(OutputType::BECH32);
    const CTxDestination mweb_recipient = NewDestination(OutputType::MWEB);
    const CTxDestination mweb_change = NewDestination(OutputType::MWEB);

    auto tx_result = BuildTx(
        {
            {ltc_recipient, 1 * COIN, false},
            {mweb_recipient, 2 * COIN, false},
        },
        {ltc_coin},
        mweb_change,
        true);
    BOOST_REQUIRE_MESSAGE(tx_result, util::ErrorString(tx_result).original);
    BOOST_REQUIRE(tx_result->change_pos.IsMWEB());
    BOOST_REQUIRE(tx_result->change_pos.ToMWEB().hash);

    const mw::Hash& change_id = *tx_result->change_pos.ToMWEB().hash;
    const auto change_output = std::find_if(
        tx_result->tx.mweb_tx.outputs.cbegin(), tx_result->tx.mweb_tx.outputs.cend(),
        [&change_id](const mw::MutableOutput& output) { return output.CalcOutputID() == change_id; });
    BOOST_REQUIRE(change_output != tx_result->tx.mweb_tx.outputs.cend());
    BOOST_REQUIRE(change_output->address);
    BOOST_CHECK(GenericAddress(*change_output->address) == mweb_change);
    BOOST_REQUIRE(change_output->amount);
    BOOST_CHECK_GT(*change_output->amount, 0);
}

// LTC funds one LTC recipient; no change; the recipient pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromLTCSubtractsFeeWithoutChange)
{
    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto recipient = NewDestination(OutputType::BECH32);
    const CAmount amount = ltc_coin.GetValue();

    auto tx_result = BuildTx(
        {{recipient, amount, true}},
        {ltc_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(GenericAddress(tx.vout[0].scriptPubKey) == recipient);
    BOOST_CHECK_EQUAL(amount - tx.vout[0].nValue, tx_result->fee);
    BOOST_CHECK(tx.mweb_tx.IsNull());
}

// LTC funds one MWEB recipient; no change; the recipient pays the fee.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromLTCSubtractsFeeWithoutChange)
{
    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto recipient = NewDestination(OutputType::MWEB);
    const CAmount amount = ltc_coin.GetValue();

    auto tx_result = BuildTx(
        {{recipient, amount, true}},
        {ltc_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient);
    BOOST_CHECK_EQUAL(amount - *tx.mweb_tx.outputs[0].amount, tx_result->fee);

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(pegins[0].GetAmount(), *tx.mweb_tx.outputs[0].amount + mweb_fee);
}

// MWEB funds one MWEB recipient; no change; the recipient pays the fee.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromMWEBSubtractsFeeWithoutChange)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::MWEB);
    const CAmount amount = mweb_coin.GetValue();

    auto tx_result = BuildTx(
        {{recipient, amount, true}},
        {mweb_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient);
    BOOST_CHECK_EQUAL(amount - *tx.mweb_tx.outputs[0].amount, tx_result->fee);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_CHECK(tx.mweb_tx.GetPegOutCoins().empty());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(mweb_coin.GetValue(), *tx.mweb_tx.outputs[0].amount + mweb_fee);
}

// MWEB funds one LTC recipient; no change; the recipient pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromMWEBSubtractsFeeWithoutChange)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::BECH32);
    const CAmount amount = mweb_coin.GetValue();

    auto tx_result = BuildTx(
        {{recipient, amount, true}},
        {mweb_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.outputs.empty());

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient);
    BOOST_CHECK_EQUAL(amount - pegouts[0].GetAmount(), tx_result->fee);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(mweb_coin.GetValue(), pegouts[0].GetAmount() + mweb_fee);
}

// LTC and MWEB fund one LTC recipient; no change; the recipient pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromLTCAndMWEBSubtractsFeeWithoutChange)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::BECH32);
    const CAmount amount = ltc_coin.GetValue() + mweb_coin.GetValue();

    auto tx_result = BuildTx(
        {{recipient, amount, true}},
        {ltc_coin, mweb_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.outputs.empty());

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient);
    BOOST_CHECK_EQUAL(amount - pegouts[0].GetAmount(), tx_result->fee);

    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_GT(pegins[0].GetAmount(), 0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue() + pegins[0].GetAmount(),
        pegouts[0].GetAmount() + mweb_fee);
}

// LTC funds two LTC recipients; no change; the recipients split the fee.
BOOST_AUTO_TEST_CASE(MultipleLTCRecipientsFromLTCSplitFeeWithoutChange)
{
    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto recipient1 = NewDestination(OutputType::BECH32);
    const auto recipient2 = NewDestination(OutputType::BECH32);
    const CAmount amount1 = 5 * COIN;
    const CAmount amount2 = ltc_coin.GetValue() - amount1;

    auto tx_result = BuildTx(
        {
            {recipient1, amount1, true},
            {recipient2, amount2, true},
        },
        {ltc_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 2U);
    BOOST_CHECK(GenericAddress(tx.vout[0].scriptPubKey) == recipient1);
    BOOST_CHECK(GenericAddress(tx.vout[1].scriptPubKey) == recipient2);
    BOOST_CHECK_EQUAL(amount1 - tx.vout[0].nValue, tx_result->fee / 2 + tx_result->fee % 2);
    BOOST_CHECK_EQUAL(amount2 - tx.vout[1].nValue, tx_result->fee / 2);
    BOOST_CHECK(tx.mweb_tx.IsNull());
}

// LTC funds two MWEB recipients; no change; the recipients split the fee.
BOOST_AUTO_TEST_CASE(MultipleMWEBRecipientsFromLTCSplitFeeWithoutChange)
{
    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto recipient1 = NewDestination(OutputType::MWEB);
    const auto recipient2 = NewDestination(OutputType::MWEB);
    const CAmount amount1 = 5 * COIN;
    const CAmount amount2 = ltc_coin.GetValue() - amount1;

    auto tx_result = BuildTx(
        {
            {recipient1, amount1, true},
            {recipient2, amount2, true},
        },
        {ltc_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 2U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient1);
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[1].address) == recipient2);
    BOOST_CHECK_EQUAL(amount1 - *tx.mweb_tx.outputs[0].amount, tx_result->fee / 2 + tx_result->fee % 2);
    BOOST_CHECK_EQUAL(amount2 - *tx.mweb_tx.outputs[1].amount, tx_result->fee / 2);

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        pegins[0].GetAmount(),
        *tx.mweb_tx.outputs[0].amount + *tx.mweb_tx.outputs[1].amount + mweb_fee);
}

// MWEB funds two MWEB recipients; no change; the recipients split the fee.
BOOST_AUTO_TEST_CASE(MultipleMWEBRecipientsFromMWEBSplitFeeWithoutChange)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient1 = NewDestination(OutputType::MWEB);
    const auto recipient2 = NewDestination(OutputType::MWEB);
    const CAmount amount1 = 2 * COIN;
    const CAmount amount2 = mweb_coin.GetValue() - amount1;

    auto tx_result = BuildTx(
        {
            {recipient1, amount1, true},
            {recipient2, amount2, true},
        },
        {mweb_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 2U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient1);
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[1].address) == recipient2);
    BOOST_CHECK_EQUAL(amount1 - *tx.mweb_tx.outputs[0].amount, tx_result->fee / 2 + tx_result->fee % 2);
    BOOST_CHECK_EQUAL(amount2 - *tx.mweb_tx.outputs[1].amount, tx_result->fee / 2);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_CHECK(tx.mweb_tx.GetPegOutCoins().empty());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue(),
        *tx.mweb_tx.outputs[0].amount + *tx.mweb_tx.outputs[1].amount + mweb_fee);
}

// MWEB funds two LTC recipients; no change; the recipients split the fee.
BOOST_AUTO_TEST_CASE(MultipleLTCRecipientsFromMWEBSplitFeeWithoutChange)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient1 = NewDestination(OutputType::BECH32);
    const auto recipient2 = NewDestination(OutputType::BECH32);
    const CAmount amount1 = 2 * COIN;
    const CAmount amount2 = mweb_coin.GetValue() - amount1;

    auto tx_result = BuildTx(
        {
            {recipient1, amount1, true},
            {recipient2, amount2, true},
        },
        {mweb_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.outputs.empty());

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 2U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient1);
    BOOST_CHECK(GenericAddress(pegouts[1].GetScriptPubKey()) == recipient2);
    BOOST_CHECK_EQUAL(amount1 - pegouts[0].GetAmount(), tx_result->fee / 2 + tx_result->fee % 2);
    BOOST_CHECK_EQUAL(amount2 - pegouts[1].GetAmount(), tx_result->fee / 2);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue(),
        pegouts[0].GetAmount() + pegouts[1].GetAmount() + mweb_fee);
}

// LTC and MWEB fund two LTC recipients; no change; the recipients split the fee.
BOOST_AUTO_TEST_CASE(MultipleLTCRecipientsFromLTCAndMWEBSplitFeeWithoutChange)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient1 = NewDestination(OutputType::BECH32);
    const auto recipient2 = NewDestination(OutputType::BECH32);
    const CAmount amount1 = 5 * COIN;
    const CAmount amount2 = ltc_coin.GetValue() + mweb_coin.GetValue() - amount1;

    auto tx_result = BuildTx(
        {
            {recipient1, amount1, true},
            {recipient2, amount2, true},
        },
        {ltc_coin, mweb_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.outputs.empty());

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 2U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient1);
    BOOST_CHECK(GenericAddress(pegouts[1].GetScriptPubKey()) == recipient2);
    BOOST_CHECK_EQUAL(amount1 - pegouts[0].GetAmount(), tx_result->fee / 2 + tx_result->fee % 2);
    BOOST_CHECK_EQUAL(amount2 - pegouts[1].GetAmount(), tx_result->fee / 2);

    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_GT(pegins[0].GetAmount(), 0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue() + pegins[0].GetAmount(),
        pegouts[0].GetAmount() + pegouts[1].GetAmount() + mweb_fee);
}

// LTC funds one LTC recipient; custom LTC change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromLTCWithCustomLTCChangeBuildsLTCTransaction)
{
    const auto recipient = NewDestination(OutputType::BECH32);
    const auto change = NewDestination(OutputType::BECH32);

    auto tx_result = BuildTx(
        {{recipient, 2 * COIN, false}},
        change,
        true);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 2U);
    BOOST_REQUIRE(tx_result->change_pos.IsLTC());
    const size_t change_pos = tx_result->change_pos.ToLTC();
    BOOST_REQUIRE_LT(change_pos, tx.vout.size());
    BOOST_CHECK(GenericAddress(tx.vout[change_pos].scriptPubKey) == change);
    const size_t recipient_pos = change_pos == 0 ? 1 : 0;
    BOOST_CHECK(GenericAddress(tx.vout[recipient_pos].scriptPubKey) == recipient);
    BOOST_CHECK_EQUAL(tx.vout[recipient_pos].nValue, 2 * COIN);
    BOOST_CHECK_GT(tx.vout[change_pos].nValue, 0);
    BOOST_CHECK(tx.mweb_tx.IsNull());
}

// LTC funds one MWEB recipient; custom MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromLTCWithCustomMWEBChangeBuildsPegin)
{
    const auto recipient = NewDestination(OutputType::MWEB);
    const auto change = NewDestination(OutputType::MWEB);

    auto [wtx, tx] = AddTx(
        {{recipient, 5 * COIN, false}},
        {},
        change);

    ExpectInputs(*wtx, 1, 0);
    ExpectOutputs(*wtx, 1, 2);

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 2U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient);
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[1].address) == change);
    BOOST_CHECK_EQUAL(*tx.mweb_tx.outputs[0].amount, 5 * COIN);
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        pegins[0].GetAmount(),
        *tx.mweb_tx.outputs[0].amount + *tx.mweb_tx.outputs[1].amount + mweb_fee);
}

// MWEB funds one MWEB recipient; custom MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromMWEBWithCustomMWEBChangeBuildsMWEBTransaction)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::MWEB);
    const auto change = NewDestination(OutputType::MWEB);

    auto [wtx, tx] = AddTx(
        {{recipient, 2 * COIN, false}},
        {mweb_coin},
        change);

    ExpectInputs(*wtx, 0, 1);
    ExpectOutputs(*wtx, 0, 2);
    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 2U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[1].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient);
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[1].address) == change);
    BOOST_CHECK_EQUAL(*tx.mweb_tx.outputs[0].amount, 2 * COIN);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_CHECK(tx.mweb_tx.GetPegOutCoins().empty());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue(),
        *tx.mweb_tx.outputs[0].amount + *tx.mweb_tx.outputs[1].amount + mweb_fee);
}

// MWEB funds one LTC recipient; custom MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromMWEBWithCustomMWEBChangeBuildsPegout)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::BECH32);
    const auto change = NewDestination(OutputType::MWEB);

    auto [wtx, tx] = AddTx(
        {{recipient, 1 * COIN, false}},
        {mweb_coin},
        change);

    ExpectInputs(*wtx, 0, 1);
    ExpectOutputs(*wtx, 0, 1);
    BOOST_CHECK(tx.vin.empty());
    BOOST_CHECK(tx.vout.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == change);

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient);
    BOOST_CHECK_EQUAL(pegouts[0].GetAmount(), 1 * COIN);
    BOOST_CHECK(tx.mweb_tx.GetPegIns().empty());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue(),
        *tx.mweb_tx.outputs[0].amount + pegouts[0].GetAmount() + mweb_fee);
}

// LTC and MWEB fund one LTC recipient; custom MWEB change; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromLTCAndMWEBWithCustomMWEBChangeBuildsPeginPegout)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::BECH32);
    const auto change = NewDestination(OutputType::MWEB);

    auto [wtx, tx] = AddTx(
        {{recipient, 1 * COIN, false}},
        {ltc_coin, mweb_coin},
        change);

    ExpectInputs(*wtx, 1, 1);
    ExpectOutputs(*wtx, 1, 1);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == change);

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient);
    BOOST_CHECK_EQUAL(pegouts[0].GetAmount(), 1 * COIN);
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue() + pegins[0].GetAmount(),
        *tx.mweb_tx.outputs[0].amount + pegouts[0].GetAmount() + mweb_fee);
}

// LTC and MWEB fund one LTC recipient; uneconomic MWEB change is omitted; the sender pays the fee.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromLTCAndMWEBDropsUneconomicChange)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::BECH32);
    const CAmount amount = ltc_coin.GetValue() + mweb_coin.GetValue() - 49'000;

    auto tx_result = BuildTx(
        {{recipient, amount, false}},
        {ltc_coin, mweb_coin},
        std::nullopt,
        false);
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.outputs.empty());

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient);
    BOOST_CHECK_EQUAL(pegouts[0].GetAmount(), amount);

    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_GT(pegins[0].GetAmount(), 0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue() + pegins[0].GetAmount(),
        pegouts[0].GetAmount() + mweb_fee);
}

// MWEB funds one recipient on either layer; uneconomic change is omitted and added to the kernel fee.
BOOST_AUTO_TEST_CASE(SingleRecipientFromMWEBDropsUneconomicChange)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));

    for (const OutputType recipient_type : {OutputType::MWEB, OutputType::BECH32}) {
        const auto recipient = NewDestination(recipient_type);

        // Fee subtraction shows the exact fee without change.
        const auto exact = BuildTx({{recipient, mweb_coin.GetValue(), true}}, {mweb_coin}, std::nullopt, false);
        BOOST_REQUIRE(exact);
        BOOST_REQUIRE(exact->change_pos.IsNull());

        const CAmount excess{1'000}; // Less than the fee for an MWEB change output
        const CAmount amount = mweb_coin.GetValue() - exact->fee - excess;
        for (const bool sign : {false, true}) {
            const auto tx_result = BuildTx({{recipient, amount, false}}, {mweb_coin}, std::nullopt, sign);
            BOOST_REQUIRE_MESSAGE(tx_result, util::ErrorString(tx_result).original);
            BOOST_CHECK(tx_result->change_pos.IsNull());
            BOOST_REQUIRE_EQUAL(tx_result->recipient_amounts.size(), 1U);
            BOOST_CHECK_EQUAL(tx_result->recipient_amounts[0], amount);
            BOOST_CHECK_EQUAL(tx_result->fee, exact->fee + excess);
            BOOST_REQUIRE_EQUAL(tx_result->tx.mweb_tx.kernels.size(), 1U);
            BOOST_CHECK_EQUAL(tx_result->tx.mweb_tx.kernels.front().fee.value_or(0), tx_result->fee);
        }
    }
}

// Mixed inputs that would create a negative peg-in are rejected before signing.
BOOST_AUTO_TEST_CASE(MixedInputsRejectNegativePegin)
{
    const auto mweb_source = NewDestination(OutputType::MWEB);
    AddTx({{mweb_source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_source = NewDestination(OutputType::BECH32);
    AddTx({{ltc_source, 30'000, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    BOOST_REQUIRE_EQUAL(ltc_coin.GetValue(), 30'000);
    const auto recipient = NewDestination(OutputType::BECH32);
    const CAmount amount = ltc_coin.GetValue() + mweb_coin.GetValue();

    auto tx_result = BuildTx(
        {{recipient, amount, true}},
        {ltc_coin, mweb_coin},
        std::nullopt,
        false);

    BOOST_REQUIRE(!tx_result);
    BOOST_CHECK_EQUAL(
        util::ErrorString(tx_result).original,
        "The transaction amount is too small to pay the fee");
}

// Mixed inputs that would create a dust peg-in are rejected before signing.
BOOST_AUTO_TEST_CASE(MixedInputsRejectDustPegin)
{
    const auto mweb_source = NewDestination(OutputType::MWEB);
    AddTx({{mweb_source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_source = NewDestination(OutputType::BECH32);
    AddTx({{ltc_source, 32'800, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    BOOST_REQUIRE_EQUAL(ltc_coin.GetValue(), 32'800);
    const auto recipient = NewDestination(OutputType::BECH32);
    const CAmount amount = ltc_coin.GetValue() + mweb_coin.GetValue();

    auto tx_result = BuildTx(
        {{recipient, amount, true}},
        {ltc_coin, mweb_coin},
        std::nullopt,
        false);

    BOOST_REQUIRE(!tx_result);
    BOOST_CHECK_EQUAL(
        util::ErrorString(tx_result).original,
        "The transaction amount is too small to send after the fee has been deducted");
}

// MWEB outputs have no dust limit, but an amount of 0 is rejected, also when only the fee makes it 0.
BOOST_AUTO_TEST_CASE(MWEBRecipientRejectsZeroAmount)
{
    AddTx({{NewDestination(OutputType::MWEB), 5 * COIN, false}}, {}, std::nullopt);
    const auto recipient = NewDestination(OutputType::MWEB);

    const auto zero = CreateTransaction(m_wallet, {{recipient, 0, false}}, /*change_pos=*/-1, CCoinControl{}, std::nullopt, std::nullopt, /*sign=*/false);
    BOOST_REQUIRE(!zero);
    BOOST_CHECK_EQUAL(util::ErrorString(zero).original, "Transaction amount too small");

    const auto one_coin = BuildTx({{recipient, COIN, true}}, std::nullopt, /*sign=*/false);
    BOOST_REQUIRE(one_coin);

    const auto only_fee = BuildTx({{recipient, one_coin->fee, true}}, std::nullopt, /*sign=*/false);
    BOOST_REQUIRE(!only_fee);
    BOOST_CHECK_EQUAL(
        util::ErrorString(only_fee).original,
        "The transaction amount is too small to send after the fee has been deducted");

    const auto one_litoshi = BuildTx({{recipient, one_coin->fee + 1, true}}, std::nullopt, /*sign=*/false);
    BOOST_REQUIRE_MESSAGE(one_litoshi, util::ErrorString(one_litoshi).original);
    BOOST_CHECK_EQUAL(one_litoshi->recipient_amounts.at(0), 1);
}

// Mixed inputs that leave a spendable peg-in above the dust boundary build successfully.
BOOST_AUTO_TEST_CASE(MixedInputsBuildSmallValidPegin)
{
    const auto mweb_source = NewDestination(OutputType::MWEB);
    AddTx({{mweb_source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_source = NewDestination(OutputType::BECH32);
    AddTx({{ltc_source, 40'000, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    BOOST_REQUIRE_EQUAL(ltc_coin.GetValue(), 40'000);
    const auto recipient = NewDestination(OutputType::BECH32);
    const CAmount amount = ltc_coin.GetValue() + mweb_coin.GetValue();

    auto tx_result = BuildTx(
        {{recipient, amount, true}},
        {ltc_coin, mweb_coin},
        std::nullopt,
        false);
    if (!tx_result) {
        BOOST_FAIL(util::ErrorString(tx_result).original);
    }

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.outputs.empty());

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));
    BOOST_CHECK_GT(pegins[0].GetAmount(), 0);

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient);
    BOOST_CHECK_EQUAL(amount - pegouts[0].GetAmount(), tx_result->fee);
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue() + pegins[0].GetAmount(),
        pegouts[0].GetAmount() + mweb_fee);
}

// LTC and MWEB fund one LTC recipient; fractional layer fees round independently.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromLTCAndMWEBAtFractionalFeeRateBuildsPeginPegout)
{
    const auto source = NewDestination(OutputType::MWEB);
    AddTx({{source, 5 * COIN, false}}, {}, std::nullopt);

    const auto ltc_coin = SmallestCoin(AvailableLTCCoins());
    const auto mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const auto recipient = NewDestination(OutputType::BECH32);

    CCoinControl coin_control;
    coin_control.m_feerate = CFeeRate{10'100};
    coin_control.Select(ltc_coin.GetID());
    coin_control.Select(mweb_coin.GetID());

    auto tx_result = WITH_LOCK(
        m_wallet.cs_wallet,
        return TxBuilder::New(m_wallet, coin_control, {{recipient, 1 * COIN, false}}, std::nullopt)
            ->Build(std::nullopt, std::nullopt, false));
    BOOST_REQUIRE(tx_result);

    const auto& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsMWEB());
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);

    const auto pegins = tx.mweb_tx.GetPegIns();
    BOOST_REQUIRE_EQUAL(pegins.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, pegins[0].GetAmount());
    BOOST_CHECK(tx.vout[0].scriptPubKey == GetScriptForPegin(pegins[0].GetKernelID()));

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient);
    BOOST_CHECK_EQUAL(pegouts[0].GetAmount(), 1 * COIN);

    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(
        mweb_coin.GetValue() + pegins[0].GetAmount(),
        *tx.mweb_tx.outputs[0].amount + pegouts[0].GetAmount() + mweb_fee);
    BOOST_CHECK_EQUAL(
        tx_result->fee,
        ltc_coin.GetValue() - pegins[0].GetAmount() + mweb_fee);
}

// LTC and MWEB fund one MWEB recipient; no change; the recipient pays the fee.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromLTCAndMWEBSubtractsFeeWithoutChange)
{
    const CTxDestination existing_mweb_addr = NewDestination(OutputType::MWEB);
    AddTx({{existing_mweb_addr, 5 * COIN, false}}, {}, std::nullopt);

    const AnyWalletUTXO ltc_coin = SmallestCoin(AvailableLTCCoins());
    const AnyWalletUTXO mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const CTxDestination recipient_addr = NewDestination(OutputType::MWEB);

    const CAmount selected_value = ltc_coin.GetValue() + mweb_coin.GetValue();
    auto tx_result = BuildTx({{recipient_addr, selected_value, true}}, {ltc_coin, mweb_coin}, std::nullopt, true);
    BOOST_REQUIRE(tx_result);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_REQUIRE(tx_result->change_pos.IsNull());
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.GetPeginAmount().has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_REQUIRE(!tx.mweb_tx.kernels.empty());

    const CAmount pegin_amount = *tx.mweb_tx.GetPeginAmount();
    const CAmount recipient_amount = *tx.mweb_tx.outputs[0].amount;
    const CAmount mweb_fee = tx.mweb_tx.kernels.front().fee.value_or(0);
    BOOST_CHECK_EQUAL(tx.vout.back().nValue, pegin_amount);
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient_addr);
    BOOST_CHECK_EQUAL(mweb_coin.GetValue() + pegin_amount, recipient_amount + mweb_fee);
}

// LTC funds one MWEB recipient; custom LTC change; builds a peg-in/pegout.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromLTCWithCustomLTCChangeBuildsPeginPegout)
{
    const CTxDestination recipient_addr = NewDestination(OutputType::MWEB);
    const CTxDestination ltc_change = NewDestination(OutputType::BECH32);

    auto tx_result = BuildTx({{recipient_addr, 5 * COIN, false}}, ltc_change, true);
    BOOST_REQUIRE(tx_result);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_REQUIRE(!tx.vin.empty());
    BOOST_CHECK(tx.mweb_tx.inputs.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient_addr);

    BOOST_REQUIRE(tx_result->change_pos.IsPegout());
    BOOST_CHECK_EQUAL(tx_result->change_pos.ToPegout().idx, 0U);

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == ltc_change);
    BOOST_CHECK_GT(pegouts[0].GetAmount(), 0);

    BOOST_REQUIRE(!tx.vout.empty());
    BOOST_CHECK(tx.vout.back().scriptPubKey.IsMWEBPegin());
    BOOST_REQUIRE(tx.mweb_tx.GetPeginAmount().has_value());
    BOOST_CHECK_EQUAL(tx.vout.back().nValue, *tx.mweb_tx.GetPeginAmount());
    BOOST_CHECK_GT(*tx.mweb_tx.GetPeginAmount(), tx.mweb_tx.outputs[0].amount.value_or(0) + pegouts[0].GetAmount());
}

// MWEB funds one MWEB recipient; custom LTC change; builds a pegout.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromMWEBWithCustomLTCChangeBuildsPegout)
{
    const CTxDestination existing_mweb_addr = NewDestination(OutputType::MWEB);
    AddTx({{existing_mweb_addr, 5 * COIN, false}}, {}, std::nullopt);

    const AnyWalletUTXO mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const CTxDestination recipient_addr = NewDestination(OutputType::MWEB);
    const CTxDestination ltc_change = NewDestination(OutputType::BECH32);

    auto tx_result = BuildTx({{recipient_addr, 2 * COIN, false}}, {mweb_coin}, ltc_change, true);
    BOOST_REQUIRE(tx_result);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_CHECK(tx.vin.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient_addr);

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == ltc_change);
    BOOST_CHECK_GT(pegouts[0].GetAmount(), 0);
    BOOST_REQUIRE(tx_result->change_pos.IsPegout());
    BOOST_CHECK_EQUAL(tx_result->change_pos.ToPegout().idx, 0U);
}

// A selected LTC input funds one MWEB recipient and builds a peg-in.
BOOST_AUTO_TEST_CASE(SelectedLTCInputForSingleMWEBRecipientBuildsPegin)
{
    const AnyWalletUTXO ltc_coin = SmallestCoin(AvailableLTCCoins());
    const CTxDestination recipient_addr = NewDestination(OutputType::MWEB);

    auto tx_result = BuildTx({{recipient_addr, 5 * COIN, false}}, {ltc_coin}, std::nullopt, true);
    BOOST_REQUIRE(tx_result);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.inputs.empty());
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(tx.vout.back().scriptPubKey.IsMWEBPegin());
    BOOST_REQUIRE(tx_result->change_pos.IsMWEB());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 2U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient_addr);
}

// LTC and MWEB fund one MWEB recipient; custom LTC change; builds a peg-in/pegout.
BOOST_AUTO_TEST_CASE(SingleMWEBRecipientFromLTCAndMWEBWithCustomLTCChangeBuildsPeginPegout)
{
    const CTxDestination existing_mweb_addr = NewDestination(OutputType::MWEB);
    AddTx({{existing_mweb_addr, 1 * COIN, false}}, {}, std::nullopt);

    const AnyWalletUTXO mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const CTxDestination recipient_addr = NewDestination(OutputType::MWEB);
    const CTxDestination ltc_change = NewDestination(OutputType::BECH32);

    auto tx_result = BuildTx({{recipient_addr, 20 * COIN, false}}, {mweb_coin}, ltc_change, true, /*allow_other_inputs=*/true);
    BOOST_REQUIRE(tx_result);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_REQUIRE(!tx.vin.empty());
    BOOST_REQUIRE_GE(tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == recipient_addr);

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == ltc_change);
    BOOST_REQUIRE(tx_result->change_pos.IsPegout());
    BOOST_CHECK_EQUAL(tx_result->change_pos.ToPegout().idx, 0U);

    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(tx.vout.back().scriptPubKey.IsMWEBPegin());
    BOOST_REQUIRE(tx.mweb_tx.GetPeginAmount().has_value());
    BOOST_CHECK_EQUAL(tx.vout.back().nValue, *tx.mweb_tx.GetPeginAmount());
}

// MWEB funds one LTC recipient; custom LTC change; builds two pegouts.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromMWEBWithCustomLTCChangeBuildsPegout)
{
    const CTxDestination existing_mweb_addr = NewDestination(OutputType::MWEB);
    AddTx({{existing_mweb_addr, 5 * COIN, false}}, {}, std::nullopt);

    const AnyWalletUTXO mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const CTxDestination recipient_addr = NewDestination(OutputType::BECH32);
    const CTxDestination ltc_change = NewDestination(OutputType::BECH32);

    auto tx_result = BuildTx({{recipient_addr, 1 * COIN, false}}, {mweb_coin}, ltc_change, true);
    BOOST_REQUIRE(tx_result);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_CHECK(tx.vin.empty());
    BOOST_REQUIRE_EQUAL(tx.mweb_tx.inputs.size(), 1U);
    BOOST_CHECK(tx.mweb_tx.outputs.empty());

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 2U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient_addr);
    BOOST_CHECK(GenericAddress(pegouts[1].GetScriptPubKey()) == ltc_change);
    BOOST_REQUIRE(tx_result->change_pos.IsPegout());
    BOOST_CHECK_EQUAL(tx_result->change_pos.ToPegout().idx, 1U);
}

// LTC funds one LTC recipient; custom MWEB change; builds a peg-in/pegout.
BOOST_AUTO_TEST_CASE(SingleLTCRecipientFromLTCWithCustomMWEBChangeBuildsPeginPegout)
{
    const CTxDestination recipient_addr = NewDestination(OutputType::BECH32);
    const CTxDestination mweb_change = NewDestination(OutputType::MWEB);

    auto tx_result = BuildTx({{recipient_addr, 1 * COIN, false}}, mweb_change, true);
    BOOST_REQUIRE(tx_result);

    const CMutableTransaction& tx = tx_result->tx;
    BOOST_REQUIRE(!tx.vin.empty());
    BOOST_REQUIRE(tx_result->change_pos.IsMWEB());

    BOOST_REQUIRE_EQUAL(tx.vout.size(), 1U);
    BOOST_CHECK(tx.vout.back().scriptPubKey.IsMWEBPegin());

    const auto pegouts = tx.mweb_tx.GetPegOutCoins();
    BOOST_REQUIRE_EQUAL(pegouts.size(), 1U);
    BOOST_CHECK(GenericAddress(pegouts[0].GetScriptPubKey()) == recipient_addr);

    BOOST_REQUIRE_EQUAL(tx.mweb_tx.outputs.size(), 1U);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].address.has_value());
    BOOST_CHECK(GenericAddress(*tx.mweb_tx.outputs[0].address) == mweb_change);
    BOOST_REQUIRE(tx.mweb_tx.outputs[0].amount.has_value());
    BOOST_CHECK_GT(*tx.mweb_tx.outputs[0].amount, 0);
}

// MWEB change remains identifiable when the recipient and change use the same address.
BOOST_AUTO_TEST_CASE(MWEBChangePositionTracksChangeWhenAddressMatchesRecipient)
{
    const CTxDestination shared_mweb_addr = NewDestination(OutputType::MWEB);

    // Create an MWEB coin that we can spend in the next transaction.
    AddTx({{shared_mweb_addr, 5 * COIN, false}}, {}, std::nullopt);

    constexpr CAmount RECIPIENT_AMOUNT{2 * COIN};
    std::vector<CRecipient> recipients{{shared_mweb_addr, RECIPIENT_AMOUNT, false}};
    auto tx_result = BuildTx(recipients, shared_mweb_addr, true);
    BOOST_REQUIRE(tx_result);
    BOOST_REQUIRE(tx_result->change_pos.IsMWEB());
    BOOST_REQUIRE(tx_result->change_pos.ToMWEB().hash.has_value());

    const mw::Hash& change_output_id = *tx_result->change_pos.ToMWEB().hash;
    const auto change_output_iter = std::find_if(
        tx_result->tx.mweb_tx.outputs.cbegin(), tx_result->tx.mweb_tx.outputs.cend(),
        [&change_output_id](const mw::MutableOutput& output) {
            const std::optional<mw::Hash> output_id = output.CalcOutputID();
            return output_id.has_value() && *output_id == change_output_id;
        }
    );

    BOOST_REQUIRE(change_output_iter != tx_result->tx.mweb_tx.outputs.cend());
    BOOST_REQUIRE(change_output_iter->amount.has_value());
    BOOST_CHECK(*change_output_iter->amount > RECIPIENT_AMOUNT);

    std::vector<mw::Hash> sorted_output_ids;
    for (const mw::MutableOutput& output : tx_result->tx.mweb_tx.outputs) {
        const std::optional<mw::Hash> output_id = output.CalcOutputID();
        BOOST_REQUIRE(output_id.has_value());
        sorted_output_ids.push_back(*output_id);
    }

    std::sort(sorted_output_ids.begin(), sorted_output_ids.end());
    BOOST_REQUIRE_LT(tx_result->change_pos.ToMWEB().idx, sorted_output_ids.size());
    BOOST_CHECK(sorted_output_ids[tx_result->change_pos.ToMWEB().idx] == change_output_id);
}

// A sent external MWEB output retains its stealth address in wallet metadata.
BOOST_AUTO_TEST_CASE(MWEBSentExternalOutputKeepsRecipientAddress)
{
    const StealthAddress recipient_addr = StealthAddress::Random();
    auto [wtx, mtx] = AddTx({{recipient_addr, 5 * COIN, false}}, {}, std::nullopt);

    const auto recipient_output = std::find_if(
        mtx.mweb_tx.outputs.cbegin(), mtx.mweb_tx.outputs.cend(),
        [&](const mw::MutableOutput& output) {
            return output.address.has_value() && *output.address == recipient_addr;
        }
    );
    BOOST_REQUIRE(recipient_output != mtx.mweb_tx.outputs.cend());

    const std::optional<mw::Hash> output_id = recipient_output->CalcOutputID();
    BOOST_REQUIRE(output_id.has_value());

    const mw::WalletCoin coin = GetMWEBWalletCoin(*output_id);
    BOOST_REQUIRE(coin.address.has_value());
    BOOST_CHECK(*coin.address == recipient_addr);

    const CTxDestination extracted_dest = ExtractDestinationForOutput(*wtx, *output_id);
    BOOST_CHECK(extracted_dest == CTxDestination{recipient_addr});
}

// MWEB outputs use the scan-derived sender-key sequence.
BOOST_AUTO_TEST_CASE(MWEBSenderKeysUseScanDerivedSequence)
{
    const mw::Keychain::Ptr keychain = ActiveMWEBKeychain();
    std::vector<CRecipient> recipients{
        {NewDestination(OutputType::MWEB), 1 * COIN, false},
        {NewDestination(OutputType::MWEB), 2 * COIN, false},
    };

    auto tx_result = BuildTx(recipients, std::nullopt, true);
    BOOST_REQUIRE(tx_result);
    BOOST_REQUIRE_GE(tx_result->tx.mweb_tx.outputs.size(), recipients.size());

    std::set<PublicKey> expected_sender_pubkeys;
    for (size_t i = 0; i < tx_result->tx.mweb_tx.outputs.size(); ++i) {
        expected_sender_pubkeys.insert(PublicKey::From(keychain->GetSenderSigningKey(i)));
    }

    for (const mw::MutableOutput& output : tx_result->tx.mweb_tx.outputs) {
        BOOST_REQUIRE(output.sender_pubkey.has_value());
        BOOST_CHECK_EQUAL(expected_sender_pubkeys.erase(*output.sender_pubkey), 1U);
    }

    BOOST_CHECK(expected_sender_pubkeys.empty());
}

// Wallet PSBT filling signs and finalizes an unsigned peg-in.
BOOST_AUTO_TEST_CASE(PSBTPeginFillSignFinalize)
{
    LOCK(m_wallet.cs_wallet);
    const CTxDestination recipient_addr = NewDestination(OutputType::MWEB);

    auto tx_result = BuildTx({{recipient_addr, 5 * COIN, false}}, std::nullopt, /*sign=*/false);
    BOOST_REQUIRE(tx_result);
    BOOST_REQUIRE(!tx_result->tx.vin.empty());
    BOOST_REQUIRE(!tx_result->tx.mweb_tx.outputs.empty());

    PartiallySignedTransaction psbt(tx_result->tx, 2);

    bool complete = false;
    BOOST_REQUIRE_EQUAL(TransactionError::OK, FillPSBTWithWallet(psbt, complete, /*sign=*/false, /*bip32derivs=*/true));
    BOOST_CHECK(!complete);
    BOOST_REQUIRE_EQUAL(TransactionError::OK, FillPSBTWithWallet(psbt, complete, /*sign=*/true, /*bip32derivs=*/false));
    BOOST_CHECK(complete);
    BOOST_REQUIRE(psbt.IsComplete());

    // FinalizePSBT internally re-verifies the MWEB transaction and all scripts.
    util::Result<CMutableTransaction> final_tx = FinalizePSBT(psbt);
    BOOST_REQUIRE(final_tx);

    // The peg-in script committed to the finalized kernel.
    BOOST_REQUIRE(!final_tx->vout.empty());
    mw::Hash pegin_kernel_id;
    BOOST_REQUIRE(final_tx->vout.back().scriptPubKey.IsMWEBPegin(&pegin_kernel_id));
    BOOST_CHECK(!pegin_kernel_id.IsZero());
    BOOST_REQUIRE(!final_tx->mweb_tx.kernels.empty());
    BOOST_REQUIRE(final_tx->mweb_tx.kernels[0].GetKernelID().has_value());
    BOOST_CHECK(pegin_kernel_id == *final_tx->mweb_tx.kernels[0].GetKernelID());

    // Every MWEB output belongs to this wallet (recipient + change); the
    // signing stage must have staged wallet coins for them. Staged coins only
    // become queryable once saved, which normally happens at commit time.
    std::set<mw::Hash> output_ids;
    for (const mw::MutableOutput& output : final_tx->mweb_tx.outputs) {
        const std::optional<mw::Hash> output_id = output.CalcOutputID();
        BOOST_REQUIRE(output_id.has_value());
        output_ids.insert(*output_id);
    }
    BOOST_REQUIRE(MWEBWallet().SaveStagedCoinsToWallet(output_ids));
    for (const mw::MutableOutput& output : final_tx->mweb_tx.outputs) {
        const std::optional<mw::Hash> output_id = output.CalcOutputID();
        BOOST_REQUIRE(output_id.has_value());
        BOOST_REQUIRE(output.amount.has_value());
        const mw::WalletCoin coin = GetMWEBWalletCoin(*output_id);
        BOOST_CHECK_EQUAL(coin.amount, *output.amount);
    }
}

// Wallet PSBT filling signs and finalizes an unsigned pure MWEB spend.
BOOST_AUTO_TEST_CASE(PSBTPureMWEBSpendFillSignFinalize)
{
    const CTxDestination existing_mweb_addr = NewDestination(OutputType::MWEB);
    AddTx({{existing_mweb_addr, 5 * COIN, false}}, {}, std::nullopt);

    const AnyWalletUTXO mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    const CTxDestination recipient_addr = NewDestination(OutputType::MWEB);
    auto tx_result = BuildTx({{recipient_addr, 2 * COIN, false}}, {mweb_coin}, std::nullopt, /*sign=*/false);
    BOOST_REQUIRE(tx_result);
    BOOST_REQUIRE_EQUAL(tx_result->tx.mweb_tx.inputs.size(), 1U);
    BOOST_REQUIRE(!tx_result->tx.mweb_tx.IsFinal());

    PartiallySignedTransaction psbt(tx_result->tx, 2);

    bool complete = false;
    BOOST_REQUIRE_EQUAL(TransactionError::OK, FillPSBTWithWallet(psbt, complete, /*sign=*/true, /*bip32derivs=*/false));
    BOOST_CHECK(complete);
    BOOST_REQUIRE_EQUAL(psbt.inputs.size(), 1U);
    BOOST_REQUIRE(psbt.inputs[0].mweb_sig.has_value());
    BOOST_CHECK(PSBTInputSignedAndVerified(psbt, 0, nullptr));

    util::Result<CMutableTransaction> final_tx = FinalizePSBT(psbt);
    BOOST_REQUIRE(final_tx);
    BOOST_CHECK(final_tx->mweb_tx.IsFinal());
    BOOST_CHECK(CTransaction(*final_tx).IsMWEBOnly());
}

// A wallet can tell how many inputs of a PSBT it could sign. That has to include
// its MWEB inputs, also while it is locked and can't derive their spend keys.
BOOST_AUTO_TEST_CASE(PSBTSignableMWEBInputsAreCounted)
{
    AddTx({{NewDestination(OutputType::MWEB), 5 * COIN, false}}, {}, std::nullopt);
    const AnyWalletUTXO mweb_coin = SmallestCoin(AvailableCoinsByType(OutputType::MWEB));
    auto tx_result = BuildTx({{NewDestination(OutputType::MWEB), 2 * COIN, false}}, {mweb_coin}, std::nullopt, /*sign=*/false);
    BOOST_REQUIRE(tx_result);

    PartiallySignedTransaction psbt(tx_result->tx);
    const auto count = [&psbt](CWallet& wallet, bool sign) {
        LOCK(wallet.cs_wallet);
        bool complete = false;
        size_t n_signed = 0;
        BOOST_REQUIRE_EQUAL(TransactionError::OK, wallet.FillPSBT(psbt, complete, SIGHASH_ALL, sign, /*bip32derivs=*/false, &n_signed));
        return n_signed;
    };

    CWallet other(m_node.chain.get(), "", m_args, CreateMockWalletDatabase());
    BOOST_REQUIRE(other.LoadWallet() == DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(count(other, /*sign=*/false), 0U);
    BOOST_CHECK_EQUAL(count(m_wallet, /*sign=*/false), 1U);

    const SecureString passphrase{"passphrase"};
    BOOST_REQUIRE(m_wallet.EncryptWallet(passphrase));
    BOOST_REQUIRE(m_wallet.IsLocked());
    BOOST_CHECK_EQUAL(count(m_wallet, /*sign=*/false), 1U);
    BOOST_CHECK_EQUAL(count(m_wallet, /*sign=*/true), 0U);

    BOOST_REQUIRE(m_wallet.Unlock(passphrase));
    BOOST_CHECK_EQUAL(count(m_wallet, /*sign=*/true), 1U);
    BOOST_CHECK_EQUAL(count(m_wallet, /*sign=*/false), 0U);
}

// Failed builds and exact spends return reserved MWEB change addresses; successful change consumes one address.
BOOST_AUTO_TEST_CASE(MWEBChangeReservationsFollowBuildOutcome)
{
    LOCK(m_wallet.cs_wallet);
    auto* internal = dynamic_cast<DescriptorScriptPubKeyMan*>(m_wallet.GetScriptPubKeyMan(OutputType::MWEB, true));
    BOOST_REQUIRE(internal);
    ReserveDestination reservation(&m_wallet, OutputType::MWEB);
    BOOST_REQUIRE(reservation.GetReservedDestination(true));
    reservation.ReturnDestination();
    const int32_t initial_index = WITH_LOCK(internal->cs_desc_man, return internal->GetWalletDescriptor().next_index);

    const auto source = SmallestCoin(AvailableLTCCoins());
    const auto recipient = StealthAddress::Random();
    CCoinControl control;
    control.Select(source.GetID());
    control.m_allow_other_inputs = false;
    control.m_change_type = OutputType::MWEB;
    auto exact = TxBuilder::New(m_wallet, control, {{recipient, source.GetValue(), true}}, std::nullopt)->Build(std::nullopt, std::nullopt, false);
    BOOST_REQUIRE(exact);
    BOOST_CHECK(exact->change_pos.IsNull());
    BOOST_CHECK_EQUAL(WITH_LOCK(internal->cs_desc_man, return internal->GetWalletDescriptor().next_index), initial_index);

    const CAmount max_fee = m_wallet.m_default_max_tx_fee;
    m_wallet.m_default_max_tx_fee = 0;
    auto failed = TxBuilder::New(m_wallet, control, {{recipient, COIN, false}}, std::nullopt)->Build(std::nullopt, std::nullopt, false);
    m_wallet.m_default_max_tx_fee = max_fee;
    BOOST_CHECK(!failed);
    BOOST_CHECK_EQUAL(WITH_LOCK(internal->cs_desc_man, return internal->GetWalletDescriptor().next_index), initial_index);

    auto successful = TxBuilder::New(m_wallet, control, {{recipient, COIN, false}}, std::nullopt)->Build(std::nullopt, std::nullopt, false);
    BOOST_REQUIRE(successful);
    BOOST_CHECK(successful->change_pos.IsMWEB());
    BOOST_CHECK_EQUAL(WITH_LOCK(internal->cs_desc_man, return internal->GetWalletDescriptor().next_index), initial_index + 1);
}

// Comparing signed peg-ins must use one MWEB change key and return the unused transparent key.
BOOST_AUTO_TEST_CASE(MWEBChangeWithPartialSpendAvoidance)
{
    LOCK(m_wallet.cs_wallet);
    auto* mweb = dynamic_cast<DescriptorScriptPubKeyMan*>(m_wallet.GetScriptPubKeyMan(OutputType::MWEB, true));
    auto* ltc = dynamic_cast<DescriptorScriptPubKeyMan*>(m_wallet.GetScriptPubKeyMan(OutputType::BECH32, true));
    BOOST_REQUIRE(mweb && ltc);

    // Reserve and return the next address so the descriptor has advanced past the reserved MWEB indices.
    ReserveDestination reservation(&m_wallet, OutputType::MWEB);
    const auto expected = reservation.GetReservedDestination(/*internal=*/true);
    BOOST_REQUIRE(expected);
    reservation.ReturnDestination();
    const auto mweb_index = WITH_LOCK(mweb->cs_desc_man, return mweb->GetWalletDescriptor().next_index);
    const auto ltc_index = WITH_LOCK(ltc->cs_desc_man, return ltc->GetWalletDescriptor().next_index);

    CCoinControl control;
    control.Select(SmallestCoin(AvailableLTCCoins()).GetID());
    control.m_change_type = OutputType::BECH32;
    control.m_avoid_partial_spends = false;
    auto result = CreateTransaction(m_wallet, {{StealthAddress::Random(), COIN, false}}, -1, control, std::nullopt, std::nullopt, /*sign=*/true);
    BOOST_REQUIRE(result);
    BOOST_REQUIRE(result->change_pos.IsMWEB());
    const auto& change_id = result->change_pos.ToMWEB().hash;
    BOOST_REQUIRE(change_id);
    const auto& outputs = result->tx.mweb_tx.outputs;
    const auto change = std::find_if(outputs.begin(), outputs.end(), [&](const mw::MutableOutput& output) {
        return output.CalcOutputID() == change_id;
    });
    BOOST_REQUIRE(change != outputs.end());
    BOOST_REQUIRE(change->address);
    BOOST_CHECK(GenericAddress(*change->address) == GenericAddress(*expected));
    BOOST_CHECK_EQUAL(WITH_LOCK(mweb->cs_desc_man, return mweb->GetWalletDescriptor().next_index), mweb_index + 1);
    BOOST_CHECK_EQUAL(WITH_LOCK(ltc->cs_desc_man, return ltc->GetWalletDescriptor().next_index), ltc_index);
}

// A wallet without an internal MWEB descriptor can make exact spends or use explicit change, but cannot invent automatic change.
BOOST_AUTO_TEST_CASE(MWEBChangeRequiresInternalDescriptorOnlyWhenNeeded)
{
    LOCK(m_wallet.cs_wallet);
    const auto source = SmallestCoin(AvailableLTCCoins());
    const auto recipient = StealthAddress::Random();
    auto* internal = m_wallet.GetScriptPubKeyMan(OutputType::MWEB, true);
    BOOST_REQUIRE(internal);
    m_wallet.DeactivateScriptPubKeyMan(internal->GetID(), OutputType::MWEB, true);

    auto exact = BuildTx({{recipient, source.GetValue(), true}}, {source}, std::nullopt, false);
    BOOST_REQUIRE(exact);
    BOOST_CHECK(exact->change_pos.IsNull());
    auto automatic = BuildTx({{recipient, COIN, false}}, {source}, std::nullopt, false);
    BOOST_CHECK(!automatic);
    auto custom = BuildTx({{recipient, COIN, false}}, {source}, NewDestination(OutputType::MWEB), false);
    BOOST_REQUIRE(custom);
    BOOST_CHECK(custom->change_pos.IsMWEB());
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace wallet
