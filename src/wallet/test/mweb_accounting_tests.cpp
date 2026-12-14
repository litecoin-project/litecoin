// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <interfaces/chain.h>
#include <key.h>
#include <mw/models/block/Block.h>
#include <mw/models/block/Header.h>
#include <mw/models/wallet/Coin.h>
#include <mweb/mweb_wallet.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <test_framework/TxBuilder.h>
#include <validation.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/txlist.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <vector>

namespace {

//! A wallet on top of the 100-block test chain. MWEB coins are recorded
//! directly, as the wallet would after rewinding an output with its keychain.
class MWEBAccountingTestingSetup : public TestChain100Setup
{
public:
    std::unique_ptr<interfaces::Chain> m_chain = interfaces::MakeChain(m_node);
    CWallet m_wallet;

    MWEBAccountingTestingSetup()
        : m_wallet(m_chain.get(), "", CreateMockWalletDatabase())
    {
        bool first_run;
        m_wallet.LoadWallet(first_run);
        {
            LOCK(cs_main);
            m_tip_height = ::ChainActive().Height();
            m_tip_hash = ::ChainActive().Tip()->GetBlockHash();
        }
        WITH_LOCK(m_wallet.cs_wallet, m_wallet.SetLastBlockProcessed(m_tip_height, m_tip_hash));
    }

    //! A confirmation in the active chain, `depth` blocks deep.
    CWalletTx::Confirmation Confirmed(int depth = 1) const
    {
        LOCK(cs_main);
        const int height = ::ChainActive().Height() - depth + 1;
        return {CWalletTx::Status::CONFIRMED, height, ::ChainActive()[height]->GetBlockHash(), 0};
    }

    static CWalletTx::Confirmation Unconfirmed()
    {
        return {CWalletTx::Status::UNCONFIRMED, 0, uint256(), 0};
    }

    static StealthAddress NewMWEBAddress()
    {
        return StealthAddress(PublicKey::From(SecretKey::Random()), PublicKey::From(SecretKey::Random()));
    }

    static CScript ExternalScript()
    {
        CKey key;
        key.MakeNewKey(true);
        return GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey()));
    }

    mw::Coin SaveMWEBCoin(const mw::Hash& output_id, CAmount amount, const StealthAddress& address)
    {
        mw::Coin coin;
        coin.address_index = 1;
        coin.amount = amount;
        coin.output_id = output_id;
        coin.address = address;
        m_wallet.GetMWWallet()->SaveToWallet({coin});
        return coin;
    }

    CWalletTx& AddPartialReceive(const mw::Hash& output_id, CAmount amount, const StealthAddress& address, const CWalletTx::Confirmation& confirm)
    {
        const mw::Coin coin = SaveMWEBCoin(output_id, amount, address);
        CWalletTx* wtx = m_wallet.AddToWallet(MakeTransactionRef(), boost::make_optional<MWEB::WalletTxInfo>(coin), confirm);
        BOOST_REQUIRE(wtx);
        return *wtx;
    }

    CWalletTx& AddWalletTx(CMutableTransaction tx, const CWalletTx::Confirmation& confirm, bool in_mempool = false)
    {
        CWalletTx* wtx = m_wallet.AddToWallet(MakeTransactionRef(std::move(tx)), boost::none, confirm);
        BOOST_REQUIRE(wtx);
        wtx->fInMempool = in_mempool;
        m_wallet.MarkDirty();
        return *wtx;
    }

    static CMutableTransaction MWEBOnly(const mw::Transaction::CPtr& mweb_tx)
    {
        CMutableTransaction tx;
        tx.mweb_tx = MWEB::Tx{mweb_tx};
        return tx;
    }

    //! A block on top of the test chain carrying `mweb_tx` as its extension
    //! block. The wallet does not validate blocks, so only the parts it reads
    //! are meaningful.
    CBlock BlockWith(const std::vector<CTransactionRef>& txs, const mw::Transaction::CPtr& mweb_tx) const
    {
        CBlock block;
        block.hashPrevBlock = m_tip_hash;
        block.nTime = ++m_next_time;
        block.vtx = txs;
        if (mweb_tx != nullptr) {
            // A block with an extension block always ends with its HogEx transaction.
            CMutableTransaction hogex;
            hogex.m_hogEx = true;
            hogex.vin.emplace_back(COutPoint{m_tip_hash, 1000});
            hogex.vout.emplace_back(0, CScript() << OP_TRUE);
            block.vtx.push_back(MakeTransactionRef(hogex));

            auto header = std::make_shared<mw::Header>(
                m_tip_height + 1, mw::Hash(), mw::Hash(), mw::Hash(),
                mweb_tx->GetKernelOffset(), mweb_tx->GetStealthOffset(), 0, 0);
            block.mweb_block = MWEB::Block{std::make_shared<mw::Block>(header, mweb_tx->GetBody())};
        }
        return block;
    }

    void Connect(const CBlock& block)
    {
        m_wallet.blockConnected(block, m_tip_height + 1);
    }

    CAmount Credit(const CWalletTx& wtx) const
    {
        LOCK(m_wallet.cs_wallet);
        return wtx.GetCredit(ISMINE_SPENDABLE);
    }

    CAmount Available(const CWalletTx& wtx) const
    {
        LOCK(m_wallet.cs_wallet);
        return wtx.GetAvailableCredit(/* fUseCache */ true, ISMINE_SPENDABLE);
    }

    std::vector<WalletTxRecord> History()
    {
        LOCK(m_wallet.cs_wallet);
        return TxList(m_wallet).ListAll(ISMINE_ALL);
    }

    const CWalletTx* FindByOutput(const mw::Hash& output_id) const
    {
        LOCK(m_wallet.cs_wallet);
        return m_wallet.FindWalletTx(output_id);
    }

    uint256 m_tip_hash;
    int m_tip_height{0};
    mutable uint32_t m_next_time{1};
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_accounting_tests, MWEBAccountingTestingSetup)

// An unmined full transaction sharing a confirmed output cannot take over its block-backed receive row.
BOOST_AUTO_TEST_CASE(UnminedMWEBBodyPreservesConfirmedPartialReceive)
{
    static constexpr CAmount RECEIVE_AMOUNT{6000000};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx full_tx = test::TxBuilder()
        .AddPeginKernel(RECEIVE_AMOUNT)
        .AddOutput(RECEIVE_AMOUNT, SecretKey::Random(), address)
        .Build();
    const mw::Hash output_id = full_tx.GetOutputs().front().GetOutput().GetOutputID();
    CWalletTx& partial = AddPartialReceive(output_id, RECEIVE_AMOUNT, address, Confirmed(6));
    CWalletTx& unmined = AddWalletTx(MWEBOnly(full_tx.GetTransaction()), Unconfirmed(), /* in_mempool */ true);

    BOOST_CHECK(partial.isConfirmed());
    BOOST_CHECK(!unmined.isConfirmed());
    BOOST_CHECK_EQUAL(WITH_LOCK(m_wallet.cs_wallet, return m_wallet.mapWallet.size()), 2U);
    BOOST_CHECK(FindByOutput(output_id) == &partial);
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, RECEIVE_AMOUNT);
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_untrusted_pending, 0);
    const std::vector<WalletTxRecord> history = History();
    BOOST_REQUIRE_EQUAL(history.size(), 1U);
    BOOST_CHECK_EQUAL(history.front().credit, RECEIVE_AMOUNT);
}

// Two stored transactions carrying one MWEB output produce one balance, coin, and receive history entry.
BOOST_AUTO_TEST_CASE(RepeatedMWEBOutputIsCreditedOnceAcrossWalletSurfaces)
{
    static constexpr CAmount RECEIVE_AMOUNT{5000000};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx receive_tx = test::TxBuilder()
        .AddPeginKernel(RECEIVE_AMOUNT)
        .AddOutput(RECEIVE_AMOUNT, SecretKey::Random(), address)
        .Build();
    const mw::Hash output_id = receive_tx.GetOutputs().front().GetOutput().GetOutputID();
    SaveMWEBCoin(output_id, RECEIVE_AMOUNT, address);

    CMutableTransaction first = MWEBOnly(receive_tx.GetTransaction());
    first.vout.emplace_back(1, ExternalScript());
    CMutableTransaction second = first;
    ++second.nLockTime;
    CWalletTx& first_wtx = AddWalletTx(std::move(first), Confirmed(6));
    CWalletTx& second_wtx = AddWalletTx(std::move(second), Confirmed(6));
    BOOST_CHECK(first_wtx.GetHash() != second_wtx.GetHash());

    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, RECEIVE_AMOUNT);
    BOOST_CHECK_EQUAL(Credit(first_wtx) + Credit(second_wtx), RECEIVE_AMOUNT);
    BOOST_CHECK_EQUAL(Available(first_wtx) + Available(second_wtx), RECEIVE_AMOUNT);
    const std::map<CTxDestination, CAmount> balances = m_wallet.GetAddressBalances();
    BOOST_REQUIRE(balances.count(CTxDestination{address}) > 0);
    BOOST_CHECK_EQUAL(balances.at(CTxDestination{address}), RECEIVE_AMOUNT);

    std::vector<COutputCoin> coins;
    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.AvailableCoins(coins);
    }
    BOOST_REQUIRE_EQUAL(coins.size(), 1U);
    BOOST_CHECK_EQUAL(coins.front().GetValue(), RECEIVE_AMOUNT);

    std::list<COutputEntry> received, sent;
    CAmount fee;
    size_t receive_entries{0};
    for (const CWalletTx* wtx : {&first_wtx, &second_wtx}) {
        wtx->GetAmounts(received, sent, fee, ISMINE_ALL);
        receive_entries += received.size();
    }
    BOOST_CHECK_EQUAL(receive_entries, 1U);

    const std::vector<WalletTxRecord> history = History();
    BOOST_REQUIRE_EQUAL(history.size(), 1U);
    BOOST_CHECK_EQUAL(history.front().credit, RECEIVE_AMOUNT);
}

// A sole MWEB claimant caches its credit; a competing claimant invalidates and bypasses the cache.
BOOST_AUTO_TEST_CASE(ContestedMWEBOutputDisablesCreditCaching)
{
    static constexpr CAmount RECEIVE_AMOUNT{7000000};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx receive_tx = test::TxBuilder()
        .AddPeginKernel(RECEIVE_AMOUNT)
        .AddOutput(RECEIVE_AMOUNT, SecretKey::Random(), address)
        .Build();
    SaveMWEBCoin(receive_tx.GetOutputs().front().GetOutput().GetOutputID(), RECEIVE_AMOUNT, address);
    CWalletTx& first_wtx = AddWalletTx(MWEBOnly(receive_tx.GetTransaction()), Confirmed(6));

    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK(!m_wallet.HasContestedMWEBOutput(first_wtx));
        BOOST_CHECK_EQUAL(first_wtx.GetAvailableCredit(true, ISMINE_SPENDABLE), RECEIVE_AMOUNT);
        BOOST_CHECK(first_wtx.m_amounts[CWalletTx::AVAILABLE_CREDIT].m_cached[ISMINE_SPENDABLE]);
    }

    // Add the competing claimant directly: the AddWalletTx helper's wallet-wide
    // MarkDirty would hide the targeted invalidation under test.
    CMutableTransaction second = MWEBOnly(receive_tx.GetTransaction());
    second.vout.emplace_back(1, ExternalScript());
    CWalletTx* second_wtx = m_wallet.AddToWallet(MakeTransactionRef(std::move(second)), boost::none, Confirmed(6));
    BOOST_REQUIRE(second_wtx);

    {
        LOCK(m_wallet.cs_wallet);
        BOOST_CHECK(m_wallet.HasContestedMWEBOutput(first_wtx));
        BOOST_CHECK(m_wallet.HasContestedMWEBOutput(*second_wtx));
        BOOST_CHECK(!first_wtx.m_amounts[CWalletTx::AVAILABLE_CREDIT].m_cached[ISMINE_SPENDABLE]);

        // Contested reads credit the output once and do not repopulate the cache.
        const CAmount total = first_wtx.GetAvailableCredit(true, ISMINE_SPENDABLE) +
                              second_wtx->GetAvailableCredit(true, ISMINE_SPENDABLE);
        BOOST_CHECK_EQUAL(total, RECEIVE_AMOUNT);
        BOOST_CHECK(!first_wtx.m_amounts[CWalletTx::AVAILABLE_CREDIT].m_cached[ISMINE_SPENDABLE]);
        BOOST_CHECK(!second_wtx->m_amounts[CWalletTx::AVAILABLE_CREDIT].m_cached[ISMINE_SPENDABLE]);
        BOOST_CHECK_EQUAL(first_wtx.GetCredit(ISMINE_SPENDABLE) + second_wtx->GetCredit(ISMINE_SPENDABLE), RECEIVE_AMOUNT);
    }

    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, RECEIVE_AMOUNT);
}

// A relayed same-txid MWEB body variant cannot remove the active confirmation or credit of an earlier receive.
BOOST_AUTO_TEST_CASE(RelayedMWEBVariantKeepsActiveConfirmation)
{
    static constexpr CAmount RECEIVE_AMOUNT{3000000};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx receive_tx = test::TxBuilder()
        .AddPeginKernel(RECEIVE_AMOUNT)
        .AddOutput(RECEIVE_AMOUNT, SecretKey::Random(), address)
        .Build();
    SaveMWEBCoin(receive_tx.GetOutputs().front().GetOutput().GetOutputID(), RECEIVE_AMOUNT, address);
    CMutableTransaction original = MWEBOnly(receive_tx.GetTransaction());
    original.vout.emplace_back(RECEIVE_AMOUNT, GetScriptForPegin(receive_tx.GetKernels().front().GetKernelID()));
    CWalletTx& mined = AddWalletTx(original, Confirmed(6));
    const uint256 mined_hash = mined.GetHash();

    // The txid of a transaction with a canonical part does not commit to its MWEB body.
    CMutableTransaction variant = original;
    variant.mweb_tx = MWEB::Tx{test::TxBuilder().AddPeginKernel(RECEIVE_AMOUNT).AddOutput(RECEIVE_AMOUNT).Build().GetTransaction()};
    BOOST_CHECK_EQUAL(MakeTransactionRef(variant)->GetHash(), mined_hash);
    BOOST_REQUIRE(m_wallet.AddToWallet(MakeTransactionRef(variant), boost::none, Unconfirmed()));
    BOOST_CHECK(mined.isConfirmed());
    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.transactionAddedToMempool(MakeTransactionRef(variant), /* mempool_sequence */ 0);
        m_wallet.transactionRemovedFromMempool(MakeTransactionRef(variant), MemPoolRemovalReason::CONFLICT, /* mempool_sequence */ 0);
    }
    BOOST_CHECK(mined.isConfirmed());
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, RECEIVE_AMOUNT);

    // Disconnecting the confirming block still removes the confirmation.
    const CWalletTx::Confirmation confirm = mined.m_confirm;
    BOOST_REQUIRE(m_wallet.AddToWallet(MakeTransactionRef(original), boost::none, Unconfirmed(), nullptr, /* fFlushOnClose */ false, /* disconnected_block */ true));
    BOOST_CHECK(!mined.isConfirmed());
    BOOST_REQUIRE(m_wallet.AddToWallet(MakeTransactionRef(original), boost::none, confirm));
    BOOST_CHECK(mined.isConfirmed());
}

// Abandoning or conflicting an unmined output copy leaves its separately mined spend confirmed.
BOOST_AUTO_TEST_CASE(RepeatedOutputAbandonAndConflictPreserveConfirmedSpend)
{
    static constexpr CAmount RECEIVE_AMOUNT{4000000};
    static constexpr CAmount FEE{10000};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx funding = test::TxBuilder()
        .AddPeginKernel(RECEIVE_AMOUNT)
        .AddOutput(RECEIVE_AMOUNT, SecretKey::Random(), address)
        .Build();
    const test::TxOutput& output = funding.GetOutputs().front();
    SaveMWEBCoin(output.GetOutput().GetOutputID(), RECEIVE_AMOUNT, address);
    AddWalletTx(MWEBOnly(funding.GetTransaction()), Confirmed(6));

    const test::Tx spend_tx = test::TxBuilder()
        .AddInput(output)
        .AddOutput(RECEIVE_AMOUNT - FEE)
        .AddPlainKernel(FEE)
        .Build();
    CWalletTx& mined_spend = AddWalletTx(MWEBOnly(spend_tx.GetTransaction()), Confirmed(5));

    CMutableTransaction duplicate = MWEBOnly(funding.GetTransaction());
    duplicate.vin.emplace_back(COutPoint{m_tip_hash, 0});
    duplicate.vout.emplace_back(1, ExternalScript());
    CWalletTx& unmined = AddWalletTx(std::move(duplicate), Unconfirmed());
    BOOST_CHECK(m_wallet.AbandonTransaction(unmined.GetHash()));
    BOOST_CHECK(unmined.isAbandoned());
    BOOST_CHECK(mined_spend.isConfirmed());

    CMutableTransaction winner;
    winner.vin.emplace_back(COutPoint{m_tip_hash, 0});
    winner.vout.emplace_back(2, ExternalScript());
    Connect(BlockWith({MakeTransactionRef(winner)}, nullptr));
    BOOST_CHECK(unmined.isConflicted());
    BOOST_CHECK(mined_spend.isConfirmed());
}

// A kernel that is mined with a different output set does not confirm the stored body.
BOOST_AUTO_TEST_CASE(MinedKernelDoesNotConfirmUnminedMWEBBody)
{
    static constexpr CAmount REAL_AMOUNT{4 * COIN};
    static constexpr CAmount FAKE_AMOUNT{50 * COIN};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx real_tx = test::TxBuilder()
        .AddPeginKernel(REAL_AMOUNT)
        .AddOutput(REAL_AMOUNT, SecretKey::Random(), address)
        .Build();
    const mw::Hash real_output_id = real_tx.GetOutputs().front().GetOutput().GetOutputID();

    // The same kernel over an output that is never mined.
    const test::TxOutput fake_output = test::TxOutput::Create(SecretKey::Random(), address, FAKE_AMOUNT);
    const mw::Hash fake_output_id = fake_output.GetOutput().GetOutputID();
    const mw::Transaction::CPtr fake_body = mw::Transaction::Create(
        real_tx.GetKernelOffset(),
        real_tx.GetTransaction()->GetStealthOffset(),
        std::vector<Input>{},
        std::vector<Output>{fake_output.GetOutput()},
        real_tx.GetKernels()
    );
    SaveMWEBCoin(real_output_id, REAL_AMOUNT, address);
    SaveMWEBCoin(fake_output_id, FAKE_AMOUNT, address);
    CWalletTx& fake_wtx = AddWalletTx(MWEBOnly(fake_body), Unconfirmed(), /* in_mempool */ true);
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_untrusted_pending, FAKE_AMOUNT);

    const CBlock block = BlockWith({}, real_tx.GetTransaction());
    Connect(block);

    BOOST_CHECK(!fake_wtx.isConfirmed());
    BOOST_CHECK(!fake_wtx.InMempool());
    const CWalletTx* real_receive = FindByOutput(real_output_id);
    BOOST_REQUIRE(real_receive);
    BOOST_CHECK(real_receive->IsPartialMWEB());
    BOOST_CHECK(real_receive->isConfirmed());
    BOOST_CHECK_EQUAL(real_receive->m_confirm.hashBlock, block.GetHash());
    const CWallet::Balance balance = m_wallet.GetBalance();
    BOOST_CHECK_EQUAL(balance.m_mine_trusted, REAL_AMOUNT);
    BOOST_CHECK_EQUAL(balance.m_mine_untrusted_pending, 0);

    // A rescan of the block reaches the same result.
    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.blockDisconnected(block, m_tip_height + 1);
    }
    BOOST_CHECK(!real_receive->isConfirmed());
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, 0);
    Connect(block);
    BOOST_CHECK(!fake_wtx.isConfirmed());
    BOOST_CHECK(real_receive->isConfirmed());
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, REAL_AMOUNT);
}

// Every wallet transaction carrying a mined kernel is reconciled with the block, not only the first one stored.
BOOST_AUTO_TEST_CASE(SharedKernelIsReconciledForEveryWalletTransaction)
{
    static constexpr CAmount REAL_AMOUNT{4 * COIN};
    static constexpr CAmount FAKE_AMOUNT{50 * COIN};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx real_tx = test::TxBuilder()
        .AddPeginKernel(REAL_AMOUNT)
        .AddOutput(REAL_AMOUNT, SecretKey::Random(), address)
        .Build();
    SaveMWEBCoin(real_tx.GetOutputs().front().GetOutput().GetOutputID(), REAL_AMOUNT, address);
    CWalletTx& real_wtx = AddWalletTx(MWEBOnly(real_tx.GetTransaction()), Unconfirmed(), /* in_mempool */ true);

    // A second transaction reuses the kernel over an output that is never
    // mined, attached to a canonical part that is never mined either. Only
    // the kernel ties it to the block.
    const test::TxOutput fake_output = test::TxOutput::Create(SecretKey::Random(), address, FAKE_AMOUNT);
    SaveMWEBCoin(fake_output.GetOutput().GetOutputID(), FAKE_AMOUNT, address);
    CMutableTransaction fake = MWEBOnly(mw::Transaction::Create(
        real_tx.GetKernelOffset(),
        real_tx.GetTransaction()->GetStealthOffset(),
        std::vector<Input>{},
        std::vector<Output>{fake_output.GetOutput()},
        real_tx.GetKernels()
    ));
    fake.vin.emplace_back(COutPoint{m_tip_hash, 0});
    fake.vout.emplace_back(REAL_AMOUNT, GetScriptForPegin(real_tx.GetKernels().front().GetKernelID()));
    CWalletTx& fake_wtx = AddWalletTx(fake, Unconfirmed(), /* in_mempool */ true);
    BOOST_CHECK(fake_wtx.GetHash() != real_wtx.GetHash());

    const CBlock block = BlockWith({}, real_tx.GetTransaction());
    Connect(block);

    BOOST_CHECK(real_wtx.isConfirmed());
    BOOST_CHECK_EQUAL(real_wtx.m_confirm.hashBlock, block.GetHash());
    BOOST_CHECK(!fake_wtx.isConfirmed());
    BOOST_CHECK(!fake_wtx.InMempool());
    const CWallet::Balance balance = m_wallet.GetBalance();
    BOOST_CHECK_EQUAL(balance.m_mine_trusted, REAL_AMOUNT);
    BOOST_CHECK_EQUAL(balance.m_mine_untrusted_pending, 0);
}

// A stored transaction sharing a mined MWEB body cannot confirm its unmined canonical payment.
BOOST_AUTO_TEST_CASE(SharedMWEBBodyDoesNotConfirmUnminedCanonicalPayment)
{
    static constexpr CAmount PEGIN_AMOUNT{4 * COIN};
    static constexpr CAmount FAKE_AMOUNT{2 * COIN};
    CKey key;
    key.MakeNewKey(true);
    {
        LegacyScriptPubKeyMan* spk_man = m_wallet.GetOrCreateLegacyScriptPubKeyMan();
        LOCK2(m_wallet.cs_wallet, spk_man->cs_KeyStore);
        BOOST_REQUIRE(spk_man->AddKeyPubKey(key, key.GetPubKey()));
    }
    const CScript my_script = GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey()));

    // The body is mined under the sender's own peg-in ...
    const test::Tx body = test::TxBuilder().AddPeginKernel(PEGIN_AMOUNT).AddOutput(PEGIN_AMOUNT).Build();
    const CScript pegin_script = GetScriptForPegin(body.GetKernels().front().GetKernelID());
    CMutableTransaction mined_pegin;
    mined_pegin.vin.emplace_back(COutPoint{m_tip_hash, 0});
    mined_pegin.vout.emplace_back(PEGIN_AMOUNT, pegin_script);

    // ... while the wallet saw it attached to a payment that is never mined.
    CMutableTransaction fake_payment = mined_pegin;
    fake_payment.vin.front().prevout.n = 1;
    fake_payment.vout.emplace_back(FAKE_AMOUNT, my_script);
    fake_payment.mweb_tx = MWEB::Tx{body.GetTransaction()};
    BOOST_CHECK(MakeTransactionRef(fake_payment)->GetHash() != MakeTransactionRef(mined_pegin)->GetHash());
    CWalletTx& fake_wtx = AddWalletTx(fake_payment, Unconfirmed(), /* in_mempool */ true);
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_untrusted_pending, FAKE_AMOUNT);

    Connect(BlockWith({MakeTransactionRef(mined_pegin)}, body.GetTransaction()));

    BOOST_CHECK(!fake_wtx.isConfirmed());
    BOOST_CHECK(!fake_wtx.InMempool());
    const CWallet::Balance balance = m_wallet.GetBalance();
    BOOST_CHECK_EQUAL(balance.m_mine_trusted, 0);
    BOOST_CHECK_EQUAL(balance.m_mine_untrusted_pending, 0);
}

// A block transaction confirms the canonical part of a stored transaction, not an MWEB body the block lacks.
BOOST_AUTO_TEST_CASE(UnminedMWEBBodyIsStrippedFromMinedCanonicalTransaction)
{
    static constexpr CAmount PEGIN_AMOUNT{4 * COIN};
    static constexpr CAmount FAKE_AMOUNT{30 * COIN};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx mined_body = test::TxBuilder().AddPeginKernel(PEGIN_AMOUNT).AddOutput(PEGIN_AMOUNT).Build();
    const test::Tx fake_body = test::TxBuilder()
        .AddPeginKernel(FAKE_AMOUNT)
        .AddOutput(FAKE_AMOUNT, SecretKey::Random(), address)
        .Build();
    const mw::Hash fake_output_id = fake_body.GetOutputs().front().GetOutput().GetOutputID();
    SaveMWEBCoin(fake_output_id, FAKE_AMOUNT, address);

    CMutableTransaction canonical;
    canonical.vin.emplace_back(COutPoint{m_tip_hash, 0});
    canonical.vout.emplace_back(PEGIN_AMOUNT, GetScriptForPegin(mined_body.GetKernels().front().GetKernelID()));
    CMutableTransaction stored = canonical;
    stored.mweb_tx = MWEB::Tx{fake_body.GetTransaction()};
    BOOST_CHECK_EQUAL(MakeTransactionRef(stored)->GetHash(), MakeTransactionRef(canonical)->GetHash());
    CWalletTx& wtx = AddWalletTx(stored, Unconfirmed(), /* in_mempool */ true);
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_untrusted_pending, FAKE_AMOUNT);

    const CBlock block = BlockWith({MakeTransactionRef(canonical)}, mined_body.GetTransaction());
    Connect(block);

    BOOST_CHECK(wtx.isConfirmed());
    BOOST_CHECK_EQUAL(wtx.m_confirm.hashBlock, block.GetHash());
    BOOST_CHECK(!wtx.tx->HasMWEBTx());
    BOOST_CHECK(FindByOutput(fake_output_id) == nullptr);
    const CWallet::Balance balance = m_wallet.GetBalance();
    BOOST_CHECK_EQUAL(balance.m_mine_trusted, 0);
    BOOST_CHECK_EQUAL(balance.m_mine_untrusted_pending, 0);
}

// A fully mined MWEB transaction is confirmed as a whole, without a separate receive row.
BOOST_AUTO_TEST_CASE(FullyMinedMWEBTransactionIsConfirmedOnce)
{
    static constexpr CAmount RECEIVE_AMOUNT{4 * COIN};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx receive_tx = test::TxBuilder()
        .AddPeginKernel(RECEIVE_AMOUNT)
        .AddOutput(RECEIVE_AMOUNT, SecretKey::Random(), address)
        .Build();
    const mw::Hash output_id = receive_tx.GetOutputs().front().GetOutput().GetOutputID();
    SaveMWEBCoin(output_id, RECEIVE_AMOUNT, address);

    CMutableTransaction pegin = MWEBOnly(receive_tx.GetTransaction());
    pegin.vin.emplace_back(COutPoint{m_tip_hash, 0});
    pegin.vout.emplace_back(RECEIVE_AMOUNT, GetScriptForPegin(receive_tx.GetKernels().front().GetKernelID()));
    CWalletTx& wtx = AddWalletTx(pegin, Unconfirmed(), /* in_mempool */ true);

    CMutableTransaction canonical = pegin;
    canonical.mweb_tx = MWEB::Tx{};
    CMutableTransaction other;
    other.vin.emplace_back(COutPoint{m_tip_hash, 7});
    other.vout.emplace_back(1, ExternalScript());
    const CBlock block = BlockWith({MakeTransactionRef(other), MakeTransactionRef(canonical)}, receive_tx.GetTransaction());
    Connect(block);

    BOOST_CHECK(wtx.isConfirmed());
    BOOST_CHECK_EQUAL(wtx.m_confirm.hashBlock, block.GetHash());
    BOOST_CHECK_EQUAL(wtx.m_confirm.nIndex, 1);
    BOOST_CHECK(wtx.tx->HasMWEBTx());
    BOOST_CHECK(FindByOutput(output_id) == &wtx);
    BOOST_CHECK_EQUAL(WITH_LOCK(m_wallet.cs_wallet, return m_wallet.mapWallet.size()), 1U);
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, RECEIVE_AMOUNT);

    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.blockDisconnected(block, m_tip_height + 1);
    }
    BOOST_CHECK(!wtx.isConfirmed());
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, 0);
}

// A spend the wallet only learns about from a block disappears with that block, releasing the coin it spent.
BOOST_AUTO_TEST_CASE(DisconnectedPartialMWEBSpendIsErased)
{
    static constexpr CAmount RECEIVE_AMOUNT{3 * COIN};
    static constexpr CAmount FEE{10000};
    const StealthAddress address = NewMWEBAddress();
    const test::Tx funding = test::TxBuilder()
        .AddPeginKernel(RECEIVE_AMOUNT)
        .AddOutput(RECEIVE_AMOUNT, SecretKey::Random(), address)
        .Build();
    const test::TxOutput& output = funding.GetOutputs().front();
    const mw::Hash output_id = output.GetOutput().GetOutputID();
    SaveMWEBCoin(output_id, RECEIVE_AMOUNT, address);
    AddWalletTx(MWEBOnly(funding.GetTransaction()), Confirmed(6));
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, RECEIVE_AMOUNT);
    const size_t wallet_txs = WITH_LOCK(m_wallet.cs_wallet, return m_wallet.mapWallet.size());

    // The coin is spent by a transaction this wallet never saw, to an address it does not own.
    const test::Tx spend_tx = test::TxBuilder()
        .AddInput(output)
        .AddOutput(RECEIVE_AMOUNT - FEE)
        .AddPlainKernel(FEE)
        .Build();
    const CBlock block = BlockWith({}, spend_tx.GetTransaction());
    Connect(block);

    BOOST_CHECK(WITH_LOCK(m_wallet.cs_wallet, return m_wallet.IsSpent(output_id)));
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, 0);
    BOOST_CHECK_EQUAL(WITH_LOCK(m_wallet.cs_wallet, return m_wallet.mapWallet.size()), wallet_txs + 1);

    {
        LOCK(m_wallet.cs_wallet);
        m_wallet.blockDisconnected(block, m_tip_height + 1);
    }
    BOOST_CHECK(!WITH_LOCK(m_wallet.cs_wallet, return m_wallet.IsSpent(output_id)));
    BOOST_CHECK_EQUAL(WITH_LOCK(m_wallet.cs_wallet, return m_wallet.mapWallet.size()), wallet_txs);
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, RECEIVE_AMOUNT);

    // Reconnecting the block records the spend again.
    Connect(block);
    BOOST_CHECK(WITH_LOCK(m_wallet.cs_wallet, return m_wallet.IsSpent(output_id)));
    BOOST_CHECK_EQUAL(m_wallet.GetBalance().m_mine_trusted, 0);
}

BOOST_AUTO_TEST_SUITE_END()
