// Copyright (c) 2026 The Ferrite Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <key.h>
#include <miner.h>
#include <mw/consensus/Aggregation.h>
#include <mweb/mweb_node.h>
#include <pow.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <util/time.h>
#include <validation.h>

#include <test_framework/TxBuilder.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr CAmount FEE{COIN / 100};

//! A kernel that pays FEE, with its excess key: needed to give the same kernel to more than one transaction.
struct PlainKernel {
    BlindingFactor excess{BlindingFactor::Random()};
    Kernel kernel{Kernel::Create(excess, boost::none, FEE, boost::none, {}, boost::none)};
};

struct MWEBMiningSetup : public TestChain100Setup {
    CScript m_script{CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG};
    int64_t m_extra_nonce{0};

    //! A transaction without a transparent part.
    static CTransactionRef MWEBOnly(const mw::Transaction::CPtr& tx)
    {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.mweb_tx = MWEB::Tx{tx};
        return MakeTransactionRef(std::move(mtx));
    }

    //! The keys that outputs were made with, by output ID: needed to create the same output again.
    std::map<mw::Hash, SecretKey> m_senders;

    test::TxOutput NewOutput(CAmount value)
    {
        const SecretKey sender = SecretKey::Random();
        test::TxOutput output = test::TxOutput::Create(sender, SecretKey::Random(), SecretKey::Random(), value);
        m_senders.emplace(output.GetOutputID(), sender);
        return output;
    }

    //! Spends MWEB coins to outputs; what is left must be FEE.
    test::Tx Move(const std::vector<test::TxOutput>& from, const std::vector<test::TxOutput>& to, const PlainKernel& kernel = PlainKernel())
    {
        return Build(from, to).AddPlainKernel(kernel.kernel, kernel.excess).Build();
    }

    //! The same with `pegin` more, which the transparent part of the transaction gives (see Spend). That one pays the fee.
    test::Tx MoveWithPegin(const std::vector<test::TxOutput>& from, const std::vector<test::TxOutput>& to, CAmount pegin)
    {
        return Build(from, to).AddPeginKernel(pegin).Build();
    }

    test::TxBuilder Build(const std::vector<test::TxOutput>& from, const std::vector<test::TxOutput>& to)
    {
        test::TxBuilder builder;
        for (const test::TxOutput& input : from) builder.AddInput(input);
        for (const test::TxOutput& output : to) builder.AddOutput(output, m_senders.at(output.GetOutputID()));
        return builder;
    }

    //! Pegs in the first mature coinbase, as `coins` equal MWEB coins; the transparent part pays the fee.
    CTransactionRef PegIn(int coins, CAmount value, std::vector<test::TxOutput>& outputs)
    {
        for (int i = 0; i < coins; ++i) outputs.push_back(NewOutput(value));
        const test::Tx pegin = MoveWithPegin({}, outputs, coins * value);
        return Spend(m_coinbase_txns.at(0), 0, FEE, &pegin, coins * value);
    }

    //! Spends output `n` of `from`, which pays to m_script, and pays what is left after the fee to m_script again. With
    //! `pegin`, that is the MWEB part, and `amount` goes to its pegin kernel.
    CTransactionRef Spend(const CTransactionRef& from, uint32_t n, CAmount fee, const test::Tx* pegin = nullptr, CAmount amount = 0)
    {
        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.emplace_back(COutPoint(from->GetHash(), n));
        tx.vout.emplace_back(from->vout.at(n).nValue - amount - fee, m_script);
        if (pegin) {
            for (const PegInCoin& coin : pegin->GetPegIns()) tx.vout.emplace_back(coin.GetAmount(), GetScriptForPegin(coin.GetKernelID()));
            tx.mweb_tx = MWEB::Tx{pegin->GetTransaction()};
        }
        return Sign(std::move(tx));
    }

    //! Signs the first input, which spends an output that pays to m_script.
    CTransactionRef Sign(CMutableTransaction tx)
    {
        std::vector<unsigned char> signature;
        BOOST_REQUIRE(coinbaseKey.Sign(SignatureHash(m_script, tx, 0, SIGHASH_ALL, 0, SigVersion::BASE), signature));
        signature.push_back((unsigned char)SIGHASH_ALL);
        tx.vin[0].scriptSig = CScript() << signature;
        return MakeTransactionRef(std::move(tx));
    }

    TxValidationState Accept(const CTransactionRef& tx)
    {
        LOCK(cs_main);
        TxValidationState state;
        AcceptToMemoryPool(*m_node.mempool, state, tx, nullptr /* plTxnReplaced */, true /* bypass_limits */);
        return state;
    }

    //! The block that the memory pool gives a miner.
    CBlock Template() { return BlockAssembler(*m_node.mempool, Params()).CreateNewBlock(m_script)->block; }

    //! Mines that block, or the one of an earlier moment, and makes it the tip.
    CBlock Mine() { return Mine(Template()); }
    CBlock Mine(CBlock block)
    {
        // Another coinbase each time: two branches must not have the same block.
        CMutableTransaction coinbase(*block.vtx[0]);
        coinbase.vin[0].scriptSig = CScript() << WITH_LOCK(cs_main, return ::ChainActive().Height() + 1) << CScriptNum(++m_extra_nonce);
        block.vtx[0] = MakeTransactionRef(std::move(coinbase));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        while (!CheckProofOfWork(block.GetPoWHash(), block.nBits, Params().GetConsensus())) ++block.nNonce;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(block), true, nullptr));
        BOOST_REQUIRE(WITH_LOCK(cs_main, return ::ChainActive().Tip()->GetBlockHash()) == block.GetHash());
        return block;
    }

    //! Brings the chain to its first MWEB block, which pegs in `coins` MWEB coins of one coin each.
    std::vector<test::TxOutput> MineCoins(int coins)
    {
        while (WITH_LOCK(cs_main, return ::ChainActive().Height()) < 431) CreateAndProcessBlock({}, m_script);
        std::vector<test::TxOutput> outputs;
        BOOST_REQUIRE_EQUAL(Accept(PegIn(coins, COIN, outputs)).ToString(), "Valid");
        Mine();
        BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 0U);
        return outputs;
    }

    //! The counts and sums that an entry keeps of its ancestors, or of its descendants, with itself.
    struct Package {
        uint64_t count{0}, size{0};
        CAmount fees{0};
        int64_t sigops{0};
        uint64_t mweb_weight{0};

        explicit Package(const CTxMemPool::setEntries& entries)
        {
            for (const CTxMemPool::txiter it : entries) {
                ++count;
                size += it->GetTxSize();
                fees += it->GetModifiedFee();
                sigops += it->GetSigOpCost();
                mweb_weight += it->GetMWEBWeight();
            }
        }
    };

    //! Every transaction in the mempool counts the ancestors and descendants that it has, and every input exists.
    void CheckPool()
    {
        LOCK2(cs_main, m_node.mempool->cs);
        const CTxMemPool& pool = *m_node.mempool;
        for (auto it = pool.mapTx.begin(); it != pool.mapTx.end(); ++it) {
            CTxMemPool::setEntries ancestors, descendants;
            const uint64_t no_limit = std::numeric_limits<uint64_t>::max();
            std::string dummy;
            BOOST_REQUIRE(pool.CalculateMemPoolAncestors(*it, ancestors, no_limit, no_limit, no_limit, no_limit, dummy));
            ancestors.insert(it);
            pool.CalculateDescendants(it, descendants);
            const Package above(ancestors), below(descendants);
            BOOST_CHECK_EQUAL(it->GetCountWithAncestors(), above.count);
            BOOST_CHECK_EQUAL(it->GetSizeWithAncestors(), above.size);
            BOOST_CHECK_EQUAL(it->GetModFeesWithAncestors(), above.fees);
            BOOST_CHECK_EQUAL(it->GetSigOpCostWithAncestors(), above.sigops);
            BOOST_CHECK_EQUAL(it->GetMWEBWeightWithAncestors(), above.mweb_weight);
            BOOST_CHECK_EQUAL(it->GetCountWithDescendants(), below.count);
            BOOST_CHECK_EQUAL(it->GetSizeWithDescendants(), below.size);
            BOOST_CHECK_EQUAL(it->GetModFeesWithDescendants(), below.fees);
            BOOST_CHECK_EQUAL(it->GetMWEBWeightWithDescendants(), below.mweb_weight);
            for (const CTxInput& input : it->GetTx().GetInputs()) {
                const bool in_pool = input.IsMWEB() ? pool.mapTxOutputs_MWEB.count(input.ToMWEB()) : pool.exists(input.GetTxIn().prevout.hash);
                BOOST_CHECK(in_pool || ::ChainstateActive().CoinsTip().HaveCoin(input.GetIndex()));
            }
        }
    }

    bool InPool(const CTransactionRef& tx) { return m_node.mempool->exists(tx->GetHash()); }

    //! The block that a miner makes of these transactions, whatever this node has. The mempool must be empty.
    CBlock BlockOf(const std::vector<CTransactionRef>& txs)
    {
        for (const CTransactionRef& tx : txs) BOOST_REQUIRE_EQUAL(Accept(tx).ToString(), "Valid");
        const CBlock block = Template();
        WITH_LOCK(m_node.mempool->cs, m_node.mempool->clear());
        return block;
    }

    static CTransactionRef Aggregate(const test::Tx& a, const test::Tx& b)
    {
        return MWEBOnly(Aggregation::Aggregate({a.GetTransaction(), b.GetTransaction()}));
    }

    // An output ID does not name the transaction that creates the output, so a block can create it with another transaction
    // than the one in the mempool. That one goes when the block is connected, and a transaction that spends the output
    // stays, with `others` that were there before. It must count exactly the ancestors that it still has: the block
    // assembler orders a transaction and its child by these numbers, and with a wrong one no template can be made.
    void ConfirmOutputOfAnotherTransaction(const CBlock& block, const std::vector<test::TxOutput>& spent, size_t others)
    {
        // As on the main network. The mempool's check of itself would end the program at the first wrong number.
        WITH_LOCK(m_node.mempool->cs, m_node.mempool->setSanityCheck(0));
        CAmount value = COIN;
        for (const test::TxOutput& output : spent) value += output.GetAmount();
        const test::Tx with_pegin = MoveWithPegin(spent, {NewOutput(value)}, COIN);
        const CTransactionRef child = Spend(m_coinbase_txns.at(1), 0, FEE, &with_pegin, COIN);
        BOOST_REQUIRE_EQUAL(Accept(child).ToString(), "Valid");
        CheckPool();

        Mine(block);
        BOOST_REQUIRE(InPool(child));
        BOOST_CHECK_EQUAL(m_node.mempool->size(), others + 1);
        CheckPool();

        // Its child pays more. With the lower hash it would come first in a template if both counted as many ancestors.
        CTransactionRef grandchild;
        for (CAmount fee = 10 * FEE; !grandchild || !(grandchild->GetHash() < child->GetHash()); ++fee) grandchild = Spend(child, 0, fee);
        BOOST_REQUIRE_EQUAL(Accept(grandchild).ToString(), "Valid");
        Mine();
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_mining_tests, MWEBMiningSetup)

// A transaction can stay in the mempool while a block confirms its parent and the MWEB transactions before that one. It
// then has no unconfirmed ancestor and must not count one: the block assembler orders a transaction and its child by the
// number of their ancestors, and with a wrong number the child came first and no template could be made.
BOOST_AUTO_TEST_CASE(child_of_a_confirmed_chain)
{
    // As on the main network. The mempool's check of itself would end the program at the first wrong number.
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->setSanityCheck(0));
    const std::vector<test::TxOutput> coins = MineCoins(1);

    // Two transactions without a transparent part, one with both parts that spends the second one's output, and a child.
    const test::Tx first = test::TxBuilder().AddInput(coins[0]).AddOutput(COIN - FEE).AddPlainKernel(FEE).Build();
    const test::Tx second = test::TxBuilder().AddInput(first.GetOutputs().front()).AddOutput(COIN - 2 * FEE).AddPlainKernel(FEE).Build();
    const test::Tx third = test::TxBuilder().AddInput(second.GetOutputs().front()).AddOutput(2 * COIN - 2 * FEE).AddPeginKernel(COIN).Build();
    const CTransactionRef both_parts = Spend(m_coinbase_txns.at(1), 0, FEE, &third, COIN);
    for (const CTransactionRef& tx : {MWEBOnly(first.GetTransaction()), MWEBOnly(second.GetTransaction()), both_parts}) {
        BOOST_REQUIRE_EQUAL(Accept(tx).ToString(), "Valid");
    }
    const CBlock without_child = Template();
    const CTransactionRef child = Spend(both_parts, 0, FEE);
    BOOST_REQUIRE_EQUAL(Accept(child).ToString(), "Valid");

    // The miner of the block did not have the child yet.
    Mine(without_child);
    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 1U);
    {
        LOCK(m_node.mempool->cs);
        const auto entry = m_node.mempool->mapTx.find(child->GetHash());
        BOOST_REQUIRE(entry != m_node.mempool->mapTx.end());
        BOOST_CHECK_EQUAL(entry->GetCountWithAncestors(), 1U);
        BOOST_CHECK_EQUAL(entry->GetSizeWithAncestors(), entry->GetTxSize());
        BOOST_CHECK_EQUAL(entry->GetModFeesWithAncestors(), FEE);
        BOOST_CHECK_EQUAL(entry->GetSigOpCostWithAncestors(), entry->GetSigOpCost());
        BOOST_CHECK_EQUAL(entry->GetMWEBWeightWithAncestors(), 0U);
    }

    // A child that pays more than its parent is taken together with it.
    const CTransactionRef grandchild = Spend(child, 0, 10 * FEE);
    BOOST_REQUIRE_EQUAL(Accept(grandchild).ToString(), "Valid");
    const CBlock block = Mine();
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 4U); // coinbase, the two, HogEx
    BOOST_CHECK(block.vtx[1]->GetHash() == child->GetHash());
    BOOST_CHECK(block.vtx[2]->GetHash() == grandchild->GetHash());
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

// A transaction in the mempool can be an aggregate of others. A block confirms one part of it and the parent of that part.
// What spends the output of the part then has no unconfirmed ancestor.
BOOST_AUTO_TEST_CASE(child_of_an_aggregate_confirmed_with_its_parent)
{
    const std::vector<test::TxOutput> coins = MineCoins(2);
    const test::TxOutput first = NewOutput(COIN - FEE), output = NewOutput(COIN - 2 * FEE);
    const CTransactionRef parent = MWEBOnly(Move({coins[0]}, {first}).GetTransaction());
    const test::Tx part = Move({first}, {output}), other_part = Move({coins[1]}, {NewOutput(COIN - FEE)});
    const CBlock block = BlockOf({parent, MWEBOnly(part.GetTransaction())});

    BOOST_REQUIRE_EQUAL(Accept(parent).ToString(), "Valid");
    BOOST_REQUIRE_EQUAL(Accept(Aggregate(part, other_part)).ToString(), "Valid");
    ConfirmOutputOfAnotherTransaction(block, {output}, 0);
}

// The block confirms one part, and the parent of the other part stays.
BOOST_AUTO_TEST_CASE(child_of_an_aggregate_whose_parent_stays)
{
    const std::vector<test::TxOutput> coins = MineCoins(2);
    const test::TxOutput first = NewOutput(COIN - FEE), output = NewOutput(COIN - FEE);
    const CTransactionRef parent = MWEBOnly(Move({coins[0]}, {first}).GetTransaction());
    const test::Tx part = Move({coins[1]}, {output}), other_part = Move({first}, {NewOutput(COIN - 2 * FEE)});
    const CBlock block = BlockOf({MWEBOnly(part.GetTransaction())});

    BOOST_REQUIRE_EQUAL(Accept(parent).ToString(), "Valid");
    BOOST_REQUIRE_EQUAL(Accept(Aggregate(part, other_part)).ToString(), "Valid");
    ConfirmOutputOfAnotherTransaction(block, {output}, 1);
}

// The same, but the transaction that stays spends an output of that parent as well: it still descends from it.
BOOST_AUTO_TEST_CASE(child_of_an_aggregate_and_of_its_parent)
{
    const std::vector<test::TxOutput> coins = MineCoins(2);
    const test::TxOutput first = NewOutput(COIN / 2), second = NewOutput(COIN / 2 - FEE), output = NewOutput(COIN - FEE);
    const CTransactionRef parent = MWEBOnly(Move({coins[0]}, {first, second}).GetTransaction());
    const test::Tx part = Move({coins[1]}, {output}), other_part = Move({first}, {NewOutput(COIN / 2 - FEE)});
    const CBlock block = BlockOf({MWEBOnly(part.GetTransaction())});

    BOOST_REQUIRE_EQUAL(Accept(parent).ToString(), "Valid");
    BOOST_REQUIRE_EQUAL(Accept(Aggregate(part, other_part)).ToString(), "Valid");
    ConfirmOutputOfAnotherTransaction(block, {output, second}, 1);
}

// The block has a transaction with the kernel and the output of the one in the mempool, but it spends another coin.
BOOST_AUTO_TEST_CASE(child_of_a_transaction_with_the_same_kernel)
{
    const std::vector<test::TxOutput> coins = MineCoins(2);
    const PlainKernel kernel;
    const test::TxOutput first = NewOutput(COIN), output = NewOutput(COIN - FEE);
    const CTransactionRef parent = Spend(m_coinbase_txns.at(2), 0, FEE);
    const test::Tx with_pegin = MoveWithPegin({}, {first}, COIN);
    const CTransactionRef pegin = Spend(parent, 0, FEE, &with_pegin, COIN);
    const CTransactionRef known_here = MWEBOnly(Move({first}, {output}, kernel).GetTransaction());
    const CBlock block = BlockOf({MWEBOnly(Move({coins[0]}, {output}, kernel).GetTransaction())});

    for (const CTransactionRef& tx : {parent, pegin, known_here}) BOOST_REQUIRE_EQUAL(Accept(tx).ToString(), "Valid");
    ConfirmOutputOfAnotherTransaction(block, {output}, 2);
}

BOOST_AUTO_TEST_SUITE_END()
