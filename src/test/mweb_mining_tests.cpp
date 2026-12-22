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
#include <util/rbf.h>
#include <util/system.h>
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

    CBlockIndex* Tip() { return WITH_LOCK(cs_main, return ::ChainActive().Tip()); }

    //! Goes back to the block before `block` and leaves it, and those on top of it, aside.
    void SetAside(CBlockIndex* block)
    {
        BlockValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), block));
        BOOST_REQUIRE(Tip() == block->pprev);
    }

    //! Mines blocks without transactions and sets them aside. Returns the first one.
    CBlockIndex* OtherBranch(int blocks)
    {
        BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 0U);
        CBlockIndex* first = nullptr;
        for (int i = 0; i < blocks; ++i) {
            Mine();
            if (!first) first = Tip();
        }
        SetAside(first);
        return first;
    }

    //! Connects a branch that was set aside.
    void Connect(CBlockIndex* first)
    {
        WITH_LOCK(cs_main, ResetBlockFailureFlags(first));
        BlockValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
        BOOST_REQUIRE(Tip()->GetAncestor(first->nHeight) == first);
    }

    //! The same where blocks are replaced, as when a longer branch of another miner arrives.
    void Reorganise(CBlockIndex* first)
    {
        const CBlockIndex* before = Tip();
        Connect(first);
        BOOST_REQUIRE(Tip()->GetAncestor(before->nHeight) != before);
        CheckPool();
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

    // After a block has spent an output, the mempool can take a transaction that creates the same output again. When the block
    // is replaced, the transaction that spent the output comes back, and the other one goes. The output had been in the chain
    // before, or (`spent_where_created`) the same block had created it.
    void OutputCreatedAgain(bool spent_where_created)
    {
        // As on the main network. The mempool's check of itself would end the program at the first wrong number.
        WITH_LOCK(m_node.mempool->cs, m_node.mempool->setSanityCheck(0));
        const std::vector<test::TxOutput> coins = MineCoins(3);
        CBlockIndex* other_branch = OtherBranch(2);

        test::TxOutput shared = coins[0];
        std::vector<CTransactionRef> confirmed;
        if (spent_where_created) {
            shared = NewOutput(COIN - FEE);
            confirmed.push_back(MWEBOnly(Move({coins[0]}, {shared}).GetTransaction()));
        }
        confirmed.push_back(MWEBOnly(Move({shared}, {NewOutput(shared.GetAmount() - FEE)}).GetTransaction()));
        const test::TxOutput next = NewOutput(COIN - FEE);
        confirmed.push_back(MWEBOnly(Move({coins[1]}, {next}).GetTransaction()));
        for (const CTransactionRef& tx : confirmed) BOOST_REQUIRE_EQUAL(Accept(tx).ToString(), "Valid");
        Mine();
        BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 0U);

        // It spends an output of the block, so it is a descendant of what comes back, and the parent of it by its output.
        const CTransactionRef again = MWEBOnly(Move({next, coins[2]}, {shared, NewOutput(2 * COIN - 2 * FEE - shared.GetAmount())}).GetTransaction());
        BOOST_REQUIRE_EQUAL(Accept(again).ToString(), "Valid");

        Reorganise(other_branch);
        BOOST_CHECK(!InPool(again));
        for (const CTransactionRef& tx : confirmed) BOOST_CHECK(InPool(tx));
        BOOST_CHECK_EQUAL(m_node.mempool->size(), confirmed.size());

        // As long as the output or its creator is there, no other transaction may create it.
        BOOST_CHECK_EQUAL(Accept(again).GetRejectReason(), spent_where_created ? "mweb-output-already-in-mempool" : "mweb-output-already-known");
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

// The next cases are about reorganisations. Neither an MWEB output nor a kernel names the transaction it belongs to: two
// valid transactions can have the same one, one after the other or on different nodes. The transactions of a replaced
// block come back to the mempool all the same, with the right counts of ancestors and descendants. The node stops when
// such a count goes below zero.

BOOST_AUTO_TEST_CASE(reorg_output_of_the_chain_created_again) { OutputCreatedAgain(false); }

BOOST_AUTO_TEST_CASE(reorg_output_of_the_block_created_again) { OutputCreatedAgain(true); }

// A block confirms a kernel that this node knows from another transaction. The node can't tell from the kernel that the
// block does not have its transaction. When the block is replaced, that one must not come back below a transaction that
// had stayed in the mempool.
BOOST_AUTO_TEST_CASE(reorg_kernel_of_another_transaction)
{
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->setSanityCheck(0));
    const std::vector<test::TxOutput> coins = MineCoins(2);
    CBlockIndex* other_branch = OtherBranch(2);

    const PlainKernel kernel;
    const test::TxOutput first = NewOutput(COIN - FEE), second = NewOutput(COIN - 2 * FEE);
    const CTransactionRef parent = MWEBOnly(Move({coins[0]}, {first}).GetTransaction());
    const CTransactionRef stays = MWEBOnly(Move({first}, {second}).GetTransaction());
    const CTransactionRef known_here = MWEBOnly(Move({second}, {NewOutput(COIN - 3 * FEE)}, kernel).GetTransaction());
    const CTransactionRef in_the_block = MWEBOnly(Move({coins[1]}, {NewOutput(COIN - FEE)}, kernel).GetTransaction());

    // The miner of the block has the parent and the one that this node never gets.
    BOOST_REQUIRE_EQUAL(Accept(parent).ToString(), "Valid");
    BOOST_REQUIRE_EQUAL(Accept(in_the_block).ToString(), "Valid");
    const CBlock block = Template();
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->removeRecursive(*in_the_block, MemPoolRemovalReason::EXPIRY));
    BOOST_REQUIRE_EQUAL(Accept(stays).ToString(), "Valid");
    BOOST_REQUIRE_EQUAL(Accept(known_here).ToString(), "Valid");
    Mine(block);
    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 1U);
    BOOST_REQUIRE(InPool(stays));

    Reorganise(other_branch);
    BOOST_CHECK(InPool(parent));
    BOOST_CHECK(InPool(stays));
    BOOST_CHECK(!InPool(known_here));
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->removeRecursive(*stays, MemPoolRemovalReason::EXPIRY));
    CheckPool();
    Mine();
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

// After a block has confirmed a transaction, the mempool can take another one with the same kernel, and without a
// transparent part the two have the same hash. When the block is replaced, its transaction comes back and the other one
// goes. A transaction that spends an output of the first one stays.
BOOST_AUTO_TEST_CASE(reorg_kernel_used_again)
{
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->setSanityCheck(0));
    const std::vector<test::TxOutput> coins = MineCoins(2);
    CBlockIndex* other_branch = OtherBranch(2);

    const PlainKernel kernel;
    const test::TxOutput output = NewOutput(COIN - FEE);
    const CTransactionRef confirmed = MWEBOnly(Move({coins[0]}, {output}, kernel).GetTransaction());
    BOOST_REQUIRE_EQUAL(Accept(confirmed).ToString(), "Valid");
    Mine();
    const CTransactionRef child = MWEBOnly(Move({output}, {NewOutput(COIN - 2 * FEE)}).GetTransaction());
    BOOST_REQUIRE_EQUAL(Accept(child).ToString(), "Valid");
    const CTransactionRef other = MWEBOnly(Move({coins[1]}, {NewOutput(COIN - FEE)}, kernel).GetTransaction());
    BOOST_REQUIRE(other->GetHash() == confirmed->GetHash());
    BOOST_REQUIRE_EQUAL(Accept(other).ToString(), "Valid");

    Reorganise(other_branch);
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 2U);
    BOOST_CHECK(InPool(child));
    const CTransactionRef back = m_node.mempool->get(confirmed->GetHash());
    BOOST_REQUIRE(back);
    BOOST_CHECK(back->mweb_tx.GetSpentIDs().count(coins[0].GetOutputID()) == 1);
    Mine();
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

// Two blocks are replaced. The first creates an output and spends it, the second creates it again. Only one of the two
// creators can come back. That the other one can't is no reason to remove the transaction that spends the output, and
// one that spends its transparent output: without its parent no block could hold it.
BOOST_AUTO_TEST_CASE(reorg_output_created_twice)
{
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->setSanityCheck(0));
    const std::vector<test::TxOutput> coins = MineCoins(3);
    CBlockIndex* other_branch = OtherBranch(3);

    const test::TxOutput shared = NewOutput(COIN - FEE);
    const CTransactionRef creator = MWEBOnly(Move({coins[0]}, {shared}).GetTransaction());
    const test::Tx with_pegin = MoveWithPegin({shared}, {NewOutput(shared.GetAmount() + COIN)}, COIN);
    const CTransactionRef spender = Spend(m_coinbase_txns.at(1), 0, FEE, &with_pegin, COIN);
    BOOST_REQUIRE_EQUAL(Accept(creator).ToString(), "Valid");
    BOOST_REQUIRE_EQUAL(Accept(spender).ToString(), "Valid");
    Mine();
    const CTransactionRef again = MWEBOnly(Move({coins[1], coins[2]}, {shared, NewOutput(COIN)}).GetTransaction());
    BOOST_REQUIRE_EQUAL(Accept(again).ToString(), "Valid");
    Mine();
    const CTransactionRef child = Spend(spender, 0, FEE);
    BOOST_REQUIRE_EQUAL(Accept(child).ToString(), "Valid");

    Reorganise(other_branch);
    BOOST_CHECK(InPool(spender));
    BOOST_CHECK(InPool(child));
    BOOST_CHECK(InPool(creator) != InPool(again));
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 3U);
    Mine();
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

// The same with a second creator that spends another output of the transaction in between. Only the first creator can come
// back, and it has to come first, whatever the order of the hashes is. That order is another one in each of the groups.
BOOST_AUTO_TEST_CASE(reorg_output_created_twice_in_a_row)
{
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->setSanityCheck(0));
    constexpr int GROUPS{10};
    const std::vector<test::TxOutput> coins = MineCoins(2 * GROUPS);
    CBlockIndex* other_branch = OtherBranch(3);

    std::vector<CTransactionRef> first_block, second_block, unconfirmed;
    for (int i = 0; i < GROUPS; ++i) {
        const test::TxOutput shared = NewOutput(COIN - FEE), one = NewOutput(COIN / 2), two = NewOutput(COIN / 2 - 2 * FEE);
        first_block.push_back(MWEBOnly(Move({coins[2 * i]}, {shared}).GetTransaction()));
        first_block.push_back(MWEBOnly(Move({shared}, {one, two}).GetTransaction()));
        second_block.push_back(MWEBOnly(Move({one, coins[2 * i + 1]}, {shared, NewOutput(COIN / 2)}).GetTransaction()));
        unconfirmed.push_back(MWEBOnly(Move({two}, {NewOutput(COIN / 2 - 3 * FEE)}).GetTransaction()));
    }
    for (const CTransactionRef& tx : first_block) BOOST_REQUIRE_EQUAL(Accept(tx).ToString(), "Valid");
    Mine();
    for (const CTransactionRef& tx : second_block) BOOST_REQUIRE_EQUAL(Accept(tx).ToString(), "Valid");
    Mine();
    for (const CTransactionRef& tx : unconfirmed) BOOST_REQUIRE_EQUAL(Accept(tx).ToString(), "Valid");

    Reorganise(other_branch);
    for (const CTransactionRef& tx : first_block) BOOST_CHECK(InPool(tx));
    for (const CTransactionRef& tx : second_block) BOOST_CHECK(!InPool(tx));
    for (const CTransactionRef& tx : unconfirmed) BOOST_CHECK(InPool(tx));
    Mine();
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

// The block has a transaction with the MWEB part that this node knows from another one, which spends a coin that a third
// transaction of the block spends. With -mempoolreplacement=1 the one that is known here can replace the third one when both
// come back. What spends the replaced one's output has to go then: no block could hold it.
BOOST_AUTO_TEST_CASE(reorg_one_replaces_another)
{
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->setSanityCheck(0));
    gArgs.ForceSetArg("-mempoolreplacement", "1");
    MineCoins(1);
    CBlockIndex* other_branch = OtherBranch(2);

    const test::Tx with_pegin = MoveWithPegin({}, {NewOutput(COIN)}, COIN);
    // The rule for replacements counts the MWEB weight as virtual bytes, so this one needs a much higher fee.
    const CTransactionRef known_here = Spend(m_coinbase_txns.at(1), 0, 50 * FEE, &with_pegin, COIN);
    const CTransactionRef same_kernel = Spend(m_coinbase_txns.at(2), 0, FEE, &with_pegin, COIN);
    CMutableTransaction replaceable(*Spend(m_coinbase_txns.at(1), 0, FEE));
    replaceable.vin[0].nSequence = MAX_BIP125_RBF_SEQUENCE;
    const CTransactionRef replaced = Sign(replaceable);
    const CBlock block = BlockOf({replaced, same_kernel});

    BOOST_REQUIRE_EQUAL(Accept(known_here).ToString(), "Valid");
    Mine();
    SetAside(Tip());
    BOOST_REQUIRE(InPool(known_here));
    Mine(block);
    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 0U);
    const CTransactionRef child = Spend(replaced, 0, FEE);
    BOOST_REQUIRE_EQUAL(Accept(child).ToString(), "Valid");

    Reorganise(other_branch);
    BOOST_CHECK(InPool(known_here));
    BOOST_CHECK(!InPool(replaced));
    BOOST_CHECK(!InPool(child));
    Mine();
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

// Two branches often have the same transactions. One that is confirmed on both sides does not come back, and what spends
// its outputs stays in the mempool.
BOOST_AUTO_TEST_CASE(reorg_with_the_same_transaction)
{
    WITH_LOCK(m_node.mempool->cs, m_node.mempool->setSanityCheck(0));
    const std::vector<test::TxOutput> coins = MineCoins(1);
    const test::TxOutput output = NewOutput(COIN - FEE);
    const CTransactionRef on_both_sides = MWEBOnly(Move({coins[0]}, {output}).GetTransaction());
    BOOST_REQUIRE_EQUAL(Accept(on_both_sides).ToString(), "Valid");
    Mine();
    CBlockIndex* branch = Tip();
    SetAside(branch);
    BOOST_REQUIRE(InPool(on_both_sides));
    Mine();
    CBlockIndex* other_branch = Tip();
    Mine();
    SetAside(other_branch);
    Connect(branch);
    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 0U);

    const CTransactionRef child = MWEBOnly(Move({output}, {NewOutput(COIN - 2 * FEE)}).GetTransaction());
    BOOST_REQUIRE_EQUAL(Accept(child).ToString(), "Valid");
    Reorganise(other_branch);
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 1U);
    BOOST_CHECK(InPool(child));
    Mine();
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
