// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <core_memusage.h>
#include <mw/consensus/Aggregation.h>
#include <mw/crypto/Blinds.h>
#include <mw/crypto/KeyDerivation.h>
#include <mw/crypto/PublicKeys.h>
#include <mw/models/tx/MutableTx.h>
#include <mw/node/CoinsView.h>
#include <policy/packages.h>
#include <policy/policy.h>
#include <pow.h>
#include <primitives/block.h>
#include <script/standard.h>
#include <test/util/mining.h>
#include <test/util/script.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <util/time.h>
#include <validation.h>

#include <test_framework/TxBuilder.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr CAmount FUNDING_AMOUNT{10 * COIN};
constexpr CAmount MWEB_FEE{10'000};
constexpr CAmount CANONICAL_FEE{20'000};
constexpr int64_t TEST_TIME{1'601'450'001};
constexpr size_t ANCESTOR_LIMIT{5};

CMutableTransaction WithMWEB(const test::Tx& mweb_tx)
{
    CMutableTransaction tx;
    tx.mweb_tx = mw::MutableTx::From(*mweb_tx.GetTransaction());
    for (const PegInCoin& pegin : mweb_tx.GetPegIns()) {
        tx.vout.emplace_back(pegin.GetAmount(), GetScriptForPegin(pegin.GetKernelID()));
    }
    if (!tx.vout.empty()) {
        tx.vin.emplace_back(uint256{mweb_tx.GetTransaction()->GetHash().vec()}, 0);
        tx.vin.front().scriptWitness.stack = {WITNESS_STACK_ELEM_OP_TRUE};
    }
    return tx;
}

CTransactionRef CanonicalSpend(const COutPoint& input, const CAmount amount)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(input);
    tx.vin.front().scriptWitness.stack = {WITNESS_STACK_ELEM_OP_TRUE};
    tx.vout.emplace_back(amount, P2WSH_OP_TRUE);
    return MakeTransactionRef(tx);
}

// Extra kernels are signed and their blinds are included in the offset, so
// feature and lock-height tests do not fail incidentally on invalid signatures.
test::Tx WithExtraKernel(const test::Tx& tx, const std::optional<int32_t> lock_height = std::nullopt,
                        const std::vector<uint8_t>& extra_data = {})
{
    const auto& original = tx.GetTransaction();
    const BlindingFactor blind = BlindingFactor::Random();
    auto kernels = original->GetKernels();
    kernels.push_back(mw::Kernel::Create(blind, std::nullopt, 0, std::nullopt, {}, lock_height, extra_data));
    return test::Tx{mw::Transaction::Create(
        Blinds(original->GetKernelOffset()).Sub(blind).Total(), original->GetStealthOffset(),
        original->GetInputs(), original->GetOutputs(), std::move(kernels)), tx.GetOutputs()};
}

// Kernels do not commit to outputs, so an output can be swapped for another of
// the same value from the same sender by rebalancing the kernel offset alone.
test::Tx WithOutputReplaced(const test::Tx& tx, const size_t index, const test::TxOutput& replacement)
{
    const auto& original = tx.GetTransaction();
    auto outputs = tx.GetOutputs();
    BOOST_REQUIRE_EQUAL(outputs.at(index).GetAmount(), replacement.GetAmount());
    const BlindingFactor kernel_offset = Blinds(original->GetKernelOffset())
        .Add(replacement.GetBlind())
        .Sub(outputs[index].GetBlind())
        .Total();
    outputs[index] = replacement;
    std::vector<mw::Output> mweb_outputs;
    for (const auto& output : outputs) mweb_outputs.push_back(output.GetOutput());
    return test::Tx{mw::Transaction::Create(
        kernel_offset, original->GetStealthOffset(),
        original->GetInputs(), std::move(mweb_outputs), original->GetKernels()), outputs};
}

/**
 * Exercise real admission with standardness, fees, signatures, and consistency
 * checks enabled. Only initial funding is seeded into chainstate. A small
 * ancestor limit keeps the boundary tests readable without long artificial chains.
 */
class MWEBMempoolTestingSetup : public TestingSetup
{
public:
    explicit MWEBMempoolTestingSetup(const bool enable_replacement = false)
        : TestingSetup{CBaseChainParams::REGTEST, {
              "-acceptnonstdtxn=0", enable_replacement ? "-mempoolreplacement=1" : "-mempoolreplacement=0",
              "-limitancestorcount=5",
              "-vbparams=mweb:-1:9223372036854775807:0:0"}},
          m_pool{*m_node.mempool},
          m_coins{m_node.chainman->ActiveChainstate().CoinsTip()},
          m_view{m_coins.GetMWEBCacheView()},
          m_address{PublicKey::From(SecretKey::Random()), PublicKey::From(m_spend_key)}
    {
        SetMockTime(TEST_TIME);
        BOOST_REQUIRE(m_pool.m_require_standard);
        BOOST_REQUIRE_EQUAL(m_pool.m_enable_rbf, enable_replacement);
        BOOST_REQUIRE_EQUAL(m_pool.m_limits.ancestor_count, ANCESTOR_LIMIT);
    }

    // Standard hybrid transactions carry their fee on the peg-in kernel itself.
    test::Tx Pegin(const CAmount amount = FUNDING_AMOUNT, const CAmount fee = MWEB_FEE) const
    {
        const test::TxOutput output = test::TxOutput::Create(m_sender_key, m_address, amount - fee);
        const BlindingFactor kernel_blind = BlindingFactor::Random();
        const auto kernel = mw::Kernel::Create(kernel_blind, std::nullopt, fee, amount, {}, std::nullopt, {});
        return test::Tx{mw::Transaction::Create(
            Blinds(output.GetBlind()).Sub(kernel_blind).Total(), m_sender_key,
            {}, {output.GetOutput()}, {kernel}), {output}};
    }

    SecretKey OutputKey(const test::TxOutput& output) const
    {
        return mw::DeriveOutputSpendKey(m_spend_key,
            mw::DeriveSharedSecret(m_sender_key, m_address, output.GetAmount()));
    }

    test::Tx Spend(const std::vector<test::TxOutput>& inputs, const CAmount fee = MWEB_FEE,
                   const std::vector<PegOutCoin>& pegouts = {}, const size_t num_outputs = 1) const
    {
        test::TxBuilder builder;
        CAmount change{-fee};
        for (const auto& input : inputs) {
            builder.AddInput(input.GetAmount(), OutputKey(input), input.GetBlind(), input.GetOutputID());
            change += input.GetAmount();
        }
        for (const auto& pegout : pegouts) change -= pegout.GetAmount();
        BOOST_REQUIRE_GT(change, 0);
        BOOST_REQUIRE_GT(num_outputs, 0U);
        const CAmount amount = change / num_outputs;
        for (size_t i = 0; i < num_outputs; ++i) {
            const CAmount output_amount = i + 1 == num_outputs ? change : amount;
            builder.AddOutput(output_amount, m_sender_key, m_address);
            change -= output_amount;
        }
        if (pegouts.empty()) {
            builder.AddPlainKernel(fee);
        } else {
            builder.AddPegoutKernel(pegouts, fee);
        }
        return builder.Build();
    }

    test::Tx Spend(const test::TxOutput& input, const CAmount fee = MWEB_FEE,
                   const std::vector<PegOutCoin>& pegouts = {}) const
    {
        return Spend(std::vector<test::TxOutput>{input}, fee, pegouts);
    }

    // Spend into outputs of exactly the given amounts; the inputs must cover them and the fee.
    test::Tx SpendTo(const std::vector<test::TxOutput>& inputs, const std::vector<CAmount>& amounts,
                     const CAmount fee = MWEB_FEE) const
    {
        test::TxBuilder builder;
        for (const auto& input : inputs) {
            builder.AddInput(input.GetAmount(), OutputKey(input), input.GetBlind(), input.GetOutputID());
        }
        for (const CAmount amount : amounts) builder.AddOutput(amount, m_sender_key, m_address);
        builder.AddPlainKernel(fee);
        return builder.Build();
    }

    // Kernels do not commit to inputs either: anyone can add a zero-value
    // input of their own to a transaction by rebalancing its two offsets.
    test::Tx WithExtraInput(const test::Tx& tx, const test::TxOutput& input) const
    {
        BOOST_REQUIRE_EQUAL(input.GetAmount(), 0U);
        const auto& original = tx.GetTransaction();
        const SecretKey input_key = SecretKey::Random();
        const SecretKey output_key = OutputKey(input);
        auto inputs = original->GetInputs();
        inputs.push_back(mw::Input::Create(input.GetOutputID(), input.GetCommitment(), input_key, output_key));
        return test::Tx{mw::Transaction::Create(
            Blinds(original->GetKernelOffset()).Sub(input.GetBlind()).Total(),
            Blinds(original->GetStealthOffset()).Sub(output_key).Add(input_key).Total(),
            std::move(inputs), original->GetOutputs(), original->GetKernels()), tx.GetOutputs()};
    }

    // Seed a canonical coin and spend it, paying CANONICAL_FEE, into one output of the given amount.
    CTransactionRef FundCanonical(const CAmount amount)
    {
        LOCK(cs_main);
        const COutPoint coin{InsecureRand256(), 0};
        m_coins.AddCoin(coin,
            Coin{CTxOut{amount + CANONICAL_FEE, P2WSH_OP_TRUE}, m_node.chainman->ActiveChain().Height(), false}, false);
        return CanonicalSpend(coin, amount);
    }

    test::Tx FundMWEB()
    {
        LOCK(cs_main);
        const auto funding = Pegin(FUNDING_AMOUNT, 0);
        const auto block = mw::CoinsViewCache(m_view).BuildNextBlock(0, {funding.GetTransaction()});
        m_view->ApplyBlock(block);
        m_funded_amount += FUNDING_AMOUNT;
        return funding;
    }

    CTransactionRef FundPegin(const test::Tx& mweb_tx, const CAmount canonical_fee = CANONICAL_FEE,
                              const CAmount canonical_change = 0)
    {
        LOCK(cs_main);
        CMutableTransaction mutable_tx = WithMWEB(mweb_tx);
        if (canonical_change > 0) mutable_tx.vout.emplace_back(canonical_change, P2WSH_OP_TRUE);
        const auto tx = MakeTransactionRef(mutable_tx);
        BOOST_REQUIRE_EQUAL(tx->vin.size(), 1U);
        m_coins.AddCoin(tx->vin.front().prevout,
            Coin{CTxOut{tx->GetValueOut() + canonical_fee, P2WSH_OP_TRUE}, m_node.chainman->ActiveChain().Height(), false}, false);
        return tx;
    }

    MempoolAcceptResult Submit(const CTransactionRef& tx, const bool test_accept = false)
    {
        LOCK(cs_main);
        return m_node.chainman->ProcessTransaction(tx, test_accept);
    }

    void Accept(const CTransactionRef& tx, const CAmount fee = MWEB_FEE)
    {
        const auto result = Submit(tx);
        BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
        BOOST_REQUIRE(result.m_base_fees.has_value());
        BOOST_CHECK_EQUAL(*result.m_base_fees, fee);
        BOOST_REQUIRE(result.m_mweb_weight.has_value());
        BOOST_CHECK_EQUAL(*result.m_mweb_weight, tx->mweb_tx.GetMWEBWeight());
    }

    void Reject(const CTransactionRef& tx, const TxValidationResult error, const std::string& reason,
                const std::vector<CTransactionRef>& unchanged = {})
    {
        const auto result = Submit(tx);
        BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::INVALID, result.m_state.ToString());
        BOOST_CHECK(result.m_state.GetResult() == error);
        BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), reason);
        CheckPool(unchanged);
    }

    // Check exact membership and both MWEB indexes, not just the transaction
    // count. The built-in consistency checker also validates cached graph totals.
    void CheckPool(const std::vector<CTransactionRef>& expected)
    {
        LOCK2(cs_main, m_pool.cs);
        BOOST_REQUIRE_EQUAL(m_pool.size(), expected.size());
        std::map<AnyOutputID, const CTransaction*> spenders;
        std::map<mw::Hash, const CTransaction*> creators;
        std::map<mw::Hash, const CTransaction*> kernel_carriers;
        for (const auto& tx : expected) {
            BOOST_CHECK(m_pool.get(tx->GetHash()) == tx);
            BOOST_CHECK(m_pool.exists(GenTxid::Wtxid(tx->GetWitnessHash())));
            for (const auto& input : tx->GetInputs()) spenders.emplace(input.GetID(), tx.get());
            for (const auto& output_id : tx->mweb_tx.GetOutputIDs()) creators.emplace(output_id, tx.get());
            for (const auto& kernel_id : tx->mweb_tx.GetKernelIDs()) kernel_carriers.emplace(kernel_id, tx.get());
        }
        BOOST_CHECK(m_pool.mapTxOutputs_MWEB == creators);
        BOOST_CHECK(m_pool.mapTxKernels_MWEB == kernel_carriers);
        BOOST_REQUIRE_EQUAL(m_pool.mapNextTx.size(), spenders.size());
        for (const auto& [input, spender] : spenders) {
            BOOST_CHECK(m_pool.isSpent(input));
            BOOST_CHECK(m_pool.GetConflictTx(input) == spender);
        }
        m_pool.check(m_coins, m_node.chainman->ActiveChain().Height() + 1);
    }

    void CheckGraph(const CTransactionRef& tx, const std::vector<CTransactionRef>& ancestors,
                    const std::vector<CTransactionRef>& descendants)
    {
        LOCK(m_pool.cs);
        const auto entry = m_pool.mapTx.find(tx->GetHash());
        BOOST_REQUIRE(entry != m_pool.mapTx.end());
        BOOST_CHECK_EQUAL(entry->GetCountWithAncestors(), ancestors.size());
        BOOST_CHECK_EQUAL(entry->GetCountWithDescendants(), descendants.size());
        uint64_t ancestor_weight{0}, descendant_weight{0};
        uint64_t ancestor_size{0}, descendant_size{0};
        int64_t ancestor_sigops{0};
        CAmount ancestor_fees{0}, descendant_fees{0};
        for (const auto& ancestor : ancestors) {
            const auto ancestor_entry = m_pool.mapTx.find(ancestor->GetHash());
            ancestor_weight += ancestor->mweb_tx.GetMWEBWeight();
            ancestor_fees += ancestor_entry->GetModifiedFee();
            ancestor_size += ancestor_entry->GetTxSize();
            ancestor_sigops += ancestor_entry->GetSigOpCost();
        }
        for (const auto& descendant : descendants) {
            const auto descendant_entry = m_pool.mapTx.find(descendant->GetHash());
            descendant_weight += descendant->mweb_tx.GetMWEBWeight();
            descendant_fees += descendant_entry->GetModifiedFee();
            descendant_size += descendant_entry->GetTxSize();
        }
        BOOST_CHECK_EQUAL(entry->GetSizeWithAncestors(), ancestor_size);
        BOOST_CHECK_EQUAL(entry->GetSizeWithDescendants(), descendant_size);
        BOOST_CHECK_EQUAL(entry->GetSigOpCostWithAncestors(), ancestor_sigops);
        BOOST_CHECK_EQUAL(entry->GetMWEBWeightWithAncestors(), ancestor_weight);
        BOOST_CHECK_EQUAL(entry->GetMWEBWeightWithDescendants(), descendant_weight);
        BOOST_CHECK_EQUAL(entry->GetModFeesWithAncestors(), ancestor_fees);
        BOOST_CHECK_EQUAL(entry->GetModFeesWithDescendants(), descendant_fees);
    }

    void Remove(const CTransactionRef& tx, const MemPoolRemovalReason reason = MemPoolRemovalReason::EXPIRY)
    {
        LOCK(m_pool.cs);
        m_pool.removeRecursive(*tx, reason);
    }

    // Exercise removal accounting independently of block construction and chainstate.
    void RemoveEntries(const std::vector<CTransactionRef>& transactions, const MemPoolRemovalReason reason = MemPoolRemovalReason::BLOCK)
    {
        LOCK2(cs_main, m_pool.cs);
        CTxMemPool::setEntries entries;
        for (const auto& tx : transactions) {
            const auto entry = m_pool.mapTx.find(tx->GetHash());
            BOOST_REQUIRE(entry != m_pool.mapTx.end());
            entries.insert(entry);
        }
        m_pool.RemoveStaged(entries, /*updateDescendants=*/true, reason);
    }

    // Apply coins and deliver the block fields consumed by removeForBlock.
    // Header/PoW/HogEx validation belongs to the node and miner suites.
    void Confirm(const std::vector<CTransactionRef>& transactions)
    {
        LOCK2(cs_main, m_pool.cs);
        CBlock block;
        std::vector<mw::Transaction::CPtr> mweb_transactions;
        for (const auto& tx : transactions) {
            BOOST_REQUIRE(tx->HasMWEBTx());
            mweb_transactions.push_back(tx->mweb_tx.m_transaction);
            if (!tx->IsMWEBOnly()) {
                CMutableTransaction stripped{*tx};
                stripped.mweb_tx.SetNull();
                block.vtx.push_back(MakeTransactionRef(stripped));
            }
        }
        const int height = m_view->GetBestHeader() ? m_view->GetBestHeader()->GetHeight() + 1 : 1;
        block.mweb_block = MWEB::Block{mw::CoinsViewCache(m_view).BuildNextBlock(height, mweb_transactions)};
        m_view->ApplyBlock(block.mweb_block.m_block);
        for (const auto& tx : block.vtx) UpdateCoins(*tx, m_coins, height);
        m_pool.removeForBlock(block, height, nullptr);
    }

    void CheckCached(const CTransactionRef& tx)
    {
        LOCK(m_pool.cs);
        for (const auto& kernel_id : tx->mweb_tx.GetKernelIDs()) {
            BOOST_REQUIRE(m_pool.recentTxsByKernel.Cached(kernel_id));
            BOOST_CHECK(m_pool.recentTxsByKernel.Get(kernel_id) == tx);
        }
    }

    // Give the synthetic funded state a HogAddr so reorg tests can mine and
    // invalidate real blocks through the public chainstate API.
    void PrepareMining()
    {
        {
            LOCK(cs_main);
            BOOST_REQUIRE_EQUAL(m_pool.size(), 0U);
            if (!m_view->GetBestHeader()) {
                m_view->ApplyBlock(mw::CoinsViewCache(m_view).BuildNextBlock(0, {}));
            }
            CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
            BOOST_REQUIRE_EQUAL(tip->nHeight, 0);
            tip->mweb_header = m_view->GetBestHeader();
            tip->hogex_hash = uint256::ONE;
            tip->mweb_amount = m_funded_amount;
            m_coins.AddCoin(COutPoint{tip->hogex_hash, 0},
                Coin{CTxOut{m_funded_amount, CScript() << OP_8 << tip->mweb_header->GetHash().vec()}, 0, false}, false);
        }
        // Keep this anchor block: height-zero canonical undo entries have legacy
        // metadata semantics and cannot restore the synthetic genesis HogAddr.
        MineBlock(m_node, P2WSH_OP_TRUE);
    }

    // Mine a block assembled earlier, whatever the mempool has come to hold since.
    void MinePrepared(const std::shared_ptr<CBlock>& block)
    {
        while (!CheckProofOfWork(block->GetPoWHash(), block->nBits, Params().GetConsensus())) {
            ++block->nNonce;
            BOOST_REQUIRE(block->nNonce != 0);
        }
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(block, /*force_processing=*/true, /*min_pow_checked=*/true, nullptr));
        BOOST_REQUIRE(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()) == block->GetHash());
    }

    void InvalidateTip()
    {
        CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BlockValidationState state;
        BOOST_REQUIRE_MESSAGE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, tip), state.ToString());
    }

    // Mine two blocks, take them back and return the first one, so Reconsider() can switch to them later.
    CBlockIndex* MineFork()
    {
        MineBlock(m_node, P2WSH_OP_TRUE);
        CBlockIndex* fork = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        MineBlock(m_node, P2WSH_OP_TRUE);
        BlockValidationState state;
        BOOST_REQUIRE_MESSAGE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, fork), state.ToString());
        return fork;
    }

    void Reconsider(CBlockIndex* fork)
    {
        WITH_LOCK(cs_main, m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(fork));
        BlockValidationState state;
        BOOST_REQUIRE_MESSAGE(m_node.chainman->ActiveChainstate().ActivateBestChain(state), state.ToString());
        BOOST_REQUIRE(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Contains(fork)));
    }

    PackageMempoolAcceptResult SubmitPackage(const std::vector<CTransactionRef>& transactions, const bool test_accept = false)
    {
        LOCK(cs_main);
        return ProcessNewPackage(m_node.chainman->ActiveChainstate(), m_pool, transactions, test_accept);
    }

    CTxMemPool& m_pool;
    CCoinsViewCache& m_coins;
    mw::CoinsViewCache::Ptr m_view;
    SecretKey m_spend_key{SecretKey::Random()};
    SecretKey m_sender_key{SecretKey::Random()};
    StealthAddress m_address;
    CAmount m_funded_amount{0};
};

// Maturity depends on chain height, not MWEB activation. A few empty regtest
// blocks and a seeded HogEx output suffice to exercise admission and rollback.
// Same fixture with transaction replacement enabled, for replacement-path tests.
struct RBFMWEBMempoolTestingSetup : MWEBMempoolTestingSetup {
    RBFMWEBMempoolTestingSetup() : MWEBMempoolTestingSetup{/*enable_replacement=*/true} {}
};

struct PegoutMaturityTestingSetup : public TestingSetup
{
    PegoutMaturityTestingSetup()
        : TestingSetup{CBaseChainParams::REGTEST, {"-acceptnonstdtxn=0"}}
    {
        SetMockTime(TEST_TIME);
        for (int i = 0; i < PEGOUT_MATURITY - 2; ++i) MineBlock(m_node, P2WSH_OP_TRUE);
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().CoinsTip().AddCoin(m_pegout,
            Coin{CTxOut{FUNDING_AMOUNT, P2WSH_OP_TRUE}, 0, false, /*fPegoutIn=*/true}, false);
    }

    MempoolAcceptResult Submit(const CTransactionRef& tx)
    {
        LOCK(cs_main);
        return m_node.chainman->ProcessTransaction(tx);
    }

    COutPoint m_pegout{uint256::ONE, 0};
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mweb_mempool_tests, MWEBMempoolTestingSetup)

// A standard peg-in records both fee components and indexes its MWEB output without adding it to chainstate.
BOOST_AUTO_TEST_CASE(admit_pegin_with_canonical_and_mweb_fees)
{
    const auto pegin = FundPegin(Pegin());
    Accept(pegin, CANONICAL_FEE + MWEB_FEE);
    CheckPool({pegin});
    LOCK(m_pool.cs);
    BOOST_CHECK_EQUAL(m_pool.GetTotalFee(), CANONICAL_FEE + MWEB_FEE);
    const auto output_id = *pegin->mweb_tx.GetOutputIDs().begin();
    uint256 creator;
    BOOST_REQUIRE(m_pool.GetCreatedTx(output_id, creator));
    BOOST_CHECK(creator == pegin->GetHash());
    BOOST_CHECK(!m_view->HasCoin(output_id));
}

// A pure MWEB transfer needs no canonical inputs or outputs and reserves its confirmed input in the mempool.
BOOST_AUTO_TEST_CASE(admit_transfer_of_confirmed_output)
{
    const auto funding = FundMWEB();
    const auto transfer = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front())));
    BOOST_REQUIRE(transfer->IsMWEBOnly());
    Accept(transfer);
    CheckPool({transfer});
    BOOST_CHECK(m_view->HasCoin(funding.GetOutputs().front().GetOutputID()));
}

// A peg-out is admitted as MWEB data; its destination is not yet a spendable canonical mempool output.
BOOST_AUTO_TEST_CASE(admit_pegout_with_mweb_change)
{
    const auto funding = FundMWEB();
    const auto pegout = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front(), MWEB_FEE,
        {{3 * COIN, P2WSH_OP_TRUE}})));
    Accept(pegout);
    CheckPool({pegout});
    BOOST_CHECK(pegout->vout.empty());
    LOCK(m_pool.cs);
    CCoinsViewMemPool view{&m_coins, m_pool};
    Coin coin;
    BOOST_CHECK(!view.GetCoin(COutPoint{pegout->GetHash(), 0}, coin));
}

// A missing parent rejects the child, but retrying after the peg-in is admitted succeeds and links the dependency.
BOOST_AUTO_TEST_CASE(retry_child_after_admitting_parent)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Reject(child, TxValidationResult::TX_MISSING_INPUTS, "bad-txns-inputs-missingorspent");
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    Accept(child);
    CheckPool({parent, child});
    CheckGraph(parent, {parent}, {parent, child});
    CheckGraph(child, {parent, child}, {child});
}

// Test-only admission validates the transaction and reports its fees, but reserves no inputs and creates no indexes.
BOOST_AUTO_TEST_CASE(test_accept_does_not_change_mempool_or_chainstate)
{
    const auto funding = FundMWEB();
    const auto transfer = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front())));
    const auto header = m_view->GetBestHeader();
    const auto leafset = m_view->GetLeafSet()->Root();
    const auto result = Submit(transfer, /*test_accept=*/true);
    BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
    BOOST_REQUIRE(result.m_base_fees.has_value());
    BOOST_CHECK_EQUAL(*result.m_base_fees, MWEB_FEE);
    CheckPool({});
    BOOST_CHECK(m_view->GetBestHeader() == header);
    BOOST_CHECK(m_view->GetLeafSet()->Root() == leafset);
    BOOST_CHECK(m_view->HasCoin(funding.GetOutputs().front().GetOutputID()));
    Accept(transfer);
    CheckPool({transfer});
}

// A duplicate submission is rejected without duplicating the transaction, fee total, or MWEB indexes.
BOOST_AUTO_TEST_CASE(duplicate_submission_preserves_existing_entry)
{
    const auto pegin = FundPegin(Pegin());
    Accept(pegin, CANONICAL_FEE + MWEB_FEE);
    Reject(pegin, TxValidationResult::TX_CONFLICT, "txn-already-in-mempool", {pegin});
}

// A conflicting MWEB spend cannot displace the accepted transaction or its child when replacement is disabled.
BOOST_AUTO_TEST_CASE(conflicting_spend_preserves_parent_and_child)
{
    const auto funding = FundMWEB();
    const auto first_mweb = Spend(funding.GetOutputs().front());
    const auto first = MakeTransactionRef(WithMWEB(first_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend(first_mweb.GetOutputs().front())));
    const auto conflict = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front(), 10 * MWEB_FEE)));
    Accept(first);
    Accept(child);
    Reject(conflict, TxValidationResult::TX_MEMPOOL_POLICY, "txn-mempool-conflict", {first, child});
    CheckGraph(first, {first}, {first, child});
}

// Two valid transactions carrying the same kernel but disjoint inputs and outputs conflict:
// only one of them can ever be mined, so the second is rejected instead of coexisting and
// letting a block mining the first silently evict a payment inside the second.
BOOST_AUTO_TEST_CASE(shared_kernel_is_a_mempool_conflict)
{
    const auto first_funding = FundMWEB();
    const auto second_funding = FundMWEB();

    // Attach one shared, independently signed kernel to two otherwise unrelated spends.
    const auto shared_blind = BlindingFactor::Random();
    const auto shared_kernel = mw::Kernel::Create(shared_blind, std::nullopt, 0, std::nullopt, {}, std::nullopt, {});
    const auto with_shared_kernel = [&](const test::Tx& tx) {
        const auto& original = tx.GetTransaction();
        auto kernels = original->GetKernels();
        kernels.push_back(shared_kernel);
        return test::Tx{mw::Transaction::Create(
            Blinds(original->GetKernelOffset()).Sub(shared_blind).Total(), original->GetStealthOffset(),
            original->GetInputs(), original->GetOutputs(), std::move(kernels)), tx.GetOutputs()};
    };

    const auto decoy = MakeTransactionRef(WithMWEB(with_shared_kernel(Spend(first_funding.GetOutputs().front()))));
    const auto rival = MakeTransactionRef(WithMWEB(with_shared_kernel(Spend(second_funding.GetOutputs().front()))));
    Accept(decoy);
    Reject(rival, TxValidationResult::TX_MEMPOOL_POLICY, "mweb-kernel-conflict", {decoy});
}

// An aggregate containing a mempool transaction shares that transaction's inputs and kernel;
// with replacement disabled the input conflict rejects it before the kernel check is reached.
BOOST_AUTO_TEST_CASE(aggregate_of_mempool_transaction_is_a_conflict)
{
    const auto first_funding = FundMWEB();
    const auto second_funding = FundMWEB();
    const auto payment = Spend(first_funding.GetOutputs().front());
    const auto payment_tx = MakeTransactionRef(WithMWEB(payment));
    Accept(payment_tx);

    const auto other = Spend(second_funding.GetOutputs().front());
    const test::Tx aggregate{Aggregation::Aggregate({payment.GetTransaction(), other.GetTransaction()}), {}};
    Reject(MakeTransactionRef(WithMWEB(aggregate)), TxValidationResult::TX_MEMPOOL_POLICY, "txn-mempool-conflict", {payment_tx});
}

// A fee-bumped replacement that keeps the same MWEB body replaces the original when replacement
// is enabled: its shared kernels and outputs belong to the transaction being replaced, so the
// kernel and duplicate-output conflict checks must defer to the replacement machinery.
BOOST_FIXTURE_TEST_CASE(same_mweb_body_replacement_is_allowed, RBFMWEBMempoolTestingSetup)
{
    const auto pegin_mweb = Pegin();
    CMutableTransaction mutable_original = WithMWEB(pegin_mweb);
    // Signal BIP125 replaceability and add a canonical change output to bump the fee from.
    mutable_original.vin.front().nSequence = CTxIn::SEQUENCE_FINAL - 2;
    mutable_original.vout.emplace_back(COIN, P2WSH_OP_TRUE);
    const auto original = MakeTransactionRef(mutable_original);
    {
        LOCK(cs_main);
        m_coins.AddCoin(original->vin.front().prevout,
            Coin{CTxOut{original->GetValueOut() + CANONICAL_FEE, P2WSH_OP_TRUE},
                 m_node.chainman->ActiveChain().Height(), false}, false);
    }
    Accept(original, CANONICAL_FEE + MWEB_FEE);

    CMutableTransaction mutable_replacement = mutable_original;
    mutable_replacement.vout.back().nValue -= CANONICAL_FEE;
    const auto replacement = MakeTransactionRef(mutable_replacement);
    Accept(replacement, 2 * CANONICAL_FEE + MWEB_FEE);
    CheckPool({replacement});
}

// A replacement needs a higher fee rate than the original, and both are compared like the block
// assembler does it: without the flat MWEB fee. Its MWEB data has to be paid for on top.
BOOST_FIXTURE_TEST_CASE(replacement_fees_with_mweb_data, RBFMWEBMempoolTestingSetup)
{
    // All transactions spend the same coin and get change, which sets the fee.
    const COutPoint coin{InsecureRand256(), 0};
    const CAmount coin_amount{2 * FUNDING_AMOUNT};
    WITH_LOCK(cs_main, m_coins.AddCoin(coin,
        Coin{CTxOut{coin_amount, P2WSH_OP_TRUE}, m_node.chainman->ActiveChain().Height(), false}, false));
    const auto with_fee = [&](CMutableTransaction tx, const CAmount fee) {
        tx.vin.assign(1, CTxIn{coin, CScript{}, CTxIn::SEQUENCE_FINAL - 2});
        tx.vin.front().scriptWitness.stack = {WITNESS_STACK_ELEM_OP_TRUE};
        const CAmount canonical_fee = fee - (tx.mweb_tx.IsNull() ? 0 : MWEB_FEE);
        tx.vout.emplace_back(0, P2WSH_OP_TRUE);
        tx.vout.back().nValue = coin_amount - CTransaction(tx).GetValueOut() - canonical_fee;
        return MakeTransactionRef(tx);
    };
    const auto fee_at = [&](const CMutableTransaction& tx, const CAmount sat_per_vb) {
        const auto ref = with_fee(tx, COIN);
        return CFeeRate(sat_per_vb * 1000).GetFee(GetVirtualTransactionSize(*ref), ref->mweb_tx.GetMWEBWeight());
    };

    const CMutableTransaction normal;
    const CMutableTransaction pegin{WithMWEB(Pegin())};
    CMutableTransaction large;
    large.vout.assign(50, CTxOut{COIN / 100, P2WSH_OP_TRUE});

    const auto original = with_fee(normal, fee_at(normal, 100));
    Accept(original, fee_at(normal, 100));

    // The peg-in pays more in total, but the block assembler prefers the original.
    BOOST_REQUIRE_GT(fee_at(pegin, 99), fee_at(normal, 100));
    Reject(with_fee(pegin, fee_at(pegin, 99)), TxValidationResult::TX_MEMPOOL_POLICY, "insufficient fee", {original});
    const auto replacement = with_fee(pegin, fee_at(pegin, 110));
    Accept(replacement, fee_at(pegin, 110));
    CheckPool({replacement});

    // A larger normal transaction pays more too, but it needs a higher fee rate than the peg-in.
    BOOST_REQUIRE_GT(fee_at(large, 109), fee_at(pegin, 110));
    Reject(with_fee(large, fee_at(large, 109)), TxValidationResult::TX_MEMPOOL_POLICY, "insufficient fee", {replacement});

    // The same peg-in again has to pay for its bytes and for its MWEB weight.
    const CAmount relay_fee = m_pool.m_incremental_relay_feerate.GetFee(
        GetVirtualTransactionSize(*replacement), replacement->mweb_tx.GetMWEBWeight());
    BOOST_REQUIRE_GT(relay_fee, m_pool.m_incremental_relay_feerate.GetFee(GetVirtualTransactionSize(*replacement)));
    Reject(with_fee(pegin, fee_at(pegin, 110) + relay_fee - 1), TxValidationResult::TX_MEMPOOL_POLICY, "insufficient fee", {replacement});
    const auto last = with_fee(pegin, fee_at(pegin, 110) + relay_fee);
    Accept(last, fee_at(pegin, 110) + relay_fee);
    CheckPool({last});
}

// An MWEB output ID does not commit to its creating transaction, so a balanced transaction can
// re-create an output someone else created. Such a copy can never be mined while the original
// output exists and must be rejected whether the original is in the mempool or on chain.
BOOST_AUTO_TEST_CASE(duplicate_mweb_output_is_rejected)
{
    const auto first_funding = FundMWEB();
    const auto second_funding = FundMWEB();
    const auto original_mweb = Spend(first_funding.GetOutputs().front());
    const auto original = MakeTransactionRef(WithMWEB(original_mweb));

    // Replace an equal-amount spend's output with the original's output, rebalancing the kernel offset.
    const auto cover = Spend(second_funding.GetOutputs().front());
    const auto& cover_tx = cover.GetTransaction();
    const auto& cover_output = cover.GetOutputs().front();
    const auto& target = original_mweb.GetOutputs().front();
    const auto copy = mw::Transaction::Create(
        Blinds(cover_tx->GetKernelOffset()).Add(target.GetBlind()).Sub(cover_output.GetBlind()).Total(),
        cover_tx->GetStealthOffset(), cover_tx->GetInputs(), {target.GetOutput()}, cover_tx->GetKernels());
    BOOST_REQUIRE(!copy->Validate());
    const auto copy_tx = MakeTransactionRef(WithMWEB(test::Tx{copy, {target}}));

    Accept(original);
    Reject(copy_tx, TxValidationResult::TX_CONFLICT, "mweb-output-already-in-mempool", {original});

    Confirm({original});
    Reject(copy_tx, TxValidationResult::TX_CONFLICT, "mweb-output-already-known");
}

// A block creating an output that a mempool transaction also creates makes that transaction
// unminable; connecting the block must evict it even without any shared kernel or input.
BOOST_AUTO_TEST_CASE(block_creating_duplicate_output_evicts_copy)
{
    const auto first_funding = FundMWEB();
    const auto second_funding = FundMWEB();
    const auto original_mweb = Spend(first_funding.GetOutputs().front());
    const auto original = MakeTransactionRef(WithMWEB(original_mweb));

    const auto cover = Spend(second_funding.GetOutputs().front());
    const auto& cover_tx = cover.GetTransaction();
    const auto& cover_output = cover.GetOutputs().front();
    const auto& target = original_mweb.GetOutputs().front();
    const auto copy = mw::Transaction::Create(
        Blinds(cover_tx->GetKernelOffset()).Add(target.GetBlind()).Sub(cover_output.GetBlind()).Total(),
        cover_tx->GetStealthOffset(), cover_tx->GetInputs(), {target.GetOutput()}, cover_tx->GetKernels());
    BOOST_REQUIRE(!copy->Validate());
    const auto copy_tx = MakeTransactionRef(WithMWEB(test::Tx{copy, {target}}));

    // The copy arrives first, so the mempool accepts it; the block then mines the original creator.
    Accept(copy_tx);
    Confirm({original});
    CheckPool({});

    // Evicted as a conflict, not mined: the copy must not be cached for reorg replay.
    LOCK(m_pool.cs);
    for (const auto& id : copy_tx->mweb_tx.GetKernelIDs()) BOOST_CHECK(!m_pool.recentTxsByKernel.Cached(id));
}

// A mismatched canonical peg-in amount is rejected without reserving its input, allowing the correct transaction later.
BOOST_AUTO_TEST_CASE(pegin_mismatch_does_not_poison_retry)
{
    const auto pegin = FundPegin(Pegin());
    CMutableTransaction invalid{*pegin};
    --invalid.vout.front().nValue;
    Reject(MakeTransactionRef(invalid), TxValidationResult::TX_WITNESS_MUTATED, "pegin-mismatch");
    Accept(pegin, CANONICAL_FEE + MWEB_FEE);
    CheckPool({pegin});
}

// A signed input using the wrong receiver key fails the UTXO metadata check, not signature validation.
BOOST_AUTO_TEST_CASE(input_receiver_key_must_match_confirmed_coin)
{
    const auto funding = FundMWEB();
    const auto& output = funding.GetOutputs().front();
    const auto wrong_key = test::TxBuilder()
        .AddInput(output.GetAmount(), SecretKey::Random(), output.GetBlind(), output.GetOutputID())
        .AddOutput(output.GetAmount() - MWEB_FEE).AddPlainKernel(MWEB_FEE).Build();
    BOOST_REQUIRE(!wrong_key.GetTransaction()->Validate());
    Reject(MakeTransactionRef(WithMWEB(wrong_key)), TxValidationResult::TX_CONSENSUS, "bad-txns-input-mismatch");
    const auto valid = MakeTransactionRef(WithMWEB(Spend(output)));
    Accept(valid);
    CheckPool({valid});
}

// A signed input committing to the wrong amount is rejected even if it names a real output and uses its receiver key.
BOOST_AUTO_TEST_CASE(input_commitment_must_match_confirmed_coin)
{
    const auto funding = FundMWEB();
    const auto& output = funding.GetOutputs().front();
    const auto wrong_amount = test::TxBuilder()
        .AddInput(output.GetAmount() + 1, OutputKey(output), output.GetBlind(), output.GetOutputID())
        .AddOutput(output.GetAmount() + 1 - MWEB_FEE).AddPlainKernel(MWEB_FEE).Build();
    BOOST_REQUIRE(!wrong_amount.GetTransaction()->Validate());
    Reject(MakeTransactionRef(WithMWEB(wrong_amount)), TxValidationResult::TX_CONSENSUS, "bad-txns-input-mismatch");
    const auto valid = MakeTransactionRef(WithMWEB(Spend(output)));
    Accept(valid);
    CheckPool({valid});
}

// The minimum relay fee includes MWEB weight even for a transaction with zero canonical virtual size.
BOOST_AUTO_TEST_CASE(mweb_relay_fee_boundary)
{
    const auto funding = FundMWEB();
    const auto probe = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front())));
    BOOST_REQUIRE_EQUAL(GetVirtualTransactionSize(*probe), 0);
    const CAmount minimum_fee = m_pool.m_min_relay_feerate.GetFee(0, probe->mweb_tx.GetMWEBWeight());
    const auto below = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front(), minimum_fee - 1)));
    Reject(below, TxValidationResult::TX_MEMPOOL_POLICY, "mempool min fee not met");
    const auto at_limit = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front(), minimum_fee)));
    Accept(at_limit, minimum_fee);
    CheckPool({at_limit});
}

// Peg-out destinations must satisfy canonical dust policy before the MWEB spend enters the mempool.
BOOST_AUTO_TEST_CASE(dust_pegout_is_rejected)
{
    const auto funding = FundMWEB();
    const auto dust = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front(), MWEB_FEE,
        {{1, P2WSH_OP_TRUE}})));
    Reject(dust, TxValidationResult::TX_NOT_STANDARD, "dust");
    const auto valid = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front(), MWEB_FEE,
        {{COIN, P2WSH_OP_TRUE}})));
    Accept(valid);
    CheckPool({valid});
}

// Consensus-valid extra kernel data remains nonstandard relay policy and must not leave mempool state behind.
BOOST_AUTO_TEST_CASE(nonstandard_kernel_features_are_rejected)
{
    const auto funding = FundMWEB();
    const auto extra_data = WithExtraKernel(Spend(funding.GetOutputs().front()), std::nullopt, {1});
    BOOST_REQUIRE(!extra_data.GetTransaction()->Validate());
    Reject(MakeTransactionRef(WithMWEB(extra_data)), TxValidationResult::TX_NOT_STANDARD, "non-standard-mweb-tx");
}

// A hybrid cannot carry unrelated aggregated kernels even when its signatures and peg-in amounts are valid.
BOOST_AUTO_TEST_CASE(hybrid_aggregation_is_not_standard)
{
    const auto aggregated = WithExtraKernel(Pegin());
    BOOST_REQUIRE(!aggregated.GetTransaction()->Validate());
    const auto pegin = FundPegin(aggregated);
    Reject(pegin, TxValidationResult::TX_NOT_STANDARD, "kernel-mismatch");
}

// An invalid output signature must not reserve the input or prevent resubmission of the original valid transfer.
BOOST_AUTO_TEST_CASE(invalid_signature_does_not_poison_retry)
{
    const auto funding = FundMWEB();
    const auto valid = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front())));
    CMutableTransaction invalid{*valid};
    invalid.mweb_tx.outputs.front().signature = Signature{};
    Reject(MakeTransactionRef(invalid), TxValidationResult::TX_WITNESS_MUTATED, "bad-mweb-txn-invalid-sig");
    Accept(valid);
    CheckPool({valid});
}

// MWEB kernel height locks are admitted at the next block's height, but rejected one block beyond it.
BOOST_AUTO_TEST_CASE(kernel_lock_height_boundary)
{
    const auto funding = FundMWEB();
    const auto transfer = Spend(funding.GetOutputs().front());
    const auto future = MakeTransactionRef(WithMWEB(WithExtraKernel(transfer, 2)));
    Reject(future, TxValidationResult::TX_PREMATURE_SPEND, "non-final");
    const auto next_block = MakeTransactionRef(WithMWEB(WithExtraKernel(transfer, 1)));
    Accept(next_block);
    CheckPool({next_block});
}

// A diamond-shaped MWEB graph counts its shared ancestor once and retains the other branch after recursive removal.
BOOST_AUTO_TEST_CASE(diamond_graph_tracks_shared_ancestors_and_branch_removal)
{
    const auto funding = FundMWEB();
    const auto parent_mweb = Spend({funding.GetOutputs().front()}, MWEB_FEE, {}, 2);
    const auto left_mweb = Spend(parent_mweb.GetOutputs()[0]);
    const auto right_mweb = Spend(parent_mweb.GetOutputs()[1]);
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    const auto left = MakeTransactionRef(WithMWEB(left_mweb));
    const auto right = MakeTransactionRef(WithMWEB(right_mweb));
    const auto join = MakeTransactionRef(WithMWEB(Spend({left_mweb.GetOutputs()[0], right_mweb.GetOutputs()[0]})));
    Accept(parent);
    Accept(left);
    Accept(right);
    Accept(join);
    CheckPool({parent, left, right, join});
    CheckGraph(parent, {parent}, {parent, left, right, join});
    CheckGraph(left, {parent, left}, {left, join});
    CheckGraph(right, {parent, right}, {right, join});
    CheckGraph(join, {parent, left, right, join}, {join});

    Remove(left);
    CheckPool({parent, right});
    CheckGraph(parent, {parent}, {parent, right});
    CheckGraph(right, {parent, right}, {right});
}

// A hybrid parent can have both canonical and MWEB children; removing it recursively clears both kinds of dependency.
BOOST_AUTO_TEST_CASE(hybrid_parent_tracks_both_canonical_and_mweb_children)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb, CANONICAL_FEE, COIN);
    const auto canonical_child = CanonicalSpend(COutPoint{parent->GetHash(), 1}, COIN - CANONICAL_FEE);
    const auto mweb_child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    const auto independent = FundPegin(Pegin(2 * COIN));
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    Accept(canonical_child, CANONICAL_FEE);
    Accept(mweb_child);
    Accept(independent, CANONICAL_FEE + MWEB_FEE);
    CheckPool({parent, canonical_child, mweb_child, independent});
    CheckGraph(parent, {parent}, {parent, canonical_child, mweb_child});
    CheckGraph(canonical_child, {parent, canonical_child}, {canonical_child});
    CheckGraph(mweb_child, {parent, mweb_child}, {mweb_child});

    Remove(parent);
    CheckPool({independent});
    CheckGraph(independent, {independent}, {independent});
}

// The ancestor limit includes the initial peg-in and every MWEB dependency, including transactions with zero vsize.
BOOST_AUTO_TEST_CASE(mweb_chain_obeys_ancestor_limit)
{
    auto current = Pegin();
    std::vector<CTransactionRef> chain{FundPegin(current)};
    Accept(chain.front(), CANONICAL_FEE + MWEB_FEE);
    for (size_t i = 1; i < ANCESTOR_LIMIT; ++i) {
        current = Spend(current.GetOutputs().front());
        chain.push_back(MakeTransactionRef(WithMWEB(current)));
        Accept(chain.back());
    }
    CheckPool(chain);
    CheckGraph(chain.back(), chain, {chain.back()});
    const auto beyond_limit = MakeTransactionRef(WithMWEB(Spend(current.GetOutputs().front())));
    Reject(beyond_limit, TxValidationResult::TX_MEMPOOL_POLICY, "too-long-mempool-chain", chain);
}

// Prioritising an MWEB parent updates descendant ancestor-fees without changing the fees actually paid by the pool.
BOOST_AUTO_TEST_CASE(prioritisation_updates_mweb_ancestor_fees)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    Accept(child);
    m_pool.PrioritiseTransaction(parent->GetHash(), 50'000);
    CheckPool({parent, child});
    CheckGraph(parent, {parent}, {parent, child});
    CheckGraph(child, {parent, child}, {child});
    LOCK(m_pool.cs);
    BOOST_CHECK_EQUAL(m_pool.GetTotalFee(), CANONICAL_FEE + 2 * MWEB_FEE);
    BOOST_CHECK_EQUAL(m_pool.mapTx.find(child->GetHash())->GetModFeesWithAncestors(),
                      CANONICAL_FEE + 2 * MWEB_FEE + 50'000);
}

// The coins overlay hides spent MWEB outputs, exposes unspent outputs with their metadata, and reveals them after removal.
BOOST_AUTO_TEST_CASE(coins_overlay_tracks_mweb_spends_and_removal)
{
    const auto funding = FundMWEB();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Accept(parent);
    LOCK2(cs_main, m_pool.cs);
    CCoinsViewMemPool view{&m_coins, m_pool};
    mw::Coin::CPtr coin;
    const auto& parent_output = parent_mweb.GetOutputs().front();
    BOOST_CHECK(!view.HaveCoin(funding.GetOutputs().front().GetOutputID()));
    BOOST_REQUIRE(view.GetMWEBCoin(parent_output.GetOutputID(), coin));
    BOOST_CHECK(coin->IsInMempool());
    BOOST_CHECK(coin->GetCommitment() == parent_output.GetCommitment());
    BOOST_CHECK(coin->GetReceiverPubKey() == parent_output.GetOutput().GetReceiverPubKey());

    Accept(child);
    BOOST_CHECK(!view.HaveCoin(parent_output.GetOutputID()));
    BOOST_CHECK(!view.GetMWEBCoin(parent_output.GetOutputID(), coin));
    Remove(child);
    BOOST_CHECK(view.HaveCoin(parent_output.GetOutputID()));
    BOOST_CHECK(view.GetMWEBCoin(parent_output.GetOutputID(), coin));
    CheckPool({parent});
}

// Expiring an old MWEB parent also removes its newer child, while an unrelated recent transaction remains.
BOOST_AUTO_TEST_CASE(expiration_removes_mweb_descendants)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    SetMockTime(TEST_TIME + 60);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    const auto independent = FundPegin(Pegin(2 * COIN));
    Accept(child);
    Accept(independent, CANONICAL_FEE + MWEB_FEE);
    LOCK2(cs_main, m_pool.cs);
    BOOST_CHECK_EQUAL(m_pool.Expire(std::chrono::seconds{TEST_TIME + 1}), 2);
    CheckPool({independent});
    for (const auto& id : parent->mweb_tx.GetKernelIDs()) BOOST_CHECK(!m_pool.recentTxsByKernel.Cached(id));
}

// Clearing a pool with MWEB dependencies removes every creator/spender index and permits the same transactions again.
BOOST_AUTO_TEST_CASE(clear_allows_clean_readmission)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    Accept(child);
    m_pool.clear();
    CheckPool({});
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    Accept(child);
    CheckPool({parent, child});
    CheckGraph(child, {parent, child}, {child});
}

// Mining a pure MWEB parent removes it by kernel ID, preserves its child, and resets the child's ancestor totals.
BOOST_AUTO_TEST_CASE(mined_parent_leaves_unmined_child)
{
    const auto funding = FundMWEB();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Accept(parent);
    Accept(child);
    Confirm({parent});
    CheckPool({child});
    CheckGraph(child, {child}, {child});
    CheckCached(parent);
    BOOST_CHECK(m_view->HasCoin(parent_mweb.GetOutputs().front().GetOutputID()));
}

// Removing a prefix parents first leaves only the unmined child's own totals.
BOOST_AUTO_TEST_CASE(removal_parent_first_preserves_graph_totals)
{
    const auto root_mweb = Pegin();
    const auto middle_mweb = Spend(root_mweb.GetOutputs().front());
    const auto root = FundPegin(root_mweb);
    const auto middle = MakeTransactionRef(WithMWEB(middle_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend(middle_mweb.GetOutputs().front())));
    Accept(root, CANONICAL_FEE + MWEB_FEE);
    Accept(middle);
    Accept(child);

    RemoveEntries({root});
    CheckGraph(middle, {middle}, {middle, child});
    CheckGraph(child, {middle, child}, {child});
    RemoveEntries({middle});
    CheckGraph(child, {child}, {child});
}

// Removing the same prefix children first must not leave detached ancestors in the child's cached totals.
BOOST_AUTO_TEST_CASE(removal_child_first_preserves_graph_totals)
{
    const auto root_mweb = Pegin();
    const auto middle_mweb = Spend(root_mweb.GetOutputs().front());
    const auto root = FundPegin(root_mweb);
    const auto middle = MakeTransactionRef(WithMWEB(middle_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend(middle_mweb.GetOutputs().front())));
    Accept(root, CANONICAL_FEE + MWEB_FEE);
    Accept(middle);
    Accept(child);

    RemoveEntries({middle});
    CheckGraph(root, {root}, {root});
    CheckGraph(child, {child}, {child});
    RemoveEntries({root});
    CheckGraph(child, {child}, {child});
}

// A single or batched removal must recompute both sides of a severed path while preserving alternate paths and fee deltas.
BOOST_AUTO_TEST_CASE(removal_preserves_alternate_ancestor_paths)
{
    for (const auto reason : {MemPoolRemovalReason::BLOCK, MemPoolRemovalReason::CONFLICT}) {
        for (const bool batch : {false, true}) {
            m_pool.clear();
            const auto detached_mweb = Pegin();
            const auto linked_mweb = Spend({FundMWEB().GetOutputs().front()}, MWEB_FEE, {}, 3);
            const auto bridge_mweb = Spend({detached_mweb.GetOutputs().front(), linked_mweb.GetOutputs()[0]});
            const auto child_mweb = Spend({bridge_mweb.GetOutputs().front(), linked_mweb.GetOutputs()[1]});
            const auto grandchild_mweb = Spend({child_mweb.GetOutputs().front(), linked_mweb.GetOutputs()[2]});
            const auto detached = FundPegin(detached_mweb);
            const auto linked = MakeTransactionRef(WithMWEB(linked_mweb));
            const auto bridge = MakeTransactionRef(WithMWEB(bridge_mweb));
            const auto child = MakeTransactionRef(WithMWEB(child_mweb));
            const auto grandchild = MakeTransactionRef(WithMWEB(grandchild_mweb));
            Accept(detached, CANONICAL_FEE + MWEB_FEE);
            for (const auto& tx : {linked, bridge, child, grandchild}) {
                Accept(tx);
            }
            m_pool.PrioritiseTransaction(linked->GetHash(), MWEB_FEE);
            CheckGraph(grandchild, {detached, linked, bridge, child, grandchild}, {grandchild});

            RemoveEntries(batch ? std::vector<CTransactionRef>{bridge, child} : std::vector<CTransactionRef>{bridge}, reason);
            CheckGraph(detached, {detached}, {detached});
            if (batch) {
                CheckGraph(linked, {linked}, {linked, grandchild});
                CheckGraph(grandchild, {linked, grandchild}, {grandchild});
            } else {
                CheckGraph(linked, {linked}, {linked, child, grandchild});
                CheckGraph(child, {linked, child}, {child, grandchild});
                CheckGraph(grandchild, {linked, child, grandchild}, {grandchild});
            }
        }
    }
}

// A mined hybrid arrives stripped of MWEB data, but removal caches the full original transaction for a later reorg.
BOOST_AUTO_TEST_CASE(mined_hybrid_caches_full_transaction)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    Accept(child);
    Confirm({parent});
    CheckPool({child});
    CheckGraph(child, {child}, {child});
    CheckCached(parent);
}

// All kernels of an aggregated pure-MWEB transaction identify the same full transaction in the reorg cache.
BOOST_AUTO_TEST_CASE(mined_aggregate_is_cached_under_every_kernel)
{
    const auto first_funding = FundMWEB();
    const auto second_funding = FundMWEB();
    const auto first = Spend(first_funding.GetOutputs().front());
    const auto second = Spend(second_funding.GetOutputs().front());
    const test::Tx combined{Aggregation::Aggregate({first.GetTransaction(), second.GetTransaction()}), {}};
    const auto aggregated = MakeTransactionRef(WithMWEB(combined));
    BOOST_REQUIRE_EQUAL(aggregated->mweb_tx.GetKernelIDs().size(), 2U);
    Accept(aggregated, 2 * MWEB_FEE);
    Confirm({aggregated});
    CheckPool({});
    CheckCached(aggregated);
}

// The reorg cache is bounded by the memory of its transactions as well as by the number of kernels. The oldest
// kernels go first, a transaction too large on its own is not kept, and an aggregate is counted once.
BOOST_AUTO_TEST_CASE(reorg_cache_is_bounded_by_kernel_count_and_memory)
{
    std::vector<CTransactionRef> txs;
    std::vector<mw::Hash> kernels;
    for (int i = 0; i < 3; ++i) {
        txs.push_back(MakeTransactionRef(WithMWEB(Pegin())));
        const auto kernel_ids = txs.back()->mweb_tx.GetKernelIDs();
        BOOST_REQUIRE_EQUAL(kernel_ids.size(), 1U);
        kernels.push_back(*kernel_ids.begin());
    }
    const size_t tx_bytes = RecursiveDynamicUsage(txs[0]);
    BOOST_REQUIRE_EQUAL(RecursiveDynamicUsage(txs[1]), tx_bytes);
    BOOST_REQUIRE_EQUAL(RecursiveDynamicUsage(txs[2]), tx_bytes);
    const size_t no_limit = std::numeric_limits<size_t>::max();

    // The oldest kernel is dropped when there are too many.
    {
        RecentMWEBTxCache cache(2, no_limit);
        for (int i = 0; i < 3; ++i) cache.Put(kernels[i], txs[i]);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);
        BOOST_CHECK(!cache.Cached(kernels[0]));
        BOOST_CHECK(cache.Get(kernels[0]) == nullptr);
        BOOST_CHECK(cache.Get(kernels[1]) == txs[1]);
        BOOST_CHECK(cache.Get(kernels[2]) == txs[2]);
    }

    // The oldest kernels are dropped when the transactions use too much memory.
    {
        RecentMWEBTxCache cache(1000, 2 * tx_bytes);
        cache.Put(kernels[0], txs[0]);
        cache.Put(kernels[1], txs[1]);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);
        BOOST_CHECK_GE(cache.DynamicMemoryUsage(), 2 * tx_bytes);
        cache.Put(kernels[2], txs[2]);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);
        BOOST_CHECK(!cache.Cached(kernels[0]));
        BOOST_CHECK(cache.Cached(kernels[1]));
        BOOST_CHECK(cache.Cached(kernels[2]));

        BOOST_CHECK(cache.EvictOldest());
        BOOST_CHECK(!cache.Cached(kernels[1]));
        BOOST_CHECK(cache.EvictOldest());
        BOOST_CHECK(!cache.EvictOldest());
        BOOST_CHECK_EQUAL(cache.Size(), 0U);
        BOOST_CHECK_EQUAL(cache.DynamicMemoryUsage(), 0U);
    }

    // A transaction that is too large on its own is not kept.
    {
        RecentMWEBTxCache cache(1000, tx_bytes - 1);
        cache.Put(kernels[0], txs[0]);
        BOOST_CHECK_EQUAL(cache.Size(), 0U);
        BOOST_CHECK_EQUAL(cache.DynamicMemoryUsage(), 0U);
    }

    // A transaction is counted once, however many of its kernels are cached.
    {
        const test::Tx combined{Aggregation::Aggregate({
            txs[0]->mweb_tx.m_transaction,
            txs[1]->mweb_tx.m_transaction
        }), {}};
        const CTransactionRef aggregate = MakeTransactionRef(WithMWEB(combined));
        const size_t aggregate_bytes = RecursiveDynamicUsage(aggregate);
        BOOST_REQUIRE_GT(aggregate_bytes, tx_bytes);

        RecentMWEBTxCache cache(1000, aggregate_bytes);
        cache.Put(kernels[0], aggregate);
        cache.Put(kernels[1], aggregate);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);
        BOOST_CHECK(cache.Get(kernels[0]) == aggregate);
        BOOST_CHECK(cache.Get(kernels[1]) == aggregate);
        BOOST_CHECK_LT(cache.DynamicMemoryUsage(), 2 * aggregate_bytes);

        // Putting a kernel again neither counts its transaction twice nor
        // makes the kernel newer.
        cache.Put(kernels[0], aggregate);
        BOOST_CHECK_EQUAL(cache.Size(), 2U);

        // The aggregate's memory is only given back with its last kernel, so
        // making room for another transaction drops both.
        cache.Put(kernels[2], txs[2]);
        BOOST_CHECK_EQUAL(cache.Size(), 1U);
        BOOST_CHECK(cache.Get(kernels[2]) == txs[2]);

        // A kernel can be moved to another transaction.
        cache.Put(kernels[2], txs[0]);
        BOOST_CHECK_EQUAL(cache.Size(), 1U);
        BOOST_CHECK(cache.Get(kernels[2]) == txs[0]);
        BOOST_CHECK_GE(cache.DynamicMemoryUsage(), tx_bytes);
        BOOST_CHECK_LT(cache.DynamicMemoryUsage(), 2 * tx_bytes);

        cache.Clear();
        BOOST_CHECK_EQUAL(cache.Size(), 0U);
        BOOST_CHECK_EQUAL(cache.DynamicMemoryUsage(), 0U);
    }
}

// A mined transaction kept for reorg replay counts towards the mempool's memory usage. Trimming gives that memory
// back before it evicts an unconfirmed transaction, without raising the mempool's minimum fee, and clearing the
// mempool clears the cache.
BOOST_AUTO_TEST_CASE(reorg_cache_counts_towards_mempool_usage_and_is_trimmed_first)
{
    const auto mined_funding = FundMWEB();
    const auto unconfirmed_funding = FundMWEB();
    const auto mined = MakeTransactionRef(WithMWEB(Spend(mined_funding.GetOutputs().front())));
    const auto unconfirmed = MakeTransactionRef(WithMWEB(Spend(unconfirmed_funding.GetOutputs().front())));
    const mw::Hash mined_kernel = *mined->mweb_tx.GetKernelIDs().begin();
    Accept(mined);
    Accept(unconfirmed);
    Confirm({mined});
    CheckPool({unconfirmed});
    CheckCached(mined);

    LOCK2(cs_main, m_pool.cs);
    const size_t cache_usage = m_pool.recentTxsByKernel.DynamicMemoryUsage();
    BOOST_CHECK_GE(cache_usage, RecursiveDynamicUsage(mined));
    const size_t usage_with_cache = m_pool.DynamicMemoryUsage();
    m_pool.recentTxsByKernel.Clear();
    BOOST_CHECK_EQUAL(m_pool.DynamicMemoryUsage(), usage_with_cache - cache_usage);
    m_pool.recentTxsByKernel.Put(mined_kernel, mined);
    BOOST_CHECK_EQUAL(m_pool.DynamicMemoryUsage(), usage_with_cache);

    // Trimming takes the memory of the mined transaction back first.
    m_pool.TrimToSize(usage_with_cache - 1);
    BOOST_CHECK(!m_pool.recentTxsByKernel.Cached(mined_kernel));
    BOOST_CHECK(m_pool.exists(GenTxid::Txid(unconfirmed->GetHash())));
    BOOST_CHECK_EQUAL(m_pool.DynamicMemoryUsage(), usage_with_cache - cache_usage);
    BOOST_CHECK(m_pool.GetMinFee() == CFeeRate(0));

    // Only then are unconfirmed transactions evicted.
    m_pool.TrimToSize(m_pool.DynamicMemoryUsage() - 1);
    BOOST_CHECK(!m_pool.exists(GenTxid::Txid(unconfirmed->GetHash())));

    // Clearing the mempool clears the cache.
    m_pool.recentTxsByKernel.Put(mined_kernel, mined);
    BOOST_CHECK(m_pool.recentTxsByKernel.Cached(mined_kernel));
    m_pool.clear();
    BOOST_CHECK(!m_pool.recentTxsByKernel.Cached(mined_kernel));
    BOOST_CHECK_EQUAL(m_pool.recentTxsByKernel.DynamicMemoryUsage(), 0U);
}

// An unseen block transaction spending an MWEB input evicts the mempool conflict and its descendants by output ID.
BOOST_AUTO_TEST_CASE(mined_conflict_removes_mweb_descendants)
{
    const auto funding = FundMWEB();
    const auto loser_mweb = Spend(funding.GetOutputs().front());
    const auto loser = MakeTransactionRef(WithMWEB(loser_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend(loser_mweb.GetOutputs().front())));
    const auto winner = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front(), 2 * MWEB_FEE)));
    const auto independent = FundPegin(Pegin(2 * COIN));
    Accept(loser);
    Accept(child);
    Accept(independent, CANONICAL_FEE + MWEB_FEE);
    Confirm({winner});
    CheckPool({independent});
    LOCK(m_pool.cs);
    for (const auto& id : loser->mweb_tx.GetKernelIDs()) BOOST_CHECK(!m_pool.recentTxsByKernel.Cached(id));
}

// A partially mined aggregate is a conflict; keep children of its surviving output and remove the absent branch.
BOOST_AUTO_TEST_CASE(partial_kernel_overlap_preserves_only_surviving_branch)
{
    const auto first_funding = FundMWEB();
    const auto second_funding = FundMWEB();
    const auto shared = Spend(first_funding.GetOutputs().front());
    const auto loser = Spend(second_funding.GetOutputs().front());
    const test::Tx combined{
        Aggregation::Aggregate({shared.GetTransaction(), loser.GetTransaction()}), {}};
    const auto aggregate = MakeTransactionRef(WithMWEB(combined));
    const auto shared_child = MakeTransactionRef(WithMWEB(Spend(shared.GetOutputs().front())));
    const auto loser_child = MakeTransactionRef(WithMWEB(Spend(loser.GetOutputs().front())));
    const auto winner = Spend(second_funding.GetOutputs().front(), 2 * MWEB_FEE);

    Accept(aggregate, 2 * MWEB_FEE);
    Accept(shared_child);
    Accept(loser_child);

    const test::Tx block_body{
        Aggregation::Aggregate({shared.GetTransaction(), winner.GetTransaction()}), {}};
    Confirm({MakeTransactionRef(WithMWEB(block_body))});

    CheckPool({shared_child});
    CheckGraph(shared_child, {shared_child}, {shared_child});
    BOOST_CHECK(m_view->HasCoin(shared.GetOutputs().front().GetOutputID()));
    BOOST_CHECK(!m_view->HasCoin(loser.GetOutputs().front().GetOutputID()));

    LOCK(m_pool.cs);
    for (const auto& id : aggregate->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(!m_pool.recentTxsByKernel.Cached(id));
    }
    for (const auto& id : loser_child->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(!m_pool.recentTxsByKernel.Cached(id));
    }
}

// Matching kernels with different outputs mine the parent identity but evict children of the absent output.
BOOST_AUTO_TEST_CASE(same_kernel_alternative_removes_absent_output_child)
{
    const auto funding = FundMWEB();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Accept(parent);
    Accept(child);

    const auto& original = parent_mweb.GetTransaction();
    const auto& old_output = parent_mweb.GetOutputs().front();
    const auto replacement = test::TxOutput::Create(
        m_sender_key, StealthAddress::Random(), old_output.GetAmount());
    const auto variant = mw::Transaction::Create(
        Blinds(original->GetKernelOffset())
            .Add(replacement.GetBlind())
            .Sub(old_output.GetBlind())
            .Total(),
        original->GetStealthOffset(),
        original->GetInputs(),
        {replacement.GetOutput()},
        original->GetKernels());
    BOOST_REQUIRE(!variant->Validate());

    Confirm({MakeTransactionRef(WithMWEB(test::Tx{variant, {replacement}}))});

    CheckPool({});
    CheckCached(parent);
    BOOST_CHECK(!m_view->HasCoin(old_output.GetOutputID()));
    BOOST_CHECK(m_view->HasCoin(replacement.GetOutputID()));
    LOCK(m_pool.cs);
    for (const auto& id : child->mweb_tx.GetKernelIDs()) {
        BOOST_CHECK(!m_pool.recentTxsByKernel.Cached(id));
    }
}

// Removing a parent no longer in the pool still finds and recursively removes its MWEB children.
BOOST_AUTO_TEST_CASE(remove_absent_parent_finds_mweb_descendants)
{
    const auto funding = FundMWEB();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    Accept(parent);
    Confirm({parent});
    const auto child_mweb = Spend(parent_mweb.GetOutputs().front());
    const auto child = MakeTransactionRef(WithMWEB(child_mweb));
    const auto grandchild = MakeTransactionRef(WithMWEB(Spend(child_mweb.GetOutputs().front())));
    Accept(child);
    Accept(grandchild);
    Remove(parent, MemPoolRemovalReason::REORG);
    CheckPool({});
}

// Disconnecting a mined MWEB parent restores its cached transaction and reattaches an already-unconfirmed child.
BOOST_AUTO_TEST_CASE(reorg_restores_parent_and_relinks_child)
{
    const auto funding = FundMWEB();
    PrepareMining();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    Accept(parent);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});
    CheckCached(parent);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Accept(child);
    CheckGraph(child, {child}, {child});

    InvalidateTip();
    CheckPool({parent, child});
    CheckGraph(parent, {parent}, {parent, child});
    CheckGraph(child, {parent, child}, {child});
}

// A disconnected block's MWEB parent and child must both return, even when kernel order visits the child first.
BOOST_AUTO_TEST_CASE(reorg_restores_mined_parent_child_package)
{
    const auto funding = FundMWEB();
    PrepareMining();
    auto parent_mweb = Spend(funding.GetOutputs().front());
    auto child_mweb = Spend(parent_mweb.GetOutputs().front());
    // Reverse kernel traversal must encounter the child first. Choose that
    // ordering explicitly so this regression does not depend on random hashes.
    while (child_mweb.GetKernels().front().GetKernelID() < parent_mweb.GetKernels().front().GetKernelID()) {
        parent_mweb = Spend(funding.GetOutputs().front());
        child_mweb = Spend(parent_mweb.GetOutputs().front());
    }
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    const auto child = MakeTransactionRef(WithMWEB(child_mweb));
    Accept(parent);
    Accept(child);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});
    CheckCached(parent);
    CheckCached(child);
    InvalidateTip();
    BOOST_REQUIRE(m_pool.get(parent->GetHash()) == parent);
    CheckPool({parent, child});
    CheckGraph(parent, {parent}, {parent, child});
    CheckGraph(child, {parent, child}, {child});
}

// Restoring a mined hybrid must precede both its canonical change spender and its MWEB child.
BOOST_AUTO_TEST_CASE(reorg_restores_hybrid_with_both_kinds_of_children)
{
    PrepareMining();
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb, CANONICAL_FEE, COIN);
    const auto canonical_child = CanonicalSpend(COutPoint{parent->GetHash(), 1}, COIN - CANONICAL_FEE);
    const auto mweb_child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    Accept(canonical_child, CANONICAL_FEE);
    Accept(mweb_child);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});
    CheckCached(parent);
    CheckCached(mweb_child);

    InvalidateTip();
    // Canonical transactions are read back from disk; the MWEB originals come from the cache.
    const auto restored_canonical_child = m_pool.get(canonical_child->GetHash());
    BOOST_REQUIRE(restored_canonical_child);
    BOOST_CHECK(restored_canonical_child->GetWitnessHash() == canonical_child->GetWitnessHash());
    CheckPool({parent, restored_canonical_child, mweb_child});
    CheckGraph(parent, {parent}, {parent, canonical_child, mweb_child});
    CheckGraph(canonical_child, {parent, canonical_child}, {canonical_child});
    CheckGraph(mweb_child, {parent, mweb_child}, {mweb_child});
}

// A mined diamond is restored once per transaction, even when its shared ancestor is cached under multiple kernels.
BOOST_AUTO_TEST_CASE(reorg_restores_diamond_with_multikernel_parent)
{
    const auto funding = FundMWEB();
    PrepareMining();
    const auto root_mweb = WithExtraKernel(Spend({funding.GetOutputs().front()}, MWEB_FEE, {}, 2));
    const auto left_mweb = Spend(root_mweb.GetOutputs()[0]);
    const auto right_mweb = Spend(root_mweb.GetOutputs()[1]);
    const auto root = MakeTransactionRef(WithMWEB(root_mweb));
    const auto left = MakeTransactionRef(WithMWEB(left_mweb));
    const auto right = MakeTransactionRef(WithMWEB(right_mweb));
    const auto join = MakeTransactionRef(WithMWEB(Spend({left_mweb.GetOutputs().front(), right_mweb.GetOutputs().front()})));
    Accept(root);
    Accept(left);
    Accept(right);
    Accept(join);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});
    CheckCached(root);
    CheckCached(left);
    CheckCached(right);
    CheckCached(join);

    InvalidateTip();
    CheckPool({root, left, right, join});
    CheckGraph(root, {root}, {root, left, right, join});
    CheckGraph(left, {root, left}, {left, join});
    CheckGraph(right, {root, right}, {right, join});
    CheckGraph(join, {root, left, right, join}, {join});
}

// Spending two outputs of one aggregate does not cause the shared parent to be restored more than once.
BOOST_AUTO_TEST_CASE(reorg_restores_aggregate_with_multiple_outputs_spent_by_child)
{
    const auto first_funding = FundMWEB();
    const auto second_funding = FundMWEB();
    PrepareMining();
    const auto first = Spend(first_funding.GetOutputs().front());
    const auto second = Spend(second_funding.GetOutputs().front());
    const test::Tx aggregate_mweb{Aggregation::Aggregate({first.GetTransaction(), second.GetTransaction()}), {}};
    const auto aggregate = MakeTransactionRef(WithMWEB(aggregate_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend({first.GetOutputs().front(), second.GetOutputs().front()})));
    Accept(aggregate, 2 * MWEB_FEE);
    Accept(child);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});
    CheckCached(aggregate);
    CheckCached(child);

    InvalidateTip();
    CheckPool({aggregate, child});
    CheckGraph(aggregate, {aggregate}, {aggregate, child});
    CheckGraph(child, {aggregate, child}, {child});
}

// If the new chain contains the parent too, it's confirmed again and its unconfirmed child stays in the mempool.
BOOST_AUTO_TEST_CASE(reorg_keeps_child_of_parent_mined_again)
{
    const auto funding = FundMWEB();
    PrepareMining();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    Accept(parent);
    CBlockIndex* fork = MineFork();
    CheckPool({parent});

    MineBlock(m_node, CScript() << OP_TRUE);
    CheckPool({});
    const auto child_mweb = Spend(parent_mweb.GetOutputs().front());
    const auto child = MakeTransactionRef(WithMWEB(child_mweb));
    const auto grandchild = MakeTransactionRef(WithMWEB(Spend(child_mweb.GetOutputs().front())));
    Accept(child);
    Accept(grandchild);

    Reconsider(fork);
    BOOST_CHECK(m_view->HasCoin(parent_mweb.GetOutputs().front().GetOutputID()));
    CheckPool({child, grandchild});
    CheckGraph(child, {child}, {child, grandchild});
    CheckGraph(grandchild, {child, grandchild}, {grandchild});
}

// Kernels do not commit to outputs. If the new chain has the parent's kernel with another output, the child must go.
BOOST_AUTO_TEST_CASE(reorg_removes_child_if_parent_is_mined_again_with_another_output)
{
    const auto funding = FundMWEB();
    PrepareMining();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto& output = parent_mweb.GetOutputs().front();
    const auto replacement = test::TxOutput::Create(m_sender_key, StealthAddress::Random(), output.GetAmount());
    const auto variant = MakeTransactionRef(WithMWEB(WithOutputReplaced(parent_mweb, 0, replacement)));
    Accept(variant);
    CBlockIndex* fork = MineFork();
    Remove(variant);

    Accept(MakeTransactionRef(WithMWEB(parent_mweb)));
    MineBlock(m_node, CScript() << OP_TRUE);
    const auto child = MakeTransactionRef(WithMWEB(Spend(output)));
    Accept(child);
    CheckPool({child});

    Reconsider(fork);
    BOOST_CHECK(m_view->HasCoin(replacement.GetOutputID()));
    BOOST_CHECK(!m_view->HasCoin(output.GetOutputID()));
    CheckPool({});
}

// Disconnecting several blocks restores all MWEB ancestors and repairs the surviving descendant links.
BOOST_AUTO_TEST_CASE(reorg_restores_dependencies_across_disconnected_blocks)
{
    const auto funding = FundMWEB();
    PrepareMining();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    Accept(parent);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CBlockIndex* parent_block = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const auto child_mweb = Spend(parent_mweb.GetOutputs().front());
    const auto child = MakeTransactionRef(WithMWEB(child_mweb));
    const auto grandchild = MakeTransactionRef(WithMWEB(Spend(child_mweb.GetOutputs().front())));
    Accept(child);
    Accept(grandchild);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});
    CheckCached(parent);
    CheckCached(child);
    CheckCached(grandchild);

    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, parent_block), state.ToString());
    CheckPool({parent, child, grandchild});
    CheckGraph(parent, {parent}, {parent, child, grandchild});
    CheckGraph(child, {parent, child}, {child, grandchild});
    CheckGraph(grandchild, {parent, child, grandchild}, {grandchild});
}

// A disconnected hybrid is resurrected with its MWEB data intact, rather than the stripped transaction stored in the block.
BOOST_AUTO_TEST_CASE(reorg_restores_full_hybrid_transaction)
{
    PrepareMining();
    const auto pegin = FundPegin(Pegin());
    Accept(pegin, CANONICAL_FEE + MWEB_FEE);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});
    CheckCached(pegin);
    InvalidateTip();
    CheckPool({pegin});
    BOOST_REQUIRE(m_pool.get(pegin->GetHash())->HasMWEBTx());
    BOOST_CHECK(m_pool.get(pegin->GetHash())->GetWitnessHash() == pegin->GetWitnessHash());
}

// Rolling back the tip removes a now-height-locked MWEB child and its descendant, while restoring the valid parent.
BOOST_AUTO_TEST_CASE(reorg_removes_newly_nonfinal_mweb_descendants)
{
    const auto funding = FundMWEB();
    PrepareMining();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    Accept(parent);
    MineBlock(m_node, P2WSH_OP_TRUE);
    const auto child_mweb = WithExtraKernel(Spend(parent_mweb.GetOutputs().front()), 3);
    const auto child = MakeTransactionRef(WithMWEB(child_mweb));
    const auto grandchild = MakeTransactionRef(WithMWEB(Spend(child_mweb.GetOutputs().front())));
    Accept(child);
    Accept(grandchild);
    InvalidateTip();
    CheckPool({parent});
    CheckGraph(parent, {parent}, {parent});
}

// If the original mined transaction is no longer cached, a disconnect cannot resurrect it and must remove its orphaned children.
BOOST_AUTO_TEST_CASE(reorg_cache_miss_removes_orphaned_mweb_descendants)
{
    const auto funding = FundMWEB();
    PrepareMining();
    const auto parent_mweb = Spend(funding.GetOutputs().front());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    Accept(parent);
    MineBlock(m_node, P2WSH_OP_TRUE);
    const auto child_mweb = Spend(parent_mweb.GetOutputs().front());
    const auto child = MakeTransactionRef(WithMWEB(child_mweb));
    const auto grandchild = MakeTransactionRef(WithMWEB(Spend(child_mweb.GetOutputs().front())));
    Accept(child);
    Accept(grandchild);
    WITH_LOCK(m_pool.cs, m_pool.recentTxsByKernel.Clear());
    InvalidateTip();
    CheckPool({});
    BOOST_CHECK(m_view->HasCoin(funding.GetOutputs().front().GetOutputID()));
    BOOST_CHECK(!m_view->HasCoin(parent_mweb.GetOutputs().front().GetOutputID()));
}

// ANT-2026-IRBUQE79: an output ID does not commit to its creating transaction, so a mempool transaction can re-create
// an output that a mined transaction spent. Disconnecting that block puts the output back on chain. The copy must then
// be evicted rather than become the restored spender's parent: it also descends from a transaction restored with the
// spender, so the totals would miss the spender and removing the pair for its now-unmet relative lock aborted the node.
BOOST_AUTO_TEST_CASE(reorg_evicts_recreated_output_before_restoring_its_spender)
{
    const auto funding = FundMWEB();
    PrepareMining();
    const auto& original = funding.GetOutputs().front();
    const CAmount pegin_amount = original.GetAmount() + MWEB_FEE;
    const auto spender = MakeTransactionRef(WithMWEB(Spend(original)));
    const auto funder = FundCanonical(pegin_amount + CANONICAL_FEE);
    Accept(spender);
    Accept(funder, CANONICAL_FEE);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});
    CheckCached(spender);
    BOOST_CHECK(!m_view->HasCoin(original.GetOutputID()));

    // The copy pegs in from the canonical transaction mined with the spender,
    // under a relative lock that only holds while that transaction is confirmed.
    CMutableTransaction copy = WithMWEB(WithOutputReplaced(Pegin(pegin_amount), 0, original));
    copy.vin.front().prevout = COutPoint{funder->GetHash(), 0};
    copy.vin.front().nSequence = 1;
    const auto recreation = MakeTransactionRef(copy);
    BOOST_REQUIRE(recreation->mweb_tx.GetOutputIDs().count(original.GetOutputID()) == 1);
    Accept(recreation, CANONICAL_FEE + MWEB_FEE);
    CheckPool({recreation});

    InvalidateTip();
    BOOST_CHECK(m_view->HasCoin(original.GetOutputID()));
    const auto restored_funder = m_pool.get(funder->GetHash());
    BOOST_REQUIRE(restored_funder);
    CheckPool({restored_funder, spender});
    CheckGraph(funder, {funder}, {funder});
    CheckGraph(spender, {spender}, {spender});
}

// ANT-2026-IRBUQE79: the copy of a spent output can itself spend an output of the mined spender. Restoring the spender
// beneath it would make each transaction the other's parent, which no later removal survives. The copy is evicted, and
// the restored spender takes the output from the chain again.
BOOST_AUTO_TEST_CASE(reorg_evicts_recreated_output_that_spends_its_restored_spender)
{
    const auto funding = FundMWEB();
    const auto second_funding = FundMWEB();
    PrepareMining();
    const auto& original = funding.GetOutputs().front();
    const auto spender_mweb = Spend(original);
    const auto spender = MakeTransactionRef(WithMWEB(spender_mweb));
    Accept(spender);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});
    CheckCached(spender);

    const std::vector<test::TxOutput> inputs{spender_mweb.GetOutputs().front(), second_funding.GetOutputs().front()};
    const CAmount change = inputs[0].GetAmount() + inputs[1].GetAmount() - original.GetAmount() - MWEB_FEE;
    const auto recreation = MakeTransactionRef(WithMWEB(
        WithOutputReplaced(SpendTo(inputs, {CAmount(original.GetAmount()), change}), 0, original)));
    Accept(recreation);
    CheckPool({recreation});

    InvalidateTip();
    BOOST_CHECK(m_view->HasCoin(original.GetOutputID()));
    CheckPool({spender});
    CheckGraph(spender, {spender}, {spender});
}

// ANT-2026-IRBUQE79: a block counts a mempool transaction as mined by its kernels alone, so the cached transaction can
// be a variant the block never contained, one that also spends an output of a still-unconfirmed parent. Disconnecting
// the block must not restore that variant beneath a parent that never left the mempool: a child of the mined payment
// would be counted under the variant but not under the parent. The variant and the child are dropped; the parent stays.
BOOST_AUTO_TEST_CASE(reorg_does_not_restore_unmined_variant_beneath_mempool_parent)
{
    const auto parent_funding = FundMWEB();
    const auto payment_funding = FundMWEB();
    PrepareMining();

    // The block is assembled around the payment as its sender made it.
    const auto payment_mweb = Spend(payment_funding.GetOutputs().front());
    const auto payment = MakeTransactionRef(WithMWEB(payment_mweb));
    Accept(payment);
    const auto block = PrepareBlock(m_node, P2WSH_OP_TRUE);
    Remove(payment);
    CheckPool({});

    // This node instead holds a variant with the same kernel and outputs,
    // which also spends a zero-value output of an unconfirmed transaction.
    const auto parent_mweb = SpendTo({parent_funding.GetOutputs().front()}, {0, FUNDING_AMOUNT - MWEB_FEE});
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    const auto variant = MakeTransactionRef(WithMWEB(WithExtraInput(payment_mweb, parent_mweb.GetOutputs().front())));
    BOOST_REQUIRE(variant->mweb_tx.GetKernelIDs() == payment->mweb_tx.GetKernelIDs());
    BOOST_REQUIRE(variant->GetHash() != payment->GetHash());
    Accept(parent);
    Accept(variant);
    CheckGraph(variant, {parent, variant}, {variant});

    MinePrepared(block);
    CheckPool({parent});
    CheckCached(variant);
    const auto child = MakeTransactionRef(WithMWEB(Spend(payment_mweb.GetOutputs().front())));
    Accept(child);
    CheckPool({parent, child});

    InvalidateTip();
    CheckPool({parent});
    CheckGraph(parent, {parent}, {parent});
    BOOST_CHECK(!m_view->HasCoin(payment_mweb.GetOutputs().front().GetOutputID()));
}

// ANT-2026-IRBUQE79: the unmined variant can also hang beneath a canonical parent. Two peg-ins can carry one MWEB body
// with different funding, and a peg-in evicted by a reorg is cached like a mined one. When a block mining the other
// peg-in is disconnected, the cached peg-in must not be restored beneath the unconfirmed transaction that funds it, so
// the check has to cover canonical inputs as well as MWEB inputs.
BOOST_AUTO_TEST_CASE(reorg_does_not_restore_unmined_pegin_beneath_canonical_mempool_parent)
{
    PrepareMining();
    const auto locked_funder = FundCanonical(COIN);
    Accept(locked_funder, CANONICAL_FEE);
    MineBlock(m_node, P2WSH_OP_TRUE);
    CheckPool({});

    // The peg-in spends an unconfirmed transaction and, under a relative lock, a confirmed one.
    const auto funder = FundCanonical(FUNDING_AMOUNT - COIN + CANONICAL_FEE);
    const auto pegin_mweb = Pegin();
    CMutableTransaction mutable_pegin = WithMWEB(pegin_mweb);
    mutable_pegin.vin.front().prevout = COutPoint{funder->GetHash(), 0};
    mutable_pegin.vin.emplace_back(COutPoint{locked_funder->GetHash(), 0});
    mutable_pegin.vin.back().nSequence = 1;
    mutable_pegin.vin.back().scriptWitness.stack = {WITNESS_STACK_ELEM_OP_TRUE};
    const auto pegin = MakeTransactionRef(mutable_pegin);
    Accept(funder, CANONICAL_FEE);
    Accept(pegin, CANONICAL_FEE + MWEB_FEE);
    CheckGraph(pegin, {funder, pegin}, {pegin});

    // Disconnecting the locked input's block evicts the peg-in into the reorg cache.
    InvalidateTip();
    const auto restored_locked_funder = m_pool.get(locked_funder->GetHash());
    BOOST_REQUIRE(restored_locked_funder);
    CheckPool({funder, restored_locked_funder});
    CheckCached(pegin);

    // Confirm the locked input again, then mine the same MWEB body under
    // different funding while the first funding transaction stays unconfirmed.
    Remove(funder);
    // A different coinbase keeps this block from repeating the one just invalidated.
    MineBlock(m_node, CScript{} << OP_TRUE);
    CheckPool({});
    const auto other_pegin = FundPegin(pegin_mweb);
    BOOST_REQUIRE(other_pegin->GetHash() != pegin->GetHash());
    Accept(other_pegin, CANONICAL_FEE + MWEB_FEE);
    const auto block = PrepareBlock(m_node, P2WSH_OP_TRUE);
    Remove(other_pegin);
    Accept(funder, CANONICAL_FEE);
    MinePrepared(block);
    CheckPool({funder});
    CheckCached(pegin);
    const auto child = MakeTransactionRef(WithMWEB(Spend(pegin_mweb.GetOutputs().front())));
    Accept(child);
    CheckPool({funder, child});

    InvalidateTip();
    CheckPool({funder});
    CheckGraph(funder, {funder}, {funder});
}

// A standard transaction at the relay weight limit is accepted; adding another valid kernel makes it too large.
BOOST_AUTO_TEST_CASE(standard_mweb_weight_limit_is_inclusive)
{
    const auto funding = FundMWEB();
    const size_t weight_limit = mw::MAX_BLOCK_WEIGHT / 50;
    const size_t num_outputs = (weight_limit - 2 * mw::BASE_KERNEL_WEIGHT) / mw::STANDARD_OUTPUT_WEIGHT;
    const auto at_limit_mweb = WithExtraKernel(Spend({funding.GetOutputs().front()}, COIN, {}, num_outputs));
    BOOST_REQUIRE_EQUAL(at_limit_mweb.GetTransaction()->CalcWeight(), weight_limit);
    const auto oversized = WithExtraKernel(at_limit_mweb);
    BOOST_REQUIRE(!oversized.GetTransaction()->Validate());
    Reject(MakeTransactionRef(WithMWEB(oversized)), TxValidationResult::TX_NOT_STANDARD, "mweb-txn-oversize");
    const auto at_limit = MakeTransactionRef(WithMWEB(at_limit_mweb));
    Accept(at_limit, COIN);
    CheckPool({at_limit});
}

// At the input-count limit an otherwise valid transaction reaches coin lookup; one extra input is rejected by relay policy first.
BOOST_AUTO_TEST_CASE(standard_mweb_input_count_boundary)
{
    const size_t input_limit = mw::MAX_NUM_INPUTS / 50;
    const auto unfunded_spend = [](const size_t num_inputs) {
        test::TxBuilder builder;
        for (size_t i = 0; i < num_inputs; ++i) builder.AddInput(COIN);
        return builder.AddOutput((num_inputs - 1) * COIN).AddPlainKernel(COIN).Build();
    };
    const auto at_limit = unfunded_spend(input_limit);
    BOOST_REQUIRE(!at_limit.GetTransaction()->Validate());
    Reject(MakeTransactionRef(WithMWEB(at_limit)), TxValidationResult::TX_MISSING_INPUTS, "bad-txns-inputs-missingorspent");
    const auto oversized = unfunded_spend(input_limit + 1);
    Reject(MakeTransactionRef(WithMWEB(oversized)), TxValidationResult::TX_NOT_STANDARD, "mweb-txn-too-many-inputs");
}

// Memory pressure evicts a low-fee peg-in and its MWEB child together, retaining the higher-fee independent transaction.
// Memory accounting must cover the MWEB payload: -maxmempool eviction and the
// compact-block extra-transaction guard both rely on RecursiveDynamicUsage, and
// an MWEB-only transaction measuring zero bytes would be exempt from both.
BOOST_AUTO_TEST_CASE(dynamic_usage_counts_mweb_data)
{
    const auto funding = FundMWEB();
    const CTransaction with_mweb{WithMWEB(Spend(funding.GetOutputs().front()))};
    BOOST_REQUIRE(with_mweb.HasMWEBTx());
    const size_t usage{RecursiveDynamicUsage(with_mweb)};

    CMutableTransaction stripped_tx{with_mweb};
    stripped_tx.mweb_tx = {};
    const size_t stripped_usage{RecursiveDynamicUsage(CTransaction{stripped_tx})};

    // The payload holds at least a 675-byte range proof; make sure the usage
    // of the whole payload, not just the wrapper, is counted.
    BOOST_CHECK(usage > stripped_usage + 675);
}

BOOST_AUTO_TEST_CASE(size_trimming_removes_mweb_package)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    // The child pays a higher MWEB-adjusted fee rate than its parent so the
    // parent's package is the lowest-scoring entry and eviction removes the
    // package as a whole rather than the child alone.
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front(), 5 * MWEB_FEE)));
    const auto high_fee = FundPegin(Pegin(2 * COIN), COIN);
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    Accept(child, 5 * MWEB_FEE);
    Accept(high_fee, COIN + MWEB_FEE);
    LOCK2(cs_main, m_pool.cs);
    std::vector<COutPoint> unspent_inputs;
    m_pool.TrimToSize(m_pool.DynamicMemoryUsage() - 1, &unspent_inputs);
    CheckPool({high_fee});
    CheckGraph(high_fee, {high_fee}, {high_fee});
    BOOST_REQUIRE_EQUAL(unspent_inputs.size(), 1U);
    BOOST_CHECK(unspent_inputs.front() == parent->vin.front().prevout);
}

// MWEB weight must count as virtual size when ranking entries for eviction: a zero-vsize
// MWEB-only transaction paying a low fee for its weight is evicted before a transaction whose
// fee rate over (vsize + MWEB weight) is higher, and the rolling minimum fee it raises then
// applies to MWEB weight too, so the evicted transaction cannot simply be resubmitted.
BOOST_AUTO_TEST_CASE(size_trimming_prices_mweb_weight)
{
    const auto funding = FundMWEB();
    const auto cheap = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front())));
    const auto high_fee = FundPegin(Pegin(2 * COIN), COIN);
    Accept(cheap);
    Accept(high_fee, COIN + MWEB_FEE);
    {
        LOCK2(cs_main, m_pool.cs);
        m_pool.TrimToSize(m_pool.DynamicMemoryUsage() - 1);
    }
    CheckPool({high_fee});
    Reject(cheap, TxValidationResult::TX_MEMPOOL_POLICY, "mempool min fee not met", {high_fee});
}

// A canonical spend of a HogEx peg-out is rejected one block before maturity and accepted exactly at the boundary.
BOOST_FIXTURE_TEST_CASE(pegout_maturity_boundary, PegoutMaturityTestingSetup)
{
    const auto spend = CanonicalSpend(m_pegout, FUNDING_AMOUNT - CANONICAL_FEE);
    const auto immature = Submit(spend);
    BOOST_CHECK(immature.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK(immature.m_state.GetResult() == TxValidationResult::TX_PREMATURE_SPEND);
    BOOST_CHECK_EQUAL(immature.m_state.GetRejectReason(), "bad-txns-premature-spend-of-pegout");
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    MineBlock(m_node, P2WSH_OP_TRUE);
    const auto mature = Submit(spend);
    BOOST_REQUIRE_MESSAGE(mature.m_result_type == MempoolAcceptResult::ResultType::VALID, mature.m_state.ToString());
    LOCK(m_node.mempool->cs);
    BOOST_CHECK(m_node.mempool->mapTx.find(spend->GetHash())->GetSpendsCoinbaseOrPegout());
}

// A real tip rollback makes a previously mature peg-out spend immature again and removes its canonical descendants.
BOOST_FIXTURE_TEST_CASE(reorg_removes_newly_immature_pegout_spend, PegoutMaturityTestingSetup)
{
    MineBlock(m_node, P2WSH_OP_TRUE);
    const auto parent = CanonicalSpend(m_pegout, FUNDING_AMOUNT - CANONICAL_FEE);
    const auto child = CanonicalSpend(COutPoint{parent->GetHash(), 0}, FUNDING_AMOUNT - 2 * CANONICAL_FEE);
    const auto parent_result = Submit(parent);
    BOOST_REQUIRE_MESSAGE(parent_result.m_result_type == MempoolAcceptResult::ResultType::VALID, parent_result.m_state.ToString());
    const auto child_result = Submit(child);
    BOOST_REQUIRE_MESSAGE(child_result.m_result_type == MempoolAcceptResult::ResultType::VALID, child_result.m_state.ToString());
    CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, tip), state.ToString());
    BOOST_CHECK_EQUAL(m_node.mempool->size(), 0U);
    LOCK2(cs_main, m_node.mempool->cs);
    BOOST_CHECK(m_node.mempool->mapNextTx.empty());
    m_node.mempool->check(m_node.chainman->ActiveChainstate().CoinsTip(), PEGOUT_MATURITY - 1);
}

// A package dry run resolves the parent's temporary MWEB output, but that output is unavailable outside the package.
BOOST_AUTO_TEST_CASE(package_dry_run_does_not_leak_mweb_outputs)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    const auto result = SubmitPackage({parent, child}, /*test_accept=*/true);
    BOOST_REQUIRE_MESSAGE(result.m_state.IsValid(), result.m_state.ToString());
    BOOST_REQUIRE_EQUAL(result.m_tx_results.size(), 2U);
    BOOST_CHECK(result.m_tx_results.at(parent->GetWitnessHash()).m_result_type == MempoolAcceptResult::ResultType::VALID);
    BOOST_CHECK(result.m_tx_results.at(child->GetWitnessHash()).m_result_type == MempoolAcceptResult::ResultType::VALID);
    CheckPool({});
    BOOST_CHECK(!m_view->HasCoin(parent_mweb.GetOutputs().front().GetOutputID()));
    Reject(child, TxValidationResult::TX_MISSING_INPUTS, "bad-txns-inputs-missingorspent");
    const auto submitted = SubmitPackage({parent, child});
    BOOST_REQUIRE_MESSAGE(submitted.m_state.IsValid(), submitted.m_state.ToString());
    CheckPool({parent, child});
}

// A fee-paying MWEB child can bring a zero-fee canonical peg-in parent into the mempool as one package.
BOOST_AUTO_TEST_CASE(package_child_pays_for_pegin_parent)
{
    const auto parent_mweb = Pegin(FUNDING_AMOUNT, 0);
    const auto parent = FundPegin(parent_mweb, 0);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Reject(parent, TxValidationResult::TX_MEMPOOL_POLICY, "mempool min fee not met");
    const auto result = SubmitPackage({parent, child});
    BOOST_REQUIRE_MESSAGE(result.m_state.IsValid(), result.m_state.ToString());
    BOOST_REQUIRE_EQUAL(result.m_tx_results.size(), 2U);
    BOOST_REQUIRE(result.m_tx_results.at(parent->GetWitnessHash()).m_base_fees.has_value());
    BOOST_CHECK_EQUAL(*result.m_tx_results.at(parent->GetWitnessHash()).m_base_fees, 0);
    BOOST_REQUIRE(result.m_tx_results.at(child->GetWitnessHash()).m_base_fees.has_value());
    BOOST_CHECK_EQUAL(*result.m_tx_results.at(child->GetWitnessHash()).m_base_fees, MWEB_FEE);
    CheckPool({parent, child});
    CheckGraph(child, {parent, child}, {child});
}

// Package fee accounting also works when both parent and child are pure MWEB transactions with zero canonical vsize.
BOOST_AUTO_TEST_CASE(package_child_pays_for_pure_mweb_parent)
{
    const auto funding = FundMWEB();
    const auto parent_mweb = Spend(funding.GetOutputs().front(), 0);
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    BOOST_REQUIRE_EQUAL(GetVirtualTransactionSize(*parent) + GetVirtualTransactionSize(*child), 0);
    Reject(parent, TxValidationResult::TX_MEMPOOL_POLICY, "mempool min fee not met");
    const auto result = SubmitPackage({parent, child});
    BOOST_REQUIRE_MESSAGE(result.m_state.IsValid(), result.m_state.ToString());
    CheckPool({parent, child});
    CheckGraph(child, {parent, child}, {child});
    LOCK(m_pool.cs);
    BOOST_CHECK_EQUAL(m_pool.GetTotalFee(), MWEB_FEE);
}

// A package whose total fee is below the MWEB weight charge admits neither its unpaid parent nor its child.
BOOST_AUTO_TEST_CASE(package_mweb_fee_shortfall_is_rejected)
{
    const auto funding = FundMWEB();
    const auto parent_mweb = Spend(funding.GetOutputs().front(), 0);
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front(), 1)));
    const auto result = SubmitPackage({parent, child});
    BOOST_CHECK(result.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), "package-fee-too-low");
    CheckPool({});
}

// A joining transaction can spend MWEB outputs from two package parents, with both ancestors accounted for once.
BOOST_AUTO_TEST_CASE(package_resolves_multiple_mweb_parents)
{
    const auto first_mweb = Pegin(2 * COIN);
    const auto second_mweb = Pegin(3 * COIN);
    const auto first = FundPegin(first_mweb);
    const auto second = FundPegin(second_mweb);
    const auto child = MakeTransactionRef(WithMWEB(Spend({first_mweb.GetOutputs()[0], second_mweb.GetOutputs()[0]})));
    const auto result = SubmitPackage({first, second, child});
    BOOST_REQUIRE_MESSAGE(result.m_state.IsValid(), result.m_state.ToString());
    CheckPool({first, second, child});
    CheckGraph(first, {first}, {first, child});
    CheckGraph(second, {second}, {second, child});
    CheckGraph(child, {first, second, child}, {child});
}

// Resubmitting an existing parent in a package does not duplicate its entry or charge its fee a second time.
BOOST_AUTO_TEST_CASE(package_deduplicates_existing_mweb_parent)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    Accept(parent, CANONICAL_FEE + MWEB_FEE);
    const auto result = SubmitPackage({parent, child});
    BOOST_REQUIRE_MESSAGE(result.m_state.IsValid(), result.m_state.ToString());
    BOOST_REQUIRE_EQUAL(result.m_tx_results.size(), 2U);
    BOOST_CHECK(result.m_tx_results.at(parent->GetWitnessHash()).m_result_type == MempoolAcceptResult::ResultType::MEMPOOL_ENTRY);
    BOOST_CHECK(result.m_tx_results.at(child->GetWitnessHash()).m_result_type == MempoolAcceptResult::ResultType::VALID);
    CheckPool({parent, child});
    CheckGraph(child, {parent, child}, {child});
    LOCK(m_pool.cs);
    BOOST_CHECK_EQUAL(m_pool.GetTotalFee(), CANONICAL_FEE + 2 * MWEB_FEE);
}

// MWEB output IDs determine package ordering just like canonical outpoints; a child-before-parent package is rejected.
BOOST_AUTO_TEST_CASE(package_requires_mweb_parent_before_child)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    const auto child = MakeTransactionRef(WithMWEB(Spend(parent_mweb.GetOutputs().front())));
    const auto result = SubmitPackage({child, parent});
    BOOST_CHECK(result.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), "package-not-sorted");
    BOOST_CHECK(result.m_tx_results.empty());
    CheckPool({});
}

// Two transactions spending the same MWEB output conflict within a package, without affecting an unrelated pool entry.
BOOST_AUTO_TEST_CASE(package_rejects_conflicting_mweb_spends)
{
    const auto funding = FundMWEB();
    const auto first = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front())));
    const auto second = MakeTransactionRef(WithMWEB(Spend(funding.GetOutputs().front(), 2 * MWEB_FEE)));
    const auto independent = FundPegin(Pegin());
    Accept(independent, CANONICAL_FEE + MWEB_FEE);
    const auto result = SubmitPackage({first, second});
    BOOST_CHECK(result.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), "conflict-in-package");
    CheckPool({independent});
}

// A failed dry run must discard temporary parent outputs even when the child fails after successfully finding them.
BOOST_AUTO_TEST_CASE(failed_package_discards_temporary_mweb_coins)
{
    const auto parent_mweb = Pegin();
    const auto parent = FundPegin(parent_mweb);
    const auto& output = parent_mweb.GetOutputs().front();
    const auto wrong_key = test::TxBuilder()
        .AddInput(output.GetAmount(), SecretKey::Random(), output.GetBlind(), output.GetOutputID())
        .AddOutput(output.GetAmount() - MWEB_FEE).AddPlainKernel(MWEB_FEE).Build();
    BOOST_REQUIRE(!wrong_key.GetTransaction()->Validate());
    const auto invalid_child = MakeTransactionRef(WithMWEB(wrong_key));
    const auto result = SubmitPackage({parent, invalid_child}, /*test_accept=*/true);
    BOOST_CHECK(result.m_state.GetResult() == PackageValidationResult::PCKG_TX);
    BOOST_REQUIRE_EQUAL(result.m_tx_results.count(invalid_child->GetWitnessHash()), 1U);
    BOOST_CHECK_EQUAL(result.m_tx_results.at(invalid_child->GetWitnessHash()).m_state.GetRejectReason(), "bad-txns-input-mismatch");
    CheckPool({});
    BOOST_CHECK(!m_view->HasCoin(output.GetOutputID()));
    const auto valid_child = MakeTransactionRef(WithMWEB(Spend(output)));
    Reject(valid_child, TxValidationResult::TX_MISSING_INPUTS, "bad-txns-inputs-missingorspent");
    const auto retry = SubmitPackage({parent, valid_child});
    BOOST_REQUIRE_MESSAGE(retry.m_state.IsValid(), retry.m_state.ToString());
    CheckPool({parent, valid_child});
}

// MAIL-2026-PACKAGE-MWEB: two package parents that create the same MWEB output ID must be
// rejected as a package conflict rather than admitted together and corrupting mapTxOutputs_MWEB.
BOOST_AUTO_TEST_CASE(package_rejects_duplicate_mweb_output_ids)
{
    const auto first_funding = FundMWEB();
    const auto second_funding = FundMWEB();
    const auto first_mweb = Spend(first_funding.GetOutputs().front(), 0);
    const auto first = MakeTransactionRef(WithMWEB(first_mweb));
    const auto& shared_output = first_mweb.GetOutputs().front();

    // Build a second zero-fee parent from a distinct coin that creates the same MWEB output ID.
    const auto second_mweb = WithOutputReplaced(Spend(second_funding.GetOutputs().front(), 0), 0, shared_output);
    BOOST_REQUIRE(!second_mweb.GetTransaction()->Validate());
    const auto second = MakeTransactionRef(WithMWEB(second_mweb));
    BOOST_REQUIRE(first->GetHash() != second->GetHash());
    BOOST_REQUIRE(first->mweb_tx.GetOutputIDs() == second->mweb_tx.GetOutputIDs());

    // A fee-paying child spending the shared output satisfies child-with-parents for both parents.
    const auto child = MakeTransactionRef(WithMWEB(Spend(shared_output)));
    const auto independent = FundPegin(Pegin());
    Accept(independent, CANONICAL_FEE + MWEB_FEE);

    const auto dry_run = SubmitPackage({first, second, child}, /*test_accept=*/true);
    BOOST_CHECK(dry_run.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(dry_run.m_state.GetRejectReason(), "conflict-in-package");
    BOOST_CHECK(dry_run.m_tx_results.empty());

    const auto submitted = SubmitPackage({first, second, child});
    BOOST_CHECK(submitted.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(submitted.m_state.GetRejectReason(), "conflict-in-package");
    BOOST_CHECK(submitted.m_tx_results.empty());

    // Fee-paying transactions sharing an MWEB output ID must also be rejected on dry run.
    const auto paid_first_mweb = Spend(first_funding.GetOutputs().front());
    const auto paid_first = MakeTransactionRef(WithMWEB(paid_first_mweb));
    const auto paid_second_mweb = WithOutputReplaced(Spend(second_funding.GetOutputs().front()), 0, paid_first_mweb.GetOutputs().front());
    BOOST_REQUIRE(!paid_second_mweb.GetTransaction()->Validate());
    const auto paid_second = MakeTransactionRef(WithMWEB(paid_second_mweb));
    const auto paid_dry_run = SubmitPackage({paid_first, paid_second}, /*test_accept=*/true);
    BOOST_CHECK(paid_dry_run.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(paid_dry_run.m_state.GetRejectReason(), "conflict-in-package");
    BOOST_CHECK(paid_dry_run.m_tx_results.empty());
    CheckPool({independent});
}

// MAIL-2026-PACKAGE-MWEB: two package transactions that carry the same MWEB kernel ID must be
// rejected as a package conflict in both parent-child and sibling-parent topologies rather than
// admitted together and corrupting mapTxKernels_MWEB.
BOOST_AUTO_TEST_CASE(package_rejects_duplicate_mweb_kernel_ids)
{
    const auto first_funding = FundMWEB();
    const auto second_funding = FundMWEB();

    const auto shared_blind = BlindingFactor::Random();
    const auto shared_kernel = mw::Kernel::Create(shared_blind, std::nullopt, 0, std::nullopt, {}, std::nullopt, {});
    const auto with_shared_kernel = [&](const test::Tx& tx) {
        const auto& original = tx.GetTransaction();
        auto kernels = original->GetKernels();
        kernels.push_back(shared_kernel);
        return test::Tx{mw::Transaction::Create(
            Blinds(original->GetKernelOffset()).Sub(shared_blind).Total(), original->GetStealthOffset(),
            original->GetInputs(), original->GetOutputs(), std::move(kernels)), tx.GetOutputs()};
    };

    const auto independent = FundPegin(Pegin());
    Accept(independent, CANONICAL_FEE + MWEB_FEE);

    // Parent and child sharing an MWEB kernel ID.
    const auto parent_mweb = with_shared_kernel(Spend(first_funding.GetOutputs().front(), 0));
    const auto child_mweb = with_shared_kernel(Spend(parent_mweb.GetOutputs().front()));
    BOOST_REQUIRE(!parent_mweb.GetTransaction()->Validate());
    BOOST_REQUIRE(!child_mweb.GetTransaction()->Validate());
    const auto parent = MakeTransactionRef(WithMWEB(parent_mweb));
    const auto child = MakeTransactionRef(WithMWEB(child_mweb));

    const auto parent_child_dry_run = SubmitPackage({parent, child}, /*test_accept=*/true);
    BOOST_CHECK(parent_child_dry_run.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(parent_child_dry_run.m_state.GetRejectReason(), "conflict-in-package");
    BOOST_CHECK(parent_child_dry_run.m_tx_results.empty());

    const auto parent_child_submitted = SubmitPackage({parent, child});
    BOOST_CHECK(parent_child_submitted.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(parent_child_submitted.m_state.GetRejectReason(), "conflict-in-package");
    BOOST_CHECK(parent_child_submitted.m_tx_results.empty());
    CheckPool({independent});

    // Two sibling parents sharing an MWEB kernel ID under a joining child.
    const auto sibling_mweb = with_shared_kernel(Spend(second_funding.GetOutputs().front(), 0));
    BOOST_REQUIRE(!sibling_mweb.GetTransaction()->Validate());
    const auto sibling = MakeTransactionRef(WithMWEB(sibling_mweb));
    const auto join_child = MakeTransactionRef(WithMWEB(Spend({parent_mweb.GetOutputs().front(), sibling_mweb.GetOutputs().front()})));

    const auto siblings_dry_run = SubmitPackage({parent, sibling, join_child}, /*test_accept=*/true);
    BOOST_CHECK(siblings_dry_run.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(siblings_dry_run.m_state.GetRejectReason(), "conflict-in-package");
    BOOST_CHECK(siblings_dry_run.m_tx_results.empty());

    const auto siblings_submitted = SubmitPackage({parent, sibling, join_child});
    BOOST_CHECK(siblings_submitted.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(siblings_submitted.m_state.GetRejectReason(), "conflict-in-package");
    BOOST_CHECK(siblings_submitted.m_tx_results.empty());

    // Fee-paying transactions sharing an MWEB kernel ID must also be rejected on dry run.
    const auto paid_first_mweb = with_shared_kernel(Spend(first_funding.GetOutputs().front()));
    const auto paid_second_mweb = with_shared_kernel(Spend(second_funding.GetOutputs().front()));
    BOOST_REQUIRE(!paid_first_mweb.GetTransaction()->Validate());
    BOOST_REQUIRE(!paid_second_mweb.GetTransaction()->Validate());
    const auto paid_dry_run = SubmitPackage({MakeTransactionRef(WithMWEB(paid_first_mweb)),
        MakeTransactionRef(WithMWEB(paid_second_mweb))}, /*test_accept=*/true);
    BOOST_CHECK(paid_dry_run.m_state.GetResult() == PackageValidationResult::PCKG_POLICY);
    BOOST_CHECK_EQUAL(paid_dry_run.m_state.GetRejectReason(), "conflict-in-package");
    BOOST_CHECK(paid_dry_run.m_tx_results.empty());
    CheckPool({independent});
}

// Duplicate MWEB outputs or kernels inside a single transaction must not be misclassified as a
// cross-transaction package conflict; CheckPackage leaves them for per-transaction validation.
BOOST_AUTO_TEST_CASE(package_check_defers_intra_tx_mweb_duplicates)
{
    const auto funding = FundMWEB();
    const auto base = Spend(funding.GetOutputs().front());
    const auto& original = base.GetTransaction();

    auto dup_outputs = original->GetOutputs();
    dup_outputs.push_back(dup_outputs.front());
    const auto tx_dup_outputs = MakeTransactionRef(WithMWEB(test::Tx{
        mw::Transaction::Create(original->GetKernelOffset(), original->GetStealthOffset(),
            original->GetInputs(), std::move(dup_outputs), original->GetKernels()),
        {}}));

    PackageValidationState dup_output_state;
    BOOST_CHECK(CheckPackage({tx_dup_outputs}, dup_output_state));
    const auto dup_output_result = SubmitPackage({tx_dup_outputs}, /*test_accept=*/true);
    BOOST_CHECK(dup_output_result.m_state.GetResult() == PackageValidationResult::PCKG_TX);
    BOOST_CHECK_EQUAL(dup_output_result.m_state.GetRejectReason(), "transaction failed");

    auto dup_kernels = original->GetKernels();
    dup_kernels.push_back(dup_kernels.front());
    const auto tx_dup_kernels = MakeTransactionRef(WithMWEB(test::Tx{
        mw::Transaction::Create(original->GetKernelOffset(), original->GetStealthOffset(),
            original->GetInputs(), original->GetOutputs(), std::move(dup_kernels)),
        {}}));

    PackageValidationState dup_kernel_state;
    BOOST_CHECK(CheckPackage({tx_dup_kernels}, dup_kernel_state));
    const auto dup_kernel_result = SubmitPackage({tx_dup_kernels}, /*test_accept=*/true);
    BOOST_CHECK(dup_kernel_result.m_state.GetResult() == PackageValidationResult::PCKG_TX);
    BOOST_CHECK_EQUAL(dup_kernel_result.m_state.GetRejectReason(), "transaction failed");
    CheckPool({});
}

BOOST_AUTO_TEST_SUITE_END()
