// Copyright (c) 2025 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <mweb/mweb_node.h>
#include <mw/crypto/Blinds.h>
#include <mw/crypto/KeyDerivation.h>
#include <mw/crypto/PublicKeys.h>
#include <mw/crypto/SecretKeys.h>
#include <mw/mmr/MMR.h>
#include <mw/models/block/Block.h>
#include <mw/models/block/Header.h>
#include <mw/models/tx/MutableTx.h>
#include <mw/models/wallet/StealthAddress.h>
#include <mw/node/CoinsView.h>
#include <primitives/block.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <undo.h>
#include <validation.h>

#include <test_framework/Miner.h>
#include <test_framework/TxBuilder.h>

#include <boost/test/unit_test.hpp>

#include <cassert>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

static constexpr CAmount PREVIOUS_MWEB_AMOUNT{10'000'000};
static constexpr CAmount PEGIN_AMOUNT{10'000'000};
static constexpr CAmount PEGOUT_AMOUNT{4'000'000};
static constexpr CAmount MWEB_FEE{1'000'000};
static constexpr CAmount MWEB_OUTPUT_AMOUNT{5'000'000};

CTransactionRef MakeCoinbase()
{
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vout.emplace_back(50 * COIN, CScript() << OP_TRUE);
    return MakeTransactionRef(std::move(coinbase));
}

void ReplaceTransaction(CBlock& block, const size_t index, CMutableTransaction transaction)
{
    block.vtx[index] = MakeTransactionRef(std::move(transaction));
}

CBlock BuildCanonicalBlock(
    const test::MinedBlock& mined_block,
    const std::optional<COutPoint>& previous_hogaddr,
    const CAmount previous_mweb_amount)
{
    CBlock block;
    block.vtx.push_back(MakeCoinbase());
    block.mweb_block = MWEB::Block{mined_block.GetBlock()};

    const std::vector<PegInCoin> pegins = mined_block.GetBlock()->GetPegIns();
    if (!pegins.empty()) {
        CMutableTransaction pegin_transaction;
        pegin_transaction.vin.emplace_back(uint256{2}, 0);
        for (const PegInCoin& pegin : pegins) {
            pegin_transaction.vout.emplace_back(
                pegin.GetAmount(),
                GetScriptForPegin(pegin.GetKernelID()));
        }
        block.vtx.push_back(MakeTransactionRef(std::move(pegin_transaction)));
    }

    CMutableTransaction hogex;
    hogex.m_hogEx = true;
    if (previous_hogaddr.has_value()) {
        hogex.vin.emplace_back(*previous_hogaddr);
    }

    if (!pegins.empty()) {
        const CTransactionRef& pegin_transaction = block.vtx.back();
        for (size_t i = 0; i < pegins.size(); ++i) {
            hogex.vin.emplace_back(pegin_transaction->GetHash(), i);
        }
    }

    const std::optional<CAmount> supply_change = mined_block.GetBlock()->GetSupplyChange();
    assert(supply_change.has_value());
    hogex.vout.emplace_back(
        previous_mweb_amount + *supply_change,
        CScript() << OP_8 << mined_block.GetHash().vec());

    for (const PegOutCoin& pegout : mined_block.GetBlock()->GetPegOuts()) {
        hogex.vout.emplace_back(pegout.GetAmount(), pegout.GetScriptPubKey());
    }

    block.vtx.push_back(MakeTransactionRef(std::move(hogex)));
    return block;
}

/**
 * A small fixture for rules that apply before MWEB activation. The regtest
 * genesis block predates the default MWEB deployment start time.
 */
struct InactiveMWEBNodeTestingSetup : public TestingSetup
{
    InactiveMWEBNodeTestingSetup()
        : TestingSetup{CBaseChainParams::REGTEST},
          m_miner{m_path_root / "inactive_mweb_miner"}
    {
    }

    const CBlockIndex* PreviousBlock() const
    {
        return Assert(m_node.chainman)->ActiveChain().Tip();
    }

    test::Miner m_miner;
};

/**
 * Builds canonical blocks around valid libmw blocks. MWEB is always active in
 * this fixture, and the synthetic previous block represents an already-active
 * chain. Tests can therefore describe only the rule they intend to exercise.
 */
class MWEBNodeTestingSetup : public TestingSetup
{
public:
    explicit MWEBNodeTestingSetup(const bool fund_previous_block = false, const bool exit_only = false)
        : TestingSetup{
              CBaseChainParams::REGTEST,
              exit_only ? std::vector<const char*>{"-vbparams=mweb:-1:9223372036854775807", "-vbparams=mwebexit:-1:9223372036854775807"}
                        : std::vector<const char*>{"-vbparams=mweb:-1:9223372036854775807"}},
          m_db{std::make_unique<CDBWrapper>(m_path_root / "mweb_node_db", 1 << 15)},
          m_miner{m_path_root / "mweb_node_miner"}
    {
        std::vector<test::Tx> previous_transactions;
        if (fund_previous_block) {
            const SecretKey scan_key = SecretKey::Random();
            const SecretKey spend_key = SecretKey::Random();
            const StealthAddress address{
                PublicKey::From(scan_key),
                PublicKey::From(spend_key)};
            const SecretKey sender_key = SecretKey::Random();

            m_funding_tx = test::TxBuilder()
                .AddPeginKernel(PREVIOUS_MWEB_AMOUNT)
                .AddOutput(PREVIOUS_MWEB_AMOUNT, sender_key, address)
                .Build();
            const SecretKey shared_secret = mw::DeriveSharedSecret(
                sender_key,
                address,
                PREVIOUS_MWEB_AMOUNT);
            m_funding_output_spend_key = mw::DeriveOutputSpendKey(spend_key, shared_secret);
            previous_transactions.push_back(*m_funding_tx);
        }

        const test::MinedBlock previous_mweb_block = m_miner.MineBlock(1, previous_transactions);
        m_base_view = mw::CoinsViewDB::Open(
            m_path_root / "mweb_node_view",
            nullptr,
            m_db.get());
        m_view = std::make_shared<mw::CoinsViewCache>(m_base_view);
        m_view->ApplyBlock(previous_mweb_block.GetBlock());

        m_previous.nHeight = 1;
        m_previous.mweb_header = previous_mweb_block.GetHeader();
        m_previous.hogex_hash = uint256::ONE;
        m_previous.mweb_amount = fund_previous_block ? PREVIOUS_MWEB_AMOUNT : 0;
    }

    const Consensus::Params& ConsensusParams() const
    {
        return Assert(m_node.chainman)->GetConsensus();
    }

    CBlock BuildBlock(const std::vector<test::Tx>& mweb_transactions = {})
    {
        const test::MinedBlock mined_block = m_miner.MineBlock(
            m_previous.nHeight + 1,
            mweb_transactions);
        return BuildCanonicalBlock(
            mined_block,
            COutPoint{m_previous.hogex_hash, 0},
            m_previous.mweb_amount);
    }

    test::Tx BuildPeginAndPegout() const
    {
        return test::TxBuilder()
            .AddPeginKernel(PEGIN_AMOUNT)
            .AddOutput(MWEB_OUTPUT_AMOUNT)
            .AddPegoutKernel(PEGOUT_AMOUNT, MWEB_FEE)
            .Build();
    }

    test::Tx BuildPeginWithFee() const
    {
        return test::TxBuilder()
            .AddPeginKernel(PEGIN_AMOUNT)
            .AddOutput(PEGIN_AMOUNT - MWEB_FEE)
            .AddPlainKernel(MWEB_FEE)
            .Build();
    }

    test::Tx BuildSpendOfPreviousOutput() const
    {
        assert(m_funding_tx.has_value());
        assert(m_funding_output_spend_key.has_value());
        const test::TxOutput& funding_output = m_funding_tx->GetOutputs().front();
        return test::TxBuilder()
            .AddInput(
                funding_output.GetAmount(),
                *m_funding_output_spend_key,
                funding_output.GetBlind(),
                funding_output.GetOutputID())
            .AddOutput(PREVIOUS_MWEB_AMOUNT - MWEB_FEE)
            .AddPlainKernel(MWEB_FEE)
            .Build();
    }

    void ExpectContextualBlock(const CBlock& block)
    {
        BlockValidationState state;
        BOOST_CHECK_MESSAGE(
            MWEB::Node::ContextualCheckBlock(
                block,
                ConsensusParams(),
                *Assert(m_node.chainman),
                &m_previous,
                state),
            state.ToString());
        BOOST_CHECK(state.IsValid());
    }

    void ExpectContextualReject(
        const CBlock& block,
        const BlockValidationResult result,
        const std::string& reason)
    {
        BlockValidationState state;
        BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(
            block,
            ConsensusParams(),
            *Assert(m_node.chainman),
            &m_previous,
            state));
        BOOST_CHECK_EQUAL(state.GetResult(), result);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    }

    void ExpectConnectReject(
        const CBlock& block,
        const BlockValidationResult result,
        const std::string& reason,
        const Consensus::Params* params = nullptr)
    {
        CBlockUndo block_undo;
        BlockValidationState state;
        BOOST_CHECK(!MWEB::Node::ConnectBlock(
            block,
            params == nullptr ? ConsensusParams() : *params,
            *Assert(m_node.chainman),
            &m_previous,
            block_undo,
            *m_view,
            state));
        BOOST_CHECK_EQUAL(state.GetResult(), result);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    }

    CBlockIndex m_previous;
    std::unique_ptr<CDBWrapper> m_db;
    mw::CoinsViewDB::Ptr m_base_view;
    mw::CoinsViewCache::Ptr m_view;
    test::Miner m_miner;
    std::optional<test::Tx> m_funding_tx;
    std::optional<SecretKey> m_funding_output_spend_key;
};

struct FundedMWEBNodeTestingSetup : public MWEBNodeTestingSetup
{
    FundedMWEBNodeTestingSetup()
        : MWEBNodeTestingSetup{/*fund_previous_block=*/true}
    {
    }
};

struct ExitOnlyMWEBNodeTestingSetup : public MWEBNodeTestingSetup
{
    ExitOnlyMWEBNodeTestingSetup() : MWEBNodeTestingSetup{/*fund_previous_block=*/true, /*exit_only=*/true} {}
};

/** A short in-memory BIP8 chain whose next block is the first active block. */
class MWEBActivationBoundaryTestingSetup : public TestingSetup
{
public:
    MWEBActivationBoundaryTestingSetup()
        : TestingSetup{
              CBaseChainParams::REGTEST,
              {"-vbparams=mweb:0:0:0:144"}},
          m_db{std::make_unique<CDBWrapper>(m_path_root / "mweb_activation_db", 1 << 15)},
          m_miner{m_path_root / "mweb_activation_miner"}
    {
        m_chain.reserve(432);
        for (int height = 0; height < 432; ++height) {
            auto index = std::make_unique<CBlockIndex>();
            index->nHeight = height;
            index->pprev = m_chain.empty() ? nullptr : m_chain.back().get();
            m_chain.push_back(std::move(index));
        }

        m_base_view = mw::CoinsViewDB::Open(
            m_path_root / "mweb_activation_view",
            nullptr,
            m_db.get());
        m_view = std::make_shared<mw::CoinsViewCache>(m_base_view);
    }

    const CBlockIndex* PreviousBlock() const
    {
        return m_chain.back().get();
    }

    CBlock BuildFirstMWEBBlock(const std::vector<test::Tx>& transactions = {})
    {
        return BuildCanonicalBlock(
            m_miner.MineBlock(432, transactions),
            std::nullopt,
            /*previous_mweb_amount=*/0);
    }

    std::vector<std::unique_ptr<CBlockIndex>> m_chain;
    std::unique_ptr<CDBWrapper> m_db;
    mw::CoinsViewDB::Ptr m_base_view;
    mw::CoinsViewCache::Ptr m_view;
    test::Miner m_miner;
};

CMutableTransaction HybridPeginTransaction(
    const test::Tx& mweb_transaction,
    const CAmount canonical_amount,
    const mw::Hash& canonical_kernel_id)
{
    CMutableTransaction transaction;
    transaction.vout.emplace_back(
        canonical_amount,
        GetScriptForPegin(canonical_kernel_id));
    transaction.mweb_tx = mw::MutableTx::From(*mweb_transaction.GetTransaction());
    return transaction;
}

mw::Kernel AddEmptyFeature(const mw::Kernel& kernel, const mw::Kernel::FeatureBit feature)
{
    mw::MutableKernel mutable_kernel;
    mutable_kernel.Update(kernel);
    assert(mutable_kernel.excess.has_value());
    assert(mutable_kernel.signature.has_value());

    return mw::Kernel{
        static_cast<uint8_t>(kernel.GetFeatures() | feature),
        mutable_kernel.fee,
        mutable_kernel.pegin,
        mutable_kernel.GetPegOuts(),
        mutable_kernel.lock_height,
        mutable_kernel.stealth_excess,
        mutable_kernel.extradata,
        *mutable_kernel.excess,
        *mutable_kernel.signature};
}

BOOST_FIXTURE_TEST_SUITE(mweb_node_contextual_tests, MWEBNodeTestingSetup)

// A block containing both a pegin and a pegout passes when its canonical and MWEB data agree.
BOOST_AUTO_TEST_CASE(ValidBlockWithPeginAndPegoutPasses)
{
    const test::Tx transaction = BuildPeginAndPegout();
    ExpectContextualBlock(BuildBlock({transaction}));
}

// Removing the required extension block after activation produces a mutated-block rejection.
BOOST_AUTO_TEST_CASE(MissingExtensionBlockIsMutated)
{
    CBlock block = BuildBlock();
    block.mweb_block.SetNull();

    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "mweb-missing");
}

// Leaving MWEB transaction data attached to a canonical pegin transaction is rejected as mutated data.
BOOST_AUTO_TEST_CASE(AttachedMWEBTransactionIsMutated)
{
    const test::Tx transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    CBlock block = BuildBlock({transaction});
    CMutableTransaction pegin_transaction{*block.vtx[1]};
    pegin_transaction.mweb_tx = mw::MutableTx::From(*transaction.GetTransaction());
    ReplaceTransaction(block, 1, std::move(pegin_transaction));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "unexpected-mweb-data");
}

// Clearing the final transaction's HogEx marker is rejected as mutated data.
BOOST_AUTO_TEST_CASE(MissingHogExMarkerIsMutated)
{
    CBlock block = BuildBlock();
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.m_hogEx = false;
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "hogex-missing");
}

// Marking the coinbase as another HogEx is rejected even when the final HogEx is present.
BOOST_AUTO_TEST_CASE(HogExBeforeFinalTransactionIsMutated)
{
    CBlock block = BuildBlock();
    CMutableTransaction coinbase{*block.vtx.front()};
    coinbase.m_hogEx = true;
    ReplaceTransaction(block, 0, std::move(coinbase));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "bad-hogex-position");
}

// Adding a pegin output to the coinbase violates the block's consensus rules.
BOOST_AUTO_TEST_CASE(PeginInCoinbaseIsConsensusInvalid)
{
    CBlock block = BuildBlock();
    CMutableTransaction coinbase{*block.vtx.front()};
    coinbase.vout.emplace_back(PEGIN_AMOUNT, GetScriptForPegin(mw::Hash::ValueOf(1)));
    ReplaceTransaction(block, 0, std::move(coinbase));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_CONSENSUS, "bad-tx-unexpected-pegin");
}

// Adding a pegin output to the HogEx violates the block's consensus rules.
BOOST_AUTO_TEST_CASE(PeginInHogExIsConsensusInvalid)
{
    CBlock block = BuildBlock();
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vout.emplace_back(PEGIN_AMOUNT, GetScriptForPegin(mw::Hash::ValueOf(1)));
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_CONSENSUS, "bad-tx-unexpected-pegin");
}

// Replacing the first HogEx output's HogAddr script with OP_TRUE causes a consensus rejection.
BOOST_AUTO_TEST_CASE(InvalidHogAddrIsConsensusInvalid)
{
    CBlock block = BuildBlock();
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vout.front().scriptPubKey = CScript() << OP_TRUE;
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_CONSENSUS, "bad-hogex");
}

// A valid HogAddr script committing to the wrong MWEB header hash is rejected as mutated data.
BOOST_AUTO_TEST_CASE(HogAddrWithWrongHeaderHashIsMutated)
{
    CBlock block = BuildBlock();
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vout.front().scriptPubKey = CScript() << OP_8 << mw::Hash::ValueOf(1).vec();
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "mweb-hash-mismatch");
}

// An MWEB header with the wrong height is rejected even when the HogAddr commits to that header.
BOOST_AUTO_TEST_CASE(WrongExtensionBlockHeightIsConsensusInvalid)
{
    CBlock block = BuildBlock();
    const mw::Block::CPtr wrong_height_block = std::make_shared<mw::Block>(
        mw::MutHeader{block.mweb_block.GetMWEBHeader()}
            .SetHeight(block.mweb_block.GetHeight() + 1)
            .Build(),
        block.mweb_block.m_block->GetTxBody());
    block.mweb_block = MWEB::Block{wrong_height_block};

    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vout.front().scriptPubKey = CScript() << OP_8 << wrong_height_block->GetHash().vec();
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_CONSENSUS, "mweb-height-mismatch");
}

// Empty pegout features are mutated data, whether or not their kernel root matches the header.
BOOST_AUTO_TEST_CASE(EmptyPegoutFeatureIsMutated)
{
    CBlock valid = BuildBlock({test::Tx::CreatePegIn(PEGIN_AMOUNT)});
    valid.hashMerkleRoot = BlockMerkleRoot(valid);
    CBlock block = valid;
    const mw::Kernel kernel = AddEmptyFeature(
        block.mweb_block.m_block->GetKernels().front(), mw::Kernel::PEGOUT_FEATURE_BIT);
    block.mweb_block = MWEB::Block{mw::MutBlock{block.mweb_block.m_block}.SetKernels({kernel}).Build()};
    BOOST_REQUIRE(block.GetHash() == valid.GetHash());
    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "bad-blk-mweb");

    MemMMR kernel_mmr;
    kernel_mmr.Add(kernel);
    block.mweb_block = MWEB::Block{std::make_shared<mw::Block>(
        mw::MutHeader{block.mweb_block.GetMWEBHeader()}.SetKernelRoot(kernel_mmr.Root()).Build(),
        block.mweb_block.m_block->GetTxBody())};
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vout.front().scriptPubKey = CScript() << OP_8 << block.mweb_block.GetHash().vec();
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "bad-mweb-empty-pegout");
    ExpectContextualBlock(valid);
}

// Empty extradata features are mutated data, whether or not their kernel root matches the header.
BOOST_AUTO_TEST_CASE(EmptyExtraDataFeatureIsMutated)
{
    CBlock valid = BuildBlock({test::Tx::CreatePegIn(PEGIN_AMOUNT)});
    valid.hashMerkleRoot = BlockMerkleRoot(valid);
    CBlock block = valid;
    const mw::Kernel kernel = AddEmptyFeature(
        block.mweb_block.m_block->GetKernels().front(), mw::Kernel::EXTRA_DATA_FEATURE_BIT);
    block.mweb_block = MWEB::Block{mw::MutBlock{block.mweb_block.m_block}.SetKernels({kernel}).Build()};
    BOOST_REQUIRE(block.GetHash() == valid.GetHash());
    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "bad-blk-mweb");

    MemMMR kernel_mmr;
    kernel_mmr.Add(kernel);
    block.mweb_block = MWEB::Block{std::make_shared<mw::Block>(
        mw::MutHeader{block.mweb_block.GetMWEBHeader()}.SetKernelRoot(kernel_mmr.Root()).Build(),
        block.mweb_block.m_block->GetTxBody())};
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vout.front().scriptPubKey = CScript() << OP_8 << block.mweb_block.GetHash().vec();
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "bad-mweb-empty-extradata");
    ExpectContextualBlock(valid);
}

// Alternate wire encodings with the same kernel ID must not permanently invalidate an honest same-hash body.
BOOST_AUTO_TEST_CASE(KernelSerializationCollisionIsMutated)
{
    const BlindingFactor excess = BlindingFactor::Random();
    const mw::Kernel kernel = mw::Kernel::Create(excess, std::nullopt, std::nullopt,
        CAmount{6}, {PegOutCoin{5, CScript() << OP_TRUE}}, int32_t{0}, {0x42});
    const SecretKey sender = SecretKey::Random();
    const auto output = test::TxOutput::Create(sender, StealthAddress::Random(), 1);
    const auto tx = mw::Transaction::Create(Blinds(output.GetBlind()).Sub(excess).Total(),
        sender, {}, {output.GetOutput()}, {kernel});
    BOOST_REQUIRE(!tx->Validate());
    CBlock valid = BuildBlock({test::Tx{tx, {output}}});
    valid.hashMerkleRoot = BlockMerkleRoot(valid);
    ExpectContextualBlock(valid);

    auto bytes = kernel.Serialized();
    BOOST_REQUIRE_EQUAL(bytes[1], 6);
    bytes.insert(bytes.begin() + 2, 0x00);
    const auto collision = mw::Kernel::Deserialize(bytes);
    BOOST_REQUIRE(collision.GetPegOuts().empty());
    BOOST_REQUIRE_EQUAL(collision.GetLockHeight(), 1);
    BOOST_REQUIRE(collision.GetExtraData() == std::vector<uint8_t>({0x01, 0x51, 0x00, 0x01, 0x42}));
    BOOST_REQUIRE(collision.Serialized() == kernel.Serialized());
    BOOST_REQUIRE(collision.GetKernelID() == kernel.GetKernelID());

    CBlock mutated = valid;
    mutated.mweb_block = MWEB::Block{mw::MutBlock{valid.mweb_block.m_block}.SetKernels({collision}).Build()};
    BOOST_REQUIRE(mutated.GetHash() == valid.GetHash());
    BOOST_REQUIRE(mutated.mweb_block.m_block->HasValidKernelMMR());
    ExpectContextualReject(mutated, BlockValidationResult::BLOCK_MUTATED, "bad-mweb-empty-pegout");
    ExpectConnectReject(mutated, BlockValidationResult::BLOCK_MUTATED, "bad-mweb-empty-pegout");
    ExpectContextualBlock(valid);
    CBlockUndo undo;
    BlockValidationState state;
    BOOST_CHECK(MWEB::Node::ConnectBlock(valid, ConsensusParams(), *m_node.chainman,
        &m_previous, undo, *m_view, state));
}

// Removing the HogEx input that spends a canonical pegin output causes a consensus rejection.
BOOST_AUTO_TEST_CASE(MissingPeginFromHogExIsConsensusInvalid)
{
    const test::Tx transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    CBlock block = BuildBlock({transaction});
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vin.pop_back();
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_CONSENSUS, "pegins-missing");
}

// Redirecting a HogEx pegin input to the wrong transaction causes a consensus rejection.
BOOST_AUTO_TEST_CASE(MismatchedPeginInHogExIsConsensusInvalid)
{
    const test::Tx transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    CBlock block = BuildBlock({transaction});
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vin.back().prevout.hash = uint256::ONE;
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_CONSENSUS, "pegin-mismatch");
}

// An empty extension block permits only the previous HogAddr input; an additional HogEx input is rejected.
BOOST_AUTO_TEST_CASE(ExtraHogExInputIsConsensusInvalid)
{
    CBlock block = BuildBlock();
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vin.emplace_back(uint256::ONE, 1);
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_CONSENSUS, "extra-hogex-input");
}

// Increase the canonical pegin amount and update its HogEx reference; the mismatch with the MWEB kernel is rejected.
BOOST_AUTO_TEST_CASE(CanonicalPeginAmountMustMatchExtensionBlock)
{
    const test::Tx transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    CBlock block = BuildBlock({transaction});
    CMutableTransaction pegin_transaction{*block.vtx[1]};
    pegin_transaction.vout.front().nValue += 1;
    ReplaceTransaction(block, 1, std::move(pegin_transaction));

    // Keep the HogEx input pointing to the newly-hashed canonical transaction.
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vin.back().prevout.hash = block.vtx[1]->GetHash();
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "bad-blk-mweb");
}

// Increasing a HogEx pegout amount without changing its MWEB kernel is rejected as mutated data.
BOOST_AUTO_TEST_CASE(HogExPegoutMustMatchExtensionBlock)
{
    const test::Tx transaction = BuildPeginAndPegout();
    CBlock block = BuildBlock({transaction});
    CMutableTransaction hogex{*block.vtx.back()};
    BOOST_REQUIRE_EQUAL(hogex.vout.size(), 2U);
    hogex.vout[1].nValue += 1;
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectContextualReject(block, BlockValidationResult::BLOCK_MUTATED, "bad-blk-mweb");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(mweb_node_exit_tests, ExitOnlyMWEBNodeTestingSetup)

// A previously valid pegin with a matching HogEx is forbidden once the exit deployment is active.
BOOST_AUTO_TEST_CASE(RejectPeginKernel)
{
    ExpectContextualReject(BuildBlock({BuildPeginAndPegout()}), BlockValidationResult::BLOCK_CONSENSUS, "bad-mweb-exit-kernel");
}

// A zero-value pegin script is forbidden even if there is no corresponding extension kernel.
BOOST_AUTO_TEST_CASE(RejectZeroPeginScript)
{
    CBlock block = BuildBlock();
    CMutableTransaction pegin;
    pegin.vin.emplace_back(uint256{2}, 0);
    pegin.vout.emplace_back(0, GetScriptForPegin(mw::Hash{}));
    block.vtx.insert(block.vtx.begin() + 1, MakeTransactionRef(std::move(pegin)));
    ExpectContextualReject(block, BlockValidationResult::BLOCK_CONSENSUS, "bad-mweb-exit-pegin");
}

// A signed legacy pegout spends a real output but omits the newly required opening.
BOOST_AUTO_TEST_CASE(RejectUndisclosedPegout)
{
    const auto& coin = m_funding_tx->GetOutputs().front();
    const auto tx = test::TxBuilder()
        .AddInput(coin.GetAmount(), *m_funding_output_spend_key, coin.GetBlind(), coin.GetOutputID())
        .AddPegoutKernel(PREVIOUS_MWEB_AMOUNT - MWEB_FEE, MWEB_FEE, /*add_stealth_excess=*/true)
        .Build();
    ExpectContextualReject(BuildBlock({tx}), BlockValidationResult::BLOCK_MUTATED, "bad-mweb-exit-body");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(mweb_node_connect_tests, MWEBNodeTestingSetup)

// Connecting a valid pegin with a fee adds its MWEB output, advances the best header, and produces undo data.
BOOST_AUTO_TEST_CASE(ValidPeginUpdatesMWEBViewAndCreatesUndo)
{
    const test::Tx transaction = BuildPeginWithFee();
    const CBlock block = BuildBlock({transaction});
    CBlockUndo block_undo;
    BlockValidationState state;

    BOOST_REQUIRE_MESSAGE(
        MWEB::Node::ConnectBlock(
            block,
            ConsensusParams(),
            *Assert(m_node.chainman),
            &m_previous,
            block_undo,
            *m_view,
            state),
        state.ToString());

    BOOST_REQUIRE(block_undo.mwundo != nullptr);
    BOOST_REQUIRE(m_view->GetBestHeader() != nullptr);
    BOOST_CHECK(m_view->GetBestHeader()->GetHash() == block.mweb_block.GetHash());
    BOOST_CHECK(m_view->HasCoin(transaction.GetOutputs().front().GetOutputID()));
}

// Disk reloads must revalidate signatures, kernel roots and pegins before changing the view; a valid body still connects.
BOOST_AUTO_TEST_CASE(RevalidateDiskBodyBeforeConnecting)
{
    CBlock valid = BuildBlock({BuildPeginWithFee()});
    valid.hashMerkleRoot = BlockMerkleRoot(valid);
    ExpectContextualBlock(valid);
    const auto output_id = valid.mweb_block.m_block->GetOutputs().front().GetOutputID();
    const auto prior_header = m_view->GetBestHeader();
    const auto check_connection = [&](const CBlock& block, const bool expected_valid) {
        CDataStream disk{SER_DISK, PROTOCOL_VERSION};
        disk << block;
        CBlock reloaded;
        disk >> reloaded;
        BOOST_REQUIRE(disk.empty());

        mw::CoinsViewCache view{m_view};
        CBlockUndo undo;
        BlockValidationState state;
        BOOST_CHECK_EQUAL(MWEB::Node::ConnectBlock(reloaded, ConsensusParams(),
            *m_node.chainman, &m_previous, undo, view, state), expected_valid);
        if (expected_valid) {
            BOOST_CHECK(view.HasCoin(output_id));
            BOOST_CHECK(view.GetBestHeader()->GetHash() == valid.mweb_block.GetHash());
            BOOST_CHECK(undo.mwundo != nullptr);
        } else {
            BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_MUTATED);
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-blk-mweb");
            BOOST_CHECK(!view.HasCoin(output_id));
            BOOST_CHECK(view.GetBestHeader() == prior_header);
            BOOST_CHECK(undo.mwundo == nullptr);
        }
    };

    auto kernels = valid.mweb_block.m_block->GetKernels();
    mw::MutableKernel kernel;
    kernel.Update(kernels.front());
    kernel.signature = Signature{};
    kernels.front() = *kernel.Finalized();
    CBlock bad_signature = valid;
    bad_signature.mweb_block = MWEB::Block{mw::MutBlock{valid.mweb_block.m_block}.SetKernels(kernels).Build()};
    BOOST_REQUIRE(bad_signature.GetHash() == valid.GetHash());
    check_connection(bad_signature, false);

    CBlock bad_root = valid;
    bad_root.mweb_block = MWEB::Block{std::make_shared<mw::Block>(
        mw::MutHeader{valid.mweb_block.GetMWEBHeader()}.SetKernelRoot(mw::Hash{}).Build(),
        valid.mweb_block.m_block->GetTxBody())};
    CMutableTransaction hogex{*bad_root.vtx.back()};
    hogex.vout.front().scriptPubKey = CScript() << OP_8 << bad_root.mweb_block.GetHash().vec();
    ReplaceTransaction(bad_root, bad_root.vtx.size() - 1, std::move(hogex));
    bad_root.hashMerkleRoot = BlockMerkleRoot(bad_root);
    check_connection(bad_root, false);

    CBlock bad_pegin = valid;
    CMutableTransaction pegin{*bad_pegin.vtx[1]};
    pegin.vout.front().scriptPubKey = GetScriptForPegin(mw::Hash{});
    ReplaceTransaction(bad_pegin, 1, std::move(pegin));
    hogex = CMutableTransaction{*bad_pegin.vtx.back()};
    hogex.vin.back().prevout.hash = bad_pegin.vtx[1]->GetHash();
    ReplaceTransaction(bad_pegin, bad_pegin.vtx.size() - 1, std::move(hogex));
    bad_pegin.hashMerkleRoot = BlockMerkleRoot(bad_pegin);
    check_connection(bad_pegin, false);
    check_connection(valid, true);
}

// Connecting fails when the first HogEx input points to a transaction other than the previous HogEx.
BOOST_AUTO_TEST_CASE(HogExMustSpendPreviousHogAddr)
{
    CBlock block = BuildBlock();
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vin.front().prevout.hash = uint256{2};
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectConnectReject(block, BlockValidationResult::BLOCK_CONSENSUS, "invalid-hogex-input");
}

// Increasing the HogAddr amount reduces the HogEx fee below the MWEB fee, so connection is rejected.
BOOST_AUTO_TEST_CASE(HogExFeeMustMatchExtensionBlockFee)
{
    const test::Tx transaction = BuildPeginWithFee();
    CBlock block = BuildBlock({transaction});
    CMutableTransaction hogex{*block.vtx.back()};
    hogex.vout.front().nValue += 1;
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectConnectReject(block, BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-mweb-fee-mismatch");
}

// Moving a satoshi from a pegout to the HogAddr is rejected by contextual revalidation before applying state.
BOOST_AUTO_TEST_CASE(HogAddrAmountMustMatchSupplyChange)
{
    const test::Tx transaction = BuildPeginAndPegout();
    CBlock block = BuildBlock({transaction});
    CMutableTransaction hogex{*block.vtx.back()};
    BOOST_REQUIRE_EQUAL(hogex.vout.size(), 2U);

    // Preserve GetValueOut(), and therefore the HogEx fee, while changing the
    // amount assigned to the MWEB HogAddr.
    hogex.vout.front().nValue += 1;
    hogex.vout[1].nValue -= 1;
    ReplaceTransaction(block, block.vtx.size() - 1, std::move(hogex));

    ExpectConnectReject(block, BlockValidationResult::BLOCK_MUTATED, "bad-blk-mweb");
}

// Unmatched canonical pegins are rejected during connection before amount accounting or state changes.
BOOST_AUTO_TEST_CASE(UnmatchedPeginsRejectedBeforeApplyingState)
{
    CBlock block = BuildBlock();
    CMutableTransaction pegin_transaction;
    pegin_transaction.vout.emplace_back(MAX_MONEY, GetScriptForPegin(mw::Hash::ValueOf(1)));
    pegin_transaction.vout.emplace_back(1, GetScriptForPegin(mw::Hash::ValueOf(2)));
    block.vtx.insert(block.vtx.end() - 1, MakeTransactionRef(std::move(pegin_transaction)));

    ExpectConnectReject(block, BlockValidationResult::BLOCK_CONSENSUS, "pegins-missing");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(mweb_node_stateful_connect_tests, FundedMWEBNodeTestingSetup)

// Remove a funding coin before connecting its spend; the missing-UTXO error becomes a mutated-block rejection.
BOOST_AUTO_TEST_CASE(MissingMWEBInputIsReportedAsMutatedBlock)
{
    const test::Tx transaction = BuildSpendOfPreviousOutput();
    const CBlock block = BuildBlock({transaction});
    BOOST_REQUIRE(m_view->SpendCoin(m_funding_tx->GetOutputs().front().GetOutputID()) != nullptr);

    ExpectConnectReject(
        block,
        BlockValidationResult::BLOCK_MUTATED,
        "mweb-connect-failed-utxo-missing");
}

// An input public key that does not match the stored coin is noticed while
// binding the body to the state, before any signature is verified.
BOOST_AUTO_TEST_CASE(MismatchedInputKeyIsRejectedByStateBinding)
{
    const test::Tx transaction = BuildSpendOfPreviousOutput();
    CBlock block = BuildBlock({transaction});

    mw::MutableInput input{block.mweb_block.m_block->GetInputs().front().GetOutputID()};
    input.Update(block.mweb_block.m_block->GetInputs().front());
    input.output_pubkey = PublicKey::Random();
    BOOST_REQUIRE(input.Finalized().has_value());
    block.mweb_block = MWEB::Block{
        mw::MutBlock{block.mweb_block.m_block}
            .SetInputs({*input.Finalized()})
            .Build()};

    ExpectConnectReject(
        block,
        BlockValidationResult::BLOCK_MUTATED,
        "mweb-connect-failed-utxo-mismatch");
}

// With the stored coin matching, a corrupted input signature is caught by the
// deferred signature verification once the body has been bound to the state.
BOOST_AUTO_TEST_CASE(InvalidInputSignatureIsRejectedAtConnect)
{
    const test::Tx transaction = BuildSpendOfPreviousOutput();
    CBlock block = BuildBlock({transaction});

    mw::MutableInput input{block.mweb_block.m_block->GetInputs().front().GetOutputID()};
    input.Update(block.mweb_block.m_block->GetInputs().front());
    input.signature = Signature{};
    BOOST_REQUIRE(input.Finalized().has_value());
    block.mweb_block = MWEB::Block{
        mw::MutBlock{block.mweb_block.m_block}
            .SetInputs({*input.Finalized()})
            .Build()};

    ExpectConnectReject(
        block,
        BlockValidationResult::BLOCK_MUTATED,
        "bad-blk-mweb");
}

// Put the funding output on the frozen list; spending it causes a consensus rejection during connection.
BOOST_AUTO_TEST_CASE(FrozenMWEBOutputCannotBeSpent)
{
    const test::Tx transaction = BuildSpendOfPreviousOutput();
    const CBlock block = BuildBlock({transaction});
    Consensus::Params params = ConsensusParams();
    params.frozen_mweb_output_ids.push_back(
        uint256{m_funding_tx->GetOutputs().front().GetOutputID().vec()});

    ExpectConnectReject(
        block,
        BlockValidationResult::BLOCK_CONSENSUS,
        "frozen-mweb-output-spent",
        &params);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(mweb_node_transaction_tests, MWEBNodeTestingSetup)

// A hybrid transaction passes when its canonical pegin output matches the MWEB kernel's amount and ID.
BOOST_AUTO_TEST_CASE(MatchingHybridPeginPasses)
{
    const test::Tx mweb_transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    const PegInCoin pegin = mweb_transaction.GetPegInCoin();
    const CTransaction transaction{HybridPeginTransaction(
        mweb_transaction,
        pegin.GetAmount(),
        pegin.GetKernelID())};
    TxValidationState state;

    BOOST_CHECK_MESSAGE(MWEB::Node::CheckTransaction(transaction, state), state.ToString());
    BOOST_CHECK(state.IsValid());
}

// Two canonical outputs referencing the same pegin kernel are rejected as duplicate pegins.
BOOST_AUTO_TEST_CASE(DuplicateCanonicalPeginIsRejected)
{
    const test::Tx mweb_transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    const PegInCoin pegin = mweb_transaction.GetPegInCoin();
    CMutableTransaction mutable_transaction = HybridPeginTransaction(
        mweb_transaction,
        pegin.GetAmount(),
        pegin.GetKernelID());
    mutable_transaction.vout.push_back(mutable_transaction.vout.front());
    const CTransaction transaction{mutable_transaction};
    TxValidationState state;

    BOOST_CHECK(!MWEB::Node::CheckTransaction(transaction, state));
    BOOST_CHECK_EQUAL(state.GetResult(), TxValidationResult::TX_RECENT_CONSENSUS_CHANGE);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "duplicate-tx-pegins");
}

// An MWEB pegin kernel without a corresponding canonical output is rejected as a witness mutation.
BOOST_AUTO_TEST_CASE(PeginCountMismatchIsWitnessMutation)
{
    const test::Tx mweb_transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    CMutableTransaction mutable_transaction;
    mutable_transaction.mweb_tx = mw::MutableTx::From(*mweb_transaction.GetTransaction());
    const CTransaction transaction{mutable_transaction};
    TxValidationState state;

    BOOST_CHECK(!MWEB::Node::CheckTransaction(transaction, state));
    BOOST_CHECK_EQUAL(state.GetResult(), TxValidationResult::TX_WITNESS_MUTATED);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pegin-count-mismatch");
}

// A canonical pegin amount one satoshi above the kernel's amount is rejected as a witness mutation.
BOOST_AUTO_TEST_CASE(PeginAmountMismatchIsWitnessMutation)
{
    const test::Tx mweb_transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    const PegInCoin pegin = mweb_transaction.GetPegInCoin();
    const CTransaction transaction{HybridPeginTransaction(
        mweb_transaction,
        pegin.GetAmount() + 1,
        pegin.GetKernelID())};
    TxValidationState state;

    BOOST_CHECK(!MWEB::Node::CheckTransaction(transaction, state));
    BOOST_CHECK_EQUAL(state.GetResult(), TxValidationResult::TX_WITNESS_MUTATED);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pegin-mismatch");
}

// A canonical pegin referencing the wrong kernel ID is rejected even when its amount matches.
BOOST_AUTO_TEST_CASE(PeginKernelMismatchIsWitnessMutation)
{
    const test::Tx mweb_transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    const PegInCoin pegin = mweb_transaction.GetPegInCoin();
    const CTransaction transaction{HybridPeginTransaction(
        mweb_transaction,
        pegin.GetAmount(),
        mw::Hash::ValueOf(1))};
    TxValidationState state;

    BOOST_CHECK(!MWEB::Node::CheckTransaction(transaction, state));
    BOOST_CHECK_EQUAL(state.GetResult(), TxValidationResult::TX_WITNESS_MUTATED);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pegin-mismatch");
}

// Changing an MWEB output's receiver public key invalidates its signature; the reject reason retains that error.
BOOST_AUTO_TEST_CASE(InvalidMWEBSignatureIncludesConsensusErrorInRejectReason)
{
    const test::Tx mweb_transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    const PegInCoin pegin = mweb_transaction.GetPegInCoin();
    CMutableTransaction mutable_transaction = HybridPeginTransaction(
        mweb_transaction,
        pegin.GetAmount(),
        pegin.GetKernelID());
    mutable_transaction.mweb_tx.outputs.front().receiver_pubkey = PublicKey::Random();
    const CTransaction transaction{mutable_transaction};
    TxValidationState state;

    // The cheap structural checks do not verify signatures.
    BOOST_CHECK(MWEB::Node::CheckTransaction(transaction, state));
    BOOST_CHECK(!MWEB::Node::CheckTransactionMWEB(transaction, state));
    BOOST_CHECK_EQUAL(state.GetResult(), TxValidationResult::TX_WITNESS_MUTATED);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-mweb-txn-invalid-sig");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(mweb_node_activation_tests, MWEBActivationBoundaryTestingSetup)

BOOST_AUTO_TEST_CASE(FirstSignetHogExWithoutPegins)
{
    // Signet has no MWEB deployment. Use the fixture's activation schedule
    // on a private copy of its parameters, leaving the real network disabled.
    const auto signet = CreateChainParams(*m_node.args, CBaseChainParams::SIGNET);
    BOOST_REQUIRE(!DeploymentEnabled(signet->GetConsensus(), Consensus::DEPLOYMENT_MWEB));
    struct TestSignetParams : CChainParams {
        TestSignetParams(const CChainParams& base, const Consensus::BIP9Deployment& deployment)
            : CChainParams{base}
        {
            consensus.vDeployments[Consensus::DEPLOYMENT_MWEB] = deployment;
        }
    };
    const auto& regtest = Assert(m_node.chainman)->GetConsensus();
    const TestSignetParams params{*signet, regtest.vDeployments[Consensus::DEPLOYMENT_MWEB]};
    ChainstateManager chainman{{params, [] { return NodeClock::now(); }}};
    const auto& consensus = chainman.GetConsensus();
    const CBlockIndex* prev = PreviousBlock();
    BOOST_REQUIRE(!DeploymentActiveAt(*prev, chainman, Consensus::DEPLOYMENT_MWEB));
    BOOST_REQUIRE(DeploymentActiveAfter(prev, chainman, Consensus::DEPLOYMENT_MWEB));

    CBlock block = BuildFirstMWEBBlock();
    CMutableTransaction coinbase{*block.vtx.front()};
    coinbase.vin.front().scriptSig = CScript() << (prev->nHeight + 1) << OP_0;
    ReplaceTransaction(block, 0, std::move(coinbase));
    BOOST_REQUIRE(block.vtx.back()->IsHogEx());
    BOOST_REQUIRE(block.vtx.back()->vin.empty());

    const auto check_empty_rejected = [](const CBlock& candidate, const Consensus::Params& rules) {
        BlockValidationState state;
        BOOST_CHECK(!CheckBlock(candidate, state, rules, /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/false));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-vin-empty");
    };
    check_empty_rejected(block, signet->GetConsensus());
    check_empty_rejected(block, regtest);
    CBlock missing_extension{block};
    missing_extension.mweb_block = MWEB::Block{};
    check_empty_rejected(missing_extension, consensus);
    CBlock misplaced{block};
    misplaced.vtx.push_back(block.vtx.back());
    check_empty_rejected(misplaced, consensus);
    TxValidationState tx_state;
    BOOST_CHECK(!CheckTransaction(*block.vtx.back(), tx_state));
    BOOST_CHECK_EQUAL(tx_state.GetRejectReason(), "bad-txns-vin-empty");

    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(CheckBlock(block, state, consensus, /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/false), state.ToString());
    BlockValidationState early_state;
    BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(block, consensus, chainman, prev->pprev, early_state));
    BOOST_CHECK_EQUAL(early_state.GetRejectReason(), "unexpected-mweb-data");
    CBlockUndo undo;
    BOOST_REQUIRE_MESSAGE(MWEB::Node::ConnectBlock(block, consensus, chainman, prev, undo, *m_view, state), state.ToString());
}

// At the activation boundary, the first HogEx spends only the pegin and has no previous HogAddr input.
// The block passes contextual validation and connects its MWEB output successfully.
BOOST_AUTO_TEST_CASE(FirstHogExUsesOnlyPeginInputs)
{
    const test::Tx transaction = test::Tx::CreatePegIn(PEGIN_AMOUNT);
    const CBlock block = BuildFirstMWEBBlock({transaction});
    const CTransactionRef& pegin_transaction = block.vtx[1];
    const CTransactionRef& hogex = block.vtx.back();

    BOOST_REQUIRE_EQUAL(hogex->vin.size(), 1U);
    BOOST_CHECK(hogex->vin.front().prevout == COutPoint(pegin_transaction->GetHash(), 0));
    BOOST_CHECK(!DeploymentActiveAt(
        *PreviousBlock(),
        *Assert(m_node.chainman),
        Consensus::DEPLOYMENT_MWEB));
    BOOST_REQUIRE(DeploymentActiveAfter(
        PreviousBlock(),
        *Assert(m_node.chainman),
        Consensus::DEPLOYMENT_MWEB));

    BlockValidationState contextual_state;
    BOOST_REQUIRE_MESSAGE(
        MWEB::Node::ContextualCheckBlock(
            block,
            Assert(m_node.chainman)->GetConsensus(),
            *Assert(m_node.chainman),
            PreviousBlock(),
            contextual_state),
        contextual_state.ToString());

    CBlockUndo block_undo;
    BlockValidationState connect_state;
    BOOST_REQUIRE_MESSAGE(
        MWEB::Node::ConnectBlock(
            block,
            Assert(m_node.chainman)->GetConsensus(),
            *Assert(m_node.chainman),
            PreviousBlock(),
            block_undo,
            *m_view,
            connect_state),
        connect_state.ToString());
    BOOST_CHECK(m_view->HasCoin(transaction.GetOutputs().front().GetOutputID()));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(mweb_node_pre_activation_tests, InactiveMWEBNodeTestingSetup)

// Supplying an extension block before MWEB activation is rejected as mutated data.
BOOST_AUTO_TEST_CASE(ExtensionBlockBeforeActivationIsMutated)
{
    CBlock block;
    block.vtx.push_back(MakeCoinbase());
    block.mweb_block = MWEB::Block{m_miner.MineBlock(1).GetBlock()};
    BlockValidationState state;

    BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(
        block,
        Assert(m_node.chainman)->GetConsensus(),
        *Assert(m_node.chainman),
        PreviousBlock(),
        state));
    BOOST_CHECK_EQUAL(state.GetResult(), BlockValidationResult::BLOCK_MUTATED);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "unexpected-mweb-data");
}

// Supplying a HogEx marker before MWEB activation is rejected even without an extension block.
BOOST_AUTO_TEST_CASE(HogExMarkerBeforeActivationIsMutated)
{
    CBlock block;
    block.vtx.push_back(MakeCoinbase());
    CMutableTransaction hogex;
    hogex.m_hogEx = true;
    block.vtx.push_back(MakeTransactionRef(std::move(hogex)));
    BlockValidationState state;

    BOOST_CHECK(!MWEB::Node::ContextualCheckBlock(
        block,
        Assert(m_node.chainman)->GetConsensus(),
        *Assert(m_node.chainman),
        PreviousBlock(),
        state));
    BOOST_CHECK_EQUAL(state.GetResult(), BlockValidationResult::BLOCK_MUTATED);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "unexpected-mweb-data");
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace
