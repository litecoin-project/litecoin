// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <clientversion.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(blockstorage_tests, TestingSetup)

namespace {

//! A syntactically storable block. The hash covers only the header, so the
//! same block hash can carry bodies of different sizes.
CBlock MakeBlock(const uint32_t nonce, const size_t padding)
{
    CBlock block;
    block.nVersion = 4;
    block.nTime = 1600000000 + nonce;
    block.nBits = 0x1e0ffff0;
    block.nNonce = nonce;
    CMutableTransaction tx;
    tx.vin.emplace_back();
    tx.vout.emplace_back(CAmount{1}, CScript() << std::vector<unsigned char>(padding, 0));
    block.vtx.push_back(MakeTransactionRef(tx));
    return block;
}

unsigned int BlockSize(const CBlock& block)
{
    return ::GetSerializeSize(block, CLIENT_VERSION);
}

} // namespace

// Discarded block data (e.g. a mutated MWEB body) must be handed back: rolled
// off the end of the file when it was the last write, and otherwise remembered
// so that a replacement body for the same block overwrites it instead of
// growing the file.
BOOST_AUTO_TEST_CASE(discarded_block_space_is_reused)
{
    LOCK(cs_main);
    node::BlockManager& blockman = m_node.chainman->m_blockman;
    CChain& chain = m_node.chainman->ActiveChain();
    const CChainParams& params = Params();

    const CBlock block_a = MakeBlock(1, 1000);
    const FlatFilePos pos_a = blockman.SaveBlockToDisk(block_a, 1, chain, params, nullptr);
    BOOST_REQUIRE(!pos_a.IsNull());

    const CBlock block_b = MakeBlock(2, 10);
    const FlatFilePos pos_b = blockman.SaveBlockToDisk(block_b, 2, chain, params, nullptr);
    BOOST_REQUIRE(!pos_b.IsNull());
    BOOST_REQUIRE_EQUAL(pos_a.nFile, pos_b.nFile);
    BOOST_REQUIRE(pos_b.nPos > pos_a.nPos);

    // Block A is not the last write of its file, so its extent is remembered
    // and a same-hash body that fits is written into it.
    blockman.ReleaseDiscardedBlockSpace(block_a.GetHash(), pos_a, BlockSize(block_a));
    const FlatFilePos pos_a2 = blockman.SaveBlockToDisk(block_a, 1, chain, params, nullptr);
    BOOST_CHECK(pos_a2 == pos_a);

    // An extent is handed out only once: with it consumed, the next store of
    // the same block appends as usual.
    const FlatFilePos pos_a3 = blockman.SaveBlockToDisk(block_a, 1, chain, params, nullptr);
    BOOST_CHECK(pos_a3.nPos > pos_b.nPos);

    // A same-hash body that does not fit the remembered extent appends, and
    // the stale extent is forgotten.
    blockman.ReleaseDiscardedBlockSpace(block_a.GetHash(), pos_a, BlockSize(block_a));
    CBlock bigger_a = block_a;
    {
        CMutableTransaction tx;
        tx.vin.emplace_back();
        tx.vout.emplace_back(CAmount{1}, CScript() << std::vector<unsigned char>(2000, 0));
        bigger_a.vtx.push_back(MakeTransactionRef(tx));
    }
    BOOST_REQUIRE(bigger_a.GetHash() == block_a.GetHash());
    BOOST_REQUIRE(BlockSize(bigger_a) > BlockSize(block_a));
    const FlatFilePos pos_a4 = blockman.SaveBlockToDisk(bigger_a, 1, chain, params, nullptr);
    BOOST_CHECK(pos_a4.nPos > pos_a3.nPos);
    const FlatFilePos pos_a5 = blockman.SaveBlockToDisk(block_a, 1, chain, params, nullptr);
    BOOST_CHECK(pos_a5.nPos > pos_a4.nPos);

    // A discarded block that is the last write of its file is rolled off the
    // end, so the next block (any block) overwrites it.
    blockman.ReleaseDiscardedBlockSpace(block_a.GetHash(), pos_a5, BlockSize(block_a));
    const CBlock block_c = MakeBlock(3, 10);
    const FlatFilePos pos_c = blockman.SaveBlockToDisk(block_c, 3, chain, params, nullptr);
    BOOST_CHECK(pos_c == pos_a5);
}

BOOST_AUTO_TEST_SUITE_END()
