// Copyright (c) 2011-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Unit tests for denial-of-service detection/prevention code

#include <banman.h>
#include <blockfilter.h>
#include <chainparams.h>
#include <index/blockfilterindex.h>
#include <interfaces/chain.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <protocol.h>
#include <pubkey.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/standard.h>
#include <serialize.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <timedata.h>
#include <util/string.h>
#include <util/system.h>
#include <util/time.h>
#include <validation.h>

#include <array>
#include <stdint.h>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

static CService ip(uint32_t i)
{
    struct in_addr s;
    s.s_addr = i;
    return CService(CNetAddr(s), Params().GetDefaultPort());
}

// Exercise download scheduling with an in-memory block index and a peer with no socket.
struct BlockDownloadTestingSetup : RegTestingSetup {
    CNode peer{0, nullptr, CAddress{ip(0xa0b0c001), NODE_NONE}, 0, 0, CAddress{}, "",
               ConnectionType::OUTBOUND_FULL_RELAY, false};
    std::vector<CBlockIndex*> blocks;

    BlockDownloadTestingSetup()
    {
        {
            LOCK(cs_main);
            CBlockIndex* prev = m_node.chainman->ActiveChain().Tip();
            for (int i = 0; i < 4; ++i) {
                CBlockHeader header;
                header.hashPrevBlock = prev->GetBlockHash();
                header.hashMerkleRoot = InsecureRand256();
                header.nTime = prev->nTime + 1;
                header.nBits = prev->nBits;
                auto* index = m_node.chainman->m_blockman.AddToBlockIndex(header, m_node.chainman->m_best_header);
                index->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
                index->nStatus |= BLOCK_HAVE_DATA;
                index->nTx = 1;
                index->nChainTx = prev->nChainTx + 1;
                blocks.push_back(index);
                prev = index;
            }
        }
        auto& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
        const auto services = ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MWEB);
        connman.Handshake(peer, true, services, services, PROTOCOL_VERSION, true);
    }

    ~BlockDownloadTestingSetup()
    {
        m_node.peerman->FinalizeNode(peer);
    }

    void AnnounceTip()
    {
        CDataStream inv{SER_NETWORK, PROTOCOL_VERSION};
        inv << std::vector<CInv>{CInv{MSG_BLOCK, blocks.back()->GetBlockHash()}};
        m_node.peerman->ProcessMessage(peer, NetMsgType::INV, inv, GetTime<std::chrono::microseconds>(), std::atomic<bool>{false});
    }

    void DiscardData()
    {
        LOCK(cs_main);
        // Model EraseBlockData(..., preserve_tx_metadata=true) at two separate gaps.
        for (auto* index : {blocks[0], blocks[2]}) {
            index->nStatus &= ~BLOCK_HAVE_DATA;
            index->nStatus |= BLOCK_DISCARDED_MUTATED_DATA;
            BOOST_CHECK(index->HaveTxsDownloaded());
        }
    }

    CNodeStateStats DownloadStats()
    {
        {
            LOCK(peer.cs_sendProcessing);
            BOOST_CHECK(m_node.peerman->SendMessages(&peer));
        }
        CNodeStateStats stats;
        BOOST_REQUIRE(m_node.peerman->GetNodeStateStats(peer.GetId(), stats));
        return stats;
    }
};

BOOST_FIXTURE_TEST_SUITE(denialofservice_tests, TestingSetup)

// Stored descendants must not move the common block above either missing ancestor.
BOOST_FIXTURE_TEST_CASE(block_download_missing_ancestor, BlockDownloadTestingSetup)
{
    DiscardData();
    AnnounceTip();
    const auto stats = DownloadStats();
    BOOST_CHECK_EQUAL(stats.nCommonHeight, 0);
    const std::vector<int> expected{1, 3};
    BOOST_CHECK_EQUAL_COLLECTIONS(stats.vHeightInFlight.begin(), stats.vHeightInFlight.end(), expected.begin(), expected.end());
}

// Data discarded after a peer was counted as synced must be requested again.
BOOST_FIXTURE_TEST_CASE(block_download_discarded_common, BlockDownloadTestingSetup)
{
    AnnounceTip();
    const auto stored = DownloadStats();
    BOOST_CHECK_EQUAL(stored.nCommonHeight, 4);
    BOOST_CHECK(stored.vHeightInFlight.empty());

    DiscardData();
    const auto discarded = DownloadStats();
    BOOST_CHECK_EQUAL(discarded.nCommonHeight, 0);
    const std::vector<int> expected{1, 3};
    BOOST_CHECK_EQUAL_COLLECTIONS(discarded.vHeightInFlight.begin(), discarded.vHeightInFlight.end(), expected.begin(), expected.end());
}

// Ordinary header-only blocks must be requested after the contiguous stored prefix.
BOOST_FIXTURE_TEST_CASE(block_download_stored_prefix, BlockDownloadTestingSetup)
{
    {
        LOCK(cs_main);
        auto* tip = blocks.back();
        tip->nStatus &= ~BLOCK_HAVE_DATA;
        tip->nStatus = (tip->nStatus & ~BLOCK_VALID_MASK) | BLOCK_VALID_TREE;
        tip->nTx = tip->nChainTx = 0;
    }
    AnnounceTip();
    const auto stats = DownloadStats();
    BOOST_CHECK_EQUAL(stats.nCommonHeight, 3);
    const std::vector<int> expected{4};
    BOOST_CHECK_EQUAL_COLLECTIONS(stats.vHeightInFlight.begin(), stats.vHeightInFlight.end(), expected.begin(), expected.end());
}

// Pruned active-chain ancestors must not be fetched again when following a stored successor.
BOOST_FIXTURE_TEST_CASE(block_download_pruned_active_chain, BlockDownloadTestingSetup)
{
    auto& chain = m_node.chainman->ActiveChain();
    CBlockIndex* original_tip;
    {
        LOCK(cs_main);
        original_tip = chain.Tip();
        chain.SetTip(*blocks[2]);
        for (int i = 0; i < 3; ++i) blocks[i]->nStatus &= ~BLOCK_HAVE_DATA;
    }
    AnnounceTip();
    const auto stats = DownloadStats();
    BOOST_CHECK_EQUAL(stats.nCommonHeight, 4);
    BOOST_CHECK(stats.vHeightInFlight.empty());
    {
        LOCK(cs_main);
        chain.SetTip(*original_tip);
    }
}

// Test eviction of an outbound peer whose chain never advances
// Mock a node connection, and use mocktime to simulate a peer
// which never sends any headers messages.  PeerLogic should
// decide to evict that outbound peer, after the appropriate timeouts.
// Note that we protect 4 outbound nodes from being subject to
// this logic; this test takes advantage of that protection only
// being applied to nodes which send headers with sufficient
// work.
BOOST_AUTO_TEST_CASE(outbound_slow_chain_eviction)
{
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    // Disable inactivity checks for this test to avoid interference
    connman.SetPeerConnectTimeout(99999s);
    PeerManager& peerman = *m_node.peerman;

    // Mock an outbound peer
    CAddress addr1(ip(0xa0b0c001), NODE_NONE);
    NodeId id{0};
    CNode dummyNode1{id++,
                     /*sock=*/nullptr,
                     addr1,
                     /*nKeyedNetGroupIn=*/0,
                     /*nLocalHostNonceIn=*/0,
                     CAddress(),
                     /*addrNameIn=*/"",
                     ConnectionType::OUTBOUND_FULL_RELAY,
                     /*inbound_onion=*/false};

    connman.Handshake(
        /*node=*/dummyNode1,
        /*successfully_connected=*/true,
        /*remote_services=*/ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MWEB),
        /*local_services=*/ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MWEB),
        /*version=*/PROTOCOL_VERSION,
        /*relay_txs=*/true);
    TestOnlyResetTimeData();

    // This test requires that we have a chain with non-zero work.
    {
        LOCK(cs_main);
        BOOST_CHECK(m_node.chainman->ActiveChain().Tip() != nullptr);
        BOOST_CHECK(m_node.chainman->ActiveChain().Tip()->nChainWork > 0);
    }

    // Test starts here
    {
        LOCK(dummyNode1.cs_sendProcessing);
        BOOST_CHECK(peerman.SendMessages(&dummyNode1)); // should result in getheaders
    }
    {
        LOCK(dummyNode1.cs_vSend);
        BOOST_CHECK(dummyNode1.vSendMsg.size() > 0);
        dummyNode1.vSendMsg.clear();
    }

    int64_t nStartTime = GetTime();
    // Wait 62 minutes
    SetMockTime(nStartTime+62*60);
    {
        LOCK(dummyNode1.cs_sendProcessing);
        BOOST_CHECK(peerman.SendMessages(&dummyNode1)); // should result in getheaders
    }
    {
        LOCK(dummyNode1.cs_vSend);
        BOOST_CHECK(dummyNode1.vSendMsg.size() > 0);
    }
    // Wait 3 more minutes (2 minutes HEADERS_RESPONSE_TIME + buffer)
    SetMockTime(nStartTime+65*60);
    {
        LOCK(dummyNode1.cs_sendProcessing);
        BOOST_CHECK(peerman.SendMessages(&dummyNode1)); // should result in disconnect
    }
    BOOST_CHECK(dummyNode1.fDisconnect == true);

    peerman.FinalizeNode(dummyNode1);
}

static void AddRandomOutboundPeer(NodeId& id, std::vector<CNode*>& vNodes, PeerManager& peerLogic, ConnmanTestMsg& connman, ConnectionType connType)
{
    CAddress addr(ip(g_insecure_rand_ctx.randbits(32)), NODE_NONE);
    vNodes.emplace_back(new CNode{id++,
                                  /*sock=*/nullptr,
                                  addr,
                                  /*nKeyedNetGroupIn=*/0,
                                  /*nLocalHostNonceIn=*/0,
                                  CAddress(),
                                  /*addrNameIn=*/"",
                                  connType,
                                  /*inbound_onion=*/false});
    CNode &node = *vNodes.back();
    node.SetCommonVersion(PROTOCOL_VERSION);

    peerLogic.InitializeNode(node, ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MWEB));
    node.fSuccessfullyConnected = true;

    connman.AddTestNode(node);
}

BOOST_AUTO_TEST_CASE(stale_tip_peer_management)
{
    NodeId id{0};
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman);
    auto peerLogic = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                       *m_node.chainman, *m_node.mempool, false);

    constexpr int max_outbound_full_relay = MAX_OUTBOUND_FULL_RELAY_CONNECTIONS;
    CConnman::Options options;
    options.nMaxConnections = DEFAULT_MAX_PEER_CONNECTIONS;
    options.m_max_outbound_full_relay = max_outbound_full_relay;
    options.nMaxFeeler = MAX_FEELER_CONNECTIONS;

    const auto time_init{GetTime<std::chrono::seconds>()};
    SetMockTime(time_init);
    const auto time_later{time_init + 3 * std::chrono::seconds{m_node.chainman->GetConsensus().nPowTargetSpacing} + 1s};
    connman->Init(options);
    std::vector<CNode *> vNodes;

    // Mock some outbound peers
    for (int i = 0; i < max_outbound_full_relay; ++i) {
        AddRandomOutboundPeer(id, vNodes, *peerLogic, *connman, ConnectionType::OUTBOUND_FULL_RELAY);
    }

    peerLogic->CheckForStaleTipAndEvictPeers();

    // No nodes should be marked for disconnection while we have no extra peers
    for (const CNode *node : vNodes) {
        BOOST_CHECK(node->fDisconnect == false);
    }

    SetMockTime(time_later);

    // Now tip should definitely be stale, and we should look for an extra
    // outbound peer
    peerLogic->CheckForStaleTipAndEvictPeers();
    BOOST_CHECK(connman->GetTryNewOutboundPeer());

    // Still no peers should be marked for disconnection
    for (const CNode *node : vNodes) {
        BOOST_CHECK(node->fDisconnect == false);
    }

    // If we add one more peer, something should get marked for eviction
    // on the next check (since we're mocking the time to be in the future, the
    // required time connected check should be satisfied).
    SetMockTime(time_init);
    AddRandomOutboundPeer(id, vNodes, *peerLogic, *connman, ConnectionType::OUTBOUND_FULL_RELAY);
    SetMockTime(time_later);

    peerLogic->CheckForStaleTipAndEvictPeers();
    for (int i = 0; i < max_outbound_full_relay; ++i) {
        BOOST_CHECK(vNodes[i]->fDisconnect == false);
    }
    // Last added node should get marked for eviction
    BOOST_CHECK(vNodes.back()->fDisconnect == true);

    vNodes.back()->fDisconnect = false;

    // Update the last announced block time for the last
    // peer, and check that the next newest node gets evicted.
    peerLogic->UpdateLastBlockAnnounceTime(vNodes.back()->GetId(), GetTime());

    peerLogic->CheckForStaleTipAndEvictPeers();
    for (int i = 0; i < max_outbound_full_relay - 1; ++i) {
        BOOST_CHECK(vNodes[i]->fDisconnect == false);
    }
    BOOST_CHECK(vNodes[max_outbound_full_relay-1]->fDisconnect == true);
    BOOST_CHECK(vNodes.back()->fDisconnect == false);

    for (const CNode *node : vNodes) {
        peerLogic->FinalizeNode(*node);
    }

    connman->ClearTestNodes();
}

BOOST_AUTO_TEST_CASE(block_relay_only_eviction)
{
    NodeId id{0};
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman);
    auto peerLogic = PeerManager::make(*connman, *m_node.addrman, nullptr,
                                       *m_node.chainman, *m_node.mempool, false);

    constexpr int max_outbound_block_relay{MAX_BLOCK_RELAY_ONLY_CONNECTIONS};
    constexpr int64_t MINIMUM_CONNECT_TIME{30};
    CConnman::Options options;
    options.nMaxConnections = DEFAULT_MAX_PEER_CONNECTIONS;
    options.m_max_outbound_full_relay = MAX_OUTBOUND_FULL_RELAY_CONNECTIONS;
    options.m_max_outbound_block_relay = max_outbound_block_relay;

    connman->Init(options);
    std::vector<CNode*> vNodes;

    // Add block-relay-only peers up to the limit
    for (int i = 0; i < max_outbound_block_relay; ++i) {
        AddRandomOutboundPeer(id, vNodes, *peerLogic, *connman, ConnectionType::BLOCK_RELAY);
    }
    peerLogic->CheckForStaleTipAndEvictPeers();

    for (int i = 0; i < max_outbound_block_relay; ++i) {
        BOOST_CHECK(vNodes[i]->fDisconnect == false);
    }

    // Add an extra block-relay-only peer breaking the limit (mocks logic in ThreadOpenConnections)
    AddRandomOutboundPeer(id, vNodes, *peerLogic, *connman, ConnectionType::BLOCK_RELAY);
    peerLogic->CheckForStaleTipAndEvictPeers();

    // The extra peer should only get marked for eviction after MINIMUM_CONNECT_TIME
    for (int i = 0; i < max_outbound_block_relay; ++i) {
        BOOST_CHECK(vNodes[i]->fDisconnect == false);
    }
    BOOST_CHECK(vNodes.back()->fDisconnect == false);

    SetMockTime(GetTime() + MINIMUM_CONNECT_TIME + 1);
    peerLogic->CheckForStaleTipAndEvictPeers();
    for (int i = 0; i < max_outbound_block_relay; ++i) {
        BOOST_CHECK(vNodes[i]->fDisconnect == false);
    }
    BOOST_CHECK(vNodes.back()->fDisconnect == true);

    // Update the last block time for the extra peer,
    // and check that the next youngest peer gets evicted.
    vNodes.back()->fDisconnect = false;
    vNodes.back()->m_last_block_time = GetTime<std::chrono::seconds>();

    peerLogic->CheckForStaleTipAndEvictPeers();
    for (int i = 0; i < max_outbound_block_relay - 1; ++i) {
        BOOST_CHECK(vNodes[i]->fDisconnect == false);
    }
    BOOST_CHECK(vNodes[max_outbound_block_relay - 1]->fDisconnect == true);
    BOOST_CHECK(vNodes.back()->fDisconnect == false);

    for (const CNode* node : vNodes) {
        peerLogic->FinalizeNode(*node);
    }
    connman->ClearTestNodes();
}

BOOST_AUTO_TEST_CASE(peer_discouragement)
{
    auto banman = std::make_unique<BanMan>(m_args.GetDataDirBase() / "banlist", nullptr, DEFAULT_MISBEHAVING_BANTIME);
    auto connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman);
    auto peerLogic = PeerManager::make(*connman, *m_node.addrman, banman.get(),
                                       *m_node.chainman, *m_node.mempool, false);

    CNetAddr tor_netaddr;
    BOOST_REQUIRE(
        tor_netaddr.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    const CService tor_service{tor_netaddr, Params().GetDefaultPort()};

    const std::array<CAddress, 3> addr{CAddress{ip(0xa0b0c001), NODE_NONE},
                                       CAddress{ip(0xa0b0c002), NODE_NONE},
                                       CAddress{tor_service, NODE_NONE}};

    const CNetAddr other_addr{ip(0xa0b0ff01)}; // Not any of addr[].

    std::array<CNode*, 3> nodes;

    banman->ClearBanned();
    NodeId id{0};
    nodes[0] = new CNode{id++,
                         /*sock=*/nullptr,
                         addr[0],
                         /*nKeyedNetGroupIn=*/0,
                         /*nLocalHostNonceIn=*/0,
                         CAddress(),
                         /*addrNameIn=*/"",
                         ConnectionType::INBOUND,
                         /*inbound_onion=*/false};
    nodes[0]->SetCommonVersion(PROTOCOL_VERSION);
    peerLogic->InitializeNode(*nodes[0], NODE_NETWORK);
    nodes[0]->fSuccessfullyConnected = true;
    connman->AddTestNode(*nodes[0]);
    peerLogic->UnitTestMisbehaving(nodes[0]->GetId(), DISCOURAGEMENT_THRESHOLD); // Should be discouraged
    {
        LOCK(nodes[0]->cs_sendProcessing);
        BOOST_CHECK(peerLogic->SendMessages(nodes[0]));
    }
    BOOST_CHECK(banman->IsDiscouraged(addr[0]));
    BOOST_CHECK(nodes[0]->fDisconnect);
    BOOST_CHECK(!banman->IsDiscouraged(other_addr)); // Different address, not discouraged

    nodes[1] = new CNode{id++,
                         /*sock=*/nullptr,
                         addr[1],
                         /*nKeyedNetGroupIn=*/1,
                         /*nLocalHostNonceIn=*/1,
                         CAddress(),
                         /*addrNameIn=*/"",
                         ConnectionType::INBOUND,
                         /*inbound_onion=*/false};
    nodes[1]->SetCommonVersion(PROTOCOL_VERSION);
    peerLogic->InitializeNode(*nodes[1], NODE_NETWORK);
    nodes[1]->fSuccessfullyConnected = true;
    connman->AddTestNode(*nodes[1]);
    peerLogic->UnitTestMisbehaving(nodes[1]->GetId(), DISCOURAGEMENT_THRESHOLD - 1);
    {
        LOCK(nodes[1]->cs_sendProcessing);
        BOOST_CHECK(peerLogic->SendMessages(nodes[1]));
    }
    // [0] is still discouraged/disconnected.
    BOOST_CHECK(banman->IsDiscouraged(addr[0]));
    BOOST_CHECK(nodes[0]->fDisconnect);
    // [1] is not discouraged/disconnected yet.
    BOOST_CHECK(!banman->IsDiscouraged(addr[1]));
    BOOST_CHECK(!nodes[1]->fDisconnect);
    peerLogic->UnitTestMisbehaving(nodes[1]->GetId(), 1); // [1] reaches discouragement threshold
    {
        LOCK(nodes[1]->cs_sendProcessing);
        BOOST_CHECK(peerLogic->SendMessages(nodes[1]));
    }
    // Expect both [0] and [1] to be discouraged/disconnected now.
    BOOST_CHECK(banman->IsDiscouraged(addr[0]));
    BOOST_CHECK(nodes[0]->fDisconnect);
    BOOST_CHECK(banman->IsDiscouraged(addr[1]));
    BOOST_CHECK(nodes[1]->fDisconnect);

    // Make sure non-IP peers are discouraged and disconnected properly.

    nodes[2] = new CNode{id++,
                         /*sock=*/nullptr,
                         addr[2],
                         /*nKeyedNetGroupIn=*/1,
                         /*nLocalHostNonceIn=*/1,
                         CAddress(),
                         /*addrNameIn=*/"",
                         ConnectionType::OUTBOUND_FULL_RELAY,
                         /*inbound_onion=*/false};
    nodes[2]->SetCommonVersion(PROTOCOL_VERSION);
    peerLogic->InitializeNode(*nodes[2], NODE_NETWORK);
    nodes[2]->fSuccessfullyConnected = true;
    connman->AddTestNode(*nodes[2]);
    peerLogic->UnitTestMisbehaving(nodes[2]->GetId(), DISCOURAGEMENT_THRESHOLD);
    {
        LOCK(nodes[2]->cs_sendProcessing);
        BOOST_CHECK(peerLogic->SendMessages(nodes[2]));
    }
    BOOST_CHECK(banman->IsDiscouraged(addr[0]));
    BOOST_CHECK(banman->IsDiscouraged(addr[1]));
    BOOST_CHECK(banman->IsDiscouraged(addr[2]));
    BOOST_CHECK(nodes[0]->fDisconnect);
    BOOST_CHECK(nodes[1]->fDisconnect);
    BOOST_CHECK(nodes[2]->fDisconnect);

    for (CNode* node : nodes) {
        peerLogic->FinalizeNode(*node);
    }
    connman->ClearTestNodes();
}

BOOST_AUTO_TEST_CASE(DoS_bantime)
{
    auto banman = std::make_unique<BanMan>(m_args.GetDataDirBase() / "banlist", nullptr, DEFAULT_MISBEHAVING_BANTIME);
    auto connman = std::make_unique<CConnman>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman);
    auto peerLogic = PeerManager::make(*connman, *m_node.addrman, banman.get(),
                                       *m_node.chainman, *m_node.mempool, false);

    banman->ClearBanned();
    int64_t nStartTime = GetTime();
    SetMockTime(nStartTime); // Overrides future calls to GetTime()

    CAddress addr(ip(0xa0b0c001), NODE_NONE);
    NodeId id{0};
    CNode dummyNode{id++,
                    /*sock=*/nullptr,
                    addr,
                    /*nKeyedNetGroupIn=*/4,
                    /*nLocalHostNonceIn=*/4,
                    CAddress(),
                    /*addrNameIn=*/"",
                    ConnectionType::INBOUND,
                    /*inbound_onion=*/false};
    dummyNode.SetCommonVersion(PROTOCOL_VERSION);
    peerLogic->InitializeNode(dummyNode, NODE_NETWORK);
    dummyNode.fSuccessfullyConnected = true;

    peerLogic->UnitTestMisbehaving(dummyNode.GetId(), DISCOURAGEMENT_THRESHOLD);
    {
        LOCK(dummyNode.cs_sendProcessing);
        BOOST_CHECK(peerLogic->SendMessages(&dummyNode));
    }
    BOOST_CHECK(banman->IsDiscouraged(addr));

    peerLogic->FinalizeNode(dummyNode);
}

// A getcfilters request can ask for 1,000 filters. They are only queued while the peer's send buffer has room: the
// rest follow in block order as the peer reads what it was sent, and no later message from the peer is processed
// before the request has been answered in full.
BOOST_FIXTURE_TEST_CASE(getcfilters_waits_for_send_buffer, TestChain100Setup)
{
    BOOST_REQUIRE(InitBlockFilterIndex([&] { return interfaces::MakeChain(m_node); }, BlockFilterType::BASIC, 1 << 20, /*f_memory=*/true));
    BlockFilterIndex* filter_index = GetBlockFilterIndex(BlockFilterType::BASIC);
    BOOST_REQUIRE(filter_index != nullptr);
    BOOST_REQUIRE(filter_index->Start());
    const auto sync_deadline{SteadyClock::now() + 60s};
    while (!filter_index->BlockUntilSyncedToCurrentChain()) {
        BOOST_REQUIRE(SteadyClock::now() < sync_deadline);
        UninterruptibleSleep(100ms);
    }

    // The connection manager of the test setup has a send buffer limit of
    // zero, and nothing leaves through the socket of a mocked peer: its send
    // buffer is full as soon as it holds a message, until the test empties it.
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    CAddress addr(ip(0xa0b0c001), NODE_NONE);
    NodeId id{0};
    CNode node{id++,
               /*sock=*/nullptr,
               addr,
               /*nKeyedNetGroupIn=*/0,
               /*nLocalHostNonceIn=*/0,
               CAddress(),
               /*addrNameIn=*/"",
               ConnectionType::INBOUND,
               /*inbound_onion=*/false};
    connman.Handshake(
        /*node=*/node,
        /*successfully_connected=*/true,
        /*remote_services=*/ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        /*local_services=*/ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_COMPACT_FILTERS),
        /*version=*/PROTOCOL_VERSION,
        /*relay_txs=*/true);
    BOOST_REQUIRE(node.fSuccessfullyConnected);

    const CBlockIndex* stop_index = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const int start_height = 1;
    BOOST_REQUIRE_GT(stop_index->nHeight, start_height + 50);

    // What the peer would read: the types of the messages in its send buffer
    // and the block hashes of the filters among them. Empties the buffer.
    const auto read_sent = [&node](std::vector<uint256>& filter_blocks) {
        std::vector<std::string> msg_types;
        LOCK(node.cs_vSend);
        for (auto it = node.vSendMsg.begin(); it != node.vSendMsg.end(); ++it) {
            CMessageHeader header;
            CDataStream(*it, SER_NETWORK, PROTOCOL_VERSION) >> header;
            msg_types.push_back(header.GetCommand());
            if (header.nMessageSize == 0) continue;
            ++it;
            BOOST_REQUIRE(it != node.vSendMsg.end());
            if (msg_types.back() == NetMsgType::CFILTER) {
                uint8_t filter_type;
                uint256 block_hash;
                CDataStream(*it, SER_NETWORK, PROTOCOL_VERSION) >> filter_type >> block_hash;
                filter_blocks.push_back(block_hash);
            }
        }
        node.vSendMsg.clear();
        node.nSendSize = 0;
        node.nSendOffset = 0;
        node.fPauseSend = false;
        return msg_types;
    };

    // Have the peer read what the handshake left for it.
    {
        std::vector<uint256> filter_blocks;
        read_sent(filter_blocks);
        BOOST_REQUIRE(filter_blocks.empty());
    }

    const CNetMsgMaker msg_maker{PROTOCOL_VERSION};
    CSerializedNetMsg request{msg_maker.Make(NetMsgType::GETCFILTERS,
        static_cast<uint8_t>(BlockFilterType::BASIC), static_cast<uint32_t>(start_height), stop_index->GetBlockHash())};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(node, request));
    // A message that follows the request is not looked at before the request
    // has been answered in full.
    CSerializedNetMsg ping{msg_maker.Make(NetMsgType::PING, uint64_t{7})};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(node, ping));

    for (int height = start_height; height <= stop_index->nHeight; ++height) {
        connman.ProcessMessagesOnce(node);
        BOOST_CHECK(node.fPauseSend);

        std::vector<uint256> filter_blocks;
        const std::vector<std::string> msg_types = read_sent(filter_blocks);
        BOOST_REQUIRE_EQUAL(msg_types.size(), 1U);
        BOOST_REQUIRE_EQUAL(filter_blocks.size(), 1U);
        BOOST_CHECK(filter_blocks[0] == stop_index->GetAncestor(height)->GetBlockHash());
    }

    // With all filters sent, the peer's next message is processed.
    connman.ProcessMessagesOnce(node);
    std::vector<uint256> filter_blocks;
    const std::vector<std::string> msg_types = read_sent(filter_blocks);
    BOOST_REQUIRE_EQUAL(msg_types.size(), 1U);
    BOOST_CHECK_EQUAL(msg_types[0], NetMsgType::PONG);
    BOOST_CHECK(filter_blocks.empty());
    BOOST_CHECK(WITH_LOCK(node.cs_vProcessMsg, return node.vProcessMsg.empty()));

    peerman.FinalizeNode(node);

    filter_index->Interrupt();
    filter_index->Stop();
    DestroyAllBlockFilterIndexes();
}

BOOST_AUTO_TEST_SUITE_END()
