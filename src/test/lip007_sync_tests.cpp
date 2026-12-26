// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/lip007_sync.h>
#include <test/util/lip007.h>

#include <set>

namespace {
using namespace lip007_test;

constexpr uint64_t NOW{10'000};

Bytes Frame(uint8_t kind, Span<const unsigned char> payload)
{
    Bytes packet;
    CVectorWriter out{SER_NETWORK, 0, packet, 0, kind, static_cast<uint32_t>(payload.size())};
    out.write(MakeByteSpan(payload));
    return packet;
}

Bytes Headers(const uint256& anchor, const Header& header)
{
    Bytes bytes;
    CVectorWriter{SER_NETWORK, 0, bytes, 0, anchor, uint16_t{1}, header};
    return Frame(3, bytes);
}

struct SyncFixture : ForkFixture {
    const LitecoinSnapshot tip = At(CREDIT);
    Chain remote = Instance();
    Mining local_mining;
    Mining remote_mining;
    Peer local{network, registration};
    Peer peer{network, registration};

    SyncFixture()
    {
        BOOST_REQUIRE(chain.Refresh(tip) == ViewStatus::VALID);
        BOOST_REQUIRE(remote.Refresh(tip) == ViewStatus::VALID);
    }

    void Open()
    {
        BOOST_REQUIRE(local.Receive(peer.Hello(), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(peer.Receive(local.Hello(), remote, remote_mining, tip, NOW));
        BOOST_REQUIRE(local.Ready() && peer.Ready());
    }

    void Pump()
    {
        for (int exchanges = 0; exchanges < 500; ++exchanges) {
            BOOST_REQUIRE(peer.Poll(remote, remote_mining, tip, NOW));
            BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
            const auto left = local.TakeOutput();
            const auto right = peer.TakeOutput();
            if (left.empty() && right.empty()) return;
            BOOST_REQUIRE(peer.Receive(left, remote, remote_mining, tip, NOW));
            BOOST_REQUIRE(local.Receive(right, chain, local_mining, tip, NOW));
        }
        BOOST_FAIL("Peer exchange did not converge");
    }

    void RequestAux()
    {
        BOOST_REQUIRE(local.Receive(peer.Hello(), chain, local_mining, tip, NOW));
        BOOST_CHECK(local.TakeOutput() == Frame(1, chain.Genesis()));
        BOOST_REQUIRE(local.Receive(Frame(1, auxiliary.header.GetID()), chain, local_mining, tip, NOW));
        Bytes locator;
        CVectorWriter{SER_NETWORK, 0, locator, 0, auxiliary.header.GetID(), uint8_t{1}, chain.Genesis()};
        BOOST_CHECK(local.TakeOutput() == Frame(2, locator));
    }
};

BOOST_FIXTURE_TEST_SUITE(lip007_sync_tests, SyncFixture)

BOOST_AUTO_TEST_CASE(hello_fragmented_frames_and_eof)
{
    const auto hello = local.Hello();
    BOOST_REQUIRE_EQUAL(hello.size(), 134U);
    BOOST_CHECK_EQUAL(HexStr(Span<const unsigned char>{hello}.first(6)), "4c4950370100");
    for (size_t pos : {0, 4, 6, 38, 70, 102, 133}) {
        auto bad = hello;
        bad[pos] ^= 1;
        Peer rejected{network, registration};
        BOOST_CHECK(!rejected.Receive(bad, chain, local_mining, tip, NOW));
        BOOST_CHECK(!rejected.Ready() && rejected.TakeOutput().empty());
    }
    for (const auto& byte : hello) {
        BOOST_CHECK(!local.Complete());
        BOOST_REQUIRE(local.Receive({&byte, 1}, chain, local_mining, tip, NOW));
    }
    BOOST_CHECK(local.Complete());
    BOOST_CHECK(local.TakeOutput() == Frame(1, chain.Genesis()));
    auto frames = Frame(1, chain.Genesis());
    const uint256 id{13};
    const auto get = Frame(4, id);
    frames.insert(frames.end(), get.begin(), get.end());
    BOOST_REQUIRE(local.Receive(Span<const unsigned char>{frames}.first(40), chain, local_mining, tip, NOW));
    BOOST_CHECK(!local.Complete() && local.TakeOutput().empty());
    BOOST_REQUIRE(local.Receive(Span<const unsigned char>{frames}.subspan(40), chain, local_mining, tip, NOW));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, id};
    BOOST_CHECK(local.Complete() && local.TakeOutput() == Frame(9, missing));
    BOOST_REQUIRE(peer.Receive(Span<const unsigned char>{hello}.first(133), remote, remote_mining, tip, NOW));
    BOOST_CHECK(!peer.Complete());
    BOOST_CHECK(!peer.Poll(remote, remote_mining, tip, NOW + 61));
}

BOOST_AUTO_TEST_CASE(prefix_and_response_validation)
{
    for (const auto& invalid : {
            Bytes{0, 32, 0, 0, 0}, Bytes{10, 32, 0, 0, 0}, Bytes{1, 31, 0, 0, 0},
            Bytes{5, 1, 9, 61, 0}, Bytes{8, 0, 0, 0, 0}, Bytes{8, 161, 134, 1, 0},
            Frame(5, aux), Frame(8, request), Headers(chain.Genesis(), auxiliary.header)}) {
        Peer rejected{network, registration};
        BOOST_REQUIRE(rejected.Receive(peer.Hello(), chain, local_mining, tip, NOW));
        BOOST_CHECK(!rejected.Receive(invalid, chain, local_mining, tip, NOW));
    }
    Bytes duplicate;
    CVectorWriter{SER_NETWORK, 0, duplicate, 0, auxiliary.header.GetID(), uint8_t{2}, chain.Genesis(), chain.Genesis()};
    BOOST_REQUIRE(peer.Receive(local.Hello(), remote, remote_mining, tip, NOW));
    BOOST_CHECK(!peer.Receive(Frame(2, duplicate), remote, remote_mining, tip, NOW));
    RequestAux();
    auto changed = auxiliary.header;
    changed.target = uint256{2};
    BOOST_CHECK(!local.Receive(Headers(chain.Genesis(), changed), chain, local_mining, tip, NOW));
    BOOST_CHECK(chain.Accepted().empty());
}

BOOST_AUTO_TEST_CASE(one_outstanding_request_timeout_and_missing)
{
    RequestAux();
    const uint256 txid{12};
    BOOST_REQUIRE(local.Receive(Frame(6, txid), chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput().empty()); // Still waiting on headers.
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{2}, auxiliary.header.GetID()};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));
    const auto retry = local.TakeUnavailable(false);
    BOOST_REQUIRE(retry && retry->target == auxiliary.header.GetID() && !retry->child);
    BOOST_CHECK(!local.TakeUnavailable(false));
    BOOST_CHECK(!local.Resume(*retry)); // The transaction request is outstanding.
    BOOST_CHECK(local.TakeOutput() == Frame(7, txid));
    BOOST_CHECK(!local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));

    local = Peer{network, registration};
    RequestAux();
    BOOST_CHECK(!local.Poll(chain, local_mining, tip, NOW + 61));
}

BOOST_AUTO_TEST_CASE(headers_do_not_credit_work_and_bad_proofs_are_retriable)
{
    // The alternate source only announced genesis and need not send a new TIP.
    Peer alternate{network, registration};
    BOOST_REQUIRE(alternate.Receive(peer.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(alternate.Receive(Frame(1, chain.Genesis()), chain, local_mining, tip, NOW));
    BOOST_CHECK(alternate.TakeOutput() == Frame(1, chain.Genesis()));
    RequestAux();
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), auxiliary.header), chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(4, auxiliary.header.GetID()));
    BOOST_CHECK(chain.Selected()->tip.chainwork == 0 && chain.Accepted().empty());
    auto broken = auxiliary;
    broken.proof->parent[4] ^= 1;
    BOOST_CHECK(!local.Receive(Frame(5, EncodeBlock(broken)), chain, local_mining, tip, NOW));
    BOOST_CHECK(!chain.Lookup(auxiliary.header.GetID()));

    const auto retry = local.TakeUnavailable(true);
    BOOST_REQUIRE(retry && retry->target == auxiliary.header.GetID() && retry->child == retry->target);
    BOOST_REQUIRE(alternate.Resume(*retry));
    BOOST_REQUIRE(alternate.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(alternate.TakeOutput() == Frame(4, auxiliary.header.GetID()));
    BOOST_CHECK(alternate.RemoteTip() == chain.Genesis());
    BOOST_REQUIRE(alternate.Receive(Frame(5, aux), chain, local_mining, tip, NOW));
    BOOST_CHECK(alternate.TakeOutput() == Frame(1, auxiliary.header.GetID()));
    BOOST_REQUIRE(chain.Selected());
    BOOST_CHECK(chain.Selected()->tip.id == auxiliary.header.GetID());
    BOOST_CHECK(chain.Selected()->bytes == aux);
    BOOST_CHECK(chain.Selected()->tip.chainwork == 2);
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.immature.size(), 1U);
}

BOOST_AUTO_TEST_CASE(reconnect_resumes_without_announcing_intermediate_tips)
{
    RequestAux();
    const auto target = local.RemoteTip();
    BOOST_REQUIRE(target);
    local = Peer{network, registration, target};
    local.SetPublishing(false);
    const auto hello = peer.Hello();
    BOOST_REQUIRE(local.Receive(Span<const unsigned char>{hello}.first(133), chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput().empty());
    BOOST_REQUIRE(local.Receive(Span<const unsigned char>{hello}.subspan(133), chain, local_mining, tip, NOW));
    Bytes locator;
    CVectorWriter{SER_NETWORK, 0, locator, 0, *target, uint8_t{1}, chain.Genesis()};
    BOOST_CHECK(local.TakeOutput() == Frame(2, locator));
    BOOST_CHECK(!local.RemoteTip());

    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), auxiliary.header), chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(4, *target));
    BOOST_REQUIRE(local.Receive(Frame(5, aux), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(chain.Lookup(*target));
    BOOST_CHECK(local.Complete() && local.TakeOutput().empty());
    local.SetPublishing(true);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(1, *target));
}

BOOST_AUTO_TEST_CASE(retry_deferred_download_after_eviction_or_failed_replay)
{
    const auto early = At(CREDIT - 1);
    const auto id = auxiliary.header.GetID();
    RequestAux();
    BOOST_REQUIRE(local.RemoteTip() == id);
    local.SetPublishing(false);
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), auxiliary.header), chain, local_mining, early, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(4, id));
    BOOST_REQUIRE(local.Receive(Frame(5, aux), chain, local_mining, early, NOW));
    BOOST_REQUIRE(chain.HasDeferred(id));
    BOOST_CHECK(local.TakeOutput().empty());

    // Other submissions fill the bounded queue before the reference arrives.
    auto alternate = auxiliary;
    for (uint64_t nonce = 1; nonce <= 128; ++nonce) {
        alternate.header.nonce = nonce;
        BOOST_REQUIRE(chain.Submit(EncodeBlock(alternate), early, NOW) == SubmitStatus::DEFERRED);
    }
    BOOST_CHECK_EQUAL(chain.DeferredCount(), 128U);
    BOOST_REQUIRE(!chain.HasDeferred(id));
    BOOST_REQUIRE(local.Poll(chain, local_mining, early, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(4, id));

    // The same header can carry a different proof. Rejection during replay
    // must not permanently prevent fetching the original valid submission.
    auto broken = auxiliary;
    broken.proof->parent[4] ^= 1;
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(broken)), chain, local_mining, early, NOW));
    BOOST_CHECK(local.TakeOutput().empty());
    BOOST_REQUIRE(chain.HasDeferred(id));
    BOOST_CHECK_EQUAL(chain.RetryDeferred(tip, NOW), 0U);
    BOOST_REQUIRE(!chain.HasDeferred(id));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(4, id));
    BOOST_REQUIRE(local.Receive(Frame(5, aux), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(chain.Lookup(id));
    BOOST_CHECK(local.RemoteTip() == id);
    BOOST_CHECK(local.TakeOutput().empty());
    local.SetPublishing(true);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(1, id));
}

BOOST_AUTO_TEST_CASE(switch_tip_during_deferred_download)
{
    const auto early = At(CREDIT - 1);
    const auto id = auxiliary.header.GetID();
    RequestAux();
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), auxiliary.header), chain, local_mining, early, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, id));
    BOOST_REQUIRE(local.Receive(Frame(5, aux), chain, local_mining, early, NOW));
    BOOST_REQUIRE(local.DeferredTarget() == id);

    // Repeating the same TIP retains ownership. Only a different TIP
    // releases the continuation, without discarding the queued proof.
    BOOST_REQUIRE(local.Receive(Frame(1, id), chain, local_mining, early, NOW));
    BOOST_CHECK(!local.TakeUnavailable(false));
    BOOST_REQUIRE(local.Receive(Frame(1, chain.Genesis()), chain, local_mining, early, NOW));
    BOOST_CHECK(local.RemoteTip() == chain.Genesis() && !local.Target());
    BOOST_CHECK(local.TakeOutput().empty() && chain.HasDeferred(id));
    const auto retry = local.TakeUnavailable(false);
    BOOST_REQUIRE(retry && retry->withdrawn && retry->target == id && retry->child == id);
    BOOST_CHECK(!local.TakeUnavailable(false));
}

BOOST_AUTO_TEST_CASE(disconnect_during_deferred_download)
{
    const auto first = Mine(*remote.Selected(), tip, NOW + MAX_FUTURE_SECONDS + 1);
    const auto child = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW + 1) == SubmitStatus::ACCEPTED);
    const auto second = Mine(*remote.Selected(), tip, first.header.time + 1);
    const auto target = second.header.GetID();
    local.SetPublishing(false);
    peer.SetPublishing(false);
    BOOST_REQUIRE(local.Receive(peer.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(peer.Receive(local.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(peer.Receive(Frame(1, chain.Genesis()), chain, local_mining, tip, NOW));

    BOOST_REQUIRE(local.Receive(Frame(1, target), chain, local_mining, tip, NOW));
    BOOST_CHECK(!local.TakeOutput().empty());
    Bytes headers;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, second.header};
    BOOST_REQUIRE(local.Receive(Frame(3, headers), chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(4, child));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(first)), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(chain.HasDeferred(child));
    BOOST_CHECK(local.TakeOutput().empty() && local.Complete());
    BOOST_CHECK(!local.TakeUnavailable(false));

    const auto retry = local.TakeUnavailable(true);
    BOOST_REQUIRE(retry && !retry->withdrawn && retry->target == target && retry->child == child);
    // A replacement advertises this exact target before the clock moves.
    // Preserve the announcement without starting a second header download.
    BOOST_REQUIRE(local.DeferredTarget() == target);
    const std::set<uint256> handoffs{target};
    BOOST_REQUIRE(peer.Receive(Frame(1, target), chain, local_mining, tip, NOW, handoffs));
    BOOST_CHECK(peer.RemoteTip() == target && !peer.Target());
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW, handoffs));
    BOOST_CHECK(peer.TakeOutput().empty());
    BOOST_REQUIRE_EQUAL(chain.RetryDeferred(tip, NOW + 1), 1U);
    BOOST_REQUIRE(peer.Resume(*retry));
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW + 1, handoffs));
    Bytes locator;
    CVectorWriter{SER_NETWORK, 0, locator, 0, target, uint8_t{2}, child, chain.Genesis()};
    BOOST_CHECK(peer.TakeOutput() == Frame(2, locator));
    BOOST_REQUIRE(peer.Receive(Headers(child, second.header), chain, local_mining, tip, NOW + 1));
    BOOST_CHECK(peer.TakeOutput() == Frame(4, target));
    BOOST_REQUIRE(peer.Receive(Frame(5, EncodeBlock(second)), chain, local_mining, tip, NOW + 2));
    BOOST_REQUIRE(chain.Selected() && chain.Selected()->tip.id == target);
    BOOST_CHECK_EQUAL(chain.Accepted().size(), 2U);
}

BOOST_AUTO_TEST_CASE(retry_rejected_deferred_proof_on_another_stream)
{
    const auto early = At(CREDIT - 1);
    const auto id = auxiliary.header.GetID();
    RequestAux();
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), auxiliary.header), chain, local_mining, early, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(4, id));
    auto broken = auxiliary;
    broken.proof->parent[4] ^= 1;
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(broken)), chain, local_mining, early, NOW));
    local.YieldDroppedProof(chain);
    BOOST_CHECK(!local.TakeUnavailable(false)); // Still waiting for the reference.
    BOOST_REQUIRE(chain.HasDeferred(id));
    BOOST_REQUIRE_EQUAL(chain.RetryDeferred(tip, NOW), 0U);
    local.YieldDroppedProof(chain);
    const auto retry = local.TakeUnavailable(false);
    BOOST_REQUIRE(retry && retry->child == id && retry->target == id);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput().empty());
    BOOST_REQUIRE(peer.Receive(local.Hello(), chain, local_mining, tip, NOW));
    BOOST_CHECK(peer.TakeOutput() == Frame(1, chain.Genesis()));
    BOOST_REQUIRE(peer.Resume(*retry));
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(peer.TakeOutput() == Frame(4, id));
    BOOST_REQUIRE(peer.Receive(Frame(5, aux), chain, local_mining, tip, NOW));
    BOOST_CHECK(chain.Lookup(id));
}

BOOST_AUTO_TEST_CASE(sync_withholds_publication_and_transaction_admission)
{
    const auto tx = remote_mining.SubmitTransaction(remote, tip, request);
    BOOST_REQUIRE(tx.status == QueueStatus::QUEUED && tx.txid);
    local.SetPublishing(false);
    peer.SetPublishing(false, /*greet=*/true);
    Open();
    BOOST_CHECK(local.TakeOutput().empty());
    BOOST_CHECK(peer.TakeOutput() == Frame(1, remote.Genesis()));
    BOOST_REQUIRE(peer.Receive(Frame(7, *tx.txid), remote, remote_mining, tip, NOW));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{7}, *tx.txid};
    BOOST_CHECK(peer.TakeOutput() == Frame(9, missing));
    BOOST_REQUIRE(remote.Submit(aux, tip, NOW) == SubmitStatus::ACCEPTED);
    BOOST_REQUIRE(peer.Poll(remote, remote_mining, tip, NOW));
    BOOST_CHECK(peer.TakeOutput().empty()); // No intermediate announcement.

    BOOST_REQUIRE(local.Receive(Frame(6, *tx.txid), chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput().empty());
    local.SetPublishing(true);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    auto expected = Frame(1, chain.Genesis());
    const auto get = Frame(7, *tx.txid);
    expected.insert(expected.end(), get.begin(), get.end());
    BOOST_CHECK(local.TakeOutput() == expected);
    // A response to an earlier request can arrive after sync restarted.
    local.SetPublishing(false);
    BOOST_REQUIRE(local.Receive(Frame(8, request), chain, local_mining, tip, NOW));
    BOOST_CHECK(!local_mining.FindTx(*tx.txid));
    BOOST_CHECK(local.TakeOutput().empty());
}

BOOST_AUTO_TEST_CASE(missing_transaction_retries_without_another_inventory)
{
    Open();
    Pump();
    const auto tx = remote_mining.SubmitTransaction(remote, tip, request);
    BOOST_REQUIRE(tx.status == QueueStatus::QUEUED && tx.txid);
    BOOST_REQUIRE(local.Receive(Frame(6, *tx.txid), chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(7, *tx.txid));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{7}, *tx.txid};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));
    const auto retry = local.TakeMissingTransaction(false);
    BOOST_REQUIRE(retry == tx.txid);
    BOOST_CHECK(!local.TakeMissingTransaction(false));
    BOOST_CHECK(!local.TakeUnavailable(false));
    BOOST_CHECK(!local.RetryTransaction(*retry));
    Peer alternate{network, registration};
    BOOST_CHECK(!alternate.RetryTransaction(*retry));
    BOOST_REQUIRE(alternate.Receive(peer.Hello(), chain, local_mining, tip, NOW));
    BOOST_CHECK(alternate.TakeOutput() == Frame(1, chain.Genesis()));
    BOOST_REQUIRE(alternate.RetryTransaction(*retry));
    BOOST_CHECK(!alternate.RetryTransaction(*retry));
    BOOST_REQUIRE(alternate.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(alternate.TakeOutput() == Frame(7, *tx.txid));
    BOOST_REQUIRE(alternate.Receive(Frame(8, request), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local_mining.FindTx(*tx.txid));
    BOOST_CHECK(local_mining.FindTx(*tx.txid)->bytes == request);
    BOOST_CHECK(alternate.TakeOutput().empty());
}

BOOST_AUTO_TEST_CASE(transaction_inventory_and_no_echo)
{
    Open();
    Pump();
    const auto tx = local_mining.SubmitTransaction(chain, tip, request);
    BOOST_REQUIRE(tx.status == QueueStatus::QUEUED && tx.txid);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    const auto inv = local.TakeOutput();
    BOOST_CHECK(inv == Frame(6, *tx.txid));
    BOOST_REQUIRE(peer.Receive(inv, remote, remote_mining, tip, NOW));
    BOOST_CHECK(!remote_mining.FindTx(*tx.txid));
    Pump();
    BOOST_REQUIRE(remote_mining.FindTx(*tx.txid));
    BOOST_CHECK(remote_mining.FindTx(*tx.txid)->bytes == request);
    BOOST_CHECK(peer.TakeOutput().empty() && local.TakeOutput().empty());
    BOOST_REQUIRE(remote.Submit(aux, tip, NOW) == SubmitStatus::ACCEPTED);
    remote_mining.Refresh(remote, tip);
    Pump();
    BOOST_CHECK(!local_mining.FindTx(*tx.txid) && !remote_mining.FindTx(*tx.txid));
    BOOST_CHECK(chain.Selected()->tip.id == remote.Selected()->tip.id);
}

BOOST_AUTO_TEST_CASE(pagination_across_retargets_and_competing_work)
{
    BOOST_REQUIRE(chain.Submit(aux, tip, NOW) == SubmitStatus::ACCEPTED);
    for (uint32_t height = 1; height <= 129; ++height) {
        const auto child = Mine(*remote.Selected(), tip, height * 60);
        BOOST_REQUIRE(remote.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::ACCEPTED);
    }
    Open();
    Pump();
    BOOST_REQUIRE(chain.Selected() && remote.Selected());
    BOOST_CHECK_EQUAL(chain.Selected()->tip.height, 129U);
    BOOST_CHECK(chain.Selected()->tip.id == remote.Selected()->tip.id);
    BOOST_CHECK(chain.Selected()->tip.chainwork == remote.Selected()->tip.chainwork);
    BOOST_CHECK(chain.Selected()->tip.chainwork == 258);
    BOOST_CHECK(chain.Selected()->accounts.immature.empty());
    BOOST_CHECK(chain.Lookup(auxiliary.header.GetID()));
}

BOOST_AUTO_TEST_CASE(recovery_download_without_a_selected_tip)
{
    const auto observed = At(PAYMENT);
    BOOST_REQUIRE(chain.Refresh(observed) == ViewStatus::UNAVAILABLE);
    BOOST_CHECK(!chain.Selected());
    BOOST_REQUIRE(remote.Submit(aux, observed, NOW) == SubmitStatus::ACCEPTED);
    BOOST_REQUIRE(local.Receive(peer.Hello(), chain, local_mining, observed, NOW));
    BOOST_CHECK(local.TakeOutput().empty()); // No eligible TIP to announce.
    BOOST_REQUIRE(peer.Receive(local.Hello(), remote, remote_mining, observed, NOW));
    for (int i = 0; i < 3; ++i) {
        BOOST_REQUIRE(local.Receive(peer.TakeOutput(), chain, local_mining, observed, NOW));
        BOOST_REQUIRE(peer.Receive(local.TakeOutput(), remote, remote_mining, observed, NOW));
    }
    BOOST_REQUIRE(chain.Selected() && chain.Selected()->tip.id == auxiliary.header.GetID());
    BOOST_CHECK_EQUAL(chain.Selected()->accounts.escrow, INITIAL);
    BOOST_CHECK_EQUAL(chain.Projected()->escrow, INITIAL - DEBIT);
}

BOOST_AUTO_TEST_CASE(no_pipelined_requests)
{
    BOOST_REQUIRE(local.Receive(peer.Hello(), chain, local_mining, tip, NOW));
    const auto first = Frame(4, chain.Genesis());
    auto both = first;
    both.insert(both.end(), first.begin(), first.end());
    BOOST_CHECK(!local.Receive(both, chain, local_mining, tip, NOW));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace
