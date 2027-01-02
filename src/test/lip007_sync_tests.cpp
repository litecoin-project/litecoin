// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/lip007_sync.h>
#include <node/lip007_transport.h>
#include <test/util/lip007.h>
#include <util/system.h>

#include <set>
#include <stdexcept>
#include <string>
#include <vector>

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

Endpoints ParsePeerOptions(const std::vector<std::string>& options)
{
    ArgsManager args;
    args.AddArg("-lip007bind", "", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    args.AddArg("-lip007connect", "", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    std::vector<const char*> argv{"litecoind"};
    for (const auto& option : options) argv.push_back(option.c_str());
    std::string error;
    BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
    return ParseEndpoints(args);
}

BOOST_AUTO_TEST_SUITE(lip007_transport_tests)

BOOST_AUTO_TEST_CASE(distinct_peer_addresses)
{
    BOOST_CHECK(ParsePeerOptions({}).Empty());
    const auto endpoints = ParsePeerOptions({"-lip007bind=10.1.2.3:19007", "-lip007connect=10.1.2.4:19007",
                                             "-lip007connect=10.1.2.5:19007", "-lip007connect=[fd12::6]:19007",
                                             "-lip007connect=127.0.0.1:1", "-lip007connect=[::1]:65535"});
    BOOST_REQUIRE(endpoints.bind);
    BOOST_CHECK_EQUAL(endpoints.bind->ToString(), "10.1.2.3:19007");
    std::set<std::string> addresses;
    for (const auto& peer : endpoints.connect) addresses.insert(peer.ToString());
    const std::set<std::string> expected{"10.1.2.4:19007", "10.1.2.5:19007", "[fd12::6]:19007", "127.0.0.1:1", "[::1]:65535"};
    BOOST_CHECK(addresses == expected);

    std::vector<std::string> peers;
    for (int i = 1; i <= 8; ++i) peers.push_back("-lip007connect=10.1.2." + std::to_string(i) + ":19007");
    BOOST_CHECK_EQUAL(ParsePeerOptions(peers).connect.size(), 8U);
    peers.push_back("-lip007connect=10.1.2.9:19007");
    BOOST_CHECK_THROW(ParsePeerOptions(peers), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(invalid_peer_addresses)
{
    // Compare the parsed address and port even when the IPv6 spellings differ.
    for (const std::string option : {"-lip007bind=", "-lip007connect="}) {
        BOOST_CHECK_THROW(ParsePeerOptions({option + "[fd12:0:0:0:0:0:0:1]:19007", "-lip007connect=[fd12::1]:19007"}),
                          std::invalid_argument);
        for (const auto* address : {"localhost:1", "0.0.0.0:1", "[::]:1", "224.0.0.1:1", "[ff02::1]:1",
                                    "[fe80::1]:1", "[::ffff:10.1.2.3]:1", "fd12::1:1", "[fd12::1]1", "10.1.2.3:",
                                    "10.1.2.3:0", "10.1.2.3:65536", "10.1.2.3:+1", "[::1]:-1", "[::1]:1x",
                                    "255.255.255.255:1", "[127.0.0.1]:1", "[fe80::1%2]:1"}) {
            BOOST_TEST_CONTEXT(option << address) {
                BOOST_CHECK_THROW(ParsePeerOptions({option + address}), std::invalid_argument);
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()

struct SyncFixture : ForkFixture {
    const LitecoinSnapshot tip = At(CREDIT);
    Chain remote = Instance();
    Mining local_mining;
    Mining remote_mining;
    const ProfileSpec regtest = ProfileSpec::Regtest(network);
    Peer local{regtest, registration};
    Peer peer{regtest, registration};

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

    void EvictDeferredAux()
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
    }
};

BOOST_FIXTURE_TEST_SUITE(lip007_sync_tests, SyncFixture)

BOOST_AUTO_TEST_CASE(hello_uses_selected_profile)
{
    auto params = regtest.params;
    params.aux = false;
    params.genesis_time = NOW - 1;
    const auto spec = ProfileSpec::Production(network, params);
    BOOST_REQUIRE(spec);
    auto activation = ActivationState();
    auto& proposal = activation.registrations.at(registration).proposal;
    proposal.genesis = spec->genesis;
    proposal.rules = spec->rules;
    proposal.aux = params.aux;
    auto trial = Chain::Create(*spec, registration, activation);
    BOOST_REQUIRE(trial && trial->Refresh(tip) == ViewStatus::VALID);

    Peer first{*spec, registration};
    Peer second{*spec, registration};
    const auto hello = first.Hello();
    BOOST_CHECK_EQUAL(HexStr(hello), "4c4950370100" + HexStr(network) + HexStr(registration) +
                                    HexStr(spec->genesis) + HexStr(spec->rules));
    BOOST_REQUIRE(first.Receive(second.Hello(), *trial, local_mining, tip, NOW));
    BOOST_REQUIRE(second.Receive(hello, *trial, remote_mining, tip, NOW));
    BOOST_CHECK(first.TakeOutput() == Frame(1, spec->genesis));
    BOOST_CHECK(second.TakeOutput() == Frame(1, spec->genesis));

    // Keep the network and registration fixed so only the profile differs.
    Peer other{*spec, registration};
    BOOST_CHECK(!other.Receive(local.Hello(), *trial, local_mining, tip, NOW));
    BOOST_CHECK(!local.Receive(hello, chain, local_mining, tip, NOW));
    BOOST_CHECK(!first.Poll(chain, local_mining, tip, NOW));
}

BOOST_AUTO_TEST_CASE(hello_fragmented_frames_and_eof)
{
    const auto hello = local.Hello();
    BOOST_REQUIRE_EQUAL(hello.size(), 134U);
    BOOST_CHECK_EQUAL(HexStr(Span<const unsigned char>{hello}.first(6)), "4c4950370100");
    for (size_t pos : {0, 4, 6, 38, 70, 102, 133}) {
        auto bad = hello;
        bad[pos] ^= 1;
        Peer rejected{regtest, registration};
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
        Peer rejected{regtest, registration};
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
    BOOST_CHECK(!local.Resume(*retry, NOW)); // The transaction request is outstanding.
    BOOST_CHECK(local.TakeOutput() == Frame(7, txid));
    BOOST_CHECK(!local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));

    local = Peer{regtest, registration};
    RequestAux();
    BOOST_CHECK(!local.Poll(chain, local_mining, tip, NOW + 61));
}

BOOST_AUTO_TEST_CASE(headers_do_not_credit_work_and_bad_proofs_are_retriable)
{
    // The alternate source only announced genesis and need not send a new TIP.
    Peer alternate{regtest, registration};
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
    BOOST_REQUIRE(alternate.Resume(*retry, NOW));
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
    local = Peer{regtest, registration, target};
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
    EvictDeferredAux();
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

BOOST_AUTO_TEST_CASE(evicted_proof_keeps_provider_available_after_alternate_miss)
{
    const auto id = auxiliary.header.GetID();
    EvictDeferredAux();
    local.YieldDroppedProof(chain);
    const auto retry = local.TakeUnavailable(false);
    BOOST_REQUIRE(retry && retry->dropped && retry->target == id && retry->child == id);

    BOOST_REQUIRE(peer.Receive(local.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(peer.TakeOutput() == Frame(1, chain.Genesis()));
    BOOST_REQUIRE(peer.Resume(*retry, NOW));
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW));
    BOOST_REQUIRE(peer.TakeOutput() == Frame(4, id));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, id};
    BOOST_REQUIRE(peer.Receive(Frame(9, missing), chain, local_mining, tip, NOW));
    const auto fallback = peer.TakeUnavailable(false);
    BOOST_REQUIRE(fallback && !fallback->dropped && fallback->child == id);

    // The original source can provide the same block without a second TIP.
    BOOST_REQUIRE(local.Resume(*fallback, NOW));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(4, id));
    BOOST_REQUIRE(local.Receive(Frame(5, aux), chain, local_mining, tip, NOW));
    BOOST_CHECK(chain.Lookup(id) && !local.Target());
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

BOOST_AUTO_TEST_CASE(only_advertisers_can_withdraw_a_handoff)
{
    const auto first = Mine(*remote.Selected(), tip, NOW + MAX_FUTURE_SECONDS + 1);
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW + 1) == SubmitStatus::ACCEPTED);
    const auto second = Mine(*remote.Selected(), tip, first.header.time + 1);
    const auto target = second.header.GetID();
    Bytes headers;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, second.header};
    for (Peer* source : {&local, &peer}) {
        source->SetPublishing(false);
        BOOST_REQUIRE(source->Receive(source->Hello(), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->Resume({target, std::nullopt}, NOW));
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW));
        BOOST_REQUIRE(!source->TakeOutput().empty());
        BOOST_REQUIRE(source->Receive(Frame(3, headers), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->TakeOutput() == Frame(4, first.header.GetID()));
        BOOST_REQUIRE(source->Receive(Frame(5, EncodeBlock(first)), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->DeferredTarget() == target);
    }
    // Both streams are serving a handoff. Only one has since announced it.
    BOOST_REQUIRE(peer.Receive(Frame(1, target), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(peer.Receive(Frame(1, chain.Genesis()), chain, local_mining, tip, NOW));
    const auto withdrawn = peer.TakeUnavailable(false);
    BOOST_REQUIRE(withdrawn && withdrawn->withdrawn && !withdrawn->paused_page);
    BOOST_REQUIRE(local.Receive(Frame(1, chain.Genesis()), chain, local_mining, tip, NOW));
    const auto paused = local.TakeUnavailable(false);
    BOOST_REQUIRE(paused && !paused->withdrawn && paused->paused_page);
    BOOST_REQUIRE_EQUAL(chain.RetryDeferred(tip, NOW + 1), 1U);
    BOOST_REQUIRE(local.Resume(*paused, NOW + 1));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, target));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(second)), chain, local_mining, tip, NOW + 2));
    BOOST_CHECK(chain.Lookup(target));
}

BOOST_AUTO_TEST_CASE(withdrawal_consumes_inflight_reply_without_restarting_handoff)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto second = Mine(*remote.Selected(), tip, 120);
    const auto target = second.header.GetID();
    const Peer::Download page{target, parent};
    Bytes headers, missing;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, second.header};
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, parent};
    for (Peer* source : {&local, &peer}) {
        source->SetPublishing(false);
        BOOST_REQUIRE(source->Receive(source->Hello(), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->Resume({target, std::nullopt}, NOW));
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW));
        BOOST_REQUIRE(!source->TakeOutput().empty());
        source->ReleaseBorrowedTarget();
        BOOST_CHECK(!source->TakeUnavailable(true));
        BOOST_REQUIRE(source->Receive(Frame(3, headers), chain, local_mining, tip, NOW));
        BOOST_CHECK(!source->Target() && source->TakeOutput().empty());

        // A later handoff can use the stream again. Withdraw this one with
        // GETBLOCK in flight and exercise both possible replies.
        BOOST_REQUIRE(source->Resume(page, NOW));
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->TakeOutput() == Frame(4, parent));
        source->ReleaseBorrowedTarget();
        const auto reply = source == &local ? Frame(9, missing) : Frame(5, EncodeBlock(first));
        BOOST_REQUIRE(source->Receive(reply, chain, local_mining, tip, NOW));
        BOOST_CHECK(!source->Target() && !source->TakeUnavailable(false) && source->TakeOutput().empty());
    }
    BOOST_CHECK(chain.Lookup(parent) && !chain.Lookup(target));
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
    BOOST_REQUIRE(peer.Resume(*retry, NOW + 1));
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
    BOOST_REQUIRE(peer.Resume(*retry, NOW));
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
    Peer alternate{regtest, registration};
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

BOOST_AUTO_TEST_CASE(disconnect_reassigns_inflight_and_queued_transactions_once)
{
    Open();
    Pump();
    const uint256 busy{19}, later{20};
    const auto tx = remote_mining.SubmitTransaction(remote, tip, request);
    BOOST_REQUIRE(tx.status == QueueStatus::QUEUED && tx.txid);

    BOOST_REQUIRE(local.Receive(Frame(6, busy), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(7, busy));
    BOOST_REQUIRE(local.RetryTransaction(*tx.txid));
    BOOST_REQUIRE(local.RetryTransaction(later));
    BOOST_CHECK(!local.TakeMissingTransaction(false));
    BOOST_CHECK(local.TakeOutput().empty());

    BOOST_CHECK(local.TakeMissingTransaction(true) == busy);
    const auto queued = local.TakeMissingTransaction(true);
    BOOST_REQUIRE(queued == tx.txid);
    BOOST_CHECK(local.TakeMissingTransaction(true) == later);
    BOOST_CHECK(!local.TakeMissingTransaction(true));

    BOOST_REQUIRE(peer.RetryTransaction(*queued));
    BOOST_CHECK(!peer.RetryTransaction(*queued));
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW));
    BOOST_REQUIRE(peer.TakeOutput() == Frame(7, *queued));
    BOOST_REQUIRE(peer.Receive(Frame(8, request), chain, local_mining, tip, NOW));
    BOOST_CHECK(local_mining.FindTx(*queued));
    BOOST_CHECK(peer.TakeOutput().empty());
}

BOOST_AUTO_TEST_CASE(disconnect_preserves_a_block_handoff_while_draining_queued_gettx)
{
    RequestAux();
    const uint256 id{23};
    BOOST_REQUIRE(local.RetryTransaction(id));
    BOOST_CHECK(!local.TakeMissingTransaction(false));
    BOOST_CHECK(local.TakeMissingTransaction(true) == id);
    BOOST_CHECK(!local.TakeMissingTransaction(true));
    const auto retry = local.TakeUnavailable(true);
    BOOST_REQUIRE(retry && retry->target == auxiliary.header.GetID() && !retry->child);
}

BOOST_AUTO_TEST_CASE(missing_transaction_retry_does_not_suppress_inventory)
{
    Open();
    Pump();
    const auto tx = remote_mining.SubmitTransaction(remote, tip, request);
    BOOST_REQUIRE(tx.status == QueueStatus::QUEUED && tx.txid);
    const auto id = *tx.txid;
    BOOST_REQUIRE(local.RetryTransaction(id));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(7, id));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{7}, id};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeMissingTransaction(false) == id);
    BOOST_CHECK(!local.RetryTransaction(id));

    // A local admission must still reach the alternate that lacked the bytes.
    BOOST_REQUIRE(local_mining.SubmitTransaction(chain, tip, request).status == QueueStatus::QUEUED);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(6, id));
    BOOST_REQUIRE(local.Receive(Frame(7, id), chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(8, request));
    local.SetPublishing(false);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    local.SetPublishing(true);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    BOOST_CHECK(local.TakeOutput() == Frame(1, chain.Genesis()));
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

BOOST_AUTO_TEST_CASE(direct_submission_extends_unannounced_fork)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto second = Mine(*remote.Selected(), tip, 61);
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    BOOST_REQUIRE(remote.Submit(EncodeBlock(second), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto selected = remote.Selected()->tip.id;
    const auto parent = first.header.GetID() == selected ? second.header.GetID() : first.header.GetID();
    BOOST_REQUIRE(chain.Submit(remote.Selected()->bytes, tip, NOW) == SubmitStatus::ACCEPTED);
    Open();
    Pump();
    BOOST_REQUIRE(local.RemoteTip() == selected && !chain.Lookup(parent));

    // The pool submits only the winning child. Neither peer announces its parent.
    const auto child = Mine(*remote.Lookup(parent), tip, 120);
    const auto bytes = EncodeBlock(child);
    BOOST_REQUIRE(chain.Submit(bytes, tip, NOW) == SubmitStatus::DEFERRED);
    auto parents = chain.MissingParents();
    BOOST_REQUIRE(parents == std::set<uint256>{parent});
    local.RequestParent(parents, NOW);
    BOOST_CHECK(parents.empty() && local.Target() == parent && local.RemoteTip() == selected);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    Bytes locator;
    CVectorWriter{SER_NETWORK, 0, locator, 0, parent, uint8_t{2}, selected, chain.Genesis()};
    const auto query = local.TakeOutput();
    BOOST_REQUIRE(query == Frame(2, locator));
    BOOST_REQUIRE(peer.Receive(query, remote, remote_mining, tip, NOW));
    BOOST_REQUIRE(local.Receive(peer.TakeOutput(), chain, local_mining, tip, NOW));
    BOOST_CHECK(chain.Selected()->tip.id == selected && !chain.Lookup(parent));
    Pump();
    BOOST_REQUIRE(chain.Lookup(parent) && chain.MissingParents().empty());
    BOOST_CHECK(chain.Selected()->tip.id == selected);

    // Service::Refresh replays retained submissions on the next worker poll.
    BOOST_REQUIRE_EQUAL(chain.RetryDeferred(tip, NOW), 1U);
    BOOST_CHECK(chain.Selected()->tip.id == child.header.GetID());
    BOOST_CHECK(chain.Selected()->bytes == bytes);
    BOOST_CHECK(chain.Selected()->tip.chainwork == 4);
    Pump();
    BOOST_CHECK(remote.Selected()->tip.id == child.header.GetID());
    BOOST_CHECK_EQUAL(chain.Accepted().size(), 3U);
}

BOOST_AUTO_TEST_CASE(request_first_gap_and_back_off_missing_peer)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto second = Mine(*remote.Selected(), tip, 120);
    BOOST_REQUIRE(remote.Submit(EncodeBlock(second), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto third = Mine(*remote.Selected(), tip, 180);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(third), tip, NOW) == SubmitStatus::DEFERRED);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(second), tip, NOW) == SubmitStatus::DEFERRED);
    auto parents = chain.MissingParents();
    BOOST_REQUIRE(parents == std::set<uint256>{parent});

    BOOST_REQUIRE(local.Receive(peer.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(1, chain.Genesis()));
    local.RequestParent(parents, NOW);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    BOOST_REQUIRE(!local.TakeOutput().empty());
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{2}, parent};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));
    const auto retry = local.TakeUnavailable(false);
    BOOST_REQUIRE(retry && retry->target == parent && !retry->child);
    parents = chain.MissingParents();
    local.RequestParent(parents, NOW + 1);
    BOOST_CHECK(!local.Target() && parents.count(parent));
    // The other stream is waiting for a displaced Litecoin reference.
    // Neither stream sends a TIP that could restart the parent download.
    const auto displaced = Mine(*chain.Selected(), At(CREDIT, true), 60);
    const auto busy = displaced.header.GetID();
    Peer alternate{regtest, registration, busy};
    BOOST_REQUIRE(alternate.Receive(peer.Hello(), chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(!alternate.TakeOutput().empty());
    BOOST_REQUIRE(alternate.Receive(Headers(chain.Genesis(), displaced.header), chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(alternate.TakeOutput() == Frame(4, busy));
    BOOST_REQUIRE(alternate.Receive(Frame(5, EncodeBlock(displaced)), chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(alternate.DeferredTarget() == busy && !alternate.RemoteTip() && !local.RemoteTip());
    BOOST_CHECK(!alternate.Resume(*retry, NOW + 1));
    parents = chain.MissingParents();
    local.RequestParent(parents, NOW + 59);
    BOOST_CHECK(!local.Target() && parents.count(parent));
    local.RequestParent(parents, NOW + 60);
    BOOST_REQUIRE(local.Target() == parent && parents.empty());
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 61));
    BOOST_REQUIRE(!local.TakeOutput().empty());
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), first.header), chain, local_mining, tip, NOW + 61));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(first)), chain, local_mining, tip, NOW + 61));
    BOOST_REQUIRE_EQUAL(chain.RetryDeferred(tip, NOW + 61), 2U);
    BOOST_CHECK(chain.Selected()->tip.id == third.header.GetID() && chain.MissingParents().empty());
    BOOST_CHECK(chain.HasDeferred(busy));
}

BOOST_AUTO_TEST_CASE(fresh_handoff_tip_waits_for_cooldown_and_is_consumed_once)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::DEFERRED);
    const std::set<uint256> handoffs{parent};
    BOOST_REQUIRE(local.Receive(peer.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(1, chain.Genesis()));
    BOOST_REQUIRE(local.Receive(Frame(1, chain.Genesis()), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.Resume({parent, std::nullopt}, NOW));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW, handoffs));
    Bytes locator;
    CVectorWriter{SER_NETWORK, 0, locator, 0, parent, uint8_t{1}, chain.Genesis()};
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, locator));

    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{2}, parent};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW, handoffs));
    const auto retry = local.TakeUnavailable(false);
    BOOST_REQUIRE(retry && retry->target == parent);
    BOOST_CHECK(!local.TakeHandoffTip());

    // The source now has the branch. Retain its announcement until the
    // deadline without starting an independent download or resetting the timer.
    BOOST_REQUIRE(local.Receive(Frame(1, parent), chain, local_mining, tip, NOW + 1, handoffs));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 59, handoffs));
    BOOST_CHECK(!local.TakeHandoffTip() && !local.Resume(*retry, NOW + 59));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60, handoffs));
    BOOST_CHECK(!local.Target() && local.TakeOutput().empty());
    BOOST_REQUIRE(local.TakeHandoffTip() == parent);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60, handoffs));
    BOOST_CHECK(!local.TakeHandoffTip());
    BOOST_REQUIRE(local.Resume(*retry, NOW + 60));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60, handoffs));
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, locator));

    // A second miss cannot keep renewing the offer from the remembered TIP.
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW + 60, handoffs));
    BOOST_REQUIRE(local.TakeUnavailable(false));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 120, handoffs));
    BOOST_CHECK(local.RemoteTip() == parent && !local.TakeHandoffTip() && local.TakeOutput().empty());
}

BOOST_AUTO_TEST_CASE(initial_sync_recovers_unannounced_parent_without_publishing)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::DEFERRED);
    local.SetPublishing(false);
    BOOST_REQUIRE(local.Receive(peer.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.Receive(Frame(1, chain.Genesis()), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput().empty());

    auto parents = chain.MissingParents();
    local.RequestParent(parents, NOW);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    Bytes locator;
    CVectorWriter{SER_NETWORK, 0, locator, 0, parent, uint8_t{1}, chain.Genesis()};
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, locator));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{2}, parent};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeUnavailable(false));
    // Announcing the missing parent updates the initial sync target without
    // restarting the download or moving the original 60-second deadline.
    BOOST_REQUIRE(local.Receive(Frame(1, parent), chain, local_mining, tip, NOW + 1));
    BOOST_CHECK(local.RemoteTip() == parent && !local.Target() && local.TakeOutput().empty());
    BOOST_REQUIRE(local.Receive(Frame(1, parent), chain, local_mining, tip, NOW + 59));
    BOOST_CHECK(!local.Target() && local.TakeOutput().empty());
    parents = chain.MissingParents();
    local.RequestParent(parents, NOW + 59);
    BOOST_CHECK(!local.Target());
    local.RequestParent(parents, NOW + 60);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60));
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, locator));
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), first.header), chain, local_mining, tip, NOW + 60));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(first)), chain, local_mining, tip, NOW + 60));
    BOOST_REQUIRE_EQUAL(chain.RetryDeferred(tip, NOW + 60), 1U);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60));
    BOOST_CHECK(local.TakeOutput().empty());
    local.SetPublishing(true);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60));
    BOOST_CHECK(local.TakeOutput() == Frame(1, child.header.GetID()));
}

BOOST_AUTO_TEST_CASE(announced_parent_survives_child_eviction)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::DEFERRED);
    local.SetPublishing(false);
    BOOST_REQUIRE(local.Receive(peer.Hello(), chain, local_mining, tip, NOW));

    auto parents = chain.MissingParents();
    local.RequestParent(parents, NOW);
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW));
    Bytes locator;
    CVectorWriter{SER_NETWORK, 0, locator, 0, parent, uint8_t{1}, chain.Genesis()};
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, locator));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{2}, parent};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeUnavailable(false));
    BOOST_REQUIRE(local.Receive(Frame(1, parent), chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(local.RemoteTip() == parent && local.TakeOutput().empty());

    // The same stream can still accept an unrelated handoff during the wait.
    const auto other = Mine(*chain.Selected(), tip, 62);
    BOOST_REQUIRE(local.Resume({other.header.GetID(), std::nullopt}, NOW + 2));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 2));
    Bytes other_locator;
    CVectorWriter{SER_NETWORK, 0, other_locator, 0, other.header.GetID(), uint8_t{1}, chain.Genesis()};
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, other_locator));
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), other.header), chain, local_mining, tip, NOW + 2));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, other.header.GetID()));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(other)), chain, local_mining, tip, NOW + 2));
    BOOST_REQUIRE(chain.Lookup(other.header.GetID()));

    // Siblings on that branch await the next Litecoin block. They evict
    // the only child that made the announced TIP a missing parent.
    const auto future = At(CREDIT + 1);
    for (uint64_t i = 0; i < 128; ++i) {
        const auto sibling = Mine(*chain.Selected(), future, 160 + i);
        BOOST_REQUIRE(chain.Submit(EncodeBlock(sibling), tip, NOW + 2) == SubmitStatus::DEFERRED);
    }
    BOOST_REQUIRE_EQUAL(chain.RetryDeferred(tip, NOW + 2), 0U);
    BOOST_REQUIRE(!chain.HasDeferred(child.header.GetID()));
    BOOST_REQUIRE(chain.MissingParents().empty());

    // Only the original TIP can restart this download at the deadline.
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 59));
    BOOST_REQUIRE(local.TakeOutput().empty());
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60));
    Bytes retry;
    CVectorWriter{SER_NETWORK, 0, retry, 0, parent, uint8_t{2}, other.header.GetID(), chain.Genesis()};
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, retry));
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), first.header), chain, local_mining, tip, NOW + 60));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(first)), chain, local_mining, tip, NOW + 60));
    BOOST_CHECK(chain.Lookup(parent));
}

BOOST_AUTO_TEST_CASE(missing_parent_on_sibling_header_page)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    const auto sibling = Mine(*remote.Selected(), tip, 121);
    const auto target = sibling.header.GetID();
    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::DEFERRED);
    Bytes headers;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, sibling.header};
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{2}, parent};
    for (Peer* source : {&local, &peer}) {
        source->SetPublishing(false);
        BOOST_REQUIRE(source->Receive(source->Hello(), chain, local_mining, tip, NOW));
        auto parents = chain.MissingParents();
        source->RequestParent(parents, NOW);
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW));
        BOOST_REQUIRE(!source->TakeOutput().empty());
        BOOST_REQUIRE(source->Receive(Frame(9, missing), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->TakeUnavailable(false));
    }

    // The header request for the new target is fine. Neither the page nor
    // a handoff of that page can trigger GETBLOCK for its first ID yet.
    BOOST_REQUIRE(local.Receive(Frame(1, target), chain, local_mining, tip, NOW + 1));
    Bytes locator;
    CVectorWriter{SER_NETWORK, 0, locator, 0, target, uint8_t{1}, chain.Genesis()};
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, locator));
    BOOST_REQUIRE(local.Receive(Frame(3, headers), chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(peer.Resume({target, parent}, NOW + 1));
    for (Peer* source : {&local, &peer}) {
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW + 1));
        BOOST_CHECK(source->Target() == target && source->TakeOutput().empty());
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW + 59));
        BOOST_CHECK(source->TakeOutput().empty());
    }

    // A paused page leaves the stream free for unrelated transactions.
    // On disconnect both operations are available for handoff.
    peer.SetPublishing(true);
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW + 59));
    BOOST_REQUIRE(peer.TakeOutput() == Frame(1, chain.Genesis()));
    const uint256 txid{23};
    BOOST_REQUIRE(peer.Receive(Frame(6, txid), chain, local_mining, tip, NOW + 59));
    BOOST_REQUIRE(peer.TakeOutput() == Frame(7, txid));
    BOOST_CHECK(peer.TakeMissingTransaction(true) == txid);
    const auto retry = peer.TakeUnavailable(true);
    BOOST_REQUIRE(retry && retry->target == target && retry->child == parent);

    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    // The only remaining stream misses the intermediate block too. Keep
    // the page across this second timer, without requiring another TIP.
    Bytes missing_block;
    CVectorWriter{SER_NETWORK, 0, missing_block, 0, uint8_t{4}, parent};
    BOOST_REQUIRE(local.Receive(Frame(9, missing_block), chain, local_mining, tip, NOW + 60));
    BOOST_REQUIRE(local.Target() == target && !local.TakeUnavailable(false));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 119));
    BOOST_CHECK(local.TakeOutput().empty());
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 120));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(first)), chain, local_mining, tip, NOW + 120));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, target));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(sibling)), chain, local_mining, tip, NOW + 120));
    BOOST_REQUIRE_EQUAL(chain.RetryDeferred(tip, NOW + 120), 1U);
    BOOST_CHECK(chain.Lookup(target) && chain.Lookup(child.header.GetID()));
}

BOOST_AUTO_TEST_CASE(switch_tip_while_waiting_on_a_missing_parent)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto alternate = Mine(*remote.Selected(), tip, 61);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    const auto sibling = Mine(*remote.Selected(), tip, 121);
    const auto target = sibling.header.GetID();
    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::DEFERRED);
    local.SetPublishing(false);
    BOOST_REQUIRE(local.Receive(local.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.Receive(Frame(1, target), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(!local.TakeOutput().empty());
    Bytes headers;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, sibling.header};
    BOOST_REQUIRE(local.Receive(Frame(3, headers), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, parent};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));

    // A stalled page cannot hold a new, unrelated TIP behind repeated misses.
    const auto next = alternate.header.GetID();
    BOOST_REQUIRE(local.Receive(Frame(1, next), chain, local_mining, tip, NOW + 1));
    Bytes locator;
    CVectorWriter{SER_NETWORK, 0, locator, 0, next, uint8_t{1}, chain.Genesis()};
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, locator));
    auto retry = local.TakeUnavailable(false);
    BOOST_REQUIRE(retry && retry->withdrawn && retry->target == target && retry->child == parent);
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), alternate.header), chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, next));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(alternate)), chain, local_mining, tip, NOW + 1));
    auto parents = chain.MissingParents();
    local.RequestParent(parents, NOW + 59);
    BOOST_CHECK(!local.Target() && parents.count(parent));
    local.RequestParent(parents, NOW + 60);
    BOOST_CHECK(local.Target() == parent && parents.empty());
}

BOOST_AUTO_TEST_CASE(intermediate_missing_parent_can_come_from_another_stream)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    const auto sibling = Mine(*remote.Selected(), tip, 121);
    const auto target = sibling.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(sibling), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto descendant = Mine(*remote.Selected(), tip, 180);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::DEFERRED);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(descendant), tip, NOW) == SubmitStatus::DEFERRED);
    BOOST_REQUIRE(local.Receive(local.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(1, chain.Genesis()));
    BOOST_REQUIRE(local.Receive(Frame(1, target), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(!local.TakeOutput().empty());
    Bytes headers;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, sibling.header};
    BOOST_REQUIRE(local.Receive(Frame(3, headers), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, parent};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(!local.TakeUnavailable(false));
    auto parents = chain.MissingParents();
    // Both IDs are missing for distinct children. Only the intermediate
    // block was reported missing. The original stream owns the target.
    BOOST_REQUIRE_EQUAL(parents.erase(target), 1U);
    local.RequestParent(parents, NOW + 1);
    BOOST_REQUIRE(local.Target() == target && parents.count(parent));
    BOOST_REQUIRE(local.TakeOutput().empty());

    // A fresh stream can serve the same parent immediately. The original
    // stream must skip the now-known block and continue with the sibling.
    local.SetPublishing(false);
    peer.SetPublishing(false);
    BOOST_REQUIRE(peer.Receive(peer.Hello(), chain, local_mining, tip, NOW + 1));
    peer.RequestParent(parents, NOW + 1);
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(!peer.TakeOutput().empty());
    BOOST_REQUIRE(peer.Receive(Headers(chain.Genesis(), first.header), chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(peer.TakeOutput() == Frame(4, parent));
    BOOST_REQUIRE(peer.Receive(Frame(5, EncodeBlock(first)), chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, target));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(sibling)), chain, local_mining, tip, NOW + 1));
    BOOST_CHECK_EQUAL(chain.RetryDeferred(tip, NOW + 1), 2U);
    BOOST_CHECK(chain.Lookup(child.header.GetID()) && chain.Lookup(descendant.header.GetID()));
}

BOOST_AUTO_TEST_CASE(late_missing_skips_an_already_validated_parent)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    const auto sibling = Mine(*remote.Selected(), tip, 121);
    const auto target = sibling.header.GetID();
    Bytes headers;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, sibling.header};
    // Exercise both initial synchronization and a publishing stream.
    local.SetPublishing(false);
    for (Peer* source : {&local, &peer}) {
        BOOST_REQUIRE(source->Receive(source->Hello(), chain, local_mining, tip, NOW));
        source->TakeOutput();
        BOOST_REQUIRE(source->Receive(Frame(1, target), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(!source->TakeOutput().empty());
        BOOST_REQUIRE(source->Receive(Frame(3, headers), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->TakeOutput() == Frame(4, parent));
    }

    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::DEFERRED);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    BOOST_REQUIRE_EQUAL(chain.RetryDeferred(tip, NOW), 1U);
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW));
    BOOST_REQUIRE(peer.TakeOutput() == Frame(1, child.header.GetID()));
    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, parent};
    for (Peer* source : {&local, &peer}) {
        BOOST_REQUIRE(source->Receive(Frame(9, missing), chain, local_mining, tip, NOW + 1));
        BOOST_REQUIRE(!source->TakeUnavailable(false));
        BOOST_REQUIRE(source->TakeOutput() == Frame(4, target));
    }
    BOOST_REQUIRE(peer.Receive(Frame(5, EncodeBlock(sibling)), chain, local_mining, tip, NOW + 1));
    // The other stream's late miss for the target itself is also obsolete.
    missing.clear();
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, target};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW + 1));
    BOOST_CHECK(!local.Target() && !local.TakeUnavailable(false) && local.TakeOutput().empty());
}

BOOST_AUTO_TEST_CASE(announced_ancestor_retries_without_a_deferred_child)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    BOOST_REQUIRE(local.Receive(local.Hello(), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(1, chain.Genesis()));
    BOOST_REQUIRE(local.Receive(Frame(1, child.header.GetID()), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(!local.TakeOutput().empty());
    Bytes headers, missing;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, child.header};
    BOOST_REQUIRE(local.Receive(Frame(3, headers), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, parent};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW));
    BOOST_REQUIRE(local.Target() == child.header.GetID() && !local.TakeUnavailable(false));
    BOOST_REQUIRE(chain.MissingParents().empty());

    // The peer switches to the previously missing ancestor. There is no
    // deferred child for the parent scheduler to retry on our behalf.
    BOOST_REQUIRE(local.Receive(Frame(1, parent), chain, local_mining, tip, NOW + 1));
    const auto retry = local.TakeUnavailable(false);
    BOOST_REQUIRE(retry && retry->withdrawn && retry->target == child.header.GetID());
    BOOST_CHECK(local.TakeOutput().empty());
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 59));
    BOOST_CHECK(local.TakeOutput().empty());
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60));
    Bytes locator;
    CVectorWriter{SER_NETWORK, 0, locator, 0, parent, uint8_t{1}, chain.Genesis()};
    BOOST_REQUIRE(local.TakeOutput() == Frame(2, locator));
    BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), first.header), chain, local_mining, tip, NOW + 60));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(first)), chain, local_mining, tip, NOW + 60));
    BOOST_CHECK(chain.Lookup(parent));
}

BOOST_AUTO_TEST_CASE(missing_intermediate_keeps_page_without_deferred_child)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    const auto target = child.header.GetID();
    Bytes headers, missing;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, child.header};
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, parent};
    for (Peer* source : {&local, &peer}) {
        source->SetPublishing(false);
        BOOST_REQUIRE(source->Receive(source->Hello(), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->Receive(Frame(1, target), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(!source->TakeOutput().empty());
        BOOST_REQUIRE(source->Receive(Frame(3, headers), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->TakeOutput() == Frame(4, parent));
        BOOST_REQUIRE(source->Receive(Frame(9, missing), chain, local_mining, tip, NOW));
        BOOST_CHECK(source->Target() == target && !source->TakeUnavailable(false));
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW + 59));
        BOOST_CHECK(source->TakeOutput().empty());
    }
    BOOST_REQUIRE(chain.MissingParents().empty());
    BOOST_CHECK(!local.OfferMissing(peer, {}, NOW + 59));
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 60));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, parent));
    BOOST_REQUIRE(local.Receive(Frame(5, EncodeBlock(first)), chain, local_mining, tip, NOW + 60));
    BOOST_REQUIRE(local.TakeOutput() == Frame(4, target));
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW + 60));
    BOOST_CHECK(peer.TakeOutput() == Frame(4, target));
}

BOOST_AUTO_TEST_CASE(deeper_ancestor_cooldown_survives_an_unrelated_miss)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    const auto sibling = Mine(*remote.Selected(), tip, 121);
    const auto other = Mine(*remote.Selected(), tip, 122);
    BOOST_REQUIRE(remote.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto grandchild = Mine(*remote.Selected(), tip, 180);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(grandchild), tip, NOW) == SubmitStatus::DEFERRED);
    BOOST_REQUIRE(!chain.MissingParents().count(parent));
    Bytes headers, missing;
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, child.header};
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, parent};
    for (Peer* source : {&local, &peer}) {
        source->SetPublishing(false);
        BOOST_REQUIRE(source->Receive(source->Hello(), chain, local_mining, tip, NOW));
        auto parents = chain.MissingParents();
        source->RequestParent(parents, NOW);
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW));
        BOOST_REQUIRE(!source->TakeOutput().empty());
        BOOST_REQUIRE(source->Receive(Frame(3, headers), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->TakeOutput() == Frame(4, parent));
        BOOST_REQUIRE(source->Receive(Frame(9, missing), chain, local_mining, tip, NOW));
        auto retry = source->TakeUnavailable(false);
        BOOST_REQUIRE(retry && retry->target == child.header.GetID() && retry->child == parent);
    }
    // A second failed search must neither erase nor extend the first timer.
    BOOST_REQUIRE(remote.Submit(EncodeBlock(other), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto descendant = Mine(*remote.Lookup(other.header.GetID()), tip, 181);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(descendant), tip, NOW) == SubmitStatus::DEFERRED);
    auto parents = chain.MissingParents();
    local.RequestParent(parents, NOW + 1);
    BOOST_REQUIRE(local.Target() == other.header.GetID());
    BOOST_REQUIRE(local.Poll(chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(!local.TakeOutput().empty());
    missing.clear();
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{2}, other.header.GetID()};
    BOOST_REQUIRE(local.Receive(Frame(9, missing), chain, local_mining, tip, NOW + 1));
    BOOST_REQUIRE(local.TakeUnavailable(false));

    const auto target = sibling.header.GetID();
    headers.clear();
    CVectorWriter{SER_NETWORK, 0, headers, 0, chain.Genesis(), uint16_t{2}, first.header, sibling.header};
    BOOST_REQUIRE(local.Receive(Frame(1, target), chain, local_mining, tip, NOW + 2));
    BOOST_REQUIRE(!local.TakeOutput().empty());
    BOOST_REQUIRE(local.Receive(Frame(3, headers), chain, local_mining, tip, NOW + 2));
    BOOST_REQUIRE(peer.Resume({target, parent}, NOW + 2));
    for (Peer* source : {&local, &peer}) {
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW + 59));
        BOOST_CHECK(source->TakeOutput().empty());
        BOOST_REQUIRE(source->Poll(chain, local_mining, tip, NOW + 60));
        BOOST_CHECK(source->TakeOutput() == Frame(4, parent));
    }
}

BOOST_AUTO_TEST_CASE(missing_parent_handoff_respects_each_peers_timeout)
{
    const auto first = Mine(*remote.Selected(), tip, 60);
    const auto parent = first.header.GetID();
    BOOST_REQUIRE(remote.Submit(EncodeBlock(first), tip, NOW) == SubmitStatus::ACCEPTED);
    const auto child = Mine(*remote.Selected(), tip, 120);
    BOOST_REQUIRE(chain.Submit(EncodeBlock(child), tip, NOW) == SubmitStatus::DEFERRED);
    for (Peer* source : {&local, &peer}) {
        BOOST_REQUIRE(source->Receive(source->Hello(), chain, local_mining, tip, NOW));
        BOOST_REQUIRE(source->TakeOutput() == Frame(1, chain.Genesis()));
    }

    Bytes missing;
    CVectorWriter{SER_NETWORK, 0, missing, 0, uint8_t{4}, parent};
    const auto miss = [&](Peer& source, uint64_t now) {
        BOOST_REQUIRE(source.TakeOutput() == Frame(4, parent));
        BOOST_REQUIRE(source.Receive(Frame(9, missing), chain, local_mining, tip, now));
        const auto retry = source.TakeUnavailable(false);
        BOOST_REQUIRE(retry && retry->target == parent && retry->child == parent);
        return *retry;
    };
    const auto request = [&](uint64_t now) {
        auto parents = chain.MissingParents();
        local.RequestParent(parents, now);
        BOOST_REQUIRE(local.Target() == parent && parents.empty());
        BOOST_REQUIRE(local.Poll(chain, local_mining, tip, now));
        BOOST_REQUIRE(!local.TakeOutput().empty());
        BOOST_REQUIRE(local.Receive(Headers(chain.Genesis(), first.header), chain, local_mining, tip, now));
    };

    // The alternate can take over GETBLOCK immediately. Its own timeout
    // starts when it actually reports MISSING, 50 seconds later.
    request(NOW);
    BOOST_REQUIRE(peer.Resume(miss(local, NOW), NOW));
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW));
    const auto failed = miss(peer, NOW + 50);
    BOOST_CHECK(!local.Resume(failed, NOW + 59));
    request(NOW + 61);
    const auto retry = miss(local, NOW + 61);
    BOOST_CHECK(!peer.Resume(retry, NOW + 61));
    BOOST_CHECK(!peer.Resume(retry, NOW + 109));
    BOOST_REQUIRE(peer.Resume(retry, NOW + 110));
    BOOST_REQUIRE(peer.Poll(chain, local_mining, tip, NOW + 110));
    BOOST_CHECK(peer.TakeOutput() == Frame(4, parent));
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
