// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip005.h>
#include <primitives/transaction.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <stdexcept>

namespace {
using namespace lip005;

CScript Script(const std::string& hex)
{
    const auto bytes = ParseHex(hex);
    return CScript(bytes.begin(), bytes.end());
}

BOOST_AUTO_TEST_SUITE(lip005_tests)

// Pin wire-order digests from doc/lips/vectors.json, independent of the encoder.
BOOST_AUTO_TEST_CASE(v3_identifiers_and_scripts)
{
    const std::string manifest{"LIP-regtest-v3 lip005=1 lip007=1 scrypt aux=1 time=0 target=2^255-1 limit=2^255-1 spacing=60 epoch=60 maturity=100 request=owner-sequence minref=deciding-block nonce=branch closure=empty history=full"};
    const uint256 network{ParseHex("f916c456fc51df627885d7d674ed02dc88a225adb3f02ad13eb4938ff3270853")};
    const uint256 block{ParseHex("9e5adff48121c5ff038ed3d00ae338fc0de6376ebe764fea7db1c306d6f02666")};
    const auto id = RegistrationId(network, 7, block, 1);
    BOOST_CHECK_EQUAL(HexStr(id), "1db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e7998577");
    const auto rules = RulesDigest(MakeUCharSpan(manifest));
    BOOST_CHECK_EQUAL(HexStr(rules), "52c16d6f14cbe2c3dafc2b3b60ef175498e01e52303bd4fc9b2e24ad2e519c97");
    const Register reg{7, "Regtest", uint256{ParseHex("d7a9d7fffaab69d7089426c1c8c69500c532714adf7b262ec62cecf575dc8c3e")}, rules, 1, true};
    BOOST_CHECK(EncodeScript(reg) == Script("6a4c524c4950350101070752656774657374d7a9d7fffaab69d7089426c1c8c69500c532714adf7b262ec62cecf575dc8c3e52c16d6f14cbe2c3dafc2b3b60ef175498e01e52303bd4fc9b2e24ad2e519c97010001"));
    BOOST_CHECK(EncodeScript(Acknowledge{LifecycleId(Action::ACTIVATE, id, block, 1)}) ==
                Script("6a264c49503501035680e6f7f308cfe1a5f6816ed0fcaa5b1fe39b8e154d7d41f8db429fd42f6677"));
    const uint256 retirement{ParseHex("f520de09d26656176d9a35d599a2c298e772a28af3cb02d4207e52fbb91554d1")};
    BOOST_CHECK(EncodeScript(Acknowledge{LifecycleId(Action::RETIRE, id, retirement, 1)}) ==
                Script("6a264c4950350103e457981d3abc40137a22a7d76fad1b03c152e6cf1c5354fbbf8c46abe24dfd7a"));
    BOOST_CHECK(TreasuryScript(id) == Script("b7201db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e79985777551"));
    BOOST_CHECK(DecodeTreasury(TreasuryScript(id)) == id);
    auto extra = TreasuryScript(id);
    extra << OP_TRUE;
    BOOST_CHECK(!DecodeTreasury(extra));

    const auto bundle_script = Script("6a4cb64c49503501051db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e799857701d1de1ccd57f21c4a1389c1b2341cc4844e642198f23ac2b82352b3c0c483e8331863143c14c5166804bd19203356da136c985678cd4d27a1b8c63296049032620000000000000000991f0000220020e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca9356400ca9a3b0000000040420f000000000000ca9a3b0000000040420f0000000000");
    const auto decoded = DecodeScript(bundle_script);
    BOOST_REQUIRE(decoded && std::holds_alternative<Bundle>(*decoded));
    const auto& bundle = std::get<Bundle>(*decoded);
    BOOST_REQUIRE_EQUAL(bundle.entries.size(), 1U);
    const auto& entry = bundle.entries.front();
    BOOST_CHECK_EQUAL(HexStr(RequestId(id, entry.terms)), "d1de1ccd57f21c4a1389c1b2341cc4844e642198f23ac2b82352b3c0c483e833");
    BOOST_CHECK_EQUAL(entry.terms.reference, 8089U);
    BOOST_CHECK_EQUAL(bundle.payout, 10 * COIN);
    BOOST_CHECK_EQUAL(bundle.fee, COIN / 100);
    const auto bid = BundleId(id, uint256{ParseHex("f4b9182f5e6a2825da1450792643bf0d04e1a50de09b0622dc23cac8fe92f47d")}, 1);
    BOOST_CHECK_EQUAL(HexStr(bid), "a8955f6b06291adaca2acab24cdf56274645c3d3013720c0aa532b969aa5834b");
    const auto request = Request{id, entry.terms};
    const auto cancel = Cancel{id, entry.id};
    BOOST_CHECK_EQUAL(HexStr(EncodeMessage(request)), "4c49503501071db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e79985771863143c14c5166804bd19203356da136c985678cd4d27a1b8c63296049032620000000000000000991f0000220020e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca9356400ca9a3b0000000040420f0000000000");
    BOOST_CHECK_EQUAL(HexStr(EncodeMessage(cancel)), "4c49503501081db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e7998577d1de1ccd57f21c4a1389c1b2341cc4844e642198f23ac2b82352b3c0c483e833");
    const std::vector<Message> messages{reg, Retire{id}, Acknowledge{bid}, Deposit{id, entry.terms.owner},
        bundle, Vote{id, Choice::SUPPORT, bid}, Vote{id, Choice::ABSTAIN, {}}, Vote{id, Choice::OPPOSE, {}},
        request, cancel};
    for (const auto& msg : messages) {
        auto bytes = EncodeMessage(msg);
        auto result = DecodeMessage(bytes);
        BOOST_REQUIRE(result);
        BOOST_CHECK(EncodeMessage(*result) == bytes);
        for (size_t i = 0; i < bytes.size(); ++i) {
            BOOST_CHECK(!DecodeMessage({bytes.data(), i}));
        }
        bytes.push_back(0);
        BOOST_CHECK(!DecodeMessage(bytes));
        if (std::holds_alternative<Request>(msg) || std::holds_alternative<Cancel>(msg)) {
            BOOST_CHECK_THROW(EncodeScript(msg), std::invalid_argument);
            BOOST_CHECK(!DecodeScript(CScript{} << OP_RETURN << EncodeMessage(msg)));
        } else {
            const auto script = EncodeScript(msg);
            const auto parsed = DecodeScript(script);
            BOOST_REQUIRE(parsed);
            BOOST_CHECK(EncodeScript(*parsed) == script);
        }
    }
    BOOST_CHECK(!DecodeScript(Script("6a274c49503501061db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e799857701")));
    auto bad = bundle_script;
    bad.back() ^= 1;
    BOOST_CHECK(!DecodeScript(bad));
    auto nonminimal = EncodeScript(Retire{id});
    nonminimal.insert(nonminimal.begin() + 1, OP_PUSHDATA1);
    BOOST_CHECK(!DecodeScript(nonminimal));
}

BOOST_AUTO_TEST_CASE(scan_budget_includes_ignored_bodies)
{
    const auto support = Script("6a474c49503501061db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e799857701a8955f6b06291adaca2acab24cdf56274645c3d3013720c0aa532b969aa5834b");
    const auto oppose = Script("6a274c49503501061db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e799857702");
    auto padding = [](size_t size) {
        auto payload = EncodeMessage(Acknowledge{uint256{1}});
        payload.resize(size - 4);
        return CTxOut{0, CScript{} << OP_RETURN << payload};
    };
    for (size_t extra : {0U, 1U}) {
        std::vector<CTxOut> outputs(7, padding(8196));
        outputs.emplace_back(1, support);
        outputs.emplace_back(0, EncodeScript(Deposit{uint256{1}, uint256{2}}));
        outputs.push_back(padding(MAX_COINBASE_BYTES - 7 * 8196 - support.size() + extra));
        outputs.emplace_back(0, support);
        outputs.emplace_back(0, oppose);
        const auto messages = ScanCoinbase(outputs);
        BOOST_REQUIRE_EQUAL(messages.size(), extra ? 0U : 1U);
        if (!extra) BOOST_CHECK_EQUAL(messages.front().index, 10U);
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace
