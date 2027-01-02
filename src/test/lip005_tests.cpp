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
    const std::string manifest{"LIP-regtest-v3 lip005=1 lip007=1 scrypt aux=1 time=0 target=2^255-1 limit=2^255-1 spacing=60 epoch=60 maturity=100 request=owner-sequence minref=deciding-block nonce=branch closure=empty history=full vault-out=34560/46080"};
    const uint256 network{ParseHex("f916c456fc51df627885d7d674ed02dc88a225adb3f02ad13eb4938ff3270853")};
    const uint256 block{ParseHex("b237f9f0699d5955ffc2f79dddaa00ae862aecfd4bed9a50ac1a3cd1ded00207")};
    const auto id = RegistrationId(network, 7, block, 1);
    BOOST_CHECK_EQUAL(HexStr(id), "33015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e07");
    const auto rules = RulesDigest(MakeUCharSpan(manifest));
    BOOST_CHECK_EQUAL(HexStr(rules), "7ea739c3993e11da2d30ce8111c0663b5c72ac33bb4d293cccd84fdac24e3fe9");
    const Register reg{7, "Regtest", uint256{ParseHex("eafb96f7901eddbcb5bca63d2492db06b6eafc645dfe4e275708935aacb8caa9")}, rules, 1, true};
    BOOST_CHECK(EncodeScript(reg) == Script("6a4c524c4950350101070752656774657374eafb96f7901eddbcb5bca63d2492db06b6eafc645dfe4e275708935aacb8caa97ea739c3993e11da2d30ce8111c0663b5c72ac33bb4d293cccd84fdac24e3fe9010001"));
    BOOST_CHECK(EncodeScript(Acknowledge{LifecycleId(Action::ACTIVATE, id, block, 1)}) ==
                Script("6a264c4950350103715d7bc14ddbb7a6b02d76987c923a81ca7733fc0a816b9585e3ac782ad82cde"));
    const uint256 retirement{ParseHex("2da2dfdb0c714fded32ef0b3eabe03c7cfaa2c83141fd7a5d879ebb038225535")};
    BOOST_CHECK(EncodeScript(Acknowledge{LifecycleId(Action::RETIRE, id, retirement, 1)}) ==
                Script("6a264c49503501038d9f2f1bb841beb8e16b294e524e95828a225d27b7ea166163ae9031d8820eb2"));
    BOOST_CHECK(TreasuryScript(id) == Script("b72033015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e077551"));
    BOOST_CHECK(DecodeTreasury(TreasuryScript(id)) == id);
    auto extra = TreasuryScript(id);
    extra << OP_TRUE;
    BOOST_CHECK(!DecodeTreasury(extra));

    const auto bundle_script = Script("6a4cb64c495035010533015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e07015277d0cd6d168f3e5450a87cbfa93ad01775c8b3c9406788f23f95bfea9593aa1863143c14c5166804bd19203356da136c985678cd4d27a1b8c63296049032620000000000000000991f0000220020e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca9356400ca9a3b0000000040420f000000000000ca9a3b0000000040420f0000000000");
    const auto decoded = DecodeScript(bundle_script);
    BOOST_REQUIRE(decoded && std::holds_alternative<Bundle>(*decoded));
    const auto& bundle = std::get<Bundle>(*decoded);
    BOOST_REQUIRE_EQUAL(bundle.entries.size(), 1U);
    const auto& entry = bundle.entries.front();
    BOOST_CHECK_EQUAL(HexStr(RequestId(id, entry.terms)), "5277d0cd6d168f3e5450a87cbfa93ad01775c8b3c9406788f23f95bfea9593aa");
    BOOST_CHECK_EQUAL(entry.terms.reference, 8089U);
    BOOST_CHECK_EQUAL(bundle.payout, 10 * COIN);
    BOOST_CHECK_EQUAL(bundle.fee, COIN / 100);
    const auto bid = BundleId(id, uint256{ParseHex("e69eb0742692902f5f3430f1a1b2e7359ed2645ef2320458c3d622ff0b9b41b2")}, 1);
    BOOST_CHECK_EQUAL(HexStr(bid), "cca6873273f349db4828ad398d18074c3241b472ace53adb2011c30ba0fd2c3e");
    const auto request = Request{id, entry.terms};
    const auto cancel = Cancel{id, entry.id};
    BOOST_CHECK_EQUAL(HexStr(EncodeMessage(request)), "4c495035010733015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e071863143c14c5166804bd19203356da136c985678cd4d27a1b8c63296049032620000000000000000991f0000220020e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca9356400ca9a3b0000000040420f0000000000");
    BOOST_CHECK_EQUAL(HexStr(EncodeMessage(cancel)), "4c495035010833015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e075277d0cd6d168f3e5450a87cbfa93ad01775c8b3c9406788f23f95bfea9593aa");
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
    BOOST_CHECK(!DecodeScript(Script("6a274c495035010633015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e0701")));
    auto bad = bundle_script;
    bad.back() ^= 1;
    BOOST_CHECK(!DecodeScript(bad));
    auto nonminimal = EncodeScript(Retire{id});
    nonminimal.insert(nonminimal.begin() + 1, OP_PUSHDATA1);
    BOOST_CHECK(!DecodeScript(nonminimal));
}

BOOST_AUTO_TEST_CASE(scan_budget_includes_ignored_bodies)
{
    const auto support = Script("6a474c495035010633015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e0701cca6873273f349db4828ad398d18074c3241b472ace53adb2011c30ba0fd2c3e");
    const auto oppose = Script("6a274c495035010633015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e0702");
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
