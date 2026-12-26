// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip007.h>

#include <crypto/common.h>
#include <crypto/scrypt.h>
#include <hash.h>
#include <streams.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace {
using namespace lip007;

// Frozen v3 serialization from doc/lips/vectors.json, in raw wire order.
constexpr auto NATIVE =
    "0100001db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e799857701000000d7a9d7fffaab69d7089426c1c8c69500c5"
    "32714adf7b262ec62cecf575dc8c3e991f0000958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f93c00000000"
    "000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f08fe1e74b76bbb6288b87cf505be2a076469225db7"
    "2a6811c7c14041906dc345b2bdf88daa94f78127b885d6e96e04c2a438d04e2c3d7dcb335c561caeca2467e8030000000000000000000000"
    "0000000100000020010000011db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e79985770279be667ef9dcbbac55a062"
    "95ce870b07029bfcdb2dce28d959f2815b16f817980000000000000000e80300000000000085004c49503501071db1b6df9e4b6e318c599f"
    "310b125fe56b2fd07c9b3c082c2c255147e79985771863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262000000"
    "0000000000991f0000220020e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca9356400ca9a3b0000000040420f00"
    "0000000046304402201eae299b0765e8eea4aa356149df88325eebd5ad5e444c8cf9ad557d545d6919022003069e9abab53fcee328399bad"
    "9e702568b5abfc27a50095ace06d4fb40f5abf";
constexpr auto AUX =
    "0100011db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e7998577020000003b8be69563583de7eedde4063ecf13d3e9"
    "cfee49f7acd4699759085bb754be72991f0000958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f97800000000"
    "000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f6aca2c583da92aaddc3d9b6eeeb5e31cfc17220f1e"
    "3c0dbc98cc135c662535b5b2bdf88daa94f78127b885d6e96e04c2a438d04e2c3d7dcb335c561caeca246700000000000000000000000000"
    "0000000000000000000020958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f945fd1508f2a3f17981b3849d22"
    "a0a17cf930aa1412dcc662ce4b0d648765bdfc79000000ffff7f200100000085000000020000000100000000000000000000000000000000"
    "00000000000000000000000000000000ffffffff03029a1fffffffff010000000000000000466a444c4950371db1b6df9e4b6e318c599f31"
    "0b125fe56b2fd07c9b3c082c2c255147e79985773b2abb794779abf7282512be78734ebad45c26dfa965f5d24d8a2daf7ce062da00000000"
    "00";
constexpr auto COMBINED =
    "0100011db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e799857701000000d7a9d7fffaab69d7089426c1c8c69500c5"
    "32714adf7b262ec62cecf575dc8c3e991f0000958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f93c00000000"
    "000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f08fe1e74b76bbb6288b87cf505be2a076469225db7"
    "2a6811c7c14041906dc345b2bdf88daa94f78127b885d6e96e04c2a438d04e2c3d7dcb335c561caeca2467e8030000000000000000000000"
    "0000000100000020010000011db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e79985770279be667ef9dcbbac55a062"
    "95ce870b07029bfcdb2dce28d959f2815b16f817980000000000000000e80300000000000085004c49503501071db1b6df9e4b6e318c599f"
    "310b125fe56b2fd07c9b3c082c2c255147e79985771863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262000000"
    "0000000000991f0000220020e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca9356400ca9a3b0000000040420f00"
    "0000000046304402201eae299b0765e8eea4aa356149df88325eebd5ad5e444c8cf9ad557d545d6919022003069e9abab53fcee328399bad"
    "9e702568b5abfc27a50095ace06d4fb40f5abf00000020958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f9bd"
    "90a242b6cea5813e39d99acc6aba4cd33f0b181bd2a8f45ee9cac04b2c7f219a105465ffff7f200100000010010000020000000100000000"
    "00000000000000000000000000000000000000000000000000000000ffffffff03029a1fffffffff041027000000000000220020b2bdf88d"
    "aa94f78127b885d6e96e04c2a438d04e2c3d7dcb335c561caeca24670000000000000000286a264c49503501021db1b6df9e4b6e318c599f"
    "310b125fe56b2fd07c9b3c082c2c255147e79985770000000000000000466a444c4950371db1b6df9e4b6e318c599f310b125fe56b2fd07c"
    "9b3c082c2c255147e7998577635ac864f89a6015ed2da3f3c4ab9f15d1268f5ea73846b04704888e395247ad0000000000000000266a24aa"
    "21a9ed20514f741c1fd692ed1cdd33fcd24fe7519294f87142b7b59fe643a85976572e000000000199b14f830c0bd5718c4090810dc622af"
    "4b98bb94cd47ba5f1c44d8d3e0c19e61";
constexpr auto ALTERNATE_PROOF =
    "00000020958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f9aae48e8f0eb5d856c48a39f1d5924e2c945ab7de"
    "b9554b1e89417a66895f58e479000000ffff7f20000000008500000002000000010000000000000000000000000000000000000000000000"
    "000000000000000000ffffffff03029a1fffffffff010000000000000000466a444c4950371db1b6df9e4b6e318c599f310b125fe56b2fd0"
    "7c9b3c082c2c255147e7998577635ac864f89a6015ed2da3f3c4ab9f15d1268f5ea73846b04704888e395247ad0000000000";

struct V3 {
    const uint256 limit{uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")};
    const uint256 registration{ParseHex("1db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e7998577")};
    const uint256 reference{ParseHex("958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f9")};
    const uint256 activation{1};
    const uint256 genesis_id{ParseHex("d7a9d7fffaab69d7089426c1c8c69500c532714adf7b262ec62cecf575dc8c3e")};
    const Profile profile{registration, 1, true, limit, limit, 60, 60};
    const ChainTip genesis{genesis_id, 0, 8065, activation, 0, {}, 0, 0};
    const ActiveReference active = [this](uint32_t height, const uint256& hash) {
        return (height == 8065 && hash == activation) || (height == 8089 && hash == reference);
    };
};

BOOST_FIXTURE_TEST_SUITE(lip007_tests, V3)

BOOST_AUTO_TEST_CASE(v3_native_then_auxiliary)
{
    const auto native = DecodeBlock(ParseHex(NATIVE));
    const auto aux = DecodeBlock(ParseHex(AUX));
    BOOST_REQUIRE(native && aux);
    BOOST_CHECK(EncodeBlock(*native) == ParseHex(NATIVE));
    BOOST_CHECK(EncodeBlock(*aux) == ParseHex(AUX));
    BOOST_CHECK_EQUAL(GetSerializeSize(native->header), HEADER_SIZE);
    BOOST_CHECK_EQUAL(HexStr(native->header.GetID()), "3b8be69563583de7eedde4063ecf13d3e9cfee49f7acd4699759085bb754be72");
    BOOST_CHECK_EQUAL(HexStr(aux->header.GetID()), "3b2abb794779abf7282512be78734ebad45c26dfa965f5d24d8a2daf7ce062da");
    BOOST_CHECK_EQUAL(native->header.fees, 1000);
    BOOST_CHECK_EQUAL(aux->header.fees, 0);
    ChainTip first, second;
    BOOST_REQUIRE(CheckWork(*native, profile, genesis, active, 0, first) == ProofStatus::VALID);
    BOOST_REQUIRE(CheckWork(*aux, profile, first, active, 0, second) == ProofStatus::VALID);
    BOOST_CHECK(first.chainwork == 2 && second.chainwork == 4);
    BOOST_CHECK_EQUAL(second.epoch_start_time, first.time);
    BOOST_CHECK(BetterTip(second, first));

    // The negative examples change only the nonce and branch depth respectively.
    auto raw = ParseHex(NATIVE);
    raw[219] ^= 1;
    const auto weak = DecodeBlock(raw);
    BOOST_REQUIRE(weak);
    ChainTip unchanged = second;
    BOOST_CHECK(CheckWork(*weak, profile, genesis, active, 0, unchanged) == ProofStatus::INVALID);
    BOOST_CHECK(unchanged.id == second.id);
    raw = ParseHex(AUX);
    raw.back() ^= 1;
    BOOST_CHECK(!DecodeBlock(raw));

    // An active child reference cannot repair a displaced parent.
    const ActiveReference displaced = [this](uint32_t, const uint256& hash) { return hash == reference; };
    BOOST_CHECK(CheckWork(*native, profile, genesis, displaced, 0, unchanged) == ProofStatus::DEFERRED);
    auto no_aux = profile;
    no_aux.aux = false;
    BOOST_CHECK(CheckWork(*aux, no_aux, first, active, 0, unchanged) == ProofStatus::INVALID);
    auto wrong_target = profile;
    wrong_target.initial_target = uint256{1};
    BOOST_CHECK(CheckWork(*native, wrong_target, genesis, active, 0, unchanged) == ProofStatus::INVALID);
}

BOOST_AUTO_TEST_CASE(combined_and_alternative_proofs)
{
    auto raw = ParseHex(COMBINED);
    const auto combined = DecodeBlock(raw);
    BOOST_REQUIRE(combined && combined->proof);
    BOOST_CHECK(EncodeBlock(*combined) == raw);
    BOOST_CHECK_EQUAL(combined->proof->coinbase.size(), 272U);
    BOOST_REQUIRE_EQUAL(combined->proof->siblings.size(), 1U);
    BOOST_CHECK_EQUAL(HexStr(combined->header.GetID()), "635ac864f89a6015ed2da3f3c4ab9f15d1268f5ea73846b04704888e395247ad");
    ChainTip first, second;
    raw.back() ^= 1;
    const auto bad = DecodeBlock(raw);
    BOOST_REQUIRE(bad);
    BOOST_CHECK(CheckWork(*bad, profile, genesis, active, 0, first) == ProofStatus::INVALID);
    BOOST_CHECK(first.chainwork == 0);
    BOOST_REQUIRE(CheckWork(*combined, profile, genesis, active, 0, first) == ProofStatus::VALID);

    // Replace only the auxiliary proof, leaving the child and transaction intact.
    raw.resize(HEADER_SIZE + 8 + combined->transactions.at(0).size());
    const auto alternate = ParseHex(ALTERNATE_PROOF);
    raw.insert(raw.end(), alternate.begin(), alternate.end());
    const auto simple = DecodeBlock(raw);
    BOOST_REQUIRE(simple);
    BOOST_REQUIRE(CheckWork(*simple, profile, genesis, active, 0, second) == ProofStatus::VALID);
    BOOST_CHECK(first.id == second.id && !BetterTip(second, first));
    BOOST_CHECK(first.chainwork == 2 && second.chainwork == 2);
    auto changed = *simple;
    changed.proof->parent[4] ^= 1;
    BOOST_CHECK(CheckWork(changed, profile, genesis, active, 0, second) == ProofStatus::INVALID);
}

// Rebuild the Merkle root and solve the easy parent target so rejection
// isolates the stripped coinbase rules rather than unrelated proof errors.
void ResetCoinbase(AuxProof& proof, const Bytes& bytes)
{
    proof.coinbase = bytes;
    proof.siblings.clear();
    const auto root = Hash(bytes);
    std::copy(root.begin(), root.end(), proof.parent.begin() + 36);
    uint256 digest;
    for (uint32_t i = 0; i < 1000; ++i) {
        WriteLE32(proof.parent.data() + 76, i);
        scrypt_1024_1_1_256(reinterpret_cast<const char*>(proof.parent.data()), reinterpret_cast<char*>(digest.data()));
        if (digest.data()[31] < 128) return;
    }
    BOOST_FAIL("No regtest parent solution");
}

BOOST_AUTO_TEST_CASE(stripped_coinbase)
{
    const auto decoded = DecodeBlock(ParseHex(COMBINED));
    BOOST_REQUIRE(decoded && decoded->proof);
    auto block = *decoded;
    auto& proof = *block.proof;
    const auto script = CommitmentScript(block.header);
    auto check = [&](const Bytes& bytes, ProofStatus expected) {
        ResetCoinbase(proof, bytes);
        ChainTip tip;
        BOOST_CHECK(CheckWork(block, profile, genesis, active, 0, tip) == expected);
    };
    auto coinbase = [&](const std::vector<CScript>& outputs) {
        Bytes bytes;
        CVectorWriter out{SER_NETWORK, 0, bytes, 0};
        out << uint32_t{2} << uint8_t{1} << uint256{} << uint32_t{0xffffffff} << Bytes{1, 2} << uint32_t{0xffffffff};
        WriteCompactSize(out, outputs.size());
        for (const auto& output : outputs) out << uint64_t{0} << output;
        out << uint32_t{0};
        return bytes;
    };
    auto other = script;
    other[6] ^= 1;
    check(coinbase({other, script}), ProofStatus::VALID);
    check(coinbase({other}), ProofStatus::INVALID);
    check(coinbase({script, script}), ProofStatus::INVALID);
    auto trailing = script;
    trailing << OP_TRUE;
    check(coinbase({script, trailing}), ProofStatus::INVALID);
    auto bytes = coinbase({script});
    bytes[49] = 1; // First output value.
    check(bytes, ProofStatus::INVALID);
    bytes = coinbase({script});
    bytes.insert(bytes.begin() + 4, 0); // Witness marker and flag.
    check(bytes, ProofStatus::INVALID);
    bytes = coinbase({script});
    bytes[4] = 253;
    bytes.insert(bytes.begin() + 5, {1, 0}); // Nonminimal input count.
    check(bytes, ProofStatus::INVALID);
}

BOOST_AUTO_TEST_CASE(header_time_and_sha256d)
{
    const uint256 maximum{Bytes(32, 0xff)};
    Profile sha{registration, 2, false, maximum, maximum, 60, 60};
    Block block;
    auto& h = block.header;
    h.registration = registration;
    h.height = 1;
    h.previous = genesis_id;
    h.reference_height = 8065;
    h.reference = activation;
    h.target = maximum;
    h.time = 7201;
    h.commitment = TransactionCommitment({});
    ChainTip tip;
    BOOST_CHECK(CheckWork(block, sha, genesis, active, 0, tip) == ProofStatus::DEFERRED);
    BOOST_REQUIRE(CheckWork(block, sha, genesis, active, 1, tip) == ProofStatus::VALID);
    BOOST_CHECK(tip.chainwork == 1);
    h.time = 0;
    BOOST_CHECK(CheckWork(block, sha, genesis, active, 1, tip) == ProofStatus::INVALID);
    h.time = 60;
    sha.aux = true;
    BOOST_CHECK(CheckWork(block, sha, genesis, active, 1, tip) == ProofStatus::INVALID);
    sha.aux = false;
    sha.algorithm = 3;
    BOOST_CHECK(CheckWork(block, sha, genesis, active, 1, tip) == ProofStatus::INVALID);
}

BOOST_AUTO_TEST_CASE(retarget_and_chainwork)
{
    const uint256 maximum{Bytes(32, 0xff)};
    const uint256 half{uint256S("3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")};
    ChainTip parent;
    parent.target = limit;
    parent.height = 59;
    parent.epoch_start_time = 60;
    parent.time = 1800;
    BOOST_CHECK(NextTarget(profile, parent) == limit);
    parent.height = 60;
    parent.time = 1830;
    BOOST_CHECK(NextTarget(profile, parent) == half);
    parent.time = 3600;
    BOOST_CHECK(NextTarget(profile, parent) == limit);
    parent.target = uint256{100};
    parent.time = 119;
    BOOST_CHECK(NextTarget(profile, parent) == uint256{25});
    parent.target = uint256{1};
    BOOST_CHECK(NextTarget(profile, parent) == uint256{1});
    parent.time = std::numeric_limits<uint64_t>::max();
    BOOST_CHECK(NextTarget(profile, parent) == uint256{4});
    parent.target = limit;
    BOOST_CHECK(NextTarget(profile, parent) == limit);
    parent.height = std::numeric_limits<uint32_t>::max();
    BOOST_CHECK(!NextTarget(profile, parent));
    auto invalid = profile;
    invalid.epoch = 1;
    BOOST_CHECK(!NextTarget(invalid, genesis));
    invalid.epoch = 4;
    invalid.spacing = 1;
    BOOST_CHECK(!NextTarget(invalid, genesis));

    BOOST_CHECK(BlockWork(maximum) == 1);
    BOOST_CHECK(BlockWork(uint256{1}) * 2 == (Work{1} << 256));
    BOOST_CHECK_THROW(BlockWork(uint256{}), std::invalid_argument);
    ChainTip a, b;
    a.id.begin()[31] = 1;
    b.id.begin()[0] = 1;
    a.chainwork = b.chainwork = Work{1} << 256;
    BOOST_CHECK(BetterTip(a, b)); // Compare raw IDs, not numeric magnitude.
    b.chainwork += 1;
    BOOST_CHECK(BetterTip(b, a));
}

BOOST_AUTO_TEST_CASE(framing_limits)
{
    const auto native = DecodeBlock(ParseHex(NATIVE));
    BOOST_REQUIRE(native);
    Block block = *native;
    auto& txs = block.transactions;
    txs.clear();
    for (unsigned char i = 0; i < 39; ++i) txs.emplace_back(MAX_TRANSACTION_BYTES, i);
    txs.emplace_back(MAX_BLOCK_BYTES - HEADER_SIZE - 4 - 40 * 4 - 39 * MAX_TRANSACTION_BYTES, 39);
    block.header.commitment = TransactionCommitment(txs);
    auto raw = EncodeBlock(block);
    BOOST_REQUIRE_EQUAL(raw.size(), MAX_BLOCK_BYTES);
    BOOST_CHECK(DecodeBlock(raw));
    raw.push_back(0);
    BOOST_CHECK(!DecodeBlock(raw));
    txs.back().push_back(0);
    BOOST_CHECK_THROW(TransactionCommitment(txs), std::invalid_argument);

    txs.clear();
    for (uint32_t i = 0; i < MAX_TRANSACTIONS; ++i) {
        txs.emplace_back(4);
        WriteLE32(txs.back().data(), i);
    }
    block.header.commitment = TransactionCommitment(txs);
    raw = EncodeBlock(block);
    BOOST_CHECK(DecodeBlock(raw));
    WriteLE32(raw.data() + HEADER_SIZE, MAX_TRANSACTIONS + 1);
    BOOST_CHECK(!DecodeBlock(raw));
    txs.emplace_back(1);
    BOOST_CHECK_THROW(TransactionCommitment(txs), std::invalid_argument);
    txs = {{1}, {1}};
    BOOST_CHECK_THROW(TransactionCommitment(txs), std::invalid_argument);

    raw = ParseHex(NATIVE);
    raw.back() ^= 1; // Invalid body, same child ID.
    BOOST_CHECK(!DecodeBlock(raw));
    raw = ParseHex(NATIVE);
    raw.push_back(0);
    BOOST_CHECK(!DecodeBlock(raw));
    raw = ParseHex(COMBINED);
    for (size_t i = 0; i < raw.size(); ++i) {
        BOOST_CHECK(!DecodeBlock(Span<const unsigned char>{raw}.first(i)));
    }
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace
