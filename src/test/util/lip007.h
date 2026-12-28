// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_LIP007_H
#define BITCOIN_TEST_UTIL_LIP007_H

#include <consensus/lip007_chain.h>

#include <crypto/common.h>
#include <hash.h>
#include <key.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <string_view>

namespace lip007_test {
using namespace lip007;

constexpr uint32_t ACTIVATION{8065}, CREDIT{8089}, APPROVAL{60690}, PAYMENT{60691};
constexpr CAmount INITIAL{100 * COIN}, DEBIT{1'001'000'000};

inline uint256 Ref(uint32_t height, bool fork = false)
{
    if (!fork && height == CREDIT) return uint256{ParseHex("958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f9")};
    uint256 hash;
    WriteLE32(hash.begin(), height);
    hash.data()[4] = fork && height >= CREDIT;
    return hash;
}

inline Bytes Sign(const uint256& registration, uint8_t key_id, uint64_t sequence, CAmount fee, const Bytes& payload)
{
    std::array<unsigned char, 32> secret{};
    secret.back() = key_id;
    CKey key;
    key.Set(secret.begin(), secret.end(), true);
    const auto pubkey = key.GetPubKey();
    Bytes tx;
    CVectorWriter out{SER_NETWORK, 0, tx, 0};
    out << uint8_t{1} << registration;
    out.write(MakeByteSpan(pubkey));
    out << sequence << fee << static_cast<uint16_t>(payload.size());
    out.write(MakeByteSpan(payload));
    Bytes signature;
    BOOST_REQUIRE(key.Sign(Hash(std::string_view{"LIP7/regtest/sign"}, tx), signature));
    out << static_cast<uint8_t>(signature.size());
    out.write(MakeByteSpan(signature));
    return tx;
}

inline Bytes Send(const uint256& recipient, CAmount amount)
{
    Bytes payload;
    CVectorWriter{SER_NETWORK, 0, payload, 0, uint8_t{0}, recipient, amount};
    return payload;
}

struct ForkFixture : BasicTestingSetup {
    const uint256 network{ParseHex("f916c456fc51df627885d7d674ed02dc88a225adb3f02ad13eb4938ff3270853")};
    const uint256 registration{ParseHex("1db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e7998577")};
    const uint256 owner{ParseHex("1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262")};
    const uint256 miner{ParseHex("b2bdf88daa94f78127b885d6e96e04c2a438d04e2c3d7dcb335c561caeca2467")};
    const uint256 bundle_id{ParseHex("a8955f6b06291adaca2acab24cdf56274645c3d3013720c0aa532b969aa5834b")};
    // The signed request, v3 auxiliary solution and registration come from vectors.json.
    const Bytes aux = ParseHex(
        "0100011db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e799857701000000d7a9d7fffaab69d7089426c1c8c69500c5"
        "32714adf7b262ec62cecf575dc8c3e991f0000958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f93c00000000"
        "000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f08fe1e74b76bbb6288b87cf505be2a076469225db7"
        "2a6811c7c14041906dc345b2bdf88daa94f78127b885d6e96e04c2a438d04e2c3d7dcb335c561caeca2467e8030000000000000000000000"
        "0000000100000020010000011db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e79985770279be667ef9dcbbac55a062"
        "95ce870b07029bfcdb2dce28d959f2815b16f817980000000000000000e80300000000000085004c49503501071db1b6df9e4b6e318c599f"
        "310b125fe56b2fd07c9b3c082c2c255147e79985771863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262000000"
        "0000000000991f0000220020e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca9356400ca9a3b0000000040420f00"
        "0000000046304402201eae299b0765e8eea4aa356149df88325eebd5ad5e444c8cf9ad557d545d6919022003069e9abab53fcee328399bad"
        "9e702568b5abfc27a50095ace06d4fb40f5abf00000020958219cecbc72f2a8613b424a3e5bcc164380b0d7c338b152b9c7fcfaf9c22f9aa"
        "e48e8f0eb5d856c48a39f1d5924e2c945ab7deb9554b1e89417a66895f58e479000000ffff7f200000000085000000020000000100000000"
        "00000000000000000000000000000000000000000000000000000000ffffffff03029a1fffffffff010000000000000000466a444c495037"
        "1db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e7998577635ac864f89a6015ed2da3f3c4ab9f15d1268f5ea73846b0"
        "4704888e395247ad0000000000");
    const Block auxiliary = DecodeBlock(aux).value();
    const Bytes request = auxiliary.transactions.at(0);
    const std::shared_ptr<const lip005::Bundle> bundle = MakeBundle();
    Chain chain = Instance();

    std::shared_ptr<const lip005::Bundle> MakeBundle() const
    {
        const auto tx = DecodeTransaction(request, registration).value();
        const auto& t = std::get<lip005::Request>(tx.action).terms;
        return std::make_shared<const lip005::Bundle>(lip005::Bundle{
            registration, {{lip005::RequestId(registration, t), t}}, t.net, t.share});
    }

    lip005::State ActivationState() const
    {
        lip005::State activation;
        auto& reg = activation.registrations[registration];
        reg.proposal = lip005::Register{7, "Regtest",
            uint256{ParseHex("d7a9d7fffaab69d7089426c1c8c69500c532714adf7b262ec62cecf575dc8c3e")},
            uint256{ParseHex("52c16d6f14cbe2c3dafc2b3b60ef175498e01e52303bd4fc9b2e24ad2e519c97")}, 1, true};
        reg.status = lip005::Status::ACTIVE;
        reg.origin = {uint256{ParseHex("9e5adff48121c5ff038ed3d00ae338fc0de6376ebe764fea7db1c306d6f02666")}, 1, 1};
        reg.activation = Ref(ACTIVATION);
        reg.activation_height = ACTIVATION;
        return activation;
    }

    Chain Instance() const
    {
        return Chain::Create(ProfileSpec::Regtest(network), registration, ActivationState()).value();
    }

    LitecoinSnapshot At(uint32_t tip, bool fork = false) const
    {
        const ActiveReference active = [tip, fork](uint32_t h, const uint256& hash) {
            return h <= tip && hash == Ref(h, fork);
        };
        const PegReader reader = [this, fork](const uint256& reg, uint32_t h) {
            PegBlock block;
            block.registration = reg;
            block.height = h;
            block.previous = Ref(h - 1, fork);
            block.hash = Ref(h, fork);
            block.escrow = INITIAL;
            if (h == ACTIVATION + 1) block.operations.emplace_back(DepositCredit{COutPoint{uint256{4}, 0}, owner, INITIAL});
            if (h > CREDIT && h < PAYMENT) block.live.emplace(bundle_id, bundle);
            if (h == APPROVAL) block.authorized = bundle_id;
            if (h == PAYMENT) block.operations.emplace_back(Settlement{bundle_id});
            if (h >= PAYMENT) block.escrow -= DEBIT;
            return block;
        };
        return {tip, Ref(tip, fork), active, reader};
    }

    Block Mine(const Branch& parent, const LitecoinSnapshot& snapshot, uint64_t time,
               const Transactions& txs = {}, CAmount fee = 0) const
    {
        Block block;
        block.transactions = txs;
        auto& h = block.header;
        h.registration = registration;
        h.height = parent.tip.height + 1;
        h.previous = parent.tip.id;
        h.time = time;
        h.reference_height = snapshot.height;
        h.reference = snapshot.hash;
        h.target = NextTarget(chain.GetProfile(), parent.tip).value();
        h.commitment = TransactionCommitment(txs);
        h.miner = miner;
        h.fees = fee;
        ChainTip unused;
        for (h.nonce = 0; h.nonce < 1000; ++h.nonce) {
            if (CheckWork(block, chain.GetProfile(), parent.tip, snapshot.active, time, unused) == ProofStatus::VALID) {
                return block;
            }
        }
        BOOST_FAIL("Could not solve synthetic regtest block");
        return {};
    }
};

} // namespace lip007_test

#endif // BITCOIN_TEST_UTIL_LIP007_H
