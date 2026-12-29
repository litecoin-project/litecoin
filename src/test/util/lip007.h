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

constexpr uint32_t ACTIVATION{8065}, CREDIT{8089}, APPROVAL{42650}, PAYMENT{42651};
constexpr CAmount INITIAL{100 * COIN}, DEBIT{1'001'000'000};

inline uint256 Ref(uint32_t height, bool fork = false)
{
    if (!fork && height == CREDIT) return uint256{ParseHex("84fa9ffdbc8954d962fa2ba00daaf601faaa01d309dea758409efd3e65c62d5e")};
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
    const uint256 registration{ParseHex("33015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e07")};
    const uint256 owner{ParseHex("1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262")};
    const uint256 miner{ParseHex("b2bdf88daa94f78127b885d6e96e04c2a438d04e2c3d7dcb335c561caeca2467")};
    const uint256 bundle_id{ParseHex("cca6873273f349db4828ad398d18074c3241b472ace53adb2011c30ba0fd2c3e")};
    // The signed request, v3 auxiliary solution and registration come from vectors.json.
    const Bytes aux = ParseHex(
        "01000133015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e0701000000eafb96f7901eddbcb5bca63d2492db06b6"
        "eafc645dfe4e275708935aacb8caa9991f000084fa9ffdbc8954d962fa2ba00daaf601faaa01d309dea758409efd3e65c62d5e3c00000000"
        "000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fa47073d404a8178d2a1942adaddfb58694d876a314"
        "50e44e714aa7a70d5120fdb2bdf88daa94f78127b885d6e96e04c2a438d04e2c3d7dcb335c561caeca2467e8030000000000000000000000"
        "00000001000000210100000133015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e070279be667ef9dcbbac55a062"
        "95ce870b07029bfcdb2dce28d959f2815b16f817980000000000000000e80300000000000085004c495035010733015f2b58bd61f3400730"
        "de1c4e12ca74757d9c6e72741b1e5077e4ee630e071863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262000000"
        "0000000000991f0000220020e19dcba1a5f40b4fe87866d5c275544c26d624e3e54af613b7cb74857ca9356400ca9a3b0000000040420f00"
        "00000000473045022100d57701a65cca7203e276dcbed8b77feda69ee26166a6893aba2bef86003028cd02204373f1372a8b7e8d2a6f6385"
        "646e09709f183c93510a924619a7a4c7f1dc43640000002084fa9ffdbc8954d962fa2ba00daaf601faaa01d309dea758409efd3e65c62d5e"
        "2bab8e0807fead22659c4fb39a21dd52a78cd3474489c64abf89f286e842a65279000000ffff7f2001000000850000000200000001000000"
        "0000000000000000000000000000000000000000000000000000000000ffffffff03029a1fffffffff010000000000000000466a444c4950"
        "3733015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e0794078eaf9a16384d2cfd8b0a0bc24be76f885873f3fb31"
        "fbea34fd3a5a9483ba0000000000");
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
            uint256{ParseHex("eafb96f7901eddbcb5bca63d2492db06b6eafc645dfe4e275708935aacb8caa9")},
            uint256{ParseHex("7ea739c3993e11da2d30ce8111c0663b5c72ac33bb4d293cccd84fdac24e3fe9")}, 1, true};
        reg.status = lip005::Status::ACTIVE;
        reg.origin = {uint256{ParseHex("b237f9f0699d5955ffc2f79dddaa00ae862aecfd4bed9a50ac1a3cd1ded00207")}, 1, 1};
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
