// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/regtestpq.h>

#include <chainparams.h>
#include <crypto/hmac_sha256.h>
#include <crypto/hmac_sha512.h>
#include <hash.h>
#include <key.h>
#include <random.h>
#include <script/descriptor.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <wallet/crypter.h>
#include <wallet/db.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>

#include <oqs/oqs.h>

namespace wallet {
namespace pq {
namespace {
using Bytes = std::vector<unsigned char>;

struct Record {
    Bytes bundle;
    Bytes ciphertext;
    uint256 mac;

    SERIALIZE_METHODS(Record, obj) { READWRITE(obj.bundle, obj.ciphertext, obj.mac); }
};

auto RecordKey(const CScript& script)
{
    return std::make_pair(std::string{"regtestpqkey1"}, script);
}

auto Scheme(uint8_t id)
{
    const char* name;
    switch (id) {
    case regtest_pq::ML_DSA_44: name = OQS_SIG_alg_ml_dsa_44; break;
    case regtest_pq::FALCON_512: name = OQS_SIG_alg_falcon_padded_512; break;
    default: throw std::runtime_error("Unsupported regtest hybrid");
    }
    std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)> scheme{OQS_SIG_new(name), OQS_SIG_free};
    if (!scheme) throw std::runtime_error("Regtest signature provider unavailable");
    return scheme;
}

/** Separate the encryption and authentication keys for each fresh public pair. */
struct RecordKeys {
    CKeyingMaterial encryption;
    CKeyingMaterial authentication;
    uint256 iv;

    RecordKeys(const CWallet& wallet, const CScript& script)
    {
        AssertLockHeld(wallet.cs_wallet);
        if (!Params().GetConsensus().regtest_pq || !wallet.HasEncryptionKeys() || wallet.IsLocked()) {
            throw std::runtime_error("Unlock an encrypted regtest wallet first");
        }
        const auto& master = wallet.GetEncryptionKey();
        iv = (TaggedHash("Litecoin/Regtest/PQ/Wallet/v1") << script).GetSHA256();
        CKeyingMaterial material(64);
        CHMAC_SHA512(master.data(), master.size()).Write(iv.data(), iv.size()).Finalize(material.data());
        encryption.assign(material.begin(), material.begin() + 32);
        authentication.assign(material.begin() + 32, material.end());
    }

    uint256 Mac(const Record& record) const
    {
        uint256 result;
        CHMAC_SHA256(authentication.data(), authentication.size())
            .Write(record.bundle.data(), record.bundle.size())
            .Write(record.ciphertext.data(), record.ciphertext.size()).Finalize(result.data());
        return result;
    }
};

Record ReadRecord(CWallet& wallet, const CScript& script)
{
    Record record;
    if (!wallet.GetDatabase().MakeBatch()->Read(RecordKey(script), record) || ParseKey(record.bundle).script != script) {
        throw std::runtime_error("Missing or invalid regtest key record");
    }
    return record;
}
} // namespace

Key ParseKey(const Bytes& data)
{
    for (const auto& format : regtest_pq::V4_FORMATS) {
        if (format.id != regtest_pq::ML_DSA_44 && format.id != regtest_pq::FALCON_512) continue;
        if (data.size() != 1 + format.key_size + 32 || data.front() != (format.id | regtest_pq::HYBRID)) continue;
        Bytes xonly(data.end() - 32, data.end());
        if (!XOnlyPubKey{xonly}.IsFullyValid()) throw std::invalid_argument("Invalid Schnorr key");
        HashWriter writer{TaggedHash("Litecoin/Regtest/PQ/Key")};
        writer.write(MakeByteSpan(data));
        const uint256 digest{writer.GetSHA256()};
        return {format, {data.begin() + 1, data.end() - 32}, std::move(xonly),
                CScript() << OP_4 << Bytes(digest.begin(), digest.end())};
    }
    throw std::invalid_argument("Expected a v4 ML-DSA-44 or padded Falcon-512 hybrid key");
}

Key Generate(CWallet& wallet, uint8_t suite)
{
    AssertLockHeld(wallet.cs_wallet);
    const auto scheme = Scheme(suite);
    CKey schnorr;
    schnorr.MakeNewKey(true);
    const XOnlyPubKey xonly{schnorr.GetPubKey()};
    Record record;
    record.bundle.resize(1 + scheme->length_public_key);
    record.bundle.front() = suite | regtest_pq::HYBRID;
    CKeyingMaterial secret(scheme->length_secret_key + 32);
    if (OQS_SIG_keypair(scheme.get(), record.bundle.data() + 1, secret.data()) != OQS_SUCCESS) {
        throw std::runtime_error("Regtest key generation failed");
    }
    std::copy(schnorr.begin(), schnorr.end(), secret.end() - 32);
    record.bundle.insert(record.bundle.end(), xonly.begin(), xonly.end());
    const auto key = ParseKey(record.bundle);
    const RecordKeys keys{wallet, key.script};
    if (!EncryptSecret(keys.encryption, secret, keys.iv, record.ciphertext)) {
        throw std::runtime_error("Regtest key encryption failed");
    }
    record.mac = keys.Mac(record);

    // Persist and check the sealed pair before exposing its address.
    if (!wallet.GetDatabase().MakeBatch()->Write(RecordKey(key.script), record, /*fOverwrite=*/false)) {
        throw std::runtime_error("Could not save regtest key");
    }
    wallet.GetDatabase().IncrementUpdateCounter();
    CheckDestination(wallet, key);
    FlatSigningProvider provider;
    std::string error;
    auto parsed = Parse("raw(" + HexStr(key.script) + ")", provider, error);
    if (!parsed) throw std::runtime_error(error);
    WalletDescriptor descriptor{std::move(parsed), static_cast<uint64_t>(GetTime()), 0, 1, 0};
    if (!wallet.AddWalletDescriptor(descriptor, provider, "Regtest hybrid", false)) {
        throw std::runtime_error("Could not register regtest descriptor");
    }
    return key;
}

std::vector<Key> List(CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<Key> result;
    for (auto* manager : wallet.GetAllScriptPubKeyMans()) {
        auto* desc = dynamic_cast<DescriptorScriptPubKeyMan*>(manager);
        if (!desc) continue;
        LOCK(desc->cs_desc_man);
        if (desc->GetWalletDescriptor().descriptor->IsRange()) continue;
        for (const auto& address : desc->GetScriptPubKeys()) {
            if (address.IsMWEB()) continue;
            const auto& script = address.GetScript();
            if (script.size() != 34 || script[0] != OP_4 || script[1] != 32) continue;
            result.push_back(ParseKey(ReadRecord(wallet, script).bundle));
        }
    }
    return result;
}

void CheckDestination(CWallet& wallet, const Key& key)
{
    Sign(wallet, key, (TaggedHash("Litecoin/Regtest/PQ/KeyCheck") << key.script).GetSHA256());
}

CScriptWitness Sign(CWallet& wallet, const Key& key, const uint256& sighash)
{
    AssertLockHeld(wallet.cs_wallet);
    const RecordKeys keys{wallet, key.script};
    const auto record = ReadRecord(wallet, key.script);
    const auto mac = keys.Mac(record);
    const auto scheme = Scheme(key.format.id);
    CKeyingMaterial secret;
    if (!TimingResistantEqual(Span<const unsigned char>{mac}, Span<const unsigned char>{record.mac}) ||
        !DecryptSecret(keys.encryption, record.ciphertext, keys.iv, secret) ||
        secret.size() != scheme->length_secret_key + 32) {
        throw std::runtime_error("Regtest key authentication failed");
    }

    CKey schnorr;
    schnorr.Set(secret.end() - 32, secret.end(), true);
    const auto program = Span<const unsigned char>{key.script}.subspan(2);
    HashWriter writer{TaggedHash("Litecoin/Regtest/PQ/Spend")};
    writer.write(MakeByteSpan(program));
    const auto message = (writer << sighash).GetSHA256();
    CScriptWitness witness;
    auto& stack = witness.stack;
    stack.emplace_back(scheme->length_signature);
    stack.emplace_back(record.bundle.begin(), record.bundle.end() - 32);
    stack.emplace_back(64);
    stack.push_back(key.xonly);
    size_t length{0};
    if (!schnorr.IsValid() || !schnorr.SignSchnorr(message, stack[2], nullptr, GetRandHash()) ||
        OQS_SIG_sign(scheme.get(), stack[0].data(), &length, message.data(), message.size(), secret.data()) != OQS_SUCCESS ||
        length != stack[0].size() || !regtest_pq::Verify(witness, program, sighash)) {
        throw std::runtime_error("Regtest hybrid signature self-check failed");
    }
    return witness;
}
} // namespace pq
} // namespace wallet
