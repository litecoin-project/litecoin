// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/regtestpq.h>

#include <chainparams.h>
#include <crypto/common.h>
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

#include <mutex>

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

namespace {
/** liboqs 0.17.0 consumes one seed per keypair. Signing always uses fresh randomness. */
struct KeygenRequest {
    Span<const unsigned char> seed;
    bool consumed{false};
    bool failed{false};
};

thread_local KeygenRequest* active_keygen{nullptr};

void WalletRandomBytes(uint8_t* out, size_t size)
{
    if (active_keygen) {
        if (!active_keygen->consumed && size == active_keygen->seed.size()) {
            std::copy(active_keygen->seed.begin(), active_keygen->seed.end(), out);
            active_keygen->consumed = true;
            return;
        }
        active_keygen->failed = true;
    }
    while (size) {
        const size_t count = std::min<size_t>(32, size);
        GetStrongRandBytes({out, count});
        size -= count;
        out += count;
    }
}

/** Bind only this thread's synchronous key generation call to the recovery seed. */
class ScopedKeygen {
public:
    explicit ScopedKeygen(KeygenRequest& request)
    {
        if (active_keygen) throw std::runtime_error("Nested regtest key generation");
        active_keygen = &request;
    }
    ~ScopedKeygen() { active_keygen = nullptr; }
    ScopedKeygen(const ScopedKeygen&) = delete;
    ScopedKeygen& operator=(const ScopedKeygen&) = delete;
};

CKeyingMaterial Expand(const CKeyingMaterial& key, const std::string& path, size_t size)
{
    CKeyingMaterial result(64);
    CHMAC_SHA512(key.data(), key.size())
        .Write(reinterpret_cast<const unsigned char*>(path.data()), path.size()).Finalize(result.data());
    result.resize(size);
    return result;
}

/** Match the Restore/v1 receive path used by the independent signer fixtures. */
Key Derive(const CKeyingMaterial& root, uint8_t suite, uint32_t index, Record& record, CKeyingMaterial& secret)
{
    const auto scheme = Scheme(suite);
    std::string path{"Litecoin/Regtest/PQ/Restore/v1"};
    path.push_back(static_cast<char>(suite | regtest_pq::HYBRID));
    path.push_back(0);
    unsigned char position[4];
    WriteBE32(position, index);
    path.append(reinterpret_cast<const char*>(position), sizeof(position));
    const auto scalar = Expand(root, path + "/schnorr", 32);
    CKey schnorr;
    schnorr.Set(scalar.begin(), scalar.end(), true);
    if (!schnorr.IsValid()) throw std::runtime_error("Invalid regtest Schnorr scalar");
    const XOnlyPubKey xonly{schnorr.GetPubKey()};
    record.bundle.resize(1 + scheme->length_public_key);
    record.bundle.front() = suite | regtest_pq::HYBRID;
    secret.resize(scheme->length_secret_key + 32);
    const auto seed = Expand(root, path + "/pq", suite == regtest_pq::ML_DSA_44 ? 32 : 48);
    KeygenRequest request{seed};
    {
        ScopedKeygen scoped{request};
        if (OQS_SIG_keypair(scheme.get(), record.bundle.data() + 1, secret.data()) != OQS_SUCCESS ||
            !request.consumed || request.failed) {
            throw std::runtime_error("Incompatible regtest key generator");
        }
    }
    std::copy(scalar.begin(), scalar.end(), secret.end() - 32);
    record.bundle.insert(record.bundle.end(), xonly.begin(), xonly.end());
    return ParseKey(record.bundle);
}

CKeyingMaterial RecoveryRoot(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!Params().GetConsensus().regtest_pq || !wallet.HasEncryptionKeys() || wallet.IsLocked()) {
        throw std::runtime_error("Unlock an encrypted regtest wallet first");
    }
    static const bool compatible = [] {
        CKeyingMaterial fixture(32);
        for (size_t i = 0; i < fixture.size(); ++i) fixture[i] = i;
        for (uint8_t suite : {regtest_pq::ML_DSA_44, regtest_pq::FALCON_512}) {
            Record record;
            CKeyingMaterial secret;
            const auto key = Derive(fixture, suite, 0, record, secret);
            const auto expected = suite == regtest_pq::ML_DSA_44 ?
                "d07df2760a133651b423d6fcc57fca1f40c89f8ac4a4431392cfff4c715c337f" :
                "07e15b0cc208d3bc24896267ea111dfec4a2f6e46c069620d958bcfa18b6dbb0";
            if (HexStr(Span<const unsigned char>{key.script}.subspan(2)) != expected) return false;
        }
        return true;
    }();
    if (!compatible) throw std::runtime_error("Regtest provider failed recovery vectors");
    return Expand(wallet.GetEncryptionKey(), "Litecoin/Regtest/PQ/WalletRoot/v1", 32);
}

auto PositionKey(uint8_t suite)
{
    return std::make_pair(std::string{"regtestpqnext1"}, suite);
}

uint32_t NextPosition(CWallet& wallet, uint8_t suite)
{
    auto batch = wallet.GetDatabase().MakeBatch();
    uint32_t index{0};
    if (batch->Exists(PositionKey(suite)) && !batch->Read(PositionKey(suite), index)) {
        throw std::runtime_error("Unreadable regtest address position");
    }
    return index;
}

void Advance(CWallet& wallet, uint8_t suite, uint32_t next)
{
    if (!wallet.GetDatabase().MakeBatch()->Write(PositionKey(suite), next)) {
        throw std::runtime_error("Could not save regtest address position");
    }
    wallet.GetDatabase().IncrementUpdateCounter();
}

/** Never replace an existing key record during recovery. */
Key Store(CWallet& wallet, const CKeyingMaterial& root, uint8_t suite, uint32_t index, bool recover)
{
    Record record;
    CKeyingMaterial secret;
    const auto key = Derive(root, suite, index, record, secret);
    if (wallet.GetDatabase().MakeBatch()->Exists(RecordKey(key.script))) {
        if (!recover) throw std::runtime_error("Regtest address already exists. Recover the wallet first");
        CheckDestination(wallet, key);
        if (wallet.IsMine(GenericAddress(key.script))) return key;
    } else {
        const RecordKeys keys{wallet, key.script};
        if (!EncryptSecret(keys.encryption, secret, keys.iv, record.ciphertext)) {
            throw std::runtime_error("Regtest key encryption failed");
        }
        record.mac = keys.Mac(record);
        if (!wallet.GetDatabase().MakeBatch()->Write(RecordKey(key.script), record, /*fOverwrite=*/false)) {
            throw std::runtime_error("Could not save regtest key");
        }
        wallet.GetDatabase().IncrementUpdateCounter();
        CheckDestination(wallet, key);
    }
    FlatSigningProvider provider;
    std::string error;
    auto parsed = Parse("raw(" + HexStr(key.script) + ")", provider, error);
    if (!parsed) throw std::runtime_error(error);
    WalletDescriptor descriptor{std::move(parsed), recover ? 1 : static_cast<uint64_t>(GetTime()), 0, 1, 0};
    if (!wallet.AddWalletDescriptor(descriptor, provider, "Regtest hybrid", false)) {
        throw std::runtime_error("Could not register regtest descriptor");
    }
    return key;
}

} // namespace

void InitializeKeygen()
{
    // Install once before wallet RPC workers start. Never swap the provider around a call.
    static std::once_flag initialized;
    std::call_once(initialized, [] { OQS_randombytes_custom_algorithm(WalletRandomBytes); });
}

Key Generate(CWallet& wallet, uint8_t suite)
{
    AssertLockHeld(wallet.cs_wallet);
    const auto root = RecoveryRoot(wallet);
    const uint32_t index = NextPosition(wallet, suite);
    if (index >= MAX_ADDRESSES) throw std::runtime_error("Regtest recovery range exhausted");
    const auto key = Store(wallet, root, suite, index, false);
    Advance(wallet, suite, index + 1);
    return key;
}

void Recover(CWallet& wallet, uint32_t count)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!count || count > MAX_ADDRESSES) throw std::runtime_error("Invalid regtest recovery range");
    const auto root = RecoveryRoot(wallet);
    for (uint8_t suite : {regtest_pq::ML_DSA_44, regtest_pq::FALCON_512}) {
        for (uint32_t index = 0; index < count; ++index) Store(wallet, root, suite, index, true);
        if (NextPosition(wallet, suite) < count) Advance(wallet, suite, count);
    }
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
