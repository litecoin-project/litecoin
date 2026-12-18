// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

/** Single-thread regtest signature measurements. Only ephemeral keys are generated. */

#include <crypto/sha256.h>
#include <crypto/shrincs.h>
#include <key.h>
#include <pubkey.h>
#include <support/cleanse.h>
#include <test/data/shrincs.h>
#include <util/strencodings.h>

#include <oqs/oqs.h>

#include <array>
#include <chrono>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
constexpr int BATCHES{21};

/** Emit elapsed time for every batch, with one unreported warmup. */
template <typename F>
void Measure(const std::string& scheme, const char* operation, int count, F run)
{
    using Clock = std::chrono::steady_clock;
    for (int batch = 0; batch <= BATCHES; ++batch) {
        const auto start{Clock::now()};
        for (int i = 0; i < count; ++i) {
            if (!run()) throw std::runtime_error(scheme + " failed " + operation);
        }
        const auto elapsed{std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start)};
        if (batch) {
            std::cout << scheme << ',' << operation << ',' << batch << ',' << count << ',' << elapsed.count() << '\n';
        }
    }
}

/** Measure primitives over a precomputed 32-byte message, including both checks in hybrid mode. */
void BenchmarkScheme(const char* name, bool hybrid, int key_count, int sign_count, int verify_count)
{
    const std::string label{std::string{name} + (hybrid ? "+Schnorr" : "")};
    std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)> scheme{OQS_SIG_new(name), OQS_SIG_free};
    if (!scheme) throw std::runtime_error("Missing liboqs scheme: " + label);
    std::vector<unsigned char> pk(scheme->length_public_key), sk(scheme->length_secret_key), sig(scheme->length_signature);
    CKey key;
    XOnlyPubKey xonly;
    std::array<unsigned char, 64> schnorr{};
    const uint256 message{42};
    Measure(label, "keygen", key_count, [&] {
        if (hybrid) {
            key.MakeNewKey(true);
            xonly = XOnlyPubKey{key.GetPubKey()};
        }
        return OQS_SIG_keypair(scheme.get(), pk.data(), sk.data()) == OQS_SUCCESS;
    });
    Measure(label, "sign", sign_count, [&] {
        size_t length{0};
        if (OQS_SIG_sign(scheme.get(), sig.data(), &length, message.data(), message.size(), sk.data()) != OQS_SUCCESS ||
            length != sig.size()) return false;
        return !hybrid || key.SignSchnorr(message, schnorr, nullptr, uint256{});
    });
    Measure(label, "verify", verify_count, [&] {
        if (hybrid && !xonly.VerifySchnorr(message, schnorr)) return false;
        return OQS_SIG_verify(scheme.get(), message.data(), message.size(), sig.data(), sig.size(), pk.data()) == OQS_SUCCESS;
    });
    memory_cleanse(sk.data(), sk.size());
}

/** Never sign twice with a SHRINCS leaf. Use the existing fixed reference signatures. */
void BenchmarkSHRINCS(const char* label, const char* encoded, int count)
{
    const auto pk{ParseHex(shrincs_vectors::PUBLIC_KEY)};
    const auto message{ParseHex(shrincs_vectors::MESSAGE)};
    const auto sig{ParseHex(encoded)};
    Measure(label, "verify", count, [&] { return shrincs::Verify(pk, sig, message); });
}
} // namespace

int main()
{
    OQS_init();
    ECC_Start();
    {
        ECCVerifyHandle verify_handle;
        std::cerr << "liboqs " << OQS_version() << ", SHA256 " << SHA256AutoDetect() << '\n';
        std::cout << "scheme,operation,batch,iterations,elapsed_ns\n";
        for (bool hybrid : {false, true}) {
            BenchmarkScheme(OQS_SIG_alg_ml_dsa_44, hybrid, 32, 32, 256);
            BenchmarkScheme(OQS_SIG_alg_falcon_padded_512, hybrid, 2, 16, 256);
            BenchmarkScheme(OQS_SIG_alg_sqisign_p324_3, hybrid, 2, 1, 4);
        }
        BenchmarkSHRINCS("SHRINCS-depth1", shrincs_vectors::STATEFUL, 256);
        BenchmarkSHRINCS("SHRINCS-depth9", shrincs_vectors::STATEFUL_DEPTH_9, 256);
        BenchmarkSHRINCS("SHRINCS-stateless", shrincs_vectors::STATELESS, 64);
    }
    ECC_Stop();
    OQS_destroy();
}
