// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_TEST_PSBT_TEST_UTILS_H
#define BITCOIN_WALLET_TEST_PSBT_TEST_UTILS_H

#include <key.h>
#include <key_io.h>
#include <mw/crypto/Blinds.h>
#include <mw/crypto/Hasher.h>
#include <mw/crypto/KeyDerivation.h>
#include <mw/crypto/Pedersen.h>
#include <mw/models/tx/Kernel.h>
#include <mw/models/tx/Output.h>
#include <script/standard.h>
#include <util/strencodings.h>
#include <wallet/mweb_psbt.h>

#include <map>
#include <optional>
#include <string>

namespace wallet {
namespace test {

//! Deterministic secret from a repeated hex character (e.g. '1'..'9', 'a'..'f').
inline SecretKey TestSecret(char hex_char)
{
    return SecretKey::FromHex(std::string(64, hex_char));
}

//! In-memory MWEBSigningKeyStore with no wallet behind it.
class MockMWEBKeyStore final : public MWEBSigningKeyStore
{
public:
    std::map<mw::Hash, mw::WalletCoin> m_coins;
    std::map<CKeyID, std::vector<mw::Keychain::Ptr>> m_keychains;
    mw::Keychain::Ptr m_active_keychain;
    std::optional<std::string> m_inferred_descriptor;

    std::optional<mw::WalletCoin> GetWalletCoin(const mw::Hash& output_id) const override
    {
        const auto it = m_coins.find(output_id);
        if (it == m_coins.end()) {
            return std::nullopt;
        }
        return it->second;
    }

    mw::Keychain::Ptr GetActiveKeychain() const override
    {
        return m_active_keychain;
    }

    std::vector<mw::Keychain::Ptr> GetKeychains(const CKeyID& master_scan_key_id) const override
    {
        const auto it = m_keychains.find(master_scan_key_id);
        return it == m_keychains.end() ? std::vector<mw::Keychain::Ptr>{} : it->second;
    }

    std::optional<std::string> InferAddressDescriptor(const mw::WalletCoin&) const override
    {
        return m_inferred_descriptor;
    }
};

//! Deterministic MWEB master keypair with subaddress and descriptor derivation
//! matching MWEBDescriptor (script/descriptor.cpp).
struct MWEBTestKeys
{
    SecretKey scan_secret;
    SecretKey master_spend_secret;

    static MWEBTestKeys Create(char scan_hex_char = '1', char spend_hex_char = '2')
    {
        return MWEBTestKeys{TestSecret(scan_hex_char), TestSecret(spend_hex_char)};
    }

    //! b_i = b + HASH(ADDRESS, i || a)
    SecretKey SubaddressSpendSecret(uint32_t index) const
    {
        return mw::DeriveSubaddressSpendKey(master_spend_secret, scan_secret, index);
    }

    //! (A_i, B_i) where B_i = b_i*G and A_i = a*B_i
    StealthAddress Address(uint32_t index) const
    {
        return mw::DeriveSubaddress(PublicKey::From(master_spend_secret), scan_secret, index);
    }

    //! Single-index mweb() descriptor carrying both private keys.
    std::string Descriptor(uint32_t index) const
    {
        return strprintf("mweb(%s,%s,%u)", EncodeSecret(ToCKey(scan_secret)), EncodeSecret(ToCKey(master_spend_secret)), index);
    }

    //! The pubkey a receiver's output_pubkey is derived from for a given shared secret.
    PublicKey OutputPubKey(uint32_t index, const SecretKey& shared_secret) const
    {
        return mw::DeriveOutputPubKey(Address(index), shared_secret);
    }

    static CKey ToCKey(const SecretKey& secret)
    {
        CKey key;
        key.Set(secret.vec().begin(), secret.vec().end(), /*fCompressedIn=*/true);
        // Repeated-'f' secrets (0xff...f) exceed the secp256k1 group order.
        assert(key.IsValid());
        return key;
    }
};

//! Sender key generator drawing random keys, as wallets without a
//! deterministic sender-key cache do.
inline mw::SenderKeyGenerator TestSenderKeyGenerator()
{
    return []() -> util::Result<SecretKey> { return SecretKey::Random(); };
}

//! An MWEB-to-MWEB transaction: one input (100k), one output (90k), fee kernel (10k).
//! The input's spend key is left to the caller via the spend_keys map.
inline PartiallySignedTransaction SignableMWEBPSBT(const mw::Hash& input_output_id, const SecretKey& input_shared_secret, const StealthAddress& recipient)
{
    CMutableTransaction mtx;

    mw::MutableInput input(input_output_id);
    input.amount = 100'000;
    mtx.mweb_tx.inputs.push_back(std::move(input));

    mw::MutableOutput output;
    output.amount = 90'000;
    output.address = recipient;
    mtx.mweb_tx.outputs.push_back(std::move(output));

    mw::MutableKernel kernel;
    kernel.fee = 10'000;
    mtx.mweb_tx.kernels.push_back(std::move(kernel));

    PartiallySignedTransaction psbt(mtx, 2);
    // SetupFromTx does not carry the shared secret; the Updater stage normally fills it.
    psbt.inputs.back().mweb_shared_secret = input_shared_secret;
    return psbt;
}

//! A peg-in transaction: canonical peg-in output (100k, placeholder script),
//! one MWEB output (90k), peg-in kernel (pegin 100k, fee 10k). No MWEB inputs.
inline CMutableTransaction PeginTx(const StealthAddress& recipient, CAmount pegin_vout_amount = 100'000)
{
    CMutableTransaction mtx;
    mtx.vout.emplace_back(pegin_vout_amount, GetScriptForPegin(mw::Hash{}));

    mw::MutableOutput output;
    output.amount = 90'000;
    output.address = recipient;
    mtx.mweb_tx.outputs.push_back(std::move(output));

    mw::MutableKernel kernel;
    kernel.fee = 10'000;
    kernel.pegin = 100'000;
    mtx.mweb_tx.kernels.push_back(std::move(kernel));

    return mtx;
}

//! Appends a signed output that pays `amount` to `recipient`, and a signed
//! kernel whose excess and stealth excess are that output's blinding factor and
//! sender key. The pair needs no share of the transaction's offsets, so a
//! counterparty can add it to a transaction without any help from the signer.
inline void AddPresignedOutputAndKernel(mw::MutableTx& mweb_tx, const StealthAddress& recipient, CAmount amount, std::optional<CAmount> fee, std::optional<CAmount> pegin = std::nullopt)
{
    const SecretKey sender_key = SecretKey::Random();
    BlindingFactor raw_blind;
    mw::MutableOutput output;
    output.Update(mw::Output::Create(&raw_blind, sender_key, SecretKey::Random(), recipient, amount, {}));
    mweb_tx.outputs.push_back(std::move(output));

    mw::MutableKernel kernel;
    kernel.Update(mw::Kernel::Create(Pedersen::BlindSwitch(raw_blind, amount), sender_key, fee, pegin, {}, std::nullopt, {}));
    mweb_tx.kernels.push_back(std::move(kernel));
}

//! A signed peg-in kernel, held by the party that created it. That party knows
//! the kernel's blinding factors, which is all it takes to complete the kernel
//! into a valid MWEB transaction with any outputs of the right total.
struct PeginKernelCreator
{
    const SecretKey kernel_blind{SecretKey::Random()};
    const SecretKey stealth_blind{SecretKey::Random()};
    const mw::Kernel kernel;

    PeginKernelCreator(CAmount pegin, CAmount fee)
        : kernel(mw::Kernel::Create(kernel_blind, stealth_blind, fee, pegin, {}, std::nullopt, {})) {}

    //! An MWEB transaction of the kernel and one new output paying `amount` to `recipient`.
    mw::MutableTx PayTo(const StealthAddress& recipient, CAmount amount) const
    {
        const SecretKey sender_key = SecretKey::Random();
        BlindingFactor raw_blind;
        mw::MutableOutput output;
        output.Update(mw::Output::Create(&raw_blind, sender_key, SecretKey::Random(), recipient, amount, {}));

        mw::MutableKernel mutable_kernel;
        mutable_kernel.Update(kernel);

        mw::MutableTx mweb_tx;
        mweb_tx.outputs.push_back(std::move(output));
        mweb_tx.kernels.push_back(std::move(mutable_kernel));
        // The offsets are not covered by any signature: they are whatever
        // makes the chosen outputs add up to the kernel.
        mweb_tx.kernel_offset = Blinds().Add(Pedersen::BlindSwitch(raw_blind, amount)).Sub(kernel_blind).Total();
        mweb_tx.stealth_offset = Blinds().Add(sender_key).Sub(stealth_blind).Total();
        return mweb_tx;
    }
};

} // namespace test
} // namespace wallet

#endif // BITCOIN_WALLET_TEST_PSBT_TEST_UTILS_H
