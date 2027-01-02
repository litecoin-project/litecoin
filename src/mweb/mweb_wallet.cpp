#include <mweb/mweb_wallet.h>
#include <mw/crypto/Bulletproofs.h>
#include <mw/crypto/KeyDerivation.h>
#include <mw/models/tx/OutputMask.h>
#include <wallet/coincontrol.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <util/bip32.h>
#include <util/system.h>
#include <util/translation.h>

#include <algorithm>
#include <limits>

using namespace MWEB;

namespace {
// How many of the peg-in kernels created in this session are kept on record.
constexpr size_t MAX_CREATED_PEGIN_KERNELS{1000};

// For owned outputs, the scan-key ID identifies the recipient, even when the wallet also knows the sender.
void SetRecipientScanKeyId(mw::WalletCoin& coin, const std::vector<mw::Keychain::Ptr>& keychains)
{
    if (!coin.IsMine() || !coin.address || !coin.address->GetSpendPubKey().IsValid() || !coin.address->GetScanPubKey().IsValid()) {
        return;
    }

    for (const auto& keychain : keychains) {
        if (coin.address->GetSpendPubKey().Mul(keychain->GetScanSecret()) != coin.address->GetScanPubKey()) {
            continue;
        }

        coin.master_scan_key_id = keychain->GetScanKeyID();
        return;
    }
}

void MergeMissingMetadata(mw::WalletCoin& target, const mw::WalletCoin& source)
{
    if (source.IsMine() && !target.IsMine()) {
        target.address_index = source.address_index;
    }
    if (source.sender_key && !target.sender_key) {
        target.sender_key = source.sender_key;
    }
    if (source.address && !target.address) {
        target.address = source.address;
    }
    if (source.shared_secret && !target.shared_secret) {
        target.shared_secret = source.shared_secret;
    }
    if (source.blind && !target.blind) {
        target.blind = source.blind;
    }
    if (source.shared_secret && target.amount == 0) {
        target.amount = source.amount;
    }
    if (source.master_scan_key_id && !target.master_scan_key_id) {
        target.master_scan_key_id = source.master_scan_key_id;
    }
}

// Whether the output is the one a sender holding sender_key creates to pay amount to address.
bool IsOutputFor(const mw::Output& output, const SecretKey& sender_key, const StealthAddress& address, const CAmount amount)
{
    if (!output.HasStandardFields() || PublicKey::From(sender_key) != output.GetSenderPubKey()) {
        return false;
    }

    const BigInt<16> nonce = mw::DeriveOutputNonce(sender_key);
    const SecretKey send_key = mw::DeriveOutputSendKey(address, amount, nonce);
    const SecretKey shared_secret = mw::DeriveSharedSecret(sender_key, address, amount);
    const OutputMask mask = OutputMask::FromShared(shared_secret);
    return output.Ke() == mw::DeriveOutputKeyExchangePubKey(address, send_key) &&
           output.Ko() == mw::DeriveOutputPubKey(address, shared_secret) &&
           output.GetCommitment() == mask.SwitchCommit(amount);
}

bool HasCompleteOwnedMetadata(const mw::WalletCoin& coin)
{
    return coin.IsMine() && coin.HasAddress() && coin.blind &&
        coin.HasSharedSecret() && coin.master_scan_key_id;
}

std::optional<SecretKey> DeriveSharedSecret(const mw::WalletCoin& coin, const StealthAddress& address)
{
    if (!coin.sender_key || coin.amount < 0 || !MoneyRange(coin.amount)) {
        return std::nullopt;
    }

    return mw::DeriveSharedSecret(*coin.sender_key, address, coin.amount);
}
}

Wallet::~Wallet() = default;

void Wallet::UpgradeCoins()
{
    AssertLockHeld(m_pWallet->cs_wallet);

    const std::vector<mw::Keychain::Ptr> keychains = GetAllKeychains();
    if (keychains.empty()) {
        return;
    }

    // Retry full wallet transactions after keychains are loaded or refreshed
    // so outputs missed during record loading can be recovered. Rewinding only
    // requires scan capability; output spend keys are derived only for signing.
    for (const auto& entry : m_pWallet->mapWallet) {
        try {
            RewindOutputs(*entry.second.tx);
        } catch (const std::runtime_error& e) {
            // The wallet can be unlocked without this, and the next unlock tries again.
            m_pWallet->WalletLogPrintf("%s: %s\n", __func__, e.what());
        }
    }
}

void Wallet::RewindOutputs(const CTransaction& tx)
{
    AssertLockHeld(m_pWallet->cs_wallet);

    if (tx.HasMWEBTx()) {
        for (const mw::Output& output : tx.mweb_tx.m_transaction->GetOutputs()) {
            RewindOutput(output);
        }
    }
}

bool Wallet::RewindOutput(const mw::Output& output)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    mw::WalletCoin coin;
    GetWalletCoin(output.GetOutputID(), coin);
    coin.output_id = output.GetOutputID();

    mw::WalletCoin sent_coin;
    const bool sent_by_me = RewindOutputSentByMe(output, sent_coin);
    if (sent_by_me) {
        MergeMissingMetadata(coin, sent_coin);
    }

    const bool needs_recipient_rewind = NeedsRecipientRewind(coin, sent_by_me);
    bool received_by_me{false};
    if (needs_recipient_rewind) {
        mw::WalletCoin received_coin;
        received_by_me = RewindOutputReceivedByMe(output, received_coin);
        if (received_by_me) {
            MergeMissingMetadata(coin, received_coin);
        }
    }

    if (sent_by_me && needs_recipient_rewind && !coin.IsMine()) {
        RecoverOwnedOutputFromSenderData(output, coin);
    }

    if (!coin.IsMine() && !sent_by_me && !received_by_me) {
        return false;
    }

    if (!SaveCoin(coin)) {
        // Like for transactions, stop instead of going on without the coin.
        // Otherwise it would be missing until a rescan.
        throw std::runtime_error("DB error adding MWEB coin to wallet, write failed");
    }
    return coin.IsMine();
}

bool Wallet::SaveCoin(const mw::WalletCoin& wallet_coin)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    mw::WalletCoin coin = wallet_coin;
    SetRecipientScanKeyId(coin, GetAllKeychains());
    // Coins are recognized while processing network data, one batch per coin,
    // so closing the batch must not force a database flush: anyone who can
    // relay a standard transaction to this wallet's addresses could otherwise
    // buy hundreds of synchronous disk syncs per transaction. The wallet's
    // periodic flush provides durability, as it does for the transaction
    // records written on the same code paths.
    wallet::WalletBatch batch(m_pWallet->GetDatabase(), /*_fFlushOnClose=*/false);

    // WalletCoin v4 is intentionally unreadable by released pre-v24 versions.
    if (!m_pWallet->SetMinVersion(wallet::FEATURE_V24, &batch)) {
        m_pWallet->WalletLogPrintf("Failed to write wallet minimum version before saving MWEB coin %s\n", coin.output_id.ToHex());
        return false;
    }

    if (!batch.WriteMWEBWalletCoin(coin)) {
        m_pWallet->WalletLogPrintf("Failed to write MWEB coin %s\n", coin.output_id.ToHex());
        return false;
    }

    m_coins[coin.output_id] = coin;
    m_pWallet->MarkDirty();
    return true;
}

bool Wallet::IsChange(const StealthAddress& address) const
{
    for (const auto* spk_man : m_pWallet->GetAllScriptPubKeyMans()) {
        const auto* desc_spk_man = dynamic_cast<const wallet::DescriptorScriptPubKeyMan*>(spk_man);
        if (desc_spk_man && desc_spk_man->IsMWEBInternal()) {
            if (desc_spk_man->IsMine(GenericAddress{address})) {
                return true;
            }
        } else {
            // Legacy wallets and their migrated descriptors retain the fixed change address.
            const auto& keychain = spk_man->GetMWEBKeychain();
            if (keychain && keychain->HasSpendPubKey() && keychain->DeriveAddress(mw::CHANGE_INDEX) == address) {
                return true;
            }
        }
    }
    return false;
}

bool Wallet::IsChange(const mw::WalletCoin& coin) const
{
    StealthAddress address;
    if (GetStealthAddress(coin, address)) {
        return IsChange(address);
    }
    return coin.address_index == mw::CHANGE_INDEX;
}

bool Wallet::GetStealthAddress(const mw::WalletCoin& coin, StealthAddress& address) const
{
    if (coin.HasAddress()) {
        address = *coin.address;
        return true;
    }

    if (coin.address_index == mw::UNKNOWN_INDEX || coin.address_index == mw::CUSTOM_KEY) {
        return false;
    }

    if (coin.master_scan_key_id.has_value()) {
        std::optional<StealthAddress> derived_address;
        for (const auto& keychain : GetKeychains(*coin.master_scan_key_id)) {
            if (!keychain->HasSpendPubKey()) {
                return false;
            }
            const StealthAddress candidate = keychain->DeriveAddress(coin.address_index);
            if (derived_address && *derived_address != candidate) {
                // The scan key and index do not identify a unique spend branch.
                return false;
            }
            derived_address = candidate;
        }
        if (!derived_address) return false;
        address = *derived_address;
        return true;
    }

    return GetStealthAddress(coin.address_index, address);
}

bool Wallet::GetStealthAddress(const uint32_t index, StealthAddress& address) const
{
    mw::Keychain::Ptr keychain = GetActiveKeychain();
    if (!keychain || index == mw::UNKNOWN_INDEX || index == mw::CUSTOM_KEY) {
        return false;
    }

    if (!keychain->HasSpendPubKey()) {
        return false;
    }

    address = keychain->DeriveAddress(index);
    return true;
}

bool Wallet::SetActiveMasterScanKeyId(mw::WalletCoin& coin) const
{
    AssertLockHeld(m_pWallet->cs_wallet);
    if (coin.master_scan_key_id || !coin.address) {
        return false;
    }

    const mw::Keychain::Ptr keychain = GetActiveKeychain();
    if (!keychain || coin.address->GetSpendPubKey().Mul(keychain->GetScanSecret()) != coin.address->GetScanPubKey()) {
        return false;
    }

    coin.master_scan_key_id = keychain->GetScanKeyID();
    return true;
}

void Wallet::LoadToWallet(const mw::WalletCoin& coin)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    m_coins[coin.output_id] = coin;
}

bool Wallet::SaveToWallet(const std::vector<mw::WalletCoin>& coins)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    for (const mw::WalletCoin& coin : coins) {
        if (!SaveCoin(coin)) {
            return false;
        }
    }
    return true;
}

void Wallet::StageWalletCoins(const std::map<mw::Hash, mw::WalletCoin>& wallet_coins_by_output_id)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    for (const auto& [output_id, coin] : wallet_coins_by_output_id) {
        m_staged_coins[output_id] = coin;
    }
}

void Wallet::StageOutputAddresses(const std::map<mw::Hash, StealthAddress>& addresses_by_output_id)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    for (const auto& [output_id, address] : addresses_by_output_id) {
        auto staged_coin = m_staged_coins.find(output_id);
        if (staged_coin != m_staged_coins.end()) {
            mw::WalletCoin& coin = staged_coin->second;
            coin.address = address;
            if (coin.address_index == mw::UNKNOWN_INDEX && m_pWallet->IsMine(GenericAddress{address}) != wallet::ISMINE_NO) {
                for (const mw::Keychain::Ptr& keychain : GetAllKeychains()) {
                    std::optional<uint32_t> address_index = keychain->LookupAddressIndex(address);
                    if (address_index.has_value()) {
                        coin.address_index = *address_index;
                        coin.master_scan_key_id = keychain->GetScanKeyID();
                        break;
                    }
                }
            }

            if (coin.IsMine()) {
                if (!coin.shared_secret) {
                    coin.shared_secret = DeriveSharedSecret(coin, address);
                }
            }
        }
    }
}

bool Wallet::SaveStagedCoinsToWallet(const std::set<mw::Hash>& output_ids)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    for (const mw::Hash& output_id : output_ids) {
        auto iter = m_staged_coins.find(output_id);
        if (iter == m_staged_coins.end()) {
            continue;
        }

        if (!SaveCoin(iter->second)) {
            return false;
        }
        m_staged_coins.erase(iter);
    }
    return true;
}

bool Wallet::GetWalletCoin(const mw::Hash& output_id, mw::WalletCoin& coin) const
{
    AssertLockHeld(m_pWallet->cs_wallet);
    auto iter = m_coins.find(output_id);
    if (iter != m_coins.end()) {
        coin = iter->second;
        return true;
    }

    coin.Reset();
    return false;
}

mw::Keychain::Ptr Wallet::GetActiveKeychain() const
{
    auto spk_man = m_pWallet->GetScriptPubKeyMan(OutputType::MWEB, false);
    if (spk_man && spk_man->GetMWEBKeychain()) {
        return spk_man->GetMWEBKeychain();
    }
    return nullptr;
}

std::vector<mw::Keychain::Ptr> Wallet::GetAllKeychains() const
{
    std::vector<mw::Keychain::Ptr> keychains;
    auto spk_mans = m_pWallet->GetAllScriptPubKeyMans();
    for (const auto& spk_man : spk_mans) {
        const auto& keychain = spk_man->GetMWEBKeychain();
        if (keychain) {
            keychains.push_back(keychain);
        }
    }
    return keychains;
}

std::vector<mw::Keychain::Ptr> Wallet::GetKeychains(const CKeyID& master_scan_keyid) const
{
    std::vector<mw::Keychain::Ptr> keychains;
    for (const auto& keychain : GetAllKeychains()) {
        if (keychain->GetScanKeyID() == master_scan_keyid) {
            keychains.push_back(keychain);
        }
    }
    return keychains;
}

std::optional<SecretKey> Wallet::GetRewindKey() const
{
    mw::Keychain::Ptr keychain = GetActiveKeychain();
    if (!keychain) {
        return std::nullopt;
    }

    return std::make_optional(keychain->GetRewindKey());
}

util::Result<SecretKey> Wallet::GenerateSenderKey()
{
    AssertLockHeld(m_pWallet->cs_wallet);

    mw::Keychain::Ptr keychain = GetActiveKeychain();
    if (!keychain) {
        return SecretKey::Random();
    }

    const CKeyID& master_scan_keyid = keychain->GetScanKeyID();
    uint64_t& next_index = m_next_sender_key_indices[master_scan_keyid];
    if (next_index == std::numeric_limits<uint64_t>::max()) {
        return util::Error{Untranslated("MWEB sender key index exhausted")};
    }

    const SecretKey sender_key = keychain->GetSenderSigningKey(next_index);
    const uint64_t next_index_to_write = next_index + 1;
    wallet::WalletBatch batch(m_pWallet->GetDatabase());
    if (!m_pWallet->SetMinVersion(wallet::FEATURE_V24, &batch)) {
        return util::Error{Untranslated("Failed to write wallet minimum version")};
    }
    if (!batch.WriteMWEBNextSenderKeyIndex(master_scan_keyid, next_index_to_write)) {
        return util::Error{Untranslated("Failed to write MWEB sender key index")};
    }

    next_index = next_index_to_write;
    return sender_key;
}

void Wallet::RememberCreatedPeginKernels(const std::vector<mw::Hash>& kernel_ids)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    for (const mw::Hash& kernel_id : kernel_ids) {
        if (!CreatedPeginKernel(kernel_id)) {
            m_created_pegin_kernels.push_back(kernel_id);
        }
    }
    while (m_created_pegin_kernels.size() > MAX_CREATED_PEGIN_KERNELS) {
        m_created_pegin_kernels.pop_front();
    }
}

bool Wallet::CreatedPeginKernel(const mw::Hash& kernel_id) const
{
    AssertLockHeld(m_pWallet->cs_wallet);
    return std::find(m_created_pegin_kernels.begin(), m_created_pegin_kernels.end(), kernel_id) != m_created_pegin_kernels.end();
}

void Wallet::LoadNextSenderKeyIndex(const CKeyID& master_scan_keyid, uint64_t next_index)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    m_next_sender_key_indices[master_scan_keyid] = next_index;
}

std::optional<Wallet::SenderKeyMatch> Wallet::FindSenderKey(const PublicKey& sender_pubkey)
{
    const int64_t configured_keypool = gArgs.GetIntArg("-keypool", wallet::DEFAULT_KEYPOOL_SIZE);
    const uint64_t target_size = configured_keypool > 0 ? static_cast<uint64_t>(configured_keypool) : 1;

    std::set<CKeyID> scanned;
    for (const mw::Keychain::Ptr& keychain : GetAllKeychains()) {
        const CKeyID& master_scan_keyid = keychain->GetScanKeyID();
        if (!scanned.insert(master_scan_keyid).second) {
            continue;
        }
        const uint64_t next_index = m_next_sender_key_indices[master_scan_keyid];
        const uint64_t range_end = next_index > std::numeric_limits<uint64_t>::max() - target_size
            ? std::numeric_limits<uint64_t>::max()
            : next_index + target_size;
        auto& cache = m_sender_key_caches[master_scan_keyid];
        for (; cache.range_end < range_end; ++cache.range_end) {
            cache.pubkeys.emplace(PublicKey::From(keychain->GetSenderSigningKey(cache.range_end)), cache.range_end);
        }

        const auto sender = cache.pubkeys.find(sender_pubkey);
        if (sender != cache.pubkeys.end()) {
            return SenderKeyMatch{
                keychain,
                master_scan_keyid,
                sender->second,
                keychain->GetSenderSigningKey(sender->second)
            };
        }
    }

    return std::nullopt;
}

bool Wallet::AdvanceNextSenderKeyIndex(const CKeyID& master_scan_keyid, uint64_t sender_key_index)
{
    uint64_t& next_index = m_next_sender_key_indices[master_scan_keyid];
    if (sender_key_index < next_index) {
        return true;
    }

    if (sender_key_index == std::numeric_limits<uint64_t>::max()) {
        return false;
    }

    const uint64_t next_index_to_write = sender_key_index + 1;
    wallet::WalletBatch batch(m_pWallet->GetDatabase());
    if (!m_pWallet->SetMinVersion(wallet::FEATURE_V24, &batch)) {
        return false;
    }
    if (!batch.WriteMWEBNextSenderKeyIndex(master_scan_keyid, next_index_to_write)) {
        return false;
    }

    next_index = next_index_to_write;
    return true;
}

bool Wallet::NeedsRecipientRewind(const mw::WalletCoin& coin, bool sent_by_me) const
{
    if (HasCompleteOwnedMetadata(coin)) {
        return false;
    }

    const bool known_external_recipient = sent_by_me && coin.HasAddress() &&
        m_pWallet->IsMine(GenericAddress{*coin.address}) == wallet::ISMINE_NO;
    return !known_external_recipient;
}

bool Wallet::RewindOutputReceivedByMe(const mw::Output& output, mw::WalletCoin& coin) const
{
    std::map<CKeyID, std::optional<mw::WalletCoin>> scanned;
    for (const mw::Keychain::Ptr& keychain : GetAllKeychains()) {
        auto [it, inserted] = scanned.try_emplace(keychain->GetScanKeyID());
        if (inserted) {
            it->second = keychain->ScanOutput(output);
        }
        const auto& candidate = it->second;
        if (!candidate) {
            continue;
        }

        const auto address_index = keychain->LookupAddressIndex(*candidate->address);
        if (address_index) {
            coin = *candidate;
            coin.address_index = *address_index;
            return true;
        }
    }

    return false;
}

bool Wallet::RewindOutputSentByMe(const mw::Output& output, mw::WalletCoin& coin)
{
    const std::optional<SenderKeyMatch> match = FindSenderKey(output.GetSenderPubKey());
    if (!match) {
        return false;
    }

    if (!AdvanceNextSenderKeyIndex(match->master_scan_keyid, match->index)) {
        return false;
    }

    coin.Reset();
    coin.output_id = output.GetOutputID();
    coin.sender_key = match->sender_key;
    coin.master_scan_key_id = match->master_scan_keyid;

    if (output.HasStandardFields()) {
        const SecretKey proof_nonce = mw::DeriveProofNonce(
            match->keychain->GetRewindKey(),
            output.GetCommitment(),
            output.GetOutputMessage().GetHash());
        const BigInt<32> proof_message = Bulletproofs::Rewind(
            output.GetCommitment(),
            *output.GetRangeProof(),
            output.GetOutputMessage().Serialized(),
            proof_nonce
        );

        if (!proof_message.IsZero()) {
            const SecretKey shared_secret(proof_message.data());
            const OutputMask mask = OutputMask::FromShared(shared_secret);
            const uint64_t value = mask.MaskValue(output.GetMaskedValue());

            if (value <= static_cast<uint64_t>(MAX_MONEY) && MoneyRange(static_cast<CAmount>(value)) && mask.SwitchCommit(value) == output.GetCommitment()) {
                coin.amount = static_cast<CAmount>(value);
                coin.blind = mask.GetRawBlind();
                coin.shared_secret = shared_secret;
            }
        }
    }

    return true;
}

Wallet::OutputClaim Wallet::CheckOutputClaim(const mw::Output& output, const CAmount amount, const std::optional<StealthAddress>& address)
{
    AssertLockHeld(m_pWallet->cs_wallet);
    if (!MoneyRange(amount)) {
        return OutputClaim::REFUTED;
    }

    try {
        // As the recipient: a scan secret recovers the amount and the address.
        std::set<CKeyID> scanned;
        for (const mw::Keychain::Ptr& keychain : GetAllKeychains()) {
            if (!scanned.insert(keychain->GetScanKeyID()).second) {
                continue;
            }
            if (const std::optional<mw::WalletCoin> coin = keychain->ScanOutput(output)) {
                const bool matches = coin->amount == amount && (!address || coin->address == address);
                return matches ? OutputClaim::VERIFIED : OutputClaim::REFUTED;
            }
        }

        // The scan above finds every output that pays one of this wallet's addresses.
        if (address && m_pWallet->IsMine(GenericAddress{*address}) != wallet::ISMINE_NO) {
            return OutputClaim::REFUTED;
        }

        // As the sender: the sender key reproduces the output from the amount and the address.
        std::optional<SecretKey> sender_key;
        for (const auto* coins : {&m_staged_coins, &m_coins}) {
            const auto coin = coins->find(output.GetOutputID());
            if (!sender_key && coin != coins->end()) {
                sender_key = coin->second.sender_key;
            }
        }
        if (!sender_key) {
            if (const std::optional<SenderKeyMatch> match = FindSenderKey(output.GetSenderPubKey())) {
                sender_key = match->sender_key;
            }
        }
        if (!sender_key || !address) {
            return OutputClaim::UNKNOWN;
        }
        return IsOutputFor(output, *sender_key, *address, amount) ? OutputClaim::VERIFIED : OutputClaim::REFUTED;
    } catch (const std::exception&) {
        // Keys that are not valid curve points cannot be opened.
        return OutputClaim::UNKNOWN;
    }
}

bool Wallet::RecoverOwnedOutputFromSenderData(const mw::Output& output, mw::WalletCoin& coin) const
{
    if (!coin.HasSharedSecret()) {
        return false;
    }

    const PublicKey subaddress_spend_pubkey = mw::RecoverSubaddressSpendPubKey(output.GetReceiverPubKey(), *coin.shared_secret);
    for (const mw::Keychain::Ptr& keychain : GetAllKeychains()) {
        if (!keychain || !keychain->HasSpendPubKey()) {
            continue;
        }

        const StealthAddress address(subaddress_spend_pubkey.Mul(keychain->GetScanSecret()), subaddress_spend_pubkey);
        std::optional<uint32_t> address_index = keychain->LookupAddressIndex(address);

        if (!address_index.has_value()) {
            continue;
        }
        if (m_pWallet->IsMine(GenericAddress{address}) == wallet::ISMINE_NO) {
            continue;
        }

        coin.output_id = output.GetOutputID();
        coin.address = address;
        coin.address_index = *address_index;
        coin.master_scan_key_id = keychain->GetScanKeyID();
        return true;
    }

    return false;
}
