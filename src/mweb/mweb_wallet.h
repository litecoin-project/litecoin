#pragma once

#include <consensus/amount.h>
#include <key.h>
#include <mw/models/block/Block.h>
#include <mw/models/tx/Transaction.h>
#include <mw/models/wallet/WalletCoin.h>
#include <mw/models/wallet/StealthAddress.h>
#include <mw/wallet/Keychain.h>
#include <streams.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <wallet/wallet.h>
#include <cstdint>
#include <deque>
#include <optional>
#include <variant>
#include <map>
#include <set>
#include <vector>

namespace MWEB {

class Wallet
{
    struct SenderKeyMatch
    {
        mw::Keychain::Ptr keychain;
        CKeyID master_scan_keyid;
        uint64_t index;
        SecretKey sender_key;
    };

    struct SenderKeyCache
    {
        std::map<PublicKey, uint64_t> pubkeys;
        uint64_t range_end{0};
    };

    wallet::CWallet* m_pWallet;

    // All state below is guarded by m_pWallet->cs_wallet, enforced by the
    // EXCLUSIVE_LOCKS_REQUIRED annotations on the methods.
    std::map<mw::Hash, mw::WalletCoin> m_coins;
    std::map<mw::Hash, mw::WalletCoin> m_staged_coins;
    std::map<CKeyID, uint64_t> m_next_sender_key_indices;
    // Descriptors sharing a scan key use the same sender keys and lookahead.
    std::map<CKeyID, SenderKeyCache> m_sender_key_caches;
    // Peg-in kernels this wallet created while signing, most recent last. Kept
    // for the session only: a kernel that is no longer listed is treated like
    // one of another signer.
    std::deque<mw::Hash> m_created_pegin_kernels;

public:
    Wallet(wallet::CWallet* pWallet)
        : m_pWallet(pWallet) {}
    ~Wallet();

    //! How an output compares with an amount and address attributed to it.
    enum class OutputClaim {
        VERIFIED, //!< The wallet opened the output: it pays that amount to that address.
        REFUTED,  //!< The wallet opened the output and it pays something else, or it is said to pay this wallet and does not.
        UNKNOWN,  //!< The wallet neither created nor receives the output, so it cannot open it.
    };

    // Checks the amount and address attributed to a signed output against the
    // output itself. An output's commitment hides both, so this only succeeds
    // for the recipient (who holds the scan secret) and the sender (who holds
    // the sender key). An address may be left out to check the amount alone.
    OutputClaim CheckOutputClaim(const mw::Output& output, CAmount amount, const std::optional<StealthAddress>& address) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    bool IsChange(const StealthAddress& address) const;
    bool IsChange(const mw::WalletCoin& coin) const;
    bool GetWalletCoin(const mw::Hash& output_id, mw::WalletCoin& coin) const EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    // Rewinds wallet transactions after MWEB keychains are loaded or refreshed.
    void UpgradeCoins() EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    // Rewinds and persists metadata for every MWEB output in the transaction.
    void RewindOutputs(const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    // Rewinds and persists output metadata. Returns true only when an owned coin was successfully saved.
    bool RewindOutput(const mw::Output& output) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    // Returns the amount an output pays to this wallet, if any. Nothing is saved.
    std::optional<CAmount> GetReceivedAmount(const mw::Output& output) const EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    // Derives the stealth address for a given coin using the keychain the coin came from.
    bool GetStealthAddress(const mw::WalletCoin& coin, StealthAddress& address) const;

    // Derives the stealth address for a given index using the active MWEB keychain.
    bool GetStealthAddress(const uint32_t index, StealthAddress& address) const;

    // Associates a legacy coin with the active keychain only when its stored
    // address proves that the active scan secret was used to create it.
    bool SetActiveMasterScanKeyId(mw::WalletCoin& coin) const EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    void LoadToWallet(const mw::WalletCoin& coin) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    bool SaveToWallet(const std::vector<mw::WalletCoin>& coins) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    void StageWalletCoins(const std::map<mw::Hash, mw::WalletCoin>& wallet_coins_by_output_id) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    void StageOutputAddresses(const std::map<mw::Hash, StealthAddress>& addresses_by_output_id) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    bool SaveStagedCoinsToWallet(const std::set<mw::Hash>& output_ids) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    mw::Keychain::Ptr GetActiveKeychain() const;
    // A scan key can be shared by descriptors with different spend keys.
    std::vector<mw::Keychain::Ptr> GetKeychains(const CKeyID& master_scan_keyid) const;
    std::optional<SecretKey> GetRewindKey() const;
    util::Result<SecretKey> GenerateSenderKey() EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    // Records peg-in kernels that this wallet has just created. Nobody else
    // knows their blinding factors, so the outputs this wallet signed with them
    // are the only ones the kernels can ever be used with.
    void RememberCreatedPeginKernels(const std::vector<mw::Hash>& kernel_ids) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    bool CreatedPeginKernel(const mw::Hash& kernel_id) const EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    void LoadNextSenderKeyIndex(const CKeyID& master_scan_keyid, uint64_t next_index) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

private:
    // Binds owned coins to their recipient scan keys and gates older spend-key-caching versions.
    // In-memory state is updated only after the database write succeeds.
    bool SaveCoin(const mw::WalletCoin& coin) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);

    std::vector<mw::Keychain::Ptr> GetAllKeychains() const;

    std::optional<SenderKeyMatch> FindSenderKey(const PublicKey& sender_pubkey) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    bool AdvanceNextSenderKeyIndex(const CKeyID& master_scan_keyid, uint64_t sender_key_index) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    bool NeedsRecipientRewind(const mw::WalletCoin& coin, bool sent_by_me) const EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    bool RewindOutputReceivedByMe(const mw::Output& output, mw::WalletCoin& coin) const EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    bool RewindOutputSentByMe(const mw::Output& output, mw::WalletCoin& coin) EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
    bool RecoverOwnedOutputFromSenderData(const mw::Output& output, mw::WalletCoin& coin) const EXCLUSIVE_LOCKS_REQUIRED(m_pWallet->cs_wallet);
};

} // namespace MWEB
