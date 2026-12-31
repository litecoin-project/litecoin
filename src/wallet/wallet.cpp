// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <chain.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/lip005.h>
#include <consensus/validation.h>
#include <external_signer.h>
#include <fs.h>
#include <interfaces/chain.h>
#include <interfaces/wallet.h>
#include <key.h>
#include <key_io.h>
#include <mw/models/tx/Coin.h>
#include <mweb/mweb_wallet.h>
#include <outputtype.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <random.h>
#include <mw/crypto/Hasher.h>
#include <mw/crypto/KeyDerivation.h>
#include <mw/wallet/sign.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <support/cleanse.h>
#include <txmempool.h>
#include <util/bip32.h>
#include <util/check.h>
#include <util/error.h>
#include <util/fees.h>
#include <util/moneystr.h>
#include <util/rbf.h>
#include <util/string.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/fees.h>
#include <wallet/external_signer_scriptpubkeyman.h>
#include <wallet/psbt_filler.h>
#include <wallet/reserve.h>

#include <univalue.h>

#include <algorithm>
#include <assert.h>
#include <optional>

using interfaces::FoundBlock;

namespace wallet {
const std::map<uint64_t,std::string> WALLET_FLAG_CAVEATS{
    {WALLET_FLAG_AVOID_REUSE,
        "You need to rescan the blockchain in order to correctly mark used "
        "destinations in the past. Until this is done, some destinations may "
        "be considered unused, even if the opposite is the case."
    },
};

bool AddWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    util::SettingsValue setting_value = chain.getRwSetting("wallet");
    if (!setting_value.isArray()) setting_value.setArray();
    for (const util::SettingsValue& value : setting_value.getValues()) {
        if (value.isStr() && value.get_str() == wallet_name) return true;
    }
    setting_value.push_back(wallet_name);
    return chain.updateRwSetting("wallet", setting_value);
}

bool RemoveWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    util::SettingsValue setting_value = chain.getRwSetting("wallet");
    if (!setting_value.isArray()) return true;
    util::SettingsValue new_value(util::SettingsValue::VARR);
    for (const util::SettingsValue& value : setting_value.getValues()) {
        if (!value.isStr() || value.get_str() != wallet_name) new_value.push_back(value);
    }
    if (new_value.size() == setting_value.size()) return true;
    return chain.updateRwSetting("wallet", new_value);
}

static void UpdateWalletSetting(interfaces::Chain& chain,
                                const std::string& wallet_name,
                                std::optional<bool> load_on_startup,
                                std::vector<bilingual_str>& warnings)
{
    if (!load_on_startup) return;
    if (load_on_startup.value() && !AddWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may not be loaded next node startup."));
    } else if (!load_on_startup.value() && !RemoveWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may still be loaded next node startup."));
    }
}

/**
 * Refresh mempool status so the wallet is in an internally consistent state and
 * immediately knows the transaction's status: Whether it can be considered
 * trusted and is eligible to be abandoned ...
 */
static void RefreshMempoolStatus(CWalletTx& tx, interfaces::Chain& chain)
{
    if (chain.isInMempool(tx.GetHash())) {
        tx.m_state = TxStateInMempool();
    } else if (tx.state<TxStateInMempool>()) {
        tx.m_state = TxStateInactive();
    }
}

static int GetTxPositionInBlock(const CWalletTx& wtx, const std::vector<CTransactionRef>& block_txs)
{
    if (wtx.tx->IsNull()) {
        return TxStateConfirmed::NO_POSITION_IN_BLOCK;
    }

    const uint256& txid = wtx.tx->GetHash();
    for (size_t pos = 0; pos < block_txs.size(); ++pos) {
        if (block_txs[pos]->GetHash() == txid) {
            return static_cast<int>(pos);
        }
    }

    return TxStateConfirmed::NO_POSITION_IN_BLOCK;
}

static bool MWEBTxMatchesBlock(const CWalletTx& wtx, const CBlock& block,
                               const std::set<mw::Hash>& block_kernel_ids,
                               const std::set<mw::Hash>& block_output_ids,
                               const std::set<mw::Hash>& block_spent_ids)
{
    if (!wtx.tx->HasMWEBTx()) {
        return false;
    }

    const std::set<mw::Hash> tx_kernel_ids = wtx.tx->mweb_tx.GetKernelIDs();
    if (tx_kernel_ids.empty()) {
        return false;
    }

    const auto included = [](const auto& ids, const std::set<mw::Hash>& block_ids) {
        return std::all_of(ids.begin(), ids.end(), [&](const mw::Hash& id) { return block_ids.count(id) > 0; });
    };
    if (!included(tx_kernel_ids, block_kernel_ids)) {
        return false;
    }

    if (!wtx.tx->IsNull() && GetTxPositionInBlock(wtx, block.vtx) == TxStateConfirmed::NO_POSITION_IN_BLOCK) {
        return false;
    }

    return included(wtx.tx->mweb_tx.GetOutputIDs(), block_output_ids)
        && included(wtx.tx->mweb_tx.GetSpentIDs(), block_spent_ids);
}

static void UpdateHogExMWEBIndices(CWallet& wallet, const CBlock& block)
{
    assert(!block.mweb_block.IsNull());
    assert(!block.vtx.empty());

    CWalletTx* hogex_wtx = wallet.GetWalletTx(block.vtx.back()->GetHash());
    if (hogex_wtx == nullptr) return;

    hogex_wtx->pegout_indices.clear();
    hogex_wtx->pegout_indices.push_back({mw::Hash(), 0}); // HogAddr doesn't have a corresponding kernel

    std::multimap<PegOutCoin, std::pair<mw::Hash, size_t>> pegout_kernels;
    for (const mw::Kernel& kernel : block.mweb_block.m_block->GetKernels()) {
        const auto& kernel_pegouts = kernel.GetPegOuts();
        for (size_t pegout_idx = 0; pegout_idx < kernel_pegouts.size(); pegout_idx++) {
            pegout_kernels.insert({kernel_pegouts[pegout_idx], {kernel.GetKernelID(), pegout_idx}});
        }
    }

    for (size_t i = 1; i < hogex_wtx->tx->vout.size(); i++) {
        const CTxOut& hogex_out = hogex_wtx->tx->vout[i];
        auto iter = pegout_kernels.find(PegOutCoin{hogex_out.nValue, hogex_out.scriptPubKey});
        assert(iter != pegout_kernels.end());
        hogex_wtx->pegout_indices.push_back(iter->second);
        pegout_kernels.erase(iter);
    }

    assert(hogex_wtx->tx->vout.size() == hogex_wtx->pegout_indices.size());
    WalletBatch(wallet.GetDatabase()).WriteTx(*hogex_wtx);
}

bool AddWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    assert(wallet);
    std::vector<std::shared_ptr<CWallet>>::const_iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
    if (i != context.wallets.end()) return false;
    context.wallets.push_back(wallet);
    wallet->ConnectScriptPubKeyManNotifiers();
    wallet->NotifyCanGetAddressesChanged();
    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start, std::vector<bilingual_str>& warnings)
{
    assert(wallet);

    interfaces::Chain& chain = wallet->chain();
    std::string name = wallet->GetName();

    // Unregister with the validation interface which also drops shared ponters.
    wallet->m_chain_notifications_handler.reset();
    LOCK(context.wallets_mutex);
    std::vector<std::shared_ptr<CWallet>>::iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
    if (i == context.wallets.end()) return false;
    context.wallets.erase(i);

    // Write the wallet setting
    UpdateWalletSetting(chain, name, load_on_start, warnings);

    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start)
{
    std::vector<bilingual_str> warnings;
    return RemoveWallet(context, wallet, load_on_start, warnings);
}

std::vector<std::shared_ptr<CWallet>> GetWallets(WalletContext& context)
{
    LOCK(context.wallets_mutex);
    return context.wallets;
}

std::shared_ptr<CWallet> GetDefaultWallet(WalletContext& context, size_t& count)
{
    LOCK(context.wallets_mutex);
    count = context.wallets.size();
    return count == 1 ? context.wallets[0] : nullptr;
}

std::shared_ptr<CWallet> GetWallet(WalletContext& context, const std::string& name)
{
    LOCK(context.wallets_mutex);
    for (const std::shared_ptr<CWallet>& wallet : context.wallets) {
        if (wallet->GetName() == name) return wallet;
    }
    return nullptr;
}

std::unique_ptr<interfaces::Handler> HandleLoadWallet(WalletContext& context, LoadWalletFn load_wallet)
{
    LOCK(context.wallets_mutex);
    auto it = context.wallet_load_fns.emplace(context.wallet_load_fns.end(), std::move(load_wallet));
    return interfaces::MakeHandler([&context, it] { LOCK(context.wallets_mutex); context.wallet_load_fns.erase(it); });
}

void NotifyWalletLoaded(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    for (auto& load_wallet : context.wallet_load_fns) {
        load_wallet(interfaces::MakeWallet(context, wallet));
    }
}

static GlobalMutex g_loading_wallet_mutex;
static GlobalMutex g_wallet_release_mutex;
static std::condition_variable g_wallet_release_cv;
static std::set<std::string> g_loading_wallet_set GUARDED_BY(g_loading_wallet_mutex);
static std::set<std::string> g_unloading_wallet_set GUARDED_BY(g_wallet_release_mutex);

// Custom deleter for shared_ptr<CWallet>.
static void ReleaseWallet(CWallet* wallet)
{
    const std::string name = wallet->GetName();
    wallet->WalletLogPrintf("Releasing wallet\n");
    wallet->Flush();
    delete wallet;
    // Wallet is now released, notify UnloadWallet, if any.
    {
        LOCK(g_wallet_release_mutex);
        if (g_unloading_wallet_set.erase(name) == 0) {
            // UnloadWallet was not called for this wallet, all done.
            return;
        }
    }
    g_wallet_release_cv.notify_all();
}

void UnloadWallet(std::shared_ptr<CWallet>&& wallet)
{
    // Mark wallet for unloading.
    const std::string name = wallet->GetName();
    {
        LOCK(g_wallet_release_mutex);
        auto it = g_unloading_wallet_set.insert(name);
        assert(it.second);
    }
    // The wallet can be in use so it's not possible to explicitly unload here.
    // Notify the unload intent so that all remaining shared pointers are
    // released.
    wallet->NotifyUnload();

    // Time to ditch our shared_ptr and wait for ReleaseWallet call.
    wallet.reset();
    {
        WAIT_LOCK(g_wallet_release_mutex, lock);
        while (g_unloading_wallet_set.count(name) == 1) {
            g_wallet_release_cv.wait(lock);
        }
    }
}

namespace {
std::shared_ptr<CWallet> LoadWalletInternal(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    try {
        std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
        if (!database) {
            error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
            return nullptr;
        }

        context.chain->initMessage(_("Loading wallet…").translated);
        const std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), options.create_flags, error, warnings);
        if (!wallet) {
            error = Untranslated("Wallet loading failed.") + Untranslated(" ") + error;
            status = DatabaseStatus::FAILED_LOAD;
            return nullptr;
        }

        NotifyWalletLoaded(context, wallet);
        AddWallet(context, wallet);
        wallet->postInitProcess();

        // Write the wallet setting
        UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

        return wallet;
    } catch (const std::runtime_error& e) {
        error = Untranslated(e.what());
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
}
} // namespace

std::shared_ptr<CWallet> LoadWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    auto result = WITH_LOCK(g_loading_wallet_mutex, return g_loading_wallet_set.insert(name));
    if (!result.second) {
        error = Untranslated("Wallet already loading.");
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
    auto wallet = LoadWalletInternal(context, name, load_on_start, options, status, error, warnings);
    WITH_LOCK(g_loading_wallet_mutex, g_loading_wallet_set.erase(result.first));
    return wallet;
}

std::shared_ptr<CWallet> CreateWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    uint64_t wallet_creation_flags = options.create_flags;
    const SecureString& passphrase = options.create_passphrase;

    if (wallet_creation_flags & WALLET_FLAG_DESCRIPTORS) options.require_format = DatabaseFormat::SQLITE;

    // Indicate that the wallet is actually supposed to be blank and not just blank to make it encrypted
    bool create_blank = (wallet_creation_flags & WALLET_FLAG_BLANK_WALLET);

    // Born encrypted wallets need to be created blank first.
    if (!passphrase.empty()) {
        wallet_creation_flags |= WALLET_FLAG_BLANK_WALLET;
    }

    // Private keys must be disabled for an external signer wallet
    if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Private keys must be disabled when using an external signer");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Descriptor support must be enabled for an external signer wallet
    if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) && !(wallet_creation_flags & WALLET_FLAG_DESCRIPTORS)) {
        error = Untranslated("Descriptor support must be enabled when using an external signer");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Do not allow a passphrase when private keys are disabled
    if (!passphrase.empty() && (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Wallet::Verify will check if we're trying to create a wallet with a duplicate name.
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
    if (!database) {
        error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_VERIFY;
        return nullptr;
    }

    // Make the wallet
    context.chain->initMessage(_("Loading wallet…").translated);
    const std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), wallet_creation_flags, error, warnings);
    if (!wallet) {
        error = Untranslated("Wallet creation failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Encrypt the wallet
    if (!passphrase.empty() && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        if (!wallet->EncryptWallet(passphrase)) {
            error = Untranslated("Error: Wallet created but failed to encrypt.");
            status = DatabaseStatus::FAILED_ENCRYPT;
            return nullptr;
        }
        if (!create_blank) {
            // Unlock the wallet
            if (!wallet->Unlock(passphrase)) {
                error = Untranslated("Error: Wallet was encrypted but could not be unlocked");
                status = DatabaseStatus::FAILED_ENCRYPT;
                return nullptr;
            }

            // Set a seed for the wallet
            {
                LOCK(wallet->cs_wallet);
                if (wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                    wallet->SetupDescriptorScriptPubKeyMans();
                } else {
                    for (auto spk_man : wallet->GetActiveScriptPubKeyMans()) {
                        if (!spk_man->SetupGeneration()) {
                            error = Untranslated("Unable to generate initial keys");
                            status = DatabaseStatus::FAILED_CREATE;
                            return nullptr;
                        }
                    }
                }
            }

            // Relock the wallet
            wallet->Lock();
        }
    }

    NotifyWalletLoaded(context, wallet);
    AddWallet(context, wallet);
    wallet->postInitProcess();

    // Write the wallet settings
    UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

    // Legacy wallets are being deprecated, warn if a newly created wallet is legacy
    if (!(wallet_creation_flags & WALLET_FLAG_DESCRIPTORS)) {
        warnings.push_back(_("Wallet created successfully. The legacy wallet type is being deprecated and support for creating and opening legacy wallets will be removed in the future."));
    }

    status = DatabaseStatus::SUCCESS;
    return wallet;
}

std::shared_ptr<CWallet> RestoreWallet(WalletContext& context, const fs::path& backup_file, const std::string& wallet_name, std::optional<bool> load_on_start, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    DatabaseOptions options;
    ReadDatabaseArgs(*context.args, options);
    options.require_existing = true;

    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::u8path(wallet_name));
    auto wallet_file = wallet_path / "wallet.dat";
    std::shared_ptr<CWallet> wallet;

    try {
        if (!fs::exists(backup_file)) {
            error = Untranslated("Backup file does not exist");
            status = DatabaseStatus::FAILED_INVALID_BACKUP_FILE;
            return nullptr;
        }

        if (fs::exists(wallet_path) || !TryCreateDirectories(wallet_path)) {
            error = Untranslated(strprintf("Failed to create database path '%s'. Database already exists.", fs::PathToString(wallet_path)));
            status = DatabaseStatus::FAILED_ALREADY_EXISTS;
            return nullptr;
        }

        fs::copy_file(backup_file, wallet_file, fs::copy_options::none);

        wallet = LoadWallet(context, wallet_name, load_on_start, options, status, error, warnings);
    } catch (const std::exception& e) {
        assert(!wallet);
        if (!error.empty()) error += Untranslated("\n");
        error += strprintf(Untranslated("Unexpected exception: %s"), e.what());
    }
    if (!wallet) {
        fs::remove(wallet_file);
        fs::remove(wallet_path);
    }

    return wallet;
}

CWallet::CWallet(interfaces::Chain* chain, const std::string& name, const ArgsManager& args, std::unique_ptr<WalletDatabase> database)
    : m_args(args),
      m_chain(chain),
      m_name(name),
      m_database(std::move(database))
{
    mweb_wallet = std::make_shared<MWEB::Wallet>(this);
}

/** @defgroup mapWallet
 *
 * @{
 */
CWalletTx* CWallet::GetWalletTx(const uint256& hash)
{
    AssertLockHeld(cs_wallet);
    auto it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return nullptr;
    return &(it->second);
}

const CWalletTx* CWallet::GetWalletTx(const uint256& hash) const
{
    AssertLockHeld(cs_wallet);
    const auto it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return nullptr;
    return &(it->second);
}

void CWallet::UpgradeKeyMetadata()
{
    if (IsLocked() || IsWalletFlagSet(WALLET_FLAG_KEY_ORIGIN_METADATA)) {
        return;
    }

    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return;
    }

    spk_man->UpgradeKeyMetadata();
    SetWalletFlag(WALLET_FLAG_KEY_ORIGIN_METADATA);
}

void CWallet::UpgradeDescriptorCache()
{
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) || IsLocked() || IsWalletFlagSet(WALLET_FLAG_LAST_HARDENED_XPUB_CACHED)) {
        return;
    }

    for (ScriptPubKeyMan* spkm : GetAllScriptPubKeyMans()) {
        DescriptorScriptPubKeyMan* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm);
        desc_spkm->UpgradeDescriptorCache();
    }
    SetWalletFlag(WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase, bool accept_no_keys)
{
    CCrypter crypter;
    CKeyingMaterial _vMasterKey;

    {
        LOCK(cs_wallet);
        for (const MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                continue; // try another master key
            if (Unlock(_vMasterKey, accept_no_keys)) {
                // Now that we've unlocked, upgrade the key metadata
                UpgradeKeyMetadata();
                // Now that we've unlocked, upgrade the descriptor cache
                UpgradeDescriptorCache();

                // MWEB: Refresh loaded keychains after unlock.
                for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
                    spk_man->LoadMWEBKeychain();
                }
                mweb_wallet->UpgradeCoins();

                return true;
            }
        }
    }
    return false;
}

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    bool fWasLocked = IsLocked();

    {
        LOCK(cs_wallet);
        Lock();

        CCrypter crypter;
        CKeyingMaterial _vMasterKey;
        for (MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strOldWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                return false;
            if (Unlock(_vMasterKey))
            {
                int64_t nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * (100 / ((double)(GetTimeMillis() - nStartTime))));

                nStartTime = GetTimeMillis();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = (pMasterKey.second.nDeriveIterations + static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime)))) / 2;

                if (pMasterKey.second.nDeriveIterations < 25000)
                    pMasterKey.second.nDeriveIterations = 25000;

                WalletLogPrintf("Wallet passphrase changed to an nDeriveIterations of %i\n", pMasterKey.second.nDeriveIterations);

                if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                    return false;
                if (!crypter.Encrypt(_vMasterKey, pMasterKey.second.vchCryptedKey))
                    return false;
                WalletBatch(GetDatabase()).WriteMasterKey(pMasterKey.first, pMasterKey.second);
                if (fWasLocked)
                    Lock();
                return true;
            }
        }
    }

    return false;
}

void CWallet::chainStateFlushed(const CBlockLocator& loc)
{
    // Don't update the best block until the chain is attached so that in case of a shutdown,
    // the rescan will be restarted at next startup.
    if (m_attaching_chain) {
        return;
    }
    WalletBatch batch(GetDatabase());
    batch.WriteBestBlock(loc);
}

bool CWallet::SetMinVersion(enum WalletFeature nVersion, WalletBatch* batch_in)
{
    LOCK(cs_wallet);
    if (nWalletVersion >= nVersion) {
        return true;
    }

    {
        bool success = true;
        WalletBatch* batch = batch_in ? batch_in : new WalletBatch(GetDatabase());
        if (nVersion > 40000)
            success = batch->WriteMinVersion(nVersion);
        if (!batch_in)
            delete batch;
        if (!success) {
            WalletLogPrintf("Failed to write minversion to database\n");
            return false;
        }
    }

    WalletLogPrintf("Setting minversion to %d\n", nVersion);
    nWalletVersion = nVersion;
    return true;
}

std::set<uint256> CWallet::GetConflicts(const uint256& txid) const
{
    std::set<uint256> result;
    AssertLockHeld(cs_wallet);

    const auto it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

    for (const AnyInput& txin : wtx.GetInputs())
    {
        if (mapTxSpends.count(txin.GetID()) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.GetID());
        for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it)
            result.insert(_it->second);
    }
    return result;
}

bool CWallet::HasWalletSpend(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);
    for (const AnyOutputID& output_id : wtx.GetOutputIDs()) {
        if (IsSpent(output_id)) {
            return true;
        }
    }
    return false;
}

void CWallet::Flush()
{
    GetDatabase().Flush();
}

void CWallet::Close()
{
    GetDatabase().Close();
}

void CWallet::SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    int nMinOrderPos = std::numeric_limits<int>::max();
    const CWalletTx* copyFrom = nullptr;
    for (TxSpends::iterator it = range.first; it != range.second; ++it) {
        const CWalletTx* wtx = &mapWallet.at(it->second);
        if (wtx->nOrderPos < nMinOrderPos) {
            nMinOrderPos = wtx->nOrderPos;
            copyFrom = wtx;
        }
    }

    if (!copyFrom) {
        return;
    }

    // Now copy data from copyFrom to rest:
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        CWalletTx* copyTo = &mapWallet.at(hash);
        if (copyFrom == copyTo) continue;
        assert(copyFrom && "Oldest wallet transaction in range assumed to have been found.");
        if (!copyFrom->IsEquivalentTo(*copyTo)) continue;
        copyTo->mapValue = copyFrom->mapValue;
        copyTo->vOrderForm = copyFrom->vOrderForm;
        // fTimeReceivedIsTxTime not copied on purpose
        // nTimeReceived not copied on purpose
        copyTo->nTimeSmart = copyFrom->nTimeSmart;
        copyTo->fFromMe = copyFrom->fFromMe;
        // nOrderPos not copied on purpose
        // cached members not copied on purpose
    }
}

/**
 * Outpoint is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSpent(const AnyOutputID& idx) const
{
    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(idx);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        const auto mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end()) {
            const CWalletTx& spend_tx = mit->second;
            if (spend_tx.m_lip005_hold && !spend_tx.isConfirmed() && !spend_tx.InMempool()) continue;
            // Partial MWEB spends are tracked using synthetic wallet txids, so
            // rely on wallet tx state instead of chain depth arithmetic.
            if (!spend_tx.isConflicted() && !spend_tx.isAbandoned())
                return true; // Spent
        }
    }
    return false;
}

void CWallet::AddToSpends(const AnyOutputID& idx, const uint256& wtxid, WalletBatch* batch)
{
    mapTxSpends.insert(std::make_pair(idx, wtxid));

    if (batch) {
        UnlockCoin(idx, batch);
    } else {
        WalletBatch temp_batch(GetDatabase());
        UnlockCoin(idx, &temp_batch);
    }

    std::pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(idx);
    SyncMetaData(range);
}


void CWallet::AddToSpends(const CWalletTx& wtx, WalletBatch* batch)
{
    if (wtx.IsCoinBase()) // Coinbases don't spend anything! 
        return;

    for (const AnyInput& input : wtx.GetInputs())
        AddToSpends(input.GetID(), wtx.GetHash(), batch);
}

void CWallet::AddMWEBOrigins(const CWalletTx& wtx)
{
    for (const mw::Hash& output_id : wtx.tx->mweb_tx.GetOutputIDs()) {
        AddMWEBOutputOrigin(output_id, wtx.GetHash());
    }

    if (wtx.mweb_wtx_info && wtx.mweb_wtx_info->received_output_id) {
        AddMWEBOutputOrigin(*wtx.mweb_wtx_info->received_output_id, wtx.GetHash());
    }

    for (const mw::Hash& kernel_id : wtx.tx->mweb_tx.GetKernelIDs()) {
        AddMWEBKernelOrigin(kernel_id, wtx.GetHash());
    }
}

void CWallet::AddMWEBKernelOrigin(const mw::Hash& kernel_id, const uint256& wallet_tx_hash)
{
    AssertLockHeld(cs_wallet);
    const auto range = mapKernelsMWEB.equal_range(kernel_id);
    for (auto origin = range.first; origin != range.second; ++origin) {
        if (origin->second == wallet_tx_hash) {
            return;
        }
    }
    mapKernelsMWEB.emplace(kernel_id, wallet_tx_hash);
}

void CWallet::AddMWEBOutputOrigin(const mw::Hash& output_id, const uint256& wallet_tx_hash)
{
    AssertLockHeld(cs_wallet);
    const auto range = mapOutputsMWEB.equal_range(output_id);
    for (auto origin = range.first; origin != range.second; ++origin) {
        if (origin->second == wallet_tx_hash) {
            return;
        }
    }
    mapOutputsMWEB.emplace(output_id, wallet_tx_hash);

    // The new claimant may take the output's credit from an existing one.
    if (mapOutputsMWEB.count(output_id) > 1) {
        MarkMWEBOutputClaimantsDirty(output_id);
    }
}

void CWallet::RemoveMWEBOutputOrigin(const mw::Hash& output_id, const uint256& wallet_tx_hash)
{
    AssertLockHeld(cs_wallet);
    const bool contested = mapOutputsMWEB.count(output_id) > 1;
    const auto range = mapOutputsMWEB.equal_range(output_id);
    for (auto origin = range.first; origin != range.second;) {
        origin = origin->second == wallet_tx_hash ? mapOutputsMWEB.erase(origin) : std::next(origin);
    }

    // A remaining claimant may become the output's credit owner.
    if (contested) {
        MarkMWEBOutputClaimantsDirty(output_id);
    }
}

void CWallet::MarkMWEBOutputClaimantsDirty(const mw::Hash& output_id)
{
    AssertLockHeld(cs_wallet);
    const auto range = mapOutputsMWEB.equal_range(output_id);
    for (auto origin = range.first; origin != range.second; ++origin) {
        const auto tx_iter = mapWallet.find(origin->second);
        if (tx_iter != mapWallet.end()) {
            tx_iter->second.MarkDirty();
        }
    }
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
    if (IsCrypted())
        return false;

    CKeyingMaterial _vMasterKey;

    _vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    GetStrongRandBytes(_vMasterKey);

    CMasterKey kMasterKey;

    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetStrongRandBytes(kMasterKey.vchSalt);

    CCrypter crypter;
    int64_t nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = static_cast<unsigned int>(2500000 / ((double)(GetTimeMillis() - nStartTime)));

    nStartTime = GetTimeMillis();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + static_cast<unsigned int>(kMasterKey.nDeriveIterations * 100 / ((double)(GetTimeMillis() - nStartTime)))) / 2;

    if (kMasterKey.nDeriveIterations < 25000)
        kMasterKey.nDeriveIterations = 25000;

    WalletLogPrintf("Encrypting Wallet with an nDeriveIterations of %i\n", kMasterKey.nDeriveIterations);

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
        return false;
    if (!crypter.Encrypt(_vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    {
        LOCK(cs_wallet);
        mapMasterKeys[++nMasterKeyMaxID] = kMasterKey;
        WalletBatch* encrypted_batch = new WalletBatch(GetDatabase());
        if (!encrypted_batch->TxnBegin()) {
            delete encrypted_batch;
            encrypted_batch = nullptr;
            return false;
        }
        encrypted_batch->WriteMasterKey(nMasterKeyMaxID, kMasterKey);

        for (const auto& spk_man_pair : m_spk_managers) {
            auto spk_man = spk_man_pair.second.get();
            if (!spk_man->Encrypt(_vMasterKey, encrypted_batch)) {
                encrypted_batch->TxnAbort();
                delete encrypted_batch;
                encrypted_batch = nullptr;
                // We now probably have half of our keys encrypted in memory, and half not...
                // die and let the user reload the unencrypted wallet.
                assert(false);
            }
        }

        // Encryption was introduced in version 0.4.0
        SetMinVersion(FEATURE_WALLETCRYPT, encrypted_batch);

        if (!encrypted_batch->TxnCommit()) {
            delete encrypted_batch;
            encrypted_batch = nullptr;
            // We now have keys encrypted in memory, but not on disk...
            // die to avoid confusion and let the user reload the unencrypted wallet.
            assert(false);
        }

        delete encrypted_batch;
        encrypted_batch = nullptr;

        Lock();
        Unlock(strWalletPassphrase);

        // If we are using descriptors, make new descriptors with a new seed
        if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) && !IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET)) {
           SetupDescriptorScriptPubKeyMans();
        }
        // MWEB: We don't have support for replacing HD seed due to complications from MWEB key management.
        // So for now, we don't generate a new seed.
        // else if (auto spk_man = GetLegacyScriptPubKeyMan()) {
        //     // if we are using HD, replace the HD seed with a new one
        //     if (spk_man->IsHDEnabled()) {
        //         if (!spk_man->SetupGeneration(true)) {
        //             return false;
        //         }
        //     }
        // }
        Lock();

        // Need to completely rewrite the wallet file; if we don't, bdb might keep
        // bits of the unencrypted private key in slack space in the database file.
        GetDatabase().Rewrite();

        // BDB seems to have a bad habit of writing old data into
        // slack space in .dat files; that is bad if the old data is
        // unencrypted private keys. So:
        GetDatabase().ReloadDbEnv();

    }
    NotifyStatusChanged(this);

    return true;
}

DBErrors CWallet::ReorderTransactions()
{
    LOCK(cs_wallet);
    WalletBatch batch(GetDatabase());

    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx into a sorted-by-time multimap.
    typedef std::multimap<int64_t, CWalletTx*> TxItems;
    TxItems txByTime;

    for (auto& entry : mapWallet)
    {
        CWalletTx* wtx = &entry.second;
        txByTime.insert(std::make_pair(wtx->nTimeReceived, wtx));
    }

    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second;
        int64_t& nOrderPos = pwtx->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            for (const int64_t& nOffsetStart : nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
    }
    batch.WriteOrderPosNext(nOrderPosNext);

    return DBErrors::LOAD_OK;
}

int64_t CWallet::IncOrderPosNext(WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    int64_t nRet = nOrderPosNext++;
    if (batch) {
        batch->WriteOrderPosNext(nOrderPosNext);
    } else {
        WalletBatch(GetDatabase()).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        for (std::pair<const uint256, CWalletTx>& item : mapWallet)
            item.second.MarkDirty();
    }
}

bool CWallet::MarkReplaced(const uint256& originalHash, const uint256& newHash)
{
    LOCK(cs_wallet);

    auto mi = mapWallet.find(originalHash);

    // There is a bug if MarkReplaced is not called on an existing wallet transaction.
    assert(mi != mapWallet.end());

    CWalletTx& wtx = (*mi).second;

    // Ensure for now that we're not overwriting data
    assert(wtx.mapValue.count("replaced_by_txid") == 0);

    wtx.mapValue["replaced_by_txid"] = newHash.ToString();

    // Refresh mempool status without waiting for transactionRemovedFromMempool or transactionAddedToMempool
    RefreshMempoolStatus(wtx, chain());

    WalletBatch batch(GetDatabase());

    bool success = true;
    if (!batch.WriteTx(wtx)) {
        WalletLogPrintf("%s: Updating batch tx %s failed\n", __func__, wtx.GetHash().ToString());
        success = false;
    }

    NotifyTransactionChanged(originalHash, CT_UPDATED);

    return success;
}

void CWallet::SetSpentKeyState(WalletBatch& batch, const AnyOutputID& output_id, bool used, std::set<CTxDestination>& tx_destinations)
{
    AssertLockHeld(cs_wallet);
    const CWalletTx* srctx = FindWalletTx(output_id);
    if (!srctx) return;

    CTxDestination dst;
    if (ExtractOutputDestination(*srctx, output_id, dst)) {
        if (IsMine(dst)) {
            if (used != IsAddressUsed(dst)) {
                if (used) {
                    tx_destinations.insert(dst);
                }
                SetAddressUsed(batch, dst, used);
            }
        }
    }
}

bool CWallet::IsSpentKey(const CWalletTx& wtx, const AnyOutputID& output_id) const
{
    AssertLockHeld(cs_wallet);
    CTxDestination dest;
    if (!ExtractOutputDestination(wtx, output_id, dest)) {
        return false;
    }

    return IsSpentKey(dest);
}

bool CWallet::IsSpentKey(const CTxDestination& dest) const
{
    AssertLockHeld(cs_wallet);

    if (IsAddressUsed(dest)) {
        return true;
    }

    if (std::holds_alternative<StealthAddress>(dest)) {
        return false;
    }

    GenericAddress output_address(dest);
    if (IsLegacy()) {
        LegacyScriptPubKeyMan* spk_man = GetLegacyScriptPubKeyMan();
        assert(spk_man != nullptr);
        for (const auto& keyid : GetAffectedKeys(output_address, *spk_man)) {
            WitnessV0KeyHash wpkh_dest(keyid);
            if (IsAddressUsed(wpkh_dest)) {
                return true;
            }
            ScriptHash sh_wpkh_dest(GetScriptForDestination(wpkh_dest));
            if (IsAddressUsed(sh_wpkh_dest)) {
                return true;
            }
            PKHash pkh_dest(keyid);
            if (IsAddressUsed(pkh_dest)) {
                return true;
            }
        }
    }
    return false;
}

CWalletTx* CWallet::AddToWallet(CTransactionRef tx, const std::optional<MWEB::WalletTxInfo>& mweb_wtx_info, const TxState& state, const UpdateWalletTxFn& update_wtx, bool fFlushOnClose, bool rescanning_old_block)
{
    return AddToWallet(std::move(tx), mweb_wtx_info, state, update_wtx, fFlushOnClose, rescanning_old_block, /*disconnected_block=*/false);
}

CWalletTx* CWallet::AddToWallet(CTransactionRef tx, const std::optional<MWEB::WalletTxInfo>& mweb_wtx_info, const TxState& state, const UpdateWalletTxFn& update_wtx, bool fFlushOnClose, bool rescanning_old_block, bool disconnected_block)
{
    LOCK(cs_wallet);

    const uint256 hash = CWalletTx(tx, state, mweb_wtx_info).GetHash();
    const auto existing = mapWallet.find(hash);
    if (existing != mapWallet.end()) {
        const TxStateConfirmed* confirmed = existing->second.state<TxStateConfirmed>();
        const TxStateConfirmed* incoming = std::get_if<TxStateConfirmed>(&state);
        if (!disconnected_block && confirmed != nullptr && (incoming == nullptr || incoming->confirmed_block_hash != confirmed->confirmed_block_hash)) {
            bool active{false};
            if (HaveChain() && chain().findBlock(confirmed->confirmed_block_hash, FoundBlock().inActiveChain(active)) && active) {
                // A relayed transaction can reuse an MWEB txid without being
                // the transaction mined in this block. Only a reorg may remove
                // an active confirmation.
                return &existing->second;
            }
        }
    }

    WalletBatch batch(GetDatabase(), fFlushOnClose);

    // Gate ID-only MWEB receives before changing in-memory wallet state. If
    // this write fails, a later unrelated update must not be able to persist
    // the v24-only record without the minversion.
    if (mweb_wtx_info && mweb_wtx_info->received_output_id && !SetMinVersion(FEATURE_V24, &batch)) {
        return nullptr;
    }

    CWalletTx tmp_wtx(tx, state, mweb_wtx_info);
    std::vector<uint256> removed_partial_mweb_hashes;

    if (IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
        // Mark used destinations
        std::set<CTxDestination> tx_destinations;

        for (const AnyInput& input : tmp_wtx.GetInputs()) {
            SetSpentKeyState(batch, input.GetID(), true, tx_destinations);
        }

        MarkDestinationsDirty(tx_destinations);
    }

    const bool has_tx_data = tx->HasMWEBTx() || !tx->IsNull();

    // During restore/rescan we can create synthetic wallet rows for received
    // and spent MWEB outputs before learning the full transaction. If the
    // transaction is later seen, collapse those partial rows into the
    // canonical txid entry before the map insertion below.
    if (tx->HasMWEBTx()) {
        struct PartialMWEBMatch {
            uint256 wallet_tx_hash;
            std::optional<mw::Hash> received_output_id;
            std::optional<mw::Hash> spent_output_id;
            int64_t order_pos;
        };

        const std::set<mw::Hash> spent_ids = tx->mweb_tx.GetSpentIDs();
        std::vector<PartialMWEBMatch> partial_matches;
        for (const auto& [wallet_tx_hash, partial_wtx] : mapWallet) {
            if (!partial_wtx.IsPartialMWEB()) {
                continue;
            }

            const std::optional<mw::Hash> received_output_id = partial_wtx.GetMWEBReceivedOutputID();
            const std::optional<mw::Hash> spent_output_id = partial_wtx.mweb_wtx_info->spent_input;
            const TxStateConfirmed* partial_confirmed = partial_wtx.state<TxStateConfirmed>();
            const TxStateConfirmed* full_confirmed = std::get_if<TxStateConfirmed>(&state);
            if (partial_confirmed != nullptr && (full_confirmed == nullptr || full_confirmed->confirmed_block_hash != partial_confirmed->confirmed_block_hash)) {
                continue;
            }
            const bool matches_receive = received_output_id && tx->HasOutput(AnyOutputID(*received_output_id));
            const bool matches_spend = spent_output_id && spent_ids.count(*spent_output_id) > 0;
            if (!matches_receive && !matches_spend) continue;

            partial_matches.push_back({
                wallet_tx_hash,
                matches_receive ? received_output_id : std::nullopt,
                matches_spend ? spent_output_id : std::nullopt,
                partial_wtx.nOrderPos,
            });
        }

        if (!partial_matches.empty()) {
            std::sort(partial_matches.begin(), partial_matches.end(), [](const auto& lhs, const auto& rhs) {
                return std::tie(lhs.order_pos, lhs.wallet_tx_hash) < std::tie(rhs.order_pos, rhs.wallet_tx_hash);
            });

            const bool had_full_hash = mapWallet.count(hash) != 0;
            const uint256& primary_partial_hash = partial_matches.front().wallet_tx_hash;

            for (const auto& match : partial_matches) {
                if (match.received_output_id) {
                    RemoveMWEBOutputOrigin(*match.received_output_id, match.wallet_tx_hash);
                }
                if (match.spent_output_id) {
                    auto range = mapTxSpends.equal_range(*match.spent_output_id);
                    for (auto spend = range.first; spend != range.second;) {
                        if (spend->second == match.wallet_tx_hash) {
                            spend = mapTxSpends.erase(spend);
                        } else {
                            ++spend;
                        }
                    }
                }
            }

            if (!had_full_hash) {
                auto node = mapWallet.extract(primary_partial_hash);
                assert(!node.empty());
                node.key() = hash;

                auto inserted = mapWallet.insert(std::move(node));
                assert(inserted.inserted);
                removed_partial_mweb_hashes.push_back(primary_partial_hash);
            }

            for (const auto& match : partial_matches) {
                if (!had_full_hash && match.wallet_tx_hash == primary_partial_hash) {
                    continue;
                }

                auto partial_iter = mapWallet.find(match.wallet_tx_hash);
                if (partial_iter == mapWallet.end()) {
                    continue;
                }

                wtxOrdered.erase(partial_iter->second.m_it_wtxOrdered);
                mapWallet.erase(partial_iter);
                removed_partial_mweb_hashes.push_back(match.wallet_tx_hash);
            }

            std::sort(removed_partial_mweb_hashes.begin(), removed_partial_mweb_hashes.end());
            removed_partial_mweb_hashes.erase(std::unique(removed_partial_mweb_hashes.begin(), removed_partial_mweb_hashes.end()), removed_partial_mweb_hashes.end());

            WalletLogPrintf("Upgraded %u partial MWEB wallet tx(s) into %s\n", static_cast<unsigned>(partial_matches.size()), hash.ToString());
        }
    }

    // Inserts only if not already there, returns tx inserted or tx found
    auto ret = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(hash), std::forward_as_tuple(tx, state, mweb_wtx_info));
    CWalletTx& wtx = (*ret.first).second;
    bool fInsertedNew = ret.second;
    bool fUpdated = update_wtx && update_wtx(wtx, fInsertedNew);
    if (fInsertedNew) {
        wtx.nTimeReceived = GetTime();
        wtx.nOrderPos = IncOrderPosNext(&batch);
        wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
        wtx.nTimeSmart = ComputeTimeSmart(wtx, rescanning_old_block);
        AddToSpends(wtx, &batch);
        AddMWEBOrigins(wtx);
    }

    if (!fInsertedNew)
    {
        if (state.index() != wtx.m_state.index()) {
            wtx.m_state = state;
            fUpdated = true;
        } else if (TxStateSerializedIndex(wtx.m_state) != TxStateSerializedIndex(state) ||
                   TxStateSerializedBlockHash(wtx.m_state) != TxStateSerializedBlockHash(state)) {
            // Same state type, but persisted confirmation details changed. This
            // lets MWEB rows replace an old placeholder block index with either
            // NO_POSITION_IN_BLOCK or the real base-chain transaction position.
            wtx.m_state = state;
            fUpdated = true;
        }
        
        // MWEB: If we have only a partial transaction, and tx is not partial, replace it.
        if (wtx.IsPartialMWEB() && has_tx_data) {
            wtx.SetTx(tx);
            wtx.mweb_wtx_info = mweb_wtx_info;
            AddToSpends(wtx, &batch);
            AddMWEBOrigins(wtx);
            fUpdated = true;
        } else if (tx->HasWitness() && !wtx.tx->HasWitness() && !(wtx.tx->HasMWEBTx() && !tx->HasMWEBTx())) {
            // If we have a witness-stripped version of this transaction, and we
            // see a new version with a witness, then we must be upgrading a pre-segwit
            // wallet.  Store the new version of the transaction with the witness,
            // as the stripped-version must be invalid.
            // TODO: Store all versions of the transaction, instead of just one.
            wtx.SetTx(tx);
            // Keep the MWEB indexes complete if the new version carries a body.
            AddMWEBOrigins(wtx);
            fUpdated = true;
        }
    }

    if (UpdateLIP005Deposit(wtx)) fUpdated = true;
    // A confirmation lets the wallet use the actual outputs but does not
    // authorize automatic resubmission if that confirmation disconnects.
    if (fInsertedNew && !wtx.isConfirmed()) {
        for (const auto& input : wtx.GetInputs()) {
            const auto* parent = FindPrevTx(input);
            if (parent && parent->m_lip005_hold && !parent->isConfirmed()) {
                wtx.m_lip005_hold = true;
                break;
            }
        }
    }

    //// debug print
    WalletLogPrintf("AddToWallet %s  %s%s\n", hash.ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""));

    // Write to disk
    if (fInsertedNew || fUpdated) {
        // ID-only MWEB receive records are silently mis-read (not rejected)
        // by pre-v24 releases, so gate the wallet before persisting one.
        if (wtx.mweb_wtx_info && wtx.mweb_wtx_info->received_output_id) {
            if (!SetMinVersion(FEATURE_V24, &batch)) {
                return nullptr;
            }
        }
        if (!batch.WriteTx(wtx))
            return nullptr;
    }

    for (const uint256& removed_hash : removed_partial_mweb_hashes) {
        if (!batch.EraseTx(removed_hash)) {
            return nullptr;
        }
    }

    // Break debit/credit balance caches:
    wtx.MarkDirty();

    for (const uint256& removed_hash : removed_partial_mweb_hashes) {
        NotifyTransactionChanged(removed_hash, CT_DELETED);
    }

    // Notify UI of new or updated transaction
    NotifyTransactionChanged(hash, fInsertedNew ? CT_NEW : CT_UPDATED);

#if HAVE_SYSTEM
    // notify an external script when a wallet transaction comes in or is updated
    std::string strCmd = m_args.GetArg("-walletnotify", "");

    if (!strCmd.empty())
    {
        ReplaceAll(strCmd, "%s", hash.GetHex());
        if (auto* conf = wtx.state<TxStateConfirmed>())
        {
            ReplaceAll(strCmd, "%b", conf->confirmed_block_hash.GetHex());
            ReplaceAll(strCmd, "%h", ToString(conf->confirmed_block_height));
        } else {
            ReplaceAll(strCmd, "%b", "unconfirmed");
            ReplaceAll(strCmd, "%h", "-1");
        }
#ifndef WIN32
        // Substituting the wallet name isn't currently supported on windows
        // because windows shell escaping has not been implemented yet:
        // https://github.com/bitcoin/bitcoin/pull/13339#issuecomment-537384875
        // A few ways it could be implemented in the future are described in:
        // https://github.com/bitcoin/bitcoin/pull/13339#issuecomment-461288094
        ReplaceAll(strCmd, "%w", ShellEscape(GetName()));
#endif
        std::thread t(runCommand, strCmd);
        t.detach(); // thread runs free
    }
#endif
    
    return &wtx;
}

bool CWallet::LoadToWallet(const CWalletTx& wtx_in)
{
    const auto& ins = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(wtx_in.GetHash()), std::forward_as_tuple(wtx_in.tx, wtx_in.m_state, wtx_in.mweb_wtx_info));
    if (!ins.second) {
        const CWalletTx& existing = ins.first->second;

        // Partial MWEB entries are keyed by WalletTxInfo hash rather than txid.
        // During wallet db upgrades, both a legacy-keyed record and the canonical
        // keyed record can be present for the same logical partial transaction.
        // If we encounter this exact duplicate while loading, keep the first one
        // and continue instead of treating the wallet as corrupt.
        if (wtx_in.IsPartialMWEB() && existing.IsPartialMWEB() && existing.mweb_wtx_info == wtx_in.mweb_wtx_info) {
            WalletLogPrintf("Ignoring duplicate partial MWEB wallet tx %s during load\n", wtx_in.GetHash().ToString());
            return true;
        }

        return false;
    }

    CWalletTx& wtx = ins.first->second;

    // mapWallet.emplace(...) initialized tx/state/mweb_wtx_info. Copy the rest of
    // the fields that are serialized for wallet transaction metadata.
    // Do not copy runtime-only members (ordering iterator, caches), which are
    // reconstructed below or lazily recomputed.
    wtx.mapValue = wtx_in.mapValue;
    wtx.vOrderForm = wtx_in.vOrderForm;
    wtx.fTimeReceivedIsTxTime = wtx_in.fTimeReceivedIsTxTime;
    wtx.nTimeReceived = wtx_in.nTimeReceived;
    wtx.nTimeSmart = wtx_in.nTimeSmart;
    wtx.fFromMe = wtx_in.fFromMe;
    wtx.nOrderPos = wtx_in.nOrderPos;
    wtx.pegout_indices = wtx_in.pegout_indices;
    wtx.m_lip005_deposit = wtx_in.m_lip005_deposit;
    wtx.m_lip005_previous = wtx_in.m_lip005_previous;
    wtx.m_lip005_hold = wtx_in.m_lip005_hold;
    wtx.m_lip005_checked = wtx_in.m_lip005_checked;

    // If wallet doesn't have a chain (e.g when using litecoin-wallet tool),
    // don't bother to update txn.
    if (HaveChain()) {
        bool active;
        auto lookup_block = [&](const uint256& hash, int& height, TxState& state) {
            // If tx block (or conflicting block) was reorged out of chain
            // while the wallet was shutdown, change tx status to UNCONFIRMED
            // and reset block height, hash, and index. ABANDONED tx don't have
            // associated blocks and don't need to be updated. The case where a
            // transaction was reorged out while online and then reconfirmed
            // while offline is covered by the rescan logic.
            if (!chain().findBlock(hash, FoundBlock().inActiveChain(active).height(height)) || !active) {
                state = TxStateInactive{};
            }
        };
        if (auto* conf = wtx.state<TxStateConfirmed>()) {
            lookup_block(conf->confirmed_block_hash, conf->confirmed_block_height, wtx.m_state);
        } else if (auto* conf = wtx.state<TxStateConflicted>()) {
            lookup_block(conf->conflicting_block_hash, conf->conflicting_block_height, wtx.m_state);
        }
    }

    wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
    AddToSpends(wtx);
    AddMWEBOrigins(wtx);
    for (const AnyInput& input : wtx.GetInputs()) {
        CWalletTx* prevtx = FindPrevTx(input);
        if (prevtx != nullptr) {
            if (auto* prev = prevtx->state<TxStateConflicted>()) {
                MarkConflicted(prev->conflicting_block_hash, prev->conflicting_block_height, wtx.GetHash());
            }
        }
    }
    return true;
}

bool CWallet::AddToWalletIfInvolvingMe(const CTransactionRef& ptx, const std::optional<MWEB::WalletTxInfo>& mweb_wtx_info, const SyncTxState& state, bool fUpdate, bool rescanning_old_block, bool disconnected_block)
{
    TxState tx_state = std::visit([](auto&& s) -> TxState { return s; }, state);
    CWalletTx wtx(ptx, tx_state, mweb_wtx_info);
    uint256 hash = wtx.GetHash();

    const CTransaction& tx = *ptx;
    {
        AssertLockHeld(cs_wallet);

        const bool fExisted = mapWallet.count(hash) != 0;

        // MWEB: We must call rewind outputs before checking if the transaction is ours, since those checks depend on the mw::WalletCoin's that are rewound.
        // Only do so the first time the transaction is seen: rewinding trial-scans
        // every unknown output against the wallet's keychains, so repeating it on
        // each re-sync (mempool update, block connect/disconnect, rescan) would let
        // a sender who pads a transaction to the wallet with decoy outputs buy that
        // scan over and over. A known transaction had its outputs rewound when it
        // was added, block outputs are scanned once per block by SyncMWEBBlock, and
        // UpgradeCoins retries every stored transaction when keychains are loaded
        // or refreshed.
        if (!fExisted) mweb_wallet->RewindOutputs(tx);

        if (auto* conf = std::get_if<TxStateConfirmed>(&state)) {
            for (const AnyInput& input : wtx.GetInputs()) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(input.GetID());
                while (range.first != range.second) {
                    if (range.first->second != hash) {
                        WalletLogPrintf("Transaction %s (in block %s) conflicts with wallet transaction %s (both spend %s)\n", hash.ToString(), conf->confirmed_block_hash.ToString(), range.first->second.ToString(), range.first->first.ToString());
                        MarkConflicted(conf->confirmed_block_hash, conf->confirmed_block_height, range.first->second);
                    }
                    range.first++;
                }
            }
        }

        if (fExisted && !fUpdate) return false;
        if (fExisted || IsMine(tx, mweb_wtx_info) || IsFromMe(tx, mweb_wtx_info))
        {
            /* Check if any keys in the wallet keypool that were supposed to be unused
             * have appeared in a new transaction. If so, remove those keys from the keypool.
             * This can happen when restoring an old wallet backup that does not contain
             * the mostly recently created transactions from newer versions of the wallet.
             */

            // Find all used output addresses
            std::vector<GenericAddress> used_addresses;
            for (const AnyOutputID& output_id : wtx.GetOutputIDs(OutputIdMode::WALLET_OUTPUTS)) {
                CTxDestination output_dest;
                if (!ExtractOutputDestination(wtx, output_id, output_dest)) {
                    continue;
                }

                used_addresses.push_back(GenericAddress(output_dest));
            }

            // Include pegout scripts
            for (const PegOutCoin& pegout : tx.mweb_tx.GetPegOuts()) {
                used_addresses.push_back(GenericAddress(pegout.GetScriptPubKey()));
            }

            // Mark the addresses as used
            for (const GenericAddress& dest_addr : used_addresses) {
                for (const auto& spk_man : GetScriptPubKeyMans(dest_addr)) {
                    for (auto &dest : spk_man->MarkUnusedAddresses(dest_addr)) {
                        // If internal flag is not defined try to infer it from the ScriptPubKeyMan
                        if (!dest.internal.has_value()) {
                            dest.internal = IsInternalScriptPubKeyMan(spk_man);
                        }

                        // skip if can't determine whether it's a receiving address or not
                        if (!dest.internal.has_value()) continue;

                        // If this is a receiving address and it's not in the address book yet
                        // (e.g. it wasn't generated on this node or we're restoring from backup)
                        // add it to the address book for proper transaction accounting
                        if (!*dest.internal && !FindAddressBookEntry(dest.dest, /* allow_change= */ false)) {
                            SetAddressBook(dest.dest, "", "receive");
                        }
                    }
                }
            }

            // Block disconnection override an abandoned tx as unconfirmed
            // which means user may have to call abandontransaction again
            CWalletTx* wtx = AddToWallet(MakeTransactionRef(tx), mweb_wtx_info, tx_state, /*update_wtx=*/nullptr, /*fFlushOnClose=*/false, rescanning_old_block, disconnected_block);
            if (!wtx) {
                // Can only be nullptr if there was a db write error (missing db, read-only db or a db engine internal writing error).
                // As we only store arriving transaction in this process, and we don't want an inconsistent state, let's throw an error.
                throw std::runtime_error("DB error adding transaction to wallet, write failed");
            }
            return true;
        }
    }
    return false;
}

bool CWallet::TransactionCanBeAbandoned(const uint256& hashTx) const
{
    LOCK(cs_wallet);
    const CWalletTx* wtx = GetWalletTx(hashTx);
    return wtx && !wtx->isAbandoned() && GetTxDepthInMainChain(*wtx) == 0 && !wtx->InMempool();
}

void CWallet::MarkInputsDirty(const CTransactionRef& tx, const std::optional<MWEB::WalletTxInfo>& mweb_wtx_info)
{
    CWalletTx wtx(tx, TxStateInactive{}, mweb_wtx_info);
    for (const AnyInput& input : wtx.GetInputs()) {
        CWalletTx* prev = FindPrevTx(input);
        if (prev != nullptr) {
            prev->MarkDirty();
        }
    }
}

void CWallet::SyncCanonicalBlockTransaction(const CTransactionRef& tx, const CBlock& block, const uint256& block_hash, int block_height, int index, bool update_tx, bool rescanning_old_block)
{
    AssertLockHeld(cs_wallet);
    const auto existing = mapWallet.find(tx->GetHash());
    const TxStateConfirmed* existing_confirmation = existing == mapWallet.end() ? nullptr : existing->second.state<TxStateConfirmed>();
    const bool repair_confirmed_body = existing_confirmation != nullptr && existing_confirmation->confirmed_block_hash == block_hash;
    bool canonical_receive{false};
    if (!update_tx && !repair_confirmed_body && existing != mapWallet.end() && existing->second.tx->HasMWEBTx()) {
        canonical_receive = std::any_of(tx->vout.begin(), tx->vout.end(), [&](const CTxOut& output) {
            return !output.scriptPubKey.IsMWEBPegin() && IsMine(GenericAddress{output.scriptPubKey}) != ISMINE_NO;
        });
    }
    if ((update_tx || repair_confirmed_body || canonical_receive) && existing != mapWallet.end() && existing->second.tx->HasMWEBTx()) {
        bool body_matches{false};
        if (!block.mweb_block.IsNull()) {
            const auto output_ids = block.mweb_block.GetOutputIDs();
            const auto spent_ids = block.mweb_block.GetSpentIDs();
            body_matches = MWEBTxMatchesBlock(existing->second, block, block.mweb_block.GetKernelIDs(),
                                              {output_ids.begin(), output_ids.end()}, {spent_ids.begin(), spent_ids.end()});
        }
        if (!body_matches) {
            const CTransactionRef old_tx = existing->second.tx;
            const std::optional<MWEB::WalletTxInfo> old_info = existing->second.mweb_wtx_info;
            const uint256 wallet_txid = existing->first;
            const auto strip_unmined_mweb_body = [&](CWalletTx& wtx, bool inserted) {
                if (inserted || !wtx.tx->HasMWEBTx()) return false;
                for (const mw::Hash& output_id : wtx.tx->mweb_tx.GetOutputIDs()) {
                    RemoveMWEBOutputOrigin(output_id, wallet_txid);
                }
                if (wtx.GetMWEBReceivedOutputID()) {
                    RemoveMWEBOutputOrigin(*wtx.GetMWEBReceivedOutputID(), wallet_txid);
                }
                for (const mw::Hash& kernel_id : wtx.tx->mweb_tx.GetKernelIDs()) {
                    const auto range = mapKernelsMWEB.equal_range(kernel_id);
                    for (auto kernel = range.first; kernel != range.second;) {
                        kernel = kernel->second == wallet_txid ? mapKernelsMWEB.erase(kernel) : std::next(kernel);
                    }
                }
                for (const mw::Hash& spent_id : wtx.tx->mweb_tx.GetSpentIDs()) {
                    const auto range = mapTxSpends.equal_range(spent_id);
                    for (auto spend = range.first; spend != range.second;) {
                        spend = spend->second == wallet_txid ? mapTxSpends.erase(spend) : std::next(spend);
                    }
                }
                wtx.SetTx(tx);
                wtx.mweb_wtx_info.reset();
                wtx.MarkDirty();
                return true;
            };
            if (AddToWallet(tx, std::nullopt, TxStateConfirmed{block_hash, block_height, index}, strip_unmined_mweb_body,
                            /*fFlushOnClose=*/false, rescanning_old_block) == nullptr) {
                throw std::runtime_error("DB error replacing unmined MWEB wallet body");
            }
            MarkInputsDirty(old_tx, old_info);
        }
    }

    SyncTransaction(tx, std::nullopt, TxStateConfirmed{block_hash, block_height, index}, update_tx, rescanning_old_block);
}

void CWallet::SyncMWEBBlock(const CBlock& block, const uint256& block_hash, int block_height, bool update_tx, bool rescanning_old_block, bool update_mempool_status)
{
    AssertLockHeld(cs_wallet);
    assert(!block.mweb_block.IsNull());

    UpdateHogExMWEBIndices(*this, block);

    const std::set<mw::Hash> block_kernel_ids = block.mweb_block.GetKernelIDs();
    const auto output_ids = block.mweb_block.GetOutputIDs();
    const auto spent_ids = block.mweb_block.GetSpentIDs();
    const std::set<mw::Hash> block_output_ids(output_ids.begin(), output_ids.end());
    const std::set<mw::Hash> block_spent_ids(spent_ids.begin(), spent_ids.end());

    // Only a wallet transaction that shares a kernel, an output, an input or
    // its txid with the block can be mined by it, or have been recorded as
    // mined by it. Look those up instead of walking the whole wallet, which a
    // rescan would otherwise do once per block.
    std::set<uint256> candidate_txids;
    for (const mw::Hash& kernel_id : block_kernel_ids) {
        const auto range = mapKernelsMWEB.equal_range(kernel_id);
        for (auto origin = range.first; origin != range.second; ++origin) candidate_txids.insert(origin->second);
    }
    for (const mw::Hash& output_id : block_output_ids) {
        const auto range = mapOutputsMWEB.equal_range(output_id);
        for (auto origin = range.first; origin != range.second; ++origin) candidate_txids.insert(origin->second);
    }
    for (const mw::Hash& spent_id : block_spent_ids) {
        const auto range = mapTxSpends.equal_range(spent_id);
        for (auto spend = range.first; spend != range.second; ++spend) candidate_txids.insert(spend->second);
    }
    for (const CTransactionRef& tx : block.vtx) {
        candidate_txids.insert(tx->GetHash());
    }

    std::vector<uint256> known_txids;
    std::vector<uint256> invalid_confirmations;
    std::vector<uint256> partially_mined_txids;
    for (const uint256& wallet_txid : candidate_txids) {
        const auto entry = mapWallet.find(wallet_txid);
        if (entry == mapWallet.end()) continue;

        const CWalletTx& wtx = entry->second;
        if (wtx.IsPartialMWEB() || !wtx.tx->HasMWEBTx()) continue;

        if (MWEBTxMatchesBlock(wtx, block, block_kernel_ids, block_output_ids, block_spent_ids)) {
            known_txids.push_back(wallet_txid);
        } else if (const TxStateConfirmed* confirmed = wtx.state<TxStateConfirmed>()) {
            if (confirmed->confirmed_block_hash == block_hash) invalid_confirmations.push_back(wallet_txid);
        } else if (wtx.InMempool()) {
            const std::set<mw::Hash> tx_kernel_ids = wtx.tx->mweb_tx.GetKernelIDs();
            if (std::any_of(tx_kernel_ids.begin(), tx_kernel_ids.end(), [&](const mw::Hash& id) { return block_kernel_ids.count(id) > 0; })) {
                partially_mined_txids.push_back(wallet_txid);
            }
        }
    }

    if (!invalid_confirmations.empty() || !partially_mined_txids.empty()) {
        WalletBatch batch(GetDatabase(), /*flush_on_close=*/false);
        invalid_confirmations.insert(invalid_confirmations.end(), partially_mined_txids.begin(), partially_mined_txids.end());
        for (const uint256& wallet_txid : invalid_confirmations) {
            CWalletTx& wtx = mapWallet.at(wallet_txid);
            wtx.m_state = TxStateInactive{};
            wtx.MarkDirty();
            if (!batch.WriteTx(wtx)) throw std::runtime_error("DB error reconciling partial MWEB transaction");
            NotifyTransactionChanged(wallet_txid, CT_UPDATED);
            MarkInputsDirty(wtx.tx, wtx.mweb_wtx_info);
        }
    }

    std::set<uint256> confirmed_txids;
    std::set<mw::Hash> confirmed_output_ids;
    for (const uint256& wallet_txid : known_txids) {
        CWalletTx* wtx = GetWalletTx(wallet_txid);
        if (wtx == nullptr) continue;

        const CTransactionRef tx = wtx->tx;
        const std::optional<MWEB::WalletTxInfo> mweb_wtx_info = wtx->mweb_wtx_info;
        SyncTransaction(
            tx,
            mweb_wtx_info,
            TxStateConfirmed{block_hash, block_height, GetTxPositionInBlock(*wtx, block.vtx)},
            update_tx,
            rescanning_old_block
        );
        const CWalletTx* confirmed_wtx = GetWalletTx(wallet_txid);
        const TxStateConfirmed* confirmed = confirmed_wtx == nullptr ? nullptr : confirmed_wtx->state<TxStateConfirmed>();
        if (confirmed != nullptr && confirmed->confirmed_block_hash == block_hash) {
            confirmed_txids.insert(wallet_txid);
            const auto ids = tx->mweb_tx.GetOutputIDs();
            confirmed_output_ids.insert(ids.begin(), ids.end());
        }

        if (update_mempool_status) {
            transactionRemovedFromMempool(tx, MemPoolRemovalReason::BLOCK, 0 /* mempool_sequence */);
        }
    }

    for (const mw::Hash& spent_id : block.mweb_block.GetSpentIDs()) {
        if (!IsMine(AnyOutputID{spent_id})) continue;

        std::vector<uint256> losing_txids;
        bool known_winner{false};
        const auto range = mapTxSpends.equal_range(spent_id);
        for (auto spend = range.first; spend != range.second; ++spend) {
            auto tx_iter = mapWallet.find(spend->second);
            if (tx_iter == mapWallet.end()) continue;

            const CWalletTx& spend_wtx = tx_iter->second;
            if (confirmed_txids.count(spend->second) > 0) {
                known_winner = true;
            } else if (!spend_wtx.IsPartialMWEB()) {
                const std::set<mw::Hash> spend_kernel_ids = spend_wtx.tx->mweb_tx.GetKernelIDs();
                const bool kernel_in_block = std::any_of(spend_kernel_ids.begin(), spend_kernel_ids.end(), [&](const mw::Hash& id) {
                    return block_kernel_ids.count(id) > 0;
                });
                // Aggregation can cut through a transaction's other outputs.
                // Its input and kernel may still be mined even when the full
                // stored body cannot be marked confirmed.
                if (!kernel_in_block) losing_txids.push_back(spend->second);
            }
        }

        if (!known_winner) {
            const std::optional<MWEB::WalletTxInfo> spent_info{MWEB::WalletTxInfo::Spent(spent_id)};
            CWalletTx* partial_spend = AddToWallet(
                MakeTransactionRef(),
                spent_info,
                TxStateConfirmed{block_hash, block_height, TxStateConfirmed::NO_POSITION_IN_BLOCK},
                nullptr,
                /*fFlushOnClose=*/false,
                rescanning_old_block
            );
            if (partial_spend != nullptr) {
                MarkInputsDirty(partial_spend->tx, partial_spend->mweb_wtx_info);
            }
        }

        std::sort(losing_txids.begin(), losing_txids.end());
        losing_txids.erase(std::unique(losing_txids.begin(), losing_txids.end()), losing_txids.end());
        for (const uint256& losing_txid : losing_txids) {
            MarkConflicted(block_hash, block_height, losing_txid);
        }
    }

    for (const mw::Output& output : block.mweb_block.m_block->GetOutputs()) {
        if (!mweb_wallet->RewindOutput(output)) continue;

        if (confirmed_output_ids.count(output.GetOutputID()) == 0) {
            AddToWallet(
                MakeTransactionRef(),
                std::make_optional(MWEB::WalletTxInfo::Received(output.GetOutputID())),
                TxStateConfirmed{block_hash, block_height, TxStateConfirmed::NO_POSITION_IN_BLOCK},
                nullptr,
                /*fFlushOnClose=*/false,
                rescanning_old_block
            );
        }
    }
}

bool CWallet::ErasePartialMWEBSpend(const uint256& wallet_tx_hash, WalletBatch& batch)
{
    AssertLockHeld(cs_wallet);

    auto tx_iter = mapWallet.find(wallet_tx_hash);
    if (tx_iter == mapWallet.end() || !tx_iter->second.IsPartialMWEB() || !tx_iter->second.mweb_wtx_info->spent_input) {
        return false;
    }

    if (!batch.EraseTx(wallet_tx_hash)) {
        WalletLogPrintf("Failed to erase disconnected partial MWEB spend %s\n", wallet_tx_hash.ToString());
        return false;
    }

    const mw::Hash spent_id = *tx_iter->second.mweb_wtx_info->spent_input;
    auto spend_range = mapTxSpends.equal_range(spent_id);
    for (auto spend = spend_range.first; spend != spend_range.second;) {
        if (spend->second == wallet_tx_hash) {
            spend = mapTxSpends.erase(spend);
        } else {
            ++spend;
        }
    }

    wtxOrdered.erase(tx_iter->second.m_it_wtxOrdered);
    mapWallet.erase(tx_iter);
    NotifyTransactionChanged(wallet_tx_hash, CT_DELETED);

    CWalletTx* prev = FindPrevTx(spent_id);
    if (prev != nullptr) prev->MarkDirty();
    return true;
}

void CWallet::DisconnectMWEBBlock(const CBlock& block, const uint256& block_hash)
{
    AssertLockHeld(cs_wallet);
    assert(!block.mweb_block.IsNull());

    std::vector<uint256> restore_txids;
    std::vector<uint256> partial_spend_txids;

    for (const auto& [wallet_txid, wtx] : mapWallet) {
        if (wtx.IsPartialMWEB() && wtx.mweb_wtx_info->spent_input) {
            const TxStateConfirmed* confirmed = wtx.state<TxStateConfirmed>();
            if (confirmed != nullptr && confirmed->confirmed_block_hash == block_hash) {
                partial_spend_txids.push_back(wallet_txid);
            }
            continue;
        }

        const TxStateConfirmed* confirmed = wtx.state<TxStateConfirmed>();
        const TxStateConflicted* conflicted = wtx.state<TxStateConflicted>();
        const bool confirmed_in_block = confirmed != nullptr && confirmed->confirmed_block_hash == block_hash;
        const bool conflicted_by_block = conflicted != nullptr && conflicted->conflicting_block_hash == block_hash;
        if (confirmed_in_block || conflicted_by_block) {
            restore_txids.push_back(wallet_txid);
            continue;
        }

    }

    WalletBatch batch(GetDatabase(), /*flush_on_close=*/false);
    for (const uint256& partial_spend_txid : partial_spend_txids) {
        ErasePartialMWEBSpend(partial_spend_txid, batch);
    }

    std::sort(restore_txids.begin(), restore_txids.end());
    restore_txids.erase(std::unique(restore_txids.begin(), restore_txids.end()), restore_txids.end());
    for (const uint256& wallet_txid : restore_txids) {
        CWalletTx* wtx = GetWalletTx(wallet_txid);
        if (wtx != nullptr) {
            SyncTransaction(wtx->tx, wtx->mweb_wtx_info, TxStateInactive{}, /*update_tx=*/true, /*rescanning_old_block=*/false, /*disconnected_block=*/true);
        }
    }

}

bool CWallet::AbandonTransaction(const uint256& hashTx)
{
    LOCK(cs_wallet);

    WalletBatch batch(GetDatabase());

    std::set<uint256> todo;
    std::set<uint256> done;

    // Can't mark abandoned if confirmed or in mempool
    auto it = mapWallet.find(hashTx);
    assert(it != mapWallet.end());
    const CWalletTx& origtx = it->second;
    if (GetTxDepthInMainChain(origtx) != 0 || origtx.InMempool()) {
        return false;
    }

    todo.insert(hashTx);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;
        int currentconfirm = GetTxDepthInMainChain(wtx);
        // An MWEB output ID may also occur in an unrelated wallet transaction.
        // Such a transaction can have a confirmed or mempool spend of its own.
        if (currentconfirm > 0 || wtx.InMempool()) {
            continue;
        }
        // if (currentconfirm < 0) {Tx and spends are already conflicted, no need to abandon}
        if (currentconfirm == 0 && !wtx.isAbandoned()) {
            wtx.m_state = TxStateInactive{/*abandoned=*/true};
            wtx.MarkDirty();
            batch.WriteTx(wtx);
            NotifyTransactionChanged(wtx.GetHash(), CT_UPDATED);
            // Iterate over all its outputs, and mark transactions in the wallet that spend them abandoned too
            for (const AnyOutputID& output_id : wtx.GetOutputIDs()) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(output_id);
                for (TxSpends::const_iterator iter = range.first; iter != range.second; ++iter) {
                    if (!done.count(iter->second)) {
                        todo.insert(iter->second);
                    }
                }
            }
            // If a transaction changes 'conflicted' state, that changes the balance
            // available of the outputs it spends. So force those to be recomputed
            MarkInputsDirty(wtx.tx, wtx.mweb_wtx_info);
        }
    }

    return true;
}

bool CWallet::TransactionCanBeRebroadcast(const uint256& hashTx, bool& lip005_hold) const
{
    LOCK(cs_wallet);
    const CWalletTx* wtx = GetWalletTx(hashTx);
    lip005_hold = wtx && wtx->m_lip005_hold && !wtx->isConfirmed();
    return GetBroadcastTransactions() && wtx && !wtx->isAbandoned() && !wtx->IsCoinBase() &&
           !wtx->IsHogEx() && GetTxDepthInMainChain(*wtx) == 0;
}

RebroadcastResult CWallet::RebroadcastTransaction(const uint256& hashTx, bool approve_lip005)
{
    LOCK(cs_wallet);
    // A block or another approval can change the hold while the user is reviewing it.
    bool held;
    if (!TransactionCanBeRebroadcast(hashTx, held) || held != approve_lip005) return RebroadcastResult::FAILED;
    CWalletTx& wtx = mapWallet.at(hashTx);
    uint256 checked_tip;
    if (held && wtx.m_lip005_deposit &&
        chain().checkLIP005Deposit(CMutableTransaction{*wtx.tx}, /*require_witnesses=*/true, &checked_tip).empty()) return RebroadcastResult::FAILED;

    // Submit transaction to mempool for relay
    WalletLogPrintf("Submitting wtx %s to mempool for relay\n", wtx.GetHash().ToString());

    std::string err_string;
    if (!chain().broadcastTransaction(wtx.tx, m_default_max_tx_fee, true, err_string)) {
        WalletLogPrintf("RebroadcastTransaction(): Transaction cannot be broadcast immediately, %s\n", err_string);
        return RebroadcastResult::FAILED;
    }
    if (!held) return RebroadcastResult::SUBMITTED;

    // Relay cannot be undone. Keep the inputs reserved even if the hold must
    // remain in force for future automatic resubmissions.
    wtx.m_state = TxStateInMempool{};
    wtx.MarkDirty();
    MarkInputsDirty(wtx.tx, wtx.mweb_wtx_info);
    const auto old_checked = wtx.m_lip005_checked;
    const auto old_previous = wtx.m_lip005_previous;
    const bool old_deposit = wtx.m_lip005_deposit;
    if (old_deposit) wtx.m_lip005_checked = checked_tip;
    // Keep the hold during the refresh so only a durable release queues a deposit.
    UpdateLIP005Deposit(wtx);
    wtx.m_lip005_hold = false;
    bool saved{false};
    try {
        saved = WalletBatch(GetDatabase()).WriteTx(wtx);
    } catch (const std::runtime_error& e) {
        WalletLogPrintf("RebroadcastTransaction(): wallet write error: %s\n", e.what());
    }
    if (!saved) {
        wtx.m_lip005_hold = true;
        wtx.m_lip005_checked = old_checked;
        wtx.m_lip005_previous = old_previous;
        wtx.m_lip005_deposit = old_deposit;
        WalletLogPrintf("Submitted %s but could not save LIP005 hold release\n", hashTx.ToString());
    } else if (wtx.m_lip005_deposit) {
        m_pending_lip005.insert(hashTx);
    }
    NotifyTransactionChanged(hashTx, CT_UPDATED);
    return saved ? RebroadcastResult::SUBMITTED : RebroadcastResult::SUBMITTED_HOLD_NOT_SAVED;
}

void CWallet::MarkConflicted(const uint256& hashBlock, int conflicting_height, const uint256& hashTx)
{
    LOCK(cs_wallet);

    int conflictconfirms = (m_last_block_processed_height - conflicting_height + 1) * -1;
    // If number of conflict confirms cannot be determined, this means
    // that the block is still unknown or not yet part of the main chain,
    // for example when loading the wallet during a reindex. Do nothing in that
    // case.
    if (conflictconfirms >= 0)
        return;

    // Do not flush the wallet here for performance reasons
    WalletBatch batch(GetDatabase(), false);

    std::set<uint256> todo;
    std::set<uint256> done;

    todo.insert(hashTx);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;
        int currentconfirm = GetTxDepthInMainChain(wtx);
        if (const TxStateConfirmed* confirmed = wtx.state<TxStateConfirmed>()) {
            bool active{false};
            if (HaveChain() && chain().findBlock(confirmed->confirmed_block_hash, FoundBlock().inActiveChain(active)) && active) {
                // Sharing an MWEB output ID does not make an already mined
                // spend a descendant of this conflicting transaction.
                continue;
            }
        }
        if (conflictconfirms < currentconfirm) {
            // Block is 'more conflicted' than current confirm; update.
            // Mark transaction as conflicted with this block.
            wtx.m_state = TxStateConflicted{hashBlock, conflicting_height};
            wtx.MarkDirty();
            batch.WriteTx(wtx);
            NotifyTransactionChanged(now, CT_UPDATED);
            // Iterate over all its outputs, and mark transactions in the wallet that spend them conflicted too
            for (const AnyOutputID& output_id : wtx.GetOutputIDs()) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(output_id);
                for (TxSpends::const_iterator iter = range.first; iter != range.second; ++iter) {
                    if (!done.count(iter->second)) {
                        todo.insert(iter->second);
                    }
                }
            }
            // If a transaction changes 'conflicted' state, that changes the balance
            // available of the outputs it spends. So force those to be recomputed
            MarkInputsDirty(wtx.tx, wtx.mweb_wtx_info);
        }
    }
}

void CWallet::SyncTransaction(const CTransactionRef& ptx, const std::optional<MWEB::WalletTxInfo>& mweb_wtx_info, const SyncTxState& state, bool update_tx, bool rescanning_old_block, bool disconnected_block)
{
    if (!AddToWalletIfInvolvingMe(ptx, mweb_wtx_info, state, update_tx, rescanning_old_block, disconnected_block))
        return; // Not one of ours

    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    MarkInputsDirty(ptx, mweb_wtx_info);
}

void CWallet::transactionAddedToMempool(const CTransactionRef& tx, uint64_t mempool_sequence) {
    LOCK(cs_wallet);
    SyncTransaction(tx, std::nullopt, TxStateInMempool{});

    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
    }
}

void CWallet::transactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason, uint64_t mempool_sequence) {
    LOCK(cs_wallet);
    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
        if (it->second.m_lip005_hold) MarkInputsDirty(it->second.tx, it->second.mweb_wtx_info);
    }
    // Handle transactions that were removed from the mempool because they
    // conflict with transactions in a newly connected block.
    if (reason == MemPoolRemovalReason::CONFLICT) {
        // Trigger external -walletnotify notifications for these transactions.
        // Set Status::UNCONFIRMED instead of Status::CONFLICTED for a few reasons:
        //
        // 1. The transactionRemovedFromMempool callback does not currently
        //    provide the conflicting block's hash and height, and for backwards
        //    compatibility reasons it may not be not safe to store conflicted
        //    wallet transactions with a null block hash. See
        //    https://github.com/bitcoin/bitcoin/pull/18600#discussion_r420195993.
        // 2. For most of these transactions, the wallet's internal conflict
        //    detection in the blockConnected handler will subsequently call
        //    MarkConflicted and update them with CONFLICTED status anyway. This
        //    applies to any wallet transaction that has inputs spent in the
        //    block, or that has ancestors in the wallet with inputs spent by
        //    the block.
        // 3. Longstanding behavior since the sync implementation in
        //    https://github.com/bitcoin/bitcoin/pull/9371 and the prior sync
        //    implementation before that was to mark these transactions
        //    unconfirmed rather than conflicted.
        //
        // Nothing described above should be seen as an unchangeable requirement
        // when improving this code in the future. The wallet's heuristics for
        // distinguishing between conflicted and unconfirmed transactions are
        // imperfect, and could be improved in general, see
        // https://github.com/bitcoin-core/bitcoin-devwiki/wiki/Wallet-Transaction-Conflict-Tracking
        SyncTransaction(tx, std::nullopt, TxStateInactive{});
    }
}

// A confirmed deposit can arrive directly in a block during rescan. Read its
// spent output from undo once, then retain the amount beside the transaction
// (which already stores the old outpoint). Never infer the old value from the
// new treasury or an unrelated transaction with a similar script.
bool CWallet::UpdateLIP005Deposit(CWalletTx& wtx)
{
    AssertLockHeld(cs_wallet);
    const auto& tx = *wtx.tx;
    if (!HaveChain() || tx.vin.empty() || (tx.vout.size() != 2 && tx.vout.size() != 3)) return false;
    const auto id = lip005::DecodeTreasury(tx.vout[0].scriptPubKey);
    if (!id) return false;
    const auto message = lip005::DecodeScript(tx.vout[1].scriptPubKey);
    const auto* deposit = message ? std::get_if<lip005::Deposit>(&*message) : nullptr;
    if (!deposit || deposit->registration != *id || tx.vout[1].nValue != 0) return false;

    const bool known = wtx.m_lip005_deposit;
    const auto previous = wtx.m_lip005_previous;
    const auto checked = wtx.m_lip005_checked;
    std::optional<CTxOut> first;
    if (const auto* conf = wtx.state<TxStateConfirmed>()) {
        const auto& params = Params().GetConsensus();
        bool active = params.IsLIP005Active(conf->confirmed_block_height);
        if (!params.lip005_height && params.LIP005TrackingHeight()) {
            const auto enforced = chain().lip005ActiveAt(conf->confirmed_block_hash);
            if (!enforced.has_value()) return false; // Let the disconnect notification handle it.
            active = *enforced;
        }
        m_pending_lip005.erase(wtx.GetHash());
        if (active) {
            // Reuse persisted attribution when the same confirmation still qualifies, even on a pruned node.
            if (!known || !previous || checked != conf->confirmed_block_hash) {
                first = chain().confirmedLIP005Input(conf->confirmed_block_hash, conf->position_in_block, tx);
            }
            wtx.m_lip005_deposit = true;
            wtx.m_lip005_checked = conf->confirmed_block_hash;
        } else {
            // The transaction is still confirmed. Preserve any independent rebroadcast hold.
            wtx.m_lip005_deposit = false;
            wtx.m_lip005_previous.reset();
            wtx.m_lip005_checked.SetNull();
        }
    } else {
        // Do not reset a known deposit's history during rescan or mempool
        // admission. Its treasury may have cycled back to empty while offline.
        const auto inputs = chain().checkLIP005Deposit(CMutableTransaction{tx}, /*require_witnesses=*/true,
                                                      known ? nullptr : &wtx.m_lip005_checked);
        if (!inputs.empty()) {
            first = inputs.front();
            wtx.m_lip005_deposit = true;
        }
        // A wallet owning only output 2 can also resubmit this deposit and
        // spend its proceeds. Track it just like a wallet funding the deposit.
        if (wtx.m_lip005_deposit && !wtx.m_lip005_hold) {
            m_pending_lip005.insert(wtx.GetHash());
        }
    }
    if (first) wtx.m_lip005_previous = first->scriptPubKey == tx.vout[0].scriptPubKey ? first->nValue : 0;
    return known != wtx.m_lip005_deposit || previous != wtx.m_lip005_previous || checked != wtx.m_lip005_checked;
}

void CWallet::CheckLIP005Holds(std::set<uint256>* deferred)
{
    AssertLockHeld(cs_wallet);
    if (!HaveChain() || m_pending_lip005.empty()) return;

    // Reconcile after processing all confirmations. A competing first deposit
    // may have no wallet inputs, so ordinary spend conflicts are insufficient.
    using Status = interfaces::Chain::LIP005DepositStatus;
    std::set<uint256> todo, waiting;
    const auto queue_children = [&](const CWalletTx& parent, std::set<uint256>& queue) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        for (const auto& output : parent.GetOutputIDs()) {
            const auto range = mapTxSpends.equal_range(output);
            for (auto spend = range.first; spend != range.second; ++spend) queue.insert(spend->second);
        }
    };
    WalletBatch batch{GetDatabase()};
    for (auto it = m_pending_lip005.begin(); it != m_pending_lip005.end();) {
        auto* wtx = GetWalletTx(*it);
        if (wtx && wtx->m_lip005_hold && !wtx->isConfirmed()) {
            // Recover descendants if persistence was interrupted between rows.
            queue_children(*wtx, todo);
        } else if (wtx && !wtx->isConfirmed() && !wtx->isAbandoned()) {
            const auto& tx = *wtx->tx;
            const auto id = lip005::DecodeTreasury(tx.vout.at(0).scriptPubKey);
            const auto previous_tip = wtx->m_lip005_checked;
            const auto status = id && wtx->m_lip005_previous
                ? chain().checkLIP005DepositHistory(*id, *wtx->m_lip005_previous ? tx.vin.at(0).prevout : COutPoint{},
                                                    m_last_block_processed, &wtx->m_lip005_checked)
                : Status::HOLD;
            if (status == Status::WAIT_FOR_WALLET) {
                // Leave the checkpoint and the pending entry intact. The last
                // callback will reconcile them after processing confirmations.
                if (deferred) waiting.insert(*it);
                ++it;
                continue;
            }
            if (status == Status::CURRENT) {
                // On restart the intervening undo history may already be pruned.
                if (wtx->m_lip005_checked != previous_tip && !batch.WriteTx(*wtx)) {
                    wtx->m_lip005_checked = previous_tip;
                    throw std::runtime_error("Cannot persist LIP005 wallet checkpoint");
                }
                ++it;
                continue;
            }
            todo.insert(*it);
        }
        it = m_pending_lip005.erase(it);
    }
    while (!todo.empty()) {
        auto* wtx = GetWalletTx(*todo.begin());
        todo.erase(todo.begin());
        if (!wtx || wtx->isConfirmed() || wtx->m_lip005_hold) continue;
        wtx->m_lip005_hold = true;
        wtx->MarkDirty();
        MarkInputsDirty(wtx->tx, wtx->mweb_wtx_info);
        if (!batch.WriteTx(*wtx)) throw std::runtime_error("Cannot persist LIP005 wallet hold");
        NotifyTransactionChanged(wtx->GetHash(), CT_UPDATED);
        queue_children(*wtx, todo);
    }
    // A temporary mismatch delays only this branch's automatic submission.
    // Do not persist a hold or block unrelated wallet transactions.
    while (deferred && !waiting.empty()) {
        auto* wtx = GetWalletTx(*waiting.begin());
        waiting.erase(waiting.begin());
        if (wtx && !wtx->isConfirmed() && deferred->insert(wtx->GetHash()).second) {
            queue_children(*wtx, waiting);
        }
    }
}

void CWallet::blockConnected(const interfaces::BlockInfo& block)
{
    assert(block.data);
    LOCK(cs_wallet);

    m_last_block_processed_height = block.height;
    m_last_block_processed = block.hash;
    for (size_t index = 0; index < block.data->vtx.size(); index++) {
        SyncCanonicalBlockTransaction(block.data->vtx[index], *block.data, block.hash, block.height, static_cast<int>(index),
                                      /*update_tx=*/true, /*rescanning_old_block=*/false);
        transactionRemovedFromMempool(block.data->vtx[index], MemPoolRemovalReason::BLOCK, 0 /* mempool_sequence */);
    }

    if (!block.data->mweb_block.IsNull()) {
        SyncMWEBBlock(*block.data, block.hash, block.height, /*update_tx=*/true, /*rescanning_old_block=*/false, /*update_mempool_status=*/true);
    }
    CheckLIP005Holds();
}

void CWallet::blockDisconnected(const interfaces::BlockInfo& block)
{
    assert(block.data);
    LOCK(cs_wallet);

    // At block disconnection, this will change an abandoned transaction to
    // be unconfirmed, whether or not the transaction is added back to the mempool.
    // User may have to call abandontransaction again. It may be addressed in the
    // future with a stickier abandoned state or even removing abandontransaction call.
    m_last_block_processed_height = block.height - 1;
    m_last_block_processed = *Assert(block.prev_hash);
    for (const CTransactionRef& ptx : Assert(block.data)->vtx) {
        const CWalletTx* wtx = GetWalletTx(ptx->GetHash());
        const TxStateConfirmed* confirmed = wtx == nullptr ? nullptr : wtx->state<TxStateConfirmed>();
        if (confirmed != nullptr && confirmed->confirmed_block_hash != block.hash) continue;
        // Include children first learned while this held transaction was confirmed.
        if (wtx && wtx->m_lip005_hold) m_pending_lip005.insert(wtx->GetHash());
        SyncTransaction(ptx, std::nullopt, TxStateInactive{}, /*update_tx=*/true, /*rescanning_old_block=*/false, /*disconnected_block=*/true);
    }

    if (!block.data->mweb_block.IsNull()) {
        DisconnectMWEBBlock(*block.data, block.hash);
    }
    CheckLIP005Holds();
}

void CWallet::updatedBlockTip()
{
    m_best_block_time = GetTime();
}

void CWallet::BlockUntilSyncedToCurrentChain() const {
    AssertLockNotHeld(cs_wallet);
    // Skip the queue-draining stuff if we know we're caught up with
    // chain().Tip(), otherwise put a callback in the validation interface queue and wait
    // for the queue to drain enough to execute it (indicating we are caught up
    // at least with the time we entered this function).
    uint256 last_block_hash = WITH_LOCK(cs_wallet, return m_last_block_processed);
    chain().waitForNotificationsIfTipChanged(last_block_hash);
}

// Note that this function doesn't distinguish between a 0-valued input,
// and a not-"is mine" (according to the filter) input.
CAmount CWallet::GetDebit(const AnyInput& input, const isminefilter& filter) const
{
    {
        LOCK(cs_wallet);
        if (input.IsMWEB()) {
            mw::WalletCoin coin;
            if (GetMWEBWalletCoin(input.ToMWEB(), coin) && coin.IsMine() && (filter & ISMINE_SPENDABLE)) {
                return coin.amount;
            }

            return 0;
        }

        const CTxIn& txin = input.GetTxIn();
        auto tx_iter = mapWallet.find(txin.prevout.hash);
        if (tx_iter != mapWallet.end()) {
            const CWalletTx* prev = &tx_iter->second;
            if (txin.prevout.n < prev->tx->vout.size()) {
                if (IsMine(prev->tx->GetOutput(txin.prevout)) & filter) {
                    return prev->tx->vout[txin.prevout.n].nValue;
                }
            }
        }
    }
    return 0;
}

isminetype CWallet::IsMine(const AnyOutput& output) const
{
    AssertLockHeld(cs_wallet);
    if (output.IsMWEB()) {
        mw::WalletCoin coin;
        return GetMWEBWalletCoin(output.ToMWEBOutputID(), coin) && coin.IsMine() ? ISMINE_SPENDABLE : ISMINE_NO;
    }

    return IsMine(GenericAddress(output.GetScriptPubKey()));
}

isminetype CWallet::IsMine(const CTxDestination& dest) const
{
    AssertLockHeld(cs_wallet);
    return IsMine(GenericAddress(dest));
}

isminetype CWallet::IsMine(const GenericAddress& dest_addr) const
{
    AssertLockHeld(cs_wallet);
    isminetype result = ISMINE_NO;
    for (const auto& spk_man_pair : m_spk_managers) {
        result = std::max(result, spk_man_pair.second->IsMine(dest_addr));
    }
    return result;
}

bool CWallet::IsMine(const CTransaction& tx, const std::optional<MWEB::WalletTxInfo>& mweb_wtx_info) const
{
    AssertLockHeld(cs_wallet);
    for (const AnyOutput& txout : tx.GetOutputs())
        if (IsMine(txout))
            return true;

    for (const PegOutCoin& pegout : tx.mweb_tx.GetPegOuts()) {
        if (IsMine(GenericAddress{pegout.GetScriptPubKey()})) {
            return true;
        }
    }

    if (mweb_wtx_info && mweb_wtx_info->received_output_id) {
        mw::WalletCoin coin;
        if (GetMWEBWalletCoin(*mweb_wtx_info->received_output_id, coin) && coin.IsMine()) {
            return true;
        }
    }

    return false;
}

isminetype CWallet::IsMine(const AnyOutputID& output_id) const
{
    AssertLockHeld(cs_wallet);
    auto wtx = FindWalletTx(output_id);
    if (!wtx) {
        return ISMINE_NO;
    }

    if (output_id.IsMWEB()) {
        mw::WalletCoin coin;
        return GetMWEBWalletCoin(output_id.ToMWEB(), coin) && coin.IsMine() ? ISMINE_SPENDABLE : ISMINE_NO;
    }

    return IsMine(GenericAddress(wtx->tx->vout[output_id.ToOutPoint().n].scriptPubKey));
}

bool CWallet::IsFromMe(const CTransaction& tx, const std::optional<MWEB::WalletTxInfo>& mweb_wtx_info) const
{
    return (GetDebit(tx, mweb_wtx_info, ISMINE_ALL) > 0);
}

CAmount CWallet::GetDebit(const CTransaction& tx, const std::optional<MWEB::WalletTxInfo>& mweb_wtx_info, const isminefilter& filter) const
{
    CAmount nDebit = 0;
    for (const AnyInput& input : tx.GetInputs())
    {
        nDebit += GetDebit(input, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }

    if (mweb_wtx_info && mweb_wtx_info->spent_input) {
        nDebit += GetDebit(AnyInput{*mweb_wtx_info->spent_input}, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    
    return nDebit;
}

bool CWallet::IsHDEnabled() const
{
    // All Active ScriptPubKeyMans must be HD for this to be true
    bool result = false;
    for (const auto& spk_man : GetActiveScriptPubKeyMans()) {
        if (!spk_man->IsHDEnabled()) return false;
        result = true;
    }
    return result;
}

bool CWallet::CanGetAddresses(bool internal) const
{
    LOCK(cs_wallet);
    if (m_spk_managers.empty()) return false;
    for (OutputType t : OUTPUT_TYPES) {
        auto spk_man = GetScriptPubKeyMan(t, internal);
        if (spk_man && spk_man->CanGetAddresses(GetPurpose(t, internal))) {
            return true;
        }
    }
    return false;
}

void CWallet::SetWalletFlag(uint64_t flags)
{
    LOCK(cs_wallet);
    m_wallet_flags |= flags;
    if (!WalletBatch(GetDatabase()).WriteWalletFlags(m_wallet_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
}

void CWallet::UnsetWalletFlag(uint64_t flag)
{
    WalletBatch batch(GetDatabase());
    UnsetWalletFlagWithDB(batch, flag);
}

void CWallet::UnsetWalletFlagWithDB(WalletBatch& batch, uint64_t flag)
{
    LOCK(cs_wallet);
    m_wallet_flags &= ~flag;
    if (!batch.WriteWalletFlags(m_wallet_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
}

void CWallet::UnsetBlankWalletFlag(WalletBatch& batch)
{
    UnsetWalletFlagWithDB(batch, WALLET_FLAG_BLANK_WALLET);
}

bool CWallet::IsWalletFlagSet(uint64_t flag) const
{
    return (m_wallet_flags & flag);
}

bool CWallet::LoadWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);
    if (((flags & KNOWN_WALLET_FLAGS) >> 32) ^ (flags >> 32)) {
        // contains unknown non-tolerable wallet flags
        return false;
    }
    m_wallet_flags = flags;

    return true;
}

void CWallet::InitWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);

    // We should never be writing unknown non-tolerable wallet flags
    assert(((flags & KNOWN_WALLET_FLAGS) >> 32) == (flags >> 32));
    // This should only be used once, when creating a new wallet - so current flags are expected to be blank
    assert(m_wallet_flags == 0);

    if (!WalletBatch(GetDatabase()).WriteWalletFlags(flags)) {
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
    }

    if (!LoadWalletFlags(flags)) assert(false);
}

// Helper for producing a max-sized low-S low-R signature (eg 71 bytes)
// or a max-sized low-S signature (e.g. 72 bytes) depending on coin_control
bool DummySignInput(const SigningProvider& provider, CTxIn &tx_in, const CTxOut &txout, const CCoinControl* coin_control)
{
    // Fill in dummy signatures for fee calculation.
    const CScript& scriptPubKey = txout.scriptPubKey;
    SignatureData sigdata;

    // Use max sig if watch only inputs were used or if this particular input is an external input
    // to ensure a sufficient fee is attained for the requested feerate.
    const bool use_max_sig = coin_control && (coin_control->fAllowWatchOnly || coin_control->IsExternalSelected(tx_in.prevout));
    if (!ProduceSignature(provider, use_max_sig ? DUMMY_MAXIMUM_SIGNATURE_CREATOR : DUMMY_SIGNATURE_CREATOR, scriptPubKey, sigdata)) {
        return false;
    }
    UpdateInput(tx_in, sigdata);
    return true;
}

bool FillInputToWeight(CTxIn& txin, int64_t target_weight)
{
    assert(txin.scriptSig.empty());
    assert(txin.scriptWitness.IsNull());

    int64_t txin_weight = GetTransactionInputWeight(txin);

    // Do nothing if the weight that should be added is less than the weight that already exists
    if (target_weight < txin_weight) {
        return false;
    }
    if (target_weight == txin_weight) {
        return true;
    }

    // Subtract current txin weight, which should include empty witness stack
    int64_t add_weight = target_weight - txin_weight;
    assert(add_weight > 0);

    // We will want to subtract the size of the Compact Size UInt that will also be serialized.
    // However doing so when the size is near a boundary can result in a problem where it is not
    // possible to have a stack element size and combination to exactly equal a target.
    // To avoid this possibility, if the weight to add is less than 10 bytes greater than
    // a boundary, the size will be split so that 2/3rds will be in one stack element, and
    // the remaining 1/3rd in another. Using 3rds allows us to avoid additional boundaries.
    // 10 bytes is used because that accounts for the maximum size. This does not need to be super precise.
    if ((add_weight >= 253 && add_weight < 263)
        || (add_weight > std::numeric_limits<uint16_t>::max() && add_weight <= std::numeric_limits<uint16_t>::max() + 10)
        || (add_weight > std::numeric_limits<uint32_t>::max() && add_weight <= std::numeric_limits<uint32_t>::max() + 10)) {
        int64_t first_weight = add_weight / 3;
        add_weight -= first_weight;

        first_weight -= GetSizeOfCompactSize(first_weight);
        txin.scriptWitness.stack.emplace(txin.scriptWitness.stack.end(), first_weight, 0);
    }

    add_weight -= GetSizeOfCompactSize(add_weight);
    txin.scriptWitness.stack.emplace(txin.scriptWitness.stack.end(), add_weight, 0);
    assert(GetTransactionInputWeight(txin) == target_weight);

    return true;
}

// Helper for producing a bunch of max-sized low-S low-R signatures (eg 71 bytes)
bool CWallet::DummySignTx(CMutableTransaction &txNew, const std::vector<CTxOut> &txouts, const CCoinControl* coin_control) const
{
    // Fill in dummy signatures for fee calculation.
    int nIn = 0;
    for (const auto& txout : txouts)
    {
        CTxIn& txin = txNew.vin[nIn];
        // If weight was provided, fill the input to that weight
        if (coin_control && coin_control->HasInputWeight(txin.prevout)) {
            if (!FillInputToWeight(txin, coin_control->GetInputWeight(txin.prevout))) {
                return false;
            }
            nIn++;
            continue;
        }
        const std::unique_ptr<SigningProvider> provider = GetSolvingProvider(txout.scriptPubKey);
        if (!provider || !DummySignInput(*provider, txin, txout, coin_control)) {
            if (!coin_control || !DummySignInput(coin_control->m_external_provider, txin, txout, coin_control)) {
                return false;
            }
        }

        nIn++;
    }
    return true;
}

bool CWallet::ImportScripts(const std::set<CScript> scripts, int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportScripts(scripts, timestamp);
}

bool CWallet::ImportPrivKeys(const std::map<CKeyID, CKey>& privkey_map, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportPrivKeys(privkey_map, timestamp);
}

bool CWallet::ImportPubKeys(const std::vector<CKeyID>& ordered_pubkeys, const std::map<CKeyID, CPubKey>& pubkey_map, const std::map<CKeyID, std::pair<CPubKey, KeyOriginInfo>>& key_origins, const bool add_keypool, const bool internal, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportPubKeys(ordered_pubkeys, pubkey_map, key_origins, add_keypool, internal ? KeyPurpose::INTERNAL : KeyPurpose::EXTERNAL, timestamp);
}

bool CWallet::ImportScriptPubKeys(const std::string& label, const std::set<GenericAddress>& script_pub_keys, const bool have_solving_data, const bool apply_label, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    if (!spk_man->ImportScriptPubKeys(script_pub_keys, have_solving_data, timestamp)) {
        return false;
    }
    if (apply_label) {
        WalletBatch batch(GetDatabase());
        for (const GenericAddress& script : script_pub_keys) {
            CTxDestination dest;
            script.ExtractDestination(dest);
            if (IsValidDestination(dest)) {
                SetAddressBookWithDB(batch, dest, label, "receive");
            }
        }
    }
    return true;
}

// A scan can find new funding for a held deposit without seeing the deposit
// itself. Legacy imports also skip updates to existing confirmed transactions.
// Refresh the cached amounts and open history without touching the hold.
static void RefreshLIP005DepositHistory(CWallet& wallet, bool updated_confirmed, bool scanned_mempool)
{
    LOCK(wallet.cs_wallet);
    for (auto& [txid, wtx] : wallet.mapWallet) {
        if (!wtx.m_lip005_deposit || (updated_confirmed && wtx.isConfirmed()) || (scanned_mempool && wtx.InMempool())) continue;
        wtx.MarkDirty();
        wallet.NotifyTransactionChanged(txid, CT_UPDATED);
    }
}

/**
 * Scan active chain for relevant transactions after importing keys. This should
 * be called whenever new keys are added to the wallet, with the oldest key
 * creation time.
 *
 * @return Earliest timestamp that could be successfully scanned from. Timestamp
 * returned will be higher than startTime if relevant blocks could not be read.
 */
int64_t CWallet::RescanFromTime(int64_t startTime, const WalletRescanReserver& reserver, bool update)
{
    // Find starting block. May be null if nCreateTime is greater than the
    // highest blockchain timestamp, in which case there is nothing that needs
    // to be scanned.
    int start_height = 0;
    uint256 start_block;
    bool start = chain().findFirstBlockWithTimeAndHeight(startTime - TIMESTAMP_WINDOW, 0, FoundBlock().hash(start_block).height(start_height));
    WalletLogPrintf("%s: Rescanning last %i blocks\n", __func__, start ? WITH_LOCK(cs_wallet, return GetLastBlockHeight()) - start_height + 1 : 0);

    if (start) {
        // TODO: this should take into account failure by ScanResult::USER_ABORT
        ScanResult result = ScanForWalletTransactions(start_block, start_height, /*max_height=*/{}, reserver, /*fUpdate=*/update, /*save_progress=*/false);
        if (result.status == ScanResult::FAILURE) {
            int64_t time_max;
            CHECK_NONFATAL(chain().findBlock(result.last_failed_block, FoundBlock().maxTime(time_max)));
            return time_max + TIMESTAMP_WINDOW + 1;
        }
    } else {
        // Imported keys can change ownership even when there are no blocks to scan.
        RefreshLIP005DepositHistory(*this, /*updated_confirmed=*/false, /*scanned_mempool=*/false);
    }
    return startTime;
}

/**
 * Scan the block chain (starting in start_block) for transactions
 * from or to us. If fUpdate is true, found transactions that already
 * exist in the wallet will be updated. If max_height is not set, the
 * mempool will be scanned as well.
 *
 * @param[in] start_block Scan starting block. If block is not on the active
 *                        chain, the scan will return SUCCESS immediately.
 * @param[in] start_height Height of start_block
 * @param[in] max_height  Optional max scanning height. If unset there is
 *                        no maximum and scanning can continue to the tip
 *
 * @return ScanResult returning scan information and indicating success or
 *         failure. Return status will be set to SUCCESS if scan was
 *         successful. FAILURE if a complete rescan was not possible (due to
 *         pruning or corruption). USER_ABORT if the rescan was aborted before
 *         it could complete.
 *
 * @pre Caller needs to make sure start_block (and the optional stop_block) are on
 * the main chain after to the addition of any new keys you want to detect
 * transactions for.
 */
CWallet::ScanResult CWallet::ScanForWalletTransactions(const uint256& start_block, int start_height, std::optional<int> max_height, const WalletRescanReserver& reserver, bool fUpdate, const bool save_progress)
{
    constexpr auto INTERVAL_TIME{60s};
    auto current_time{reserver.now()};
    auto start_time{reserver.now()};

    assert(reserver.isReserved());

    uint256 block_hash = start_block;
    ScanResult result;

    WalletLogPrintf("Rescan started from block %s...\n", start_block.ToString());

    fAbortRescan = false;
    ShowProgress(strprintf("%s " + _("Rescanning…").translated, GetDisplayName()), 0); // show rescan progress in GUI as dialog or on splashscreen, if rescan required on startup (e.g. due to corruption)
    uint256 tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
    uint256 end_hash = tip_hash;
    if (max_height) chain().findAncestorByHeight(tip_hash, *max_height, FoundBlock().hash(end_hash));
    double progress_begin = chain().guessVerificationProgress(block_hash);
    double progress_end = chain().guessVerificationProgress(end_hash);
    double progress_current = progress_begin;
    int block_height = start_height;
    while (!fAbortRescan && !chain().shutdownRequested()) {
        if (progress_end - progress_begin > 0.0) {
            m_scanning_progress = (progress_current - progress_begin) / (progress_end - progress_begin);
        } else { // avoid divide-by-zero for single block scan range (i.e. start and stop hashes are equal)
            m_scanning_progress = 0;
        }
        if (block_height % 100 == 0 && progress_end - progress_begin > 0.0) {
            ShowProgress(strprintf("%s " + _("Rescanning…").translated, GetDisplayName()), std::max(1, std::min(99, (int)(m_scanning_progress * 100))));
        }

        bool next_interval = reserver.now() >= current_time + INTERVAL_TIME;
        if (next_interval) {
            current_time = reserver.now();
            WalletLogPrintf("Still rescanning. At block %d. Progress=%f\n", block_height, progress_current);
        }

        // Read block data
        CBlock block;
        chain().findBlock(block_hash, FoundBlock().data(block));

        // Find next block separately from reading data above, because reading
        // is slow and there might be a reorg while it is read.
        bool block_still_active = false;
        bool next_block = false;
        uint256 next_block_hash;
        chain().findBlock(block_hash, FoundBlock().inActiveChain(block_still_active).nextBlock(FoundBlock().inActiveChain(next_block).hash(next_block_hash)));

        if (!block.IsNull()) {
            LOCK(cs_wallet);
            if (!block_still_active) {
                // Abort scan if current block is no longer active, to prevent
                // marking transactions as coming from the wrong block.
                result.last_failed_block = block_hash;
                result.status = ScanResult::FAILURE;
                break;
            }
            for (size_t posInBlock = 0; posInBlock < block.vtx.size(); ++posInBlock) {
                SyncCanonicalBlockTransaction(block.vtx[posInBlock], block, block_hash, block_height, static_cast<int>(posInBlock),
                                              fUpdate, /*rescanning_old_block=*/true);
            }

            if (!block.mweb_block.IsNull()) {
                SyncMWEBBlock(block, block_hash, block_height, fUpdate, /*rescanning_old_block=*/true, /*update_mempool_status=*/false);
            }

            // scan succeeded, record block as most recent successfully scanned
            result.last_scanned_block = block_hash;
            result.last_scanned_height = block_height;

            if (save_progress && next_interval) {
                CBlockLocator loc = m_chain->getActiveChainLocator(block_hash);

                if (!loc.IsNull()) {
                    WalletLogPrintf("Saving scan progress %d.\n", block_height);
                    WalletBatch batch(GetDatabase());
                    batch.WriteBestBlock(loc);
                }
            }
        } else {
            // could not scan block, keep scanning but record this block as the most recent failure
            result.last_failed_block = block_hash;
            result.status = ScanResult::FAILURE;
        }
        if (max_height && block_height >= *max_height) {
            break;
        }
        {
            if (!next_block) {
                // break successfully when rescan has reached the tip, or
                // previous block is no longer on the chain due to a reorg
                break;
            }

            // increment block and verification progress
            block_hash = next_block_hash;
            ++block_height;
            progress_current = chain().guessVerificationProgress(block_hash);

            // handle updated tip hash
            const uint256 prev_tip_hash = tip_hash;
            tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
            if (!max_height && prev_tip_hash != tip_hash) {
                // in case the tip has changed, update progress max
                progress_end = chain().guessVerificationProgress(tip_hash);
            }
        }
    }
    if (result.status == ScanResult::SUCCESS) {
        WITH_LOCK(cs_wallet, CheckLIP005Holds());
    }
    if (!max_height) {
        WalletLogPrintf("Scanning current mempool transactions.\n");
        WITH_LOCK(cs_wallet, chain().requestMempoolTransactions(*this));
    }
    RefreshLIP005DepositHistory(*this, /*updated_confirmed=*/fUpdate, /*scanned_mempool=*/!max_height);
    ShowProgress(strprintf("%s " + _("Rescanning…").translated, GetDisplayName()), 100); // hide progress dialog in GUI
    if (block_height && fAbortRescan) {
        WalletLogPrintf("Rescan aborted at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else if (block_height && chain().shutdownRequested()) {
        WalletLogPrintf("Rescan interrupted by shutdown request at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else {
        WalletLogPrintf("Rescan completed in %15dms\n", Ticks<std::chrono::milliseconds>(reserver.now() - start_time));
    }
    return result;
}

bool CWallet::SubmitTxMemoryPoolAndRelay(CWalletTx& wtx, std::string& err_string, bool relay) const
{
    AssertLockHeld(cs_wallet);

    // Can't relay if wallet is not broadcasting
    if (!GetBroadcastTransactions()) return false;
    // Automatic resubmission cannot clear an explicit LIP005 hold.
    if (wtx.isAbandoned() || wtx.m_lip005_hold) return false;
    // Don't try to submit coinbase transactions. These would fail anyway but would
    // cause log spam.
    if (wtx.IsCoinBase()) return false;
    // Don't try to submit conflicted or confirmed transactions.
    if (GetTxDepthInMainChain(wtx) != 0) return false;

    // Submit transaction to mempool for relay
    WalletLogPrintf("Submitting wtx %s to mempool for relay\n", wtx.GetHash().ToString());
    // We must set TxStateInMempool here. Even though it will also be set later by the
    // entered-mempool callback, if we did not there would be a race where a
    // user could call sendmoney in a loop and hit spurious out of funds errors
    // because we think that this newly generated transaction's change is
    // unavailable as we're not yet aware that it is in the mempool.
    //
    // If broadcast fails for any reason, trying to set wtx.m_state here would be incorrect.
    // If transaction was previously in the mempool, it should be updated when
    // TransactionRemovedFromMempool fires.
    bool ret = chain().broadcastTransaction(wtx.tx, m_default_max_tx_fee, relay, err_string);
    if (ret) wtx.m_state = TxStateInMempool{};
    return ret;
}

std::set<uint256> CWallet::GetTxConflicts(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    const uint256 myHash{wtx.GetHash()};
    std::set<uint256> result{GetConflicts(myHash)};
    result.erase(myHash);
    return result;
}

bool CWallet::ShouldResend() const
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast
    if (!fBroadcastTransactions) return false;

    // During reindex, importing and IBD, old wallet transactions become
    // unconfirmed. Don't resend them as that would spam other nodes.
    // We only allow forcing mempool submission when not relaying to avoid this spam.
    if (!chain().isReadyToBroadcast()) return false;

    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (GetTime() < m_next_resend) return false;

    return true;
}

int64_t CWallet::GetDefaultNextResend() { return GetTime() + (12 * 60 * 60) + GetRand(24 * 60 * 60); }

// Resubmit transactions from the wallet to the mempool, optionally asking the
// mempool to relay them. On startup, we will do this for all unconfirmed
// transactions but will not ask the mempool to relay them. We do this on startup
// to ensure that our own mempool is aware of our transactions. There
// is a privacy side effect here as not broadcasting on startup also means that we won't
// inform the world of our wallet's state, particularly if the wallet (or node) is not
// yet synced.
//
// Otherwise this function is called periodically in order to relay our unconfirmed txs.
// We do this on a random timer to slightly obfuscate which transactions
// come from our wallet.
//
// TODO: Ideally, we'd only resend transactions that we think should have been
// mined in the most recent block. Any transaction that wasn't in the top
// blockweight of transactions in the mempool shouldn't have been mined,
// and so is probably just sitting in the mempool waiting to be confirmed.
// Rebroadcasting does nothing to speed up confirmation and only damages
// privacy.
//
// The `force` option results in all unconfirmed transactions being submitted to
// the mempool. This does not necessarily result in those transactions being relayed,
// that depends on the `relay` option. Periodic rebroadcast uses the pattern
// relay=true force=false, while loading into the mempool
// (on start, or after import) uses relay=false force=true.
void CWallet::ResubmitWalletTransactions(bool relay, bool force)
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast,
    // even if forcing.
    if (!fBroadcastTransactions) return;

    int submitted_tx_count = 0;

    { // cs_wallet scope
        WAIT_LOCK(cs_wallet, lock);

        std::set<uint256> deferred;
        CheckLIP005Holds(&deferred);
        if (force && !deferred.empty()) {
            // Startup can select a different equal-work tip during submission.
            // Give queued confirmations one chance to catch up without holding
            // cs_wallet. A second tip change still defers just this branch.
            {
                REVERSE_LOCK(lock);
                BlockUntilSyncedToCurrentChain();
            }
            deferred.clear();
            CheckLIP005Holds(&deferred);
        }
        // First filter for the transactions we want to rebroadcast.
        // We use a set with WalletTxOrderComparator so that rebroadcasting occurs in insertion order
        std::set<CWalletTx*, WalletTxOrderComparator> to_submit;
        for (auto& [txid, wtx] : mapWallet) {
            // Only rebroadcast unconfirmed txs
            if (!wtx.isUnconfirmed() || deferred.count(txid)) continue;

            // attempt to rebroadcast all txes more than 5 minutes older than
            // the last block, or all txs if forcing.
            if (!force && wtx.nTimeReceived > m_best_block_time - 5 * 60) continue;
            to_submit.insert(&wtx);
        }
        // Now try submitting the transactions to the memory pool and (optionally) relay them.
        for (auto wtx : to_submit) {
            std::string unused_err_string;
            if (SubmitTxMemoryPoolAndRelay(*wtx, unused_err_string, relay)) ++submitted_tx_count;
        }
    } // cs_wallet

    if (submitted_tx_count > 0) {
        WalletLogPrintf("%s: resubmit %u unconfirmed transactions\n", __func__, submitted_tx_count);
    }
}

/** @} */ // end of mapWallet

void MaybeResendWalletTxs(WalletContext& context)
{
    for (const std::shared_ptr<CWallet>& pwallet : GetWallets(context)) {
        if (!pwallet->ShouldResend()) continue;
        pwallet->ResubmitWalletTransactions(/*relay=*/true, /*force=*/false);
        pwallet->SetNextResend();
    }
}

template <typename T>
static void MergeMissingField(std::optional<T>& field, const std::optional<T>& source)
{
    if (!field && source) {
        field = source;
    }
}

static void MergeMissingMWEBInputData(mw::MutableInput& input, const mw::MutableInput& source)
{
    MergeMissingField(input.commitment, source.commitment);
    MergeMissingField(input.output_pubkey, source.output_pubkey);
    MergeMissingField(input.amount, source.amount);
    MergeMissingField(input.raw_blind, source.raw_blind);
    MergeMissingField(input.key_exchange_pubkey, source.key_exchange_pubkey);
    MergeMissingField(input.shared_secret, source.shared_secret);
}

static std::optional<SecretKey> DeriveMWEBSpendKey(const CWallet& wallet, const mw::WalletCoin& coin, const mw::MutableInput& input)
{
    const std::shared_ptr<MWEB::Wallet>& mweb_wallet = wallet.GetMWWallet();
    if (!mweb_wallet) {
        return std::nullopt;
    }

    const std::vector<mw::Keychain::Ptr> keychains = coin.master_scan_key_id
        ? mweb_wallet->GetKeychains(*coin.master_scan_key_id)
        : std::vector<mw::Keychain::Ptr>{mweb_wallet->GetActiveKeychain()};
    for (const auto& keychain : keychains) {
        if (!keychain) continue;

        mw::WalletCoin spend_coin = coin;
        if (!spend_coin.shared_secret && input.shared_secret) {
            spend_coin.shared_secret = input.shared_secret;
        }
        if (!spend_coin.shared_secret && input.key_exchange_pubkey) {
            spend_coin.shared_secret = mw::RecoverSharedSecret(*input.key_exchange_pubkey, keychain->GetScanSecret());
        }

        if (!spend_coin.address && spend_coin.shared_secret && input.output_pubkey) {
            spend_coin.address = mw::RecoverSubaddress(*input.output_pubkey, *spend_coin.shared_secret, keychain->GetScanSecret());
        }
        if (keychains.size() > 1 && !spend_coin.address && !input.output_pubkey) {
            // Multiple managers may cover the same spend branch. Only use the
            // index when every candidate derives the same address.
            StealthAddress address;
            if (!mweb_wallet->GetStealthAddress(spend_coin, address)) {
                return std::nullopt;
            }
            spend_coin.address = address;
        }

        if (spend_coin.address && spend_coin.address_index == mw::UNKNOWN_INDEX) {
            const std::optional<uint32_t> address_index = keychain->LookupAddressIndex(*spend_coin.address);
            if (address_index) {
                spend_coin.address_index = *address_index;
            }
        }

        const std::optional<SecretKey> spend_key = keychain->CalculateOutputSpendKey(spend_coin);
        if (spend_key && (!input.output_pubkey || PublicKey::From(*spend_key) == *input.output_pubkey)) {
            return spend_key;
        }
    }

    return std::nullopt;
}

static std::map<mw::Hash, StealthAddress> GetMWEBOutputAddresses(const mw::MutableTx& tx)
{
    std::map<mw::Hash, StealthAddress> addresses;
    for (const mw::MutableOutput& output : tx.outputs) {
        if (!output.address.has_value()) {
            continue;
        }

        const std::optional<mw::Hash> output_id = output.CalcOutputID();
        if (output_id.has_value()) {
            addresses[*output_id] = *output.address;
        }
    }
    return addresses;
}

bool CWallet::CompleteMWEBInputData(CMutableTransaction& tx, const std::map<AnyOutputID, AnyCoin>& coins) const
{
    if (tx.mweb_tx.IsNull() || tx.mweb_tx.IsFinal()) {
        return true;
    }

    for (mw::MutableInput& input : tx.mweb_tx.inputs) {
        if (input.IsFinal()) {
            continue;
        }

        const auto coin_it = coins.find(input.output_id);
        if (coin_it != coins.end() && coin_it->second.IsMWEB() && !coin_it->second.IsNull()) {
            MergeMissingMWEBInputData(input, mw::MutableInput::FromOutput(coin_it->second.ToMWEB()->GetOutput()));
        } else {
            const AnyOutputID input_id{input.output_id};
            const CWalletTx* wtx = FindWalletTx(input_id);
            if (wtx != nullptr && wtx->tx->HasOutput(input_id)) {
                const AnyOutput prev_output = wtx->tx->GetOutput(input_id);
                if (!prev_output.IsMWEB()) {
                    return false;
                }
                MergeMissingMWEBInputData(input, mw::MutableInput::FromOutput(prev_output.ToMWEBOutput()));
            }
        }

        mw::WalletCoin wallet_coin;
        if (!GetMWEBWalletCoin(input.output_id, wallet_coin) || !wallet_coin.IsMine()) {
            continue;
        }

        MergeMissingMWEBInputData(input, mw::MutableInput::FromWalletCoin(wallet_coin));
        if (!input.spend_key.has_value()) {
            input.spend_key = DeriveMWEBSpendKey(*this, wallet_coin, input);
        }
    }

    return true;
}

static bool SignMWEBTransaction(const CWallet& wallet, CMutableTransaction& tx, const std::map<AnyOutputID, AnyCoin>& coins) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (!tx.mweb_tx.IsNull() && !tx.mweb_tx.IsFinal() && wallet.IsMWEBExitOnly()) {
        // Sweeps require explicit disclosure consent through the PSBT signer.
        return false;
    }

    if (!wallet.CompleteMWEBInputData(tx, coins)) {
        return false;
    }

    if (tx.mweb_tx.IsNull() || tx.mweb_tx.IsFinal()) {
        return true;
    }

    util::Result<mw::SignTxResult> mweb_result = mw::SignTx(tx, GetMWEBRewindKeyForSigning(wallet), GetMWEBSenderKeyGeneratorForSigning(wallet));
    if (!mweb_result) {
        wallet.WalletLogPrintf("%s: mw::SignTx failed, %s\n", __func__, util::ErrorString(mweb_result).original);
        return false;
    }

    if (!mweb_result->wallet_coins_by_output_id.empty()) {
        wallet.GetMWWallet()->StageWalletCoins(mweb_result->wallet_coins_by_output_id);
    }
    wallet.GetMWWallet()->StageOutputAddresses(GetMWEBOutputAddresses(tx.mweb_tx));
    // The transaction may yet pass through a PSBT to have its canonical inputs
    // signed, which is refused for a peg-in through anyone else's kernel.
    wallet.GetMWWallet()->RememberCreatedPeginKernels(mweb_result->pegin_kernel_ids);

    return tx.mweb_tx.IsFinal();
}


/** @defgroup Actions
 *
 * @{
 */

bool CWallet::SignTransaction(CMutableTransaction& tx) const
{
    AssertLockHeld(cs_wallet);

    // The existing treasury need not have any wallet history.
    std::map<AnyOutputID, AnyCoin> coins;
    if (HasLIP005TreasuryOutput(tx)) {
        if (!m_chain) return false;
        for (const auto& input : tx.vin) coins[input.prevout];
        m_chain->findCoins(coins);
        std::map<int, bilingual_str> errors;
        return SignTransaction(tx, coins, SIGHASH_ALL, errors);
    }
    for (const AnyInput& tx_input : tx.GetInputs()) {
        AnyOutputID input_id = tx_input.GetID();
        if (input_id.IsMWEB()) {
            const CWalletTx* wtx = FindPrevTx(tx_input);
            if (wtx != nullptr && wtx->tx->HasOutput(input_id)) {
                const AnyOutput prev_output = wtx->tx->GetOutput(input_id);
                if (!prev_output.IsMWEB()) {
                    return false;
                }

                // Raw signing only needs the public output fields, so a synthetic coin is sufficient here.
                coins[input_id] = AnyCoin(std::make_shared<const mw::Coin>(mw::Coin::ForMempool(prev_output.ToMWEBOutput())));
            } else {
                mw::WalletCoin coin;
                if (!GetMWEBWalletCoin(input_id.ToMWEB(), coin)) {
                    return false;
                }
            }
            continue;
        }

        const CWalletTx* wtx = FindPrevTx(tx_input);
        if (wtx == nullptr || !wtx->tx->HasOutput(input_id)) {
            return false;
        }

        int prev_height = wtx->state<TxStateConfirmed>() ? wtx->state<TxStateConfirmed>()->confirmed_block_height : 0;
        const COutPoint& outpoint = input_id.ToOutPoint();
        const bool is_pegout = wtx->IsHogEx(); // If the previous tx was a hogex, the coin must have been a pegout
        coins[input_id] = AnyCoin(outpoint, Coin(wtx->tx->vout[outpoint.n], prev_height, wtx->IsCoinBase(), is_pegout));
    }
    std::map<int, bilingual_str> input_errors;
    return SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors);
}

bool CWallet::SignTransaction(CMutableTransaction& tx, const std::map<AnyOutputID, AnyCoin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const
{
    AssertLockHeld(cs_wallet);

    const bool deposit = HasLIP005TreasuryOutput(tx);
    if (deposit && !CheckLIP005RawDeposit(tx, m_chain, coins, sighash, input_errors, /*complete=*/false)) return false;

    // Finalize the MWEB portion first. This may rewrite peg-in scriptPubKeys
    // that the canonical signing code later commits to.
    const bool mweb_complete = SignMWEBTransaction(*this, tx, coins);

    // Try to sign with all ScriptPubKeyMans
    bool script_complete = tx.vin.empty();
    for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
        // spk_man->SignTransaction will return true if the transaction is complete,
        // so we can exit early and return true if that happens
        if (spk_man->SignTransaction(tx, coins, sighash, input_errors)) {
            script_complete = true;
            break;
        }
    }

    if (deposit) return CheckLIP005RawDeposit(tx, m_chain, coins, sighash, input_errors, /*complete=*/true);
    return mweb_complete && script_complete;
}

bool CWallet::IsMWEBExitOnly() const
{
    return m_chain && m_chain->isMWEBExitOnly();
}

TransactionError CWallet::FillPSBT(PartiallySignedTransaction& psbtx, bool& complete, int sighash_type, bool sign, bool bip32derivs, size_t * n_signed, bool finalize, bool trust_mweb_signer, bool confirm_mweb_reveal) const
{
    if (n_signed) {
        *n_signed = 0;
    }
    LOCK(cs_wallet);

    const bool deposit = HasLIP005TreasuryOutput(psbtx);
    if (deposit) {
        complete = false;
        if (sighash_type != SIGHASH_DEFAULT && sighash_type != SIGHASH_ALL) return TransactionError::SIGHASH_MISMATCH;
        sighash_type = SIGHASH_ALL;
        const auto status = PrepareLIP005PSBT(psbtx, m_chain);
        if (status == TransactionError::MISSING_INPUTS) return TransactionError::OK;
        if (status != TransactionError::OK) return status;
    }

    PSBTFiller filler(*this, {sighash_type, sign, bip32derivs, finalize, trust_mweb_signer, confirm_mweb_reveal});
    const auto status = filler.Fill(psbtx, complete, n_signed);
    if (deposit) complete = status == TransactionError::OK && ExtractLIP005Deposit(psbtx, m_chain).has_value();
    return status;
}

SigningResult CWallet::SignMessage(const std::string& message, const PKHash& pkhash, std::string& str_sig) const
{
    SignatureData sigdata;
    CScript script_pub_key = GetScriptForDestination(pkhash);
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(script_pub_key, sigdata)) {
            LOCK(cs_wallet);  // DescriptorScriptPubKeyMan calls IsLocked which can lock cs_wallet in a deadlocking order
            return spk_man_pair.second->SignMessage(message, pkhash, str_sig);
        }
    }
    return SigningResult::PRIVATE_KEY_NOT_AVAILABLE;
}

OutputType CWallet::TransactionChangeType(const std::optional<OutputType>& change_type, const std::vector<CRecipient>& vecSend) const
{
    // If -changetype is specified, always use that change type.
    if (change_type && (*change_type != OutputType::MWEB || !IsMWEBExitOnly())) {
        return *change_type;
    }

    // if m_default_address_type is legacy, use legacy address as change.
    if (m_default_address_type == OutputType::LEGACY) {
        return OutputType::LEGACY;
    }

    bool any_tr{false};
    bool any_wpkh{false};
    bool any_sh{false};
    bool any_pkh{false};

    for (const auto& recipient : vecSend) {
        if (recipient.IsMWEB()) {
            continue;
        }

        std::vector<std::vector<uint8_t>> dummy;
        const TxoutType type{Solver(recipient.GetScript(), dummy)};
        if (type == TxoutType::WITNESS_V1_TAPROOT) {
            any_tr = true;
        } else if (type == TxoutType::WITNESS_V0_KEYHASH) {
            any_wpkh = true;
        } else if (type == TxoutType::SCRIPTHASH) {
            any_sh = true;
        } else if (type == TxoutType::PUBKEYHASH) {
            any_pkh = true;
        }
    }

    const bool has_bech32m_spkman(GetScriptPubKeyMan(OutputType::BECH32M, /*internal=*/true));
    if (has_bech32m_spkman && any_tr) {
        // Currently tr is the only type supported by the BECH32M spkman
        return OutputType::BECH32M;
    }
    const bool has_bech32_spkman(GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/true));
    if (has_bech32_spkman && any_wpkh) {
        // Currently wpkh is the only type supported by the BECH32 spkman
        return OutputType::BECH32;
    }
    const bool has_p2sh_segwit_spkman(GetScriptPubKeyMan(OutputType::P2SH_SEGWIT, /*internal=*/true));
    if (has_p2sh_segwit_spkman && any_sh) {
        // Currently sh_wpkh is the only type supported by the P2SH_SEGWIT spkman
        // As of 2021 about 80% of all SH are wrapping WPKH, so use that
        return OutputType::P2SH_SEGWIT;
    }
    const bool has_legacy_spkman(GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/true));
    if (has_legacy_spkman && any_pkh) {
        // Currently pkh is the only type supported by the LEGACY spkman
        return OutputType::LEGACY;
    }

    if (has_bech32m_spkman) {
        return OutputType::BECH32M;
    }
    if (has_bech32_spkman) {
        return OutputType::BECH32;
    }
    // else use m_default_address_type for change
    return m_default_address_type;
}

void CWallet::CommitTransaction(CTransactionRef tx, mapValue_t mapValue, std::vector<std::pair<std::string, std::string>> orderForm)
{
    LOCK(cs_wallet);
    WalletLogPrintf("CommitTransaction:\n%s", tx->ToString()); /* Continued */

    if (!mweb_wallet->SaveStagedCoinsToWallet(tx->mweb_tx.GetOutputIDs())) {
        throw std::runtime_error(std::string(__func__) + ": Wallet db error, transaction commit failed");
    }
    mweb_wallet->RewindOutputs(*tx);

    // Add tx to wallet, because if it has change it's also ours,
    // otherwise just for transaction history.
    CWalletTx* wtx = AddToWallet(tx, std::nullopt, TxStateInactive{}, [&](CWalletTx& wtx, bool new_tx) {
        CHECK_NONFATAL(wtx.mapValue.empty());
        CHECK_NONFATAL(wtx.vOrderForm.empty());
        wtx.mapValue = std::move(mapValue);
        wtx.vOrderForm = std::move(orderForm);
        wtx.fTimeReceivedIsTxTime = true;
        wtx.fFromMe = true;
        return true;
    });

    // wtx can only be null if the db write failed.
    if (!wtx) {
        throw std::runtime_error(std::string(__func__) + ": Wallet db error, transaction commit failed");
    }

    // Notify that old coins are spent
    for (const AnyInput& txin : tx->GetInputs()) {
        CWalletTx* coin = FindPrevTx(txin);
        coin->MarkDirty();
        NotifyTransactionChanged(coin->GetHash(), CT_UPDATED);
    }

    if (!fBroadcastTransactions) {
        // Don't submit tx to the mempool
        return;
    }

    std::string err_string;
    if (!SubmitTxMemoryPoolAndRelay(*wtx, err_string, true)) {
        WalletLogPrintf("CommitTransaction(): Transaction cannot be broadcast immediately, %s\n", err_string);
        // TODO: if we expect the failure to be long term or permanent, instead delete wtx from the wallet and return failure.
    }
}

DBErrors CWallet::LoadWallet()
{
    LOCK(cs_wallet);

    DBErrors nLoadWalletRet = WalletBatch(GetDatabase()).LoadWallet(this);
    if (nLoadWalletRet == DBErrors::NEED_REWRITE)
    {
        if (GetDatabase().Rewrite())
        {
            // Replacing the active database removes stale record pages;
            // reloading the environment also removes BDB log remnants.
            GetDatabase().ReloadDbEnv();
            if (!WalletBatch(GetDatabase()).EraseMWEBSpendKeyScrubFlag()) {
                WalletLogPrintf("Failed to clear MWEB spend-key scrub marker\n");
            }
            nLoadWalletRet = DBErrors::LOAD_OK;
        }
    }

    if (m_spk_managers.empty()) {
        assert(m_external_spk_managers.empty());
        assert(m_internal_spk_managers.empty());
    }

    return nLoadWalletRet;
}

DBErrors CWallet::ZapSelectTx(std::vector<uint256>& vHashIn, std::vector<uint256>& vHashOut)
{
    AssertLockHeld(cs_wallet);
    DBErrors nZapSelectTxRet = WalletBatch(GetDatabase()).ZapSelectTx(vHashIn, vHashOut);
    for (const uint256& hash : vHashOut) {
        const auto& it = mapWallet.find(hash);
        wtxOrdered.erase(it->second.m_it_wtxOrdered);
        for (const auto& txin : it->second.GetInputs())
            mapTxSpends.erase(txin.GetID());
        mapWallet.erase(it);
        NotifyTransactionChanged(hash, CT_DELETED);
    }

    if (nZapSelectTxRet != DBErrors::LOAD_OK)
        return nZapSelectTxRet;

    MarkDirty();

    return DBErrors::LOAD_OK;
}

bool CWallet::SetAddressBookWithDB(WalletBatch& batch, const CTxDestination& address, const std::string& strName, const std::string& strPurpose)
{
    bool fUpdated = false;
    bool is_mine;
    {
        LOCK(cs_wallet);
        std::map<CTxDestination, CAddressBookData>::iterator mi = m_address_book.find(address);
        fUpdated = (mi != m_address_book.end() && !mi->second.IsChange());
        m_address_book[address].SetLabel(strName);
        if (!strPurpose.empty()) /* update purpose only if requested */
            m_address_book[address].purpose = strPurpose;
        is_mine = IsMine(address) != ISMINE_NO;
    }
    NotifyAddressBookChanged(address, strName, is_mine,
                             strPurpose, (fUpdated ? CT_UPDATED : CT_NEW));
    if (!strPurpose.empty() && !batch.WritePurpose(EncodeDestination(address), strPurpose))
        return false;
    return batch.WriteName(EncodeDestination(address), strName);
}

bool CWallet::SetAddressBook(const CTxDestination& address, const std::string& strName, const std::string& strPurpose)
{
    WalletBatch batch(GetDatabase());
    return SetAddressBookWithDB(batch, address, strName, strPurpose);
}

bool CWallet::DelAddressBook(const CTxDestination& address)
{
    bool is_mine;
    WalletBatch batch(GetDatabase());
    {
        LOCK(cs_wallet);
        // If we want to delete receiving addresses, we need to take care that DestData "used" (and possibly newer DestData) gets preserved (and the "deleted" address transformed into a change entry instead of actually being deleted)
        // NOTE: This isn't a problem for sending addresses because they never have any DestData yet!
        // When adding new DestData, it should be considered here whether to retain or delete it (or move it?).
        if (IsMine(address)) {
            WalletLogPrintf("%s called with IsMine address, NOT SUPPORTED. Please report this bug! %s\n", __func__, PACKAGE_BUGREPORT);
            return false;
        }
        // Delete destdata tuples associated with address
        std::string strAddress = EncodeDestination(address);
        for (const std::pair<const std::string, std::string> &item : m_address_book[address].destdata)
        {
            batch.EraseDestData(strAddress, item.first);
        }
        m_address_book.erase(address);
        is_mine = IsMine(address) != ISMINE_NO;
    }

    NotifyAddressBookChanged(address, "", is_mine, "", CT_DELETED);

    batch.ErasePurpose(EncodeDestination(address));
    return batch.EraseName(EncodeDestination(address));
}

size_t CWallet::KeypoolCountExternalKeys() const
{
    AssertLockHeld(cs_wallet);

    auto legacy_spk_man = GetLegacyScriptPubKeyMan();
    if (legacy_spk_man) {
        return legacy_spk_man->KeypoolCountExternalKeys();
    }

    unsigned int count = 0;
    for (auto spk_man : m_external_spk_managers) {
        count += spk_man.second->GetKeyPoolSize();
    }

    return count;
}

unsigned int CWallet::GetKeyPoolSize() const
{
    AssertLockHeld(cs_wallet);

    unsigned int count = 0;
    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        count += spk_man->GetKeyPoolSize();
    }
    return count;
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    LOCK(cs_wallet);
    bool res = true;
    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        res &= spk_man->TopUp(kpSize);
    }
    return res;
}

util::Result<CTxDestination> CWallet::GetNewDestination(const OutputType type, const std::string label)
{
    if (type == OutputType::MWEB && IsMWEBExitOnly()) {
        return util::Error{_("MWEB is pegout-only. New MWEB addresses are disabled.")};
    }
    LOCK(cs_wallet);
    auto spk_man = GetScriptPubKeyMan(type, false /* internal */);
    if (!spk_man) {
        return util::Error{strprintf(_("Error: No %s addresses available."), FormatOutputType(type))};
    }

    spk_man->TopUp();
    auto op_dest = spk_man->GetNewDestination(type);
    if (op_dest) {
        SetAddressBook(*op_dest, label, "receive");
    }

    return op_dest;
}

util::Result<CTxDestination> CWallet::GetNewChangeDestination(const OutputType type)
{
    if (type == OutputType::MWEB && IsMWEBExitOnly()) {
        return util::Error{_("MWEB is pegout-only. New MWEB addresses are disabled.")};
    }
    LOCK(cs_wallet);

    ReserveDestination reservedest(this, type);
    auto op_dest = reservedest.GetReservedDestination(true);
    if (op_dest) reservedest.KeepDestination();

    return op_dest;
}

std::optional<int64_t> CWallet::GetOldestKeyPoolTime() const
{
    LOCK(cs_wallet);
    if (m_spk_managers.empty()) {
        return std::nullopt;
    }

    std::optional<int64_t> oldest_key{std::numeric_limits<int64_t>::max()};
    for (const auto& spk_man_pair : m_spk_managers) {
        oldest_key = std::min(oldest_key, spk_man_pair.second->GetOldestKeyPoolTime());
    }
    return oldest_key;
}

void CWallet::MarkDestinationsDirty(const std::set<CTxDestination>& destinations) {
    for (auto& entry : mapWallet) {
        CWalletTx& wtx = entry.second;
        if (wtx.m_is_cache_empty) continue;
        for (const AnyOutputID& output_id : wtx.GetOutputIDs()) {
            CTxDestination dst;
            if (ExtractOutputDestination(wtx, output_id, dst) && destinations.count(dst)) {
                wtx.MarkDirty();
                break;
            }
        }
    }
}

void CWallet::ForEachAddrBookEntry(const ListAddrBookFunc& func) const
{
    AssertLockHeld(cs_wallet);
    for (const std::pair<const CTxDestination, CAddressBookData>& item : m_address_book) {
        const auto& entry = item.second;
        func(item.first, entry.GetLabel(), entry.purpose, entry.IsChange());
    }
}

std::vector<CTxDestination> CWallet::ListAddrBookAddresses(const std::optional<AddrBookFilter>& _filter) const
{
    AssertLockHeld(cs_wallet);
    std::vector<CTxDestination> result;
    AddrBookFilter filter = _filter ? *_filter : AddrBookFilter();
    ForEachAddrBookEntry([&result, &filter](const CTxDestination& dest, const std::string& label, const std::string& purpose, bool is_change) {
        // Filter by change
        if (filter.ignore_change && is_change) return;
        // Filter by label
        if (filter.m_op_label && *filter.m_op_label != label) return;
        // All good
        result.emplace_back(dest);
    });
    return result;
}

std::set<std::string> CWallet::ListAddrBookLabels(const std::string& purpose) const
{
    AssertLockHeld(cs_wallet);
    std::set<std::string> label_set;
    ForEachAddrBookEntry([&](const CTxDestination& _dest, const std::string& _label,
                             const std::string& _purpose, bool _is_change) {
        if (_is_change) return;
        if (purpose.empty() || _purpose == purpose) {
            label_set.insert(_label);
        }
    });
    return label_set;
}

bool CWallet::DisplayAddress(const CTxDestination& dest)
{
    GenericAddress address(dest);
    for (const auto& spk_man : GetScriptPubKeyMans(address)) {
        auto signer_spk_man = dynamic_cast<ExternalSignerScriptPubKeyMan *>(spk_man);
        if (signer_spk_man == nullptr) {
            continue;
        }
        ExternalSigner signer = ExternalSignerScriptPubKeyMan::GetExternalSigner();
        return signer_spk_man->DisplayAddress(address, signer);
    }
    return false;
}

bool CWallet::LockCoin(const AnyOutputID& output, WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    setLockedCoins.insert(output);
    if (batch) {
        return batch->WriteLockedUTXO(output);
    }
    return true;
}

bool CWallet::UnlockCoin(const AnyOutputID& output, WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    bool was_locked = setLockedCoins.erase(output);
    if (batch && was_locked) {
        return batch->EraseLockedUTXO(output);
    }
    return true;
}

bool CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet);
    bool success = true;
    WalletBatch batch(GetDatabase());
    for (auto it = setLockedCoins.begin(); it != setLockedCoins.end(); ++it) {
        success &= batch.EraseLockedUTXO(*it);
    }
    setLockedCoins.clear();
    return success;
}

bool CWallet::IsLockedCoin(const AnyOutputID& output) const
{
    AssertLockHeld(cs_wallet);
    return setLockedCoins.count(output) > 0;
}

void CWallet::ListLockedCoins(std::vector<AnyOutputID>& vOutpts) const
{
    AssertLockHeld(cs_wallet);
    for (std::set<AnyOutputID>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        const AnyOutputID& outpt = (*it);
        vOutpts.push_back(outpt);
    }
}

/** @} */ // end of Actions

void CWallet::GetKeyBirthTimes(std::map<CKeyID, int64_t>& mapKeyBirth) const {
    AssertLockHeld(cs_wallet);
    mapKeyBirth.clear();

    // map in which we'll infer heights of other keys
    std::map<CKeyID, const TxStateConfirmed*> mapKeyFirstBlock;
    TxStateConfirmed max_confirm{uint256{}, /*height=*/-1, /*index=*/-1};
    max_confirm.confirmed_block_height = GetLastBlockHeight() > 144 ? GetLastBlockHeight() - 144 : 0; // the tip can be reorganized; use a 144-block safety margin
    CHECK_NONFATAL(chain().findAncestorByHeight(GetLastBlockHash(), max_confirm.confirmed_block_height, FoundBlock().hash(max_confirm.confirmed_block_hash)));

    {
        LegacyScriptPubKeyMan* spk_man = GetLegacyScriptPubKeyMan();
        assert(spk_man != nullptr);
        LOCK(spk_man->cs_KeyStore);

        // get birth times for keys with metadata
        for (const auto& entry : spk_man->mapKeyMetadata) {
            if (entry.second.nCreateTime) {
                mapKeyBirth[entry.first] = entry.second.nCreateTime;
            }
        }

        // Prepare to infer birth heights for keys without metadata
        for (const CKeyID &keyid : spk_man->GetKeys()) {
            if (mapKeyBirth.count(keyid) == 0)
                mapKeyFirstBlock[keyid] = &max_confirm;
        }

        // if there are no such keys, we're done
        if (mapKeyFirstBlock.empty())
            return;

        // find first block that affects those keys, if there are any left
        for (const auto& entry : mapWallet) {
            // iterate over all wallet transactions...
            const CWalletTx &wtx = entry.second;
            if (auto* conf = wtx.state<TxStateConfirmed>()) {
                // ... which are already in a block
                for (const AnyOutputID& output_id : wtx.GetOutputIDs()) {
                    GenericAddress dest_addr;
                    if (!ExtractOutputAddress(wtx, output_id, dest_addr)) {
                        continue;
                    }

                    // iterate over all their outputs
                    for (const auto &keyid : GetAffectedKeys(dest_addr, *spk_man)) {
                        // ... and all their affected keys
                        auto rit = mapKeyFirstBlock.find(keyid);
                        if (rit != mapKeyFirstBlock.end() && conf->confirmed_block_height < rit->second->confirmed_block_height) {
                            rit->second = conf;
                        }
                    }
                }
            }
        }
    }

    // Extract block timestamps for those keys
    for (const auto& entry : mapKeyFirstBlock) {
        int64_t block_time;
        CHECK_NONFATAL(chain().findBlock(entry.second->confirmed_block_hash, FoundBlock().time(block_time)));
        mapKeyBirth[entry.first] = block_time - TIMESTAMP_WINDOW; // block times can be 2h off
    }
}

/**
 * Compute smart timestamp for a transaction being added to the wallet.
 *
 * Logic:
 * - If sending a transaction, assign its timestamp to the current time.
 * - If receiving a transaction outside a block, assign its timestamp to the
 *   current time.
 * - If receiving a transaction during a rescanning process, assign all its
 *   (not already known) transactions' timestamps to the block time.
 * - If receiving a block with a future timestamp, assign all its (not already
 *   known) transactions' timestamps to the current time.
 * - If receiving a block with a past timestamp, before the most recent known
 *   transaction (that we care about), assign all its (not already known)
 *   transactions' timestamps to the same timestamp as that most-recent-known
 *   transaction.
 * - If receiving a block with a past timestamp, but after the most recent known
 *   transaction, assign all its (not already known) transactions' timestamps to
 *   the block time.
 *
 * For more information see CWalletTx::nTimeSmart,
 * https://bitcointalk.org/?topic=54527, or
 * https://github.com/bitcoin/bitcoin/pull/1393.
 */
unsigned int CWallet::ComputeTimeSmart(const CWalletTx& wtx, bool rescanning_old_block) const
{
    std::optional<uint256> block_hash;
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        block_hash = conf->confirmed_block_hash;
    } else if (auto* conf = wtx.state<TxStateConflicted>()) {
        block_hash = conf->conflicting_block_hash;
    }

    unsigned int nTimeSmart = wtx.nTimeReceived;
    if (block_hash) {
        int64_t blocktime;
        int64_t block_max_time;
        if (chain().findBlock(*block_hash, FoundBlock().time(blocktime).maxTime(block_max_time))) {
            if (rescanning_old_block) {
                nTimeSmart = block_max_time;
            } else {
                int64_t latestNow = wtx.nTimeReceived;
                int64_t latestEntry = 0;

                // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
                int64_t latestTolerated = latestNow + 300;
                const TxItems& txOrdered = wtxOrdered;
                for (auto it = txOrdered.rbegin(); it != txOrdered.rend(); ++it) {
                    CWalletTx* const pwtx = it->second;
                    if (pwtx == &wtx) {
                        continue;
                    }
                    int64_t nSmartTime;
                    nSmartTime = pwtx->nTimeSmart;
                    if (!nSmartTime) {
                        nSmartTime = pwtx->nTimeReceived;
                    }
                    if (nSmartTime <= latestTolerated) {
                        latestEntry = nSmartTime;
                        if (nSmartTime > latestNow) {
                            latestNow = nSmartTime;
                        }
                        break;
                    }
                }

                nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
            }
        } else {
            WalletLogPrintf("%s: found %s in block %s not in index\n", __func__, wtx.GetHash().ToString(), block_hash->ToString());
        }
    }
    return nTimeSmart;
}

bool CWallet::SetAddressUsed(WalletBatch& batch, const CTxDestination& dest, bool used)
{
    const std::string key{"used"};
    if (std::get_if<CNoDestination>(&dest))
        return false;

    if (!used) {
        if (auto* data = util::FindKey(m_address_book, dest)) data->destdata.erase(key);
        return batch.EraseDestData(EncodeDestination(dest), key);
    }

    const std::string value{"1"};
    m_address_book[dest].destdata.insert(std::make_pair(key, value));
    return batch.WriteDestData(EncodeDestination(dest), key, value);
}

void CWallet::LoadDestData(const CTxDestination &dest, const std::string &key, const std::string &value)
{
    m_address_book[dest].destdata.insert(std::make_pair(key, value));
}

bool CWallet::IsAddressUsed(const CTxDestination& dest) const
{
    const std::string key{"used"};
    std::map<CTxDestination, CAddressBookData>::const_iterator i = m_address_book.find(dest);
    if(i != m_address_book.end())
    {
        CAddressBookData::StringMap::const_iterator j = i->second.destdata.find(key);
        if(j != i->second.destdata.end())
        {
            return true;
        }
    }
    return false;
}

std::vector<std::string> CWallet::GetAddressReceiveRequests() const
{
    const std::string prefix{"rr"};
    std::vector<std::string> values;
    for (const auto& address : m_address_book) {
        for (const auto& data : address.second.destdata) {
            if (!data.first.compare(0, prefix.size(), prefix)) {
                values.emplace_back(data.second);
            }
        }
    }
    return values;
}

bool CWallet::SetAddressReceiveRequest(WalletBatch& batch, const CTxDestination& dest, const std::string& id, const std::string& value)
{
    const std::string key{"rr" + id}; // "rr" prefix = "receive request" in destdata
    CAddressBookData& data = m_address_book.at(dest);
    if (value.empty()) {
        if (!batch.EraseDestData(EncodeDestination(dest), key)) return false;
        data.destdata.erase(key);
    } else {
        if (!batch.WriteDestData(EncodeDestination(dest), key, value)) return false;
        data.destdata[key] = value;
    }
    return true;
}

std::unique_ptr<WalletDatabase> MakeWalletDatabase(const std::string& name, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error_string)
{
    // Do some checking on wallet path. It should be either a:
    //
    // 1. Path where a directory can be created.
    // 2. Path to an existing directory.
    // 3. Path to a symlink to a directory.
    // 4. For backwards compatibility, the name of a data file in -walletdir.
    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(name));
    fs::file_type path_type = fs::symlink_status(wallet_path).type();
    if (!(path_type == fs::file_type::not_found || path_type == fs::file_type::directory ||
          (path_type == fs::file_type::symlink && fs::is_directory(wallet_path)) ||
          (path_type == fs::file_type::regular && fs::PathFromString(name).filename() == fs::PathFromString(name)))) {
        error_string = Untranslated(strprintf(
              "Invalid -wallet path '%s'. -wallet path should point to a directory where wallet.dat and "
              "database/log.?????????? files can be stored, a location where such a directory could be created, "
              "or (for backwards compatibility) the name of an existing data file in -walletdir (%s)",
              name, fs::quoted(fs::PathToString(GetWalletDir()))));
        status = DatabaseStatus::FAILED_BAD_PATH;
        return nullptr;
    }
    return MakeDatabase(wallet_path, options, status, error_string);
}

std::shared_ptr<CWallet> CWallet::Create(WalletContext& context, const std::string& name, std::unique_ptr<WalletDatabase> database, uint64_t wallet_creation_flags, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    interfaces::Chain* chain = context.chain;
    ArgsManager& args = *Assert(context.args);
    const std::string& walletFile = database->Filename();

    const auto start{SteadyClock::now()};
    // TODO: Can't use std::make_shared because we need a custom deleter but
    // should be possible to use std::allocate_shared.
    const std::shared_ptr<CWallet> walletInstance(new CWallet(chain, name, args, std::move(database)), ReleaseWallet);
    bool rescan_required = false;
    DBErrors nLoadWalletRet = walletInstance->LoadWallet();
    if (nLoadWalletRet != DBErrors::LOAD_OK) {
        if (nLoadWalletRet == DBErrors::CORRUPT) {
            error = strprintf(_("Error loading %s: Wallet corrupted"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NONCRITICAL_ERROR)
        {
            warnings.push_back(strprintf(_("Error reading %s! All keys read correctly, but transaction data"
                                           " or address book entries might be missing or incorrect."),
                walletFile));
        }
        else if (nLoadWalletRet == DBErrors::TOO_NEW) {
            error = strprintf(_("Error loading %s: Wallet requires newer version of %s"), walletFile, PACKAGE_NAME);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::EXTERNAL_SIGNER_SUPPORT_REQUIRED) {
            error = strprintf(_("Error loading %s: External signer wallet being loaded without external signer support compiled"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NEED_REWRITE)
        {
            error = strprintf(_("Wallet needed to be rewritten: restart %s to complete"), PACKAGE_NAME);
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::NEED_RESCAN) {
            warnings.push_back(strprintf(_("Error reading %s! Transaction data may be missing or incorrect."
                                           " Rescanning wallet."), walletFile));
            rescan_required = true;
        } else if (nLoadWalletRet == DBErrors::UNKNOWN_DESCRIPTOR) {
            error = strprintf(_("Unrecognized descriptor found. Loading wallet %s\n\n"
                                "The wallet might had been created on a newer version.\n"
                                "Please try running the latest software version.\n"), walletFile);
            return nullptr;
        } else {
            error = strprintf(_("Error loading %s"), walletFile);
            return nullptr;
        }
    }

    // This wallet is in its first run if there are no ScriptPubKeyMans and it isn't blank or no privkeys
    const bool fFirstRun = walletInstance->m_spk_managers.empty() &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET);
    if (fFirstRun)
    {
        // ensure this wallet.dat can only be opened by clients supporting HD with chain split and expects no default key
        walletInstance->SetMinVersion(FEATURE_LATEST);

        walletInstance->InitWalletFlags(wallet_creation_flags);

        // Only create LegacyScriptPubKeyMan when not descriptor wallet
        if (!walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
            walletInstance->SetupLegacyScriptPubKeyMan();
        }

        if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) || !(wallet_creation_flags & (WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET))) {
            LOCK(walletInstance->cs_wallet);
            if (walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                walletInstance->SetupDescriptorScriptPubKeyMans();
                // SetupDescriptorScriptPubKeyMans already calls SetupGeneration for us so we don't need to call SetupGeneration separately
            } else {
                // Legacy wallets need SetupGeneration here.
                for (auto spk_man : walletInstance->GetActiveScriptPubKeyMans()) {
                    if (!spk_man->SetupGeneration()) {
                        error = _("Unable to generate initial keys");
                        return nullptr;
                    }
                }
            }
        }

        if (chain) {
            walletInstance->chainStateFlushed(chain->getTipLocator());
        }
    } else if (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS) {
        // Make it impossible to disable private keys after creation
        error = strprintf(_("Error loading %s: Private keys can only be disabled during creation"), walletFile);
        return nullptr;
    } else if (walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        for (auto spk_man : walletInstance->GetActiveScriptPubKeyMans()) {
            if (spk_man->HavePrivateKeys()) {
                warnings.push_back(strprintf(_("Warning: Private keys detected in wallet {%s} with disabled private keys"), walletFile));
                break;
            }
        }
    }

    if (!args.GetArg("-addresstype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-addresstype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown address type '%s'"), args.GetArg("-addresstype", ""));
            return nullptr;
        }
        walletInstance->m_default_address_type = parsed.value();
    }

    if (!args.GetArg("-changetype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-changetype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown change type '%s'"), args.GetArg("-changetype", ""));
            return nullptr;
        }
        walletInstance->m_default_change_type = parsed.value();
    }

    if (args.IsArgSet("-mintxfee")) {
        std::optional<CAmount> min_tx_fee = ParseMoney(args.GetArg("-mintxfee", ""));
        if (!min_tx_fee || min_tx_fee.value() == 0) {
            error = AmountErrMsg("mintxfee", args.GetArg("-mintxfee", ""));
            return nullptr;
        } else if (min_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-mintxfee") + Untranslated(" ") +
                               _("This is the minimum transaction fee you pay on every transaction."));
        }

        walletInstance->m_min_fee = CFeeRate{min_tx_fee.value()};
    }

    if (args.IsArgSet("-maxapsfee")) {
        const std::string max_aps_fee{args.GetArg("-maxapsfee", "")};
        if (max_aps_fee == "-1") {
            walletInstance->m_max_aps_fee = -1;
        } else if (std::optional<CAmount> max_fee = ParseMoney(max_aps_fee)) {
            if (max_fee.value() > HIGH_APS_FEE) {
                warnings.push_back(AmountHighWarn("-maxapsfee") + Untranslated(" ") +
                                  _("This is the maximum transaction fee you pay (in addition to the normal fee) to prioritize partial spend avoidance over regular coin selection."));
            }
            walletInstance->m_max_aps_fee = max_fee.value();
        } else {
            error = AmountErrMsg("maxapsfee", max_aps_fee);
            return nullptr;
        }
    }

    if (args.IsArgSet("-fallbackfee")) {
        std::optional<CAmount> fallback_fee = ParseMoney(args.GetArg("-fallbackfee", ""));
        if (!fallback_fee) {
            error = strprintf(_("Invalid amount for -fallbackfee=<amount>: '%s'"), args.GetArg("-fallbackfee", ""));
            return nullptr;
        } else if (fallback_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-fallbackfee") + Untranslated(" ") +
                               _("This is the transaction fee you may pay when fee estimates are not available."));
        }
        walletInstance->m_fallback_fee = CFeeRate{fallback_fee.value()};
    }

    // Disable fallback fee in case value was set to 0, enable if non-null value
    walletInstance->m_allow_fallback_fee = walletInstance->m_fallback_fee.GetFeePerK() != 0;

    if (args.IsArgSet("-discardfee")) {
        std::optional<CAmount> discard_fee = ParseMoney(args.GetArg("-discardfee", ""));
        if (!discard_fee) {
            error = strprintf(_("Invalid amount for -discardfee=<amount>: '%s'"), args.GetArg("-discardfee", ""));
            return nullptr;
        } else if (discard_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-discardfee") + Untranslated(" ") +
                               _("This is the transaction fee you may discard if change is smaller than dust at this level"));
        }
        walletInstance->m_discard_rate = CFeeRate{discard_fee.value()};
    }

    if (args.IsArgSet("-paytxfee")) {
        std::optional<CAmount> pay_tx_fee = ParseMoney(args.GetArg("-paytxfee", ""));
        if (!pay_tx_fee) {
            error = AmountErrMsg("paytxfee", args.GetArg("-paytxfee", ""));
            return nullptr;
        } else if (pay_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-paytxfee") + Untranslated(" ") +
                               _("This is the transaction fee you will pay if you send a transaction."));
        }

        walletInstance->m_pay_tx_fee = CFeeRate{pay_tx_fee.value(), 1000, 0};

        if (chain && walletInstance->m_pay_tx_fee < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for -paytxfee=<amount>: '%s' (must be at least %s)"),
                args.GetArg("-paytxfee", ""), chain->relayMinFee().ToString());
            return nullptr;
        }
    }

    if (args.IsArgSet("-maxtxfee")) {
        std::optional<CAmount> max_fee = ParseMoney(args.GetArg("-maxtxfee", ""));
        if (!max_fee) {
            error = AmountErrMsg("maxtxfee", args.GetArg("-maxtxfee", ""));
            return nullptr;
        } else if (max_fee.value() > HIGH_MAX_TX_FEE) {
            warnings.push_back(_("-maxtxfee is set very high! Fees this large could be paid on a single transaction."));
        }

        if (chain && CFeeRate{max_fee.value(), 1000, 0} < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for -maxtxfee=<amount>: '%s' (must be at least the minrelay fee of %s to prevent stuck transactions)"),
                args.GetArg("-maxtxfee", ""), chain->relayMinFee().ToString());
            return nullptr;
        }

        walletInstance->m_default_max_tx_fee = max_fee.value();
    }

    if (args.IsArgSet("-consolidatefeerate")) {
        if (std::optional<CAmount> consolidate_feerate = ParseMoney(args.GetArg("-consolidatefeerate", ""))) {
            walletInstance->m_consolidate_feerate = CFeeRate(*consolidate_feerate);
        } else {
            error = AmountErrMsg("consolidatefeerate", args.GetArg("-consolidatefeerate", ""));
            return nullptr;
        }
    }

    if (chain && chain->relayMinFee().GetFeePerK() > HIGH_TX_FEE_PER_KB) {
        warnings.push_back(AmountHighWarn("-minrelaytxfee") + Untranslated(" ") +
                           _("The wallet will avoid paying less than the minimum relay fee."));
    }

    walletInstance->m_confirm_target = args.GetIntArg("-txconfirmtarget", DEFAULT_TX_CONFIRM_TARGET);
    walletInstance->m_spend_zero_conf_change = args.GetBoolArg("-spendzeroconfchange", DEFAULT_SPEND_ZEROCONF_CHANGE);
    walletInstance->m_signal_rbf = args.GetBoolArg("-walletrbf", DEFAULT_WALLET_RBF);

    walletInstance->WalletLogPrintf("Wallet completed loading in %15dms\n", Ticks<std::chrono::milliseconds>(SteadyClock::now() - start));

    // Try to top up keypool. No-op if the wallet is locked.
    walletInstance->TopUpKeyPool();

    if (chain && !AttachChain(walletInstance, *chain, rescan_required, error, warnings)) {
        return nullptr;
    }

    {
        LOCK(walletInstance->cs_wallet);
        walletInstance->SetBroadcastTransactions(args.GetBoolArg("-walletbroadcast", DEFAULT_WALLETBROADCAST));
        walletInstance->WalletLogPrintf("setKeyPool.size() = %u\n",      walletInstance->GetKeyPoolSize());
        walletInstance->WalletLogPrintf("mapWallet.size() = %u\n",       walletInstance->mapWallet.size());
        walletInstance->WalletLogPrintf("m_address_book.size() = %u\n",  walletInstance->m_address_book.size());
    }

    return walletInstance;
}

bool CWallet::AttachChain(const std::shared_ptr<CWallet>& walletInstance, interfaces::Chain& chain, const bool rescan_required, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    LOCK(walletInstance->cs_wallet);
    // allow setting the chain if it hasn't been set already but prevent changing it
    assert(!walletInstance->m_chain || walletInstance->m_chain == &chain);
    walletInstance->m_chain = &chain;

    // Unless allowed, ensure wallet files are not reused across chains:
    if (!gArgs.GetBoolArg("-walletcrosschain", DEFAULT_WALLETCROSSCHAIN)) {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator) && locator.vHave.size() > 0 && chain.getHeight()) {
            // Wallet is assumed to be from another chain, if genesis block in the active
            // chain differs from the genesis block known to the wallet.
            if (chain.getBlockHash(0) != locator.vHave.back()) {
                error = Untranslated("Wallet files should not be reused across chains. Restart litecoind with -walletcrosschain to override.");
                return false;
            }
        }
    }

    // Register wallet with validationinterface. It's done before rescan to avoid
    // missing block connections between end of rescan and validation subscribing.
    // Because of wallet lock being hold, block connection notifications are going to
    // be pending on the validation-side until lock release. It's likely to have
    // block processing duplicata (if rescan block range overlaps with notification one)
    // but we guarantee at least than wallet state is correct after notifications delivery.
    // However, chainStateFlushed notifications are ignored until the rescan is finished
    // so that in case of a shutdown event, the rescan will be repeated at the next start.
    // This is temporary until rescan and notifications delivery are unified under same
    // interface.
    walletInstance->m_attaching_chain = true; //ignores chainStateFlushed notifications
    walletInstance->m_chain_notifications_handler = walletInstance->chain().handleNotifications(walletInstance);

    // If rescan_required = true, rescan_height remains equal to 0
    int rescan_height = 0;
    if (!rescan_required)
    {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator)) {
            if (const std::optional<int> fork_height = chain.findLocatorFork(locator)) {
                rescan_height = *fork_height;
            }
        }
    }

    const std::optional<int> tip_height = chain.getHeight();
    if (tip_height) {
        walletInstance->m_last_block_processed = chain.getBlockHash(*tip_height);
        walletInstance->m_last_block_processed_height = *tip_height;
    } else {
        walletInstance->m_last_block_processed.SetNull();
        walletInstance->m_last_block_processed_height = -1;
    }

    if (tip_height && *tip_height != rescan_height)
    {
        // No need to read and scan block if block was created before
        // our wallet birthday (as adjusted for block time variability)
        std::optional<int64_t> time_first_key;
        for (auto spk_man : walletInstance->GetAllScriptPubKeyMans()) {
            int64_t time = spk_man->GetTimeFirstKey();
            if (!time_first_key || time < *time_first_key) time_first_key = time;
        }
        if (time_first_key) {
            FoundBlock found = FoundBlock().height(rescan_height);
            chain.findFirstBlockWithTimeAndHeight(*time_first_key - TIMESTAMP_WINDOW, rescan_height, found);
            if (!found.found) {
                // We were unable to find a block that had a time more recent than our earliest timestamp
                // or a height higher than the wallet was synced to, indicating that the wallet is newer than the
                // current chain tip. Skip rescanning in this case.
                rescan_height = *tip_height;
            }
        }

        // Technically we could execute the code below in any case, but performing the
        // `while` loop below can make startup very slow, so only check blocks on disk
        // if necessary.
        if (chain.havePruned() || chain.hasAssumedValidChain()) {
            int block_height = *tip_height;
            while (block_height > 0 && chain.haveBlockOnDisk(block_height - 1) && rescan_height != block_height) {
                --block_height;
            }

            if (rescan_height != block_height) {
                // We can't rescan beyond blocks we don't have data for, stop and throw an error.
                // This might happen if a user uses an old wallet within a pruned node
                // or if they ran -disablewallet for a longer time, then decided to re-enable
                // Exit early and print an error.
                // It also may happen if an assumed-valid chain is in use and therefore not
                // all block data is available.
                // If a block is pruned after this check, we will load the wallet,
                // but fail the rescan with a generic error.

                error = chain.hasAssumedValidChain() ?
                     _(
                        "Assumed-valid: last wallet synchronisation goes beyond "
                        "available block data. You need to wait for the background "
                        "validation chain to download more blocks.") :
                     _("Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of pruned node)");
                return false;
            }
        }

        chain.initMessage(_("Rescanning…").translated);
        walletInstance->WalletLogPrintf("Rescanning last %i blocks (from block %i)...\n", *tip_height - rescan_height, rescan_height);

        {
            WalletRescanReserver reserver(*walletInstance);
            if (!reserver.reserve() || (ScanResult::SUCCESS != walletInstance->ScanForWalletTransactions(chain.getBlockHash(rescan_height), rescan_height, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/true).status)) {
                error = _("Failed to rescan the wallet during initialization");
                return false;
            }
        }
        walletInstance->m_attaching_chain = false;
        walletInstance->chainStateFlushed(chain.getTipLocator());
        walletInstance->GetDatabase().IncrementUpdateCounter();
    }
    // Rebuilding with a different deployment can leave the wallet locator at
    // exactly the same tip. Reclassify confirmations even when no rescan ran.
    {
        WalletBatch batch(walletInstance->GetDatabase());
        for (auto& [txid, wtx] : walletInstance->mapWallet) {
            if (!wtx.isConfirmed() || !walletInstance->UpdateLIP005Deposit(wtx)) continue;
            wtx.MarkDirty();
            if (!batch.WriteTx(wtx)) {
                error = _("Failed to save updated LIP005 wallet history");
                return false;
            }
        }
    }
    walletInstance->m_attaching_chain = false;

    return true;
}

const CAddressBookData* CWallet::FindAddressBookEntry(const CTxDestination& dest, bool allow_change) const
{
    const auto& address_book_it = m_address_book.find(dest);
    if (address_book_it == m_address_book.end()) return nullptr;
    if ((!allow_change) && address_book_it->second.IsChange()) {
        return nullptr;
    }
    return &address_book_it->second;
}

bool CWallet::UpgradeWallet(int version, bilingual_str& error)
{
    int prev_version = GetVersion();
    if (version == 0) {
        WalletLogPrintf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
        version = FEATURE_LATEST;
    } else {
        WalletLogPrintf("Allowing wallet upgrade up to %i\n", version);
    }
    if (version < prev_version) {
        error = strprintf(_("Cannot downgrade wallet from version %i to version %i. Wallet version unchanged."), prev_version, version);
        return false;
    }

    LOCK(cs_wallet);

    // Do not upgrade versions to any version between HD_SPLIT and FEATURE_PRE_SPLIT_KEYPOOL unless already supporting HD_SPLIT
    if (!CanSupportFeature(FEATURE_HD_SPLIT) && version >= FEATURE_HD_SPLIT && version < FEATURE_PRE_SPLIT_KEYPOOL) {
        error = strprintf(_("Cannot upgrade a non HD split wallet from version %i to version %i without upgrading to support pre-split keypool. Please use version %i or no version specified."), prev_version, version, FEATURE_PRE_SPLIT_KEYPOOL);
        return false;
    }

    // Permanently upgrade to the version
    SetMinVersion(GetClosestWalletFeature(version));

    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        if (!spk_man->Upgrade(prev_version, version, error)) {
            return false;
        }
    }
    return true;
}

void CWallet::postInitProcess()
{
    {
        LOCK(cs_wallet);
        for (const auto& [txid, wtx] : mapWallet) {
            if (!wtx.isConfirmed() && (wtx.m_lip005_hold || wtx.m_lip005_deposit)) {
                m_pending_lip005.insert(txid);
            }
        }
        CheckLIP005Holds();
    }
    // Add wallet transactions that aren't already in a block to mempool
    // Do this here as mempool requires genesis block to be loaded
    ResubmitWalletTransactions(/*relay=*/false, /*force=*/true);

    // Update wallet transactions with current mempool transactions.
    WITH_LOCK(cs_wallet, chain().requestMempoolTransactions(*this));
}

bool CWallet::BackupWallet(const std::string& strDest) const
{
    return GetDatabase().Backup(strDest);
}

CKeyPool::CKeyPool()
{
    nTime = GetTime();
    fInternal = false;
    m_pre_split = false;
    fMWEB = false;
}

CKeyPool::CKeyPool(const CPubKey& vchPubKeyIn, bool internalIn, const bool mweb_in)
{
    nTime = GetTime();
    vchPubKey = vchPubKeyIn;
    fInternal = internalIn;
    fMWEB = mweb_in;
    m_pre_split = false;
}

int CWallet::GetTxDepthInMainChain(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        return GetLastBlockHeight() - conf->confirmed_block_height + 1;
    } else if (auto* conf = wtx.state<TxStateConflicted>()) {
        return -1 * (GetLastBlockHeight() - conf->conflicting_block_height + 1);
    } else {
        return 0;
    }
}

int CWallet::GetTxBlocksToMaturity(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    if (!wtx.IsCoinBase() && !wtx.IsHogEx()) {
        return 0;
    }
    // A HogEx spends the previous one, so unlike a coinbase it can be conflicted by a reorg.
    const int chain_depth = std::max(0, GetTxDepthInMainChain(wtx));
    // chain_depth returns 1 for the current block, so we need to wait until chain_depth is 1 + maturity
    if (wtx.IsCoinBase()) {
        return std::max(0, (COINBASE_MATURITY + 1) - chain_depth);
    } else {
        return std::max(0, (PEGOUT_MATURITY + 1) - chain_depth);
    }
}

bool CWallet::IsTxImmature(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    // note GetBlocksToMaturity is 0 for non-coinbase tx and non-hogex tx
    return GetTxBlocksToMaturity(wtx) > 0;
}

bool CWallet::IsCrypted() const
{
    return HasEncryptionKeys();
}

bool CWallet::IsLocked() const
{
    if (!IsCrypted()) {
        return false;
    }
    LOCK(cs_wallet);
    return vMasterKey.empty();
}

bool CWallet::Lock()
{
    if (!IsCrypted())
        return false;

    {
        LOCK(cs_wallet);
        if (!vMasterKey.empty()) {
            memory_cleanse(vMasterKey.data(), vMasterKey.size() * sizeof(decltype(vMasterKey)::value_type));
            vMasterKey.clear();
        }
    }

    // MWEB: Lock loaded keychains.
    for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
        const mw::Keychain::Ptr& keychain = spk_man->GetMWEBKeychain();
        if (keychain) {
            keychain->Lock();
        }
    }

    NotifyStatusChanged(this);
    return true;
}

bool CWallet::Unlock(const CKeyingMaterial& vMasterKeyIn, bool accept_no_keys)
{
    {
        LOCK(cs_wallet);
        for (const auto& spk_man_pair : m_spk_managers) {
            if (!spk_man_pair.second->CheckDecryptionKey(vMasterKeyIn, accept_no_keys)) {
                return false;
            }
        }
        vMasterKey = vMasterKeyIn;
    }
    NotifyStatusChanged(this);
    return true;
}

std::set<ScriptPubKeyMan*> CWallet::GetActiveScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (bool internal : {false, true}) {
        for (OutputType t : OUTPUT_TYPES) {
            auto spk_man = GetScriptPubKeyMan(t, internal);
            if (spk_man) {
                spk_mans.insert(spk_man);
            }
        }
    }
    return spk_mans;
}

std::set<ScriptPubKeyMan*> CWallet::GetAllScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (const auto& spk_man_pair : m_spk_managers) {
        spk_mans.insert(spk_man_pair.second.get());
    }
    return spk_mans;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const OutputType& type, bool internal) const
{
    const std::map<OutputType, ScriptPubKeyMan*>& spk_managers = internal ? m_internal_spk_managers : m_external_spk_managers;
    std::map<OutputType, ScriptPubKeyMan*>::const_iterator it = spk_managers.find(type);
    if (it == spk_managers.end()) {
        return nullptr;
    }
    return it->second;
}

std::set<ScriptPubKeyMan*> CWallet::GetScriptPubKeyMans(const GenericAddress& dest_addr) const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    SignatureData sigdata;
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(dest_addr, sigdata)) {
            spk_mans.insert(spk_man_pair.second.get());
        }
    }
    return spk_mans;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const uint256& id) const
{
    if (m_spk_managers.count(id) > 0) {
        return m_spk_managers.at(id).get();
    }
    return nullptr;
}

std::unique_ptr<SigningProvider> CWallet::GetSolvingProvider(const GenericAddress& address) const
{
    SignatureData sigdata;
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(address, sigdata)) {
            return spk_man_pair.second->GetSolvingProvider(address);
        }
    }
    return nullptr;
}

std::vector<WalletDescriptor> CWallet::GetWalletDescriptors(const GenericAddress& dest_addr) const
{
    std::vector<WalletDescriptor> descs;
    for (const auto spk_man: GetScriptPubKeyMans(dest_addr)) {
        if (const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
            LOCK(desc_spk_man->cs_desc_man);
            descs.push_back(desc_spk_man->GetWalletDescriptor());
        }
    }
    return descs;
}

LegacyScriptPubKeyMan* CWallet::GetLegacyScriptPubKeyMan() const
{
    if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return nullptr;
    }
    // Legacy wallets only have one ScriptPubKeyMan which is a LegacyScriptPubKeyMan.
    // Everything in m_internal_spk_managers and m_external_spk_managers point to the same legacyScriptPubKeyMan.
    auto it = m_internal_spk_managers.find(OutputType::LEGACY);
    if (it == m_internal_spk_managers.end()) return nullptr;
    return dynamic_cast<LegacyScriptPubKeyMan*>(it->second);
}

LegacyScriptPubKeyMan* CWallet::GetOrCreateLegacyScriptPubKeyMan()
{
    SetupLegacyScriptPubKeyMan();
    return GetLegacyScriptPubKeyMan();
}

void CWallet::SetupLegacyScriptPubKeyMan()
{
    if (!m_internal_spk_managers.empty() || !m_external_spk_managers.empty() || !m_spk_managers.empty() || IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return;
    }

    auto spk_manager = std::unique_ptr<ScriptPubKeyMan>(new LegacyScriptPubKeyMan(*this));
    for (const auto& type : LEGACY_OUTPUT_TYPES) {
        m_internal_spk_managers[type] = spk_manager.get();
        m_external_spk_managers[type] = spk_manager.get();
    }
    m_spk_managers[spk_manager->GetID()] = std::move(spk_manager);
}

const CKeyingMaterial& CWallet::GetEncryptionKey() const
{
    return vMasterKey;
}

bool CWallet::HasEncryptionKeys() const
{
    return !mapMasterKeys.empty();
}

void CWallet::ConnectScriptPubKeyManNotifiers()
{
    for (const auto& spk_man : GetActiveScriptPubKeyMans()) {
        spk_man->NotifyWatchonlyChanged.connect(NotifyWatchonlyChanged);
        spk_man->NotifyCanGetAddressesChanged.connect(NotifyCanGetAddressesChanged);
    }
}

void CWallet::LoadDescriptorScriptPubKeyMan(uint256 id, WalletDescriptor& desc)
{
    if (IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        auto spk_manager = std::unique_ptr<ScriptPubKeyMan>(new ExternalSignerScriptPubKeyMan(*this, desc));
        m_spk_managers[id] = std::move(spk_manager);
    } else {
        auto spk_manager = std::unique_ptr<ScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, desc));
        m_spk_managers[id] = std::move(spk_manager);
    }
}

void CWallet::SetupDescriptorScriptPubKeyMans(const CExtKey& master_key, const std::optional<uint256>& active_mweb_spkm_id)
{
    AssertLockHeld(cs_wallet);

    for (bool internal : {false, true}) {
        for (OutputType t : OUTPUT_TYPES) {
            // MWEB: We don't want to have to create a new MWEB keychain when migrating,
            // since that would require extra work when identifying outputs belonging to the wallet.
            // So, if migration already built an MWEB descriptor (with the correct counter),
            // keep it and just activate it instead of creating a new one.
            if (t == OutputType::MWEB) {
                std::optional<uint256> existing_mweb_id = internal ? std::nullopt : active_mweb_spkm_id;
                if (!existing_mweb_id) {
                    if (const auto* active = GetScriptPubKeyMan(t, internal)) {
                        existing_mweb_id = active->GetID();
                    }
                }
                if (existing_mweb_id) {
                    auto it = m_spk_managers.find(*existing_mweb_id);
                    if (it == m_spk_managers.end()) {
                        throw std::runtime_error(std::string(__func__) + ": active MWEB ScriptPubKeyMan id not found");
                    }
                    auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(it->second.get());
                    if (!desc_spk_man) {
                        throw std::runtime_error(std::string(__func__) + ": active MWEB ScriptPubKeyMan is not a descriptor ScriptPubKeyMan");
                    }
                    LOCK(desc_spk_man->cs_desc_man);
                    const auto& desc_type = desc_spk_man->GetWalletDescriptor().descriptor->GetOutputType();
                    if (!desc_type || *desc_type != OutputType::MWEB) {
                        throw std::runtime_error(std::string(__func__) + ": active MWEB ScriptPubKeyMan has wrong output type");
                    }
                } else {
                    for (const auto& [id, spk_man] : m_spk_managers) {
                        auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man.get());
                        if (!desc_spk_man) continue;
                        LOCK(desc_spk_man->cs_desc_man);
                        const auto& desc_type = desc_spk_man->GetWalletDescriptor().descriptor->GetOutputType();
                        if (desc_type && *desc_type == OutputType::MWEB && desc_spk_man->IsMWEBInternal() == internal) {
                            existing_mweb_id = id;
                            break;
                        }
                    }
                }
                if (existing_mweb_id) {
                    m_spk_managers.at(*existing_mweb_id)->LoadMWEBKeychain();
                    AddActiveScriptPubKeyMan(*existing_mweb_id, t, internal);
                    continue;
                }
            }

            auto spk_manager = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this));
            if (IsCrypted()) {
                if (IsLocked()) {
                    throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot setup new descriptors");
                }
                if (!spk_manager->CheckDecryptionKey(vMasterKey) && !spk_manager->Encrypt(vMasterKey, nullptr)) {
                    throw std::runtime_error(std::string(__func__) + ": Could not encrypt new descriptors");
                }
            }
            if (!spk_manager->SetupDescriptorGeneration(master_key, t, internal)) continue;
            uint256 id = spk_manager->GetID();
            m_spk_managers[id] = std::move(spk_manager);
            AddActiveScriptPubKeyMan(id, t, internal);
        }
    }
}

void CWallet::SetupDescriptorScriptPubKeyMans()
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        // Make a seed
        CKey seed_key;
        seed_key.MakeNewKey(true);
        CPubKey seed = seed_key.GetPubKey();
        assert(seed_key.VerifyPubKey(seed));

        // Get the extended key
        CExtKey master_key;
        master_key.SetSeed(seed_key);

        SetupDescriptorScriptPubKeyMans(master_key, std::nullopt);
    } else {
        ExternalSigner signer = ExternalSignerScriptPubKeyMan::GetExternalSigner();

        // TODO: add account parameter
        int account = 0;
        UniValue signer_res = signer.GetDescriptors(account);

        if (!signer_res.isObject()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");
        for (bool internal : {false, true}) {
            const UniValue& descriptor_vals = find_value(signer_res, internal ? "internal" : "receive");
            if (!descriptor_vals.isArray()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");
            for (const UniValue& desc_val : descriptor_vals.get_array().getValues()) {
                const std::string& desc_str = desc_val.getValStr();
                FlatSigningProvider keys;
                std::string desc_error;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, keys, desc_error, false);
                if (desc == nullptr) {
                    throw std::runtime_error(std::string(__func__) + ": Invalid descriptor \"" + desc_str + "\" (" + desc_error + ")");
                }
                if (!desc->GetOutputType()) {
                    continue;
                }
                OutputType t =  *desc->GetOutputType();
                auto spk_manager = std::unique_ptr<ExternalSignerScriptPubKeyMan>(new ExternalSignerScriptPubKeyMan(*this));
                spk_manager->SetupDescriptor(std::move(desc));
                uint256 id = spk_manager->GetID();
                m_spk_managers[id] = std::move(spk_manager);
                AddActiveScriptPubKeyMan(id, t, internal);
            }
        }
    }
}

void CWallet::AddActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    WalletBatch batch(GetDatabase());
    if (!batch.WriteActiveScriptPubKeyMan(static_cast<uint8_t>(type), id, internal)) {
        throw std::runtime_error(std::string(__func__) + ": writing active ScriptPubKeyMan id failed");
    }
    LoadActiveScriptPubKeyMan(id, type, internal);
}

void CWallet::LoadActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    // Activating ScriptPubKeyManager for a given output and change type is incompatible with legacy wallets.
    // Legacy wallets have only one ScriptPubKeyManager and it's active for all output and change types.
    Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

    WalletLogPrintf("Setting spkMan to active: id = %s, type = %s, internal = %s\n", id.ToString(), FormatOutputType(type), internal ? "true" : "false");
    auto& spk_mans = internal ? m_internal_spk_managers : m_external_spk_managers;
    auto& spk_mans_other = internal ? m_external_spk_managers : m_internal_spk_managers;
    auto spk_man = m_spk_managers.at(id).get();
    spk_mans[type] = spk_man;

    const auto it = spk_mans_other.find(type);
    if (it != spk_mans_other.end() && it->second == spk_man) {
        spk_mans_other.erase(type);
    }

    NotifyCanGetAddressesChanged();
}

void CWallet::DeactivateScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    auto spk_man = GetScriptPubKeyMan(type, internal);
    if (spk_man != nullptr && spk_man->GetID() == id) {
        WalletLogPrintf("Deactivate spkMan: id = %s, type = %s, internal = %s\n", id.ToString(), FormatOutputType(type), internal ? "true" : "false");
        WalletBatch batch(GetDatabase());
        if (!batch.EraseActiveScriptPubKeyMan(static_cast<uint8_t>(type), internal)) {
            throw std::runtime_error(std::string(__func__) + ": erasing active ScriptPubKeyMan id failed");
        }

        auto& spk_mans = internal ? m_internal_spk_managers : m_external_spk_managers;
        spk_mans.erase(type);
    }

    NotifyCanGetAddressesChanged();
}

bool CWallet::IsLegacy() const
{
    if (m_internal_spk_managers.count(OutputType::LEGACY) == 0) {
        return false;
    }
    auto spk_man = dynamic_cast<LegacyScriptPubKeyMan*>(m_internal_spk_managers.at(OutputType::LEGACY));
    return spk_man != nullptr;
}

DescriptorScriptPubKeyMan* CWallet::GetDescriptorScriptPubKeyMan(const WalletDescriptor& desc) const
{
    for (auto& spk_man_pair : m_spk_managers) {
        // Try to downcast to DescriptorScriptPubKeyMan then check if the descriptors match
        DescriptorScriptPubKeyMan* spk_manager = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man_pair.second.get());
        if (spk_manager != nullptr && spk_manager->HasWalletDescriptor(desc)) {
            return spk_manager;
        }
    }

    return nullptr;
}

std::optional<bool> CWallet::IsInternalScriptPubKeyMan(ScriptPubKeyMan* spk_man) const
{
    // Legacy script pubkey man can't be either external or internal
    if (IsLegacy()) {
        return std::nullopt;
    }

    const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
    if (!desc_spk_man) {
        throw std::runtime_error(std::string(__func__) + ": unexpected ScriptPubKeyMan type.");
    }

    LOCK(desc_spk_man->cs_desc_man);
    const auto& type = desc_spk_man->GetWalletDescriptor().descriptor->GetOutputType();
    if (type == OutputType::MWEB) {
        return desc_spk_man->IsMWEBInternal();
    }

    // Transparent descriptors only record the role of active managers.
    if (!GetActiveScriptPubKeyMans().count(spk_man)) {
        return std::nullopt;
    }
    assert(type.has_value());

    return GetScriptPubKeyMan(*type, /* internal= */ true) == desc_spk_man;
}

ScriptPubKeyMan* CWallet::AddWalletDescriptor(WalletDescriptor& desc, const FlatSigningProvider& signing_provider, const std::string& label, bool internal)
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        WalletLogPrintf("Cannot add WalletDescriptor to a non-descriptor wallet\n");
        return nullptr;
    }

    // A raw treasury descriptor describes an output but cannot add any
    // wallet scripts. Reject it before registering a manager or persisting
    // its descriptor and cache in TopUp().
    if (!desc.descriptor->IsRange() && !desc.descriptor->IsSolvable()) {
        std::vector<GenericAddress> scripts;
        FlatSigningProvider expanded;
        if (!desc.descriptor->Expand(0, signing_provider, scripts, expanded)) return nullptr;
        for (const auto& address : scripts) {
            if (!address.IsMWEB() && lip005::DecodeTreasury(address.GetScript())) {
                WalletLogPrintf("Cannot import a LIP005 treasury as a wallet descriptor\n");
                return nullptr;
            }
        }
    }

    desc.mweb_internal = desc.descriptor->GetOutputType() == OutputType::MWEB && internal;
    auto spk_man = GetDescriptorScriptPubKeyMan(desc);
    if (spk_man) {
        WalletLogPrintf("Update existing descriptor: %s\n", desc.descriptor->ToString());
        spk_man->UpdateWalletDescriptor(desc);
    } else {
        auto new_spk_man = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, desc));
        spk_man = new_spk_man.get();

        // Save the descriptor to memory
        m_spk_managers[new_spk_man->GetID()] = std::move(new_spk_man);
    }

    // Add the private keys to the descriptor
    for (const auto& entry : signing_provider.keys) {
        const CKey& key = entry.second;
        spk_man->AddDescriptorKey(key, key.GetPubKey());
    }

    // Top up key pool, the manager will generate new scriptPubKeys internally
    if (!spk_man->TopUp()) {
        WalletLogPrintf("Could not top up scriptPubKeys\n");
        return nullptr;
    }

    // Apply the label if necessary
    // Note: we disable labels for ranged descriptors
    if (!desc.descriptor->IsRange()) {
        auto script_pub_keys = spk_man->GetScriptPubKeys();
        if (script_pub_keys.empty()) {
            WalletLogPrintf("Could not generate scriptPubKeys (cache is empty)\n");
            return nullptr;
        }

        if (!internal) {
            for (const auto& script : script_pub_keys) {
                CTxDestination dest;
                if (script.ExtractDestination(dest)) {
                    SetAddressBook(dest, label, "receive");
                }
            }
        }
    }

    // Save the descriptor to DB
    spk_man->WriteDescriptor();
    spk_man->LoadMWEBKeychain();

    return spk_man;
}

bool CWallet::MigrateToSQLite(bilingual_str& error)
{
    AssertLockHeld(cs_wallet);

    WalletLogPrintf("Migrating wallet storage database from BerkeleyDB to SQLite.\n");

    if (m_database->Format() == "sqlite") {
        error = _("Error: This wallet already uses SQLite");
        return false;
    }

    // Get all of the records for DB type migration
    std::unique_ptr<DatabaseBatch> batch = m_database->MakeBatch();
    std::vector<std::pair<SerializeData, SerializeData>> records;
    if (!batch->StartCursor()) {
        error = _("Error: Unable to begin reading all records in the database");
        return false;
    }
    bool complete = false;
    while (true) {
        CDataStream ss_key(SER_DISK, CLIENT_VERSION);
        CDataStream ss_value(SER_DISK, CLIENT_VERSION);
        bool ret = batch->ReadAtCursor(ss_key, ss_value, complete);
        if (!ret) {
            break;
        }
        SerializeData key(ss_key.begin(), ss_key.end());
        SerializeData value(ss_value.begin(), ss_value.end());
        records.emplace_back(key, value);
    }
    batch->CloseCursor();
    batch.reset();
    if (!complete) {
        error = _("Error: Unable to read all records in the database");
        return false;
    }

    // Close this database and delete the file
    fs::path db_path = fs::PathFromString(m_database->Filename());
    fs::path db_dir = db_path.parent_path();
    m_database->Close();
    fs::remove(db_path);

    // Make new DB
    DatabaseOptions opts;
    opts.require_create = true;
    opts.require_format = DatabaseFormat::SQLITE;
    DatabaseStatus db_status;
    std::unique_ptr<WalletDatabase> new_db = MakeDatabase(db_dir, opts, db_status, error);
    assert(new_db); // This is to prevent doing anything further with this wallet. The original file was deleted, but a backup exists.
    m_database.reset();
    m_database = std::move(new_db);

    // Write existing records into the new DB
    batch = m_database->MakeBatch();
    bool began = batch->TxnBegin();
    assert(began); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    for (const auto& [key, value] : records) {
        CDataStream ss_key(key, SER_DISK, CLIENT_VERSION);
        CDataStream ss_value(value, SER_DISK, CLIENT_VERSION);
        if (!batch->Write(ss_key, ss_value)) {
            batch->TxnAbort();
            m_database->Close();
            fs::remove(m_database->Filename());
            assert(false); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
        }
    }
    bool committed = batch->TxnCommit();
    assert(committed); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    return true;
}

std::optional<MigrationData> CWallet::GetDescriptorsForLegacy(bilingual_str& error) const
{
    AssertLockHeld(cs_wallet);

    LegacyScriptPubKeyMan* legacy_spkm = GetLegacyScriptPubKeyMan();
    if (!legacy_spkm) {
        error = _("Error: This wallet is already a descriptor wallet");
        return std::nullopt;
    }

    std::set<StealthAddress> mweb_addresses;
    for (const auto& [destination, entry] : m_address_book) {
        if (!std::holds_alternative<StealthAddress>(destination)) {
            continue;
        }
        const StealthAddress& address = std::get<StealthAddress>(destination);
        if (legacy_spkm->IsMine(address) == ISMINE_SPENDABLE) {
            mweb_addresses.insert(address);
        } else if (entry.purpose == "receive") {
            error = strprintf(_("Error: MWEB receiving address %s cannot be matched to the wallet's scan and spend keys"), EncodeDestination(destination));
            return std::nullopt;
        }
    }

    std::optional<MigrationData> res = legacy_spkm->MigrateToDescriptor(mweb_addresses);
    if (res == std::nullopt) {
        error = _("Error: Unable to produce descriptors for this legacy wallet. Make sure the wallet is unlocked first");
        return std::nullopt;
    }
    return res;
}

bool CWallet::ApplyMigrationData(MigrationData& data, bilingual_str& error)
{
    AssertLockHeld(cs_wallet);

    LegacyScriptPubKeyMan* legacy_spkm = GetLegacyScriptPubKeyMan();
    if (!legacy_spkm) {
        error = _("Error: This wallet is already a descriptor wallet");
        return false;
    }

    for (auto& desc_spkm : data.desc_spkms) {
        if (m_spk_managers.count(desc_spkm->GetID()) > 0) {
            error = _("Error: Duplicate descriptors created during migration. Your wallet may be corrupted.");
            return false;
        }
        m_spk_managers[desc_spkm->GetID()] = std::move(desc_spkm);
    }

    // Remove the LegacyScriptPubKeyMan from disk
    if (!legacy_spkm->DeleteRecords()) {
        return false;
    }

    // Remove the LegacyScriptPubKeyMan from memory
    m_spk_managers.erase(legacy_spkm->GetID());
    m_external_spk_managers.clear();
    m_internal_spk_managers.clear();

    // Setup new descriptors
    SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    if (!IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        // Use the existing master key if we have it
        if (data.master_key.key.IsValid()) {
            SetupDescriptorScriptPubKeyMans(
                data.master_key,
                data.active_mweb_spkm_id.IsNull() ? std::nullopt : std::optional<uint256>{data.active_mweb_spkm_id});
        } else {
            // Setup with a new seed if we don't.
            SetupDescriptorScriptPubKeyMans();
        }
    }

    // Imported MWEB descriptors also need their keychains loaded immediately,
    // so their coins remain spendable before the wallet is reloaded.
    for (ScriptPubKeyMan* spkm : GetAllScriptPubKeyMans()) {
        spkm->LoadMWEBKeychain();
    }

    // Check if the transactions in the wallet are still ours. Either they belong here, or they belong in the watchonly wallet.
    // We need to go through these in the tx insertion order so that lookups to spends works.
    std::vector<uint256> txids_to_delete;
    for (const auto& [_pos, wtx] : wtxOrdered) {
        if (!IsMine(*wtx->tx, wtx->mweb_wtx_info) && !IsFromMe(*wtx->tx, wtx->mweb_wtx_info)) {
            // Check it is the watchonly wallet's
            // solvable_wallet doesn't need to be checked because transactions for those scripts weren't being watched for
            if (data.watchonly_wallet) {
                LOCK(data.watchonly_wallet->cs_wallet);
                if (data.watchonly_wallet->IsMine(*wtx->tx, wtx->mweb_wtx_info) || data.watchonly_wallet->IsFromMe(*wtx->tx, wtx->mweb_wtx_info)) {
                    // Add to watchonly wallet
                    if (!data.watchonly_wallet->AddToWallet(wtx->tx, wtx->mweb_wtx_info, wtx->m_state)) {
                        error = _("Error: Could not add watchonly tx to watchonly wallet");
                        return false;
                    }
                    // Mark as to remove from this wallet
                    txids_to_delete.push_back(wtx->GetHash());
                    continue;
                }
            }
            // Both not ours and not in the watchonly wallet
            error = strprintf(_("Error: Transaction %s in wallet cannot be identified to belong to migrated wallets"), wtx->GetHash().GetHex());
            return false;
        }
    }
    // Do the removes
    if (txids_to_delete.size() > 0) {
        std::vector<uint256> deleted_txids;
        if (ZapSelectTx(txids_to_delete, deleted_txids) != DBErrors::LOAD_OK) {
            error = _("Error: Could not delete watchonly transactions");
            return false;
        }
        if (deleted_txids != txids_to_delete) {
            error = _("Error: Not all watchonly txs could be deleted");
            return false;
        }
        // Tell the GUI of each tx
        for (const uint256& txid : deleted_txids) {
            NotifyTransactionChanged(txid, CT_UPDATED);
        }
    }

    // Check the address book data in the same way we did for transactions
    std::vector<CTxDestination> dests_to_delete;
    for (const auto& addr_pair : m_address_book) {
        // Labels applied to receiving addresses should go based on IsMine
        if (addr_pair.second.purpose == "receive") {
            if (!IsMine(addr_pair.first)) {
                // Check the address book data is the watchonly wallet's
                if (data.watchonly_wallet) {
                    LOCK(data.watchonly_wallet->cs_wallet);
                    if (data.watchonly_wallet->IsMine(addr_pair.first)) {
                        // Add to the watchonly. Preserve the labels, purpose, and change-ness
                        std::string label = addr_pair.second.GetLabel();
                        std::string purpose = addr_pair.second.purpose;
                        if (!purpose.empty()) {
                            data.watchonly_wallet->m_address_book[addr_pair.first].purpose = purpose;
                        }
                        if (!addr_pair.second.IsChange()) {
                            data.watchonly_wallet->m_address_book[addr_pair.first].SetLabel(label);
                        }
                        dests_to_delete.push_back(addr_pair.first);
                        continue;
                    }
                }
                if (data.solvable_wallet) {
                    LOCK(data.solvable_wallet->cs_wallet);
                    if (data.solvable_wallet->IsMine(addr_pair.first)) {
                        // Add to the solvable. Preserve the labels, purpose, and change-ness
                        std::string label = addr_pair.second.GetLabel();
                        std::string purpose = addr_pair.second.purpose;
                        if (!purpose.empty()) {
                            data.solvable_wallet->m_address_book[addr_pair.first].purpose = purpose;
                        }
                        if (!addr_pair.second.IsChange()) {
                            data.solvable_wallet->m_address_book[addr_pair.first].SetLabel(label);
                        }
                        dests_to_delete.push_back(addr_pair.first);
                        continue;
                    }
                }
                // Not ours, not in watchonly wallet, and not in solvable
                error = _("Error: Address book data in wallet cannot be identified to belong to migrated wallets");
                return false;
            }
        } else {
            // Labels for everything else (send) should be cloned to all
            if (data.watchonly_wallet) {
                LOCK(data.watchonly_wallet->cs_wallet);
                // Add to the watchonly. Preserve the labels, purpose, and change-ness
                std::string label = addr_pair.second.GetLabel();
                std::string purpose = addr_pair.second.purpose;
                if (!purpose.empty()) {
                    data.watchonly_wallet->m_address_book[addr_pair.first].purpose = purpose;
                }
                if (!addr_pair.second.IsChange()) {
                    data.watchonly_wallet->m_address_book[addr_pair.first].SetLabel(label);
                }
                continue;
            }
            if (data.solvable_wallet) {
                LOCK(data.solvable_wallet->cs_wallet);
                // Add to the solvable. Preserve the labels, purpose, and change-ness
                std::string label = addr_pair.second.GetLabel();
                std::string purpose = addr_pair.second.purpose;
                if (!purpose.empty()) {
                    data.solvable_wallet->m_address_book[addr_pair.first].purpose = purpose;
                }
                if (!addr_pair.second.IsChange()) {
                    data.solvable_wallet->m_address_book[addr_pair.first].SetLabel(label);
                }
                continue;
            }
        }
    }

    // Persist added address book entries (labels, purpose) for watchonly and solvable wallets
    auto persist_address_book = [](const CWallet& wallet) {
        LOCK(wallet.cs_wallet);
        WalletBatch batch{wallet.GetDatabase()};
        for (const auto& [destination, addr_book_data] : wallet.m_address_book) {
            auto address{EncodeDestination(destination)};
            auto purpose{addr_book_data.purpose};
            auto label{addr_book_data.GetLabel()};
            // don't bother writing default values (unknown purpose, empty label)
            if (purpose != "unknown") batch.WritePurpose(address, purpose);
            if (!label.empty()) batch.WriteName(address, label);
        }
    };
    if (data.watchonly_wallet) persist_address_book(*data.watchonly_wallet);
    if (data.solvable_wallet) persist_address_book(*data.solvable_wallet);

    // Remove the things to delete
    if (dests_to_delete.size() > 0) {
        for (const auto& dest : dests_to_delete) {
            if (!DelAddressBook(dest)) {
                error = _("Error: Unable to remove watchonly address book data");
                return false;
            }
        }
    }

    // Connect the SPKM signals
    ConnectScriptPubKeyManNotifiers();
    NotifyCanGetAddressesChanged();

    WalletLogPrintf("Wallet migration complete.\n");

    return true;
}

bool DoMigration(CWallet& wallet, WalletContext& context, bilingual_str& error, MigrationResult& res) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    // Get all of the descriptors from the legacy wallet
    std::optional<MigrationData> data = wallet.GetDescriptorsForLegacy(error);
    if (data == std::nullopt) return false;

    // Create the watchonly and solvable wallets if necessary
    if (data->watch_descs.size() > 0 || data->solvable_descs.size() > 0) {
        DatabaseOptions options;
        options.require_existing = false;
        options.require_create = true;

        // Make the wallets
        options.create_flags = WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_DESCRIPTORS;
        if (wallet.IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
            options.create_flags |= WALLET_FLAG_AVOID_REUSE;
        }
        if (wallet.IsWalletFlagSet(WALLET_FLAG_KEY_ORIGIN_METADATA)) {
            options.create_flags |= WALLET_FLAG_KEY_ORIGIN_METADATA;
        }
        if (data->watch_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the watched scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = wallet.GetName() + "_watchonly";
            data->watchonly_wallet = CreateWallet(context, wallet_name, std::nullopt, options, status, error, warnings);
            if (status != DatabaseStatus::SUCCESS) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.watchonly_wallet = data->watchonly_wallet;
            LOCK(data->watchonly_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->watch_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(desc); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor
                assert(!desc->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(desc), creation_time, 0, 0, 0);
                data->watchonly_wallet->AddWalletDescriptor(w_desc, keys, "", false);
            }

            // Add the wallet to settings
            UpdateWalletSetting(*context.chain, wallet_name, /*load_on_startup=*/true, warnings);
        }
        if (data->solvable_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the unwatched solvable scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = wallet.GetName() + "_solvables";
            data->solvable_wallet = CreateWallet(context, wallet_name, std::nullopt, options, status, error, warnings);
            if (status != DatabaseStatus::SUCCESS) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.solvables_wallet = data->solvable_wallet;
            LOCK(data->solvable_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->solvable_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(desc); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor
                assert(!desc->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(desc), creation_time, 0, 0, 0);
                data->solvable_wallet->AddWalletDescriptor(w_desc, keys, "", false);
            }

            // Add the wallet to settings
            UpdateWalletSetting(*context.chain, wallet_name, /*load_on_startup=*/true, warnings);
        }
    }

    // Add the descriptors to wallet, remove LegacyScriptPubKeyMan, and cleanup txs and address book data
    if (!wallet.ApplyMigrationData(*data, error)) {
        return false;
    }
    return true;
}

util::Result<MigrationResult> MigrateLegacyToDescriptor(std::shared_ptr<CWallet>&& wallet, WalletContext& context)
{
    MigrationResult res;
    bilingual_str error;
    std::vector<bilingual_str> warnings;

    // Make a backup of the DB
    std::string wallet_name = wallet->GetName();
    const fs::path original_wallet_file = fs::absolute(fs::PathFromString(wallet->GetDatabase().Filename()));
    fs::path this_wallet_dir = original_wallet_file.parent_path();
    fs::path backup_filename = fs::PathFromString(strprintf("%s-%d.legacy.bak", wallet_name, GetTime()));
    fs::path backup_path = this_wallet_dir / backup_filename;
    if (!wallet->BackupWallet(fs::PathToString(backup_path))) {
        return util::Error{_("Error: Unable to make a backup of your wallet")};
    }
    res.backup_path = backup_path;

    // Unload the wallet so that nothing else tries to use it while we're changing it
    if (!RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt, warnings)) {
        return util::Error{_("Unable to unload the wallet before migrating")};
    }
    UnloadWallet(std::move(wallet));

    // Load the wallet but only in the context of this function.
    // No signals should be connected nor should anything else be aware of this wallet
    WalletContext empty_context;
    empty_context.args = context.args;
    DatabaseOptions options;
    options.require_existing = true;
    DatabaseStatus status;
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
    if (!database) {
        return util::Error{Untranslated("Wallet file verification failed.") + Untranslated(" ") + error};
    }

    std::shared_ptr<CWallet> local_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
    if (!local_wallet) {
        return util::Error{Untranslated("Wallet loading failed.") + Untranslated(" ") + error};
    }

    bool success = false;
    {
        LOCK(local_wallet->cs_wallet);

        // First change to using SQLite
        if (!local_wallet->MigrateToSQLite(error)) return util::Error{error};

        // Do the migration, and cleanup if it fails
        success = DoMigration(*local_wallet, context, error, res);
    }

    if (success) {
        // Migration successful, unload the wallet locally, then reload it.
        assert(local_wallet.use_count() == 1);
        local_wallet.reset();
        LoadWallet(context, wallet_name, /*load_on_start=*/std::nullopt, options, status, error, warnings);
        res.wallet_name = wallet_name;
    } else {
        // Migration failed, cleanup
        // Restore only this wallet's database. Its directory may be shared with
        // other wallets, and contains the backup we need to keep.
        const fs::path migrated_wallet_file = fs::PathFromString(local_wallet->GetDatabase().Filename());
        std::vector<fs::path> wallet_dirs;

        // Unload the wallet locally
        assert(local_wallet.use_count() == 1);
        local_wallet.reset();

        // Make list of wallets to cleanup
        std::vector<std::shared_ptr<CWallet>> created_wallets;
        if (res.watchonly_wallet) created_wallets.push_back(std::move(res.watchonly_wallet));
        if (res.solvables_wallet) created_wallets.push_back(std::move(res.solvables_wallet));

        // Get the directories to remove after unloading
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            wallet_dirs.push_back(fs::PathFromString(w->GetDatabase().Filename()).parent_path());
        }

        // Unload the wallets
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            if (!RemoveWallet(context, w, /*load_on_start=*/false)) {
                error += _("\nUnable to cleanup failed migration");
                return util::Error{error};
            }
            UnloadWallet(std::move(w));
        }

        // Delete only the directories of wallets created during migration
        for (fs::path& dir : wallet_dirs) {
            fs::remove_all(dir);
        }

        // Restore the backup in place and reload the original legacy wallet.
        // Keep the migration error separate so successful loading cannot replace it.
        fs::remove(migrated_wallet_file);
        fs::copy_file(backup_path, original_wallet_file, fs::copy_options::none);
        DatabaseStatus status;
        bilingual_str restore_error;
        std::vector<bilingual_str> warnings;
        if (!LoadWallet(context, wallet_name, /*load_on_start=*/std::nullopt, options, status, restore_error, warnings)) {
            error += Untranslated("\n") + restore_error;
            error += _("\nUnable to restore backup of wallet.");
            return util::Error{error};
        }

        return util::Error{error};
    }
    return res;
}

bool CWallet::GetMWEBWalletCoin(const mw::Hash& output_id, mw::WalletCoin& coin) const
{
    AssertLockHeld(cs_wallet);
    return mweb_wallet->GetWalletCoin(output_id, coin);
}

CAmount CWallet::GetValue(const CWalletTx& wtx, const AnyOutputID& output_id) const
{
    AssertLockHeld(cs_wallet);
    if (output_id.IsMWEB()) {
        mw::WalletCoin coin;
        if (GetMWEBWalletCoin(output_id.ToMWEB(), coin)) {
            return coin.amount;
        }
    } else {
        const COutPoint& outpoint = output_id.ToOutPoint();
        if (wtx.tx->vout.size() > outpoint.n) {
            return wtx.tx->vout[outpoint.n].nValue;
        }
    }

    return 0;
}

CAmount CWallet::GetValue(const AnyOutputID& output_id) const
{
    AssertLockHeld(cs_wallet);
    if (output_id.IsMWEB()) {
        mw::WalletCoin coin;
        if (GetMWEBWalletCoin(output_id.ToMWEB(), coin)) {
            return coin.amount;
        }
    } else {
        const COutPoint& outpoint = output_id.ToOutPoint();
        const CWalletTx* wtx = FindWalletTx(outpoint);
        if (wtx && wtx->tx->vout.size() > outpoint.n) {
            return wtx->tx->vout[outpoint.n].nValue;
        }
    }

    return 0;
}

CAmount CWallet::GetValue(const AnyOutput& output) const
{
    AssertLockHeld(cs_wallet);
    if (output.IsMWEB()) {
        mw::WalletCoin coin;
        if (GetMWEBWalletCoin(output.ToMWEBOutputID(), coin)) {
            return coin.amount;
        }
    } else {
        return output.GetTxOut().nValue;
    }

    return 0;
}

std::optional<StealthAddress> CWallet::ExtractStealthAddress(const mw::Hash& output_id) const
{
    AssertLockHeld(cs_wallet);
    mw::WalletCoin coin;
    if (GetMWEBWalletCoin(output_id, coin)) {
        StealthAddress address;
        if (mweb_wallet->GetStealthAddress(coin, address)) {
            return address;
        }
    }

    return std::nullopt;
}

bool CWallet::ExtractOutputDestination(const CWalletTx& wtx, const AnyOutputID& output_id, CTxDestination& dest) const
{
    AssertLockHeld(cs_wallet);
    if (output_id.IsMWEB()) {
        mw::WalletCoin coin;
        if (!GetMWEBWalletCoin(output_id.ToMWEB(), coin)) {
            return false;
        }

        StealthAddress address;
        if (!mweb_wallet->GetStealthAddress(coin, address)) {
            return false;
        }

        dest = address;
        return true;
    } else {
        return ExtractDestination(wtx.tx->vout[output_id.ToOutPoint().n].scriptPubKey, dest);
    }
}

bool CWallet::ExtractOutputAddress(const CWalletTx& wtx, const AnyOutputID& output_id, GenericAddress& dest) const
{
    AssertLockHeld(cs_wallet);
    if (output_id.IsMWEB()) {
        mw::WalletCoin coin;
        if (!GetMWEBWalletCoin(output_id.ToMWEB(), coin)) {
            return false;
        }

        StealthAddress address;
        if (!mweb_wallet->GetStealthAddress(coin, address)) {
            return false;
        }

        dest = address;
        return true;
    } else {
        dest = GenericAddress(wtx.tx->vout[output_id.ToOutPoint().n].scriptPubKey);
    }

    return true;
}

const CWalletTx* CWallet::GetMWEBOutputCreditOwner(const mw::Hash& output_id) const
{
    AssertLockHeld(cs_wallet);
    const CWalletTx* owner = nullptr;
    int owner_rank = -1;
    const auto range = mapOutputsMWEB.equal_range(output_id);
    for (auto origin = range.first; origin != range.second; ++origin) {
        const auto tx_iter = mapWallet.find(origin->second);
        if (tx_iter == mapWallet.end()) continue;

        const CWalletTx& candidate = tx_iter->second;
        if (!candidate.tx->HasOutput(AnyOutputID(output_id)) && candidate.GetMWEBReceivedOutputID() != output_id) continue;

        // An ID-only receive is created from the block's actual output. Give
        // it precedence over a full transaction that may only share the ID.
        const int rank = candidate.isConfirmed() ? (candidate.IsPartialMWEB() ? 5 : 4)
                       : candidate.InMempool() ? (candidate.IsPartialMWEB() ? 3 : 2)
                       : candidate.isConflicted() || candidate.isAbandoned() ? 0 : 1;
        if (rank > owner_rank || (rank == owner_rank && candidate.GetHash() < owner->GetHash())) {
            owner = &candidate;
            owner_rank = rank;
        }
    }
    return owner;
}

bool CWallet::IsMWEBOutputCreditOwner(const CWalletTx& wtx, const mw::Hash& output_id) const
{
    AssertLockHeld(cs_wallet);
    // A transaction not yet added to the wallet has no competing claimants.
    if (mapWallet.count(wtx.GetHash()) == 0) {
        return true;
    }

    const CWalletTx* owner = GetMWEBOutputCreditOwner(output_id);
    return owner == nullptr || owner->GetHash() == wtx.GetHash();
}

bool CWallet::HasContestedMWEBOutput(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);
    for (const mw::Hash& output_id : wtx.tx->mweb_tx.GetOutputIDs()) {
        if (mapOutputsMWEB.count(output_id) > 1) return true;
    }

    const std::optional<mw::Hash> received_output_id = wtx.GetMWEBReceivedOutputID();
    return received_output_id && mapOutputsMWEB.count(*received_output_id) > 1;
}

const CWalletTx* CWallet::FindWalletTxByKernelId(const mw::Hash& kernel_id) const
{
    LOCK(cs_wallet);
    const auto range = mapKernelsMWEB.equal_range(kernel_id);
    for (auto kernel_iter = range.first; kernel_iter != range.second; ++kernel_iter) {
        auto tx_iter = mapWallet.find(kernel_iter->second);
        if (tx_iter != mapWallet.end()) {
            return &tx_iter->second;
        }
    }

    for (const auto& [_, wtx] : mapWallet) {
        if (!wtx.IsPartialMWEB() && wtx.tx->mweb_tx.GetKernelIDs().count(kernel_id) > 0) {
            return &wtx;
        }
    }

    return nullptr;
}

const CWalletTx* CWallet::FindWalletTx(const AnyOutputID& output_id) const
{
    LOCK(cs_wallet);
    if (output_id.IsMWEB()) {
        return GetMWEBOutputCreditOwner(output_id.ToMWEB());
    } else {
        auto tx_iter = mapWallet.find(output_id.ToOutPoint().hash);
        if (tx_iter != mapWallet.end()) {
            return &tx_iter->second;
        }
    }

    return nullptr;
}

const CWalletTx* CWallet::FindPrevTx(const AnyInput& input) const
{
    LOCK(cs_wallet);
    if (input.IsMWEB()) {
        return GetMWEBOutputCreditOwner(input.ToMWEB());
    } else {
        auto tx_iter = mapWallet.find(input.GetTxIn().prevout.hash);
        if (tx_iter != mapWallet.end()) {
            return &tx_iter->second;
        }
    }

    return nullptr;
}

CWalletTx* CWallet::FindPrevTx(const AnyInput& input)
{
    LOCK(cs_wallet);
    if (input.IsMWEB()) {
        const CWalletTx* owner = GetMWEBOutputCreditOwner(input.ToMWEB());
        return owner == nullptr ? nullptr : &mapWallet.at(owner->GetHash());
    } else {
        auto tx_iter = mapWallet.find(input.GetTxIn().prevout.hash);
        if (tx_iter != mapWallet.end()) {
            return &tx_iter->second;
        }
    }

    return nullptr;
}
} // namespace wallet
