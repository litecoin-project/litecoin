// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_LIP007_SERVICE_H
#define BITCOIN_NODE_LIP007_SERVICE_H

#include <fs.h>
#include <node/lip007_mining.h>
#include <sync.h>

class CChainParams;
class ChainstateManager;
extern RecursiveMutex cs_main;

namespace lip007 {

/** Select the network's compiled profile independently of running a sidechain. */
std::optional<ProfileSpec> ConfiguredProfile(const CChainParams& params);

/** One configured registration. All state, including the callbacks
 * returned by Refresh(), is accessed only while holding cs_main. */
class Service
{
    class Store;
    struct Activation {
        uint32_t height;
        uint256 hash;
    };
    // Litecoin can prove activation even when pruning prevents sidechain replay.
    std::optional<Activation> m_activation;
    const fs::path m_base;
    std::unique_ptr<Store> m_store;
    std::map<uint32_t, PegBlock> m_history;
    uint64_t m_generation{0};
    uint64_t m_activation_revision{0};
    size_t m_persisted{0};
    bool m_replay{true};
    bool m_storage_failed{false};
    bool m_syncing{true};
    bool m_unsupported_profile{false};
    bool m_wait_for_peer{false};
    bool m_initial_sync{false};
    std::optional<Chain> m_chain;
    Mining m_mining;

    bool ReadHistory(ChainstateManager& manager, const LitecoinSnapshot& snapshot) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void Suspend();
public:
    const ProfileSpec profile;
    const uint256 registration;

    Service(const fs::path& base, const ProfileSpec& profile, const uint256& registration);
    ~Service();
    LitecoinSnapshot Refresh(ChainstateManager& manager, uint64_t now, bool initializing = false)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void Commit(const LitecoinSnapshot& snapshot) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    Chain* GetChain() { return !m_syncing && m_chain ? &*m_chain : nullptr; }
    Mining& Miner() { return m_mining; }
    // A worker must discard its old sessions even if an RPC already restored the instance.
    uint64_t ActivationRevision() const EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return m_activation_revision; }
    void RequireInitialTip() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        m_wait_for_peer = true;
        SetInitialSync(true);
    }
    // Validation and peer downloads must continue during the initial catch-up.
    void SetInitialSync(bool value) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        if (value && !m_initial_sync) m_mining = Mining{};
        m_initial_sync = value;
    }
    bool HasKnownActivation(const LitecoinSnapshot& snapshot) const
    {
        return m_activation && snapshot.active && snapshot.active(m_activation->height, m_activation->hash);
    }
    bool UnsupportedProfile() const { return m_unsupported_profile; }
    bool Syncing() const { return !m_unsupported_profile && (m_syncing || m_initial_sync); }
};

} // namespace lip007

#endif // BITCOIN_NODE_LIP007_SERVICE_H
