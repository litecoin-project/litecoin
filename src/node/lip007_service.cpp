// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/lip007_service.h>

#include <chainparams.h>
#include <dbwrapper.h>
#include <lip005_view.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <node/lip007_journal.h>
#include <txdb.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <validation.h>

namespace lip007 {

std::optional<ProfileSpec> ConfiguredProfile(const CChainParams& params)
{
    const auto& consensus = params.GetConsensus();
    if (!consensus.LIP005TrackingHeight()) return std::nullopt;
    if (const auto& configured = params.LIP007Params()) {
        return ProfileSpec::Production(consensus.hashGenesisBlock, *configured);
    }
    if (params.NetworkIDString() == CBaseChainParams::REGTEST) {
        return ProfileSpec::Regtest(consensus.hashGenesisBlock);
    }
    return std::nullopt;
}

/** The journal is an ordered log of verified blocks, including losing forks.
 * Verify committed checkpoints by replaying original bytes and retained peg events.
 * Neither a stored balance nor a stored branch selection is authoritative. */
class Service::Store
{
    const fs::path m_dir;
    std::unique_ptr<CDBWrapper> m_db;
    uint64_t m_count{0};
    // Disk positions remain available across arbitrarily long displacements.
    // The bounded peer retry queue is for unverified submissions only.
    std::vector<uint64_t> m_waiting;
    uint64_t m_retry_time{0};
    bool m_checkpoint_pending{false};
    std::optional<std::pair<uint256, uint256>> m_checkpoint;
public:
    Store(const fs::path& directory, const ProfileSpec& profile, const uint256& registration)
        : m_dir{directory}
    {
        const bool fresh = TryCreateDirectories(m_dir);
        if (!LockDirectory(m_dir, ".lock")) throw std::runtime_error("LIP007 instance is already locked");
        try {
            if (!fresh && !fs::exists(m_dir / "chain" / "CURRENT")) throw std::runtime_error("Missing LIP007 metadata");
            m_db = std::make_unique<CDBWrapper>(m_dir / "chain", 4 << 20);
            const std::vector<uint256> expected{profile.network, registration, profile.genesis, profile.rules};
            if (fresh) {
                CDBBatch batch{*m_db};
                batch.Write(uint8_t{'I'}, expected);
                batch.Write(uint8_t{'N'}, m_count);
                if (!m_db->WriteBatch(batch, true)) throw std::runtime_error("Cannot initialize LIP007 journal");
            } else {
                std::vector<uint256> identity;
                if (!m_db->Read(uint8_t{'I'}, identity) || identity != expected || !m_db->Read(uint8_t{'N'}, m_count) ||
                    m_db->Exists(std::make_pair(uint8_t{'B'}, m_count))) {
                    throw std::runtime_error("Incompatible LIP007 identity or journal");
                }
            }
        } catch (...) {
            m_db.reset();
            UnlockDirectory(m_dir, ".lock");
            throw;
        }
    }

    ~Store()
    {
        m_db.reset();
        UnlockDirectory(m_dir, ".lock");
    }

    PegJournal Journal(const uint256& registration) { return PegJournal{*m_db, registration}; }

    bool NeedsRetry(uint64_t now) const { return !m_waiting.empty() && now != m_retry_time; }

    void Replay(Chain& chain, const LitecoinSnapshot& snapshot, uint64_t now, bool full)
    {
        m_retry_time = now;
        std::vector<uint64_t> waiting;
        std::set<uint256> deferred;
        const auto read = [&](uint64_t i) {
            uint256 id;
            Bytes data;
            if (!m_db->Read(std::make_pair(uint8_t{'B'}, i), id) || !m_db->Read(std::make_pair(uint8_t{'D'}, id), data)) {
                throw std::runtime_error("Missing LIP007 block");
            }
            const auto block = DecodeBlock(data);
            if (!block || block->header.GetID() != id) throw std::runtime_error("Damaged LIP007 block");
            if (const auto* known = chain.Lookup(id); known && known->bytes == data) return;
            const auto status = chain.ReplayBlock(data, snapshot, now);
            if (status == SubmitStatus::DEFERRED) {
                waiting.push_back(i);
                if (full || m_checkpoint_pending) deferred.insert(id);
            }
            if (status == SubmitStatus::INVALID || status == SubmitStatus::UNAVAILABLE) {
                throw std::runtime_error("Cannot validate LIP007 journal");
            }
        };
        if (full) {
            for (uint64_t i = 0; i < m_count; ++i) read(i);
        } else {
            for (const auto i : m_waiting) read(i);
        }
        if (full || m_checkpoint_pending) {
            m_checkpoint_pending = !Journal(chain.GetProfile().registration).VerifyCheckpoint(chain, snapshot, deferred);
        }
        m_waiting = std::move(waiting);
    }

    void Save(const Chain& chain, size_t& persisted)
    {
        const auto& accepted = chain.Accepted();
        for (; persisted < accepted.size(); ++persisted) {
            const auto& id = accepted[persisted];
            const auto key = std::make_pair(uint8_t{'D'}, id);
            if (m_db->Exists(key)) {
                Bytes data;
                if (!m_db->Read(key, data) || data != chain.Lookup(id)->bytes) {
                    throw std::runtime_error("Inconsistent LIP007 block journal");
                }
                continue;
            }
            CDBBatch batch{*m_db};
            batch.Write(std::make_pair(uint8_t{'B'}, m_count), id);
            batch.Write(std::make_pair(uint8_t{'D'}, id), chain.Lookup(id)->bytes);
            batch.Write(uint8_t{'N'}, m_count + 1);
            if (!m_db->WriteBatch(batch, true)) throw std::runtime_error("Cannot persist LIP007 block");
            ++m_count;
        }
        // Preserve an image which still needs its original block revalidated.
        if (m_checkpoint_pending) return;
        if (const auto* branch = chain.Selected()) {
            const auto position = std::make_pair(branch->tip.id, branch->tip.reference);
            if (m_checkpoint != position) {
                // Journal the source blocks first. An interrupted checkpoint can
                // always be checked and advanced by replaying the durable log.
                Journal(chain.GetProfile().registration).Checkpoint(*branch);
                m_checkpoint = position;
            }
        }
    }
};

Service::Service(const fs::path& base, const ProfileSpec& spec, const uint256& id)
    : m_base{base}, profile{spec}, registration{id}
{
}

Service::~Service() = default;

void Service::Suspend()
{
    m_syncing = true;
    m_mining = Mining{};
    if (m_chain) m_chain->Refresh({});
}

bool Service::ReadHistory(ChainstateManager& manager, const LitecoinSnapshot& snapshot)
{
    AssertLockHeld(cs_main);
    const auto& network = profile.network;
    auto& coins = manager.ActiveChainstate().CoinsTip();
    auto tip = coins.GetLIP005Snapshot();
    if (!tip || tip->block != snapshot.hash || tip->network != network) return false;

    // Keep only the still-active portion. An undo at each child is bound to
    // both hashes, so no state is borrowed from a different Litecoin fork.
    while (!m_history.empty() && !snapshot.active(m_history.rbegin()->first, m_history.rbegin()->second.hash)) {
        m_history.erase(std::prev(m_history.end()));
        m_replay = true;
    }
    if (m_chain) {
        const auto& genesis = m_chain->Lookup(m_chain->Genesis())->tip;
        if (manager.ActiveChainstate().m_lip007_activation_height != static_cast<int>(genesis.reference_height) ||
            !snapshot.active(genesis.reference_height, genesis.reference)) {
            ++m_activation_revision;
            m_initial_sync = m_wait_for_peer;
            m_chain.reset();
            m_store.reset();
            m_history.clear();
            m_mining = Mining{};
            m_persisted = 0;
            m_replay = true;
        }
    }
    // Snapshot activation is only a tracking bound for versionbits. A late
    // lock-in can leave that height on a branch that never enforced the peg.
    const auto deployment = PegJournal::DeploymentHeight(*manager.ActiveTip(), manager.GetConsensus(), manager.m_versionbitscache);
    if (!deployment) return false;
    const auto it = tip->state.registrations.find(registration);
    if (it != tip->state.registrations.end() && it->second.status == lip005::Status::PROPOSED) return false;

    const auto read_undo = [&](const CBlockIndex* index, lip005::UndoRecord& record) {
        return coins.GetLIP005Undo(index->GetBlockHash(), record) && record.height == index->nHeight &&
               record.parent == index->pprev->GetBlockHash() && record.checksum == record.Checksum(index->GetBlockHash());
    };
    std::optional<lip005::RegistrationState> cached;
    if (!m_store || !HasKnownActivation(snapshot)) {
        // Resolve the registration from validated Litecoin state before even
        // creating the instance directory. A closed slot may have been reused:
        // recover the original profile from the undo of its removal.
        const auto directory = PegJournal::Directory(m_base, network, registration, tip->schedule);
        const auto* reg = it == tip->state.registrations.end() ? nullptr : &it->second;
        lip005::UndoRecord record;
        const uint64_t earliest = *deployment + lip005::LIFECYCLE_WINDOW;
        for (const auto* index = manager.ActiveTip(); !reg && static_cast<uint64_t>(index->nHeight) > earliest; index = index->pprev) {
            if (!read_undo(index, record)) {
                // While this registration was disabled, pruning could pass its
                // closure. Only an existing journal can supply the activation.
                // Check its ancestry and profile below, then replay the same
                // contiguous events and checkpoints as on a normal restart.
                // Reimporting a Litecoin block restores its data without
                // rebuilding the peg undo erased at the prune cursor.
                if (!manager.ActiveChainstate().CoinsDB().IsLIP005UndoPruned(*manager.ActiveTip(), *index)) return false;
                if (!m_store) {
                    if (!fs::exists(directory / "chain" / "CURRENT")) return false;
                    m_store = std::make_unique<Store>(directory, profile, registration);
                }
                cached = m_store->Journal(registration).Activation(snapshot, *deployment);
                if (!cached) return false;
                reg = &*cached;
                break;
            }
            const auto removed = record.undo.removed.find(registration);
            if (removed != record.undo.removed.end()) reg = &removed->second;
        }
        if (!reg || (reg->status != lip005::Status::ACTIVE && reg->status != lip005::Status::RETIRING) ||
            reg->origin.height < *deployment ||
            reg->activation_height != reg->origin.height + lip005::LIFECYCLE_WINDOW ||
            !snapshot.active(reg->origin.height, reg->origin.block) ||
            !snapshot.active(reg->activation_height, reg->activation)) return false;
        const auto& proposal = reg->proposal;
        if (registration != lip005::RegistrationId(network, proposal.slot, reg->origin.block, reg->origin.index)) return false;
        m_activation = Activation{reg->activation_height, reg->activation};
        if (!profile.Matches(proposal)) {
            m_unsupported_profile = true;
            return false;
        }
        if (!m_store) m_store = std::make_unique<Store>(directory, profile, registration);
    }
    auto journal = m_store->Journal(registration);
    if (!m_chain) {
        if (!cached) cached = journal.Activation(snapshot, *deployment, m_activation->hash);
        if (cached) {
            if (!snapshot.active(cached->origin.height, cached->origin.block)) return false;
            lip005::State activation;
            activation.registrations.emplace(registration, *cached);
            m_chain = Chain::Create(profile, registration, activation);
            if (!m_chain) return false;
        }
    }
    uint32_t floor{0};
    if (m_chain) {
        floor = m_history.empty() ? m_chain->Lookup(m_chain->Genesis())->tip.reference_height : m_history.rbegin()->first;
        // Recover a contiguous active prefix. Historical records are addressed
        // by block hash, never just by height. A missing suffix is derived
        // from fully validated Litecoin blocks and undo below.
        while (floor < snapshot.height) {
            const auto* child = manager.ActiveChain()[floor + 1];
            const auto* previous = m_history.empty() ? nullptr : &m_history.rbegin()->second;
            auto saved = journal.Load(floor + 1, child->GetBlockHash(), child->pprev->GetBlockHash(), previous);
            if (!saved) break;
            m_history.emplace(++floor, std::move(*saved));
        }
        if (floor == snapshot.height) return true;
    }

    std::optional<lip005::RegistrationState> activation;
    auto state = tip->state;
    std::map<uint32_t, PegBlock> added;
    const CBlockIndex* index = manager.ActiveTip();
    for (uint32_t h = snapshot.height; h > floor; --h, index = index->pprev) {
        const auto reg = state.registrations.find(registration);
        if (!m_chain && reg != state.registrations.end() && reg->second.activation_height == h) {
            if (reg->second.activation != index->GetBlockHash()) return false;
            m_chain = Chain::Create(profile, registration, state);
            activation = reg->second;
            break;
        }
        if (h < *deployment + lip005::LIFECYCLE_WINDOW) break;
        lip005::UndoRecord record;
        if (!read_undo(index, record)) return false;
        auto parent = state;
        if (!lip005::ApplyUndo(parent, record.undo)) return false;
        CBlock block;
        if (!node::ReadBlockFromDisk(block, index, manager.GetConsensus())) return false;
        auto events = ExtractPegBlock(registration, h, block, parent, state);
        if (!events) return false;
        added.emplace(h, std::move(*events));
        state = std::move(parent);
    }
    if (!m_chain) return false;
    try {
        journal.Append(*deployment, activation ? &*activation : nullptr,
                       m_history.empty() ? nullptr : &m_history.rbegin()->second, added);
    } catch (...) {
        m_storage_failed = true;
        throw;
    }
    m_history.merge(added);
    return true;
}

LitecoinSnapshot Service::Refresh(ChainstateManager& manager, uint64_t now, bool initializing)
{
    AssertLockHeld(cs_main);
    // A reorg can return an incompatible registration to the proposal stage.
    m_unsupported_profile = false;
    const CBlockIndex* tip = manager.ActiveTip();
    if (!tip || !manager.ActiveChainstate().LIP005Ready()) {
        Suspend();
        return {};
    }
    LitecoinSnapshot snapshot{
        static_cast<uint32_t>(tip->nHeight), tip->GetBlockHash(),
        [tip](uint32_t height, const uint256& hash) {
            return height <= static_cast<uint32_t>(tip->nHeight) && tip->GetAncestor(height)->GetBlockHash() == hash;
        },
        [this](const uint256& id, uint32_t height) -> std::optional<PegBlock> {
            auto it = m_history.find(height);
            if (id != registration || it == m_history.end()) return {};
            return it->second;
        }};
    const auto generation = manager.ActiveChainstate().m_lip005_generation;
    const bool changed = generation != m_generation;
    if (m_storage_failed) return snapshot;
    if (!changed && !m_syncing && !m_replay && m_chain && !m_chain->DeferredCount() &&
        !m_store->NeedsRetry(now) && m_persisted == m_chain->Accepted().size()) return snapshot;
    try {
        if (!ReadHistory(manager, snapshot)) {
            Suspend();
            return snapshot;
        }
        manager.ActiveChainstate().m_lip007_activation_height = m_chain->Lookup(m_chain->Genesis())->tip.reference_height;
        // A disconnect followed by reconsideration may leave the same hashes.
        // The first missed transition changed the height, so a signed request
        // became obsolete even if its reference matches the restored tip.
        if (changed && generation != m_generation + 1) {
            m_mining.DropHeightBoundRequests();
            m_chain->Refresh({}); // Invalidate outstanding work as well.
        }
        m_generation = generation;
        if (m_replay || changed || m_store->NeedsRetry(now)) {
            m_store->Replay(*m_chain, snapshot, now, m_replay);
            m_replay = false;
        }
        m_chain->RetryDeferred(snapshot, now);
        Commit(snapshot);
    } catch (const std::exception& e) {
        // Keep startup refusal for a locked or incompatible verified instance.
        if (initializing && !m_store) throw;
        m_replay = true;
        LogPrintf("LIP007 recovery failed: %s\n", e.what());
        Suspend();
    }
    return snapshot;
}

void Service::Commit(const LitecoinSnapshot& snapshot)
{
    AssertLockHeld(cs_main);
    try {
        m_store->Save(*m_chain, m_persisted);
        m_mining.Refresh(*m_chain, snapshot);
        m_syncing = false;
    } catch (...) {
        // A failed synchronous write has an uncertain durable result. Only a
        // new process replaying the journal can establish the committed tip.
        m_storage_failed = true;
        Suspend();
        throw;
    }
}

} // namespace lip007
