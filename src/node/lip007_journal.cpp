// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/lip007_journal.h>

#include <dbwrapper.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <streams.h>
#include <util/strencodings.h>

#include <algorithm>
#include <stdexcept>

namespace lip007 {
namespace {

constexpr uint8_t ACTIVATION{'A'}, EVENT{'E'}, CHECKPOINT{'C'}, FORMAT{1};

// Local encodings are separate from both v3 wire formats. Include the key
// and instance in each checksum, including for an otherwise empty block.
struct Record {
    uint256 checksum;
    Bytes data;

    template <typename Stream>
    void Serialize(Stream& out) const { out << checksum << data; }

    void Unserialize(CDataStream& in)
    {
        in >> checksum;
        // A complete local account history can exceed the wire vector limit.
        // The DB wrapper has already materialized the value. Accept exactly
        // its remaining length, never allocate from an unchecked prefix.
        const auto size = ReadCompactSize(in, /*range_check=*/false);
        if (size != in.size()) throw std::runtime_error("Invalid LIP007 journal length");
        data.resize(in.size());
        in.read(MakeWritableByteSpan(data));
    }
};

Record Seal(uint8_t kind, const uint256& registration, Bytes bytes)
{
    return {(HashWriter{} << kind << registration << bytes).GetHash(), std::move(bytes)};
}

template <typename Key>
Bytes Read(const CDBWrapper& db, const Key& key, uint8_t kind, const uint256& registration)
{
    Record record;
    if (!db.Read(key, record) || record.data.empty() || record.data.front() != FORMAT ||
        record.checksum != (HashWriter{} << kind << registration << record.data).GetHash()) {
        throw std::runtime_error("Inconsistent LIP007 journal record");
    }
    return std::move(record.data);
}

struct SavedActivation {
    lip005::RegistrationState registration;
    uint32_t deployment{0};
};

SavedActivation ReadActivation(const CDBWrapper& db, const uint256& id)
{
    const auto bytes = Read(db, ACTIVATION, ACTIVATION, id);
    SpanReader in{SER_DISK, 0, bytes};
    uint8_t version;
    SavedActivation saved;
    in >> version >> saved.registration;
    if (!in.empty()) in >> saved.deployment;
    if (!in.empty()) throw std::runtime_error("Trailing LIP007 activation data");
    return saved;
}

void WriteLive(CVectorWriter& out, const LiveBundles& live)
{
    WriteCompactSize(out, live.size());
    for (const auto& [id, bundle] : live) out << id << lip005::EncodeMessage(*bundle);
}

void WriteReservation(CVectorWriter& out, const uint256& registration, const Reservation& item)
{
    out << lip005::EncodeMessage(lip005::Request{registration, item.terms})
        << item.cancelled << item.covering << item.block << item.txid;
}

// Serialize in map order for exact comparison with a fully validated replay.
// The accepted block journal provides the changes between checkpoints.
Bytes AccountImage(const Branch& branch)
{
    const auto& a = branch.accounts;
    Bytes data;
    CVectorWriter out{SER_DISK, 0, data, 0};
    out << FORMAT << a.id << a.reference_height << a.reference << a.registration << a.height
        << branch.parent << static_cast<uint8_t>(a.phase) << a.escrow;
    WriteCompactSize(out, a.accounts.size());
    for (const auto& [id, owner] : a.accounts) {
        out << id << owner.spendable << owner.sequence << owner.last_nonce;
    }
    WriteCompactSize(out, a.reservations.size());
    for (const auto& [id, item] : a.reservations) {
        out << id;
        WriteReservation(out, a.registration, item);
    }
    WriteCompactSize(out, a.closed.size());
    for (const auto& [id, item] : a.closed) {
        out << id << item.paid;
        WriteReservation(out, a.registration, item.request);
    }
    WriteCompactSize(out, a.immature.size());
    for (const auto& [id, reward] : a.immature) {
        out << id << reward.maturity << reward.miner << reward.amount;
    }
    WriteCompactSize(out, a.pending.size());
    for (const auto& [height, credits] : a.pending) {
        out << height;
        WriteCompactSize(out, credits.size());
        for (const auto& credit : credits) out << credit.outpoint << credit.recipient << credit.amount;
    }
    out << a.deposits << a.deadlines << a.authorized;
    WriteLive(out, a.live);
    return data;
}

Bytes EncodeEvent(const PegBlock& block, const PegBlock* previous)
{
    Bytes data;
    CVectorWriter out{SER_DISK, 0, data, 0};
    out << FORMAT << block.height << block.hash << block.previous << static_cast<uint8_t>(block.phase)
        << block.escrow << block.authorized;
    WriteCompactSize(out, block.operations.size());
    for (const auto& operation : block.operations) {
        const auto* deposit = std::get_if<DepositCredit>(&operation);
        out << bool(deposit);
        if (deposit) {
            out << deposit->outpoint << deposit->recipient << deposit->amount;
        } else {
            out << std::get<Settlement>(operation).bundle;
        }
    }
    // IDs commit to immutable proposals. Avoid copying their payloads on
    // every score change for the duration of a voting window.
    const bool unchanged = previous && std::equal(block.live.begin(), block.live.end(),
        previous->live.begin(), previous->live.end(), [](const auto& a, const auto& b) { return a.first == b.first; });
    out << unchanged;
    if (!unchanged) WriteLive(out, block.live);
    return data;
}
} // namespace

std::optional<uint32_t> PegJournal::DeploymentHeight(const CBlockIndex& tip, const Consensus::Params& params, VersionBitsCache& cache)
{
    // The final LOCKED_IN block already signals enforcement for its child.
    // Only the rules applied to the tip itself can establish peg history.
    if (!LIP005ActiveAfter(tip.pprev, params, cache)) return std::nullopt;
    if (params.lip005_height) return *params.lip005_height;
    return cache.StateSinceHeight(tip.pprev, params, Consensus::DEPLOYMENT_LIP005);
}

fs::path PegJournal::Directory(const fs::path& base, const uint256& network, const uint256& registration, const uint256& schedule)
{
    auto path = base / "sidechains" / fs::PathFromString(HexStr(network));
    if (!schedule.IsNull()) path /= fs::PathFromString(HexStr(schedule));
    return path / fs::PathFromString(HexStr(registration));
}

void PegJournal::Append(uint32_t deployment, const lip005::RegistrationState* activation, const PegBlock* previous,
                        const std::map<uint32_t, PegBlock>& blocks)
{
    if (!activation && blocks.empty()) return;
    CDBBatch batch{m_db};
    std::optional<lip005::RegistrationState> retained;
    if (activation) {
        Bytes data;
        CVectorWriter{SER_DISK, 0, data, 0, FORMAT, *activation, deployment};
        batch.Write(ACTIVATION, Seal(ACTIVATION, m_registration, std::move(data)));
    } else if (!previous) {
        // The service may already have committed the activation at its tip,
        // or just rewound to it. No intervening peg event exists in that case.
        retained = ReadActivation(m_db, m_registration).registration;
        activation = &*retained;
    }
    const auto flush = [&] {
        if (!m_db.WriteBatch(batch, true)) throw std::runtime_error("Cannot persist LIP007 history");
        batch.Clear();
    };
    for (const auto& [height, block] : blocks) {
        if (height != block.height || block.registration != m_registration ||
            (previous && (block.previous != previous->hash || height != previous->height + 1)) ||
            (!previous && (!activation || block.previous != activation->activation ||
                           height != activation->activation_height + 1))) {
            throw std::runtime_error("Discontinuous LIP007 history");
        }
        batch.Write(std::make_pair(EVENT, block.hash), Seal(EVENT, m_registration, EncodeEvent(block, previous)));
        previous = &block;
        if (batch.SizeEstimate() >= 4 * 1024 * 1024) flush();
    }
    if (batch.SizeEstimate()) flush();
}

std::optional<lip005::RegistrationState> PegJournal::Activation(const LitecoinSnapshot& tip, uint32_t deployment,
                                                               const std::optional<uint256>& confirmed)
{
    if (!m_db.Exists(ACTIVATION)) return {};
    auto [registration, stored] = ReadActivation(m_db, m_registration);
    if (registration.origin.height < deployment || !tip.active(registration.activation_height, registration.activation)) return {};
    // Reindexing the same Litecoin blocks with a different deployment can
    // change which proposal occupied the slot. Block hashes alone cannot
    // distinguish those histories. A proposal at height one has only one
    // possible deployment, even in journals predating this field.
    if (stored == 0) {
        if (registration.origin.height != 1 && confirmed != registration.activation) return {};
        Append(deployment, &registration, nullptr, {});
    } else if (stored != deployment) {
        return {};
    }
    return registration;
}

std::optional<PegBlock> PegJournal::Load(uint32_t height, const uint256& hash, const uint256& parent,
                                         const PegBlock* previous) const
{
    const auto key = std::make_pair(EVENT, hash);
    if (!m_db.Exists(key)) return {};
    const auto data = Read(m_db, key, EVENT, m_registration);
    SpanReader in{SER_DISK, 0, data};
    PegBlock block;
    block.registration = m_registration;
    uint8_t version, phase;
    in >> version >> block.height >> block.hash >> block.previous >> phase >> block.escrow >> block.authorized;
    if (block.height != height || block.hash != hash || block.previous != parent ||
        (previous && (previous->hash != parent || previous->registration != m_registration || previous->height + 1 != height)) ||
        phase > static_cast<uint8_t>(Phase::RETIRED) || !MoneyRange(block.escrow)) {
        throw std::runtime_error("Mismatched LIP007 event");
    }
    block.phase = static_cast<Phase>(phase);
    const auto count = ReadCompactSize(in);
    if (count > 65) throw std::runtime_error("Invalid LIP007 event count");
    for (uint64_t i = 0; i < count; ++i) {
        bool deposit;
        in >> deposit;
        if (deposit) {
            DepositCredit credit;
            in >> credit.outpoint >> credit.recipient >> credit.amount;
            block.operations.emplace_back(credit);
        } else {
            Settlement payment;
            in >> payment.bundle;
            block.operations.emplace_back(payment);
        }
    }
    bool unchanged;
    in >> unchanged;
    if (unchanged) {
        if (!previous) throw std::runtime_error("Missing LIP007 event parent");
        block.live = previous->live;
    } else {
        const auto size = ReadCompactSize(in);
        if (size > lip005::MAX_PENDING) throw std::runtime_error("Invalid LIP007 bundle count");
        for (uint64_t i = 0; i < size; ++i) {
            uint256 id;
            Bytes raw;
            in >> id >> raw;
            auto message = lip005::DecodeMessage(raw);
            auto* bundle = message ? std::get_if<lip005::Bundle>(&*message) : nullptr;
            if (!bundle || bundle->registration != m_registration ||
                !block.live.emplace(id, std::make_shared<const lip005::Bundle>(std::move(*bundle))).second) {
                throw std::runtime_error("Invalid LIP007 proposal record");
            }
        }
    }
    if (!in.empty() || (block.authorized && !block.live.count(*block.authorized))) {
        throw std::runtime_error("Invalid LIP007 event data");
    }
    return block;
}

bool PegJournal::VerifyCheckpoint(const Chain& chain, const LitecoinSnapshot& tip,
                                  const std::set<uint256>& deferred) const
{
    if (!m_db.Exists(CHECKPOINT)) return true;
    const auto data = Read(m_db, CHECKPOINT, CHECKPOINT, m_registration);
    SpanReader in{SER_DISK, 0, data};
    uint8_t version;
    uint32_t height;
    uint256 id, reference;
    in >> version >> id >> height >> reference;
    if (!tip.active(height, reference)) return true; // Displaced checkpoint, keep its block journal.
    const auto* branch = chain.Lookup(id);
    if (!branch && deferred.count(id)) return false;
    if (!branch || branch->accounts.registration != m_registration || data != AccountImage(*branch)) {
        throw std::runtime_error("LIP007 balances disagree with validated replay");
    }
    return true;
}

void PegJournal::Checkpoint(const Branch& branch)
{
    if (branch.accounts.registration != m_registration || branch.accounts.id != branch.tip.id ||
        !branch.accounts.Balanced() ||
        !m_db.Write(CHECKPOINT, Seal(CHECKPOINT, m_registration, AccountImage(branch)), true)) {
        throw std::runtime_error("Cannot persist LIP007 balances");
    }
}

} // namespace lip007
