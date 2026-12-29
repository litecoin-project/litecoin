// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/lip007_mining.h>

#include <crypto/common.h>
#include <random.h>
#include <streams.h>

#include <algorithm>
#include <limits>
#include <utility>

namespace lip007 {
namespace {

Admission Capacity(const Chain& chain, const lip005::State& active, uint32_t height)
{
    const auto& registration = chain.GetProfile().registration;
    const auto it = active.registrations.find(registration);
    if (it == active.registrations.end() || it->second.status == lip005::Status::PROPOSED ||
        it->second.authorized) return Admission::BLOCKED;

    // Admission occurs after scoring and expiry but before retirement closure.
    // Only this registration's contest can change its capacity.
    const auto& pending = it->second.pending;
    const auto permits = [&](lip005::Choice choice, std::optional<uint256> bundle) {
        lip005::State trial;
        auto& reg = trial.registrations[registration];
        reg.status = lip005::Status::ACTIVE;
        reg.pending = pending;
        reg.escrow = it->second.escrow;
        const auto script = lip005::EncodeScript(lip005::Vote{registration, choice, bundle});
        lip005::ApplyCoinbase(trial, chain.Network(), {}, height, {CTxOut{0, script}});
        return !reg.authorized && reg.pending.size() < lip005::MAX_PENDING;
    };
    const bool abstain = permits(lip005::Choice::ABSTAIN, std::nullopt);
    if (abstain != permits(lip005::Choice::OPPOSE, std::nullopt)) return Admission::CONDITIONAL;
    for (const auto& bundle : pending) {
        if (abstain != permits(lip005::Choice::SUPPORT, bundle.id)) return Admission::CONDITIONAL;
    }
    return abstain ? Admission::OPEN : Admission::BLOCKED;
}

bool Ready(const Chain& chain, const LitecoinSnapshot& snapshot)
{
    return chain.Selected() && chain.Projected() && chain.Projected()->reference == snapshot.hash &&
           chain.Projected()->reference_height == snapshot.height && snapshot.active &&
           snapshot.active(snapshot.height, snapshot.hash);
}

std::optional<uint256> RequestID(const Transaction& tx)
{
    if (const auto* request = std::get_if<lip005::Request>(&tx.action)) {
        return lip005::RequestId(request->registration, request->terms);
    }
    if (const auto* cancel = std::get_if<lip005::Cancel>(&tx.action)) return cancel->request;
    return std::nullopt;
}

AccountStatus Simulate(const Chain& chain, const LitecoinSnapshot& snapshot, const QueueEntry& entry)
{
    // Simulate independently of all other queued entries. A transfer from
    // someone else in the queue cannot fund a request until it confirms.
    const auto& parent = *chain.Selected();
    Block block;
    block.transactions = {entry.bytes};
    auto& h = block.header;
    h.registration = chain.GetProfile().registration;
    h.previous = parent.tip.id;
    h.height = parent.tip.height + 1;
    h.reference_height = snapshot.height;
    h.reference = snapshot.hash;
    h.commitment = TransactionCommitment(block.transactions);
    h.fees = entry.tx.fee;
    h.miner = entry.tx.owner; // Dummy beneficiary of the disposable credit.
    AccountState trial;
    return ConnectAccounts(parent.accounts, block, snapshot.history, trial);
}

} // namespace

std::optional<OfferPage> Offers(const Chain& chain, const lip005::State& active,
                                std::optional<uint256> after, size_t limit)
{
    const auto* branch = chain.Selected();
    const auto* projected = chain.Projected();
    if (!branch || !projected || limit == 0 || limit > lip005::MAX_REQUESTS) return std::nullopt;
    OfferPage page;
    if (projected->phase == Phase::RETIRED ||
        projected->reference_height == std::numeric_limits<uint32_t>::max()) return page;
    const uint32_t next = projected->reference_height + 1;
    page.admission = Capacity(chain, active, next);
    if (page.admission == Admission::BLOCKED) return page;

    const auto& reservations = branch->accounts.reservations;
    auto it = after ? reservations.upper_bound(*after) : reservations.begin();
    for (; it != reservations.end() && page.items.size() < limit; ++it) {
        const auto& [id, request] = *it;
        if (request.cancelled || !request.covering.empty() || request.terms.reference >= next ||
            next > request.terms.reference + lip005::ADMISSION_WINDOW) continue;
        const auto match = projected->reservations.find(id);
        if (match == projected->reservations.end() || !match->second.covering.empty() || match->second.cancelled) continue;
        page.items.push_back(id);
    }
    return page;
}

const QueueEntry* Mining::Queued(const uint256& owner) const
{
    const auto it = m_queue.find(owner);
    return it == m_queue.end() ? nullptr : &it->second;
}

const QueueEntry* Mining::FindTx(const uint256& txid) const
{
    const auto it = m_transactions.find(txid);
    return it == m_transactions.end() ? nullptr : Queued(it->second);
}

const QueueEntry* Mining::QueuedRequest(const uint256& request) const
{
    const auto it = m_requests.find(request);
    return it == m_requests.end() ? nullptr : Queued(it->second);
}

RequestInfo Mining::LookupRequest(const Balances& view, const uint256& request) const
{
    const auto live = view.reservations.find(request);
    if (live != view.reservations.end()) {
        const auto& reservation = live->second;
        if (view.authorized && reservation.covering.count(*view.authorized)) {
            return {RequestPhase::AUTHORIZED, reservation};
        }
        return {reservation.covering.empty() ? RequestPhase::UNBUNDLED : RequestPhase::PENDING, reservation};
    }
    const auto closed = view.closed.find(request);
    if (closed != view.closed.end()) {
        return {closed->second.paid ? RequestPhase::PAID : RequestPhase::RELEASED, closed->second.request};
    }
    if (const auto* entry = QueuedRequest(request)) {
        const auto& action = std::get<lip005::Request>(entry->tx.action);
        if (action.registration == view.registration) {
            return {RequestPhase::QUEUED, Reservation{action.terms, false, {}, {}, entry->tx.id}};
        }
    }
    return {};
}

void Mining::Index(const QueueEntry& entry)
{
    m_transactions.emplace(entry.tx.id, entry.tx.owner);
    if (std::holds_alternative<lip005::Request>(entry.tx.action)) {
        m_requests.emplace(*RequestID(entry.tx), entry.tx.owner);
    }
}

void Mining::DropHeightBoundRequests()
{
    if (m_requests.empty()) return;
    // A queued request owns exactly one queue entry and one inventory ID.
    // Transfers and cancellations still go through ordinary revalidation.
    for (const auto& [request, owner] : m_requests) {
        const auto it = m_queue.find(owner);
        m_transactions.erase(it->second.tx.id);
        m_queue.erase(it);
    }
    m_requests.clear();
    ++m_inventory;
}

void Mining::Refresh(const Chain& chain, const LitecoinSnapshot& snapshot)
{
    if (m_registration != chain.GetProfile().registration || m_network != chain.Network()) {
        *this = Mining{};
        m_network = chain.Network();
        m_registration = chain.GetProfile().registration;
    }
    if (!Ready(chain, snapshot)) {
        if (!m_queue.empty()) ++m_inventory;
        m_queue.clear();
        m_requests.clear();
        m_transactions.clear();
        m_generation.reset();
        return;
    }
    if (m_generation == chain.Generation()) return;
    m_transactions.clear();
    m_requests.clear();
    for (auto it = m_queue.begin(); it != m_queue.end();) {
        if (Simulate(chain, snapshot, it->second) != AccountStatus::VALID) {
            ++m_inventory;
            it = m_queue.erase(it);
            continue;
        }
        Index(it->second);
        ++it;
    }
    m_generation = chain.Generation();
}

TransactionResult Mining::SubmitTransaction(const Chain& chain, const LitecoinSnapshot& snapshot,
                                             Span<const unsigned char> bytes)
{
    Refresh(chain, snapshot);
    if (!m_generation) return {QueueStatus::UNAVAILABLE, {}, {}};
    auto tx = DecodeTransaction(bytes, *m_registration);
    if (!tx) return {QueueStatus::INVALID, {}, {}};
    QueueEntry entry{std::move(*tx), Bytes(bytes.begin(), bytes.end())};
    TransactionResult result{QueueStatus::INVALID, entry.tx.id, RequestID(entry.tx)};
    const auto status = Simulate(chain, snapshot, entry);
    if (status != AccountStatus::VALID) {
        if (status != AccountStatus::INVALID) result.status = QueueStatus::UNAVAILABLE;
        return result;
    }
    const auto owner = entry.tx.owner;
    if (const auto* known = Queued(owner)) {
        result.status = known->bytes == entry.bytes ? QueueStatus::DUPLICATE : QueueStatus::CONFLICT;
        return result;
    }
    Index(m_queue.emplace(owner, std::move(entry)).first->second);
    ++m_inventory;
    result.status = QueueStatus::QUEUED;
    return result;
}

std::optional<Job> Mining::Issue(const Chain& chain, const LitecoinSnapshot& snapshot,
                                uint8_t mode, const uint256& miner, uint64_t now)
{
    Refresh(chain, snapshot);
    const auto& profile = chain.GetProfile();
    if (!m_generation || mode > 1 || (mode == 1 && !profile.aux)) return std::nullopt;
    const auto& parent = *chain.Selected();
    const auto target = NextTarget(profile, parent.tip);
    if (!target || parent.tip.time == std::numeric_limits<uint64_t>::max()) return std::nullopt;

    Block candidate;
    auto& h = candidate.header;
    h.mode = mode;
    h.registration = profile.registration;
    h.height = parent.tip.height + 1;
    h.previous = parent.tip.id;
    h.reference_height = snapshot.height;
    h.reference = snapshot.hash;
    h.time = std::max(now, parent.tip.time + 1);
    if (h.time > now && h.time - now > MAX_FUTURE_SECONDS) return std::nullopt;
    h.target = *target;
    h.miner = miner;
    // v3 signed transactions are at most 290 bytes. Even a full queue page
    // and the largest possible auxiliary proof fit the block budget.
    for (const auto& [owner, entry] : m_queue) {
        if (candidate.transactions.size() == MAX_TRANSACTIONS) break;
        // Cap the aggregate fee at a plausible level for the block size, not
        // merely against MAX_MONEY overflow (vulnerability 01).
        if (entry.tx.fee > MAX_BLOCK_FEES - h.fees) return std::nullopt;
        h.fees += entry.tx.fee;
        candidate.transactions.push_back(entry.bytes);
    }
    h.commitment = TransactionCommitment(candidate.transactions);
    AccountState trial;
    if (ConnectAccounts(parent.accounts, candidate, snapshot.history, trial) != AccountStatus::VALID) return std::nullopt;

    Job job{GetRandHash(), h, {}};
    CVectorWriter out{SER_NETWORK, 0, job.body, 0};
    out << static_cast<uint32_t>(candidate.transactions.size());
    for (const auto& bytes : candidate.transactions) {
        out << static_cast<uint32_t>(bytes.size());
        out.write(MakeByteSpan(bytes));
    }

    // Bounded local retention includes recently completed jobs for retries.
    constexpr size_t MAX_JOBS{64};
    constexpr size_t MAX_JOB_BYTES{4 * MAX_BLOCK_BYTES};
    while (m_jobs.size() >= MAX_JOBS || m_job_bytes + job.body.size() > MAX_JOB_BYTES) {
        m_job_bytes -= m_jobs.front().job.body.size();
        m_jobs.pop_front();
    }
    m_jobs.push_back({job, *m_generation});
    m_job_bytes += job.body.size();
    return job;
}

WorkResult Mining::SubmitWork(Chain& chain, const LitecoinSnapshot& snapshot, const uint256& job,
                              Span<const unsigned char> solution, uint64_t now)
{
    Refresh(chain, snapshot);
    const auto it = std::find_if(m_jobs.begin(), m_jobs.end(), [&](const StoredJob& stored) {
        return stored.job.id == job;
    });
    if (it == m_jobs.end()) return {SubmitStatus::STALE, {}};
    Header header = it->job.header;
    if (header.mode == 0) {
        if (solution.size() != 8) return {SubmitStatus::INVALID, {}};
        header.nonce = ReadLE64(solution.data());
        solution = {};
    }
    const auto id = header.GetID();
    if ((it->generation != chain.Generation() || !m_generation) && !chain.Lookup(id)) {
        return {SubmitStatus::STALE, id};
    }
    if (solution.size() > MAX_BLOCK_BYTES - HEADER_SIZE - it->job.body.size()) {
        return {SubmitStatus::INVALID, id};
    }

    Bytes raw;
    CVectorWriter out{SER_NETWORK, 0, raw, 0, header};
    out.write(MakeByteSpan(it->job.body));
    out.write(MakeByteSpan(solution));
    // Known children still require a valid proof on every submission.
    const auto status = chain.Submit(raw, snapshot, now);
    Refresh(chain, snapshot);
    return {status, id};
}

} // namespace lip007
