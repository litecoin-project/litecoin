// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip005_state.h>

#include <algorithm>
#include <ios>
#include <utility>

namespace lip005 {

void BundleState::LoadPayload(const CScript& script)
{
    auto message = DecodeScript(script);
    if (!message || !std::holds_alternative<Bundle>(*message)) {
        throw std::ios_base::failure("Invalid LIP005 bundle payload");
    }
    payload = std::make_shared<const Bundle>(std::get<Bundle>(std::move(*message)));
    if (id != BundleId(payload->registration, origin.block, origin.index) || score > APPROVAL_SCORE ||
        (score == APPROVAL_SCORE) != (approved_height != 0)) {
        throw std::ios_base::failure("Invalid LIP005 bundle metadata");
    }
}

void RegistrationState::LoadProposal(const CScript& script, uint8_t status_code)
{
    auto message = DecodeScript(script);
    if (!message || !std::holds_alternative<Register>(*message) || status_code > static_cast<uint8_t>(Status::RETIRING)) {
        throw std::ios_base::failure("Invalid LIP005 registration");
    }
    proposal = std::get<Register>(std::move(*message));
    status = static_cast<Status>(status_code);
    if ((!MoneyRange(escrow) || (escrow == 0) != outpoint.IsNull()) ||
        (status == Status::PROPOSED && (!vote || escrow || activation_height)) ||
        (status == Status::RETIRING && vote) || pending.size() > MAX_PENDING ||
        (authorized && (!pending.empty() || !authorized->approved_height))) {
        throw std::ios_base::failure("Inconsistent LIP005 registration state");
    }
}

void State::CheckRegistrations() const
{
    std::set<uint8_t> slots;
    std::set<uint256> genesis;
    for (const auto& [id, reg] : registrations) {
        if (!slots.insert(reg.proposal.slot).second || !genesis.insert(reg.proposal.genesis).second) {
            throw std::ios_base::failure("Duplicate LIP005 slot or genesis");
        }
        if (reg.vote) {
            const auto action = reg.status == Status::PROPOSED ? Action::ACTIVATE : Action::RETIRE;
            const auto& origin = reg.vote->origin;
            if (reg.vote->id != LifecycleId(action, id, origin.block, origin.index) || reg.vote->approvals > LIFECYCLE_WINDOW) {
                throw std::ios_base::failure("Invalid LIP005 lifecycle vote");
            }
        }
        for (const auto& bundle : reg.pending) {
            if (bundle.payload->registration != id || bundle.approved_height) {
                throw std::ios_base::failure("Invalid LIP005 pending bundle");
            }
        }
        if (reg.authorized && reg.authorized->payload->registration != id) {
            throw std::ios_base::failure("Invalid LIP005 authorization");
        }
    }
}

namespace {

const BundleState* FindBundle(const RegistrationState& reg, const uint256& id)
{
    if (reg.authorized && reg.authorized->id == id) return &*reg.authorized;
    for (const auto& bundle : reg.pending) {
        if (bundle.id == id) return &bundle;
    }
    return nullptr;
}

bool SameContest(const RegistrationState& a, const RegistrationState& b)
{
    if (a.authorized || b.authorized) return a.authorized && b.authorized && a.authorized->id == b.authorized->id;
    return std::equal(a.pending.begin(), a.pending.end(), b.pending.begin(), b.pending.end(),
                      [](const BundleState& x, const BundleState& y) { return x.id == y.id; });
}

bool RestoreContest(RegistrationState& reg, const ContestUndo& undo)
{
    if (undo.pending.size() > MAX_PENDING || (undo.authorized && !undo.pending.empty())) return false;
    std::vector<BundleState> previous;
    for (const auto& [id, score] : undo.pending) {
        const BundleState* old = FindBundle(reg, id);
        if (!old) {
            for (const auto& removed : undo.removed) {
                if (removed.id == id) old = &removed;
            }
        }
        if (!old || score >= APPROVAL_SCORE) return false;
        previous.push_back(*old);
        previous.back().score = score;
        previous.back().approved_height = 0;
    }
    reg.pending = std::move(previous);
    reg.authorized = undo.authorized;
    return true;
}

bool RestoreRegistration(RegistrationState& reg, const RegistrationUndo& delta)
{
    if (delta.lifecycle) {
        const auto& [code, vote] = *delta.lifecycle;
        if (code > static_cast<uint8_t>(Status::RETIRING)) return false;
        reg.status = static_cast<Status>(code);
        reg.vote = vote;
        // Only the transition from proposed to active sets an activation reference.
        if (reg.status == Status::PROPOSED) {
            reg.activation.SetNull();
            reg.activation_height = 0;
        }
    }
    if (delta.treasury) {
        reg.escrow = delta.treasury->first;
        reg.outpoint = delta.treasury->second;
        if (!MoneyRange(reg.escrow) || (reg.escrow == 0) != reg.outpoint.IsNull()) return false;
    }
    if (delta.contest && (!delta.scores.empty() || !RestoreContest(reg, *delta.contest))) return false;
    for (const auto& change : delta.scores) {
        const auto it = std::find_if(reg.pending.begin(), reg.pending.end(),
                                     [&](const BundleState& b) { return b.id == change.first; });
        if (it == reg.pending.end() || change.second >= APPROVAL_SCORE) return false;
        it->score = change.second;
    }
    for (const auto& [deadline, ids] : delta.closed) {
        if (ids.empty()) {
            if (!reg.closed.erase(deadline)) return false;
        } else {
            reg.closed[deadline] = ids;
        }
    }
    return true;
}

} // namespace

Undo MakeUndo(const State& before, const State& after)
{
    Undo undo;
    for (const auto& item : after.registrations) {
        if (!before.registrations.count(item.first)) undo.created.insert(item.first);
    }
    for (const auto& [id, old] : before.registrations) {
        const auto it = after.registrations.find(id);
        if (it == after.registrations.end()) {
            undo.removed.emplace(id, old);
            continue;
        }
        const auto& reg = it->second;
        RegistrationUndo delta;
        if (old.status != reg.status || old.vote.has_value() != reg.vote.has_value() ||
            (old.vote && (old.vote->id != reg.vote->id || old.vote->approvals != reg.vote->approvals))) {
            delta.lifecycle.emplace(static_cast<uint8_t>(old.status), old.vote);
        }
        if (old.escrow != reg.escrow || old.outpoint != reg.outpoint) {
            delta.treasury.emplace(old.escrow, old.outpoint);
        }
        if (SameContest(old, reg)) {
            for (size_t i = 0; i < old.pending.size(); ++i) {
                const auto& bundle = old.pending[i];
                if (bundle.score != reg.pending[i].score) delta.scores.emplace(bundle.id, bundle.score);
            }
        } else {
            auto& contest = delta.contest.emplace();
            contest.authorized = old.authorized;
            for (const auto& bundle : old.pending) {
                contest.pending.emplace_back(bundle.id, bundle.score);
                if (!FindBundle(reg, bundle.id)) contest.removed.push_back(bundle);
            }
        }
        for (const auto& [deadline, ids] : old.closed) {
            const auto group = reg.closed.find(deadline);
            if (group == reg.closed.end() || group->second != ids) delta.closed.emplace(deadline, ids);
        }
        for (const auto& group : reg.closed) {
            if (!old.closed.count(group.first)) delta.closed.try_emplace(group.first);
        }
        if (delta.lifecycle || delta.treasury || delta.contest || !delta.scores.empty() || !delta.closed.empty()) {
            undo.changed.emplace(id, std::move(delta));
        }
    }
    return undo;
}

bool ApplyUndo(State& state, const Undo& undo)
{
    State restored = state;
    for (const auto& id : undo.created) {
        if (!restored.registrations.erase(id)) return false;
    }
    for (const auto& [id, delta] : undo.changed) {
        const auto it = restored.registrations.find(id);
        if (it == restored.registrations.end() || !RestoreRegistration(it->second, delta)) return false;
    }
    for (const auto& item : undo.removed) {
        if (!restored.registrations.insert(item).second) return false;
    }
    try {
        restored.CheckRegistrations();
    } catch (const std::ios_base::failure&) {
        return false;
    }
    state = std::move(restored);
    return true;
}

bool CanPay(const BundleState& bundle, uint32_t height)
{
    return bundle.approved_height != 0 && height > bundle.approved_height &&
           height <= bundle.approved_height + PAYOUT_WINDOW;
}

namespace {

struct Ballot {
    const Vote* vote{nullptr};
    uint32_t index{0};
    bool conflict{false};

    void Add(const Vote& candidate, uint32_t output, const std::vector<BundleState>& pending)
    {
        if (pending.empty()) return;
        if (candidate.choice == Choice::SUPPORT &&
            std::none_of(pending.begin(), pending.end(), [&](const BundleState& b) { return candidate.bundle == b.id; })) {
            return; // Unknown or stale support cannot cancel a valid vote.
        }
        if (!vote) {
            vote = &candidate;
            index = output;
        } else if (vote->choice != candidate.choice || vote->bundle != candidate.bundle) {
            conflict = true;
        }
    }
};

// A shared request closes only when it loses its final covering bundle.
void CloseRequests(RegistrationState& reg, const Bundle& removed, uint32_t height)
{
    for (const auto& entry : removed.entries) {
        const uint64_t deadline = entry.terms.reference + ADMISSION_WINDOW;
        if (height > deadline) continue; // Already barred by the signed reference.
        const auto covers = [&](const BundleState& b) {
            const auto& entries = b.payload->entries;
            const auto it = std::lower_bound(entries.begin(), entries.end(), entry.id,
                                             [](const Entry& e, const uint256& id) { return e.id < id; });
            return it != entries.end() && it->id == entry.id;
        };
        if ((reg.authorized && covers(*reg.authorized)) ||
            std::any_of(reg.pending.begin(), reg.pending.end(), covers)) continue;
        reg.closed[deadline].insert(entry.id);
    }
}

void ResolveVotes(RegistrationState& reg, const Vote* vote, uint32_t height)
{
    for (auto& bundle : reg.pending) {
        if (!vote || vote->choice == Choice::ABSTAIN) break;
        if (vote->choice == Choice::SUPPORT && vote->bundle == bundle.id) {
            if (++bundle.score == APPROVAL_SCORE) {
                reg.authorized = bundle;
                reg.authorized->approved_height = height;
                break; // Approval precedes expiry and rejects every rival.
            }
        } else if (bundle.score > 0) {
            --bundle.score;
        }
    }

    std::vector<std::shared_ptr<const Bundle>> removed;
    for (auto it = reg.pending.begin(); it != reg.pending.end();) {
        const uint64_t deadline = it->origin.height + VOTING_WINDOW;
        if (reg.authorized || height >= deadline || it->score + (deadline - height) < APPROVAL_SCORE) {
            if (!reg.authorized || it->id != reg.authorized->id) removed.push_back(it->payload);
            it = reg.pending.erase(it);
        } else {
            ++it;
        }
    }
    for (const auto& payload : removed) CloseRequests(reg, *payload, height);
}

bool Eligible(const RegistrationState& reg, const Bundle& bundle, uint32_t height)
{
    // ScanCoinbase has already verified every field, order, hash and sum.
    if (reg.pending.size() >= MAX_PENDING || bundle.payout + bundle.fee > reg.escrow) return false;
    for (const auto& entry : bundle.entries) {
        const uint32_t ref = entry.terms.reference;
        const uint64_t deadline = ref + ADMISSION_WINDOW;
        if (ref < reg.activation_height || ref >= height || height > deadline) return false;
        const auto it = reg.closed.find(deadline);
        if (it != reg.closed.end() && it->second.count(entry.id)) return false;
    }
    // Canonical payloads for the same registration have identical bytes iff
    // their ordered entries match. The totals are derived from those entries.
    for (const auto& pending : reg.pending) {
        const auto& entries = pending.payload->entries;
        if (std::equal(entries.begin(), entries.end(), bundle.entries.begin(), bundle.entries.end(),
                       [](const Entry& a, const Entry& b) {
                           const auto& x = a.terms;
                           const auto& y = b.terms;
                           return a.id == b.id && x.owner == y.owner && x.nonce == y.nonce &&
                                  x.reference == y.reference && x.destination == y.destination &&
                                  x.net == y.net && x.share == y.share;
                       })) return false;
    }
    return true;
}

bool OpenVote(State& state, const uint256& network, const Origin& origin, const Message& message)
{
    if (const auto* proposal = std::get_if<Register>(&message)) {
        for (const auto& item : state.registrations) {
            const auto& other = item.second.proposal;
            if (proposal->slot == other.slot || proposal->genesis == other.genesis) return false;
        }
        const uint256 id = RegistrationId(network, proposal->slot, origin.block, origin.index);
        RegistrationState reg;
        reg.proposal = *proposal;
        reg.origin = origin;
        reg.vote = LifecycleVote{LifecycleId(Action::ACTIVATE, id, origin.block, origin.index), origin};
        return state.registrations.emplace(id, std::move(reg)).second;
    }
    if (const auto* retire = std::get_if<Retire>(&message)) {
        const auto it = state.registrations.find(retire->registration);
        if (it == state.registrations.end() || it->second.status != Status::ACTIVE || it->second.vote) return false;
        it->second.vote = LifecycleVote{LifecycleId(Action::RETIRE, it->first, origin.block, origin.index), origin};
        return true;
    }
    return false;
}

} // namespace

void ApplyCoinbase(State& state, const uint256& network, const uint256& block, uint32_t height,
                   const std::vector<CTxOut>& outputs, const std::set<uint256>& paid, std::vector<uint32_t>* applied)
{
    if (applied) applied->clear();
    auto messages = ScanCoinbase(outputs);
    std::map<uint256, Ballot> ballots;
    std::map<uint256, uint32_t> acknowledgments;
    for (const auto& [index, message] : messages) {
        if (const auto* ack = std::get_if<Acknowledge>(&message)) {
            acknowledgments.emplace(ack->vote, index);
        } else if (const auto* vote = std::get_if<Vote>(&message)) {
            const auto it = state.registrations.find(vote->registration);
            if (it != state.registrations.end()) ballots[it->first].Add(*vote, index, it->second.pending);
        }
    }

    // An authorization at block start bars proposals throughout this block,
    // even after payout or unused expiry. Admission uses post-vote capacity.
    std::set<uint256> blocked;
    for (auto& [id, reg] : state.registrations) {
        reg.closed.erase(reg.closed.begin(), reg.closed.lower_bound(height));
        if (reg.authorized) {
            blocked.insert(id);
            if (paid.count(id) || height >= reg.authorized->approved_height + PAYOUT_WINDOW) {
                auto payload = reg.authorized->payload;
                reg.authorized.reset();
                CloseRequests(reg, *payload, height);
            }
        } else if (!reg.pending.empty()) {
            const auto it = ballots.find(id);
            const Vote* vote{nullptr};
            if (it != ballots.end() && !it->second.conflict && it->second.vote) {
                vote = it->second.vote;
                if (applied) applied->push_back(it->second.index);
            }
            ResolveVotes(reg, vote, height);
        }
    }
    for (auto& [index, message] : messages) {
        auto* bundle = std::get_if<Bundle>(&message);
        if (!bundle || blocked.count(bundle->registration)) continue;
        const auto it = state.registrations.find(bundle->registration);
        if (it == state.registrations.end()) continue;
        auto& reg = it->second;
        if (reg.status == Status::PROPOSED || reg.authorized || !Eligible(reg, *bundle, height)) continue;
        reg.pending.push_back({BundleId(it->first, block, index), {block, index, height},
                               std::make_shared<const Bundle>(std::move(*bundle))});
        blocked.insert(it->first);
        if (applied) applied->push_back(index);
    }

    // Process all opening outputs before freeing any slot or genesis. A new
    // lifecycle vote cannot count an acknowledgment in its opening block.
    for (const auto& [index, message] : messages) {
        if (OpenVote(state, network, {block, index, height}, message) && applied) applied->push_back(index);
    }
    for (auto it = state.registrations.begin(); it != state.registrations.end();) {
        auto& reg = it->second;
        bool release = reg.status == Status::RETIRING && !reg.escrow && reg.pending.empty() && !reg.authorized;
        if (reg.vote && reg.vote->origin.height < height) {
            const auto ack = acknowledgments.find(reg.vote->id);
            if (ack != acknowledgments.end()) {
                ++reg.vote->approvals;
                if (applied) applied->push_back(ack->second);
            }
            if (height == reg.vote->origin.height + LIFECYCLE_WINDOW) {
                const bool passed = reg.vote->approvals >= LIFECYCLE_THRESHOLD;
                reg.vote.reset();
                if (reg.status == Status::PROPOSED) {
                    release = !passed;
                    if (passed) {
                        reg.status = Status::ACTIVE;
                        reg.activation = block;
                        reg.activation_height = height;
                    }
                } else if (passed) {
                    reg.status = Status::RETIRING;
                }
            }
        }
        if (release) {
            it = state.registrations.erase(it);
        } else {
            ++it;
        }
    }
    if (applied) std::sort(applied->begin(), applied->end());
}

} // namespace lip005
