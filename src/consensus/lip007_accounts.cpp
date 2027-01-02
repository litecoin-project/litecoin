// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip007_accounts.h>

#include <crypto/sha256.h>
#include <hash.h>
#include <primitives/block.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <streams.h>
#include <util/strencodings.h>

#include <algorithm>
#include <ios>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace lip007 {

ProfileSpec::ProfileSpec(const uint256& net, const ProfileParams& config, std::string bytes)
    : network{net}, params{config}, manifest{std::move(bytes)},
      rules{lip005::RulesDigest(MakeUCharSpan(manifest))},
      genesis{Hash(std::string_view{"LIP7/genesis"}, rules)}
{
}

// Commit both profiles to the same vault-out rule used by Litecoin validation.
static std::string VaultOutRule()
{
    return " vault-out=" + std::to_string(lip005::APPROVAL_SCORE) + "/" + std::to_string(lip005::VOTING_WINDOW);
}

ProfileSpec ProfileSpec::Regtest(const uint256& network)
{
    const auto limit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    // Keep the regtest v3 target notation.
    return ProfileSpec{network, {1, true, 0, limit, limit, 60, 60},
        "LIP-regtest-v3 lip005=1 lip007=1 scrypt aux=1 time=0 target=2^255-1 limit=2^255-1 "
        "spacing=60 epoch=60 maturity=100 request=owner-sequence minref=deciding-block "
        "nonce=branch closure=empty history=full" + VaultOutRule()};
}

std::optional<ProfileSpec> ProfileSpec::Production(const uint256& network, const ProfileParams& p)
{
    // Use the same target and epoch bounds as block validation.
    if (network.IsNull() || (p.algorithm != 1 && p.algorithm != 2) || (p.aux && p.algorithm != 1) ||
        p.genesis_time == std::numeric_limits<uint64_t>::max() ||
        !NextTarget(Profile{{}, p.algorithm, p.aux, p.initial_target, p.limit, p.spacing, p.epoch}, ChainTip{})) {
        return std::nullopt;
    }

    // One ASCII line, no newline. All 32-byte values use hex in wire order.
    // The v3 transaction encoding and its domain tags are part of accounts=v3.
    return ProfileSpec{network, p,
        "LIP-production-v1 network=" + HexStr(network) +
        " lip005=1 lip007=1 accounts=v3 algorithm=" + std::to_string(p.algorithm) +
        " aux=" + std::to_string(p.aux) + " time=" + std::to_string(p.genesis_time) +
        " target=" + HexStr(p.initial_target) + " limit=" + HexStr(p.limit) +
        " spacing=" + std::to_string(p.spacing) + " epoch=" + std::to_string(p.epoch) +
        " maturity=100 request=owner-sequence minref=deciding-block nonce=branch closure=empty history=full" + VaultOutRule()};
}

bool ProfileSpec::Matches(const lip005::Register& proposal) const
{
    return proposal.algorithm == params.algorithm && proposal.aux == params.aux &&
           proposal.genesis == genesis && proposal.rules == rules;
}

Profile ProfileSpec::Bind(const uint256& registration) const
{
    return {registration, params.algorithm, params.aux, params.initial_target, params.limit, params.spacing, params.epoch};
}

std::optional<AccountState> GenesisState(const ProfileSpec& spec, const uint256& registration,
                                         const lip005::State& activation)
{
    const auto it = activation.registrations.find(registration);
    if (it == activation.registrations.end()) return std::nullopt;
    const auto& reg = it->second;
    const auto& proposal = reg.proposal;
    if (reg.status != lip005::Status::ACTIVE || reg.activation_height != reg.origin.height + lip005::LIFECYCLE_WINDOW ||
        reg.escrow != 0 || !reg.outpoint.IsNull() || reg.authorized || !reg.pending.empty() ||
        registration != lip005::RegistrationId(spec.network, proposal.slot, reg.origin.block, reg.origin.index) ||
        !spec.Matches(proposal)) return std::nullopt;

    AccountState state;
    state.id = proposal.genesis;
    state.registration = registration;
    state.reference = reg.activation;
    state.reference_height = reg.activation_height;
    return state;
}

std::optional<uint256> OwnerProgram(const CPubKey& pubkey)
{
    if (!pubkey.IsCompressed() || !pubkey.IsFullyValid()) return std::nullopt;
    const CScript script = CScript{} << Bytes(pubkey.begin(), pubkey.end()) << OP_CHECKSIG;
    uint256 program;
    CSHA256{}.Write(script.data(), script.size()).Finalize(program.begin());
    return program;
}

std::optional<Transaction> DecodeTransaction(Span<const unsigned char> tx, const uint256& registration)
{
    // The longest payload is a type 07 request with a 34-byte destination.
    constexpr size_t PREFIX{1 + 32 + CPubKey::COMPRESSED_SIZE + 8 + 8 + 2};
    constexpr size_t MAX_PAYLOAD{38 + 32 + 8 + 4 + 1 + 34 + 16};
    if (tx.size() <= PREFIX || tx.size() > PREFIX + MAX_PAYLOAD + 1 + CPubKey::SIGNATURE_SIZE) return std::nullopt;
    SpanReader in{SER_NETWORK, 0, tx};
    try {
        uint8_t version;
        uint256 reg;
        std::array<unsigned char, CPubKey::COMPRESSED_SIZE> key;
        Transaction result;
        uint16_t size;
        in >> version >> reg;
        in.read(MakeWritableByteSpan(key));
        in >> result.sequence >> result.fee >> size;
        if (version != 1 || reg != registration || !MoneyRange(result.fee) ||
            result.sequence == std::numeric_limits<uint64_t>::max() ||
            !size || size > MAX_PAYLOAD || size >= in.size()) return std::nullopt;

        const auto payload = tx.subspan(PREFIX, size);
        const auto sig = tx.subspan(PREFIX + size);
        if (sig[0] == 0 || sig[0] != sig.size() - 1) return std::nullopt;
        const CPubKey pubkey{key.begin(), key.end()};
        const auto owner = OwnerProgram(pubkey);
        if (!owner) return std::nullopt;
        result.owner = *owner;

        if (payload[0] == 0 && size == 41) {
            Transfer transfer;
            SpanReader{SER_NETWORK, 0, payload.subspan(1)} >> transfer.recipient >> transfer.amount;
            if (transfer.recipient.IsNull() || transfer.amount <= 0 || transfer.amount > MAX_MONEY - result.fee) {
                return std::nullopt;
            }
            result.action = transfer;
        } else {
            const auto message = lip005::DecodeMessage(payload);
            if (!message) return std::nullopt;
            if (const auto* request = std::get_if<lip005::Request>(&*message)) {
                const auto& t = request->terms;
                if (request->registration != registration || t.owner != *owner || t.nonce != result.sequence ||
                    t.net + t.share > MAX_MONEY - result.fee) return std::nullopt;
                result.action = *request;
            } else if (const auto* cancel = std::get_if<lip005::Cancel>(&*message)) {
                if (cancel->registration != registration) return std::nullopt;
                result.action = *cancel;
            } else {
                return std::nullopt;
            }
        }

        // Core's strict DER and low-S checker expects one trailing sighash byte.
        // Supply it only for that checker. v3 never serializes or signs this byte.
        Bytes signature(sig.begin() + 1, sig.end());
        signature.push_back(SIGHASH_ALL);
        if (!CheckSignatureEncoding(signature, SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S, nullptr)) {
            return std::nullopt;
        }
        signature.pop_back();
        const auto digest = Hash(std::string_view{"LIP7/regtest/sign"}, tx.first(PREFIX + size));
        if (!pubkey.Verify(digest, signature)) return std::nullopt;
        result.id = Hash(std::string_view{"LIP7/regtest/tx"}, tx);
        return result;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

std::optional<PegBlock> ExtractPegBlock(const uint256& registration, uint32_t height, const CBlock& block,
                                        const lip005::State& before, const lip005::State& after)
{
    PegBlock result;
    result.registration = registration;
    result.height = height;
    result.previous = block.hashPrevBlock;
    result.hash = block.GetHash();
    const auto old = before.registrations.find(registration);
    const auto current = after.registrations.find(registration);
    if (current == after.registrations.end()) {
        result.phase = Phase::RETIRED;
        if (old == before.registrations.end()) return result;
        if (old->second.status != lip005::Status::RETIRING) return std::nullopt;
    } else {
        const auto& reg = current->second;
        if (reg.status == lip005::Status::PROPOSED) return std::nullopt;
        result.phase = reg.status == lip005::Status::ACTIVE ? Phase::ACTIVE : Phase::RETIRING;
        result.escrow = reg.escrow;
        for (const auto& b : reg.pending) result.live.emplace(b.id, b.payload);
        if (reg.authorized) {
            result.authorized = reg.authorized->id;
            result.live.emplace(reg.authorized->id, reg.authorized->payload);
        }
    }
    if (old == before.registrations.end() || old->second.status == lip005::Status::PROPOSED) return std::nullopt;

    // Walk the tracked outpoint through the already validated transactions.
    // A payout and any number of top-ups can occur in either order.
    COutPoint outpoint = old->second.outpoint;
    CAmount escrow = old->second.escrow;
    const auto& authorization = old->second.authorized;
    bool paid{false};
    for (const auto& tx : block.vtx) {
        const bool spends = !outpoint.IsNull() && !tx->vin.empty() && tx->vin[0].prevout == outpoint;
        if (tx->vout.size() >= 2 && lip005::DecodeTreasury(tx->vout[0].scriptPubKey) == registration) {
            const auto message = lip005::DecodeScript(tx->vout[1].scriptPubKey);
            const auto* deposit = message ? std::get_if<lip005::Deposit>(&*message) : nullptr;
            if (!deposit || deposit->registration != registration || spends == outpoint.IsNull() ||
                tx->vout[0].nValue <= escrow) return std::nullopt;
            outpoint = COutPoint{tx->GetHash(), 0};
            result.operations.emplace_back(DepositCredit{outpoint, deposit->recipient, tx->vout[0].nValue - escrow});
            escrow = tx->vout[0].nValue;
        } else if (spends) {
            if (!authorization || !authorization->payload || paid) return std::nullopt;
            result.operations.emplace_back(Settlement{authorization->id});
            paid = true;
            escrow -= authorization->payload->payout + authorization->payload->fee;
            outpoint = escrow ? COutPoint{tx->GetHash(), static_cast<uint32_t>(authorization->payload->entries.size())}
                              : COutPoint{};
        }
    }
    if (escrow != result.escrow ||
        (current != after.registrations.end() && current->second.outpoint != outpoint)) return std::nullopt;
    return result;
}

namespace {

bool Add(CAmount& balance, CAmount amount)
{
    if (!MoneyRange(balance) || !MoneyRange(amount) || amount > MAX_MONEY - balance) return false;
    balance += amount;
    return true;
}

bool SameTerms(const lip005::Terms& a, const lip005::Terms& b)
{
    return a.owner == b.owner && a.nonce == b.nonce && a.reference == b.reference &&
           a.destination == b.destination && a.net == b.net && a.share == b.share;
}

bool Release(Balances& state, const uint256& id)
{
    const auto it = state.reservations.find(id);
    if (it == state.reservations.end() || !it->second.covering.empty()) return true;
    const auto& terms = it->second.terms;
    if (!Add(state.accounts[terms.owner].spendable, terms.net + terms.share)) return false;
    if (!state.closed.Insert({id, ClosedRequest{std::move(it->second), false}})) return false;
    state.reservations.erase(it);
    return true;
}

bool ReconcileBundles(Balances& state, const PegBlock& peg)
{
    if (peg.live.size() > lip005::MAX_PENDING ||
        (peg.authorized && (peg.live.size() != 1 || !peg.live.count(*peg.authorized)))) return false;

    // An identical request can be shared by multiple rival bundles. Update
    // coverage by bundle ID so a vote-only block need not walk the full ledger.
    for (const auto& [id, bundle] : state.live) {
        if (peg.live.count(id)) continue;
        for (const auto& entry : bundle->entries) {
            const auto it = state.reservations.find(entry.id);
            if (it == state.reservations.end() || !it->second.covering.erase(id)) continue;
            if (!Release(state, entry.id)) return false;
        }
    }
    for (const auto& [id, bundle] : peg.live) {
        if (!bundle || bundle->registration != state.registration) return false;
        if (state.live.count(id)) continue;
        // The Litecoin state has already enforced the admission window,
        // request IDs, canonical terms, ordering and totals for this payload.
        for (const auto& entry : bundle->entries) {
            const auto it = state.reservations.find(entry.id);
            if (it != state.reservations.end() && SameTerms(it->second.terms, entry.terms)) {
                it->second.covering.insert(id);
            }
        }
    }
    state.authorized = peg.authorized;
    state.live = peg.live;

    // Last-block admissions, even of cancelled requests, take precedence.
    auto due = state.deadlines.find(peg.height);
    if (due != state.deadlines.end()) {
        for (const auto& id : due->second) {
            if (!Release(state, id)) return false;
        }
        state.deadlines.erase(due);
    }
    return true;
}

AccountStatus ApplyPegBlock(Balances& state, const PegBlock& peg)
{
    if ((state.phase == Phase::ACTIVE && peg.phase == Phase::RETIRED) ||
        (state.phase == Phase::RETIRING && peg.phase == Phase::ACTIVE) ||
        (state.phase == Phase::RETIRED && peg.phase != Phase::RETIRED)) return AccountStatus::INCONSISTENT;

    for (const auto& op : peg.operations) {
        if (const auto* d = std::get_if<DepositCredit>(&op)) {
            if (state.phase != Phase::ACTIVE || d->outpoint.n != 0 || d->recipient.IsNull() ||
                d->amount <= 0 || !state.deposits.Insert(d->outpoint) || !Add(state.escrow, d->amount)) {
                return AccountStatus::INCONSISTENT;
            }
            state.pending[peg.height + DEPOSIT_CONFIRMATIONS - 1].push_back(*d);
        } else {
            const auto& settlement = std::get<Settlement>(op);
            if (state.authorized != settlement.bundle) return AccountStatus::INCONSISTENT;
            if (!state.AuthorizationMatched()) return AccountStatus::UNMATCHED_PAYMENT;
            const auto& bundle = *state.live.at(settlement.bundle);
            const CAmount debit = bundle.payout + bundle.fee;
            if (!MoneyRange(debit) || debit > state.escrow) return AccountStatus::INCONSISTENT;
            for (const auto& entry : bundle.entries) {
                auto paid = state.reservations.extract(entry.id);
                if (paid.empty()) return AccountStatus::INCONSISTENT;
                paid.mapped().covering.clear();
                if (!state.closed.Insert({entry.id, ClosedRequest{std::move(paid.mapped()), true}})) {
                    return AccountStatus::INCONSISTENT;
                }
            }
            state.escrow -= debit;
            state.authorized.reset();
        }
    }
    if (state.escrow != peg.escrow || !ReconcileBundles(state, peg)) return AccountStatus::INCONSISTENT;
    auto due = state.pending.find(peg.height);
    if (due != state.pending.end()) {
        for (const auto& credit : due->second) {
            if (!Add(state.accounts[credit.recipient].spendable, credit.amount)) return AccountStatus::INCONSISTENT;
        }
        state.pending.erase(due);
    }
    state.phase = peg.phase;
    if (state.phase == Phase::RETIRED &&
        (state.escrow || !state.pending.empty() || !state.reservations.empty() || !state.immature.empty() ||
         !state.live.empty())) return AccountStatus::INCONSISTENT;
    state.reference_height = peg.height;
    state.reference = peg.hash;
    return AccountStatus::VALID;
}

AccountStatus Advance(Balances& state, uint32_t height, const uint256& hash, const PegReader& history)
{
    if (height < state.reference_height) return AccountStatus::DEFERRED;
    while (state.reference_height < height) {
        if (!history) return AccountStatus::DEFERRED;
        const uint32_t next = state.reference_height + 1;
        const auto peg = history(state.registration, next);
        if (!peg || peg->height != next || peg->registration != state.registration ||
            peg->previous != state.reference) return AccountStatus::DEFERRED;
        const auto result = ApplyPegBlock(state, *peg);
        if (result != AccountStatus::VALID) return result;
    }
    return state.reference == hash ? AccountStatus::VALID : AccountStatus::DEFERRED;
}

bool Execute(AccountState& state, const Transaction& tx)
{
    auto& account = state.accounts[tx.owner];
    if (account.sequence != tx.sequence || account.spendable < tx.fee) return false;
    account.spendable -= tx.fee;
    if (const auto* transfer = std::get_if<Transfer>(&tx.action)) {
        if (account.spendable < transfer->amount) return false;
        account.spendable -= transfer->amount;
        if (!Add(state.accounts[transfer->recipient].spendable, transfer->amount)) return false;
    } else if (const auto* request = std::get_if<lip005::Request>(&tx.action)) {
        const auto& terms = request->terms;
        if (terms.reference != state.reference_height || (account.last_nonce && terms.nonce <= *account.last_nonce) ||
            account.spendable < terms.net + terms.share) return false;
        const uint256 id = lip005::RequestId(state.registration, terms);
        if (state.closed.count(id) ||
            !state.reservations.emplace(id, Reservation{terms, false, {}, state.id, tx.id}).second) return false;
        state.deadlines[terms.reference + lip005::ADMISSION_WINDOW].insert(id);
        account.spendable -= terms.net + terms.share;
        account.last_nonce = terms.nonce;
    } else {
        const auto& cancel = std::get<lip005::Cancel>(tx.action);
        const auto it = state.reservations.find(cancel.request);
        if (it == state.reservations.end() || it->second.terms.owner != tx.owner || it->second.cancelled ||
            !it->second.covering.empty() ||
            state.reference_height >= it->second.terms.reference + lip005::ADMISSION_WINDOW) return false;
        it->second.cancelled = true;
    }
    ++account.sequence; // DecodeTransaction excludes UINT64_MAX.
    return true;
}

} // namespace

bool Balances::Balanced() const
{
    if (!MoneyRange(escrow)) return false;
    CAmount total{0};
    for (const auto& [owner, account] : accounts) {
        if (!Add(total, account.spendable)) return false;
    }
    for (const auto& [id, reservation] : reservations) {
        const auto& t = reservation.terms;
        if (t.net <= 0 || !Add(total, t.net) || !Add(total, t.share)) return false;
    }
    for (const auto& [id, reward] : immature) {
        if (reward.amount <= 0 || !Add(total, reward.amount)) return false;
    }
    for (const auto& [maturity, credits] : pending) {
        if (maturity <= reference_height) return false;
        for (const auto& credit : credits) {
            if (credit.amount <= 0 || !Add(total, credit.amount)) return false;
        }
    }
    return total == escrow;
}

bool Balances::AuthorizationMatched() const
{
    if (!authorized) return true;
    const auto bundle = live.find(*authorized);
    if (bundle == live.end() || !bundle->second || bundle->second->registration != registration) return false;
    for (const auto& entry : bundle->second->entries) {
        const auto it = reservations.find(entry.id);
        if (it == reservations.end() || !it->second.covering.count(*authorized) ||
            !SameTerms(it->second.terms, entry.terms) || lip005::RequestId(registration, entry.terms) != entry.id) {
            return false;
        }
    }
    return true;
}

AccountStatus ConnectAccounts(const AccountState& parent, const Block& block, const PegReader& history,
                              AccountState& child)
{
    const auto& h = block.header;
    if (h.registration != parent.registration || h.previous != parent.id ||
        h.height != uint64_t{parent.height} + 1 || h.reference_height < parent.reference_height ||
        !MoneyRange(h.fees) || (h.fees && h.miner.IsNull())) return AccountStatus::INVALID;
    try {
        if (h.commitment != TransactionCommitment(block.transactions)) return AccountStatus::INVALID;
    } catch (const std::invalid_argument&) {
        return AccountStatus::INVALID;
    }

    AccountState next = parent;
    const auto result = Advance(next, h.reference_height, h.reference, history);
    if (result != AccountStatus::VALID) return result;
    if (next.phase == Phase::RETIRED && (!block.transactions.empty() || h.fees)) return AccountStatus::INVALID;
    for (auto it = next.immature.begin(); it != next.immature.end();) {
        const auto& reward = it->second;
        if (h.height < reward.maturity) {
            ++it;
            continue;
        }
        if (!Add(next.accounts[reward.miner].spendable, reward.amount)) return AccountStatus::INCONSISTENT;
        it = next.immature.erase(it);
    }

    next.id = h.GetID();
    CAmount fees{0};
    std::set<uint256> ids;
    for (const auto& bytes : block.transactions) {
        const auto tx = DecodeTransaction(bytes, next.registration);
        if (!tx || !ids.insert(tx->id).second || !Add(fees, tx->fee) || !Execute(next, *tx)) {
            return AccountStatus::INVALID;
        }
    }
    if (fees != h.fees) return AccountStatus::INVALID;
    next.height = h.height;
    if (fees) {
        const uint256 reward = Hash(std::string_view{"LIP7/reward"}, next.id);
        if (!next.immature.emplace(reward, Reward{h.height + REWARD_MATURITY, h.miner, fees}).second) {
            return AccountStatus::INVALID;
        }
    }
    if (!next.Balanced()) return AccountStatus::INCONSISTENT;
    child = std::move(next);
    return AccountStatus::VALID;
}

AccountStatus ProjectAccounts(const AccountState& parent, uint32_t height, const uint256& hash,
                              const PegReader& history, Balances& projected)
{
    if (&parent == &projected) return AccountStatus::INCONSISTENT;
    Balances next = parent;
    const auto result = Advance(next, height, hash, history);
    if (result != AccountStatus::VALID) return result;
    if (!next.Balanced()) return AccountStatus::INCONSISTENT;
    if (!next.AuthorizationMatched()) return AccountStatus::UNMATCHED_APPROVAL;
    projected = std::move(next);
    return AccountStatus::VALID;
}

} // namespace lip007
