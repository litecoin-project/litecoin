// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip005_tx.h>

#include <coins.h>

namespace lip005 {
namespace {
bool NativeV0(const CScript& script)
{
    return (script.size() == 22 || script.size() == 34) &&
           script[0] == OP_0 && script[1] == script.size() - 2;
}
} // namespace

bool CheckTreasuries(const State& state, const CCoinsViewCache& inputs)
{
    for (const auto& [id, reg] : state.registrations) {
        if (reg.outpoint.IsNull()) {
            if (reg.escrow != 0) return false;
            continue;
        }
        const auto& coin = inputs.AccessCoin(reg.outpoint);
        if (coin.IsSpent() || coin.out.nValue != reg.escrow ||
            DecodeTreasury(coin.out.scriptPubKey) != id) return false;
    }
    return true;
}

std::optional<CMutableTransaction> CreatePayout(const uint256& id, const RegistrationState& reg, uint32_t height)
{
    if (!reg.authorized || !CanPay(*reg.authorized, height)) return std::nullopt;
    const auto& bundle = *reg.authorized->payload;
    if (bundle.registration != id || reg.outpoint.IsNull() ||
        bundle.payout + bundle.fee > reg.escrow) return std::nullopt;
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(reg.outpoint);
    for (const auto& entry : bundle.entries) tx.vout.emplace_back(entry.terms.net, entry.terms.destination);
    const CAmount remainder = reg.escrow - bundle.payout - bundle.fee;
    if (remainder) tx.vout.emplace_back(remainder, TreasuryScript(id));
    return tx;
}

BlockView::BlockView(const State& parent, uint32_t height) : m_height{height}, m_state{parent}
{
    for (const auto& [id, reg] : parent.registrations) {
        if (!reg.outpoint.IsNull()) m_treasuries.emplace(reg.outpoint, id);
    }
}

bool BlockView::Apply(const CTransaction& tx, const CCoinsViewCache* inputs, std::optional<uint256>* operation)
{
    return ApplyInternal(tx, inputs, operation, false);
}

bool CheckUnsignedDeposit(const State& state, uint32_t height, const CTransaction& tx, const CCoinsViewCache& inputs)
{
    return BlockView{state, height}.ApplyInternal(tx, &inputs, nullptr, true);
}

bool BlockView::ApplyInternal(const CTransaction& tx, const CCoinsViewCache* inputs, std::optional<uint256>* operation, bool signing)
{
    if (operation) operation->reset();
    if (tx.HasMWEBTx()) {
        for (const auto& pegout : tx.mweb_tx.GetPegOuts()) {
            if (DecodeTreasury(pegout.GetScriptPubKey())) return false;
        }
    }
    // Only tracked outpoints are restricted. A preactivation lookalike stays ordinary.
    std::optional<uint256> spend;
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const auto it = m_treasuries.find(tx.vin[i].prevout);
        if (it == m_treasuries.end()) continue;
        if (i != 0 || !tx.vin[i].scriptWitness.IsNull()) return false;
        spend = it->second;
    }
    std::optional<uint256> create;
    size_t index{0};
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        if (auto id = DecodeTreasury(tx.vout[i].scriptPubKey)) {
            if (create || tx.vout[i].nValue <= 0 || !MoneyRange(tx.vout[i].nValue)) return false;
            create = id;
            index = i;
        }
    }
    if (!spend && !create) return !signing;
    if (tx.IsCoinBase() || tx.IsHogEx() || tx.HasMWEBTx() || tx.nLockTime || tx.nVersion != 2) return false;
    for (const auto& input : tx.vin) {
        if (!input.scriptSig.empty() || input.nSequence != CTxIn::SEQUENCE_FINAL) return false;
    }
    if (spend && create && spend != create) return false;
    const uint256 id = spend ? *spend : *create;
    auto it = m_state.registrations.find(id);
    if (it == m_state.registrations.end() || it->second.status == Status::PROPOSED) return false;
    auto& reg = it->second;
    if (spend.has_value() != !reg.outpoint.IsNull()) return false;

    if (create && index == 0) {
        const size_t funding = spend ? 1 : 0;
        if (reg.status != Status::ACTIVE || tx.vout[0].nValue <= reg.escrow ||
            tx.vin.size() <= funding || tx.vin.size() > funding + 16 ||
            (tx.vout.size() != 2 && tx.vout.size() != 3) || tx.vout[1].nValue != 0 ||
            (tx.vout.size() == 3 && (tx.vout[2].nValue <= 0 || !NativeV0(tx.vout[2].scriptPubKey)))) return false;
        const auto message = DecodeScript(tx.vout[1].scriptPubKey);
        const auto* deposit = message ? std::get_if<Deposit>(&*message) : nullptr;
        if (!deposit || deposit->registration != id) return false;
        for (size_t i = funding; i < tx.vin.size(); ++i) {
            if (!signing && tx.vin[i].scriptWitness.IsNull()) return false;
            if (inputs && !NativeV0(inputs->AccessCoin(tx.vin[i].prevout).out.scriptPubKey)) return false;
        }
        if (m_deposits[id] >= 64) return false;
        ++m_deposits[id];
    } else {
        if (signing || !spend || tx.vin.size() != 1 || m_paid.count(id)) return false;
        const auto payout = CreatePayout(id, reg, m_height);
        if (!payout || tx.vout != payout->vout) return false;
        m_paid.insert(id);
    }

    if (spend) m_treasuries.erase(reg.outpoint);
    reg.escrow = create ? tx.vout[index].nValue : 0;
    reg.outpoint = create ? COutPoint{tx.GetHash(), static_cast<uint32_t>(index)} : COutPoint{};
    if (create) m_treasuries.emplace(reg.outpoint, id);
    if (operation) *operation = id;
    return true;
}

State BlockView::Finish(const uint256& network, const uint256& block, const std::vector<CTxOut>& coinbase,
                        std::vector<uint32_t>* applied) &&
{
    ApplyCoinbase(m_state, network, block, m_height, coinbase, m_paid, applied);
    return std::move(m_state);
}
} // namespace lip005
