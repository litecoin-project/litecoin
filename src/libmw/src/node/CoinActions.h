#pragma once

#include <mw/models/tx/UTXO.h>
#include <memusage.h>
#include <unordered_map>

struct CoinAction {
    bool IsSpend() const noexcept { return pUTXO == nullptr; }

    size_t DynamicMemoryUsage() const noexcept
    {
        if (IsSpend()) return 0;
        const Output& output = pUTXO->GetOutput();
        const OutputMessage& message = output.GetOutputMessage();
        const RangeProof::CPtr& proof = output.GetRangeProof();
        // Conservatively charge shared coins and proofs per retained reference.
        size_t usage = memusage::DynamicUsage(pUTXO) + memusage::DynamicUsage(output.GetExtraData()) +
            memusage::DynamicUsage(output.GetCommitment().vec()) +
            memusage::DynamicUsage(output.GetSenderPubKey().vec()) +
            memusage::DynamicUsage(output.GetReceiverPubKey().vec()) +
            memusage::DynamicUsage(output.GetKeyExchangePubKey().vec()) +
            memusage::DynamicUsage(output.GetMaskedNonce().vec()) +
            memusage::DynamicUsage(output.GetSignature().vec()) +
            memusage::DynamicUsage(output.GetHash().vec()) + memusage::DynamicUsage(message.GetHash().vec());
        if (proof) {
            usage += memusage::DynamicUsage(proof) + memusage::DynamicUsage(proof->vec()) +
                memusage::DynamicUsage(proof->GetHash().vec());
        }
        return usage;
    }

    UTXO::CPtr pUTXO;
};

class CoinsViewUpdates
{
public:
    CoinsViewUpdates() = default;

    size_t DynamicMemoryUsage() const noexcept
    {
        return memusage::DynamicUsage(m_actions) + m_cachedUsage;
    }

    void AddUTXO(const UTXO::CPtr& pUTXO)
    {
        AddAction(pUTXO->GetOutputID(), CoinAction{pUTXO});
    }

    void SpendUTXO(const mw::Hash& output_id)
    {
        AddAction(output_id, CoinAction{nullptr});
    }

    const std::unordered_map<mw::Hash, std::vector<CoinAction>>& GetActions() const noexcept { return m_actions; }

    std::vector<CoinAction> GetActions(const mw::Hash& output_id) const noexcept
    {
        auto iter = m_actions.find(output_id);
        if (iter != m_actions.cend()) {
            return iter->second;
        }

        return {};
    }

    void Clear() noexcept
    {
        // Release bucket storage too, so a flush can reclaim the cache budget.
        decltype(m_actions){}.swap(m_actions);
        m_cachedUsage = 0;
    }

private:
    void AddAction(const mw::Hash& output_id, CoinAction&& action)
    {
        const auto inserted = m_actions.emplace(output_id, std::vector<CoinAction>{});
        if (inserted.second) m_cachedUsage += memusage::DynamicUsage(inserted.first->first.vec());
        std::vector<CoinAction>& actions = inserted.first->second;
        const size_t old_usage = memusage::DynamicUsage(actions);
        actions.emplace_back(std::move(action));
        m_cachedUsage += memusage::DynamicUsage(actions) - old_usage + actions.back().DynamicMemoryUsage();
    }

    std::unordered_map<mw::Hash, std::vector<CoinAction>> m_actions;
    // Hash keys, action vector capacities, and recursively owned coin allocations.
    size_t m_cachedUsage{0};
};