#include <mweb/mweb_policy.h>

#include <mw/consensus/ExitOnlyValidator.h>
#include <mw/models/tx/Transaction.h>
#include <primitives/transaction.h>

using namespace MWEB;

bool Policy::IsStandardTx(const CTransaction& tx, std::string& reason, bool mweb_exit_only)
{
    // MWEB: To help avoid mempool bugs, we don't yet allow transaction aggregation
    // for transactions with canonical LTC data.
    if (!tx.IsMWEBOnly()) {
        std::set<mw::Hash> pegin_kernels;
        for (const CTxOut& txout : tx.vout) {
            mw::Hash kernel_id;
            if (txout.scriptPubKey.IsMWEBPegin(&kernel_id)) {
                pegin_kernels.insert(std::move(kernel_id));
            }
        }

        if (pegin_kernels != tx.mweb_tx.GetKernelIDs()) {
            reason = "kernel-mismatch";
            return false;
        }
    }

    if (mweb_exit_only && tx.HasMWEBTx()) {
        const auto& body = tx.mweb_tx.m_transaction->GetBody();
        if (!tx.IsMWEBOnly() || body.GetInputs().empty() || !mw::ExitOnlyValidator::CheckStructure(body)
            || !std::all_of(body.GetKernels().begin(), body.GetKernels().end(), [](const mw::Kernel& kernel) { return kernel.IsStandard(); })) {
            reason = "non-standard-mweb-exit";
            return false;
        }
        return true;
    }

    // MWEB: Check MWEB transaction for non-standard kernel features
    if (tx.HasMWEBTx() && !tx.mweb_tx.m_transaction->IsStandard()) {
        reason = "non-standard-mweb-tx";
        return false;
    }

    return true;
}

bool Policy::CheckWeight(const CTransaction& tx, std::string& reason)
{
    if (!tx.HasMWEBTx()) {
        return true;
    }

    // HasMWEBTx() guarantees m_transaction is non-null.
    if (tx.mweb_tx.m_transaction->GetInputs().size() > MAX_STANDARD_MWEB_TX_INPUTS) {
        reason = "mweb-txn-too-many-inputs";
        return false;
    }

    if (tx.mweb_tx.m_transaction->CalcWeight() > MAX_STANDARD_MWEB_TX_WEIGHT) {
        reason = "mweb-txn-oversize";
        return false;
    }

    return true;
}
