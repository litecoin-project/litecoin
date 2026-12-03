#pragma once

#include <mw/common/Macros.h>
#include <mw/models/crypto/SecretKey.h>
#include <mw/models/tx/Transaction.h>
#include <mw/models/wallet/WalletCoin.h>

#include <coins.h>
#include <primitives/transaction.h>
#include <util/result.h>

#include <functional>
#include <map>
#include <vector>

MW_NAMESPACE

using SenderKeyGenerator = std::function<util::Result<SecretKey>()>;

struct SignTxResult
{
    //! Contains a mw::WalletCoin for each output that was signed for the MutableTx, mapped to the output's ID.
    std::map<mw::Hash, mw::WalletCoin> wallet_coins_by_output_id;

    //! The IDs of the peg-in kernels created for the MutableTx. Empty when the MWEB tx was left untouched.
    //! Only the creator of a kernel knows its blinding factors, and so only the creator can pair
    //! that kernel with a different set of outputs. A wallet has to keep track of these to tell
    //! the peg-ins it may fund from those whose destination is up to somebody else.
    std::vector<mw::Hash> pegin_kernel_ids;
};

/// <summary>
/// Finalizes the MWEB tx in the CMutableTransaction provided by generating all excesses, pubkeys, signatures, etc.
/// </summary>
/// <param name="tx">A CMutableTransaction containing an MWEB tx with all inputs, kernels, and outputs.</param>
/// <remarks>
/// The MWEB tx must be signed in one pass: it is left untouched when it is already final, and it is an
/// error when only some of its components are signed. The signer picks the kernel blinding factors and
/// creates every output, which is what binds the inputs it signs to the outputs it intends to pay.
/// This may rewrite peg-in scriptPubKeys in tx.vout with finalized kernel IDs.
/// Any PrecomputedTransactionData built from tx before this call must be discarded and rebuilt.
/// </remarks>
/// <returns></returns>
extern util::Result<mw::SignTxResult> SignTx(CMutableTransaction& tx, const SecretKey& rewind_key, const SenderKeyGenerator& generate_sender_key) noexcept;

END_NAMESPACE
