#pragma once

#include <mw/consensus/Params.h>
#include <string>

// Forward Declarations
class CTransaction;

namespace MWEB {

// Relay/mempool policy limits for standalone MWEB transactions (non-consensus).
// The consensus limits allow one transaction to consume an entire block's
// cryptographic verification budget, so relay is limited to roughly 2% of it.
static constexpr size_t MAX_STANDARD_MWEB_TX_WEIGHT = mw::MAX_BLOCK_WEIGHT / 50;
static constexpr size_t MAX_STANDARD_MWEB_TX_INPUTS = mw::MAX_NUM_INPUTS / 50;

/** Peg-out data carriers retain the 83-byte script limit, including OP_RETURN and push opcodes. */
static constexpr unsigned int MAX_PEGOUT_OP_RETURN_RELAY{83};

class Policy
{
public:
    /// <summary>
    /// Checks the transaction for violation of any MWEB-specific standard tx policies.
    /// </summary>
    /// <param name="tx">The transaction to check.</param>
    /// <param name="reason">The reason it's non-standard, if any.</param>
    /// <param name="mweb_exit_only">Whether disclosed pegouts are required for the next block.</param>
    /// <returns>True if the transaction is standard.</returns>
    static bool IsStandardTx(const CTransaction& tx, std::string& reason, bool mweb_exit_only = false);

    /// Cheaply checks MWEB relay weight and input limits before expensive
    /// signature and rangeproof verification.
    static bool CheckWeight(const CTransaction& tx, std::string& reason);
};

}
