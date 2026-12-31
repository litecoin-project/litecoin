// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <tinyformat.h>

#include <cmath>
#include <limits>

CAmount GetMWEBFeeForWeight(uint64_t mweb_weight)
{
    if (mweb_weight > uint64_t{std::numeric_limits<CAmount>::max() / BASE_MWEB_FEE}) {
        return std::numeric_limits<CAmount>::max();
    }

    return CAmount(mweb_weight) * BASE_MWEB_FEE;
}

// MWEB weight is equivalent to MWEB_WEIGHT_TO_VBYTES virtual bytes per weight
// unit for fee-rate purposes.
static int64_t MWEBEquivalentVBytes(uint32_t mweb_weight)
{
    return int64_t{mweb_weight} * MWEB_WEIGHT_TO_VBYTES;
}

// Rate fees over vsize plus the MWEB weight's virtual-byte equivalent so that
// zero-vsize MWEB-only packages have a meaningful fee rate. In particular the
// rolling mempool minimum fee, which is bumped to the fee rate of evicted
// packages, must rise when fee-paying transactions are evicted by MWEB-only
// transactions, or size limiting could never price them out.
CFeeRate::CFeeRate(const CAmount& nFeePaid, uint32_t num_bytes, uint32_t mweb_weight)
{
    const int64_t nSize{num_bytes + MWEBEquivalentVBytes(mweb_weight)};

    if (nSize > 0)
        nSatoshisPerK = nFeePaid * 1000 / nSize;
    else
        nSatoshisPerK = 0;
}

CFeeRate GetMiningFeeRate(CAmount fee, uint32_t vsize, uint32_t mweb_weight)
{
    if (vsize == 0) return CFeeRate{fee, vsize, mweb_weight};
    return CFeeRate{fee - GetMWEBFeeForWeight(mweb_weight), vsize};
}

CAmount CFeeRate::GetFee(uint32_t num_bytes, uint32_t mweb_weight) const
{
    const int64_t nSize{num_bytes};

    // Be explicit that we're converting from a double to int64_t (CAmount) here.
    // We've previously had issues with the silent double->int64_t conversion.
    CAmount nFee{static_cast<CAmount>(std::ceil(nSatoshisPerK * nSize / 1000.0))};

    if (nFee == 0 && nSize != 0) {
        if (nSatoshisPerK > 0) nFee = CAmount(1);
        if (nSatoshisPerK < 0) nFee = CAmount(-1);
    }

    const CAmount mweb_fee = GetMWEBFeeForWeight(mweb_weight);
    if (nFee > 0 && mweb_fee > std::numeric_limits<CAmount>::max() - nFee) {
        return std::numeric_limits<CAmount>::max();
    }

    return nFee + mweb_fee;
}

CAmount GetMWEBAdmissionFee(const CFeeRate& min_fee_rate, uint64_t mweb_weight)
{
    const CAmount flat_fee = GetMWEBFeeForWeight(mweb_weight);
    constexpr uint64_t max_scalable_weight{std::numeric_limits<uint32_t>::max() / MWEB_WEIGHT_TO_VBYTES};
    const CAmount scaled_fee = mweb_weight > max_scalable_weight
        ? std::numeric_limits<CAmount>::max()
        : min_fee_rate.GetFee(static_cast<uint32_t>(mweb_weight) * MWEB_WEIGHT_TO_VBYTES);
    return std::max(flat_fee, scaled_fee);
}

std::string CFeeRate::ToString(const FeeEstimateMode& fee_estimate_mode) const
{
    switch (fee_estimate_mode) {
    case FeeEstimateMode::SAT_VB: return strprintf("%d.%03d %s/vB", nSatoshisPerK / 1000, nSatoshisPerK % 1000, CURRENCY_ATOM);
    default:                      return strprintf("%d.%08d %s/kvB", nSatoshisPerK / COIN, nSatoshisPerK % COIN, CURRENCY_UNIT);
    }
}
