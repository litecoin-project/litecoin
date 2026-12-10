// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2018 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/feerate.h>

#include <tinyformat.h>

#include <algorithm>
#include <limits>

CAmount GetMWEBFeeForWeight(uint64_t mweb_weight)
{
    assert(mweb_weight <= uint64_t(std::numeric_limits<int64_t>::max()));
    if (mweb_weight > uint64_t(std::numeric_limits<CAmount>::max() / BASE_MWEB_FEE)) {
        return std::numeric_limits<CAmount>::max();
    }

    return CAmount(mweb_weight) * BASE_MWEB_FEE;
}

// MWEB weight is equivalent to MWEB_WEIGHT_TO_VBYTES virtual bytes per weight
// unit for fee-rate purposes. Saturates instead of overflowing.
static int64_t SizeWithMWEBEquivalentVBytes(int64_t size, uint64_t mweb_weight)
{
    const uint64_t max_size = uint64_t(std::numeric_limits<int64_t>::max());
    if (mweb_weight > (max_size - uint64_t(size)) / MWEB_WEIGHT_TO_VBYTES) {
        return std::numeric_limits<int64_t>::max();
    }

    return size + int64_t(mweb_weight * MWEB_WEIGHT_TO_VBYTES);
}

// Rate fees over vsize plus the MWEB weight's virtual-byte equivalent so that
// zero-vsize MWEB-only packages have a meaningful fee rate. In particular the
// rolling mempool minimum fee, which is bumped to the fee rate of evicted
// packages, must rise when fee-paying transactions are evicted by MWEB-only
// transactions, or size limiting could never price them out.
CFeeRate::CFeeRate(const CAmount& nFeePaid, size_t nBytes_, uint64_t mweb_weight)
    : m_nFeePaid(nFeePaid), m_nBytes(nBytes_), m_weight(mweb_weight)
{
    assert(nBytes_ <= uint64_t(std::numeric_limits<int64_t>::max()));
    assert(mweb_weight <= uint64_t(std::numeric_limits<int64_t>::max()));

    const int64_t nSize = SizeWithMWEBEquivalentVBytes(int64_t(nBytes_), mweb_weight);
    if (nSize > 0)
        nSatoshisPerK = nFeePaid * 1000 / nSize;
    else
        nSatoshisPerK = 0;
}

CAmount CFeeRate::GetFee(size_t nBytes_) const
{
    assert(nBytes_ <= uint64_t(std::numeric_limits<int64_t>::max()));
    int64_t nSize = int64_t(nBytes_);

    CAmount nFee = nSatoshisPerK * nSize / 1000;

    if (nFee == 0 && nSize != 0) {
        if (nSatoshisPerK > 0)
            nFee = CAmount(1);
        if (nSatoshisPerK < 0)
            nFee = CAmount(-1);
    }

    return nFee;
}

CAmount CFeeRate::GetMWEBFee(uint64_t mweb_weight) const
{
    assert(mweb_weight <= uint64_t(std::numeric_limits<int64_t>::max()));
    return GetMWEBFeeForWeight(mweb_weight);
}

CAmount CFeeRate::GetTotalFee(size_t nBytes, uint64_t mweb_weight) const
{
    const CAmount byte_fee = GetFee(nBytes);
    const CAmount mweb_fee = GetMWEBFee(mweb_weight);
    if (byte_fee > 0 && mweb_fee > std::numeric_limits<CAmount>::max() - byte_fee) {
        return std::numeric_limits<CAmount>::max();
    }

    return byte_fee + mweb_fee;
}

CAmount GetMWEBAdmissionFee(const CFeeRate& min_fee_rate, uint64_t mweb_weight)
{
    const CAmount flat_fee = GetMWEBFeeForWeight(mweb_weight);
    constexpr uint64_t max_scalable_weight{std::numeric_limits<uint32_t>::max() / MWEB_WEIGHT_TO_VBYTES};
    const CAmount scaled_fee = mweb_weight > max_scalable_weight
        ? std::numeric_limits<CAmount>::max()
        : min_fee_rate.GetFee(size_t(mweb_weight) * MWEB_WEIGHT_TO_VBYTES);
    return std::max(flat_fee, scaled_fee);
}

bool CFeeRate::MeetsFeePerK(const CAmount& min_fee_per_k) const
{
    // (mweb_weight * BASE_MWEB_FEE) litoshis are required as fee for MWEB transactions.
    // Anything beyond that can be used to calculate nSatoshisPerK.
    const CAmount mweb_fee = GetMWEBFee(m_weight);
    if (m_weight > 0 && m_nFeePaid < mweb_fee) {
        return false;
    }

    // MWEB-to-MWEB transactions don't have a size to calculate nSatoshisPerK.
    // Since we got this far, we know the transaction meets the minimum MWEB fee, so return true.
    if (m_nBytes == 0 && m_weight > 0) {
        return true;
    }

    return nSatoshisPerK >= min_fee_per_k;
}

std::string CFeeRate::ToString(const FeeEstimateMode& fee_estimate_mode) const
{
    switch (fee_estimate_mode) {
    case FeeEstimateMode::SAT_VB: return strprintf("%d.%03d %s/vB", nSatoshisPerK / 1000, nSatoshisPerK % 1000, CURRENCY_ATOM);
    default:                      return strprintf("%d.%08d %s/kvB", nSatoshisPerK / COIN, nSatoshisPerK % COIN, CURRENCY_UNIT);
    }
}
