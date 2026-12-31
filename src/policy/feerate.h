// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_FEERATE_H
#define BITCOIN_POLICY_FEERATE_H

#include <consensus/amount.h>
#include <serialize.h>


#include <cstdint>
#include <string>
#include <type_traits>

const std::string CURRENCY_UNIT = "LTC"; // One formatted unit
const std::string CURRENCY_ATOM = "sat"; // One indivisible minimum value unit

/** The flat BASE_MWEB_FEE owed for a given MWEB weight. */
CAmount GetMWEBFeeForWeight(uint64_t mweb_weight);

class CFeeRate;

/**
 * The fee a mempool whose minimum fee rate is min_fee_rate charges for MWEB
 * weight: the flat fee at and below the default minimum relay fee rate, and
 * the rate applied to the weight's virtual-byte equivalent above it. Without
 * this, zero-vsize MWEB-only transactions would never owe a raised minimum.
 */
CAmount GetMWEBAdmissionFee(const CFeeRate& min_fee_rate, uint64_t mweb_weight);

/* Used to determine type of fee estimation requested */
enum class FeeEstimateMode {
    UNSET,        //!< Use default settings based on other criteria
    ECONOMICAL,   //!< Force estimateSmartFee to use non-conservative estimates
    CONSERVATIVE, //!< Force estimateSmartFee to use conservative estimates
    BTC_KVB,      //!< Use LTC/kvB fee rate unit
    SAT_VB,       //!< Use sat/vB fee rate unit
};

/**
 * Fee rate in litoshis per kilovirtualbyte: CAmount / kvB
 */
class CFeeRate
{
private:
    /** Fee rate in sat/kvB (litoshis per 1000 virtualbytes) */
    CAmount nSatoshisPerK;

public:
    /** Fee rate of 0 litoshis per kvB */
    CFeeRate() : nSatoshisPerK(0) { }
    template<typename I>
    explicit CFeeRate(const I _nSatoshisPerK): nSatoshisPerK(_nSatoshisPerK) {
        // We've previously had bugs creep in from silent double->int conversion...
        static_assert(std::is_integral<I>::value, "CFeeRate should be used without floats");
    }

    /**
     * Construct a fee rate from a fee in litoshis and a vsize in vB.
     *
     * param@[in]   nFeePaid    The fee paid by a transaction, in litoshis
     * param@[in]   num_bytes   The vsize of a transaction, in vbytes
     * param@[in]   mweb_weight The MWEB weight of a transaction
     */
    CFeeRate(const CAmount& nFeePaid, uint32_t num_bytes, uint32_t mweb_weight);
    CFeeRate(const CAmount& nFeePaid, uint32_t num_bytes) : CFeeRate(nFeePaid, num_bytes, 0) {}

    /**
     * Return the fee in litoshis for the given vsize in vbytes and MWEB weight.
     * If the calculated fee would have fractional litoshis, then the
     * returned fee will always be rounded up to the nearest litoshi.
     */
    CAmount GetFee(uint32_t num_bytes, uint32_t mweb_weight) const;
    CAmount GetFee(uint32_t num_bytes) const { return GetFee(num_bytes, 0); }

    /**
     * Return the fee in litoshis for a vsize of 1000 vbytes
     */
    CAmount GetFeePerK() const { return GetFee(1000, 0); }
    friend bool operator<(const CFeeRate& a, const CFeeRate& b) { return a.nSatoshisPerK < b.nSatoshisPerK; }
    friend bool operator>(const CFeeRate& a, const CFeeRate& b) { return a.nSatoshisPerK > b.nSatoshisPerK; }
    friend bool operator==(const CFeeRate& a, const CFeeRate& b) { return a.nSatoshisPerK == b.nSatoshisPerK; }
    friend bool operator<=(const CFeeRate& a, const CFeeRate& b) { return a.nSatoshisPerK <= b.nSatoshisPerK; }
    friend bool operator>=(const CFeeRate& a, const CFeeRate& b) { return a.nSatoshisPerK >= b.nSatoshisPerK; }
    friend bool operator!=(const CFeeRate& a, const CFeeRate& b) { return a.nSatoshisPerK != b.nSatoshisPerK; }
    CFeeRate& operator+=(const CFeeRate& a) { nSatoshisPerK += a.nSatoshisPerK; return *this; }
    std::string ToString(const FeeEstimateMode& fee_estimate_mode = FeeEstimateMode::BTC_KVB) const;

    SERIALIZE_METHODS(CFeeRate, obj) { READWRITE(obj.nSatoshisPerK); }
};

/**
 * The fee rate that the block assembler ranks a transaction by: without the flat MWEB fee.
 * MWEB-only transactions have no vsize, so their MWEB weight is used instead.
 */
CFeeRate GetMiningFeeRate(CAmount fee, uint32_t vsize, uint32_t mweb_weight);

#endif // BITCOIN_POLICY_FEERATE_H
