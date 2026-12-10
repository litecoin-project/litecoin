// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_FEERATE_H
#define BITCOIN_POLICY_FEERATE_H

#include <amount.h>
#include <serialize.h>

#include <string>

const std::string CURRENCY_UNIT = "LTC"; // One formatted unit
const std::string CURRENCY_ATOM = "sat"; // One indivisible minimum value unit

/* Used to determine type of fee estimation requested */
enum class FeeEstimateMode {
    UNSET,        //!< Use default settings based on other criteria
    ECONOMICAL,   //!< Force estimateSmartFee to use non-conservative estimates
    CONSERVATIVE, //!< Force estimateSmartFee to use conservative estimates
    BTC_KVB,      //!< Use BTC/kvB fee rate unit
    SAT_VB,       //!< Use sat/vB fee rate unit
};

/** Fee in litoshis required per unit of MWEB weight. */
static constexpr CAmount BASE_MWEB_FEE = 100;
/** Virtual bytes one unit of MWEB weight is equivalent to for fee-rate
 * purposes. Chosen so that at the default minimum relay fee rate the
 * rate-scaled charge for MWEB weight equals the flat BASE_MWEB_FEE,
 * i.e. BASE_MWEB_FEE * 1000 / DEFAULT_MIN_RELAY_TX_FEE. Pricing MWEB weight
 * as virtual bytes keeps zero-vsize MWEB-only transactions from outranking
 * every fee-paying transaction in mempool eviction (see the mempool fee-rate
 * comparators) and from bypassing a raised mempool minimum fee (see
 * GetMWEBAdmissionFee). */
static constexpr unsigned int MWEB_WEIGHT_TO_VBYTES = 100;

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

/**
 * Fee rate in satoshis per kilobyte: CAmount / kB
 */
class CFeeRate
{
private:
    CAmount nSatoshisPerK; // unit is satoshis-per-1,000-bytes
    CAmount m_nFeePaid;
    size_t m_nBytes;
    uint64_t m_weight;

public:
    /** Fee rate of 0 satoshis per kB */
    CFeeRate() : nSatoshisPerK(0) { }
    template<typename I>
    explicit CFeeRate(const I _nSatoshisPerK): nSatoshisPerK(_nSatoshisPerK) {
        // We've previously had bugs creep in from silent double->int conversion...
        static_assert(std::is_integral<I>::value, "CFeeRate should be used without floats");
    }
    /** Constructor for a fee rate in satoshis per kvB (sat/kvB). The size in bytes must not exceed (2^63 - 1).
     *
     *  Passing an nBytes value of COIN (1e8) returns a fee rate in satoshis per vB (sat/vB),
     *  e.g. (nFeePaid * 1e8 / 1e3) == (nFeePaid / 1e5),
     *  where 1e5 is the ratio to convert from BTC/kvB to sat/vB.
     *
     *  @param[in] nFeePaid  CAmount fee rate to construct with
     *  @param[in] nBytes    size_t bytes (units) to construct with
     *  @returns   fee rate
     */
    CFeeRate(const CAmount& nFeePaid, size_t nBytes_, uint64_t mweb_weight);
    /**
     * Return the fee in satoshis for the given size in bytes.
     * MWEB weight is not charged here: use GetTotalFee for the flat MWEB fee
     * or GetMWEBAdmissionFee for the charge a mempool minimum applies to it.
     */
    CAmount GetFee(size_t nBytes_) const;
    /**
     * Return the fee in satoshis for the given MWEB weight.
     */
    CAmount GetMWEBFee(uint64_t mweb_weight) const;
    /**
     * Return the fee in satoshis for the given size in bytes & MWEB weight.
     */
    CAmount GetTotalFee(size_t nBytes, uint64_t mweb_weight) const;
    /**
     * Return the fee in satoshis for a size of 1000 bytes
     */
    CAmount GetFeePerK() const { return GetFee(1000); }

    bool MeetsFeePerK(const CAmount& min_fee_per_k) const;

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

#endif //  BITCOIN_POLICY_FEERATE_H
