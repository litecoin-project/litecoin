// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PRIMITIVES_TRANSACTION_H
#define BITCOIN_PRIMITIVES_TRANSACTION_H

#include <consensus/amount.h>
#include <prevector.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>

#include <mweb/mweb_models.h>

#include <cstddef>
#include <cstdint>
#include <ios>
#include <limits>
#include <optional>
#include <memory>
#include <string>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

/**
 * A flag that is ORed into the protocol version to designate that a transaction
 * should be (un)serialized without witness data.
 * Make sure that this does not collide with any of the values in `version.h`
 * or with `ADDRV2_FORMAT`.
 */
static const int SERIALIZE_TRANSACTION_NO_WITNESS = 0x40000000;
static const int SERIALIZE_NO_MWEB = 0x20000000;

/** An outpoint - a combination of a transaction hash and an index n into its vout */
class COutPoint
{
public:
    uint256 hash;
    uint32_t n;

    static constexpr uint32_t NULL_INDEX = std::numeric_limits<uint32_t>::max();

    COutPoint(): n(NULL_INDEX) { }
    COutPoint(const uint256& hashIn, uint32_t nIn): hash(hashIn), n(nIn) { }

    SERIALIZE_METHODS(COutPoint, obj) { READWRITE(obj.hash, obj.n); }

    void SetNull() { hash.SetNull(); n = NULL_INDEX; }
    bool IsNull() const { return (hash.IsNull() && n == NULL_INDEX); }

    friend bool operator<(const COutPoint& a, const COutPoint& b)
    {
        int cmp = a.hash.Compare(b.hash);
        return cmp < 0 || (cmp == 0 && a.n < b.n);
    }

    friend bool operator==(const COutPoint& a, const COutPoint& b)
    {
        return (a.hash == b.hash && a.n == b.n);
    }

    friend bool operator!=(const COutPoint& a, const COutPoint& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
};

/** An input of a transaction.  It contains the location of the previous
 * transaction's output that it claims and a signature that matches the
 * output's public key.
 */
class CTxIn
{
public:
    COutPoint prevout;
    CScript scriptSig;
    uint32_t nSequence;
    CScriptWitness scriptWitness; //!< Only serialized through CTransaction

    /**
     * Setting nSequence to this value for every input in a transaction
     * disables nLockTime/IsFinalTx().
     * It fails OP_CHECKLOCKTIMEVERIFY/CheckLockTime() for any input that has
     * it set (BIP 65).
     * It has SEQUENCE_LOCKTIME_DISABLE_FLAG set (BIP 68/112).
     */
    static const uint32_t SEQUENCE_FINAL = 0xffffffff;
    /**
     * This is the maximum sequence number that enables both nLockTime and
     * OP_CHECKLOCKTIMEVERIFY (BIP 65).
     * It has SEQUENCE_LOCKTIME_DISABLE_FLAG set (BIP 68/112).
     */
    static const uint32_t MAX_SEQUENCE_NONFINAL{SEQUENCE_FINAL - 1};

    // Below flags apply in the context of BIP 68. BIP 68 requires the tx
    // version to be set to 2, or higher.
    /**
     * If this flag is set, CTxIn::nSequence is NOT interpreted as a
     * relative lock-time.
     * It skips SequenceLocks() for any input that has it set (BIP 68).
     * It fails OP_CHECKSEQUENCEVERIFY/CheckSequence() for any input that has
     * it set (BIP 112).
     */
    static const uint32_t SEQUENCE_LOCKTIME_DISABLE_FLAG = (1U << 31);

    /**
     * If CTxIn::nSequence encodes a relative lock-time and this flag
     * is set, the relative lock-time has units of 512 seconds,
     * otherwise it specifies blocks with a granularity of 1. */
    static const uint32_t SEQUENCE_LOCKTIME_TYPE_FLAG = (1 << 22);

    /**
     * If CTxIn::nSequence encodes a relative lock-time, this mask is
     * applied to extract that lock-time from the sequence field. */
    static const uint32_t SEQUENCE_LOCKTIME_MASK = 0x0000ffff;

    /**
     * In order to use the same number of bits to encode roughly the
     * same wall-clock duration, and because blocks are naturally
     * limited to occur every 600s on average, the minimum granularity
     * for time-based relative lock-time is fixed at 512 seconds.
     * Converting from CTxIn::nSequence to seconds is performed by
     * multiplying by 512 = 2^9, or equivalently shifting up by
     * 9 bits. */
    static const int SEQUENCE_LOCKTIME_GRANULARITY = 9;

    CTxIn()
    {
        nSequence = SEQUENCE_FINAL;
    }

    explicit CTxIn(COutPoint prevoutIn, CScript scriptSigIn=CScript(), uint32_t nSequenceIn=SEQUENCE_FINAL);
    CTxIn(uint256 hashPrevTx, uint32_t nOut, CScript scriptSigIn=CScript(), uint32_t nSequenceIn=SEQUENCE_FINAL);

    SERIALIZE_METHODS(CTxIn, obj) { READWRITE(obj.prevout, obj.scriptSig, obj.nSequence); }

    friend bool operator==(const CTxIn& a, const CTxIn& b)
    {
        return (a.prevout   == b.prevout &&
                a.scriptSig == b.scriptSig &&
                a.nSequence == b.nSequence);
    }

    friend bool operator!=(const CTxIn& a, const CTxIn& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
};

/** An output of a transaction.  It contains the public key that the next input
 * must be able to sign with to claim it.
 */
class CTxOut
{
public:
    CAmount nValue;
    CScript scriptPubKey;

    CTxOut()
    {
        SetNull();
    }

    CTxOut(const CAmount& nValueIn, CScript scriptPubKeyIn);

    SERIALIZE_METHODS(CTxOut, obj) { READWRITE(obj.nValue, obj.scriptPubKey); }

    void SetNull()
    {
        nValue = -1;
        scriptPubKey.clear();
    }

    bool IsNull() const
    {
        return (nValue == -1);
    }

    friend bool operator==(const CTxOut& a, const CTxOut& b)
    {
        return (a.nValue       == b.nValue &&
                a.scriptPubKey == b.scriptPubKey);
    }

    friend bool operator!=(const CTxOut& a, const CTxOut& b)
    {
        return !(a == b);
    }

    std::string ToString() const;
};

class CTransaction;

class AnyOutputID
{
    std::variant<COutPoint, mw::Hash> m_value;

public:
    AnyOutputID() = default;
    AnyOutputID(COutPoint outpoint) : m_value(std::move(outpoint)) {}
    AnyOutputID(mw::Hash hash) : m_value(std::move(hash)) {}

    bool operator==(const AnyOutputID& id) const noexcept { return id.m_value == m_value; }
    bool operator==(const COutPoint& outpoint) const noexcept { return IsOutPoint() && ToOutPoint() == outpoint; }
    bool operator==(const mw::Hash& mweb_hash) const noexcept { return IsMWEB() && ToMWEB() == mweb_hash; }
    bool operator<(const AnyOutputID& id) const noexcept { return m_value < id.m_value; }

    bool IsOutPoint() const noexcept { return std::holds_alternative<COutPoint>(m_value); }
    bool IsMWEB() const noexcept { return std::holds_alternative<mw::Hash>(m_value); }

    const mw::Hash& ToMWEB() const noexcept
    {
        assert(IsMWEB());
        return std::get<mw::Hash>(m_value);
    }

    const COutPoint& ToOutPoint() const noexcept
    {
        assert(IsOutPoint());
        return std::get<COutPoint>(m_value);
    }

    std::string ToString() const noexcept
    {
        if (IsMWEB()) {
            return ToMWEB().ToHex();
        } else {
            const COutPoint& outpoint = ToOutPoint();
            return outpoint.hash.ToString() + ":" + std::to_string(outpoint.n);
        }
    }
};

/// <summary>
/// A transaction input that could either be an MWEB input hash or a canonical CTxIn.
/// </summary>
class AnyInput
{
public:
    AnyInput() = default;
    AnyInput(mw::Hash output_id)
        : m_input(std::move(output_id)) {}
    AnyInput(CTxIn txin)
        : m_input(std::move(txin)) {}

    bool IsMWEB() const noexcept { return std::holds_alternative<mw::Hash>(m_input); }

    const mw::Hash& ToMWEB() const noexcept
    {
        assert(IsMWEB());
        return std::get<mw::Hash>(m_input);
    }

    const CTxIn& GetTxIn() const noexcept
    {
        assert(!IsMWEB());
        return std::get<CTxIn>(m_input);
    }

    AnyOutputID GetID() const noexcept
    {
        return IsMWEB() ? AnyOutputID{ToMWEB()} : AnyOutputID{GetTxIn().prevout};
    }

    std::string ToString() const
    {
        return IsMWEB() ? ToMWEB().ToHex() : strprintf("%s:%d", GetTxIn().prevout.hash.ToString(), GetTxIn().prevout.n);
    }

private:
    std::variant<CTxIn, mw::Hash> m_input;
};

/// <summary>
/// A transaction output that could either be an MWEB output ID or a canonical CTxOut.
/// </summary>
class AnyOutput
{
    std::variant<std::pair<COutPoint, CTxOut>, mw::Output> m_output;

public:
    AnyOutput() = default;
    AnyOutput(mw::Output output)
        : m_output(std::move(output)) {}
    AnyOutput(COutPoint outpoint, CTxOut txout)
        : m_output(std::make_pair(std::move(outpoint), std::move(txout))) {}

    bool IsMWEB() const noexcept { return std::holds_alternative<mw::Output>(m_output); }

    AnyOutputID GetID() const noexcept { return IsMWEB() ? AnyOutputID(ToMWEBOutputID()) : AnyOutputID(ToOutPoint()); }

    std::string ToString() const
    {
        return IsMWEB() ? ToMWEBOutputID().ToHex() : GetTxOut().ToString();
    }

    const mw::Hash& ToMWEBOutputID() const noexcept
    {
        assert(IsMWEB());
        return std::get<mw::Output>(m_output).GetOutputID();
    }

    const mw::Output& ToMWEBOutput() const noexcept
    {
        assert(IsMWEB());
        return std::get<mw::Output>(m_output);
    }

    const COutPoint& ToOutPoint() const noexcept
    {
        assert(!IsMWEB());
        return std::get<std::pair<COutPoint, CTxOut>>(m_output).first;
    }

    const CTxOut& GetTxOut() const noexcept
    {
        assert(!IsMWEB());
        return std::get<std::pair<COutPoint, CTxOut>>(m_output).second;
    }

    const CScript& GetScriptPubKey() const noexcept
    {
        assert(!IsMWEB());
        return GetTxOut().scriptPubKey;
    }
};

struct CMutableTransaction;

/**
 * Upper bound on the number of witness stack items accepted when deserializing
 * a transaction, and on the total accepted across a vector of transactions
 * (a block, blocktxn or cmpctblock message). Each serialized item costs at
 * least one byte of witness data, which is one weight unit, so a transaction
 * (or block) with more items than MAX_BLOCK_WEIGHT can never be valid. The
 * bound matters because an empty item is one byte on the wire but ~24 bytes
 * in memory: without it, a single 32 MB message of empty items could allocate
 * well over 1 GiB before any size or policy check runs.
 */
static constexpr size_t MAX_WITNESS_ITEMS_PER_TX{4000000};

/**
 * Deserialize one input's witness stack, drawing the item count from a shared
 * budget so that the memory allocated for a transaction's witness items is
 * bounded before the items are read.
 */
template<typename Stream>
void UnserializeWitnessStack(Stream& s, std::vector<std::vector<unsigned char>>& stack, size_t& witness_item_budget)
{
    stack.clear();
    size_t size = ReadCompactSize(s);
    if (size > witness_item_budget) {
        throw std::ios_base::failure("Too many witness items");
    }
    witness_item_budget -= size;
    size_t allocated = 0;
    while (allocated < size) {
        // Mirror VectorFormatter::Unser: never allocate more than a 5 MiB
        // batch ahead of the data actually in the stream.
        allocated = std::min(size, std::max(allocated + MAX_VECTOR_ALLOCATE / sizeof(std::vector<unsigned char>), 2 * allocated));
        stack.reserve(allocated);
        while (stack.size() < allocated) {
            stack.emplace_back();
            s >> stack.back();
        }
    }
}

/** Number of witness stack items carried by a transaction, across all inputs. */
template<typename TxType>
size_t CountWitnessItems(const TxType& tx)
{
    size_t items{0};
    for (const auto& txin : tx.vin) {
        items += txin.scriptWitness.stack.size();
    }
    return items;
}

/** Number of MWEB peg-outs carried by a transaction, across all kernels. */
template<typename TxType>
size_t CountMWEBPegouts(const TxType& tx)
{
    if (tx.mweb_tx.IsNull()) {
        return 0;
    }
    size_t pegouts{0};
    for (const mw::Kernel& kernel : tx.mweb_tx.m_transaction->GetKernels()) {
        pegouts += kernel.GetPegOuts().size();
    }
    return pegouts;
}

/**
 * Formatter wrapping a transaction formatter that bounds the total number of
 * witness stack items and MWEB peg-outs across the vector being deserialized.
 * A VectorFormatter reuses one formatter object for every element, so the
 * running totals cover the whole vector (e.g. all transactions of a block).
 */
template <typename TxFormatter>
struct TxWitnessLimitFormatter
{
    size_t m_witness_items{0};
    size_t m_mweb_pegouts{0};
    TxFormatter m_formatter;

    template<typename Stream, typename TxType>
    void Ser(Stream& s, const TxType& tx) { m_formatter.Ser(s, tx); }

    template<typename Stream, typename TxType>
    void Unser(Stream& s, TxType& tx)
    {
        m_formatter.Unser(s, tx);
        m_witness_items += CountWitnessItems(*tx);
        if (m_witness_items > MAX_WITNESS_ITEMS_PER_TX) {
            throw std::ios_base::failure("Too many witness items");
        }
        m_mweb_pegouts += CountMWEBPegouts(*tx);
        if (m_mweb_pegouts > mw::MAX_BLOCK_PEGOUTS) {
            throw std::ios_base::failure("Too many MWEB pegouts");
        }
    }
};

/**
 * Basic transaction serialization format:
 * - int32_t nVersion
 * - std::vector<CTxIn> vin
 * - std::vector<CTxOut> vout
 * - uint32_t nLockTime
 *
 * Extended transaction serialization format:
 * - int32_t nVersion
 * - unsigned char dummy = 0x00
 * - unsigned char flags (!= 0)
 * - std::vector<CTxIn> vin
 * - std::vector<CTxOut> vout
 * - if (flags & 1):
 *   - CScriptWitness scriptWitness; (deserialized into CTxIn)
 * - uint32_t nLockTime
 */
template<typename Stream, typename TxType>
inline void UnserializeTransaction(TxType& tx, Stream& s) {
    const bool fAllowWitness = !(s.GetVersion() & SERIALIZE_TRANSACTION_NO_WITNESS);
    const bool fAllowMWEB = !(s.GetVersion() & SERIALIZE_NO_MWEB);

    s >> tx.nVersion;
    unsigned char flags = 0;
    tx.vin.clear();
    tx.vout.clear();
    // Optional fields must not survive when a transaction object is reused.
    tx.mweb_tx.SetNull();
    tx.m_hogEx = false;
    /* Try to read the vin. In case the dummy is there, this will be read as an empty vector. */
    s >> tx.vin;
    if (tx.vin.size() == 0 && fAllowWitness) {
        /* We read a dummy or an empty vin. */
        s >> flags;
        if (flags != 0) {
            s >> tx.vin;
            s >> tx.vout;
        }
    } else {
        /* We read a non-empty vin. Assume a normal vout follows. */
        s >> tx.vout;
    }
    if ((flags & 1) && fAllowWitness) {
        /* The witness flag is present, and we support witnesses. */
        flags ^= 1;
        size_t witness_item_budget{MAX_WITNESS_ITEMS_PER_TX};
        for (size_t i = 0; i < tx.vin.size(); i++) {
            UnserializeWitnessStack(s, tx.vin[i].scriptWitness.stack, witness_item_budget);
        }
        if (!tx.HasWitness()) {
            /* It's illegal to encode witnesses when all witness stacks are empty. */
            throw std::ios_base::failure("Superfluous witness record");
        }
    }
    if ((flags & 8) && fAllowMWEB) {
        /* The MWEB flag is present, and we support MWEB. */
        flags ^= 8;

        s >> tx.mweb_tx;
        if (tx.mweb_tx.IsNull()) {
            if (tx.vout.empty()) {
                /* It's illegal to include a HogEx with no outputs. */
                throw std::ios_base::failure("Missing HogEx output");
            }

            /* If the MWEB flag is set, but there are no MWEB txs, assume HogEx txn. */
            tx.m_hogEx = true;
        }
    }
    if (flags) {
        /* Unknown flag in the serialization */
        throw std::ios_base::failure("Unknown transaction optional data");
    }
    s >> tx.nLockTime;
}

template<typename Stream, typename TxType>
inline void SerializeTransaction(const TxType& tx, Stream& s) {
    const bool fAllowWitness = !(s.GetVersion() & SERIALIZE_TRANSACTION_NO_WITNESS);
    const bool fAllowMWEB = !(s.GetVersion() & SERIALIZE_NO_MWEB);

    s << tx.nVersion;
    unsigned char flags = 0;
    // Consistency check
    if (fAllowWitness) {
        /* Check whether witnesses need to be serialized. */
        if (tx.HasWitness()) {
            flags |= 1;
        }
    }
    if (fAllowMWEB) {
        if (tx.m_hogEx || !tx.mweb_tx.IsNull()) {
            flags |= 8;
        }
    }

    if (flags) {
        /* Use extended format in case witnesses are to be serialized. */
        std::vector<CTxIn> vinDummy;
        s << vinDummy;
        s << flags;
    }
    s << tx.vin;
    s << tx.vout;
    if (flags & 1) {
        for (size_t i = 0; i < tx.vin.size(); i++) {
            s << tx.vin[i].scriptWitness.stack;
        }
    }
    if (flags & 8) {
        s << tx.mweb_tx;
    }
    s << tx.nLockTime;
}


/** The basic transaction that is broadcasted on the network and contained in
 * blocks.  A transaction can contain multiple inputs and outputs.
 */
class CTransaction
{
public:
    // Default transaction version.
    static constexpr int32_t CURRENT_VERSION = 2;

    // The local variables are made const to prevent unintended modification
    // without updating the cached hash value. However, CTransaction is not
    // actually immutable; deserialization and assignment are implemented,
    // and bypass the constness. This is safe, as they update the entire
    // structure, including the hash.
    const std::vector<CTxIn> vin;
    const std::vector<CTxOut> vout;
    const int32_t nVersion;
    const uint32_t nLockTime;
    const MWEB::Tx mweb_tx;

    /** Memory only. */
    const bool m_hogEx;

private:
    /** Memory only. */
    const uint256 hash;
    const uint256 m_witness_hash;

    uint256 ComputeHash() const;
    uint256 ComputeWitnessHash() const;

public:
    /** Convert a CMutableTransaction into a CTransaction. */
    explicit CTransaction(const CMutableTransaction& tx);
    explicit CTransaction(CMutableTransaction&& tx);

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        SerializeTransaction(*this, s);
    }

    /** This deserializing constructor is provided instead of an Unserialize method.
     *  Unserialize is not possible, since it would require overwriting const fields. */
    template <typename Stream>
    CTransaction(deserialize_type, Stream& s) : CTransaction(CMutableTransaction(deserialize, s)) {}

    bool IsNull() const {
        return vin.empty() && vout.empty();
    }

    const uint256& GetHash() const { return hash; }
    const uint256& GetWitnessHash() const { return m_witness_hash; };

    /** The witness hash this transaction has in a block, i.e. with any
     *  relay-only MWEB payload stripped. Equal to GetWitnessHash() for
     *  transactions without an attached MWEB payload. */
    uint256 GetBlockWitnessHash() const;

    // Return sum of txouts.
    CAmount GetValueOut() const;

    /**
     * Get the total transaction size in bytes, including witness data.
     * "Total Size" defined in BIP141 and BIP144.
     * @return Total transaction size in bytes
     */
    unsigned int GetTotalSize() const;

    bool IsCoinBase() const
    {
        return (vin.size() == 1 && vin[0].prevout.IsNull());
    }

    friend bool operator==(const CTransaction& a, const CTransaction& b)
    {
        return a.hash == b.hash;
    }

    friend bool operator!=(const CTransaction& a, const CTransaction& b)
    {
        return a.hash != b.hash;
    }

    std::string ToString() const;

    bool HasWitness() const
    {
        for (size_t i = 0; i < vin.size(); i++) {
            if (!vin[i].scriptWitness.IsNull()) {
                return true;
            }
        }
        return false;
    }

    bool HasMWEBTx() const noexcept { return !mweb_tx.IsNull(); }
    bool IsHogEx() const noexcept { return m_hogEx; }

    /// <summary>
    /// Determines whether the transaction is strictly MWEB-to-MWEB, with no canonical transaction data.
    /// </summary>
    /// <returns>True if the tx is MWEB-to-MWEB only.</returns>
    bool IsMWEBOnly() const noexcept { return HasMWEBTx() && vin.empty() && vout.empty(); }

    /// <summary>
    /// Builds a vector of CTxInputs, starting with the canonical inputs (CTxIn), followed by the MWEB input hashes.
    /// </summary>
    /// <returns>A vector of all of the transaction's inputs.</returns>
    std::vector<AnyInput> GetInputs() const noexcept;

    /// <summary>
    /// Checks for the existence of an output with the provided index.
    /// </summary>
    /// <param name="idx">The output index.</param>
    /// <returns>True if a matching output belongs to this transaction. Otherwise, false.</returns>
    bool HasOutput(const AnyOutputID& idx) const noexcept;

    /// <summary>
    /// Constructs an AnyOutput for the specified canonical output.
    /// </summary>
    /// <param name="index">The index of the CTxOut. This must be a valid index.</param>
    /// <returns>The AnyOutput object.</returns>
    AnyOutput GetOutput(const size_t index) const noexcept;

    /// <summary>
    /// Constructs an AnyOutput for the specified output.
    /// </summary>
    /// <param name="idx">The index of the output. This could either be an output ID or a valid canonical output index.</param>
    /// <returns>The AnyOutput object.</returns>
    AnyOutput GetOutput(const AnyOutputID& idx) const noexcept;

    /// <summary>
    /// Builds a vector of CTxOutputs, starting with the canonical outputs (CTxOut), followed by the MWEB output IDs.
    /// </summary>
    /// <returns>A vector of all of the transaction's outputs.</returns>
    std::vector<AnyOutput> GetOutputs() const noexcept;
};

/** A mutable version of CTransaction. */
struct CMutableTransaction
{
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    int32_t nVersion;
    uint32_t nLockTime;
    mw::MutableTx mweb_tx;

    /** Memory only. */
    bool m_hogEx{false};

    explicit CMutableTransaction();
    explicit CMutableTransaction(const CTransaction& tx);

    template <typename Stream>
    inline void Serialize(Stream& s) const {
        SerializeTransaction(*this, s);
    }


    template <typename Stream>
    inline void Unserialize(Stream& s) {
        UnserializeTransaction(*this, s);
    }

    template <typename Stream>
    CMutableTransaction(deserialize_type, Stream& s) {
        Unserialize(s);
    }

    /** Compute the hash of this CMutableTransaction. This is computed on the
     * fly, as opposed to GetHash() in CTransaction, which uses a cached result.
     */
    uint256 GetHash() const;

    bool HasWitness() const
    {
        for (size_t i = 0; i < vin.size(); i++) {
            if (!vin[i].scriptWitness.IsNull()) {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Builds a vector of AnyInput values, starting with the canonical inputs (CTxIn), followed by the MWEB input hashes.
    /// </summary>
    /// <returns>A vector of all of the transaction's inputs.</returns>
    std::vector<AnyInput> GetInputs() const noexcept;

    ///// <summary>
    ///// Builds a vector of AnyOutput values, starting with the canonical outputs (CTxOut), followed by the MWEB outputs.
    ///// </summary>
    ///// <returns>A vector of all of the transaction's outputs.</returns>
    //std::vector<AnyOutput> GetOutputs() const noexcept;
};

typedef std::shared_ptr<const CTransaction> CTransactionRef;
static inline CTransactionRef MakeTransactionRef() { return std::make_shared<const CTransaction>(CMutableTransaction()); }
template <typename Tx> static inline CTransactionRef MakeTransactionRef(Tx&& txIn) { return std::make_shared<const CTransaction>(std::forward<Tx>(txIn)); }

template <typename Stream>
void Unserialize(Stream& is, std::shared_ptr<const CTransaction>& p)
{
    p = std::make_shared<const CTransaction>(deserialize, is);
}

/** A generic txid reference (txid or wtxid). */
class GenTxid
{
    bool m_is_wtxid;
    uint256 m_hash;
    GenTxid(bool is_wtxid, const uint256& hash) : m_is_wtxid(is_wtxid), m_hash(hash) {}

public:
    static GenTxid Txid(const uint256& hash) { return GenTxid{false, hash}; }
    static GenTxid Wtxid(const uint256& hash) { return GenTxid{true, hash}; }
    bool IsWtxid() const { return m_is_wtxid; }
    const uint256& GetHash() const { return m_hash; }
    friend bool operator==(const GenTxid& a, const GenTxid& b) { return a.m_is_wtxid == b.m_is_wtxid && a.m_hash == b.m_hash; }
    friend bool operator<(const GenTxid& a, const GenTxid& b) { return std::tie(a.m_is_wtxid, a.m_hash) < std::tie(b.m_is_wtxid, b.m_hash); }
};

#endif // BITCOIN_PRIMITIVES_TRANSACTION_H
