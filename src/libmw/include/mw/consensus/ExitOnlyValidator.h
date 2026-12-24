#pragma once

#include <crypto/common.h>
#include <mw/models/tx/TxBody.h>

#include <algorithm>
#include <exception>
#include <optional>

namespace mw {

/** Additional rules for disclosed pegouts. Existing signature, kernel sum and
 * stealth sum validation remain mandatory. */
class ExitOnlyValidator
{
public:
    static constexpr uint8_t FEATURES = Input::STEALTH_KEY_FEATURE_BIT | Input::EXTRA_DATA_FEATURE_BIT;
    static constexpr uint8_t VERSION = 1;
    static constexpr size_t SIZE = 1 + 8 + BlindingFactor::SIZE;

    struct Opening {
        CAmount amount;
        BlindingFactor raw_blind;

        std::vector<uint8_t> Encode() const
        {
            std::vector<uint8_t> data(SIZE);
            data[0] = VERSION;
            WriteLE64(data.data() + 1, amount);
            std::copy_n(raw_blind.data(), BlindingFactor::SIZE, data.begin() + 9);
            return data;
        }

        bool Matches(const Commitment& commitment) const
        {
            try {
                return MoneyRange(amount) && raw_blind.IsValid() && Commitment::Switch(raw_blind, amount) == commitment;
            } catch (const std::exception&) {
                return false;
            }
        }
    };

    static std::optional<Opening> Decode(uint8_t features, const std::vector<uint8_t>& data)
    {
        if (features != FEATURES || data.size() != SIZE || data[0] != VERSION) {
            return std::nullopt;
        }
        const uint64_t amount = ReadLE64(data.data() + 1);
        BlindingFactor blind{data.data() + 9};
        if (amount > MAX_MONEY || !blind.IsValid()) {
            return std::nullopt;
        }
        return Opening{static_cast<CAmount>(amount), blind};
    }

    static bool CheckKernels(const TxBody& body)
    {
        for (const auto& kernel : body.GetKernels()) {
            if (kernel.HasPegIn() || !kernel.HasPegOut() || !kernel.HasStealthExcess()) {
                return false;
            }
        }
        return true;
    }

    /** An empty extension block is valid. Aggregate inputs cover every pegout
     * and fee exactly once, independent of kernel order or transaction boundaries. */
    static bool CheckStructure(const TxBody& body, CAmount available = MAX_MONEY)
    {
        if (!body.GetOutputs().empty() || body.GetInputs().empty() != body.GetKernels().empty() || !CheckKernels(body)) {
            return false;
        }

        CAmount total{0};
        for (const auto& input : body.GetInputs()) {
            const auto opening = Decode(input.GetFeatures(), input.GetExtraData());
            if (!opening || opening->amount > MAX_MONEY - total) {
                return false;
            }
            total += opening->amount;
        }

        // GetSupplyChange checks each amount and the running totals. Pegins
        // are forbidden, so the change is exactly -(pegouts + fees).
        const auto change = body.GetSupplyChange();
        return total <= available && change && *change == -total;
    }

    /** Call after tying input commitments to the coins in the UTXO set. */
    static bool CheckOpenings(const TxBody& body)
    {
        for (const auto& input : body.GetInputs()) {
            const auto opening = Decode(input.GetFeatures(), input.GetExtraData());
            if (!opening || !opening->Matches(input.GetCommitment())) {
                return false;
            }
        }
        return true;
    }
};

} // namespace mw
