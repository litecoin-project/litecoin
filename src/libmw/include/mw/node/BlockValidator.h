#pragma once

#include <mw/models/block/Block.h>

#include <optional>

class BlockValidator
{
public:
    BlockValidator() = default;

    static bool ValidateBlock(
        const mw::Block::CPtr& pBlock,
        const std::vector<PegInCoin>& pegInCoins,
        const std::vector<PegOutCoin>& pegOutCoins
    ) noexcept;

    /** The cheap, context-free checks: block and body structure, and that the
     * pegins and pegouts match the given coins. */
    static bool ValidateBlockStructure(
        const mw::Block::CPtr& pBlock,
        const std::vector<PegInCoin>& pegInCoins,
        const std::vector<PegOutCoin>& pegOutCoins
    ) noexcept;

    /** The expensive, context-free checks: every signature and range proof of
     * the body. Run this only after the body has been tied to the committed
     * MWEB header, so that an invented body cannot buy this work for free. */
    static bool ValidateBlockCrypto(const mw::Block::CPtr& pBlock) noexcept;

private:
    [[nodiscard]] static std::optional<EConsensusError> ValidatePegInCoins(
        const mw::Block::CPtr& pBlock,
        const std::vector<PegInCoin>& pegInCoins
    ) noexcept;

    [[nodiscard]] static std::optional<EConsensusError> ValidatePegOutCoins(
        const mw::Block::CPtr& pBlock,
        const std::vector<PegOutCoin>& pegOutCoins
    ) noexcept;
};