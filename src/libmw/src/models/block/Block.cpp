#include <mw/models/block/Block.h>

#include <mw/consensus/Params.h>
#include <mw/consensus/StealthSumValidator.h>
#include <mw/mmr/MMR.h>

bool mw::Block::HasValidKernelMMR() const
{
    if (m_pHeader->GetNumKernels() != m_body.GetKernels().size()) {
        return false;
    }

    MemMMR kernel_mmr;
    std::for_each(
        GetKernels().cbegin(), GetKernels().cend(),
        [&kernel_mmr](const mw::Kernel& kernel) { kernel_mmr.Add(kernel); }
    );
    return m_pHeader->GetKernelRoot() == kernel_mmr.Root();
}

std::optional<EConsensusError> mw::Block::Validate() const noexcept
{
    if (const auto structure_error = ValidateStructure()) {
        return structure_error;
    }

    return ValidateCrypto();
}

std::optional<EConsensusError> mw::Block::ValidateStructure() const noexcept
try {
    if (m_pHeader->GetNumKernels() != m_body.GetKernels().size()) {
        return EConsensusError::MMR_MISMATCH;
    }

    if (const auto body_error = m_body.ValidateStructure()) {
        return body_error;
    }

    if (GetHeight() > mw::KERNEL_LOCK_HEIGHT_GRANDFATHER_HEIGHT && m_body.GetLockHeight() > GetHeight()) {
        return EConsensusError::LOCK_HEIGHT;
    }

    if (!HasValidKernelMMR()) {
        return EConsensusError::MMR_MISMATCH;
    }

    return std::nullopt;
} catch (const std::exception&) {
    // Data that cannot even be processed for validation is invalid data.
    return EConsensusError::BAD_STATE;
}

std::optional<EConsensusError> mw::Block::ValidateCrypto() const noexcept
try {
    // The stealth sum parses and adds a curve point for every input, output
    // and stealth kernel, none of which are committed by the block hash, so
    // it belongs with the deferred checks rather than the hash-only ones.
    if (const auto stealth_error = StealthSumValidator::Validate(m_pHeader->GetStealthOffset(), m_body)) {
        return stealth_error;
    }

    return m_body.ValidateCrypto();
} catch (const std::exception&) {
    // Data that cannot even be processed for validation is invalid data.
    return EConsensusError::BAD_STATE;
}
