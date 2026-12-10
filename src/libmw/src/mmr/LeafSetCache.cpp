#include <mw/mmr/LeafSet.h>
#include <mw/crypto/Hasher.h>
#include <memusage.h>

using namespace mmr;

size_t LeafSetCache::DynamicMemoryUsage() const noexcept
{
    return memusage::DynamicUsage(m_modifiedBytes);
}

void LeafSetCache::ApplyUpdates(
    const uint32_t /*file_index*/,
    const mmr::LeafIndex& nextLeafIdx,
    const std::unordered_map<uint64_t, uint8_t>& modifiedBytes)
{
    m_nextLeafIdx = nextLeafIdx;

    for (auto byte : modifiedBytes) {
        m_modifiedBytes[byte.first] = byte.second;
    }
}

void LeafSetCache::Flush(const uint32_t file_index)
{
    m_pBacked->ApplyUpdates(file_index, m_nextLeafIdx, m_modifiedBytes);
    // Release bucket storage too, so a flush can reclaim the cache budget.
    decltype(m_modifiedBytes){}.swap(m_modifiedBytes);
}

uint8_t LeafSetCache::GetByte(const uint64_t byteIdx) const
{
    auto iter = m_modifiedBytes.find(byteIdx);
    if (iter != m_modifiedBytes.cend())
    {
        return iter->second;
    }

    return m_pBacked->GetByte(byteIdx);
}

void LeafSetCache::SetByte(const uint64_t byteIdx, const uint8_t value)
{
    m_modifiedBytes[byteIdx] = value;
}