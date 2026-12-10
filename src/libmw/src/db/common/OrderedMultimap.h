#pragma once

#include <map>
#include <vector>
#include <memory>

template<typename K, typename V>
class OrderedMultimap
{
public:
    //
    // Inserts a new element with the given key and value.
    //
    void insert(const std::pair<K, std::shared_ptr<const V>>& pair)
    {
        auto iter = m_map.find(pair.first);
        if (iter != m_map.cend())
        {
            iter->second.push_back(pair.second);
        }
        else
        {
            m_map.insert({ pair.first, std::vector<std::shared_ptr<const V>>({ pair.second }) });
        }
    }

    //
    // Returns the last element with the given key.
    // If none found, returns nullptr.
    //
    std::shared_ptr<const V> find_last(const K& key) const noexcept
    {
        auto iter = m_map.find(key);
        if (iter != m_map.cend() && !iter->second.empty())
        {
            return iter->second.back();
        }

        return nullptr;
    }

    //
    // Erases the most-recently-added element with the given key.
    // 
    void erase(const K& key) noexcept
    {
        auto iter = m_map.find(key);
        if (iter != m_map.cend() && !iter->second.empty())
        {
            iter->second.resize(iter->second.size() - 1);
        }
    }

private:
    // An ordered map: the keys include sender-chosen data (e.g. MWEB output
    // IDs), and an unordered map with the standard library's fixed-seed
    // string hash would let a sender precompute keys that all land in one
    // bucket, making every insert during a chainstate flush walk the whole
    // bucket chain while cs_main is held.
    std::map<K, std::vector<std::shared_ptr<const V>>> m_map;
};