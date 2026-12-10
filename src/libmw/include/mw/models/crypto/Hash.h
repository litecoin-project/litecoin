#pragma once

// Copyright (c) 2018-2019 David Burkett
// Distributed under the MIT software license, see the accompanying
// file LICENSE or http://www.opensource.org/licenses/mit-license.php.

#include <mw/common/Macros.h>
#include <mw/common/Traits.h>
#include <mw/models/crypto/BigInteger.h>
#include <crypto/siphash.h>
#include <random.h>

#include <limits>
#include <utility>

MW_NAMESPACE

using Hash = BigInt<32>;

/** This process's random SipHash key for hashing libmw types in unordered
 * containers. Without a per-process secret, any peer can precompute values
 * (e.g. the pegin IDs of a relayed transaction) that all land in one bucket
 * of every unordered_map/unordered_set keyed by these types. */
inline const std::pair<uint64_t, uint64_t>& GetHashSeed()
{
    static const std::pair<uint64_t, uint64_t> seed{
        GetRand(std::numeric_limits<uint64_t>::max()),
        GetRand(std::numeric_limits<uint64_t>::max())};
    return seed;
}

END_NAMESPACE

namespace std
{
    template<>
    struct hash<mw::Hash>
    {
        size_t operator()(const mw::Hash& hash) const
        {
            CSipHasher hasher(mw::GetHashSeed().first, mw::GetHashSeed().second);
            hasher.Write(hash.data(), hash.size());
            return static_cast<size_t>(hasher.Finalize());
        }
    };
}

class Hashes
{
public:
    template <class T, typename SFINAE = typename std::enable_if_t<std::is_base_of<Traits::IHashable, T>::value>>
    static std::vector<mw::Hash> From(const std::vector<T>& vec_hashable) noexcept
    {
        std::vector<mw::Hash> hashes;
        std::transform(
            vec_hashable.cbegin(), vec_hashable.cend(),
            std::back_inserter(hashes),
            [](const T& hashable) { return hashable.GetHash(); });

        return hashes;
    }
};