// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_LIP007_PROFILE_H
#define BITCOIN_CONSENSUS_LIP007_PROFILE_H

#include <uint256.h>

#include <cstdint>
#include <optional>
#include <string>

namespace lip005 { struct Register; }

namespace lip007 {

struct Profile;

/** Work parameters fixed before registration. No public defaults. */
struct ProfileParams {
    uint16_t algorithm;
    bool aux;
    uint64_t genesis_time;
    uint256 initial_target;
    uint256 limit;
    uint64_t spacing;
    uint32_t epoch;
};

/** Local sidechain rules. Litecoin itself keeps treating the commitments as opaque. */
class ProfileSpec
{
    ProfileSpec(const uint256& network, const ProfileParams& params, std::string manifest);

public:
    const uint256 network;
    const ProfileParams params;
    const std::string manifest;
    const uint256 rules;
    const uint256 genesis;

    static ProfileSpec Regtest(const uint256& network);
    static std::optional<ProfileSpec> Production(const uint256& network, const ProfileParams& params);

    bool Matches(const lip005::Register& proposal) const;
    Profile Bind(const uint256& registration) const;
};

} // namespace lip007

#endif // BITCOIN_CONSENSUS_LIP007_PROFILE_H
