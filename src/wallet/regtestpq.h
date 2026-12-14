// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_REGTESTPQ_H
#define BITCOIN_WALLET_REGTESTPQ_H

#include <script/regtest_pq.h>
#include <script/script.h>

#include <vector>

namespace wallet {
class CWallet;

namespace pq {
/** Public v4 hybrid commitment, including both verification keys. */
struct Key {
    regtest_pq::WireFormat format;
    std::vector<unsigned char> pk;
    std::vector<unsigned char> xonly;
    CScript script;
};

/** Check the tagged public bundle and derive its script. */
Key ParseKey(const std::vector<unsigned char>& bundle);

/** Create a random encrypted pair and watch its script. Caller holds cs_wallet. */
Key Generate(CWallet& wallet, uint8_t suite);

/** Return public records for this wallet, including while locked. */
std::vector<Key> List(CWallet& wallet);

/** Verify both private keys against a wallet-owned destination. */
void CheckDestination(CWallet& wallet, const Key& key);

/** Sign a regtest v4 input and check both signatures before returning. */
CScriptWitness Sign(CWallet& wallet, const Key& key, const uint256& sighash);
} // namespace pq
} // namespace wallet

#endif // BITCOIN_WALLET_REGTESTPQ_H
