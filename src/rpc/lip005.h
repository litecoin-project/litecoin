// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_LIP005_H
#define BITCOIN_RPC_LIP005_H

#include <sync.h>

class CRPCTable;
class Chainstate;
extern RecursiveMutex cs_main;
class UniValue;
namespace node { struct LIP005Job; }

void RequireLIP005Ready(Chainstate& chainstate) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

node::LIP005Job ParseLIP005Job(const UniValue& value, bool proposal);

void RegisterLIP005RPCCommands(CRPCTable& table);

#endif // BITCOIN_RPC_LIP005_H
