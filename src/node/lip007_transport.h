// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_LIP007_TRANSPORT_H
#define BITCOIN_NODE_LIP007_TRANSPORT_H

#include <netaddress.h>
#include <threadinterrupt.h>

#include <optional>
#include <set>
#include <thread>

class ArgsManager;
class ChainstateManager;

namespace lip007 {
class Service;

struct Endpoints {
    std::optional<CService> bind;
    std::set<CService> connect;
    bool Empty() const { return !bind && connect.empty(); }
};

/** Parse explicit numeric IPv4 and bracketed IPv6 endpoints without DNS or discovery. */
Endpoints ParseEndpoints(const ArgsManager& args);

/** One worker per configured instance. Owned and stopped before its service. */
class Transport {
    CThreadInterrupt m_interrupt;
    std::thread m_worker;

public:
    Transport(ChainstateManager& manager, Service& service, const Endpoints& endpoints);
    ~Transport();
    void Interrupt() { m_interrupt(); }
};

} // namespace lip007

#endif // BITCOIN_NODE_LIP007_TRANSPORT_H
