// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_LIP007_SYNC_H
#define BITCOIN_NODE_LIP007_SYNC_H

#include <node/lip007_mining.h>

#include <cstdint>
#include <deque>
#include <optional>
#include <set>
#include <vector>

namespace lip007 {

/** A single v1 stream. The transport owns the socket and calls under the
 * instance lock. Send Hello() first, then flush TakeOutput() after Receive()
 * and Poll(). A false result requires dropping this connection. */
class Peer
{
public:
    /** Resume a branch on another stream. A child is supplied only after its
     * header has linked to a validated parent. */
    struct Download {
        uint256 target;
        std::optional<uint256> child;
        // A different TIP supersedes this download only for its own stream.
        bool withdrawn{false};
    };

private:
    enum class Kind : uint8_t { TIP = 1, GETHEADERS, HEADERS, GETBLOCK, BLOCK, INVTX, GETTX, TX, MISSING };

    struct Request {
        Kind kind;
        uint256 id;
        uint64_t time;
        std::vector<uint256> locator;
    };

    uint256 m_network;
    uint256 m_registration;
    bool m_ready{false};
    bool m_publish{true};
    bool m_greet{false};
    bool m_failed{false};
    bool m_reply_pending{false};
    Bytes m_in;
    Bytes m_out;
    std::optional<uint64_t> m_opened;
    std::optional<Request> m_request;
    std::optional<uint256> m_announced;
    std::optional<uint256> m_remote_tip;
    std::optional<uint256> m_target;
    std::optional<Download> m_unavailable;
    std::optional<uint256> m_latest;
    std::optional<uint256> m_anchor;
    std::deque<uint256> m_download;
    std::optional<uint256> m_deferred;
    std::deque<uint256> m_tx;
    std::optional<uint256> m_missing_tx;
    std::set<uint256> m_seen;
    std::optional<uint64_t> m_inventory;

    static bool ValidSize(Kind kind, size_t size);
    void ClearDownload();
    bool Send(Kind kind, Span<const unsigned char> payload);
    bool ServeHeaders(Span<const unsigned char> payload, const Chain& chain);
    bool ReadHeaders(Span<const unsigned char> payload, const Chain& chain);
    bool Handle(Kind kind, Span<const unsigned char> payload, Chain& chain, Mining& mining,
                const LitecoinSnapshot& snapshot, uint64_t now);
    bool Advance(Chain& chain, Mining& mining, const LitecoinSnapshot& snapshot, uint64_t now,
                 const std::set<uint256>& handoffs);

public:
    // A retained target seeds the download. RemoteTip() still requires this peer's own TIP.
    Peer(const uint256& network, const uint256& registration, std::optional<uint256> resume_target = std::nullopt);
    Bytes Hello() const;
    bool Ready() const { return m_ready && !m_failed; }
    // Keep the last announcement even if validation (including RPC submissions)
    // satisfies the request before the transport next inspects the session.
    const std::optional<uint256>& RemoteTip() const { return m_remote_tip; }
    const std::optional<uint256>& Target() const { return m_target; }
    std::optional<uint256> DeferredTarget() const { return m_deferred ? m_target : std::nullopt; }
    void YieldDroppedProof(const Chain& chain);
    std::optional<Download> TakeUnavailable(bool disconnected);
    bool Resume(const Download& download);
    std::optional<uint256> TakeMissingTransaction(bool disconnected);
    bool RetryTransaction(const uint256& id);
    // Two outbound peers may need one TIP to bootstrap. That greeting
    // never enables inventory exchange, transaction admission or relay.
    void SetPublishing(bool publish, bool greet = false) { m_publish = publish; m_greet = greet; }
    bool Complete() const { return Ready() && m_in.empty() && !m_request; }
    [[nodiscard]] bool Receive(Span<const unsigned char> chunk, Chain& chain, Mining& mining,
                               const LitecoinSnapshot& snapshot, uint64_t now, const std::set<uint256>& handoffs = {});
    [[nodiscard]] bool Poll(Chain& chain, Mining& mining, const LitecoinSnapshot& snapshot, uint64_t now,
                            const std::set<uint256>& handoffs = {});
    Bytes TakeOutput();
};

} // namespace lip007

#endif // BITCOIN_NODE_LIP007_SYNC_H
