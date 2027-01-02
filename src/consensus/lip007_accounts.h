// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_LIP007_ACCOUNTS_H
#define BITCOIN_CONSENSUS_LIP007_ACCOUNTS_H

#include <consensus/lip005_state.h>
#include <consensus/lip007.h>
#include <consensus/lip007_profile.h>
#include <serialize.h>

#include <algorithm>
#include <cstddef>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

class CBlock;
class CPubKey;

namespace lip007 {

constexpr uint64_t DEPOSIT_CONFIRMATIONS{24};
constexpr uint64_t REWARD_MATURITY{100};

struct Transfer {
    uint256 recipient;
    CAmount amount{0};
};

struct Transaction {
    uint256 id;
    uint256 owner;
    uint64_t sequence{0};
    CAmount fee{0};
    std::variant<Transfer, lip005::Request, lip005::Cancel> action;
};

/** v3 transaction format. Caller must hold an ECCVerifyHandle. */
std::optional<uint256> OwnerProgram(const CPubKey& pubkey);
std::optional<Transaction> DecodeTransaction(Span<const unsigned char> tx, const uint256& registration);

enum class Phase { ACTIVE, RETIRING, RETIRED };

struct DepositCredit {
    COutPoint outpoint;
    uint256 recipient;
    CAmount amount{0};
};

struct Settlement {
    uint256 bundle;
};

using LiveBundles = std::map<uint256, std::shared_ptr<const lip005::Bundle>>;

/** One registration in one already validated Litecoin block. Operations are
 * in transaction order. Live bundles, authorization and phase are end-of-block. */
struct PegBlock {
    uint256 registration;
    uint32_t height{0};
    uint256 previous;
    uint256 hash;
    std::vector<std::variant<DepositCredit, Settlement>> operations;
    CAmount escrow{0};
    Phase phase{Phase::ACTIVE};
    LiveBundles live;
    std::optional<uint256> authorized;
};

std::optional<PegBlock> ExtractPegBlock(const uint256& registration, uint32_t height, const CBlock& block,
                                        const lip005::State& before, const lip005::State& after);

/** Read every intervening height from a single active Litecoin snapshot. */
using PegReader = std::function<std::optional<PegBlock>(const uint256&, uint32_t)>;

struct Account {
    CAmount spendable{0};
    uint64_t sequence{0};
    std::optional<uint64_t> last_nonce;
};

struct Reservation {
    lip005::Terms terms;
    bool cancelled{false};
    std::set<uint256> covering;
    uint256 block;
    uint256 txid;
};

struct ClosedRequest {
    Reservation request;
    bool paid{false};
};

struct Reward {
    uint64_t maturity{0};
    uint256 miner;
    CAmount amount{0};
};

/** Ordered pages for the three tables whose keys are never removed. Copies
 * share the directory until a write, then detach only the pages they change.
 * Page boundaries are local and never affect traversal or journal encoding.
 * Writes invalidate iterators. Finish all edits through operator[] references
 * before copying a snapshot. Insertion preserves these references, including
 * when a transfer inserts its recipient into the sender's full page. */
template <typename Table>
class HistoryTable
{
    using Key = typename Table::key_type;
    using Entry = typename Table::value_type;
    static constexpr size_t PAGE_SIZE{64};

    struct Directory {
        std::vector<std::shared_ptr<Table>> pages;
        size_t size{0};
    };
    std::shared_ptr<Directory> m_dir;

    static const Key& KeyOf(const Entry& entry)
    {
        if constexpr (std::is_same_v<Key, Entry>) {
            return entry; // set
        } else {
            return entry.first; // map
        }
    }

    size_t Locate(const Key& key) const
    {
        const auto& pages = m_dir->pages;
        const auto it = std::lower_bound(pages.begin(), pages.end(), key, [](const auto& page, const Key& k) {
            return KeyOf(*page->rbegin()) < k;
        });
        return it == pages.end() ? pages.size() - 1 : it - pages.begin();
    }

    Table& Writable(const Key& key)
    {
        if (!m_dir) {
            m_dir = std::make_shared<Directory>();
            m_dir->pages.push_back(std::make_shared<Table>());
        } else if (m_dir.use_count() != 1) {
            m_dir = std::make_shared<Directory>(*m_dir);
        }
        auto& pages = m_dir->pages;
        const size_t index = empty() ? 0 : Locate(key);
        if (pages[index].use_count() != 1) pages[index] = std::make_shared<Table>(*pages[index]);
        auto& page = *pages[index];
        if (page.size() == PAGE_SIZE && !page.count(key)) {
            const auto right = std::make_shared<Table>();
            pages.insert(pages.begin() + index + 1, right);
            auto it = std::next(page.begin(), PAGE_SIZE / 2);
            while (it != page.end()) right->insert(right->end(), page.extract(it++));
            if (KeyOf(*page.rbegin()) < key) return *right;
        }
        return page;
    }

public:
    class const_iterator
    {
        friend class HistoryTable;
        const Directory* m_dir{nullptr};
        size_t m_page{0};
        typename Table::const_iterator m_it;

        const_iterator(const Directory* dir, size_t page, typename Table::const_iterator it)
            : m_dir(dir), m_page(page), m_it(it) {}

    public:
        using value_type = Entry;
        using difference_type = std::ptrdiff_t;
        using reference = const Entry&;
        using pointer = const Entry*;
        using iterator_category = std::forward_iterator_tag;

        const_iterator() = default;
        reference operator*() const { return *m_it; }
        pointer operator->() const { return &*m_it; }
        const_iterator& operator++()
        {
            if (++m_it == m_dir->pages[m_page]->end()) {
                if (++m_page == m_dir->pages.size()) {
                    m_dir = nullptr;
                } else {
                    m_it = m_dir->pages[m_page]->begin();
                }
            }
            return *this;
        }
        const_iterator operator++(int) { auto prev = *this; ++*this; return prev; }
        bool operator==(const const_iterator& other) const
        {
            return m_dir == other.m_dir && (!m_dir || (m_page == other.m_page && m_it == other.m_it));
        }
        bool operator!=(const const_iterator& other) const { return !(*this == other); }
    };

    size_t size() const { return m_dir ? m_dir->size : 0; }
    bool empty() const { return size() == 0; }
    const_iterator begin() const { return empty() ? end() : const_iterator{m_dir.get(), 0, m_dir->pages[0]->begin()}; }
    const_iterator end() const { return {}; }
    const_iterator find(const Key& key) const
    {
        if (empty()) return end();
        const size_t index = Locate(key);
        const Table& page = *m_dir->pages[index];
        const auto it = page.find(key);
        return it == page.end() ? end() : const_iterator{m_dir.get(), index, it};
    }
    size_t count(const Key& key) const { return find(key) != end(); }
    const auto& at(const Key& key) const
    {
        if (empty()) throw std::out_of_range("empty LIP007 history");
        return m_dir->pages[Locate(key)]->at(key);
    }

    auto& operator[](const Key& key)
    {
        const auto [it, inserted] = Writable(key).try_emplace(key);
        m_dir->size += inserted;
        return it->second;
    }

    bool Insert(Entry entry)
    {
        const bool inserted = Writable(KeyOf(entry)).insert(std::move(entry)).second;
        m_dir->size += inserted;
        return inserted;
    }

    template <typename Stream>
    void Serialize(Stream& stream) const
    {
        WriteCompactSize(stream, size());
        for (const auto& entry : *this) stream << entry;
    }
};

/** A projection is a disposable balance view, never a sidechain parent. */
struct Balances {
    uint256 registration;
    uint32_t reference_height{0};
    uint256 reference;
    Phase phase{Phase::ACTIVE};
    CAmount escrow{0};
    HistoryTable<std::map<uint256, Account>> accounts;
    std::map<uint256, Reservation> reservations;
    HistoryTable<std::map<uint256, ClosedRequest>> closed; //!< Historical metadata, excluded from supply.
    std::map<uint256, Reward> immature;
    std::map<uint64_t, std::vector<DepositCredit>> pending;
    HistoryTable<std::set<COutPoint>> deposits;
    std::map<uint64_t, std::set<uint256>> deadlines;
    LiveBundles live;
    std::optional<uint256> authorized;

    bool Balanced() const;
    bool AuthorizationMatched() const;
};

/** Retain the committed parent as undo for the entire transition. */
struct AccountState : Balances {
    uint256 id;
    uint32_t height{0};
};

/** Open a registration only when the complete proposal matches the local profile. */
std::optional<AccountState> GenesisState(const ProfileSpec& spec, const uint256& registration,
                                         const lip005::State& activation);

enum class AccountStatus {
    VALID,
    INVALID,             //!< Intrinsic block or transaction failure.
    DEFERRED,            //!< Missing or displaced Litecoin history.
    UNMATCHED_PAYMENT,   //!< Reconsider on another branch.
    UNMATCHED_APPROVAL,  //!< Projection only. May clear on expiry.
    INCONSISTENT,        //!< Stop publication and recover the local state.
};

/** After CheckWork, validate the signed body at the block's own reference.
 * Only VALID writes child. Eligibility at the observed tip is checked separately. */
[[nodiscard]] AccountStatus ConnectAccounts(const AccountState& parent, const Block& block,
                                             const PegReader& history, AccountState& child);

/** Project to the active tip without unlocking funds in the committed parent.
 * Only VALID writes projected. Even a deferred parent can have an eligible child. */
[[nodiscard]] AccountStatus ProjectAccounts(const AccountState& parent, uint32_t height, const uint256& hash,
                                             const PegReader& history, Balances& projected);

} // namespace lip007

#endif // BITCOIN_CONSENSUS_LIP007_ACCOUNTS_H
