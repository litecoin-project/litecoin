// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <consensus/lip007_accounts.h>
#include <crypto/common.h>
#include <uint256.h>

#include <cstdint>
#include <stdexcept>
#include <vector>

namespace {

constexpr uint32_t ACCOUNT_COUNT{8192};

uint256 Owner(uint32_t index)
{
    uint256 id;
    WriteLE32(id.begin(), index);
    return id;
}

lip007::Balances Populate()
{
    lip007::Balances view;
    for (uint32_t i = 1; i <= ACCOUNT_COUNT; ++i) {
        view.accounts[Owner(i)].spendable = 1;
    }
    view.escrow = ACCOUNT_COUNT;
    return view;
}

} // namespace

static void LIP007AccountPopulate(benchmark::Bench& bench)
{
    bench.batch(ACCOUNT_COUNT).unit("account").run([] {
        auto view = Populate();
        ankerl::nanobench::doNotOptimizeAway(view);
    });
}

static void LIP007AccountCopy(benchmark::Bench& bench)
{
    const auto parent = Populate();
    bench.unit("snapshot").run([&] {
        auto snapshot = parent;
        ankerl::nanobench::doNotOptimizeAway(snapshot);
    });
}

static void LIP007AccountForks(benchmark::Bench& bench)
{
    const auto parent = Populate();
    // The default reports one fork. With -asymptote, report one full batch
    // at each requested sibling count and allow RSS measurements at scale.
    const double count = bench.complexityN();
    if (count > ACCOUNT_COUNT) throw std::invalid_argument("Too many LIP007 fork owners");
    const uint32_t siblings = count >= 1 ? static_cast<uint32_t>(count) : 8;
    std::vector<lip007::Balances> forks;
    forks.reserve(siblings);
    if (count >= 1) {
        bench.unit("batch");
    } else {
        bench.batch(siblings).unit("fork");
    }
    bench.run([&] {
        // Keep all siblings alive until every fork has changed one existing account.
        for (uint32_t i = 1; i <= siblings; ++i) {
            auto& child = forks.emplace_back(parent);
            ++child.accounts[Owner(i)].sequence;
        }
        ankerl::nanobench::doNotOptimizeAway(forks);
        forks.clear();
    });
}

// Include the full balance check, even when no Litecoin event has arrived.
static void LIP007AccountProjection(benchmark::Bench& bench)
{
    lip007::AccountState parent;
    static_cast<lip007::Balances&>(parent) = Populate();
    bench.unit("projection").run([&] {
        lip007::Balances view;
        const auto status = lip007::ProjectAccounts(parent, parent.reference_height, parent.reference, {}, view);
        if (status != lip007::AccountStatus::VALID) throw std::runtime_error("LIP007 projection failed");
        ankerl::nanobench::doNotOptimizeAway(view);
    });
}

BENCHMARK(LIP007AccountProjection);
BENCHMARK(LIP007AccountPopulate);
BENCHMARK(LIP007AccountCopy);
BENCHMARK(LIP007AccountForks);
