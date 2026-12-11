// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <crypto/shrincs.h>
#include <test/data/shrincs.h>
#include <util/strencodings.h>

#include <cassert>

static void VerifySHRINCS(benchmark::Bench& bench, const char* encoded)
{
    const auto pk{ParseHex(shrincs_vectors::PUBLIC_KEY)};
    const auto message{ParseHex(shrincs_vectors::MESSAGE)};
    const auto signature{ParseHex(encoded)};
    assert(shrincs::Verify(pk, signature, message));
    bench.run([&] {
        const bool valid{shrincs::Verify(pk, signature, message)};
        ankerl::nanobench::doNotOptimizeAway(valid);
    });
}

static void SHRINCSStateful(benchmark::Bench& bench)
{
    VerifySHRINCS(bench, shrincs_vectors::STATEFUL);
}

static void SHRINCSStatefulDepth9(benchmark::Bench& bench)
{
    VerifySHRINCS(bench, shrincs_vectors::STATEFUL_DEPTH_9);
}

static void SHRINCSStateless(benchmark::Bench& bench)
{
    VerifySHRINCS(bench, shrincs_vectors::STATELESS);
}

BENCHMARK(SHRINCSStateful);
BENCHMARK(SHRINCSStatefulDepth9);
BENCHMARK(SHRINCSStateless);
