// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SHRINCS_H
#define BITCOIN_CRYPTO_SHRINCS_H

#include <span.h>

#include <cstddef>

namespace shrincs {
inline constexpr size_t PUBLIC_KEY_SIZE{48};
inline constexpr size_t MIN_SIGNATURE_SIZE{548};
inline constexpr size_t MAX_SIGNATURE_SIZE{5777};

/** Experimental SHRINCS v0.2.0 verification for a 32-byte message and empty context. */
bool Verify(Span<const unsigned char> public_key, Span<const unsigned char> signature, Span<const unsigned char> message);
} // namespace shrincs

#endif // BITCOIN_CRYPTO_SHRINCS_H
