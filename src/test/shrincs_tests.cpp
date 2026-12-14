// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <chainparams.h>
#include <chainparamsbase.h>
#include <crypto/shrincs.h>
#include <hash.h>
#include <script/interpreter.h>
#include <test/data/shrincs.h>
#include <util/strencodings.h>
#include <util/system.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <vector>

BOOST_AUTO_TEST_SUITE(shrincs_tests)

BOOST_AUTO_TEST_CASE(regtest_only)
{
    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    BOOST_CHECK(!CreateChainParams(args, CBaseChainParams::REGTEST)->GetConsensus().regtest_shrincs);
    args.ForceSetArg("-regtestshrincs", "1");
    BOOST_CHECK(CreateChainParams(args, CBaseChainParams::REGTEST)->GetConsensus().regtest_shrincs);
    for (const auto& network : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::SIGNET}) {
        BOOST_CHECK_THROW(CreateChainParams(args, network), std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE(regtest_pq_isolation)
{
    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    args.ForceSetArg("-regtestshrincs", "1");
    BOOST_CHECK(!CreateChainParams(args, CBaseChainParams::REGTEST)->GetConsensus().regtest_pq);
    args.ForceSetArg("-regtestpq", "1");
    for (const auto& network : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::SIGNET}) {
        BOOST_CHECK_THROW(CreateChainParams(args, network), std::runtime_error);
    }
#ifdef ENABLE_REGTEST_PQ
    BOOST_CHECK(CreateChainParams(args, CBaseChainParams::REGTEST)->GetConsensus().regtest_pq);
#else
    BOOST_CHECK_THROW(CreateChainParams(args, CBaseChainParams::REGTEST), std::runtime_error);
#endif

    constexpr unsigned int off{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_REGTEST_SHRINCS};
    constexpr unsigned int on{off | SCRIPT_VERIFY_REGTEST_PQ};
    const CScript output{CScript() << OP_4 << std::vector<unsigned char>(32, 1)};
    const BaseSignatureChecker checker;
    CScriptWitness witness;
    ScriptError err;
    BOOST_CHECK(VerifyScript({}, output, &witness, off, checker, &err));
    BOOST_CHECK(!VerifyScript({}, output, &witness, on, checker, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_REGTEST_PQ_SIG);
    BOOST_CHECK_EQUAL(CountWitnessSigOps({}, output, &witness, off), 0U);
    BOOST_CHECK(VerifyScript({}, CScript() << OP_4 << std::vector<unsigned char>(31, 1), &witness, on, checker, &err));
    const CScript wrapped{CScript() << OP_HASH160 << ToByteVector(Hash160(output)) << OP_EQUAL};
    const CScript script_sig{CScript() << ToByteVector(output)};
    BOOST_CHECK(VerifyScript(script_sig, wrapped, &witness, on, checker, &err));
    BOOST_CHECK_EQUAL(CountWitnessSigOps(script_sig, wrapped, &witness, on), 0U);
}

BOOST_AUTO_TEST_CASE(regtest_pq_group_scope)
{
    constexpr unsigned int off{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS};
    constexpr unsigned int on{off | SCRIPT_VERIFY_REGTEST_PQ};
    const CScript output{CScript() << OP_5 << std::vector<unsigned char>(32, 7)};
    const BaseSignatureChecker checker;
    CScriptWitness witness;
    ScriptError err;
    BOOST_CHECK(VerifyScript({}, output, &witness, off, checker, &err));
    BOOST_CHECK(!VerifyScript({}, output, &witness, on, checker, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_REGTEST_PQ_SIG);
    BOOST_CHECK_EQUAL(CountWitnessSigOps({}, output, &witness, off), 0U);
    BOOST_CHECK_EQUAL(CountWitnessSigOps({}, output, &witness, on), 1U);
    const TransactionSignatureChecker missing{nullptr, 0, 0, MissingDataBehavior::FAIL};
    BOOST_CHECK(!VerifyScript({}, output, &witness, on, missing, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_REGTEST_PQ_SIG);
    witness.stack = {{1}, {0x81}, {1}, {1}};
    BOOST_CHECK_EQUAL(CountWitnessSigOps({}, output, &witness, on), 33U);
    BOOST_CHECK(!VerifyScript({}, output, &witness, on, checker, &err));
    BOOST_CHECK(VerifyScript({}, CScript() << OP_5 << std::vector<unsigned char>(31, 7), &witness, on, checker, &err));
    const CScript wrapped{CScript() << OP_HASH160 << ToByteVector(Hash160(output)) << OP_EQUAL};
    const CScript script_sig{CScript() << ToByteVector(output)};
    BOOST_CHECK(VerifyScript(script_sig, wrapped, &witness, on, checker, &err));
    BOOST_CHECK_EQUAL(CountWitnessSigOps(script_sig, wrapped, &witness, on), 0U);
}

BOOST_AUTO_TEST_CASE(witness_scope)
{
    constexpr unsigned int off{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS};
    constexpr unsigned int on{off | SCRIPT_VERIFY_REGTEST_SHRINCS};
    CScriptWitness witness;
    const auto pk{ParseHex(shrincs_vectors::PUBLIC_KEY)};
    witness.stack = {ParseHex(shrincs_vectors::STATEFUL), pk};
    HashWriter writer{TaggedHash("Litecoin/Regtest/SHRINCS/Key")};
    writer.write(MakeByteSpan(pk));
    const uint256 program{writer.GetSHA256()};
    const std::vector<unsigned char> data{program.begin(), program.end()};
    const CScript output{CScript() << OP_3 << data};
    const BaseSignatureChecker checker; // No transaction context, so signature validation must fail.
    ScriptError err;
    BOOST_CHECK(VerifyScript({}, output, &witness, off, checker, &err));
    BOOST_CHECK(!VerifyScript({}, output, &witness, on, checker, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SHRINCS_SIG);
    BOOST_CHECK_EQUAL(CountWitnessSigOps({}, output, &witness, off), 0U);
    BOOST_CHECK_EQUAL(CountWitnessSigOps({}, output, &witness, on), 32U);
    // P2SH wrapping must not opt in to a rule defined only for native programs.
    const uint160 script_hash{Hash160(output)};
    const CScript wrapped{CScript() << OP_HASH160 << ToByteVector(script_hash) << OP_EQUAL};
    const CScript script_sig{CScript() << ToByteVector(output)};
    BOOST_CHECK(VerifyScript(script_sig, wrapped, &witness, on, checker, &err));
    BOOST_CHECK_EQUAL(CountWitnessSigOps(script_sig, wrapped, &witness, on), 0U);
    BOOST_CHECK(VerifyScript({}, CScript() << OP_2 << data, &witness, on, checker, &err));
    BOOST_CHECK(VerifyScript({}, CScript() << OP_3 << std::vector<unsigned char>(31, 1), &witness, on, checker, &err));
    witness.stack.emplace_back();
    BOOST_CHECK(!VerifyScript({}, output, &witness, on, checker, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    witness.stack.clear();
    BOOST_CHECK(!VerifyScript({}, output, &witness, on, checker, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
}

BOOST_AUTO_TEST_CASE(reference_signatures)
{
    for (const char* encoded : {shrincs_vectors::STATEFUL, shrincs_vectors::STATEFUL_DEPTH_9, shrincs_vectors::STATELESS}) {
        auto pk{ParseHex(shrincs_vectors::PUBLIC_KEY)};
        auto message{ParseHex(shrincs_vectors::MESSAGE)};
        auto signature{ParseHex(encoded)};
        BOOST_REQUIRE(shrincs::Verify(pk, signature, message));

        // The seed and both roots bind each of the two signature modes.
        for (size_t pos : {0, 16, 32}) {
            pk[pos] ^= 1;
            BOOST_CHECK(!shrincs::Verify(pk, signature, message));
            pk[pos] ^= 1;
        }
        message.back() ^= 1;
        BOOST_CHECK(!shrincs::Verify(pk, signature, message));
        message.back() ^= 1;

        for (size_t pos : std::array<size_t, 6>{0, 1, 17, 19, signature.size() / 2, signature.size() - 1}) {
            signature[pos] ^= 1;
            BOOST_CHECK(!shrincs::Verify(pk, signature, message));
            signature[pos] ^= 1;
        }
        BOOST_CHECK(!shrincs::Verify(pk, Span{signature}.first(signature.size() - 1), message));
        signature.push_back(0);
        BOOST_CHECK(!shrincs::Verify(pk, signature, message));
    }
}

BOOST_AUTO_TEST_CASE(reject_malformed_encodings)
{
    const auto pk{ParseHex(shrincs_vectors::PUBLIC_KEY)};
    const auto message{ParseHex(shrincs_vectors::MESSAGE)};
    auto signature{ParseHex(shrincs_vectors::STATEFUL_DEPTH_9)};
    BOOST_REQUIRE_EQUAL(signature.size(), 677U);
    BOOST_CHECK(!shrincs::Verify({}, signature, message));
    BOOST_CHECK(!shrincs::Verify(Span{pk}.first(47), signature, message));
    BOOST_CHECK(!shrincs::Verify(pk, {}, message));
    BOOST_CHECK(!shrincs::Verify(pk, signature, {}));
    BOOST_CHECK(!shrincs::Verify(pk, signature, Span{message}.first(31)));

    signature[17] = 2; // The index must fit in nine bits.
    BOOST_CHECK(!shrincs::Verify(pk, signature, message));
    signature[0] = 255; // Stateless mode requires its own fixed length.
    BOOST_CHECK(!shrincs::Verify(pk, signature, message));
}

BOOST_AUTO_TEST_SUITE_END()
