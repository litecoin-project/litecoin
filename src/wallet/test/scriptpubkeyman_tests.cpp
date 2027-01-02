// Copyright (c) 2020-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/lip005.h>
#include <consensus/lip007_accounts.h>
#include <key.h>
#include <key_io.h>
#include <script/descriptor.h>
#include <script/standard.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>

#include <array>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(scriptpubkeyman_tests, BasicTestingSetup)

// Test LegacyScriptPubKeyMan::CanProvide behavior, making sure it returns true
// for recognized scripts even when keys may not be available for signing.
BOOST_AUTO_TEST_CASE(CanProvide)
{
    // Set up wallet and keyman variables.
    CWallet wallet(m_node.chain.get(), "", m_args, CreateDummyWalletDatabase());
    LegacyScriptPubKeyMan& keyman = *wallet.GetOrCreateLegacyScriptPubKeyMan();

    // Make a 1 of 2 multisig script
    std::vector<CKey> keys(2);
    std::vector<CPubKey> pubkeys;
    for (CKey& key : keys) {
        key.MakeNewKey(true);
        pubkeys.emplace_back(key.GetPubKey());
    }
    CScript multisig_script = GetScriptForMultisig(1, pubkeys);
    CScript p2sh_script = GetScriptForDestination(ScriptHash(multisig_script));
    SignatureData data;

    // Verify the p2sh(multisig) script is not recognized until the multisig
    // script is added to the keystore to make it solvable
    BOOST_CHECK(!keyman.CanProvide(p2sh_script, data));
    keyman.AddCScript(multisig_script);
    BOOST_CHECK(keyman.CanProvide(p2sh_script, data));
}

BOOST_AUTO_TEST_CASE(lip005_treasury)
{
    CWallet wallet(m_node.chain.get(), "", m_args, CreateDummyWalletDatabase());
    auto& legacy = *wallet.GetOrCreateLegacyScriptPubKeyMan();
    const CScript script = lip005::TreasuryScript(uint256{1});
    SignatureData data;
    BOOST_REQUIRE(legacy.LoadWatchOnly(script));
    BOOST_CHECK_EQUAL(legacy.IsMine(script), ISMINE_NO);
    BOOST_CHECK(!legacy.CanProvide(script, data));
    BOOST_CHECK_EQUAL(legacy.GetScriptPubKeys().count(script), 0U);

    auto descriptor = InferDescriptor(script, DUMMY_SIGNING_PROVIDER);
    BOOST_REQUIRE(descriptor);
    BOOST_CHECK(!descriptor->IsSolvable());
    WalletDescriptor entry(std::move(descriptor), 0, 0, 1, 0);
    // A rejected import must not leave a manager behind. Previously TopUp
    // also persisted the descriptor before the wallet noticed the empty set.
    CWallet watch(m_node.chain.get(), "watch", m_args, CreateMockWalletDatabase());
    {
        LOCK(watch.cs_wallet);
        watch.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        watch.SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        BOOST_REQUIRE(watch.GetAllScriptPubKeyMans().empty());
        BOOST_CHECK(!watch.AddWalletDescriptor(entry, {}, "", /*internal=*/false));
        BOOST_CHECK(watch.GetAllScriptPubKeyMans().empty());
    }

    // Existing caches that already contain this script still grant no ownership.
    DescriptorScriptPubKeyMan imported(wallet, entry);
    BOOST_REQUIRE(imported.TopUp(1));
    DescriptorScriptPubKeyMan reloaded(wallet, entry);
    reloaded.SetCache(entry.cache);
    for (auto* manager : {&imported, &reloaded}) {
        BOOST_CHECK_EQUAL(manager->IsMine(script), ISMINE_NO);
        BOOST_CHECK(!manager->CanProvide(script, data));
        BOOST_CHECK_EQUAL(manager->GetScriptPubKeys().count(script), 0U);
    }
}

BOOST_AUTO_TEST_CASE(lip007_wallet_signing)
{
    CWallet wallet(m_node.chain.get(), "", m_args, CreateDummyWalletDatabase());
    auto& legacy = *wallet.GetOrCreateLegacyScriptPubKeyMan();
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    const CPubKey pubkey = key.GetPubKey();
    const uint256 registration{1};
    lip007::Bytes tx;
    CVectorWriter out{SER_NETWORK, 0, tx, 0, uint8_t{1}, registration};
    out.write(MakeByteSpan(pubkey));
    out << uint64_t{0} << CAmount{10} << uint16_t{41} << uint8_t{0} << uint256{2} << CAmount{500};
    const auto body = tx;

    BOOST_REQUIRE(legacy.LoadWatchOnly(GetScriptForRawPubKey(pubkey)));
    BOOST_CHECK(!legacy.CanSignLIP007(pubkey));
    BOOST_CHECK(!legacy.SignLIP007(pubkey, tx));
    BOOST_CHECK(tx == body);
    BOOST_REQUIRE(legacy.LoadKey(key, pubkey));
    BOOST_CHECK(legacy.CanSignLIP007(pubkey));
    BOOST_REQUIRE(legacy.SignLIP007(pubkey, tx));
    const auto decoded = lip007::DecodeTransaction(tx, registration);
    BOOST_REQUIRE(decoded);
    BOOST_CHECK(lip007::OwnerProgram(pubkey) == decoded->owner);
    BOOST_CHECK_EQUAL(std::get<lip007::Transfer>(decoded->action).amount, 500);
}

// An exhausted descriptor must leave failed reservations unassigned so cleanup cannot return an already-issued address.
BOOST_AUTO_TEST_CASE(FailedDescriptorReservationDoesNotReturnUsedAddress)
{
    CWallet wallet(m_node.chain.get(), "", m_args, CreateDummyWalletDatabase());
    CExtKey master;
    master.SetSeed(std::array<std::byte, 32>{});
    FlatSigningProvider provider;
    std::string error;
    auto descriptor = Parse("wpkh(" + EncodeExtPubKey(master.Neuter()) + "/*')", provider, error, false);
    BOOST_REQUIRE_MESSAGE(descriptor, error);
    WalletDescriptor wallet_descriptor(std::move(descriptor), 0, 0, 1, 1);
    DescriptorScriptPubKeyMan keyman(wallet, wallet_descriptor);

    int64_t index{-1};
    CKeyPool keypool;
    BOOST_CHECK(!keyman.GetReservedDestination(OutputType::BECH32, true, index, keypool));
    BOOST_CHECK_EQUAL(index, -1);

    // Apply the same cleanup as ReserveDestination's destructor.
    if (index != -1) {
        keyman.ReturnDestination(index, KeyPurpose::INTERNAL, CNoDestination{});
    }
    BOOST_CHECK_EQUAL(keyman.GetWalletDescriptor().next_index, 1);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
