// Copyright (c) 2015-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/wallettests.h>
#include <qt/test/util.h>

#include <chain.h>
#include <consensus/lip005_state.h>
#include <interfaces/chain.h>
#include <interfaces/node.h>
#include <key_io.h>
#include <mw/consensus/ExitOnlyValidator.h>
#include <mweb/mweb_wallet.h>
#include <policy/policy.h>
#include <qt/bitcoinamountfield.h>
#include <qt/bitcoinunits.h>
#include <qt/clientmodel.h>
#include <qt/coincontroldialog.h>
#include <qt/optionsmodel.h>
#include <qt/overviewpage.h>
#include <qt/platformstyle.h>
#include <qt/psbtoperationsdialog.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/receivecoinsdialog.h>
#include <qt/receiverequestdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/sendcoinsdialog.h>
#include <qt/sendcoinsentry.h>
#include <qt/transactiontablemodel.h>
#include <qt/transactionview.h>
#include <qt/walletframe.h>
#include <qt/walletmodel.h>
#include <qt/walletmodeltransaction.h>
#include <script/signingprovider.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <util/error.h>
#include <util/strencodings.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#ifdef USE_SQLITE
#include <wallet/sqlite.h>
#endif
#include <wallet/test/psbt_test_utils.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <chrono>
#include <memory>
#include <utility>
#include <vector>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRadioButton>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTimer>
#include <QVBoxLayout>
#include <QTextEdit>
#include <QTreeWidget>
#include <QListView>
#include <QDialogButtonBox>

using wallet::AddWallet;
using wallet::CWallet;
using wallet::CreateMockWalletDatabase;
using wallet::RemoveWallet;
using wallet::WALLET_FLAG_DESCRIPTORS;
using wallet::WalletContext;
using wallet::WalletDescriptor;
using wallet::WalletRescanReserver;

namespace
{
//! Press "Yes" or "Cancel" buttons in modal send confirmation dialog.
void ConfirmSend(QString* text = nullptr, bool cancel = false)
{
    QTimer::singleShot(0, [text, cancel]() {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("SendConfirmationDialog")) {
                SendConfirmationDialog* dialog = qobject_cast<SendConfirmationDialog*>(widget);
                if (text) *text = dialog->text();
                QAbstractButton* button = dialog->button(cancel ? QMessageBox::Cancel : QMessageBox::Yes);
                button->setEnabled(true);
                button->click();
            }
        }
    });
}

//! Press a button in the modal message box that the next action opens.
void AnswerMessageBox(QMessageBox::StandardButton button, QString* text = nullptr)
{
    QTimer::singleShot(0, [button, text]() {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (auto* box = qobject_cast<QMessageBox*>(widget)) {
                if (text) *text = box->text();
                box->button(button)->click();
            }
        }
    });
}

//! Send coins to address and return txid.
uint256 SendCoins(CWallet& wallet, SendCoinsDialog& sendCoinsDialog, const CTxDestination& address, CAmount amount, bool rbf)
{
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(address)));
    entry->findChild<BitcoinAmountField*>("payAmount")->setValue(amount);
    // Litecoin: Disable RBF
    // sendCoinsDialog.findChild<QFrame*>("frameFee")
    //     ->findChild<QFrame*>("frameFeeSelection")
    //     ->findChild<QCheckBox*>("optInRBF")
    //     ->setCheckState(rbf ? Qt::Checked : Qt::Unchecked);
    uint256 txid;
    boost::signals2::scoped_connection c(wallet.NotifyTransactionChanged.connect([&txid](const uint256& hash, ChangeType status) {
        if (status == CT_NEW) txid = hash;
    }));
    ConfirmSend();
    bool invoked = QMetaObject::invokeMethod(&sendCoinsDialog, "sendButtonClicked", Q_ARG(bool, false));
    assert(invoked);
    return txid;
}

//! Find index of txid in transaction list.
QModelIndex FindTx(const QAbstractItemModel& model, const uint256& txid)
{
    QString hash = QString::fromStdString(txid.ToString());
    int rows = model.rowCount({});
    for (int row = 0; row < rows; ++row) {
        QModelIndex index = model.index(row, 0, {});
        if (model.data(index, TransactionTableModel::TxHashRole) == hash) {
            return index;
        }
    }
    return {};
}

// Litecoin: Disable RBF
////! Invoke bumpfee on txid and check results.
//void BumpFee(TransactionView& view, const uint256& txid, bool expectDisabled, std::string expectError, bool cancel)
//{
//    QTableView* table = view.findChild<QTableView*>("transactionView");
//    QModelIndex index = FindTx(*table->selectionModel()->model(), txid);
//    QVERIFY2(index.isValid(), "Could not find BumpFee txid");
//
//    // Select row in table, invoke context menu, and make sure bumpfee action is
//    // enabled or disabled as expected.
//    QAction* action = view.findChild<QAction*>("bumpFeeAction");
//    table->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
//    action->setEnabled(expectDisabled);
//    table->customContextMenuRequested({});
//    QCOMPARE(action->isEnabled(), !expectDisabled);
//
//    action->setEnabled(true);
//    QString text;
//    if (expectError.empty()) {
//        ConfirmSend(&text, cancel);
//    } else {
//        ConfirmMessage(&text, 0ms);
//    }
//    action->trigger();
//    QVERIFY(text.indexOf(QString::fromStdString(expectError)) != -1);
//}

void CompareBalance(WalletModel& walletModel, CAmount expected_balance, QLabel* balance_label_to_check)
{
    BitcoinUnit unit = walletModel.getOptionsModel()->getDisplayUnit();
    QString balanceComparison = BitcoinUnits::formatWithUnit(unit, expected_balance, false, BitcoinUnits::SeparatorStyle::ALWAYS);
    QCOMPARE(balance_label_to_check->text().trimmed(), balanceComparison);
}

// Fee subtraction must preserve each GUI recipient's amount across output layers, sorting and change.
void TestSendCoinsRecipientAmounts(WalletModel& wallet_model, CWallet& wallet)
{
    const auto make_recipient = [](const CTxDestination& destination, CAmount amount) {
        SendCoinsRecipient recipient;
        recipient.address = QString::fromStdString(EncodeDestination(destination));
        recipient.amount = amount;
        return recipient;
    };
    CKey key1, key2, change_key;
    key1.MakeNewKey(true);
    key2.MakeNewKey(true);
    change_key.MakeNewKey(true);
    const auto mweb1 = make_recipient(StealthAddress::Random(), COIN);
    const auto mweb2 = make_recipient(StealthAddress::Random(), 2 * COIN);
    const auto ltc1 = make_recipient(PKHash(key1.GetPubKey()), 3 * COIN);
    const auto ltc2 = make_recipient(PKHash(key2.GetPubKey()), 4 * COIN);

    for (const QList<SendCoinsRecipient>& original : {
             QList<SendCoinsRecipient>{mweb1, ltc1, mweb2, ltc2},
             QList<SendCoinsRecipient>{ltc2, mweb2, ltc1, mweb1},
             QList<SendCoinsRecipient>{mweb1, mweb2},
             QList<SendCoinsRecipient>{ltc1, ltc2}}) {
        const bool has_mweb_recipient = std::any_of(original.begin(), original.end(), [](const SendCoinsRecipient& recipient) {
            return std::holds_alternative<StealthAddress>(DecodeDestination(recipient.address.toStdString()));
        });
        for (bool custom_change : {false, true}) {
            wallet::CCoinControl coin_control;
            coin_control.m_feerate = CFeeRate{10000};
            if (custom_change) {
                // Force peg-outs, including a change peg-out when MWEB recipients are present.
                coin_control.destChange = has_mweb_recipient
                    ? CTxDestination{PKHash(change_key.GetPubKey())}
                    : CTxDestination{StealthAddress::Random()};
            }
            for (int subtract_count : {0, 1, original.size()}) {
                QList<SendCoinsRecipient> recipients = original;
                for (int i = 0; i < subtract_count; ++i) recipients[i].fSubtractFeeFromAmount = true;
                WalletModelTransaction transaction(recipients);
                QCOMPARE(wallet_model.prepareTransaction(transaction, coin_control).status, WalletModel::OK);
                QVERIFY(transaction.getWtx());
                const CTransaction& tx = *transaction.getWtx();
                const auto displayed = transaction.getRecipients();
                QCOMPARE(displayed.size(), recipients.size());
                // Read signed-output metadata after preparation, as commit would persist it.
                // Confirmation must already be correct before these coins enter the wallet.
                QVERIFY(WITH_LOCK(wallet.cs_wallet, return wallet.GetMWWallet()->SaveStagedCoinsToWallet(tx.mweb_tx.GetOutputIDs())));

                CAmount original_total{0};
                for (int i = 0; i < recipients.size(); ++i) {
                    const GenericAddress destination{DecodeDestination(recipients[i].address.toStdString())};
                    std::optional<CAmount> actual_amount;
                    for (const AnyOutput& output : tx.GetOutputs()) {
                        if (output.IsMWEB()) {
                            mw::WalletCoin coin;
                            QVERIFY(WITH_LOCK(wallet.cs_wallet, return wallet.GetMWEBWalletCoin(output.ToMWEBOutputID(), coin)));
                            if (coin.address && GenericAddress{*coin.address} == destination) actual_amount = coin.amount;
                        } else if (GenericAddress{output.GetScriptPubKey()} == destination) {
                            actual_amount = output.GetTxOut().nValue;
                        }
                    }
                    for (const PegOutCoin& pegout : tx.mweb_tx.GetPegOuts()) {
                        if (GenericAddress{pegout.GetScriptPubKey()} == destination) actual_amount = pegout.GetAmount();
                    }
                    QVERIFY(actual_amount.has_value());
                    QCOMPARE(displayed[i].address, recipients[i].address);
                    QCOMPARE(displayed[i].amount, *actual_amount);
                    if (!recipients[i].fSubtractFeeFromAmount) QCOMPARE(displayed[i].amount, recipients[i].amount);
                    original_total += recipients[i].amount;
                }
                QCOMPARE(transaction.getTotalTransactionAmount(),
                    original_total - (subtract_count ? transaction.getTransactionFee() : 0));
            }
        }
    }
}

// The context menu must copy the selected coin's identifier and expose the matching action label.
void TestCoinControlCopyIdentifier(CoinControlDialog& dialog, QTreeWidget& tree, QTreeWidgetItem* item,
    const QString& label, const QString& identifier)
{
    dialog.show();
    if (item->parent()) tree.expandItem(item->parent());
    tree.scrollToItem(item);
    QApplication::processEvents();
    const QRect rect = tree.visualItemRect(item);
    QVERIFY(rect.isValid());
    auto* menu = dialog.findChild<QMenu*>();
    QVERIFY(menu);
    bool copied{false};
    QTimer::singleShot(0, [&] {
        for (QAction* action : menu->actions()) {
            if (action->text() == label && action->isEnabled()) {
                action->trigger();
                copied = true;
                break;
            }
        }
        menu->close();
    });
    QVERIFY(QMetaObject::invokeMethod(&dialog, "showMenu", Q_ARG(QPoint, rect.center())));
    QVERIFY(copied);
    QCOMPARE(QApplication::clipboard()->text(), identifier);
}

// Coin control must honor exact MWEB inputs and copy both identifier types in list and tree modes.
void TestMWEBCoinControl(WalletModel& wallet_model, CWallet& wallet, const PlatformStyle* platform_style)
{
    const auto destination = wallet.GetNewDestination(OutputType::MWEB, "");
    QVERIFY(destination);
    const StealthAddress address = std::get<StealthAddress>(*destination);
    const auto* spk_man = dynamic_cast<wallet::DescriptorScriptPubKeyMan*>(wallet.GetScriptPubKeyMan(OutputType::MWEB, false));
    QVERIFY(spk_man);
    const auto address_index = spk_man->GetMWEBAddressIndex(address);
    QVERIFY(address_index);
    const mw::Hash selected_id = mw::Hash::ValueOf(101);
    const mw::Hash other_id = mw::Hash::ValueOf(102);
    {
        LOCK(wallet.cs_wallet);
        for (const auto& output_id : {selected_id, other_id}) {
            mw::WalletCoin coin;
            coin.output_id = output_id;
            coin.amount = output_id == selected_id ? 2 * COIN : 3 * COIN;
            coin.address = address;
            coin.address_index = *address_index;
            QVERIFY(wallet.GetMWWallet()->SaveToWallet({coin}));
            QVERIFY(wallet.AddToWallet(MakeTransactionRef(), MWEB::WalletTxInfo::Received(output_id),
                wallet::TxStateConfirmed{wallet.GetLastBlockHash(), wallet.GetLastBlockHeight(), 0}));
        }
        wallet.MarkDirty();
    }

    CKey recipient_key;
    recipient_key.MakeNewKey(true);
    const CScript recipient_script = GetScriptForDestination(WitnessV0KeyHash(recipient_key.GetPubKey()));
    const std::vector<wallet::CRecipient> recipients{{recipient_script, COIN, false}};
    wallet::CCoinControl coin_control;
    coin_control.m_feerate = CFeeRate{1000};
    coin_control.fOverrideFeeRate = true;
    const auto build = [&](CAmount amount) {
        auto send = recipients;
        send.front().nAmount = amount;
        return wallet::CreateTransaction(wallet, send, -1, coin_control, std::nullopt, std::nullopt, false);
    };

    const auto automatic = build(COIN);
    QVERIFY2(automatic, util::ErrorString(automatic).original.c_str());
    QVERIFY(!automatic->tx.vin.empty());
    QVERIFY(automatic->tx.mweb_tx.inputs.empty());

    CoinControlDialog dialog(coin_control, &wallet_model, platform_style);
    auto* tree = dialog.findChild<QTreeWidget*>("treeWidget");
    QVERIFY(tree);
    for (bool tree_mode : {false, true}) {
        dialog.findChild<QRadioButton*>(tree_mode ? "radioTreeMode" : "radioListMode")->click();
        QTreeWidgetItem* selected_item{nullptr};
        QTreeWidgetItem* canonical_item{nullptr};
        QTreeWidgetItemIterator it(tree);
        for (; *it; ++it) {
            if ((*it)->childCount() == 0 && (*it)->data(1, Qt::UserRole).toLongLong() == 2 * COIN) {
                selected_item = *it;
            }
            if ((*it)->childCount() == 0 && (*it)->data(3, Qt::UserRole).toString().size() == 64) {
                canonical_item = *it;
            }
        }
        QVERIFY(selected_item);
        QVERIFY(canonical_item);
        std::vector<AnyOutputID> selected;
        canonical_item->setCheckState(0, Qt::Checked);
        coin_control.ListSelected(selected);
        QCOMPARE(selected.size(), size_t{1});
        QVERIFY(!selected.front().IsMWEB());
        const COutPoint canonical_outpoint = selected.front().ToOutPoint();
        canonical_item->setCheckState(0, Qt::Unchecked);
        TestCoinControlCopyIdentifier(dialog, *tree, canonical_item, "Copy transaction &ID and output index",
            QString::fromStdString(canonical_outpoint.hash.ToString()) + ":" + QString::number(canonical_outpoint.n));
        TestCoinControlCopyIdentifier(dialog, *tree, selected_item, "Copy MWEB output &ID",
            QString::fromStdString(selected_id.ToHex()));

        selected_item->setCheckState(0, Qt::Checked);
        QVERIFY(coin_control.IsSelected(selected_id));
        coin_control.ListSelected(selected);
        QCOMPARE(selected.size(), size_t{1});
        QCOMPARE(dialog.findChild<QLabel*>("labelCoinControlQuantity")->text(), QString{"1"});

        const auto pegout = build(COIN);
        QVERIFY2(pegout, util::ErrorString(pegout).original.c_str());
        QVERIFY(pegout->tx.vin.empty());
        QCOMPARE(pegout->tx.mweb_tx.inputs.size(), size_t{1});
        QVERIFY(pegout->tx.mweb_tx.inputs.front().output_id == selected_id);
        QCOMPARE(pegout->tx.mweb_tx.GetPegOutCoins().size(), size_t{1});
        const auto insufficient = build(3 * COIN);
        QVERIFY(!insufficient);
        QCOMPARE(util::ErrorString(insufficient).original, std::string{"Insufficient funds"});

        selected_item->setCheckState(0, Qt::Unchecked);
        QVERIFY(!coin_control.HasSelected());
        if (tree_mode) {
            auto* parent = selected_item->parent();
            QVERIFY(parent);
            parent->setCheckState(0, Qt::Checked);
            QVERIFY(coin_control.IsSelected(selected_id));
            QVERIFY(coin_control.IsSelected(other_id));
            coin_control.ListSelected(selected);
            QCOMPARE(selected.size(), size_t{2});
            parent->setCheckState(0, Qt::Unchecked);
            QVERIFY(!coin_control.HasSelected());
        }

        auto* select_all = dialog.findChild<QPushButton*>("pushButtonSelectAll");
        QVERIFY(select_all);
        select_all->click();
        QVERIFY(coin_control.IsSelected(selected_id));
        QVERIFY(coin_control.IsSelected(other_id));
        select_all->click();
        QVERIFY(!coin_control.HasSelected());
    }
}

// Payment requests must preserve both address types, allow multiple recipients, and subtract fees when using the balance.
void TestSendCoinsAddressEntry(WalletModel& wallet_model, const PlatformStyle* platform_style)
{
    SendCoinsDialog dialog(platform_style);
    dialog.setModel(&wallet_model);
    CKey key;
    key.MakeNewKey(true);
    const QList<SendCoinsRecipient> recipients{
        SendCoinsRecipient{QString::fromStdString(EncodeDestination(StealthAddress::Random())), "MWEB", COIN, "MWEB payment"},
        SendCoinsRecipient{QString::fromStdString(EncodeDestination(WitnessV0KeyHash(key.GetPubKey()))), "LTC", 2 * COIN, "LTC payment"},
    };
    auto* entries = dialog.findChild<QVBoxLayout*>("entries");
    QVERIFY(entries);
    for (const SendCoinsRecipient& recipient : recipients) {
        QVERIFY(dialog.handlePaymentRequest(recipient));
    }
    QCOMPARE(entries->count(), recipients.size());
    for (int i = 0; i < recipients.size(); ++i) {
        auto* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(i)->widget());
        QVERIFY(entry);
        QVERIFY(entry->validate(wallet_model.node()));
        const auto value = entry->getValue();
        QCOMPARE(value.address, recipients[i].address);
        QCOMPARE(value.amount, recipients[i].amount);
        QCOMPARE(value.label, recipients[i].label);
        QCOMPARE(value.message, recipients[i].message);
    }

    dialog.clear();
    QCOMPARE(entries->count(), 1);
    QVERIFY(dialog.handlePaymentRequest(recipients.front()));
    auto* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    QVERIFY(entry);
    entry->findChild<QCheckBox*>("checkboxSubtractFeeFromAmount")->setChecked(false);
    auto* use_balance = entry->findChild<QPushButton*>("useAvailableBalanceButton");
    QVERIFY(use_balance);
    use_balance->click();
    const auto value = entry->getValue();
    QCOMPARE(value.address, recipients.front().address);
    QCOMPARE(value.amount, wallet_model.getAvailableBalance(nullptr));
    QVERIFY(value.fSubtractFeeFromAmount);
}

// Tiny MWEB payments must be accepted while transparent dust and zero-valued payments remain invalid.
void TestSendCoinsDust(WalletModel& wallet_model, const PlatformStyle* platform_style)
{
    SendCoinsEntry entry(platform_style);
    entry.setModel(&wallet_model);
    auto* address = entry.findChild<QValidatedLineEdit*>("payTo");
    auto* amount = entry.findChild<BitcoinAmountField*>("payAmount");
    QVERIFY(address);
    QVERIFY(amount);
    address->setText(QString::fromStdString(EncodeDestination(StealthAddress::Random())));
    amount->setValue(1);
    QVERIFY(entry.validate(wallet_model.node()));
    amount->setValue(0);
    QVERIFY(!entry.validate(wallet_model.node()));

    CKey key;
    key.MakeNewKey(true);
    for (const CTxDestination& destination : {CTxDestination{PKHash(key.GetPubKey())}, CTxDestination{WitnessV0KeyHash(key.GetPubKey())}}) {
        address->setText(QString::fromStdString(EncodeDestination(destination)));
        const CAmount threshold = GetDustThreshold(CTxOut(0, GetScriptForDestination(destination)), wallet_model.node().getDustRelayFee());
        QVERIFY(threshold > 1);
        amount->setValue(1);
        QVERIFY(!entry.validate(wallet_model.node()));
        amount->setValue(threshold - 1);
        QVERIFY(!entry.validate(wallet_model.node()));
        amount->setValue(threshold);
        QVERIFY(entry.validate(wallet_model.node()));
    }
}

// Review and file round trips must preserve payments, pegouts, and MWEB disclosure warnings.
void TestPSBTOperations(ClientModel& client_model, const PlatformStyle* platform_style)
{
    CKey key;
    key.MakeNewKey(true);
    const CTxDestination address = WitnessV0KeyHash(key.GetPubKey());
    const CTxDestination mweb_address = StealthAddress::Random();
    const CScript script = GetScriptForDestination(address);
    const CAmount fee{10000};
    const BitcoinUnit unit = client_model.getOptionsModel()->getDisplayUnit();

    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(uint256::ONE, 0));
    tx.vout.emplace_back(COIN, script);
    PartiallySignedTransaction canonical_v0(tx, 0);
    canonical_v0.inputs[0].witness_utxo = CTxOut(COIN + fee, script);
    PartiallySignedTransaction canonical_v2(tx, 2);
    canonical_v2.inputs[0].witness_utxo = canonical_v0.inputs[0].witness_utxo;

    PartiallySignedTransaction mweb;
    mweb.m_psbt_version = 2;
    mweb.tx_version = 2;
    mweb.inputs.emplace_back(2);
    mweb.inputs[0].mweb_output_id = mw::Hash::ValueOf(1);
    mweb.inputs[0].mweb_amount = 2 * COIN + fee;
    mweb.outputs.emplace_back(2);
    mweb.outputs[0].amount = 2 * COIN;
    mweb.outputs[0].mweb_stealth_address = std::get<StealthAddress>(mweb_address);
    mweb.kernels.emplace_back();
    mweb.kernels[0].features = mw::Kernel::FEE_FEATURE_BIT;
    mweb.kernels[0].fee = fee;

    PartiallySignedTransaction pegin = canonical_v2;
    pegin.inputs[0].witness_utxo.nValue = 2 * COIN + fee;
    pegin.outputs[0].amount = 2 * COIN + fee;
    pegin.outputs[0].script = GetScriptForPegin(mw::Hash{});
    pegin.outputs.push_back(mweb.outputs[0]);
    pegin.kernels = mweb.kernels;
    pegin.kernels[0].features = mw::Kernel::FEE_FEATURE_BIT | mw::Kernel::PEGIN_FEATURE_BIT;
    pegin.kernels[0].pegin_amount = 2 * COIN + fee;

    PartiallySignedTransaction pegout = mweb;
    pegout.outputs.clear();
    pegout.inputs[0].mweb_amount = 3 * COIN + fee;
    pegout.kernels[0].features = mw::Kernel::FEE_FEATURE_BIT | mw::Kernel::PEGOUT_FEATURE_BIT;
    pegout.kernels[0].pegouts.emplace_back(3 * COIN, script);

    PartiallySignedTransaction sweep = pegout;
    const mw::ExitOnlyValidator::Opening opening{3 * COIN + fee, BlindingFactor::Random()};
    sweep.inputs[0].mweb_features = mw::ExitOnlyValidator::FEATURES;
    sweep.inputs[0].mweb_extra_data = opening.Encode();
    sweep.inputs[0].mweb_output_commit = Commitment::Switch(opening.raw_blind, opening.amount);

    // Exercise both output layers, multiple kernels, and multiple pegout destinations together.
    CKey other_key;
    other_key.MakeNewKey(true);
    const CTxDestination other_address = PKHash(other_key.GetPubKey());
    PartiallySignedTransaction mixed = pegout;
    mixed.inputs.insert(mixed.inputs.begin(), canonical_v2.inputs[0]);
    mixed.inputs[0].witness_utxo.nValue = COIN;
    mixed.inputs[1].mweb_amount = 9 * COIN + fee;
    mixed.outputs = {canonical_v2.outputs[0], mweb.outputs[0]};
    mixed.kernels.emplace_back();
    mixed.kernels[1].features = mw::Kernel::PEGOUT_FEATURE_BIT;
    mixed.kernels[1].pegouts.emplace_back(4 * COIN, GetScriptForDestination(other_address));

    // MWEB output metadata can contain a commitment without its recipient address.
    PartiallySignedTransaction unknown_address = mweb;
    unknown_address.outputs[0].mweb_stealth_address.reset();
    unknown_address.outputs[0].mweb_commit = Commitment::Transparent(2 * COIN);

    struct TestCase {
        PartiallySignedTransaction psbt;
        std::vector<std::pair<CTxDestination, CAmount>> recipients;
        CAmount total;
    };
    const std::vector<TestCase> cases{
        {canonical_v0, {{address, COIN}}, COIN},
        {canonical_v2, {{address, COIN}}, COIN},
        {mweb, {{mweb_address, 2 * COIN}}, 2 * COIN},
        {pegin, {{mweb_address, 2 * COIN}}, 2 * COIN},
        {pegout, {{address, 3 * COIN}}, 3 * COIN},
        {sweep, {{address, 3 * COIN}}, 3 * COIN},
        {mixed, {{address, COIN}, {mweb_address, 2 * COIN}, {address, 3 * COIN}, {other_address, 4 * COIN}}, 10 * COIN},
        {unknown_address, {{CNoDestination{}, 2 * COIN}}, 2 * COIN},
    };

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const bool native_dialogs_disabled = QApplication::testAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    for (size_t i = 0; i < cases.size(); ++i) {
        const TestCase& test = cases[i];
        PSBTOperationsDialog dialog(nullptr, nullptr, &client_model);
        dialog.openWithPSBT(test.psbt);
        auto* description = dialog.findChild<QTextEdit*>("transactionDescription");
        QVERIFY(description);
        const QString text = description->toPlainText();
        QCOMPARE(text.count("Sends "), int(test.recipients.size()));
        QCOMPARE(text.contains("reveals MWEB input amounts"), test.psbt.HasMWEBDisclosure());
        if (test.psbt.HasMWEBDisclosure()) {
            QVERIFY(text.contains("MWEB input of " + BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, opening.amount)));
        }
        QStringList filename_parts;
        for (const auto& [destination, amount] : test.recipients) {
            const QString encoded = QString::fromStdString(EncodeDestination(destination));
            const QString displayed = encoded.isEmpty() ? "(unknown)" : encoded;
            QVERIFY(text.contains(QString("Sends %1 to %2")
                .arg(BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, amount)).arg(displayed)));
            filename_parts.append(encoded + "-" + BitcoinUnits::format(unit, amount));
        }
        QVERIFY(text.contains("Pays transaction fee: " + BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, fee)));
        QVERIFY(text.contains("Total Amount: " + BitcoinUnits::formatWithUnit(unit, test.total, false, BitcoinUnits::SeparatorStyle::ALWAYS)));

        // Accept the real save dialog and check both its suggested filename and the saved PSBT bytes.
        const QString path = directory.filePath(QString("transaction-%1.psbt").arg(i));
        QString suggested_filename;
        const auto select_file = [&] {
            auto* file_dialog = qobject_cast<QFileDialog*>(QApplication::activeModalWidget());
            if (!file_dialog) {
                if (QApplication::activeModalWidget()) {
                    QApplication::activeModalWidget()->close();
                }
                return;
            }
            if (file_dialog->acceptMode() == QFileDialog::AcceptSave) {
                suggested_filename = QFileInfo(file_dialog->selectedFiles().value(0)).fileName();
            }
            file_dialog->selectFile(path);
            // selectFile() keeps the existing filename when the dialog is already visible.
            if (auto* filename = file_dialog->findChild<QLineEdit*>("fileNameEdit")) {
                filename->setText(QFileInfo(path).fileName());
            }
            QMetaObject::invokeMethod(file_dialog, "accept", Qt::QueuedConnection);
        };
        QTimer::singleShot(0, select_file);
        dialog.saveTransaction();
        QCOMPARE(suggested_filename, filename_parts.join("-") + ".psbt");
        QFile file(path);
        QVERIFY2(file.open(QIODevice::ReadOnly), qPrintable(file.errorString()));
        CDataStream expected(SER_NETWORK, PROTOCOL_VERSION);
        expected << test.psbt;
        QCOMPARE(file.readAll(), QByteArray::fromStdString(expected.str()));

        // Binary PSBTv2 inputs include a 0x20 txid length byte that formatted reads skip.
        WalletFrame frame(platform_style, nullptr);
        frame.setClientModel(&client_model);
        QTimer::singleShot(0, select_file);
        frame.gotoLoadPSBT();
        auto* loaded = frame.findChild<PSBTOperationsDialog*>();
        QVERIFY(loaded);
        auto* loaded_description = loaded->findChild<QTextEdit*>("transactionDescription");
        QVERIFY(loaded_description);
        QCOMPARE(loaded_description->toPlainText(), text);
    }
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs, native_dialogs_disabled);

    // Missing UTXO information must not dereference an absent fee, and a known zero fee must be shown.
    PSBTOperationsDialog dialog(nullptr, nullptr, &client_model);
    auto* description = dialog.findChild<QTextEdit*>("transactionDescription");
    QVERIFY(description);
    canonical_v2.inputs[0].witness_utxo.SetNull();
    dialog.openWithPSBT(canonical_v2);
    QVERIFY(description->toPlainText().contains("Unable to calculate transaction fee or total transaction amount."));
    canonical_v2.inputs[0].witness_utxo = CTxOut(COIN, script);
    dialog.openWithPSBT(canonical_v2);
    QVERIFY(description->toPlainText().contains("Pays transaction fee: " + BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, 0)));
}

// PSBT review must not understate what signing gives away. A peg-in output is shown as a payment
// when the PSBT does not carry its kernel, or when its value ends up in MWEB outputs that arrive
// already signed; and what the PSBT states about signed MWEB outputs that nobody here can open is
// shown as unproven, not as a payment.
void TestPSBTReviewOfUnverifiableMWEB(ClientModel& client_model)
{
    CKey key;
    key.MakeNewKey(true);
    const CTxDestination address = WitnessV0KeyHash(key.GetPubKey());
    const CScript script = GetScriptForDestination(address);
    const CAmount fee{10000};
    const BitcoinUnit unit = client_model.getOptionsModel()->getDisplayUnit();
    const auto ltc = [](CAmount amount) { return BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, amount); };

    // The script names a kernel, but the PSBT has no MWEB data: whoever holds that kernel decides
    // where the value goes once the canonical inputs are signed.
    for (const uint32_t version : {0U, 2U}) {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(uint256::ONE, 0));
        tx.vout.emplace_back(COIN, script);
        tx.vout.emplace_back(2 * COIN, GetScriptForPegin(mw::Hash::ValueOf(7)));
        PartiallySignedTransaction psbt(tx, version);
        psbt.inputs[0].witness_utxo = CTxOut(3 * COIN + fee, script);

        PSBTOperationsDialog dialog(nullptr, nullptr, &client_model);
        dialog.openWithPSBT(psbt);
        auto* description = dialog.findChild<QTextEdit*>("transactionDescription");
        auto* status = dialog.findChild<QLabel*>("statusBar");
        QVERIFY(description && status);
        const QString text = description->toPlainText();
        QCOMPARE(text.count("Sends "), 1);
        QVERIFY(text.contains(QString("Sends %1 to %2").arg(ltc(COIN)).arg(QString::fromStdString(EncodeDestination(address)))));
        QVERIFY(text.contains(QString("Pegs %1 into the MWEB").arg(ltc(2 * COIN))));
        QVERIFY(text.contains("Unable to calculate transaction fee or total transaction amount."));
        QVERIFY(status->text().contains("Peg-in outputs do not match the MWEB kernels"));
    }

    // The MWEB side arrives signed. Whoever signed it decides which outputs its kernel ends up
    // with, so the amount and address stated for its output prove nothing, and the peg-in is
    // what the signer pays.
    {
        const StealthAddress stated_address = StealthAddress::Random();
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(uint256::ONE, 0));
        wallet::test::AddPresignedOutputAndKernel(tx.mweb_tx, StealthAddress::Random(), 2 * COIN, fee, /*pegin=*/2 * COIN + fee);
        tx.vout.emplace_back(2 * COIN + fee, GetScriptForPegin(*tx.mweb_tx.kernels[0].GetKernelID()));
        PartiallySignedTransaction psbt(tx, 2);
        psbt.inputs[0].witness_utxo = CTxOut(2 * COIN + 2 * fee, script);
        const auto mweb_output = std::find_if(psbt.outputs.begin(), psbt.outputs.end(), [](const PSBTOutput& output) { return output.IsMWEB(); });
        QVERIFY(mweb_output != psbt.outputs.end());
        mweb_output->amount = 2 * COIN;
        mweb_output->mweb_stealth_address = stated_address;

        PSBTOperationsDialog dialog(nullptr, nullptr, &client_model);
        dialog.openWithPSBT(psbt);
        auto* description = dialog.findChild<QTextEdit*>("transactionDescription");
        QVERIFY(description);
        const QString text = description->toPlainText();
        QCOMPARE(text.count("Sends "), 0);
        QVERIFY(text.contains(QString("Pegs %1 into the MWEB").arg(ltc(2 * COIN + fee))));
        QVERIFY(text.contains(QString("States, without proof, an MWEB payment of %1 to %2")
            .arg(ltc(2 * COIN)).arg(QString::fromStdString(EncodeDestination(CTxDestination{stated_address})))));
        QVERIFY(text.contains("was signed elsewhere"));
        QVERIFY(text.contains("Pays transaction fee: " + ltc(2 * fee)));
        QVERIFY(text.contains("Total Amount: " + BitcoinUnits::formatWithUnit(unit, 2 * COIN + fee, false, BitcoinUnits::SeparatorStyle::ALWAYS)));
    }

    // No peg-in is at stake, but an MWEB output arrives signed and nobody here can open it.
    {
        const StealthAddress stated_address = StealthAddress::Random();
        CMutableTransaction tx;
        tx.mweb_tx.inputs.emplace_back(mw::Hash::ValueOf(9));
        wallet::test::AddPresignedOutputAndKernel(tx.mweb_tx, StealthAddress::Random(), 2 * COIN, fee);
        PartiallySignedTransaction psbt(tx, 2);
        psbt.inputs[0].mweb_amount = 2 * COIN + fee;
        const auto mweb_output = std::find_if(psbt.outputs.begin(), psbt.outputs.end(), [](const PSBTOutput& output) { return output.IsMWEB(); });
        QVERIFY(mweb_output != psbt.outputs.end());
        mweb_output->amount = 2 * COIN;
        mweb_output->mweb_stealth_address = stated_address;

        PSBTOperationsDialog dialog(nullptr, nullptr, &client_model);
        dialog.openWithPSBT(psbt);
        auto* description = dialog.findChild<QTextEdit*>("transactionDescription");
        QVERIFY(description);
        const QString text = description->toPlainText();
        QCOMPARE(text.count("Sends "), 0);
        QCOMPARE(text.count("Pegs "), 0);
        QVERIFY(text.contains(QString("States, without proof, an MWEB payment of %1 to %2")
            .arg(ltc(2 * COIN)).arg(QString::fromStdString(EncodeDestination(CTxDestination{stated_address})))));
        QVERIFY(text.contains("cannot be checked"));
        QVERIFY(text.contains("Total Amount: " + BitcoinUnits::formatWithUnit(unit, 0, false, BitcoinUnits::SeparatorStyle::ALWAYS)));
    }
}

// A counterparty signs the MWEB side of a peg-in that this wallet funds, with an output that the
// wallet can open and that does pay it. The counterparty can still swap that output once the
// wallet has signed, so the review must show the peg-in as what is paid and the output as a mere
// statement, and signing must go through only after the user has accepted exactly that.
void TestPSBTPeginThroughForeignKernel(WalletModel& wallet_model, CWallet& wallet, ClientModel& client_model)
{
    const auto mweb_destination = wallet.GetNewDestination(OutputType::MWEB, "");
    const auto destination = wallet.GetNewDestination(OutputType::BECH32, "");
    QVERIFY(mweb_destination && destination);
    const StealthAddress mine = std::get<StealthAddress>(*mweb_destination);
    {
        // The test wallet was set up at a version without MWEB keychains. Load
        // the one of its MWEB descriptor, so that it can open what pays it.
        LOCK(wallet.cs_wallet);
        wallet.SetMinVersion(wallet::FEATURE_MWEB);
        auto* spk_man = wallet.GetScriptPubKeyMan(OutputType::MWEB, false);
        QVERIFY(spk_man);
        spk_man->LoadMWEBKeychain();
        QVERIFY(spk_man->GetMWEBKeychain());
    }
    const CAmount fee{10000};
    const CAmount pegin{2 * COIN + fee};
    const BitcoinUnit unit = client_model.getOptionsModel()->getDisplayUnit();
    const auto ltc = [](CAmount amount) { return BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, amount); };

    const wallet::test::PeginKernelCreator counterparty(pegin, fee);
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(uint256::ONE, 0));
    tx.vout.emplace_back(pegin, GetScriptForPegin(counterparty.kernel.GetKernelID()));
    tx.mweb_tx = counterparty.PayTo(mine, 2 * COIN);
    PartiallySignedTransaction psbt(tx, 2);
    psbt.inputs[0].witness_utxo = CTxOut(pegin + fee, GetScriptForDestination(*destination));
    const auto mweb_output = std::find_if(psbt.outputs.begin(), psbt.outputs.end(), [](const PSBTOutput& output) { return output.IsMWEB(); });
    QVERIFY(mweb_output != psbt.outputs.end());
    mweb_output->amount = 2 * COIN;
    mweb_output->mweb_stealth_address = mine;

    // The wallet finds nothing wrong with the output itself.
    QVERIFY(wallet_model.wallet().getUnconfirmedMWEBOutputs(psbt).empty());
    QVERIFY(wallet_model.wallet().pegsInThroughForeignKernel(psbt));

    PSBTOperationsDialog dialog(nullptr, &wallet_model, &client_model);
    dialog.openWithPSBT(psbt);
    auto* description = dialog.findChild<QTextEdit*>("transactionDescription");
    auto* status = dialog.findChild<QLabel*>("statusBar");
    auto* sign_button = dialog.findChild<QPushButton*>("signTransactionButton");
    auto* broadcast_button = dialog.findChild<QPushButton*>("broadcastTransactionButton");
    QVERIFY(description && status && sign_button && broadcast_button);

    const QString text = description->toPlainText();
    QCOMPARE(text.count("Sends "), 0);
    QVERIFY(text.contains(QString("Pegs %1 into the MWEB").arg(ltc(pegin))));
    QVERIFY(text.contains(QString("States, without proof, an MWEB payment of %1 to %2")
        .arg(ltc(2 * COIN)).arg(QString::fromStdString(EncodeDestination(CTxDestination{mine})))));
    QVERIFY(text.contains("was signed elsewhere"));
    QVERIFY(text.contains("Total Amount: " + BitcoinUnits::formatWithUnit(unit, pegin, false, BitcoinUnits::SeparatorStyle::ALWAYS)));
    QVERIFY(text.contains("Transaction has 1 unsigned inputs."));
    QVERIFY(sign_button->isEnabled());

    // Declining leaves the transaction unsigned.
    QString question;
    AnswerMessageBox(QMessageBox::Cancel, &question);
    sign_button->click();
    QVERIFY(question.contains(QString("pegs %1 into the MWEB").arg(ltc(pegin))));
    QVERIFY(question.contains("Sign anyway?"));
    QVERIFY(status->text().contains("Transaction was not signed."));
    QVERIFY(description->toPlainText().contains("Transaction has 1 unsigned inputs."));
    QVERIFY(!broadcast_button->isEnabled());

    // Accepting signs it. The review still shows the peg-in as what is paid.
    AnswerMessageBox(QMessageBox::Yes);
    sign_button->click();
    QVERIFY(status->text().contains("Signed transaction successfully."));
    QVERIFY(!description->toPlainText().contains("unsigned inputs"));
    QVERIFY(description->toPlainText().contains(QString("Pegs %1 into the MWEB").arg(ltc(pegin))));
    QVERIFY(broadcast_button->isEnabled());
}

// Each signer returns a partial signature for the same P2WSH top-up.
void TestLIP005CombinedPSBT(TestChain100Setup& test, ClientModel& client, CMutableTransaction tx,
                           WalletModel& wallet, WalletModel& watch_only, WalletModel& blank)
{
    CKey cosigner;
    cosigner.MakeNewKey(true);
    const CScript script = GetScriptForMultisig(2, {test.coinbaseKey.GetPubKey(), cosigner.GetPubKey()});
    tx.vin.at(1).prevout = COutPoint{uint256{9}, 4};
    {
        LOCK(cs_main);
        auto& view = test.m_node.chainman->ActiveChainstate().CoinsTip();
        const CTxOut funding{10 * COIN + 10000, GetScriptForDestination(WitnessV0ScriptHash(script))};
        view.AddCoin(tx.vin[1].prevout, Coin{funding, 3, false}, false);
    }
    PartiallySignedTransaction original(tx, 2);
    QVERIFY(client.node().prepareLIP005PSBT(original));
    original.inputs[1].witness_script = script;
    const auto txdata = PrecomputePSBTData(original);
    std::vector<PartiallySignedTransaction> partials;
    for (const auto* key : {&test.coinbaseKey, &cosigner}) {
        FillableSigningProvider signer;
        QVERIFY(signer.AddKey(*key));
        partials.push_back(original);
        QVERIFY(!SignPSBTInput(signer, partials.back(), 1, &txdata));
        QVERIFY(partials.back().inputs[1].partial_sigs.size() == 1);
    }

    PartiallySignedTransaction combined;
    QVERIFY(CombinePSBTs(combined, partials) == TransactionError::OK);
    QVERIFY(combined.inputs[1].partial_sigs.size() == 2);
    QVERIFY(!PSBTInputSigned(combined.inputs[1]));
    CDataStream expected(SER_NETWORK, PROTOCOL_VERSION);
    expected << combined;
    for (WalletModel* model : {&wallet, &watch_only, &blank, static_cast<WalletModel*>(nullptr)}) {
        PSBTOperationsDialog review(nullptr, model, &client);
        review.openWithPSBT(partials.front());
        QVERIFY(!review.findChild<QPushButton*>("broadcastTransactionButton")->isEnabled());
        review.openWithPSBT(combined);
        QVERIFY(!review.findChild<QPushButton*>("signTransactionButton")->isEnabled());
        QVERIFY(review.findChild<QPushButton*>("broadcastTransactionButton")->isEnabled());
        QVERIFY(review.findChild<QLabel*>("statusBar")->text().contains("Sidechain deposit is ready for broadcast."));
        QVERIFY(!review.findChild<QTextEdit*>("transactionDescription")->toPlainText().contains("unsigned inputs"));

        if (model == &blank) {
            // The node can finalize the two signatures without any wallet keys.
            QVERIFY(!test.m_node.chain->isInMempool(tx.GetHash()));
            review.findChild<QPushButton*>("broadcastTransactionButton")->click();
            auto& pool = *test.m_node.mempool;
            const auto accepted = pool.get(tx.GetHash());
            QVERIFY2(accepted, qPrintable(review.findChild<QLabel*>("statusBar")->text()));
            auto copy = combined;
            const auto finalized = client.node().finalizePSBT(copy);
            QVERIFY(finalized.has_value());
            QVERIFY(accepted->GetWitnessHash() == CTransaction{*finalized}.GetWitnessHash());

            // Free the treasury for the independent stale and signing cases.
            WITH_LOCK(pool.cs, pool.removeRecursive(*accepted, MemPoolRemovalReason::REORG));
        }

        // Review and broadcast keep the supplied PSBT intact for export.
        review.copyToClipboard();
        QCOMPARE(QByteArray::fromBase64(QApplication::clipboard()->text().toLatin1()), QByteArray::fromStdString(expected.str()));
    }

    // Spending the funding coin after review must invalidate the combined deposit.
    PSBTOperationsDialog stale(nullptr, &blank, &client);
    stale.openWithPSBT(combined);
    auto* broadcast = stale.findChild<QPushButton*>("broadcastTransactionButton");
    QVERIFY(broadcast->isEnabled());
    {
        LOCK(cs_main);
        QVERIFY(test.m_node.chainman->ActiveChainstate().CoinsTip().SpendCoin(tx.vin[1].prevout));
    }
    broadcast->click();
    QVERIFY(!broadcast->isEnabled());
    QVERIFY(stale.findChild<QLabel*>("statusBar")->text().contains("Cannot finalize"));
    QVERIFY(!test.m_node.chain->isInMempool(tx.GetHash()));
    stale.copyToClipboard();
    QCOMPARE(QByteArray::fromBase64(QApplication::clipboard()->text().toLatin1()), QByteArray::fromStdString(expected.str()));
}

// Exercise the real Sign and Broadcast buttons, including a treasury change
// between review and submission. No wallet is needed to open a signed PSBT.
void TestLIP005PSBT(TestChain100Setup& test, WalletModel& wallet, WalletModel& watch_only, WalletModel& blank, ClientModel& client)
{
    auto& manager = *test.m_node.chainman;
    const auto& network = manager.GetConsensus().hashGenesisBlock;
    const auto id = lip005::RegistrationId(network, 1, uint256{7}, 1);
    const CScript treasury = lip005::TreasuryScript(id);
    const COutPoint funding{uint256{9}, 1};
    const COutPoint extra{uint256{9}, 2};
    const COutPoint shared{uint256{9}, 3};
    const CTxDestination mine = WitnessV0KeyHash(test.coinbaseKey.GetPubKey());
    const CTxDestination external = WitnessV0KeyHash{};
    const COutPoint old{uint256{10}, 0};
    const auto install = [&](const COutPoint& outpoint) {
        lip005::State state;
        auto& reg = state.registrations[id];
        reg.proposal = {1, "Wallet", uint256{8}, uint256{9}, 1, false};
        reg.status = lip005::Status::ACTIVE;
        reg.origin = {uint256{7}, 1, 1};
        reg.activation = uint256{11};
        reg.activation_height = 2;
        reg.outpoint = outpoint;
        reg.escrow = outpoint.IsNull() ? 0 : 100 * COIN;
        LOCK(cs_main);
        auto& view = manager.ActiveChainstate().CoinsTip();
        if (!outpoint.IsNull()) view.AddCoin(outpoint, Coin{CTxOut{reg.escrow, treasury}, 3, false}, true);
        const auto* tip = manager.ActiveTip();
        view.SetLIP005State(std::move(state), manager.GetConsensus(), tip->nHeight, tip->GetBlockHash(), tip->pprev->GetBlockHash());
    };
    {
        LOCK(cs_main);
        auto& view = manager.ActiveChainstate().CoinsTip();
        const auto script = GetScriptForDestination(mine);
        view.AddCoin(funding, Coin{CTxOut{10 * COIN + 10000, script}, 3, false}, false);
        view.AddCoin(extra, Coin{CTxOut{2 * COIN, script}, 3, false}, false);
        view.AddCoin(shared, Coin{CTxOut{2 * COIN, GetScriptForDestination(external)}, 3, false}, false);
    }
    for (bool topup : {false, true}) {
        install(topup ? old : COutPoint{});
        CMutableTransaction tx;
        if (topup) tx.vin.emplace_back(old);
        tx.vin.emplace_back(funding);
        tx.vout.emplace_back((topup ? 110 : 10) * COIN, treasury);
        tx.vout.emplace_back(0, lip005::EncodeScript(lip005::Deposit{id, uint256{3}}));

        // Keep output 2 visible in every preview. Only a return to the
        // funding wallet is excluded from the total paid to others.
        const auto check_preview = [&](WalletModel* model, const COutPoint& input, const CTxDestination& dest, bool change) {
            auto payment = tx;
            payment.vin.emplace_back(input);
            payment.vout.emplace_back(2 * COIN, GetScriptForDestination(dest));
            PSBTOperationsDialog preview(nullptr, model, &client);
            preview.openWithPSBT(PartiallySignedTransaction(payment, topup ? 2 : 0));
            auto* description = preview.findChild<QTextEdit*>("transactionDescription");
            QVERIFY(description);
            const QString text = description->toPlainText();
            const auto ltc = [](CAmount value) { return BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, value); };
            QVERIFY(text.contains("Deposits " + ltc(10 * COIN)));
            const QString line = change ? "Returns %1 in change to %2" : "Sends %1 to %2";
            QVERIFY(text.contains(line.arg(ltc(2 * COIN)).arg(QString::fromStdString(EncodeDestination(dest)))));
            QCOMPARE(text.count("Sends "), change ? 0 : 1);
            QVERIFY(text.contains("Pays transaction fee: " + ltc(10000)));
            const auto unit = client.getOptionsModel()->getDisplayUnit();
            QVERIFY(text.contains("Total Amount: " + BitcoinUnits::formatWithUnit(unit, (change ? 10 : 12) * COIN,
                false, BitcoinUnits::SeparatorStyle::ALWAYS)));
        };
        check_preview(&wallet, extra, mine, true);
        check_preview(&watch_only, extra, mine, true);
        check_preview(&wallet, extra, external, false);
        check_preview(nullptr, extra, mine, false);
        check_preview(&wallet, shared, mine, false);

        // Review with no signing wallet. Neither button can be used, but
        // the node can verify the deposit and resolve its previous outputs.
        PSBTOperationsDialog unsigned_review(nullptr, nullptr, &client);
        PartiallySignedTransaction unsigned_psbt(tx, topup ? 2 : 0);
        unsigned_review.openWithPSBT(unsigned_psbt);
        auto* unsigned_text = unsigned_review.findChild<QTextEdit*>("transactionDescription");
        QVERIFY(unsigned_text);
        QVERIFY(!unsigned_review.findChild<QPushButton*>("signTransactionButton")->isEnabled());
        QVERIFY(!unsigned_review.findChild<QPushButton*>("broadcastTransactionButton")->isEnabled());
        QVERIFY(unsigned_text->toPlainText().contains("Deposits " + BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, 10 * COIN)));
        QVERIFY(unsigned_text->toPlainText().contains("Transaction has 1 unsigned inputs."));
        QVERIFY(!unsigned_text->toPlainText().contains("Sends "));
        unsigned_review.copyToClipboard();
        CDataStream original(SER_NETWORK, PROTOCOL_VERSION);
        original << unsigned_psbt;
        QCOMPARE(QByteArray::fromBase64(QApplication::clipboard()->text().toLatin1()), QByteArray::fromStdString(original.str()));

        // A watch-only wallet reviewing a populated PSBT must see the same
        // amount and unsigned input count, even with both actions disabled.
        auto populated = unsigned_psbt;
        QVERIFY(client.node().prepareLIP005PSBT(populated));
        PSBTOperationsDialog watch_review(nullptr, &watch_only, &client);
        watch_review.openWithPSBT(populated);
        QVERIFY(!watch_review.findChild<QPushButton*>("signTransactionButton")->isEnabled());
        QVERIFY(!watch_review.findChild<QPushButton*>("broadcastTransactionButton")->isEnabled());
        QCOMPARE(watch_review.findChild<QTextEdit*>("transactionDescription")->toPlainText(), unsigned_text->toPlainText());

        if (topup) {
            TestLIP005CombinedPSBT(test, client, tx, wallet, watch_only, blank);

            // An external signer can supply a final witness with no sighash
            // metadata. Show the same funding guidance even without a wallet.
            FillableSigningProvider signer;
            QVERIFY(signer.AddKey(test.coinbaseKey));
            auto external_psbt = populated;
            const auto txdata = PrecomputePSBTData(external_psbt);
            QVERIFY(SignPSBTInput(signer, external_psbt, 1, &txdata, SIGHASH_NONE));
            QVERIFY(!external_psbt.inputs[1].sighash_type);
            QVERIFY(PSBTInputSignedAndVerified(external_psbt, 1, &txdata));
            const auto check_retry = [&](const PartiallySignedTransaction& previous) {
                for (WalletModel* model : {&wallet, &watch_only, &blank, static_cast<WalletModel*>(nullptr)}) {
                    PSBTOperationsDialog retry(nullptr, model, &client);
                    retry.openWithPSBT(previous);
                    const auto message = retry.findChild<QLabel*>("statusBar")->text();
                    QVERIFY2(message.contains("Replace the funding signatures using SIGHASH_ALL"), qPrintable(message));
                    QVERIFY(!retry.findChild<QPushButton*>("signTransactionButton")->isEnabled());
                    QVERIFY(!retry.findChild<QPushButton*>("broadcastTransactionButton")->isEnabled());
                }
            };
            check_retry(external_psbt);

            // A fee revision also needs a new signature from the funding wallet.
            auto signed_original = populated;
            QVERIFY(SignPSBTInput(signer, signed_original, 1, &txdata, SIGHASH_ALL));
            auto revised = tx;
            --revised.vout[0].nValue;
            PartiallySignedTransaction stale(revised, 2);
            stale.inputs = signed_original.inputs;
            check_retry(stale);
        }

        PSBTOperationsDialog dialog(nullptr, &wallet, &client);
        dialog.openWithPSBT(unsigned_psbt);
        auto* sign = dialog.findChild<QPushButton*>("signTransactionButton");
        auto* broadcast = dialog.findChild<QPushButton*>("broadcastTransactionButton");
        auto* status = dialog.findChild<QLabel*>("statusBar");
        QVERIFY(sign && broadcast && status);
        QVERIFY(sign->isEnabled() && !broadcast->isEnabled());
        sign->click();
        QVERIFY2(broadcast->isEnabled(), qPrintable(status->text()));
        dialog.copyToClipboard();
        PartiallySignedTransaction signed_psbt;
        std::string error;
        QVERIFY(DecodeBase64PSBT(signed_psbt, QApplication::clipboard()->text().toStdString(), error));
        if (topup) QVERIFY(!PSBTInputSigned(signed_psbt.inputs[0]));

        PSBTOperationsDialog review(nullptr, nullptr, &client);
        review.openWithPSBT(signed_psbt);
        auto* ready = review.findChild<QPushButton*>("broadcastTransactionButton");
        auto* description = review.findChild<QTextEdit*>("transactionDescription");
        QVERIFY(ready && ready->isEnabled() && description);
        const auto text = description->toPlainText();
        QVERIFY(!text.contains("unsigned inputs"));
        QVERIFY(!text.contains("Sends "));
        QVERIFY(text.contains("Deposits " + BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, 10 * COIN)));
        QVERIFY(text.contains(QString::fromStdString(HexStr(id))));
        QVERIFY(text.contains(QString::fromStdString(HexStr(uint256{3}))));

        install(COutPoint{uint256{12}, 0});
        broadcast->click();
        QVERIFY(!broadcast->isEnabled());
        QVERIFY(status->text().contains("Cannot finalize"));
        QVERIFY(!test.m_node.chain->isInMempool(tx.GetHash()));
        review.openWithPSBT(signed_psbt);
        QVERIFY(!ready->isEnabled());
        QVERIFY(description->toPlainText().contains("Cannot verify this sidechain deposit"));
        QVERIFY(!description->toPlainText().contains("Sends "));

        if (topup) {
            install(old);
            dialog.openWithPSBT(signed_psbt);
            QVERIFY(broadcast->isEnabled());
            broadcast->click();
            QVERIFY2(test.m_node.chain->isInMempool(tx.GetHash()), qPrintable(status->text()));
        }
    }
}

enum class DepositRefresh { REDISCOVER, DESCRIPTORS, LEGACY, NO_BLOCKS };

// Import the remaining funding and change descriptors with the history open.
// The wallet initially recognizes either a funding input or only the change.
void TestLIP005History(TestChain100Setup& test, CWallet& watch, WalletModel& model, bool change_first, DepositRefresh refresh)
{
    const bool held = refresh != DepositRefresh::REDISCOVER;
    const auto index = static_cast<uint32_t>(refresh);
    CKey extra, unknown;
    extra.MakeNewKey(true);
    unknown.MakeNewKey(true);
    const auto& first = change_first ? unknown : test.coinbaseKey;
    const auto& change = change_first ? test.coinbaseKey : unknown;
    CMutableTransaction funding;
    funding.vin.emplace_back(change_first ? uint256{33} : uint256{31}, index);
    funding.vout.emplace_back(5 * COIN, GetScriptForDestination(WitnessV0KeyHash(first.GetPubKey())));
    funding.vout.emplace_back(7 * COIN + 1000, GetScriptForDestination(WitnessV0KeyHash(extra.GetPubKey())));
    CMutableTransaction topup;
    topup.vin.emplace_back(change_first ? uint256{34} : uint256{32}, index);
    topup.vin.emplace_back(funding.GetHash(), 0);
    topup.vin.emplace_back(funding.GetHash(), 1);
    topup.vout.emplace_back(110 * COIN, lip005::TreasuryScript(uint256{17}));
    topup.vout.emplace_back(0, lip005::EncodeScript(lip005::Deposit{uint256{17}, uint256{20}}));
    topup.vout.emplace_back(2 * COIN, GetScriptForDestination(WitnessV0KeyHash(change.GetPubKey())));
    const auto tx = MakeTransactionRef(topup);
    {
        LOCK(watch.cs_wallet);
        watch.SetLastBlockProcessed(105, WITH_LOCK(cs_main, return test.m_node.chainman->ActiveChain().Tip()->GetBlockHash()));
        QVERIFY(watch.AddToWallet(MakeTransactionRef(funding), std::nullopt, wallet::TxStateInactive{}));
        auto* record = watch.AddToWallet(tx, std::nullopt, wallet::TxStateInactive{});
        QVERIFY(record);
        // Supply the old treasury value as the confirmed-history lookup would.
        record->m_lip005_deposit = true;
        record->m_lip005_previous = 100 * COIN;
        record->m_lip005_hold = held;
    }
    const auto import_descriptor = [&](const CKey& key) {
        {
            LOCK(watch.cs_wallet);
            FlatSigningProvider provider;
            std::string error;
            auto desc = Parse("wpkh(" + HexStr(key.GetPubKey()) + ")", provider, error, false);
            QVERIFY(desc);
            WalletDescriptor descriptor(std::move(desc), 0, 0, 1, 1);
            QVERIFY(watch.AddWalletDescriptor(descriptor, provider, "", false));
            if (!held) {
                // An ordinary rescan can rediscover the transaction itself.
                QVERIFY(watch.AddToWallet(tx, std::nullopt, wallet::TxStateInactive{}));
                return;
            }
        }
        // A held deposit is absent from the chain and mempool. Exercise both
        // importdescriptors and the update-disabled scan used by importwallet.
        WalletRescanReserver reserver(watch);
        QVERIFY(reserver.reserve());
        const bool update = refresh != DepositRefresh::LEGACY;
        const int64_t start = refresh == DepositRefresh::NO_BLOCKS
            ? WITH_LOCK(cs_main, return test.m_node.chainman->ActiveChain().Tip()->GetBlockTimeMax()) + TIMESTAMP_WINDOW + 1
            : 0;
        QCOMPARE(watch.RescanFromTime(start, reserver, update), start);
        if (!update) watch.MarkDirty();
        watch.ResubmitWalletTransactions(/*relay=*/false, /*force=*/true);
        QVERIFY(WITH_LOCK(watch.cs_wallet, return watch.mapWallet.at(tx->GetHash()).m_lip005_hold));
        QVERIFY(!test.m_node.chain->isInMempool(tx->GetHash()));
    };
    auto* table = model.getTransactionTableModel();
    const auto hash = QString::fromStdString(tx->GetHash().GetHex());
    const auto matches = [&](int row) {
        return table->index(row, 0).data(TransactionTableModel::TxHashRole).toString() == hash;
    };
    const auto check = [&](const QList<qint64>& expected) {
        QCoreApplication::processEvents();
        QList<qint64> displayed, fresh;
        for (int row = 0; row < table->rowCount({}); ++row) {
            if (matches(row)) displayed.append(table->index(row, 0).data(TransactionTableModel::AmountRole).toLongLong());
        }
        for (const auto& record : model.wallet().getWalletTxRecords(tx->GetHash())) fresh.append(record.GetNet());
        QCOMPARE(fresh, expected);
        QCOMPARE(displayed, fresh);
    };
    check({change_first ? 2 * COIN : -5 * COIN});
    QSignalSpy resets(table, &QAbstractItemModel::modelReset);
    int updates{0};
    auto handler = model.wallet().handleTransactionChanged([&](const uint256& changed, ChangeType status) {
        if (changed != tx->GetHash()) return;
        QCOMPARE(status, CT_UPDATED);
        ++updates;
    });
    // A rescan can also add unrelated wallet rows.
    int inserted{0}, removed{0};
    QObject observer;
    QObject::connect(table, &QAbstractItemModel::rowsInserted, &observer, [&](const QModelIndex&, int begin, int end) {
        for (int row = begin; row <= end; ++row) {
            if (!matches(row)) continue;
            ++inserted;
            QVERIFY(table->processingQueuedTransactions());
        }
    });
    QObject::connect(table, &QAbstractItemModel::rowsAboutToBeRemoved, &observer, [&](const QModelIndex&, int begin, int end) {
        for (int row = begin; row <= end; ++row) {
            if (matches(row)) ++removed;
        }
    });
    if (change_first) {
        import_descriptor(first);
        check({-3 * COIN});
        import_descriptor(extra);
    } else {
        import_descriptor(extra);
        check({-10 * COIN - 1000, -2 * COIN});
        QVERIFY(!table->processingQueuedTransactions());
        import_descriptor(change);
    }
    check({-10 * COIN - 1000});
    QCOMPARE(updates, 2);
    QCOMPARE(inserted, change_first ? 0 : 1);
    QCOMPARE(removed, change_first ? 0 : 1);
    QCOMPARE(resets.size(), 0);
}

// Exercise a held descendant through the transaction view. The native wallet
// and functional tests cover the competing treasury which originally set the hold.
void TestLIP005Retry(TransactionView& view, CWallet& wallet, const uint256& txid)
{
    {
        LOCK(wallet.cs_wallet);
        wallet.mapWallet.at(txid).m_lip005_hold = true;
        QVERIFY(wallet::WalletBatch{wallet.GetDatabase()}.WriteTx(wallet.mapWallet.at(txid)));
    }
    const auto held = [&] { LOCK(wallet.cs_wallet); return wallet.mapWallet.at(txid).m_lip005_hold; };
    QSignalSpy messages(&view, &TransactionView::message);
    QString prompt;
    view.focusTransaction(txid);
    AnswerMessageBox(QMessageBox::Cancel, &prompt);
    QVERIFY(QMetaObject::invokeMethod(&view, "rebroadcastTx"));
    QVERIFY(prompt.contains(QString::fromStdString(txid.GetHex())));
    QVERIFY(messages.isEmpty() && held());

    // A change during confirmation must be reported and leave the hold intact.
    view.focusTransaction(txid);
    QTimer::singleShot(0, [&wallet] { wallet.SetBroadcastTransactions(false); });
    AnswerMessageBox(QMessageBox::Yes);
    QVERIFY(QMetaObject::invokeMethod(&view, "rebroadcastTx"));
    wallet.SetBroadcastTransactions(true);
    QCOMPARE(messages.size(), 1);
    QCOMPARE(messages.takeFirst().at(0).toString(), QString("Rebroadcast failed"));
    QVERIFY(held());

#ifdef USE_SQLITE
    // Refuse writes on this in-memory database for one approval only.
    auto* db = dynamic_cast<wallet::SQLiteDatabase*>(&wallet.GetDatabase());
    QVERIFY(db);
    view.focusTransaction(txid);
    AnswerMessageBox(QMessageBox::Yes);
    QCOMPARE(sqlite3_exec(db->m_db, "PRAGMA query_only = ON", nullptr, nullptr, nullptr), SQLITE_OK);
    const bool invoked = QMetaObject::invokeMethod(&view, "rebroadcastTx");
    QCOMPARE(sqlite3_exec(db->m_db, "PRAGMA query_only = OFF", nullptr, nullptr, nullptr), SQLITE_OK);
    QVERIFY(invoked);
    QCOMPARE(messages.size(), 1);
    const auto warning = messages.takeFirst();
    QCOMPARE(warning.at(0).toString(), QString("Transaction submitted, hold remains"));
    QVERIFY(warning.at(1).toString().contains(QString::fromStdString(txid.GetHex())));
    QVERIFY(held());
#endif

    view.focusTransaction(txid);
    AnswerMessageBox(QMessageBox::Yes);
    QVERIFY(QMetaObject::invokeMethod(&view, "rebroadcastTx"));
    QCOMPARE(messages.size(), 1);
    QCOMPARE(messages.takeFirst().at(0).toString(), QString("Transaction submitted"));
    QVERIFY(!held());
}

//! Wallet widgets must display correct sends, balances and PSBTs, manage payment requests, and honor MWEB selections.
//
// Test widgets can be debugged interactively calling show() on them and
// manually running the event loop, e.g.:
//
//     sendCoinsDialog.show();
//     QEventLoop().exec();
//
// This also requires overriding the default minimal Qt platform:
//
//     QT_QPA_PLATFORM=xcb     src/qt/test/test_litecoin-qt  # Linux
//     QT_QPA_PLATFORM=windows src/qt/test/test_litecoin-qt  # Windows
//     QT_QPA_PLATFORM=cocoa   src/qt/test/test_litecoin-qt  # macOS
void TestGUI(interfaces::Node& node)
{
    // Set up wallet and chain with 105 blocks (5 mature blocks for spending).
    TestChain100Setup test{CBaseChainParams::REGTEST, {"-lip005height=1"}};
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    auto wallet_loader = interfaces::MakeWalletLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.wallet_loader = wallet_loader.get();
    node.setContext(&test.m_node);
    const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", gArgs, CreateMockWalletDatabase());
    wallet->LoadWallet();
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    {
        LOCK(wallet->cs_wallet);
        wallet->SetupDescriptorScriptPubKeyMans();

        // Add the coinbase key
        FlatSigningProvider provider;
        std::string error;
        std::unique_ptr<Descriptor> desc = Parse("combo(" + EncodeSecret(test.coinbaseKey) + ")", provider, error, /* require_checksum=*/ false);
        assert(desc);
        WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
        if (!wallet->AddWalletDescriptor(w_desc, provider, "", false)) assert(false);
        CTxDestination dest = GetDestinationForKey(test.coinbaseKey.GetPubKey(), wallet->m_default_address_type, SecretKey{});
        wallet->SetAddressBook(dest, "", "receive");
        wallet->SetLastBlockProcessed(105, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    }
    {
        WalletRescanReserver reserver(*wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet->ScanForWalletTransactions(Params().GetConsensus().hashGenesisBlock, /*start_height=*/0, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/false);
        QCOMPARE(result.status, CWallet::ScanResult::SUCCESS);
        QCOMPARE(result.last_scanned_block, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
        QVERIFY(result.last_failed_block.IsNull());
    }
    wallet->SetBroadcastTransactions(true);

    // Create widgets for sending coins and listing transactions.
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    SendCoinsDialog sendCoinsDialog(platformStyle.get());
    TransactionView transactionView(platformStyle.get());
    OptionsModel optionsModel(node);
    bilingual_str error;
    QVERIFY(optionsModel.Init(error));
    ClientModel clientModel(node, &optionsModel);
    WalletContext& context = *node.walletLoader().context();
    AddWallet(context, wallet);
    WalletModel walletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
    RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
    sendCoinsDialog.setModel(&walletModel);
    transactionView.setModel(&walletModel);

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalance(), sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    TestSendCoinsRecipientAmounts(walletModel, *wallet);

    // Keep all transactions in the model while showing only the five most recent on the overview.
    OverviewPage overviewPage(platformStyle.get());
    overviewPage.setWalletModel(&walletModel);
    auto* recent = overviewPage.findChild<QListView*>("listTransactions");
    QVERIFY(recent);
    const auto check_recent = [&] {
        QVERIFY(recent->model()->rowCount() > 5);
        for (int row = 0; row < recent->model()->rowCount(); ++row) {
            QCOMPARE(recent->isRowHidden(row), row >= 5);
        }
    };
    check_recent();

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    QCOMPARE(transactionTableModel->rowCount({}), 105);
    uint256 txid1 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 5 * COIN, false /* rbf */);
    uint256 txid2 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 10 * COIN, true /* rbf */);
    QCOMPARE(transactionTableModel->rowCount({}), 107);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());
    check_recent();
    TestLIP005Retry(transactionView, *wallet, txid1);

    // Call bumpfee. Test disabled, canceled, enabled, then failing cases.
    // Litecoin: Disable BumpFee tests
    //BumpFee(transactionView, txid1, true /* expect disabled */, "not BIP 125 replaceable" /* expected error */, false /* cancel */);
    //BumpFee(transactionView, txid2, false /* expect disabled */, {} /* expected error */, true /* cancel */);
    //BumpFee(transactionView, txid2, false /* expect disabled */, {} /* expected error */, false /* cancel */);
    //BumpFee(transactionView, txid2, true /* expect disabled */, "already bumped" /* expected error */, false /* cancel */);

    // Check current balance on OverviewPage
    walletModel.pollBalanceChanged(); // Manual balance polling update
    CompareBalance(walletModel, walletModel.wallet().getBalance(), overviewPage.findChild<QLabel*>("labelBalance"));

    // Check Request Payment button
    ReceiveCoinsDialog receiveCoinsDialog(platformStyle.get());
    receiveCoinsDialog.setModel(&walletModel);
    RecentRequestsTableModel* requestTableModel = walletModel.getRecentRequestsTableModel();

    // Label input
    QLineEdit* labelInput = receiveCoinsDialog.findChild<QLineEdit*>("reqLabel");
    labelInput->setText("TEST_LABEL_1");

    // Amount input
    BitcoinAmountField* amountInput = receiveCoinsDialog.findChild<BitcoinAmountField*>("reqAmount");
    amountInput->setValue(1);

    // Message input
    QLineEdit* messageInput = receiveCoinsDialog.findChild<QLineEdit*>("reqMessage");
    messageInput->setText("TEST_MESSAGE_1");
    int initialRowCount = requestTableModel->rowCount({});
    QPushButton* requestPaymentButton = receiveCoinsDialog.findChild<QPushButton*>("receiveButton");
    requestPaymentButton->click();
    QString address;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->inherits("ReceiveRequestDialog")) {
            ReceiveRequestDialog* receiveRequestDialog = qobject_cast<ReceiveRequestDialog*>(widget);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("payment_header")->text(), QString("Payment information"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("uri_tag")->text(), QString("URI:"));
            QString uri = receiveRequestDialog->QObject::findChild<QLabel*>("uri_content")->text();
            QCOMPARE(uri.count("litecoin:"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("address_tag")->text(), QString("Address:"));
            QVERIFY(address.isEmpty());
            address = receiveRequestDialog->QObject::findChild<QLabel*>("address_content")->text();
            QVERIFY(!address.isEmpty());

            QCOMPARE(uri.count("amount=0.00000001"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_tag")->text(), QString("Amount:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_content")->text(), QString::fromStdString("0.00000001 " + CURRENCY_UNIT));

            QCOMPARE(uri.count("label=TEST_LABEL_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_tag")->text(), QString("Label:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_content")->text(), QString("TEST_LABEL_1"));

            QCOMPARE(uri.count("message=TEST_MESSAGE_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_tag")->text(), QString("Message:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_content")->text(), QString("TEST_MESSAGE_1"));
        }
    }

    // Clear button
    QPushButton* clearButton = receiveCoinsDialog.findChild<QPushButton*>("clearButton");
    clearButton->click();
    QCOMPARE(labelInput->text(), QString(""));
    QCOMPARE(amountInput->value(), CAmount(0));
    QCOMPARE(messageInput->text(), QString(""));

    // Check addition to history
    int currentRowCount = requestTableModel->rowCount({});
    QCOMPARE(currentRowCount, initialRowCount+1);

    // Check addition to wallet
    std::vector<std::string> requests = walletModel.wallet().getAddressReceiveRequests();
    QCOMPARE(requests.size(), size_t{1});
    RecentRequestEntry entry;
    CDataStream{MakeUCharSpan(requests[0]), SER_DISK, CLIENT_VERSION} >> entry;
    QCOMPARE(entry.nVersion, int{1});
    QCOMPARE(entry.id, int64_t{1});
    QVERIFY(entry.date.isValid());
    QCOMPARE(entry.recipient.address, address);
    QCOMPARE(entry.recipient.label, QString{"TEST_LABEL_1"});
    QCOMPARE(entry.recipient.amount, CAmount{1});
    QCOMPARE(entry.recipient.message, QString{"TEST_MESSAGE_1"});
    QCOMPARE(entry.recipient.sPaymentRequest, std::string{});
    QCOMPARE(entry.recipient.authenticatedMerchant, QString{});

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);

    // Check removal from wallet
    QCOMPARE(walletModel.wallet().getAddressReceiveRequests().size(), size_t{0});

    TestMWEBCoinControl(walletModel, *wallet, platformStyle.get());
    TestSendCoinsAddressEntry(walletModel, platformStyle.get());
    TestSendCoinsDust(walletModel, platformStyle.get());
    TestPSBTOperations(clientModel, platformStyle.get());
    TestPSBTReviewOfUnverifiableMWEB(clientModel);
    TestPSBTPeginThroughForeignKernel(walletModel, *wallet, clientModel);
    const auto make_watch_wallet = [&](const std::string& name) {
        auto watch = std::make_shared<CWallet>(test.m_node.chain.get(), name, gArgs, CreateMockWalletDatabase());
        watch->LoadWallet();
        watch->SetWalletFlag(wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        watch->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        return watch;
    };
    auto blank = make_watch_wallet("blank");
    blank->SetWalletFlag(wallet::WALLET_FLAG_BLANK_WALLET);
    QVERIFY(blank->GetAllScriptPubKeyMans().empty());
    WalletModel blank_model(interfaces::MakeWallet(context, blank), clientModel, platformStyle.get());
    auto watch_only = make_watch_wallet("watch");
    {
        LOCK(watch_only->cs_wallet);
        FlatSigningProvider provider;
        std::string parse_error;
        auto desc = Parse("wpkh(" + HexStr(test.coinbaseKey.GetPubKey()) + ")", provider, parse_error, false);
        QVERIFY(desc);
        WalletDescriptor descriptor(std::move(desc), 0, 0, 1, 1);
        QVERIFY(watch_only->AddWalletDescriptor(descriptor, provider, "", false));
    }
    WalletModel watch_model(interfaces::MakeWallet(context, watch_only), clientModel, platformStyle.get());
    TestLIP005PSBT(test, walletModel, watch_model, blank_model, clientModel);
    for (const auto refresh : {DepositRefresh::REDISCOVER, DepositRefresh::DESCRIPTORS, DepositRefresh::LEGACY, DepositRefresh::NO_BLOCKS}) {
        TestLIP005History(test, *watch_only, watch_model, /*change_first=*/false, refresh);
        TestLIP005History(test, *watch_only, watch_model, /*change_first=*/true, refresh);
    }
}

} // namespace

void WalletTests::walletTests()
{
#ifdef Q_OS_MACOS
    if (QApplication::platformName() == "minimal") {
        // Disable for mac on "minimal" platform to avoid crashes inside the Qt
        // framework when it tries to look up unimplemented cocoa functions,
        // and fails to handle returned nulls
        // (https://bugreports.qt.io/browse/QTBUG-49686).
        QWARN("Skipping WalletTests on mac build with 'minimal' platform set due to Qt bugs. To run AppTests, invoke "
              "with 'QT_QPA_PLATFORM=cocoa test_litecoin-qt' on mac, or else use a linux or windows build.");
        return;
    }
#endif
    TestGUI(m_node);
}
