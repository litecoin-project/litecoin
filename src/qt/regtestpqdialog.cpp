// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/regtestpqdialog.h>

#include <interfaces/node.h>
#include <qt/walletmodel.h>
#include <qt/walletview.h>
#include <univalue.h>

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QInputDialog>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QUrl>
#include <QVBoxLayout>

namespace {
QString Text(const UniValue& value)
{
    return QString::fromStdString(value.getValStr());
}
} // namespace

void ShowRegtestPQDialog(WalletModel* model, WalletView* parent)
{
    QDialog dialog(parent);
    dialog.setObjectName("regtestPQDialog");
    dialog.setWindowTitle(QObject::tr("Hybrid wallet — regtest") + " [" + model->getWalletName() + "]");
    auto* layout = new QVBoxLayout(&dialog);
    auto* warning = new QLabel(QObject::tr("Regtest only. Keep an encrypted backup of this wallet. "
                                          "After restoring an older copy, recover addresses before creating new ones."));
    warning->setWordWrap(true);
    layout->addWidget(warning);

    auto* receive = new QGroupBox(QObject::tr("Receive"));
    auto* receive_layout = new QVBoxLayout(receive);
    auto* controls = new QHBoxLayout();
    auto* suite = new QComboBox();
    suite->setObjectName("pqSuite");
    suite->addItem("ML-DSA-44 + Schnorr", "mldsa44");
    suite->addItem("Falcon-512 (padded) + Schnorr", "falcon512");
    controls->addWidget(suite, 1);
    auto* create = new QPushButton(QObject::tr("New address"));
    create->setObjectName("pqCreate");
    controls->addWidget(create);
    auto* backup = new QPushButton(QObject::tr("Back up wallet…"));
    controls->addWidget(backup);
    auto* recover = new QPushButton(QObject::tr("Recover addresses…"));
    recover->setObjectName("pqRecover");
    controls->addWidget(recover);
    QObject::connect(backup, &QPushButton::clicked, parent, &WalletView::backupWallet);
    receive_layout->addLayout(controls);
    auto* addresses = new QHBoxLayout();
    auto* address = new QComboBox();
    address->setObjectName("pqAddress");
    address->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    address->setMinimumContentsLength(78);
    addresses->addWidget(address, 1);
    auto* copy = new QPushButton(QObject::tr("Copy address"));
    addresses->addWidget(copy);
    QObject::connect(copy, &QPushButton::clicked, &dialog, [address] {
        QApplication::clipboard()->setText(address->currentData().toString());
    });
    receive_layout->addLayout(addresses);
    layout->addWidget(receive);

    auto* migrate = new QGroupBox(QObject::tr("Move confirmed funds within this wallet"));
    auto* form = new QFormLayout(migrate);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    auto* source = new QComboBox();
    auto* destination = new QComboBox();
    source->setObjectName("pqFrom");
    destination->setObjectName("pqTo");
    form->addRow(QObject::tr("From"), source);
    form->addRow(QObject::tr("To"), destination);
    auto* rate = new QSpinBox();
    rate->setRange(1, 100000);
    rate->setValue(10);
    rate->setSuffix(QObject::tr(" litoshis/vB"));
    form->addRow(QObject::tr("Fee rate"), rate);
    auto* summary = new QLabel();
    summary->setObjectName("pqReview");
    summary->setTextFormat(Qt::PlainText);
    summary->setTextInteractionFlags(Qt::TextSelectableByMouse);
    summary->setMinimumHeight(summary->fontMetrics().lineSpacing() * 4);
    form->addRow(summary);
    auto* actions = new QHBoxLayout();
    auto* refresh = new QPushButton(QObject::tr("Refresh"));
    auto* preview = new QPushButton(QObject::tr("Preview"));
    auto* send = new QPushButton(QObject::tr("Sign and send…"));
    preview->setObjectName("pqPreview");
    send->setObjectName("pqSign");
    actions->addWidget(refresh);
    actions->addStretch();
    actions->addWidget(preview);
    actions->addWidget(send);
    form->addRow(actions);
    layout->addWidget(migrate);
    auto* status = new QLabel();
    status->setObjectName("pqStatus");
    status->setTextFormat(Qt::PlainText);
    status->setWordWrap(true);
    status->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(status);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);

    const auto uri = "/wallet/" + QUrl::toPercentEncoding(model->getWalletName()).toStdString();
    auto rpc = [&](const std::string& method, std::initializer_list<UniValue> args) {
        UniValue params(UniValue::VARR);
        for (const auto& arg : args) params.push_back(arg);
        return model->node().executeRpc(method, params, uri);
    };
    auto run = [&](auto action) {
        status->clear();
        try {
            action();
        } catch (const UniValue& e) {
            status->setText(Text(e["message"]));
        } catch (const std::exception& e) {
            status->setText(QString::fromUtf8(e.what()));
        }
    };
    std::string approval;
    auto invalidate = [&] {
        approval.clear();
        send->setEnabled(false);
        preview->setEnabled(source->currentIndex() >= 0 && destination->currentIndex() >= 0 &&
                            source->currentData() != destination->currentData());
        summary->setText(QObject::tr("Preview the amount and fee before signing.\nCombining payments links their histories."));
    };
    auto reload = [&] {
        const auto previous = address->currentData();
        address->clear();
        copy->setEnabled(false);
        create->setEnabled(false);
        recover->setEnabled(false);
        source->clear();
        destination->clear();
        invalidate();
        const auto entries = rpc("listregtestpqaddresses", {});
        create->setEnabled(true);
        recover->setEnabled(true);
        for (const auto& item : entries.getValues()) {
            const auto key = Text(item["address"]);
            const auto algorithm = Text(item["suite"]) == "mldsa44" ? "ML-DSA-44" : "Falcon-512";
            address->addItem(QString("%1   %2").arg(algorithm, key), key);
            const auto label = QString("%1    %2…%3    %4 LTC").arg(algorithm, key.left(13), key.right(10), Text(item["amount"]));
            source->addItem(label, key);
            destination->addItem(label, key);
            if (item["amount"].get_real() > 0) source->setCurrentIndex(source->count() - 1);
        }
        if (previous.isValid()) address->setCurrentIndex(address->findData(previous));
        copy->setEnabled(address->count() > 0);
        destination->setCurrentIndex(source->currentIndex() == 0 ? 1 : 0);
        invalidate();
        dialog.resize(dialog.size().expandedTo(dialog.sizeHint()));
    };

    QObject::connect(source, QOverload<int>::of(&QComboBox::currentIndexChanged), &dialog, invalidate);
    QObject::connect(destination, QOverload<int>::of(&QComboBox::currentIndexChanged), &dialog, invalidate);
    QObject::connect(rate, QOverload<int>::of(&QSpinBox::valueChanged), &dialog, invalidate);
    QObject::connect(refresh, &QPushButton::clicked, &dialog, [&] { run(reload); });
    QObject::connect(recover, &QPushButton::clicked, &dialog, [&] {
        bool ok{false};
        const int count = QInputDialog::getInt(&dialog, QObject::tr("Recover from this wallet"),
            QObject::tr("Search from the first address of each type and rescan the chain.\n"
                        "This reserves all addresses searched, including unused ones.\n"
                        "Older random keys still require their original backup.\n\n"
                        "Addresses per type (256 maximum per wallet)"), 20, 1, 256, 1, &ok);
        if (!ok) return;
        run([&] {
            {
                auto unlock = model->requestUnlock();
                if (!unlock.isValid()) return;
                rpc("recoverregtestpq", {count});
            }
            reload();
            status->setText(QObject::tr("Checked the first %1 addresses of each type. If payments are missing, search a larger range.").arg(count));
        });
    });
    QObject::connect(create, &QPushButton::clicked, &dialog, [&] {
        run([&] {
            QString generated;
            {
                auto unlock = model->requestUnlock();
                if (!unlock.isValid()) return;
                generated = Text(rpc("getnewregtestpqaddress", {suite->currentData().toString().toStdString()}));
            }
            reload();
            address->setCurrentIndex(address->findData(generated));
            destination->setCurrentIndex(destination->findData(generated));
            status->setText(QObject::tr("Address created. Keep an encrypted backup of this wallet."));
        });
    });
    auto from = [&] { return source->currentData().toString().toStdString(); };
    auto to = [&] { return destination->currentData().toString().toStdString(); };
    QObject::connect(preview, &QPushButton::clicked, &dialog, [&] {
        run([&] {
            invalidate();
            const auto result = rpc("migrateregtestpq", {from(), to(), rate->value()});
            summary->setText(QObject::tr("From  %1\nTo       %2\n%3 LTC after a fee of %4 LTC\nInputs  %5   ·   Size  %6 vB")
                                 .arg(QString::fromStdString(from()), Text(result["address"]), Text(result["amount"]),
                                      Text(result["fee"]), Text(result["inputs"]), Text(result["vsize"])));
            approval = result["psbt"].get_str();
            send->setEnabled(true);
        });
    });
    QObject::connect(send, &QPushButton::clicked, &dialog, [&] {
        if (approval.empty()) return;
        const auto answer = QMessageBox::question(&dialog, QObject::tr("Confirm regtest migration"),
            summary->text() + "\n\n" + QObject::tr("Confirm that the destination is backed up. Sign and broadcast this payment?"),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
        if (answer != QMessageBox::Yes) return;
        run([&] {
            const auto packet = approval;
            invalidate();
            UniValue signed_tx;
            {
                auto unlock = model->requestUnlock();
                if (!unlock.isValid()) return;
                signed_tx = rpc("migrateregtestpq", {from(), to(), rate->value(), packet});
            }
            const auto txid = rpc("sendrawtransaction", {signed_tx["hex"]});
            status->setText(QObject::tr("Broadcast transaction %1").arg(Text(txid)));
            reload();
        });
    });
    run(reload);
    dialog.resize(700, dialog.sizeHint().height());
    dialog.exec();
}
