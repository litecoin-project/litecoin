// Copyright (c) 2011-2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_PSBTOPERATIONSDIALOG_H
#define BITCOIN_QT_PSBTOPERATIONSDIALOG_H

#include <QDialog>

#include <psbt.h>

#include <set>
#include <qt/clientmodel.h>
#include <qt/walletmodel.h>

namespace node {
struct PSBTAnalysis;
}

namespace Ui {
class PSBTOperationsDialog;
}

/** Dialog showing transaction details. */
class PSBTOperationsDialog : public QDialog
{
    Q_OBJECT

public:
    explicit PSBTOperationsDialog(QWidget* parent, WalletModel* walletModel, ClientModel* clientModel);
    ~PSBTOperationsDialog();

    void openWithPSBT(PartiallySignedTransaction psbtx);

public Q_SLOTS:
    void signTransaction();
    void broadcastTransaction();
    void copyToClipboard();
    void saveTransaction();

private:
    Ui::PSBTOperationsDialog* m_ui;
    PartiallySignedTransaction m_transaction_data;
    WalletModel* m_wallet_model;
    ClientModel* m_client_model;

    enum class StatusLevel {
        INFO,
        WARN,
        ERR
    };

    size_t couldSignInputs(const PartiallySignedTransaction &psbtx);
    //! Signed MWEB outputs whose stated amount and address cannot be confirmed.
    std::set<size_t> unconfirmedMWEBOutputs(const PartiallySignedTransaction &psbtx);
    //! Whether a peg-in goes through a kernel that the wallet did not create.
    bool pegsInThroughForeignKernel(const PartiallySignedTransaction &psbtx);
    bool updateTransactionDisplay(const PartiallySignedTransaction* finalized = nullptr);
    std::string renderTransaction(const PartiallySignedTransaction& psbtx, const node::PSBTAnalysis& analysis);
    void showStatus(const QString &msg, StatusLevel level);
    void showTransactionStatus(const PartiallySignedTransaction& psbtx, const node::PSBTAnalysis& analysis);
};

#endif // BITCOIN_QT_PSBTOPERATIONSDIALOG_H
