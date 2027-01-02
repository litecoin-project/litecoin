// Copyright (c) 2011-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/psbtoperationsdialog.h>

#include <consensus/lip005.h>
#include <core_io.h>
#include <fs.h>
#include <interfaces/node.h>
#include <key_io.h>
#include <node/psbt.h>
#include <policy/policy.h>
#include <qt/bitcoinunits.h>
#include <qt/forms/ui_psbtoperationsdialog.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <util/strencodings.h>
#include <wallet/ismine.h>

#include <QMessageBox>

#include <algorithm>
#include <fstream>
#include <iostream>
#include <optional>
#include <set>
#include <string>
#include <vector>

using node::AnalyzePSBT;
using node::DEFAULT_MAX_RAW_TX_FEE_RATE;
using node::PSBTAnalysis;

namespace {
struct PSBTRecipient {
    enum class Kind {
        PAYMENT,     //!< Value the transaction pays to the destination.
        CHANGE,      //!< A deposit returns part of the funding to this wallet.
        PEGIN,       //!< Value moved into the MWEB that the PSBT does not account for.
        UNCONFIRMED, //!< A payment the MWEB side is stated to make, which nobody here can rely on.
    };

    CTxDestination destination;
    CAmount amount;
    Kind kind;
};

// PSBTv0 and PSBTv2 both populate output metadata; pegouts live in the kernels.
//
// What a signer authorizes is its inputs paying the canonical outputs, peg-in
// outputs included. A peg-in is left out only when the MWEB side says where its
// value ends up in terms that can be relied upon: outputs the signer will
// create itself, outputs the wallet has opened, pegouts and fees.
//
// None of that can be relied upon when a peg-in goes through a kernel that
// someone else created. A canonical signature commits to the kernel alone, and
// its creator can pair it with other MWEB outputs afterwards. The peg-in is then
// what the signer pays, and the MWEB side is only stated.
std::vector<PSBTRecipient> GetPSBTRecipients(const PartiallySignedTransaction& psbt, const std::set<size_t>& unconfirmed_outputs, const bool foreign_pegin_kernel)
{
    const bool pegins_accounted_for = !foreign_pegin_kernel && unconfirmed_outputs.empty() && MWEBAccountsForPegins(psbt);

    std::vector<PSBTRecipient> recipients;
    for (size_t i = 0; i < psbt.outputs.size(); ++i) {
        const PSBTOutput& output = psbt.outputs[i];
        if (output.script && output.script->IsMWEBPegin()) {
            if (!pegins_accounted_for) {
                recipients.push_back({CNoDestination{}, *output.amount, PSBTRecipient::Kind::PEGIN});
            }
            continue;
        }
        CTxDestination destination;
        if (output.mweb_stealth_address) {
            destination = *output.mweb_stealth_address;
        } else if (output.script) {
            ExtractDestination(*output.script, destination);
        }
        const bool unconfirmed = unconfirmed_outputs.count(i) > 0 || (foreign_pegin_kernel && output.IsMWEB());
        recipients.push_back({destination, *output.amount, unconfirmed ? PSBTRecipient::Kind::UNCONFIRMED : PSBTRecipient::Kind::PAYMENT});
    }
    for (const PSBTKernel& kernel : psbt.kernels) {
        for (const PegOutCoin& pegout : kernel.pegouts) {
            CTxDestination destination;
            ExtractDestination(pegout.GetScriptPubKey(), destination);
            recipients.push_back({destination, pegout.GetAmount(), foreign_pegin_kernel ? PSBTRecipient::Kind::UNCONFIRMED : PSBTRecipient::Kind::PAYMENT});
        }
    }
    return recipients;
}

// Only attribute change when the reviewing wallet owns the optional output
// and all ordinary funding. A rollover's treasury input belongs to the peg.
bool IsLIP005Change(interfaces::Wallet& wallet, const PartiallySignedTransaction& psbt,
                    const CMutableTransaction& tx, bool rollover)
{
    if (tx.vout.size() != 3 || !(wallet.txoutIsMine(AnyOutput{COutPoint{tx.GetHash(), 2}, tx.vout[2]}) & wallet::ISMINE_ALL)) return false;
    for (size_t i = rollover ? 1 : 0; i < tx.vin.size(); ++i) {
        CTxOut prevout;
        if (!psbt.inputs.at(i).GetUTXO(prevout) ||
            !(wallet.txoutIsMine(AnyOutput{tx.vin[i].prevout, prevout}) & wallet::ISMINE_ALL)) return false;
    }
    return true;
}

//! The value of the peg-in outputs that name a kernel.
CAmount GetPeginAmount(const PartiallySignedTransaction& psbt)
{
    CAmount amount{0};
    for (const PSBTOutput& output : psbt.outputs) {
        mw::Hash kernel_id;
        if (output.script && output.script->IsMWEBPegin(&kernel_id) && !kernel_id.IsZero() && output.amount) {
            amount += *output.amount;
        }
    }
    return amount;
}
} // namespace

PSBTOperationsDialog::PSBTOperationsDialog(
    QWidget* parent, WalletModel* wallet_model, ClientModel* client_model) : QDialog(parent, GUIUtil::dialog_flags),
                                                                             m_ui(new Ui::PSBTOperationsDialog),
                                                                             m_wallet_model(wallet_model),
                                                                             m_client_model(client_model)
{
    m_ui->setupUi(this);
    setWindowTitle("PSBT Operations");

    connect(m_ui->signTransactionButton, &QPushButton::clicked, this, &PSBTOperationsDialog::signTransaction);
    connect(m_ui->broadcastTransactionButton, &QPushButton::clicked, this, &PSBTOperationsDialog::broadcastTransaction);
    connect(m_ui->copyToClipboardButton, &QPushButton::clicked, this, &PSBTOperationsDialog::copyToClipboard);
    connect(m_ui->saveButton, &QPushButton::clicked, this, &PSBTOperationsDialog::saveTransaction);

    connect(m_ui->closeButton, &QPushButton::clicked, this, &PSBTOperationsDialog::close);

    m_ui->signTransactionButton->setEnabled(false);
    m_ui->broadcastTransactionButton->setEnabled(false);
}

PSBTOperationsDialog::~PSBTOperationsDialog()
{
    delete m_ui;
}

void PSBTOperationsDialog::openWithPSBT(PartiallySignedTransaction psbtx)
{
    m_transaction_data = psbtx;
    m_ui->transactionDescription->clear();

    m_ui->signTransactionButton->setEnabled(false);
    m_ui->broadcastTransactionButton->setEnabled(false);
    // Combine on a copy so review and export preserve the supplied PSBT.
    bool complete = m_client_model->node().finalizePSBT(psbtx).has_value();
    // A complete deposit needs no wallet update. A blank wallet has no
    // script managers to combine the same signatures a second time.
    const bool finalized_deposit = complete && HasLIP005TreasuryOutput(psbtx);
    if (m_wallet_model && !finalized_deposit) {
        size_t n_could_sign;
        TransactionError err = m_wallet_model->wallet().fillPSBT(SIGHASH_ALL, false /* sign */, true /* bip32derivs */, &n_could_sign, m_transaction_data, complete);
        if (err != TransactionError::OK) {
            showStatus(tr("Failed to load transaction: %1")
                           .arg(QString::fromStdString(TransactionErrorString(err).translated)),
                       StatusLevel::ERR);
            return;
        }
        // A locked wallet can only resolve sweep spend keys after unlocking.
        const bool locked_sweep = m_transaction_data.HasMWEBDisclosure() && m_wallet_model->wallet().isLocked();
        m_ui->signTransactionButton->setEnabled(!complete && !m_wallet_model->wallet().privateKeysDisabled() && (n_could_sign > 0 || locked_sweep));
    }

    m_ui->broadcastTransactionButton->setEnabled(complete);

    updateTransactionDisplay(finalized_deposit ? &psbtx : nullptr);
}

void PSBTOperationsDialog::signTransaction()
{
    bool complete;
    size_t n_signed;

    const bool disclosure = m_transaction_data.HasMWEBDisclosure();
    if (disclosure && QMessageBox::warning(this, tr("Sign MWEB sweep"),
            tr("Broadcasting this sweep permanently reveals each MWEB input amount and original blinding factor. Sign the sweep?"),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) {
        return;
    }

    WalletModel::UnlockContext ctx(m_wallet_model->requestUnlock());

    TransactionError err = m_wallet_model->wallet().fillPSBT(SIGHASH_ALL, true /* sign */, true /* bip32derivs */, &n_signed, m_transaction_data, complete, /*trust_mweb_signer=*/false, disclosure);

    if (err == TransactionError::MWEB_SIGNER_NOT_TRUSTED) {
        // The wallet has not signed. It only does so once the user accepts that
        // the peg-in goes wherever the other signer sends it.
        const QMessageBox::StandardButton answer = QMessageBox::warning(this, tr("Sign Transaction"),
            tr("This transaction pegs %1 into the MWEB, and its MWEB part was signed elsewhere. "
               "Whoever signed that part can still change who receives the amount after you have signed, "
               "so the MWEB payments listed for this transaction are not guaranteed.<br><br>"
               "Only continue if you trust them. Sign anyway?")
                .arg(BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, GetPeginAmount(m_transaction_data))),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
        if (answer != QMessageBox::Yes) {
            showStatus(tr("Transaction was not signed."), StatusLevel::WARN);
            return;
        }
        err = m_wallet_model->wallet().fillPSBT(SIGHASH_ALL, true /* sign */, true /* bip32derivs */, &n_signed, m_transaction_data, complete, true /* trust_mweb_signer */);
    }

    if (err != TransactionError::OK) {
        showStatus(tr("Failed to sign transaction: %1")
            .arg(QString::fromStdString(TransactionErrorString(err).translated)), StatusLevel::ERR);
        return;
    }

    m_ui->broadcastTransactionButton->setEnabled(complete);
    if (complete) m_ui->signTransactionButton->setEnabled(false);
    if (!updateTransactionDisplay()) return;

    if (!complete && !ctx.isValid()) {
        showStatus(tr("Cannot sign inputs while wallet is locked."), StatusLevel::WARN);
    } else if (!complete && n_signed < 1) {
        showStatus(tr("Could not sign any more inputs."), StatusLevel::WARN);
    } else if (!complete) {
        showStatus(tr("Signed %1 inputs, but more signatures are still required.").arg(n_signed),
            StatusLevel::INFO);
    } else {
        showStatus(tr("Signed transaction successfully. Transaction is ready to broadcast."),
            StatusLevel::INFO);
    }
}

void PSBTOperationsDialog::broadcastTransaction()
{
    // Recheck the current treasury and funding without replacing the
    // independently supplied signatures if the deposit is now stale.
    std::optional<PartiallySignedTransaction> deposit;
    if (HasLIP005TreasuryOutput(m_transaction_data)) deposit.emplace(m_transaction_data);
    auto result = m_client_model->node().finalizePSBT(deposit ? *deposit : m_transaction_data);
    if (!result) {
        m_ui->broadcastTransactionButton->setEnabled(false);
        showStatus(deposit
                       ? tr("Cannot finalize this sidechain deposit against the current chain.")
                       : tr("Unknown error processing transaction."), StatusLevel::ERR);
        return;
    }

    CTransactionRef tx = MakeTransactionRef(result.value());
    std::string err_string;
    TransactionError error =
        m_client_model->node().broadcastTransaction(tx, DEFAULT_MAX_RAW_TX_FEE_RATE.GetFeePerK(), err_string);

    if (error == TransactionError::OK) {
        showStatus(tr("Transaction broadcast successfully! Transaction ID: %1")
            .arg(QString::fromStdString(tx->GetHash().GetHex())), StatusLevel::INFO);
    } else {
        showStatus(tr("Transaction broadcast failed: %1")
            .arg(QString::fromStdString(TransactionErrorString(error).translated)), StatusLevel::ERR);
    }
}

void PSBTOperationsDialog::copyToClipboard() {
    CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
    ssTx << m_transaction_data;
    GUIUtil::setClipboard(EncodeBase64(ssTx.str()).c_str());
    showStatus(tr("PSBT copied to clipboard."), StatusLevel::INFO);
}

void PSBTOperationsDialog::saveTransaction() {
    CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
    ssTx << m_transaction_data;

    QString selected_filter;
    QStringList filename_parts;
    if (HasLIP005TreasuryOutput(m_transaction_data)) {
        // The replacement treasury and marker are not payments.
        filename_parts.append("sidechain-deposit");
    } else {
        for (const PSBTRecipient& recipient : GetPSBTRecipients(m_transaction_data, unconfirmedMWEBOutputs(m_transaction_data), pegsInThroughForeignKernel(m_transaction_data))) {
            if (recipient.kind != PSBTRecipient::Kind::PAYMENT) continue;
            QString amount = BitcoinUnits::format(m_client_model->getOptionsModel()->getDisplayUnit(), recipient.amount);
            QString address = QString::fromStdString(EncodeDestination(recipient.destination));
            filename_parts.append(address + "-" + amount);
        }
    }
    QString filename_suggestion = filename_parts.join("-") + ".psbt";
    QString filename = GUIUtil::getSaveFileName(this,
        tr("Save Transaction Data"), filename_suggestion,
        //: Expanded name of the binary PSBT file format. See: BIP 174.
        tr("Partially Signed Transaction (Binary)") + QLatin1String(" (*.psbt)"), &selected_filter);
    if (filename.isEmpty()) {
        return;
    }
    std::ofstream out{filename.toLocal8Bit().data(), std::ofstream::out | std::ofstream::binary};
    out << ssTx.str();
    out.close();
    showStatus(tr("PSBT saved to disk."), StatusLevel::INFO);
}

bool PSBTOperationsDialog::updateTransactionDisplay(const PartiallySignedTransaction* finalized)
{
    PSBTAnalysis analysis;
    // Review uses the current chain even when no wallet can sign. Preserve
    // the supplied PSBT for export and repeat finalization before broadcast.
    if (HasLIP005TreasuryOutput(m_transaction_data)) {
        auto review = finalized ? *finalized : m_transaction_data;
        if (!m_client_model->node().prepareLIP005PSBT(review)) {
            m_ui->signTransactionButton->setEnabled(false);
            m_ui->broadcastTransactionButton->setEnabled(false);
            m_ui->transactionDescription->setPlainText(tr("Cannot verify this sidechain deposit against the current chain."));
            showStatus(tr("Check the funding inputs and current treasury before continuing."), StatusLevel::WARN);
            return false;
        }
        // A finalized input can require a replacement signature. Neither
        // signing the blank treasury nor re-finalizing the PSBT can fix it.
        analysis = m_client_model->node().analyzePSBT(review);
        if (!analysis.error.empty()) {
            m_ui->signTransactionButton->setEnabled(false);
            m_ui->broadcastTransactionButton->setEnabled(false);
        }
        m_ui->transactionDescription->setText(QString::fromStdString(renderTransaction(review, analysis)));
    } else {
        analysis = AnalyzePSBT(m_transaction_data);
        m_ui->transactionDescription->setText(QString::fromStdString(renderTransaction(m_transaction_data, analysis)));
    }
    showTransactionStatus(m_transaction_data, analysis);
    return analysis.error.empty();
}

std::string PSBTOperationsDialog::renderTransaction(const PartiallySignedTransaction& psbtx, const PSBTAnalysis& analysis)
{
    QString tx_description = "";
    if (psbtx.HasMWEBDisclosure()) {
        tx_description.append(tr("This PSBT reveals MWEB input amounts and original blinding factors. Broadcasting makes them public permanently."));
        for (const auto& input : psbtx.inputs) {
            if (input.mweb_amount) {
                tx_description.append("<br>" + tr("MWEB input of %1").arg(BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, *input.mweb_amount)));
            }
        }
        tx_description.append("<hr>");
    }
    CAmount totalAmount = 0;
    bool has_unconfirmed = false;
    const bool foreign_pegin_kernel = pegsInThroughForeignKernel(psbtx);
    auto recipients = GetPSBTRecipients(psbtx, unconfirmedMWEBOutputs(psbtx), foreign_pegin_kernel);
    bool rollover{false};
    if (HasLIP005TreasuryOutput(psbtx)) {
        const auto tx = psbtx.GetUnsignedTx();
        const auto message = lip005::DecodeScript(tx.vout.at(1).scriptPubKey);
        const auto* deposit = message ? std::get_if<lip005::Deposit>(&*message) : nullptr;
        CTxOut first;
        if (deposit && psbtx.inputs.at(0).GetUTXO(first) && recipients.size() >= 2) {
            rollover = first.scriptPubKey == tx.vout[0].scriptPubKey;
            totalAmount = tx.vout[0].nValue - (rollover ? first.nValue : 0);
            tx_description.append(tr(" * Deposits %1 to sidechain %2 for recipient %3")
                .arg(BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, totalAmount))
                .arg(QString::fromStdString(HexStr(deposit->registration)))
                .arg(QString::fromStdString(HexStr(deposit->recipient))) + "<br>");
            recipients.erase(recipients.begin(), recipients.begin() + 2);
            if (m_wallet_model && recipients.size() == 1 && IsLIP005Change(m_wallet_model->wallet(), psbtx, tx, rollover)) {
                recipients.front().kind = PSBTRecipient::Kind::CHANGE;
            }
        }
    }
    for (const PSBTRecipient& recipient : recipients) {
        QString address = QString::fromStdString(EncodeDestination(recipient.destination));
        if (address.isEmpty()) address = tr("(unknown)");
        const QString amount = BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, recipient.amount);
        switch (recipient.kind) {
        case PSBTRecipient::Kind::PAYMENT:
            totalAmount += recipient.amount;
            tx_description.append(tr(" * Sends %1 to %2").arg(amount).arg(address));
            break;
        case PSBTRecipient::Kind::CHANGE:
            tx_description.append(tr(" * Returns %1 in change to %2").arg(amount).arg(address));
            break;
        case PSBTRecipient::Kind::PEGIN:
            totalAmount += recipient.amount;
            tx_description.append(tr(" * Pegs %1 into the MWEB").arg(amount));
            break;
        case PSBTRecipient::Kind::UNCONFIRMED:
            has_unconfirmed = true;
            tx_description.append(tr(" * States, without proof, an MWEB payment of %1 to %2").arg(amount).arg(address));
            break;
        }
        tx_description.append("<br>");
    }
    if (foreign_pegin_kernel) {
        tx_description.append(" * ");
        tx_description.append(tr("Warning: the MWEB part of this transaction was signed elsewhere. Whoever signed it can replace its outputs, even after the other inputs are signed, so the MWEB payments stated here are not guaranteed. The amount pegged in is what is paid."));
        tx_description.append("<br>");
    } else if (has_unconfirmed) {
        tx_description.append(" * ");
        tx_description.append(tr("Warning: this transaction has signed MWEB outputs that this wallet did not create and does not receive. Their amounts and recipients are hidden, so what is stated about them cannot be checked."));
        tx_description.append("<br>");
    }

    tx_description.append(" * ");
    if (!analysis.fee) {
        // This happens if the transaction is missing input UTXO information, or is not valid.
        tx_description.append(tr("Unable to calculate transaction fee or total transaction amount."));
    } else {
        tx_description.append(tr("Pays transaction fee: "));
        tx_description.append(BitcoinUnits::formatWithUnit(BitcoinUnit::BTC, *analysis.fee));

        // add total amount in all subdivision units
        tx_description.append("<hr />");
        QStringList alternativeUnits;
        for (const BitcoinUnits::Unit u : BitcoinUnits::availableUnits())
        {
            if(u != m_client_model->getOptionsModel()->getDisplayUnit()) {
                alternativeUnits.append(BitcoinUnits::formatHtmlWithUnit(u, totalAmount));
            }
        }
        tx_description.append(QString("<b>%1</b>: <b>%2</b>").arg(tr("Total Amount"))
            .arg(BitcoinUnits::formatHtmlWithUnit(m_client_model->getOptionsModel()->getDisplayUnit(), totalAmount)));
        tx_description.append(QString("<br /><span style='font-size:10pt; font-weight:normal;'>(=%1)</span>")
            .arg(alternativeUnits.join(" " + tr("or") + " ")));
    }

    // A verified rollover has one deliberately unsigned treasury input.
    size_t num_unsigned = CountPSBTUnsignedInputs(psbtx);
    if (rollover && num_unsigned > 0) --num_unsigned;
    if (num_unsigned > 0) {
        tx_description.append("<br><br>");
        tx_description.append(tr("Transaction has %1 unsigned inputs.").arg(QString::number(num_unsigned)));
    }

    return tx_description.toStdString();
}

void PSBTOperationsDialog::showStatus(const QString &msg, StatusLevel level) {
    m_ui->statusBar->setText(msg);
    switch (level) {
        case StatusLevel::INFO: {
            m_ui->statusBar->setStyleSheet("QLabel { background-color : lightgreen }");
            break;
        }
        case StatusLevel::WARN: {
            m_ui->statusBar->setStyleSheet("QLabel { background-color : orange }");
            break;
        }
        case StatusLevel::ERR: {
            m_ui->statusBar->setStyleSheet("QLabel { background-color : red }");
            break;
        }
    }
    m_ui->statusBar->show();
}

std::set<size_t> PSBTOperationsDialog::unconfirmedMWEBOutputs(const PartiallySignedTransaction &psbtx) {
    if (m_wallet_model) {
        return m_wallet_model->wallet().getUnconfirmedMWEBOutputs(psbtx);
    }

    // Without a wallet, no signed MWEB output can be opened.
    std::set<size_t> unconfirmed;
    for (size_t i = 0; i < psbtx.outputs.size(); ++i) {
        if (psbtx.outputs[i].IsMWEBSigned()) unconfirmed.insert(i);
    }
    return unconfirmed;
}

bool PSBTOperationsDialog::pegsInThroughForeignKernel(const PartiallySignedTransaction &psbtx) {
    if (m_wallet_model) {
        return m_wallet_model->wallet().pegsInThroughForeignKernel(psbtx);
    }

    // Without a wallet, nobody here created any kernel that a peg-in names.
    return std::any_of(psbtx.outputs.begin(), psbtx.outputs.end(), [](const PSBTOutput& output) {
        mw::Hash kernel_id;
        return output.script && output.script->IsMWEBPegin(&kernel_id) && !kernel_id.IsZero();
    });
}

size_t PSBTOperationsDialog::couldSignInputs(const PartiallySignedTransaction &psbtx) {
    if (!m_wallet_model) {
        return 0;
    }

    size_t n_signed;
    bool complete;
    TransactionError err = m_wallet_model->wallet().fillPSBT(SIGHASH_ALL, false /* sign */, false /* bip32derivs */, &n_signed, m_transaction_data, complete);

    if (err != TransactionError::OK) {
        return 0;
    }
    return n_signed;
}

void PSBTOperationsDialog::showTransactionStatus(const PartiallySignedTransaction& psbtx, const PSBTAnalysis& analysis) {
    if (!analysis.error.empty()) {
        showStatus(QString::fromStdString(analysis.error), StatusLevel::ERR);
        return;
    }
    if (HasLIP005TreasuryOutput(psbtx)) {
        if (m_ui->broadcastTransactionButton->isEnabled()) {
            showStatus(tr("Sidechain deposit is ready for broadcast."), StatusLevel::INFO);
        } else if (m_ui->signTransactionButton->isEnabled()) {
            showStatus(tr("Sidechain deposit requires funding signatures."), StatusLevel::INFO);
        } else {
            showStatus(tr("This wallet cannot complete the sidechain deposit."), StatusLevel::WARN);
        }
        return;
    }
    size_t n_could_sign = couldSignInputs(psbtx);

    switch (analysis.next) {
        case PSBTRole::UPDATER: {
            showStatus(tr("Transaction is missing some information about inputs."), StatusLevel::WARN);
            break;
        }
        case PSBTRole::SIGNER: {
            QString need_sig_text = tr("Transaction still needs signature(s).");
            StatusLevel level = StatusLevel::INFO;
            if (!m_wallet_model) {
                need_sig_text += " " + tr("(But no wallet is loaded.)");
                level = StatusLevel::WARN;
            } else if (m_wallet_model->wallet().privateKeysDisabled()) {
                need_sig_text += " " + tr("(But this wallet cannot sign transactions.)");
                level = StatusLevel::WARN;
            } else if (n_could_sign < 1) {
                need_sig_text += " " + tr("(But this wallet does not have the right keys.)"); // XXX wording
                level = StatusLevel::WARN;
            }
            showStatus(need_sig_text, level);
            break;
        }
        case PSBTRole::FINALIZER:
        case PSBTRole::EXTRACTOR: {
            showStatus(tr("Transaction is fully signed and ready for broadcast."), StatusLevel::INFO);
            break;
        }
        default: {
            showStatus(tr("Transaction status is unknown."), StatusLevel::ERR);
            break;
        }
    }
}
