// Copyright (c) 2026 The Litecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_REGTESTPQDIALOG_H
#define BITCOIN_QT_REGTESTPQDIALOG_H

class WalletView;
class WalletModel;

/** Review native hybrid addresses and migrations on the experimental chain. */
void ShowRegtestPQDialog(WalletModel* model, WalletView* parent);

#endif // BITCOIN_QT_REGTESTPQDIALOG_H
