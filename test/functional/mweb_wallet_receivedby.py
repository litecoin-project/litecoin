#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test getreceivedbyaddress, getreceivedbylabel, listreceivedbyaddress, and
listreceivedbylabel with MWEB outputs and peg-outs across maturity depths."""

from decimal import Decimal

from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal

PEGOUT_MATURITY = 6


class MWEBWalletReceivedByTest(LitecoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [
            ["-whitelist=noban@127.0.0.1"],
            ["-whitelist=noban@127.0.0.1"],
            ["-whitelist=noban@127.0.0.1"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def assert_received_all(self, wallet, address, label, expected_amount, *, minconf=1, include_immature=False, expected_txids_len=None):
        assert_equal(wallet.getreceivedbyaddress(address, minconf, include_immature), expected_amount)
        assert_equal(wallet.getreceivedbylabel(label, minconf, include_immature), expected_amount)

        by_addr = wallet.listreceivedbyaddress(minconf, False, False, address, include_immature)
        by_lbl = [e for e in wallet.listreceivedbylabel(minconf, False, False, include_immature) if e["label"] == label]
        if expected_amount == 0:
            assert_equal(by_addr, [])
            assert_equal(by_lbl, [])
        else:
            assert_equal(len(by_addr), 1)
            assert_equal(by_addr[0]["amount"], expected_amount)
            if expected_txids_len is not None:
                assert_equal(len(by_addr[0]["txids"]), expected_txids_len)
            assert_equal(len(by_lbl), 1)
            assert_equal(by_lbl[0]["amount"], expected_amount)

    def run_test(self):
        node0, node1, node2 = self.nodes

        self.log.info("Activating MWEB on regtest")
        self.setup_mweb_chain(node0)
        self.sync_all()

        # ---------------------------------------------------------------------
        # 1. MWEB peg-in and MWEB-to-MWEB receipts (getreceivedby* + listreceivedby*)
        # ---------------------------------------------------------------------
        self.log.info("Testing MWEB peg-in receipt accounting")
        mweb_pegin_addr = node1.getnewaddress("mweb_pegin", "mweb")
        pegin_txid = node0.sendtoaddress(mweb_pegin_addr, Decimal("12.0"))
        self.sync_mempools()

        self.assert_received_all(node1, mweb_pegin_addr, "mweb_pegin", Decimal("0"), minconf=1)
        self.assert_received_all(node1, mweb_pegin_addr, "mweb_pegin", Decimal("12.0"), minconf=0, expected_txids_len=1)

        self.generate(node0, 1, sync_fun=self.sync_all)
        self.assert_received_all(node1, mweb_pegin_addr, "mweb_pegin", Decimal("12.0"), minconf=1, expected_txids_len=1)

        self.log.info("Testing MWEB-to-MWEB receipt accounting")
        mweb_recv_addr = node2.getnewaddress("mweb_recv", "mweb")
        m2m_txid = node1.sendtoaddress(mweb_recv_addr, Decimal("6.0"))
        self.sync_mempools()

        self.assert_received_all(node2, mweb_recv_addr, "mweb_recv", Decimal("0"), minconf=1)
        self.assert_received_all(node2, mweb_recv_addr, "mweb_recv", Decimal("6.0"), minconf=0, expected_txids_len=1)

        self.generate(node0, 1, sync_fun=self.sync_all)
        self.assert_received_all(node2, mweb_recv_addr, "mweb_recv", Decimal("6.0"), minconf=1, expected_txids_len=1)
        assert pegin_txid != m2m_txid

        # ---------------------------------------------------------------------
        # 2. External & self peg-out across depths 0, 1..6, and 7+ (no 2x double-count)
        # ---------------------------------------------------------------------
        self.log.info("Testing external peg-out and self peg-out across PEGOUT_MATURITY")
        ext_pegout_addr = node0.getnewaddress("ext_pegout", "bech32")
        self_pegout_addr = node1.getnewaddress("self_pegout", "bech32")

        ext_txid = node2.sendtoaddress(ext_pegout_addr, Decimal("2.5"))
        self_txid = node1.sendtoaddress(self_pegout_addr, Decimal("1.5"))
        self.sync_mempools()

        # Depth 0 (unconfirmed mempool peg-outs)
        self.assert_received_all(node0, ext_pegout_addr, "ext_pegout", Decimal("0"), minconf=1)
        self.assert_received_all(node0, ext_pegout_addr, "ext_pegout", Decimal("2.5"), minconf=0, expected_txids_len=1)
        self.assert_received_all(node1, self_pegout_addr, "self_pegout", Decimal("0"), minconf=1)
        self.assert_received_all(node1, self_pegout_addr, "self_pegout", Decimal("1.5"), minconf=0, expected_txids_len=1)

        # Confirm peg-outs (depth 1 -> still within immature HogEx window 1..6)
        pegout_block = self.generate(node0, 1, sync_fun=self.sync_all)[0]

        for include_immature in (False, True):
            self.assert_received_all(
                node0, ext_pegout_addr, "ext_pegout", Decimal("2.5"),
                minconf=1, include_immature=include_immature, expected_txids_len=1,
            )
            self.assert_received_all(
                node1, self_pegout_addr, "self_pegout", Decimal("1.5"),
                minconf=1, include_immature=include_immature, expected_txids_len=1,
            )

        # Mine to depth 6 (still immature) and depth 7 (mature HogEx = PEGOUT_MATURITY + 1)
        self.generate(node0, PEGOUT_MATURITY - 1, sync_fun=self.sync_all)
        for include_immature in (False, True):
            self.assert_received_all(
                node0, ext_pegout_addr, "ext_pegout", Decimal("2.5"),
                minconf=1, include_immature=include_immature, expected_txids_len=1,
            )
            self.assert_received_all(
                node1, self_pegout_addr, "self_pegout", Decimal("1.5"),
                minconf=1, include_immature=include_immature, expected_txids_len=1,
            )

        self.generate(node0, 1, sync_fun=self.sync_all)  # depth 7 (mature HogEx)
        for include_immature in (False, True):
            self.assert_received_all(
                node0, ext_pegout_addr, "ext_pegout", Decimal("2.5"),
                minconf=1, include_immature=include_immature, expected_txids_len=1,
            )
            self.assert_received_all(
                node1, self_pegout_addr, "self_pegout", Decimal("1.5"),
                minconf=1, include_immature=include_immature, expected_txids_len=1,
            )
        assert_equal(node0.listreceivedbyaddress(1, False, False, ext_pegout_addr)[0]["txids"], [ext_txid])
        assert_equal(node1.listreceivedbyaddress(1, False, False, self_pegout_addr)[0]["txids"], [self_txid])

        # ---------------------------------------------------------------------
        # 3. Offline receiver (wallet only sees HogEx, never saw mempool peg-out tx)
        # ---------------------------------------------------------------------
        self.log.info("Testing offline receiver (HogEx-only peg-out receipt) & orphaned HogEx")
        offline_addr = node2.getnewaddress("offline_pegout", "bech32")
        self.disconnect_nodes(2, 0)
        self.disconnect_nodes(2, 1)

        mweb_utxo = next(u for u in node1.listunspent() if "mweb_out" in u)
        offline_send = node1.send(
            outputs=[{offline_addr: Decimal("1.25")}],
            options={"inputs": [{"mweb_out": mweb_utxo["mweb_out"]}]},
        )
        assert_equal(offline_send["complete"], True)
        self.sync_mempools([node0, node1])
        offline_block = self.generate(node0, 1, sync_fun=lambda: self.sync_blocks([node0, node1]))[0]
        # Pure MWEB peg-out block contains only coinbase + HogEx in canonical vtx
        assert_equal(len(node0.getblock(offline_block, 1)["tx"]), 2)

        # Reconnect node2 so it syncs the block directly without having seen the mempool peg-out tx
        self.connect_nodes(2, 0)
        self.connect_nodes(2, 1)
        self.sync_blocks()

        # At depth 1: HogEx-only receipt is immature unless include_immature_coinbase=True
        self.assert_received_all(node2, offline_addr, "offline_pegout", Decimal("0"), minconf=1, include_immature=False)
        self.assert_received_all(node2, offline_addr, "offline_pegout", Decimal("1.25"), minconf=1, include_immature=True, expected_txids_len=1)

        # Invalidate offline_block on node2: orphaned HogEx must NOT be counted even at minconf=0, include_immature=True
        node2.invalidateblock(offline_block)
        self.assert_received_all(node2, offline_addr, "offline_pegout", Decimal("0"), minconf=0, include_immature=True)

        # Reconsider and mature to depth 7: HogEx-only receipt is counted once with defaults
        node2.reconsiderblock(offline_block)
        self.generate(node0, PEGOUT_MATURITY, sync_fun=self.sync_all)
        self.assert_received_all(node2, offline_addr, "offline_pegout", Decimal("1.25"), minconf=1, include_immature=False, expected_txids_len=1)
        self.assert_received_all(node2, offline_addr, "offline_pegout", Decimal("1.25"), minconf=1, include_immature=True, expected_txids_len=1)
        assert pegout_block != offline_block


if __name__ == "__main__":
    MWEBWalletReceivedByTest().main()
