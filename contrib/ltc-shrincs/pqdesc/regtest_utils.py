# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Two-node checks for disposable regtest outputs."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parents[2] / "test" / "functional"))
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE  # noqa: E402
from test_framework.blocktools import COINBASE_MATURITY, create_block, create_coinbase  # noqa: E402
from test_framework.messages import COIN, CTxOut  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402


def fund(test, scripts, amount=3 * COIN):
    """Fund all scripts in one mature coinbase on a clean private chain."""
    node = test.nodes[0]
    assert_equal(node.getblockchaininfo()["chain"], "regtest")
    assert_equal(node.getblockcount(), 0)
    coinbase = create_coinbase(1)
    assert len(scripts) * amount <= coinbase.vout[0].nValue
    coinbase.vout = [CTxOut(amount, script) for script in scripts]
    coinbase.rehash()
    block = create_block(int(node.getbestblockhash(), 16), coinbase, version=0x20000000)
    block.solve()
    assert_equal(node.submitblock(block.serialize().hex()), None)
    test.generatetoaddress(node, COINBASE_MATURITY, ADDRESS_BCRT1_P2WSH_OP_TRUE,
                           sync_fun=lambda: test.sync_blocks(test.nodes[:2]))
    return coinbase


def discover(node, scripts):
    """Find unspent outputs by script, including repeated payments and index gaps."""
    scripts = list(scripts)
    assert_equal(len(set(scripts)), len(scripts))
    result = node.scantxoutset("start", [f"raw({script.hex()})" for script in scripts])
    assert result["success"]
    return sorted(result["unspents"], key=lambda coin: (coin["txid"], coin["vout"]))


def confirm(test, payments):
    """Check policy on node zero and validate the block with a cold mempool on node one."""
    node, peer = test.nodes[:2]
    peer.setnetworkactive(False)
    for tx in payments:
        raw = tx.serialize().hex()
        result = node.testmempoolaccept([raw])[0]
        assert result["allowed"], result
        assert_equal(node.sendrawtransaction(raw), tx.hash)
    tip = test.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=test.no_op)[0]
    assert_equal(peer.getrawmempool(), [])
    assert_equal(peer.submitblock(node.getblock(tip, 0)), None)
    assert_equal(peer.getbestblockhash(), tip)
    for tx in payments:
        for host in (node, peer):
            assert_equal(host.gettxout(tx.hash, 0, False)["confirmations"], 1)
