# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check LIP007 recipients against the active v3 registration and wallet keys."""

import hashlib

from test_framework.util import assert_equal, assert_raises_rpc_error


def check_lip007_wallet(framework, registration):
    owner, other = framework.nodes[:2]
    scope = {
        "networkgenesis": bytes.fromhex(owner.getblockhash(0))[::-1].hex(),
        "registration": registration,
    }
    tip = owner.getbestblockhash()
    pubkey = bytes.fromhex(owner.getaddressinfo(owner.getnewaddress(address_type="bech32"))["pubkey"])
    script = b"\x21" + pubkey + b"\xac"
    program = hashlib.sha256(script).hexdigest()

    # External payments need the actual script. Receiving and mining also
    # require that the local wallet can derive the specific signing key.
    for purpose in ("deposit", "transfer", "selfdeposit", "reward", "receive"):
        args = (scope, tip, script.hex(), program, purpose)
        expected = {"bestblock": tip, "program": program, "purpose": purpose}
        assert_equal(owner.verifylip007destination(*args), expected)
        if purpose in ("deposit", "transfer"):
            assert_equal(other.verifylip007destination(*args), expected)
        else:
            assert_raises_rpc_error(-4, "No matching local signing key", other.verifylip007destination, *args)

    verify = owner.verifylip007destination
    bad_point = b"\x21\x02" + b"\xff" * 32 + b"\xac"
    for invalid in (b"\x20" + script[1:], script[:-1] + b"\xad", bad_point):
        assert_raises_rpc_error(-8, "Unsupported LIP007 witness script", verify, scope, tip,
                                invalid.hex(), hashlib.sha256(invalid).hexdigest(), "deposit")
    for invalid in ("00" * 32, f"{int(program, 16) ^ 1:064x}"):
        assert_raises_rpc_error(-8, "LIP007 witness program mismatch", verify, scope, tip,
                                script.hex(), invalid, "transfer")
    for field in ("registration", "networkgenesis"):
        assert_raises_rpc_error(-8, "Unsupported LIP007 registration or profile", verify,
                                {**scope, field: "00" * 32}, tip, script.hex(), program, "reward")
    assert_raises_rpc_error(-25, "Stale Litecoin tip", verify, scope, owner.getblockhash(0),
                            script.hex(), program, "deposit")
    assert_raises_rpc_error(-8, "Unknown LIP007 purpose", verify, scope, tip,
                            script.hex(), program, "other")
    return scope
