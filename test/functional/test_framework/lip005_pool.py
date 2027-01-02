# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Check the optional pool client against independently constructed v3 messages."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from test_framework.util import assert_equal


def pool_command(node, policy):
    client = Path(__file__).resolve().parents[3] / "contrib" / "lip005" / "pool.py"
    return [sys.executable, str(client), "--cli", node.cli.binary, "--datadir", node.datadir, str(policy)]


def check_pool_job(framework, scope, request, expected, bundle=None):
    if not framework.is_cli_compiled():
        framework.log.info("Skipping pool client checks because litecoin-cli is unavailable")
        return
    node = framework.nodes[0]
    with TemporaryDirectory() as directory:
        policy = Path(directory) / "pool.json"
        command = pool_command(node, policy)
        subprocess.check_call(command + ["init"])
        choices = json.loads(policy.read_text(encoding="utf-8"))
        assert_equal(choices["networkgenesis"], scope["networkgenesis"])
        ordinary = json.loads(subprocess.check_output(command + ["template"]))
        assert "lip005" not in ordinary["template"]

        selection = {"requests": [request]}
        if bundle:
            # The same request is now covered. Only the vote should be selected.
            selection.update(vote=bundle, payout=bundle)
        choices["registrations"][scope["registration"]] = selection
        policy.write_text(json.dumps(choices), encoding="utf-8")
        job = json.loads(subprocess.check_output(command + ["template"]))
        template = job["template"]
        instructions = {"tip": node.getbestblockhash(), "scripts": [expected.hex()], "payouts": []}
        assert_equal(template["lip005"], instructions)
        assert_equal(job["plan"]["sidechains"][scope["registration"]], node.getlip007info(scope)["tips"]["sidechain"])
        block = framework.build_block(template["height"], job=instructions, message=expected)
        job_file = Path(directory) / "job.json"
        block_file = Path(directory) / "block.hex"
        job_file.write_text(json.dumps(job), encoding="utf-8")
        block_file.write_text(block.serialize().hex(), encoding="ascii")
        checked = json.loads(subprocess.check_output(command + ["check", str(job_file), str(block_file)]))
        assert_equal(checked, {"valid": True, "tip": instructions["tip"]})


def check_pool_reorg(framework, bundles, votes, authorized, payment):
    """Reopen the same policy in a new process at each fork point."""
    if not framework.is_cli_compiled():
        return
    framework.log.info("Reconcile pool choices after disconnecting payment and approval")
    node = framework.nodes[0]
    with TemporaryDirectory() as directory:
        policy = Path(directory) / "pool.json"
        command = pool_command(node, policy)
        subprocess.check_call(command + ["init"])
        choices = json.loads(policy.read_text(encoding="utf-8"))
        choices["registrations"] = {reg: {"vote": bid, "payout": bid} for reg, bid in bundles.items()}
        policy.write_text(json.dumps(choices), encoding="utf-8")

        def instructions():
            job = json.loads(subprocess.check_output(command + ["template"]))
            assert_equal(job["plan"]["tip"], node.getbestblockhash())
            return job["template"].get("lip005")

        assert_equal(instructions(), None)
        node.invalidateblock(payment)
        assert_equal(instructions(), authorized)
        node.invalidateblock(authorized["tip"])
        assert_equal(instructions(), {"tip": node.getbestblockhash(), "payouts": [],
                                      "scripts": [votes[reg].hex() for reg in sorted(bundles)]})
        node.reconsiderblock(payment)
        assert_equal(node.getbestblockhash(), payment)
        assert_equal(instructions(), None)
