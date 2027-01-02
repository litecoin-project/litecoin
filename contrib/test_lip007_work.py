#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Offline tests of bounded work for native and merged LIP007 rehearsals."""

import hashlib
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from lip007_work import SOLVER_TIMEOUT, solve_native, solve_parent, validate_max_tries
from test_framework.blocktools import create_block, create_coinbase, create_tx_with_script
from test_framework.lip007 import HEADER, solve_aux
from test_framework.messages import CBlockHeader, hash256, uint256_from_compact


TARGET = (1 << 244) - 1
MAX_TARGET = (1 << 256) - 1
SOLVER = Path("test solver")


def native(target=TARGET):
    return HEADER.pack(1, 0, b"", 0, b"", 0, b"", 0, target.to_bytes(32, "little"), b"", b"", 0, 0)


def parent():
    coinbase = create_coinbase(100)
    tx = create_tx_with_script(coinbase, 0, amount=1)
    return create_block(1, coinbase, 1700000001, txlist=[tx])


class WorkTest(unittest.TestCase):
    def test_native_sha256d_budget(self):
        # First success for this header is beyond the old 1,000-attempt limit.
        with self.assertRaisesRegex(AssertionError, "1554 attempts"):
            solve_native(native(), 2, TARGET, 1554)
        solved, tries = solve_native(native(), 2, TARGET, 1555)
        self.assertEqual(tries, 1555)
        self.assertEqual(solved, native()[:-8] + (1554).to_bytes(8, "little"))
        self.assertLessEqual(int.from_bytes(hash256(solved), "little"), TARGET)

    def test_native_scrypt(self):
        target = (1 << 255) - 1
        solved, tries = solve_native(native(target), 1, target, 100)
        digest = hashlib.scrypt(solved, salt=solved, n=1024, r=1, p=1, dklen=32)
        self.assertLessEqual(int.from_bytes(digest, "little"), target)
        self.assertEqual(tries, int.from_bytes(solved[-8:], "little") + 1)

    def test_parent_enforces_both_targets(self):
        block = parent()
        proof, tries = solve_parent(block, MAX_TARGET, 100)
        self.assertEqual(proof, solve_aux(parent(), uint256_from_compact(block.nBits)))
        self.assertEqual(proof[:80], CBlockHeader.serialize(block))
        self.assertEqual(tries, block.nNonce + 1)
        digest = hashlib.scrypt(proof[:80], salt=proof[:80], n=1024, r=1, p=1, dklen=32)
        exact = int.from_bytes(digest, "little")
        self.assertEqual(block.scrypt256, exact)
        self.assertEqual(solve_parent(parent(), exact, tries), (proof, tries))
        failed = parent()
        with self.assertRaisesRegex(AssertionError, "attempts"):
            solve_parent(failed, exact - 1, tries)
        self.assertEqual(failed.nNonce, 0)

    def test_job_bounds(self):
        self.assertEqual(validate_max_tries(2**32), 2**32)
        for budget in (True, 0, 2**32 + 1, 1.0):
            with self.subTest(budget=budget), self.assertRaises(ValueError):
                solve_native(native(), 2, TARGET, budget)
        for algorithm in (True, 0, 3):
            with self.subTest(algorithm=algorithm), self.assertRaises(ValueError):
                solve_native(native(), algorithm, TARGET, 1)
        for target in (0, -1, True, 2**256):
            with self.subTest(target=target), self.assertRaises(ValueError):
                solve_parent(parent(), target, 1)
        with self.assertRaisesRegex(ValueError, "differs"):
            solve_native(native(), 2, MAX_TARGET, 1)

    @patch("lip007_work.subprocess.run")
    def test_local_solver(self, run):
        run.return_value.stdout = b'{"nonce":1554,"tries":1555}\n'
        self.assertEqual(solve_native(native(), 2, TARGET, 1555, solver=SOLVER),
                         solve_native(native(), 2, TARGET, 1555))
        args, kwargs = run.call_args
        self.assertEqual(args, ([str(SOLVER.resolve())],))
        self.assertFalse(kwargs.get("shell", False))
        self.assertEqual(kwargs["timeout"], SOLVER_TIMEOUT)
        self.assertEqual(json.loads(kwargs["input"]), dict(
            mode="native", algorithm=2, header=native().hex(), target=TARGET.to_bytes(32, "little").hex(),
            max_tries=1555))

        block = parent()
        header = CBlockHeader.serialize(block)
        proof, tries = solve_parent(parent(), MAX_TARGET, 100)
        run.return_value.stdout = json.dumps(dict(nonce=tries - 1, tries=tries)).encode()
        self.assertEqual(solve_parent(block, MAX_TARGET, 100, solver=SOLVER), (proof, tries))
        self.assertEqual(json.loads(run.call_args[1]["input"]), dict(
            mode="auxpow", algorithm=1, header=header.hex(),
            target=uint256_from_compact(block.nBits).to_bytes(32, "little").hex(), max_tries=100))
        run.return_value.stdout = b'{"nonce":4294967296,"tries":1}'
        with self.assertRaisesRegex(ValueError, "nonce"):
            solve_parent(block, MAX_TARGET, 100, solver=SOLVER)

    @patch("lip007_work.subprocess.run")
    def test_local_solver_errors(self, run):
        for reply in ('{}', 'null', '{"nonce":1554,"tries":1,"extra":0}', '{"nonce":0,"nonce":1554,"tries":1}',
                      '{"nonce":true,"tries":1}', '{"nonce":-1,"tries":1}', '{"nonce":18446744073709551616,"tries":1}',
                      '{"nonce":1554,"tries":true}', '{"nonce":1554,"tries":0}', '{"nonce":1554,"tries":11}'):
            run.return_value.stdout = reply.encode()
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                solve_native(native(), 2, TARGET, 10, solver=SOLVER)
        run.return_value.stdout = b'{"nonce":0,"tries":1}'
        with self.assertRaisesRegex(ValueError, "missed"):
            solve_native(native(), 2, TARGET, 10, solver=SOLVER)
        with self.assertRaisesRegex(ValueError, "missed"):
            solve_parent(parent(), MAX_TARGET, 10, solver=SOLVER)
        run.side_effect = subprocess.TimeoutExpired("test solver", SOLVER_TIMEOUT)
        with self.assertRaisesRegex(RuntimeError, "solver failed"):
            solve_native(native(), 2, TARGET, 10, solver=SOLVER)


if __name__ == "__main__":
    unittest.main()
