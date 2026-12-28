# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Bounded work requests for private LIP007 rehearsals."""

import json
from pathlib import Path
import subprocess
import sys

from lip005.profile_config import require, unique_keys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "test/functional"))
from test_framework.lip007 import HEADER, assemble_aux_proof, solve, work_hash
from test_framework.messages import CBlockHeader, uint256_from_compact


SOLVER_TIMEOUT = 300


def validate_max_tries(max_tries):
    require(type(max_tries) is int and 1 <= max_tries <= 2**32, "Expected 1 to 4294967296 attempts per job")
    return max_tries


def _solve(header, size, algorithm, target, max_tries, solver):
    validate_max_tries(max_tries)
    require(type(algorithm) is int and algorithm in (1, 2), "Invalid proof algorithm")
    require(type(target) is int and 0 < target < 2**256, "Invalid proof target")
    wire = target.to_bytes(32, "little").hex()
    if solver is None:
        solved = solve(header, size, wire, algorithm=algorithm, max_tries=max_tries)
        # The built-in solver starts at zero and increments by one.
        return solved, int.from_bytes(solved[-size:], "little") + 1

    request = dict(mode="native" if size == 8 else "auxpow", algorithm=algorithm,
                   header=header.hex(), target=wire, max_tries=max_tries)
    try:
        result = subprocess.run([str(solver.resolve())], input=(json.dumps(request) + "\n").encode(),
                                stdout=subprocess.PIPE, check=True, timeout=SOLVER_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f"Local work solver failed: {error}") from error
    reply = json.loads(result.stdout, object_pairs_hook=unique_keys)
    require(isinstance(reply, dict) and set(reply) == {"nonce", "tries"}, "Expected nonce and tries from solver")
    nonce, tries = reply["nonce"], reply["tries"]
    require(type(nonce) is int and 0 <= nonce < 1 << (size * 8), "Invalid solver nonce")
    require(type(tries) is int and 1 <= tries <= max_tries, "Invalid solver attempt count")
    solved = header[:-size] + nonce.to_bytes(size, "little")
    require(int.from_bytes(work_hash(solved, algorithm), "little") <= target, "Solver proof missed the target")
    return solved, tries


def solve_native(header, algorithm, target, max_tries, *, solver=None):
    """Return the solved child header and the number of attempts, including success."""
    require(len(header) == HEADER.size and header[2] == 0, "Expected a native LIP007 header")
    require(int.from_bytes(HEADER.unpack(header)[8], "little") == target, "Target differs from native header")
    return _solve(header, 8, algorithm, target, max_tries, solver)


def solve_parent(parent, target, max_tries, *, solver=None):
    """Solve both targets with Scrypt and return a complete auxiliary proof."""
    require(type(target) is int and 0 < target < 2**256, "Invalid proof target")
    limit = min(target, uint256_from_compact(parent.nBits))
    solved, tries = _solve(CBlockHeader.serialize(parent), 4, 1, limit, max_tries, solver)
    proof = assemble_aux_proof(parent, solved)
    parent.rehash()  # Refresh cached hashes after the proof builder installs the winning nonce.
    return proof, tries
