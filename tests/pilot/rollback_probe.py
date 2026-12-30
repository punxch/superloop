"""Read-only, single-use #7 freshness check. No job or recovery entry point."""

import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from protected_store import Refused, directory, fingerprint, identity, inventory, require
from restart_fixture import ENV, PROGRAM, VERSION, encode, startup


def inventory_digest(root):
    """Monitor all local objects, even if the registration is currently incomplete."""
    home = root.parent
    device = os.stat(home).st_dev
    parts = {}
    for name, folder in (("installation", root), ("vault", home / "vault" / root.name),
                         ("proof", home / "proof" / root.name)):
        with directory(folder) as fd:
            parts[name] = identity(fd), inventory(fd, device)
    for name in ("registry", "authority"):
        with directory(home / name) as parent:
            item = fingerprint(parent, root.name, device) if root.name in os.listdir(parent) else None
            parts[name] = identity(parent), item
    return sha256(encode(parts)).hexdigest()


def measure(root):
    """Include both sides of the old local comparison, not just the enrollment generation."""
    home = root.parent
    with directory(home / "vault" / root.name) as vault, directory(home / "proof" / root.name) as proof:
        require(set(os.listdir(vault)) == {"gate", "witness.sqlite"}, "not a quiescent image")
        binding, epoch = startup(root, vault, proof)
        with directory(root) as base:
            require(identity(base) == binding["root"], "root changed")
    return sha256(encode([binding, epoch, inventory_digest(root)])).hexdigest()


def verdict(root):
    # The supervisor controls the inherited pipes. A challenge prevents an old
    # response being reused. It cannot make a stale supervisor authoritative.
    nonce = secrets.token_hex(24)
    try:
        with directory(root.parent / "vault" / root.name) as vault:
            gate = os.open("gate", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=vault)
            with os.fdopen(gate, "rb"):
                fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
                initial = measure(root)
                print(json.dumps(dict(case=root.name, nonce=nonce)), flush=True)
                wire = sys.stdin.buffer.read(2049)
                if not wire or len(wire) > 2048:
                    return "no-evidence"
                response = json.loads(wire)
                if (not isinstance(response, dict) or encode(response) != wire
                        or response.get("case") != root.name or response.get("nonce") != nonce):
                    return "unbound"
                if response.get("held") is True:
                    return "held"
                head = response.get("head")
                if (set(response) != {"case", "nonce", "head", "held"} or response["held"] is not False
                        or not isinstance(head, list) or not 1 <= len(head) <= 8
                        or any(type(h) is not str or len(h) != 64 or bytes.fromhex(h).hex() != h for h in head)
                        or len(set(head)) != len(head)):
                    return "no-evidence"
                if measure(root) != initial:
                    return "unstable"
                if initial == head[-1]:
                    # This is the only allowed continuation in the offline drill.
                    result = subprocess.check_output([root / "trusted" / PROGRAM, "--version"],
                                                     env=ENV, stdin=subprocess.PIPE, timeout=5)
                    require(result.strip() == ("superloop " + VERSION).encode(), "version mismatch")
                    print("version only", file=sys.stderr, flush=True)
                    return "current"
                return "stale" if initial in head[:-1] else "unrecognized"
    except (Refused, OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        return "unverified"


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    root = Path.cwd()
    if (not __debug__ or here.name != "bootstrap" or here.parent != root.parent
            or root.parent.parent != Path("/private/tmp") or not root.parent.name.startswith("offline-protected-")
            or not root.name.startswith("case-") or not os.getuid() or os.getuid() != os.geteuid()):
        raise SystemExit("only in an offline rollback fixture")
    print(verdict(root))
