"""One local fixture operation. No sockets, service commands or business actions."""

import fcntl
import json
import os
from pathlib import Path
import re
import sys


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def append_file(path, raw):
    # A killed writer may leave a short final file. Never truncate or repair it.
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def valid(row):
    return (isinstance(row, dict) and set(row) == {"installation", "generation", "sequence", "digest", "held"}
            and isinstance(row["installation"], str) and re.fullmatch("[0-9a-f]{32}", row["installation"])
            and isinstance(row["digest"], str) and re.fullmatch("[0-9a-f]{64}", row["digest"])
            and all(type(row[k]) is int and row[k] > 0 for k in ("generation", "sequence"))
            and type(row["held"]) is bool)


def successor(old, new):
    return (valid(old) and valid(new) and not old["held"]
            and new["installation"] == old["installation"]
            and new["sequence"] == old["sequence"] + 1
            and new["generation"] in (old["generation"], old["generation"] + 1))


def history(folder):
    entries = []
    for seq in range(1, len(list(folder.iterdir())) + 1):
        raw = (folder / str(seq)).read_bytes()
        row = json.loads(raw)
        if (not valid(row) or row["sequence"] != seq or raw != encode(row)
                or (entries and not successor(entries[-1], row))):
            raise ValueError("inconsistent progress")
        entries.append(row)
    if not entries:
        raise ValueError("no enrollment")
    return entries


def compare(old, new, proof_available):
    """Return evidence about a specific proposal, never a release decision."""
    if not proof_available:
        return "no-proof"
    try:
        proof = history(Path("witness/history"))
    except (OSError, ValueError):
        return "invalid-proof"
    try:
        rows = history(Path("node"))
    except (OSError, ValueError):
        return "invalid-node"
    if rows[-1]["held"] or proof[-1]["held"]:
        return "held"
    if rows != proof:
        if rows == proof[:len(rows)]:
            return "node-behind"
        if proof == rows[:len(proof)]:
            return "unconfirmed-tail"
        return "diverged"
    if not successor(old, new):
        return "invalid"
    if old["sequence"] > len(rows) or rows[old["sequence"] - 1] != old:
        return "wrong-parent"
    if len(rows) == old["sequence"]:
        return "parent-only"
    return "recorded" if rows[old["sequence"]] == new else "conflict"


def synchronized():
    """A recorded proposal can still be unacknowledged by the client."""
    try:
        rows = history(Path("node"))
        if rows != history(Path("client/history")) or rows != history(Path("witness/history")):
            return False
        intents = Path("witness/intents")
        return (not rows[-1]["held"] and len(list(intents.iterdir())) == len(rows) - 1
                and all((intents / str(row["sequence"])).read_bytes() == encode(row) for row in rows[1:]))
    except (OSError, ValueError):
        return False


def append(old, new, proof_available, cut):
    status = compare(old, new, proof_available)
    if status != "parent-only":
        return "duplicate" if status == "recorded" else status
    seq = str(new["sequence"])
    intent = Path("witness/intents") / seq
    if not synchronized():
        return "pending"
    raw = encode(new)
    append_file(intent, raw)
    if cut == "before-node":
        os._exit(71)
    for folder, label, code in (("node", "node", 72), ("witness/history", "proof", 74)):
        path = Path(folder) / seq
        if cut == "partial-" + label:
            append_file(path, raw[:len(raw) // 2])
            os._exit(code)
        append_file(path, raw)
        if cut == "after-" + label:
            os._exit(code + 1)
    return "appended"


def operate(request):
    write = request["operation"] == "append"
    if not request["connected"]:
        return "offline", True
    with Path("witness/lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        held = any(Path(f).exists() for f in ("client/hold", "witness/hold"))
        args = request["old"], request["new"], request["proof"]
        if write:
            result = "held" if held else append(*args, request["cut"])
            if result == "appended":
                # A sealed progress row alone must survive a restart without side markers.
                held = request["new"]["held"]
            else:
                held = held or result != "duplicate" or not synchronized()
        else:
            result = compare(*args)
            held = held or result not in ("parent-only", "recorded") or not synchronized()
        return result, held


def main():
    root = Path.cwd()
    if (not __debug__ or root.parent.parent != Path("/private/tmp")
            or not root.parent.name.startswith("offline-peer-") or not root.name.startswith("case-")):
        raise SystemExit("isolated fixture required")
    request = json.loads(sys.stdin.buffer.readline())
    if request["operation"] not in ("read", "append"):
        raise SystemExit("invalid operation")
    # All racing processes have their own complete proposal before the barrier opens.
    print("ready", flush=True)
    if sys.stdin.buffer.readline() != b"go\n":
        raise SystemExit("missing barrier")
    try:
        result, held = operate(request)
    except (OSError, ValueError):
        result, held = "unknown", True
    sys.stdout.buffer.write(encode(dict(nonce=request["nonce"], result=result, held=held)))


if __name__ == "__main__":
    main()
