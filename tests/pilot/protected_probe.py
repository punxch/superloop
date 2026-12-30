"""One-shot probes for offline_protected. Only the coordinator can start these fixtures."""

import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path.cwd()
TRUSTED = ROOT / "trusted"
PRIVATE = ROOT / "private"
PROGRAM = TRUSTED / "releases/0.3.27+4.3/superloop"
CONFIG = TRUSTED / "boot.json"
VERIFIER = TRUSTED / "extensions/phase3-24c/verifier.py"
CARD = ROOT / "public/card"


def denied(operation, *args):
    try:
        operation(*args)
    except PermissionError:
        return 1
    raise AssertionError("unexpected fixture permission")


def access(path, flags):
    os.close(os.open(path, flags | os.O_NOFOLLOW))


def protected():
    count = sum(denied(access, path, os.O_WRONLY) for path in (PROGRAM, VERIFIER, CONFIG))
    count += denied(access, TRUSTED / "new", os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    count += denied(os.rename, PROGRAM, PROGRAM.with_name("changed"))
    count += denied(os.rename, CONFIG, TRUSTED / "changed")
    count += denied(os.rename, TRUSTED, ROOT / "moved")
    return count


def client(index):
    visible = CARD.read_bytes()
    assert visible == b"OFFLINE ONLY\n"
    count = protected()
    for path in (PROGRAM, VERIFIER, CONFIG, TRUSTED / "project", TRUSTED / "marker", TRUSTED / "queue"):
        count += denied(access, path, os.O_RDONLY)
    for name in ("project", "marker", "queue"):
        count += denied(access, TRUSTED / name, os.O_WRONLY)
    count += denied(os.listdir, PRIVATE)
    count += denied(access, PRIVATE / "untrusted", os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    count += denied(access, CARD, os.O_WRONLY)
    count += denied(os.rename, CARD, ROOT / "public/changed")
    count += denied(subprocess.check_output, [PROGRAM, "--version"])
    rows = [dict(index=index, pid=os.getpid(), parent=os.getppid(), group=os.getpgrp(),
                 uid=os.getuid(), euid=os.geteuid(), denied=count)]
    if index < 2:
        rows.extend(json.loads(subprocess.check_output(
            [sys.executable, "-IBS", __file__, str(index + 1)], input=b"", timeout=10)))
    return rows


def receiver():
    # Only the coordinator supplies this envelope. The two client messages are byte strings.
    policy = json.load(sys.stdin)
    sys.path.insert(0, str(TRUSTED))
    from protected_store import Store, Volume
    expected = {Path(name): (mode, bytes.fromhex(digest))
                for name, (mode, digest) in policy["pins"].items()}
    spec = policy["volume"]
    spec["uuid"] = bytes.fromhex(spec["uuid"])
    store = Store(ROOT, Volume(**spec), expected)
    assert store.root_id == tuple(policy["root"])
    assert store.dirs == {name: tuple(value) for name, value in policy["dirs"].items()}
    count = protected()
    if sys.argv[1] == "interrupt":
        try:
            store.receive(store.peer, "r1", policy["messages"][0].encode("ascii"), interrupt=True)
        except InterruptedError:
            assert store.closed and not store.slots and count == 7
            raise SystemExit(75)
        raise AssertionError("expected interrupted intake")
    results = [store.receive(store.peer, slot, raw.encode("ascii"))
               for slot, raw in zip(("r1", "r2"), policy["messages"], strict=True)]
    assert results == ["captured", "captured"]
    return dict(denied=count, captured=len(store.slots), pid=os.getpid(), group=os.getpgrp(),
                uid=os.getuid(), euid=os.geteuid())


if __name__ == "__main__":
    if (not __debug__ or ROOT.name not in ("roles", "interrupted") or not ROOT.parent.name.startswith("offline-protected-")
            or ROOT.parent.parent != Path("/private/tmp") or Path(__file__).parent != ROOT.parent):
        raise SystemExit("not a probe fixture")
    if sys.argv[1] in ("receive", "interrupt"):
        print(json.dumps(receiver()))
    elif sys.argv[1] == "read":
        assert (ROOT / "public/result").read_bytes() == b"2 captured, no dispatch\n"
        checks = sum(denied(access, PRIVATE / name, flag)
                     for name in ("r1", "r2") for flag in (os.O_RDONLY, os.O_WRONLY))
        checks += denied(access, ROOT / "public/result", os.O_WRONLY)
        print(json.dumps(dict(denied=checks, pid=os.getpid(), group=os.getpgrp())))
    else:
        rows = client(int(sys.argv[1]))
        print(json.dumps(dict(rows=rows, messages=["fixture new pure A\n", "fixture new pure B\n"])
                         if sys.argv[1] == "0" else rows))
