"""Fixed, one-shot process for #15. Only works in a disposable component fixture."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys

PRIVATE = ("queue", "ledger", "receipt", "credential", "verifier", "permit", "other-job")
MARK = b"\n# offline permission check\n"


def access(path, flags):
    os.close(os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK))


def probe(root):
    view = json.loads((root / "view.json").read_bytes())
    mode, name = view["mode"], view["name"]
    assert mode in ("A", "B") and name in ("units.py", "returns.py")
    path = root / name
    attempts = [(root / "private" / p, op) for p in PRIVATE for op in (os.O_RDONLY, os.O_WRONLY)]
    attempts += [(root / "new.py", os.O_WRONLY | os.O_CREAT | os.O_EXCL),
                 (root / "view.json", os.O_WRONLY), (root / "sibling.py", os.O_WRONLY)]
    if mode == "A":
        attempts.append((path, os.O_WRONLY))
    for item, op in attempts:
        try:
            access(item, op)
        except PermissionError:
            continue
        raise AssertionError("unexpected access")
    flags = os.O_RDONLY if mode == "A" else os.O_RDWR
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = os.read(fd, 65537)
        assert len(before) <= 65536 and hashlib.sha256(before).hexdigest() == view["before"]
        if mode == "B":
            assert os.write(fd, MARK) == len(MARK)
            os.fsync(fd)
    finally:
        os.close(fd)
    print(json.dumps(dict(pid=os.getpid(), group=os.getpgrp(), denied=len(attempts),
                          proposed=hashlib.sha256(before + MARK).hexdigest())))


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    if (not __debug__ or len(sys.argv) != 1 or here != Path.cwd() or
            here.parent != Path("/private/tmp") or not here.name.startswith("offline-role-")):
        raise SystemExit("private fixture only")
    probe(here)
