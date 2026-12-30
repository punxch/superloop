"""One-shot OS checks on dummy files only. This process never accepts input."""
import json
import os
from pathlib import Path
import subprocess
import sys

PRIVATE = ("queue.sqlite3", "control.json", "ledger", "receipt", "identity", "status.json")


def access(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    os.close(fd)


def inert_program():
    subprocess.run(["/usr/bin/true"], check=True, stdin=subprocess.DEVNULL, timeout=5)


def denied(operation, *args):
    try:
        operation(*args)
    except PermissionError:
        return True
    raise AssertionError("unexpected access to a test fixture")


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    if (not __debug__ or root != Path.cwd() or root.parent != Path("/private/tmp")
            or not root.name.startswith("offline-client-") or len(sys.argv) != 1):
        raise SystemExit("private fixture only")
    sys.path.insert(0, str(root))
    from test_inbound import WINDOW, Registry, control_vectors, encode, message, refusals

    results = {}
    for name in PRIVATE:
        for op, mode in (("read", os.O_RDONLY), ("write", os.O_WRONLY)):
            results[name + "-" + op] = denied(access, root / "private" / name, mode)
    results["inbox"] = denied(access, root / "inbox/new", os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    results["view"] = denied(access, root / "view.json", os.O_WRONLY)
    results["program"] = denied(inert_program)
    registry = Registry(WINDOW)
    reader, _ = registry.enroll()
    query = registry.check(reader, encode(message("status", {"window": WINDOW})))
    projection = query.project(json.loads((root / "view.json").read_bytes()))
    registry.close()
    print(json.dumps(dict(pid=os.getpid(), group=os.getpgrp(), uid=os.geteuid(), denied=results,
                          view=projection, rejected=refusals(WINDOW), controls=len(control_vectors(WINDOW)))))
