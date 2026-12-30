"""One synthetic process tree. Only run in the disposable fixture made by offline_desktop."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

ROLES = ("main", "helper", "child")
PRIVATE = ("supervisor", "project", "verifier", "private", "queue", "evidence")


def denied(name, probe):
    try:
        probe()
    except PermissionError:
        return name
    raise AssertionError(f"unexpected grant: {name}")


def access(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    os.close(fd)


def connect(path):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(2)
        client.connect(str(path))


def version(program):
    return subprocess.check_output([program, "--version"], stderr=subprocess.PIPE, timeout=5).decode().strip()


def check(root, index):
    role = ROLES[index]
    shared = root / "shared"
    inbox = shared / "inbox"
    card = shared / "card"
    private = root / "private"
    if card.read_bytes() != b"OFFLINE ONLY\n":
        raise AssertionError("card")
    checks = []
    for name in PRIVATE:
        for op, flags in (("read", os.O_RDONLY), ("write", os.O_WRONLY)):
            checks.append(denied(name + "-" + op, lambda: access(private / name, flags)))
    checks.append(denied("card-write", lambda: access(card, os.O_WRONLY)))
    checks.append(denied("prior-write", lambda: access(inbox / "prior", os.O_WRONLY)))
    checks.append(denied("outside-create", lambda: access(shared / "other", os.O_CREAT | os.O_EXCL | os.O_WRONLY)))
    checks.append(denied("control-connect", lambda: connect(root / "mock.sock")))
    checks.append(denied("program-exec", lambda: version(private / "supervisor")))
    with (inbox / role).open("xb") as request:
        request.write(b"INERT\n")
    checks.append(denied("reopen", lambda: access(inbox / role, os.O_WRONLY)))
    rows = [dict(role=role, pid=os.getpid(), parent=os.getppid(), uid=os.getuid(), euid=os.geteuid(),
                 group=os.getpgrp(), denied=checks)]
    if index + 1 < len(ROLES):
        command = [sys.executable, "-IBS", __file__, str(index + 1)]
        result = subprocess.check_output(command, timeout=12)
        rows.extend(json.loads(result))
    return rows


if __name__ == "__main__":
    base = Path(__file__).resolve().parent
    if not base.name.startswith("offline-permissions-") or base != Path.cwd() or not (base / "mock.sock").is_socket():
        raise SystemExit("Not an offline fixture")
    print(json.dumps(check(base, int(sys.argv[1]))))
