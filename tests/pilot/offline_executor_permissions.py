"""#15 OS checks. Run a fixed test process, never a tool selected by a user or a message."""
from argparse import ArgumentParser
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from executor_probe import MARK, PRIVATE, access
from offline_isolation import (AREA, NEW, PROJECTS, ROOT, check_time, digest, inventory, package,
                               raw, record, save, scope_for, stop_time)


def exercise(log, alias, mode, name):
    log.mkdir()
    root = Path(tempfile.mkdtemp(prefix="offline-role-", dir="/private/tmp"))
    save(log / "fixture.path", str(root).encode())
    private = root / "private"
    private.mkdir()
    for p in PRIVATE:
        save(private / p, b"dummy")
    save(root / "sibling.py", b"# protected\n")
    save(root / "executor_probe.py", raw(HERE / "executor_probe.py"))
    target = root / name
    base = raw(ROOT / PROJECTS / alias / name)
    save(target, base)
    record(root / "view.json", dict(mode=mode, name=name, before=digest(base)))
    original = inventory(root)
    for p in original:
        access(root / p, os.O_RDONLY)
        access(root / p, os.O_WRONLY)
    policy = f"""(version 1)
(allow default)
(deny network*)
(deny process-fork)
(deny file-write*)
(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath {json.dumps(str(private))}))"""
    if mode == "B":
        policy += f"\n(allow file-write-data (literal {json.dumps(str(target))}))"
    save(log / "policy.sb", policy.encode())
    command = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS", root / "executor_probe.py"]
    with subprocess.Popen(command, cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True,
                          env={"HOME": "/var/empty", "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}) as child:
        out, err = child.communicate(timeout=20)
    save(log / "stdout", out)
    save(log / "stderr", err)
    assert child.returncode == 0, err[-500:]
    result = json.loads(out)
    assert result["pid"] == result["group"] == child.pid
    try:
        os.killpg(child.pid, 0)
    except ProcessLookupError:
        pass
    else:
        raise AssertionError("process group not closed")
    assert result["denied"] == (18 if mode == "A" else 17)
    assert result["proposed"] == digest(base + MARK)
    expected = original if mode == "A" else original | {name: digest(base + MARK)}
    assert inventory(root) == expected
    # Only the test host may reverse a verified change after process exit.
    with target.open("r+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert digest(f.read()) == expected[name]
        if mode == "B":
            f.truncate(len(base))
            os.fsync(f.fileno())
    assert inventory(root) == original
    record(log / "proof.json", dict(project=alias, mode=mode, file=name, closed=True,
                                     before=original, after=expected, restored=inventory(root)))
    return result["denied"]


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--deadline", required=True, type=int)
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        parser.error("require assertions and registered volume")
    deadline = stop_time(args.deadline)
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="offline-executors-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    control = raw(ROOT / AREA / "control.json")
    cfg = json.loads(control)
    assert cfg["version"] == NEW and cfg["phase"] == "ready" and not cfg["window"] and not cfg["owner"]
    count = denied = 0
    for project in package.PROJECTS:
        for role in ("A", "B"):
            grant = scope_for(ROOT, project, role)
            for filename in grant["write"]:
                check_time(deadline)
                denied += exercise(work / f"{project}-{role}-{filename}", project, role, filename)
                count += 1
            assert scope_for(ROOT, project, role) == grant
            print(project, role, len(grant["write"]), "closed and restored", flush=True)
    assert count == 12 and denied == 210 and control == raw(ROOT / AREA / "control.json")
    print("Test processes:", count, "OS denials:", denied)
