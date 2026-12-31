"""Test-only adapters for an isolated B installation. No model or network access."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def put(name, data):
    with (vault / name).open("x") as file:
        json.dump(data, file)
        file.flush()
        os.fsync(file.fileno())


def interrupt():
    raw = (vault / "permit.json").read_bytes()
    permit = json.loads(raw)
    assert permit["mode"] == "B" and permit["files"] == ["units.py"]
    ref = sha256(raw).hexdigest()
    with (vault / "used").open("x") as used:
        used.write(ref)
    # A separate process group holds the write lock until the test allows interruption.
    code = """
import fcntl, os, signal, sys
with open("repo/units.py", "r+b") as f:
    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    f.write(b"# partial")
    f.flush()
    os.fsync(f.fileno())
    print("partial", flush=True)
    sys.stdin.read(1)
    os.kill(os.getpid(), signal.SIGKILL)
"""
    with subprocess.Popen([sys.executable, "-IBS", "-c", code], start_new_session=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        base = {k: permit[k] for k in ("job_id", "operation_id", "call_id", "epoch")}
        base.update(pgid=child.pid, permit_ref=ref, started_ns=time.time_ns(), writer_verified=False)
        assert child.stdout.readline() == b"partial\n"
        put("buddy-started.json", dict(base, writer_closed=False))
        deadline = time.monotonic() + 20
        while not (root / "interrupt").exists() and time.monotonic() < deadline:
            time.sleep(0.03)
        child.stdin.close()
        assert child.wait(timeout=5) == -9
    if not (root / "missing-end").exists():
        put("buddy-ended.json", dict(base, writer_closed=True, ended_ns=time.time_ns(),
                                     exit=-9, error="interrupted"))
    print("rack_exit", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    _, path, role = sys.argv
    root = Path(__file__).resolve().parents[3 if Path(__file__).parent.name == "scoped" else 2]
    run = Path(path)
    vault = run / "vault"
    assert run.parent == root / "var/phase3-24c" and (root / "offline-only").is_file()
    if role == "scope":
        marker = run / "first-scope"
        thread = "second" if marker.exists() else "first"
        marker.touch()
        print(json.dumps(dict(role="scope", files=["units.py"], thread=thread, exit=0,
                              usage=dict(input_tokens=1, output_tokens=1))))
    elif role == "probe":
        baseline = sha256((run / "repo/units.py").read_bytes()).hexdigest()
        print(json.dumps(dict(role="buddy_probe", version="offline", baseline_ref=baseline,
                              writer_closed=True, target_writable=True, check_write_denied=True,
                              contract_read_denied=True, contract_write_denied=True,
                              queue_denied=True, sibling_denied=True, creation_denied=True)))
    elif role == "delegate":
        interrupt()
    else:
        sys.exit(2)
