"""#9. Isolated pilot installations, synthetic rejects and a no-job control only."""
from argparse import ArgumentParser
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_login import (AREA, NEW, OLD, ROOT, check_lock, check_time, foreground,
                           install, inventory, owner, pilot, read, readonly, stop_time, wait_for)

LABELS = dict(format="格式错误", window="窗口无效", protocol="协议版本或标识无效",
              policy="试用入口不允许该请求")


def samples(window):
    # Even the syntactically valid input is a batch, never a pilot development order.
    payload = dict(window=window, session="pilot", protocol_version=1, request_id="probe",
                   op=dict(type="batch", items=[dict(name="a", mode="A", text="private_sample",
                                                     steps=[dict(limit=7)])]))
    return dict(format=json.dumps(payload) + "}", window=json.dumps(dict(payload, window="stale")),
                protocol=json.dumps(dict(payload, protocol_version=2)), policy=json.dumps(payload))


def card(status, keys):
    book = status["book"]
    assert not book["jobs"] and not book["launches"] and not book["active"]
    assert "private_sample" not in status["card"] and "本步指定作者" not in status["card"]
    for key in keys:
        assert status["card"].count(f"{key}.txt 文件拒绝，{LABELS[key]}，未登记请求") == 1


def interrupt(root, guard, folder, initial, attempt=0, *, control=False):
    # Restrict the signal to the exact idle child started by this foreground guard.
    view = read(folder / "status.json")
    assert not view["book"]["jobs"] and not view["book"]["launches"]
    assert not any((root / AREA / "deliveries").iterdir())
    if control:
        request, = (folder / "requests").iterdir()
        assert read(request) == dict(protocol_version=1, window=folder.name, request_id="offline1", session="pilot",
                                     op=dict(type="control", action="pause", job_id="J001", name=None,
                                             expected_control_version=1, next=None))
        assert request.read_bytes() == (folder / "inbox" / request.name).read_bytes()
    else:
        assert not any((folder / "requests").iterdir())
    assert guard.poll() is None and os.getpgid(initial) == guard.pid == os.getpgid(guard.pid)
    assert read(folder / f"owner-{attempt}") == read(folder / "supervisor.lock") == view["pid"] == initial > 1
    assert initial != guard.pid and read(root / AREA / "control.json")["owner"] == guard.pid
    check_lock(folder / "supervisor.lock", True)
    os.kill(initial, signal.SIGTERM)
    exit_path = folder / f"exit-{attempt}.json"
    if attempt == 2:
        guard.wait(timeout=15)
    else:
        wait_for(guard, exit_path.exists)
    assert read(exit_path) == dict(pid=initial, attempt=attempt, exit=None, signal=signal.SIGTERM)


@contextmanager
def substitute(work, path, content):
    """Temporarily stage a negative in a newly created test installation only."""
    saved = work / "held"
    assert not saved.exists() and work in path.parents
    present = path.exists()
    if present:
        path.rename(saved)
    try:
        if content is not None:
            with path.open("xb") as out:
                out.write(content)
        yield
    finally:
        if content is not None:
            path.unlink()
        if present:
            saved.rename(path)


def negatives(root, folder, backup, restored):
    area = root / AREA
    proof = inventory(area)
    original = folder / "inbox/format.txt"
    for path, replacement in [
        (original, None), (original, b"}changed"),
        (folder / "inbox/pending.txt", b"{"),
        (folder / "requests/format.txt", original.read_bytes()),
        (backup / "rejected/format.txt", b"}changed"),
        (restored / "rejected/format.txt", None),
    ]:
        with substitute(root, path, replacement):
            pilot(root, "switch", OLD, reject=True)
        assert inventory(area) == proof
    print("Six invalid handovers refused, original evidence unchanged", flush=True)


def drill(case, baseline, deadline):
    check_time(deadline)
    root = Path(tempfile.mkdtemp(prefix=f"offline-reject-{case}-", dir=ROOT / "var"))
    print("Local evidence:", root.name, flush=True)
    install(root)
    area = root / AREA
    assert pilot(root, "activate", NEW)["phase"] == "ready"
    control = case == "control"
    keys = [] if control else [case] if case in LABELS else ["format", "window", "policy"]
    with foreground(root, root / "guard.log", fault=case == "stop") as (guard, folder):
        w = folder.name
        status = folder / "status.json"
        initial = owner(root, guard, folder, 0)
        inputs = samples(w)
        if control:
            pilot(root, "control", w, "offline1", "J001", "1", "pause")
        for key in keys:
            with (folder / "inbox" / (key + ".txt")).open("x") as out:
                out.write(inputs[key])
        seq = 1 + len(keys) + int(control)
        wait_for(guard, lambda: read(status)["book"]["seq"] == seq)
        for _ in range(2):
            card(pilot(root, "status", w), [] if baseline else keys)
        if case in ("restart", "stop"):
            interrupt(root, guard, folder, initial)
            if case == "restart":
                wait_for(guard, lambda: (folder / "owner-1").exists() and read(status)["book"]["seq"] == seq + 1)
                time.sleep(0.8)  # Longer than the stable-file delay. Nothing should be replayed.
                assert read(status)["book"]["seq"] == seq + 1
                card(read(status), [] if baseline else keys)
        assert not pilot(root, "stop", w)["open"]
        guard.wait(timeout=15)
    assert not read(area / "control.json")["owner"] and not pilot(root, "status", w)["open"]
    for lock in (folder / "supervisor.lock", root / "var/phase3-24c/slot"):
        check_lock(lock, False)
    assert len(list((folder / "requests").iterdir())) == int(control)
    assert not any((area / "deliveries").iterdir())
    with readonly(folder / "queue.sqlite3") as db:
        for table in ("jobs", "attempts", "proofs", "receipts", "requests", "deliveries"):
            expected = int(control and table in ("requests", "deliveries"))
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (expected,)
        rows = list(db.execute("SELECT kind,detail FROM events ORDER BY seq"))
        kinds = ["open"] + (["request"] if control else ["reject"] * len(keys))
        kinds += ["restart"] if case == "restart" else []
        kinds += [] if case == "stop" else ["close"]
        assert [kind for kind, _ in rows] == kinds and "private_sample" not in str(rows)
        rejects = [json.loads(detail) for kind, detail in rows if kind == "reject"]
        assert sorted(r["file"] for r in rejects) == sorted(k + ".txt" for k in keys)
        for event in rejects:
            key = event["file"][:-4]
            expected = dict(file=key + ".txt")
            if not baseline:
                expected.update(reason=key, sha256=sha256(inputs[key].encode()).hexdigest())
            assert event == expected
    if case == "stop":
        assert read(area / "control.json")["phase"] == "quarantined"
        assert not (folder / "owner-1").exists() and not (folder / "quarantine.json").exists()
        assert not (folder / "closed.json").exists()
        proof = inventory(area)
        for args in (("start",), ("backup", w), ("restore", w), ("rollback", w), ("switch", OLD)):
            pilot(root, *args, reject=True)
        assert inventory(area) == proof
        print("Nonempty interrupted window retained, no empty-window proof", flush=True)
        return
    backup, restored = area / "backups" / w, area / "restored" / w
    if case == "format" and not baseline:
        with substitute(root, folder / "inbox/format.txt", b"}changed"):
            pilot(root, "backup", w, reject=True)
        assert not backup.exists() and not (area / "pins" / (w + ".json")).exists()
    pin = pilot(root, "backup", w)
    assert not pin["receipts"] and not pin["unsettled"]
    assert pilot(root, "restore", w) == pin and pilot(root, "restored", w) == read(status)
    assert inventory(backup) == inventory(restored)
    for name in ("status.json", "queue.sqlite3"):
        assert (folder / name).read_bytes() == (restored / name).read_bytes()
    if not baseline:
        for key in keys:
            assert (restored / "rejected" / (key + ".txt")).read_bytes() == inputs[key].encode()
    assert pilot(root, "rollback", w)["phase"] == "rolled_back"
    if baseline and keys:
        assert "收件尚未归档" in pilot(root, "switch", OLD, reject=True)
        assert read(area / "control.json")["version"] == NEW
        print(case, "baseline blocked after restore and rollback registration", flush=True)
        return
    if case == "restart":
        negatives(root, folder, backup, restored)
    selected = pilot(root, "switch", OLD)
    assert selected["changed"] and selected["selected"]["version"] == OLD
    assert selected["selected"]["phase"] == "rolled_back"
    assert read(area / "control.json")["version"] == OLD
    view = pilot(root, "status", w, version=OLD)
    assert not view["open"] and view["book"] == read(status)["book"]
    pilot(root, "start", version=OLD, reject=True)
    print(case, "same window restored and switched read-only", flush=True)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--deadline", type=int, required=True)
    parser.add_argument("--baseline", action="store_true", help="verify the original +4.2 failure")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        parser.error("require assertions and the registered volume")
    os.umask(0o077)
    end = stop_time(args.deadline)
    for name in ["control", *LABELS, "restart"] + ([] if args.baseline else ["stop"]):
        drill(name, args.baseline, end)
