"""Two independent CLI clients, one execution slot. Retain both installations locally."""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from threading import Barrier
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_recovery import (HERE, ROOT, OLD, NEW, command, install, ledger, package, pilot,
                              read, snapshot, wait_for)


def candidate_from(pin_path):
    """Read only a pinned successful pure/A candidate. Never import a queue or a receipt."""
    pin = read(pin_path)
    w = pin["window"]
    assert w.isalnum() and pin_path.name == w + ".json" and pin_path.parent.name == "pins"
    backup = pin_path.parent.parent / "backups" / w
    data = (backup / "manifest.json").read_bytes()
    assert sha256(data).hexdigest() == pin["sha256"] and not pin["unsettled"]
    index = json.loads(data)
    assert index["window"] == w and index["seq"] == pin["seq"]
    matches = []
    for job, proof in index["proofs"].items():
        assert job.startswith(w + "-") and Path(job).name == job
        key = f"runs/{job}/evidence.json"
        data = (backup / key).read_bytes()
        assert sha256(data).hexdigest() == proof["evidence"] == index["files"][key]
        info = json.loads(data)
        if info.get("project") == "pure" and info["components"]["mode"] == "A":
            assert "OK-" + job in index["receipts"].values() and info["report"]["receipt"]
            step = info["components"]["components"]["units.py"]
            assert step["status"] == "pass"
            body = info["files"][f"runs/{step['run']}/sealed/units.py"].encode()
            assert sha256(body).hexdigest() == step["candidate"]
            matches.append(body)
    candidate, = matches
    return candidate


def prepare(candidate):
    root = Path(tempfile.mkdtemp(prefix="offline-concurrency-", dir=ROOT / "var"))
    print("Local evidence:", root.name, flush=True)
    install(root)
    assert (root / package.BIN).read_bytes() == (ROOT / package.BIN).read_bytes()
    if candidate:
        assert b"extensions/pilot/direct.py" in (root / package.BIN).read_bytes()
        (root / "offline-only").touch()
        (root / "offline-candidate").write_bytes(candidate)
        manifest = root / package.REL / "manifest.json"
        index = read(manifest)
        for name in ("direct.py", "scope_actor.py", "editor.py"):
            rel = "extensions/pilot/" + name
            assert rel in index["files"]
            data = ((HERE / "offline_concurrent_actor.py").read_bytes()
                    if name == "direct.py" else b"raise SystemExit(2)\n")
            (root / rel).write_bytes(data)
            index["files"][rel] = sha256(data).hexdigest()
        manifest.write_text(json.dumps(index, sort_keys=True))
    pilot(root, "activate", NEW)
    return root


def concurrent(left, right):
    gate = Barrier(2, timeout=5)

    def client(fn):
        gate.wait()
        return fn()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(client, fn) for fn in (left, right)]
        return [f.result() for f in futures]


def check_lock(path, held):
    with path.open("rb") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            assert held
        else:
            assert not held


class Window:
    def __init__(self, root, guard, opening, deadline):
        self.root, self.guard, self.deadline = root, guard, deadline
        self.area = root / "var/phase3-27"
        self.runs = root / "var/phase3-24c"
        self.w = opening["window"]
        self.dir = self.area / "windows" / self.w
        self.db = self.dir / "queue.sqlite3"
        self.status = self.dir / "status.json"
        self.locks = [self.runs / "slot", self.dir / "supervisor.lock"]

    def budget(self):
        remaining = self.deadline - time.monotonic()
        print("Seconds left before dispatch:", int(remaining), flush=True)
        if remaining <= 300:
            raise TimeoutError("reserve time for the run and shutdown")
        assert (self.root / "offline-only").is_file()
        actor = self.root / "extensions/pilot/direct.py"
        assert actor.read_bytes() == (HERE / "offline_concurrent_actor.py").read_bytes()

    def book(self):
        return read(self.status)["book"]

    def wait(self, predicate):
        wait_for(self.guard, predicate)

    def control(self, request, job, version, action):
        return pilot(self.root, "control", self.w, request, job, str(version), action)

    def project(self, request):
        self.budget()
        cmd = [self.root / package.BIN, "pilot", "project", self.w, request, "pure", "A"]
        return json.loads(subprocess.check_output(cmd, cwd=self.root, stdin=subprocess.DEVNULL, timeout=10))

    def replies(self, *posts):
        # Read a live DB through normal SQLite locking. A CLI delivery is not a commit.
        files = {p["file"] for p in posts}
        assert len(files) == len(posts)
        self.wait(lambda: all((self.dir / "requests" / file).is_file() for file in files))
        with closing(sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)) as db:
            rows = [(seq, request, json.loads(result)) for file, seq, request, result in
                    db.execute("SELECT file,seq,request,result FROM deliveries ORDER BY seq") if file in files]
        assert len(rows) == len(posts)
        self.wait(lambda: self.book()["seq"] >= rows[-1][0])
        return [(request, result) for _, request, result in rows]

    def readonly(self):
        before = self.book()
        digest = sha256(self.db.read_bytes()).digest()

        def query():
            return pilot(self.root, "status", self.w)["book"]

        assert concurrent(query, query) == [before, before]
        assert self.book() == before and sha256(self.db.read_bytes()).digest() == digest

    def exclusive(self):
        for path in self.locks:
            check_lock(path, True)
        assert "已有活动窗口" in pilot(self.root, "start", reject=True)
        assert "控制参数无效" in pilot(self.root, "control", self.w, "blocked", "J001", "1", "switch", reject=True)
        assert list((self.area / "windows").iterdir()) == [self.dir]
        self.readonly()

    def empty(self):
        self.exclusive()

        def pause():
            return self.control("repeat", "J001", 1, "pause")

        left, right = self.replies(*concurrent(pause, pause))
        assert left == right and left[1]["result"] == "找不到任务"
        conflict, = self.replies(self.control("repeat", "J001", 1, "cancel"))
        assert conflict[1]["result"] == "请求冲突"
        self.readonly()
        assert not self.book()["jobs"] and self.book()["launches"] == 0

    def wait_review(self, job, previous=None):
        def waiting():
            return [p for p in self.root.glob("waiting-*") if p != previous]
        self.wait(lambda: bool(waiting()))
        marker, = waiting()
        assert self.book()["active"]["job"] == job
        return marker

    def race(self):
        def pause():
            return self.control("pause", "J003", 1, "pause")

        def cancel():
            return self.control("cancel", "J003", 1, "cancel")

        first, second = self.replies(*concurrent(pause, cancel))
        action, won = first
        print("First commit:", action, flush=True)
        assert {action, second[0]} == {"pause", "cancel"}
        assert won["version"] == second[1]["version"] == 2
        if action == "pause":
            assert won["result"] == "已暂停" and second[1]["result"] == "控制版本冲突"
        else:
            assert won["result"] == "已取消" and second[1]["result"] == "原终态不变"
        before = self.book()["jobs"]
        retry, = self.replies(self.control(action, "J003", 1, action))
        assert retry == first and self.book()["jobs"] == before
        if action == "pause":
            self.replies(self.control("retire", "J003", 2, "cancel"))
        assert self.book()["jobs"]["J003"]["state"]["cancelled"]

    def projects(self):
        def add():
            return self.project("first")

        left, right = self.replies(*concurrent(add, add))
        assert left == right and left[1]["jobs"] == ["J001"]
        first = self.wait_review("J001")
        self.exclusive()
        wrong, = self.replies(self.control("first", "J001", 2, "cancel"))
        assert wrong[1]["result"] == "请求冲突"
        for key, job in (("second", "J002"), ("third", "J003")):
            new, = self.replies(self.project(key))
            assert new[1]["jobs"] == [job]
        assert self.book()["ready"] == ["J002", "J003"] and self.book()["launches"] == 1
        hold, = self.replies(self.control("hold", "J002", 1, "pause"))
        assert hold[1]["result"] == "已暂停"
        stale, = self.replies(self.control("stale", "J002", 1, "resume"))
        assert stale[1]["result"] == "控制版本冲突"
        self.race()
        self.readonly()
        assert not self.book()["ready"] and self.book()["launches"] == 1
        assert len(list(self.runs.glob("C*/vault/permit.json"))) == 1
        first.with_name(first.name.replace("waiting-", "release-")).touch()
        self.wait(lambda: self.book()["active"] is None)
        completed = self.book()["jobs"]["J001"]
        assert completed["state"]["success"] and completed["receipt"]
        late, = self.replies(self.control("late", "J001", 1, "cancel"))
        assert "过期" in late[1]["result"] and late[1]["receipt"] == completed["receipt"]
        replay, = self.replies(add())
        assert replay == left and self.book()["jobs"]["J001"] == completed
        self.budget()
        self.replies(self.control("resume", "J002", 2, "resume"))
        second = self.wait_review("J002", previous=first)
        active = self.book()["active"]
        v = self.book()["jobs"]["J002"]["state"]["control"]
        cancelled, = self.replies(self.control("abort", "J002", v, "cancel"))
        assert cancelled[1]["result"] == "取消中"
        self.wait(lambda: (self.runs / active["run"] / "vault/cancel").is_file())
        assert self.book()["active"] == active
        second.with_name(second.name.replace("waiting-", "release-")).touch()
        self.wait(lambda: self.book()["active"] is None)
        self.readonly()
        jobs = self.book()["jobs"]
        assert jobs["J001"] == completed and self.book()["launches"] == 2
        for key in ("J002", "J003"):
            assert jobs[key]["state"]["cancelled"] and not jobs[key]["proofs"] and not jobs[key]["receipt"]
        assert jobs["J003"]["tokens"] == 0

    def shutdown(self):
        if self.guard.poll() is None:
            try:
                pilot(self.root, "stop", self.w)
            finally:
                (self.root / "closing").touch()
                self.guard.wait(timeout=90)
        self.guard.stdout.close()
        assert self.guard.returncode == 0
        status = pilot(self.root, "status", self.w)
        assert not status["open"] and status["installation"] == "stopped"
        assert read(self.area / "control.json")["owner"] == 0
        assert read(self.dir / "exit-0.json") == dict(attempt=0, pid=status["pid"], exit=0, signal=None)
        assert (self.dir / "closed.json").is_file()
        assert not self.book()["active"] and not self.book()["frozen"]
        for path in self.locks:
            check_lock(path, False)

    def restore(self):
        before = snapshot(self.dir)
        book = self.book()
        pin = pilot(self.root, "backup", self.w)
        assert not pin["unsettled"] and pin["seq"] == book["seq"]
        assert pilot(self.root, "restore", self.w) == pin
        restored = self.area / "restored" / self.w
        assert snapshot(self.area / "backups" / self.w) == snapshot(restored)
        assert (restored / "queue.sqlite3").read_bytes() == self.db.read_bytes()
        assert pilot(self.root, "restored", self.w)["book"] == book
        assert pilot(self.root, "rollback", self.w)["phase"] == "rolled_back"
        assert pilot(self.root, "switch", OLD)["selected"]["version"] == OLD
        old = pilot(self.root, "status", self.w, version=OLD)
        assert not old["open"] and old["book"] == book and snapshot(self.dir) == before
        print("Restored and rolled back:", pin["receipts"], "queue receipt(s)", flush=True)
        return read(restored / "manifest.json")

    def audit(self, index, candidate):
        attempts = ledger(self.db, "SELECT job,run,started,finished,result FROM attempts ORDER BY started")
        receipts = ledger(self.db, "SELECT job,receipt FROM receipts")
        assert dict(receipts) == index["receipts"]
        deliveries = ledger(self.db, "SELECT seq,request,session FROM deliveries ORDER BY seq")
        requests = ledger(self.db, "SELECT id FROM requests")
        assert {r[0] for r in requests} == {row[1] for row in deliveries}
        assert all(row[2] == "pilot" for row in deliveries)
        # Check every snapshot, not just the final card. Delivery-only transactions
        # may advance the sequence but must not change the queue or the active run.
        events = ledger(self.db, "SELECT seq,kind,detail,snapshot FROM events ORDER BY seq")
        assert len(events) == index["seq"] == self.book()["seq"]
        previous = None
        for number, kind, detail, raw in events:
            state = json.loads(raw)
            assert number == state["seq"]
            active = [run for _, run, start, end, _ in attempts if start <= number < end]
            assert active == ([state["active"]["run"]] if state["active"] else [])
            if kind == "request":
                request = json.loads(detail)
                if not request["first"] or request["reply"]["result"] in (
                        "控制版本冲突", "原终态不变", "已成功，取消过期", "找不到任务"):
                    assert state == dict(previous, seq=number)
            previous = state
        assert previous == self.book()
        print("Deliveries, unique requests, launches:", len(deliveries), len(requests), len(attempts))
        if not candidate:
            assert len(deliveries) == 3 and len(requests) == 1 and not attempts and not receipts
            return
        assert [r[0] for r in attempts] == ["J001", "J002"]
        seq = {key: order for order, key, _ in deliveries}
        assert attempts[0][2] < attempts[0][3] < seq["late"] < attempts[1][2] < seq["abort"] < attempts[1][3]
        first = attempts[0][1]
        assert receipts == [("J001", "OK-" + first)]
        assert ledger(self.db, "SELECT job,run FROM proofs") == [("J001", first)]
        assert set(index["proofs"]) == {first}
        assert len(list(self.runs.glob("C*/vault/permit.json"))) == 2
        seen, targets = set(), set()
        for job, run, _, _, data in attempts:
            result = json.loads(data)
            assert result["status"] == ("pass" if job == "J001" else "cancelled")
            info = read(self.runs / run / "evidence.json")
            if job == "J001":
                assert result["project_receipt"] == info["report"]["receipt"]
                assert result["checks"] and all(c["status"] == "PASS" for c in result["checks"])
            else:
                assert info["report"] is None and "project_receipt" not in result
            component = info["components"]["components"]["units.py"]
            assert result["tokens"] == component["tokens"] == self.book()["jobs"][job]["tokens"] == 9
            ids, target = audit_writer(self.runs / component["run"], candidate)
            assert target not in targets
            targets.add(target)
            assert ids == index["operations"][run] and seen.isdisjoint(ids)
            seen.update(ids)
        print("Local operation records:", len(seen), "Synthetic units: 18. Development calls: 0.")


def audit_writer(run, candidate):
    vault = run / "vault"
    db = vault / "supervisor.sqlite3"
    permit = read(vault / "permit.json")
    digest = sha256((vault / "permit.json").read_bytes()).hexdigest()
    target = (run / "repo/units.py").stat()
    assert (target.st_dev, target.st_ino) == (permit["dev"], permit["ino"])
    assert permit["mode"] == "A" and permit["files"] == ["units.py"]
    assert (vault / "used").read_text() == (vault / "revoked").read_text() == digest
    begin, end, written = [read(vault / f"{name}.json") for name in ("direct-started", "direct-ended", "written")]
    for record in (begin, end, written):
        assert record["permit_ref"] == digest and record["job_id"] == run.name
        assert record["pgid"] == begin["pgid"] and record["call_id"] == permit["call_id"]
        assert record["operation_id"] == permit["operation_id"]
    assert not begin["writer_closed"] and not begin["writer_verified"]
    assert end["exit"] == 0 and end["writer_verified"] and end["writer_closed"] and end["lock_released"]
    assert end["started_ns"] == begin["started_ns"] < end["ended_ns"]
    assert end["target_ref"] == written["candidate_ref"] == sha256(candidate).hexdigest()
    assert (run / "sealed/units.py").read_bytes() == (run / "repo/units.py").read_bytes() == candidate
    check_lock(run / "repo/units.py", False)
    assert ledger(db, "SELECT job FROM trial_receipt") == [(run.name,)]
    calls = ledger(db, "SELECT call,role,actual,exit,end FROM calls ORDER BY rowid")
    assert [r[1] for r in calls] == ["freeze", "probe", "probe", "scope", "author", "write",
                                    "seal", "review", "verify", "verify"]
    records = [json.loads(r[0]) for r in ledger(db, "SELECT data FROM observations ORDER BY rowid")]
    issued, = [v for v in records if "issued" in v]
    assert issued == dict(issued=permit["operation_id"], call=permit["call_id"], mode="A", scope=["units.py"])
    observed = [v for v in records if "group_closed" in v]
    for (call, role, amount, code, finished), obs in zip(calls, observed, strict=True):
        assert obs["group_closed"] and obs["call_id"] == call and obs["exit"] == code == 0
        assert finished == obs["ended_us"] and finished >= obs["started_us"]
        assert amount == obs["actual"] == (3 if role in ("scope", "author", "review") else 0)
        if role == "write":
            assert call == permit["call_id"] and obs["pgid"] == end["parent_pgid"] != end["pgid"]
            assert obs["result"] == written
        if role == "seal":
            seal = obs["result"]
            assert seal["revoked"] and seal["lock_released"] and seal["writer_closed"]
            assert seal["permit_ref"] == digest and seal["changed"] == permit["files"]
    for group in [end["pgid"], *(v["pgid"] for v in observed)]:
        assert group > 1
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            continue
        raise AssertionError("process group is still running")
    return [c[0] for c in calls], (target.st_dev, target.st_ino)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True, help="absolute Unix time, including setup and summary")
    parser.add_argument("--prior-pin", type=Path, help="use a sealed pure/A input, otherwise test the untouched package")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        raise SystemExit("Use the registered volume and enable assertions.")
    remaining = min(1800, args.deadline - time.time())
    deadline = time.monotonic() + remaining
    if remaining <= 300:
        raise SystemExit("Insufficient time to run and close the window.")
    candidate = candidate_from(args.prior_pin) if args.prior_pin else None
    root = prepare(candidate)
    with (root / "guard.log").open("x") as log:
        guard = subprocess.Popen(command(root, "start"), cwd=root, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=log, text=True)
        opening = json.loads(guard.stdout.readline())
        window = Window(root, guard, opening, deadline)
        try:
            assert opening["guard"] == guard.pid and opening["version"] == NEW
            window.wait(lambda: window.status.exists() and read(window.status)["open"])
            if candidate:
                window.projects()
            else:
                window.empty()
        finally:
            window.shutdown()
    index = window.restore()
    window.audit(index, candidate)
    print("Passed", "project replay" if candidate else "unchanged archive", flush=True)


if __name__ == "__main__":
    main()
