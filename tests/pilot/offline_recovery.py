"""Regression for the packaged build. Each case gets its own disposable installation."""
from contextlib import closing
from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from functools import partial
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "packaging")]
import package as build_package
from offline_baseline import preflight, release
import offline_quarantine as historical
from offline_quarantine import ROOT, OLD, read, snapshot, wait_for

# Explicit pins permit testing either released archive without rebuilding or
# changing the default. Unpinned source-only drills keep the local builder.
package = build_package
baseline = os.environ.get("SUPERLOOP_OFFLINE_BASELINE")
selected = release(baseline) if baseline is not None else None
if selected is not None:
    package = SimpleNamespace(VERSION=selected.version, REL=selected.directory, BUNDLE=selected.archive,
                              BIN=selected.directory / "superloop", ASSETS=build_package.ASSETS,
                              PROJECTS=build_package.PROJECTS)


def check_release():
    return preflight(ROOT, package, build_package.VERSION)


NEW = package.VERSION
SCOPED = Path("extensions/pilot/scoped/dispatch.py")
command = partial(historical.command, version=NEW)
exercise = partial(historical.exercise, version=NEW)
pilot = partial(historical.pilot, version=NEW)


def install(root):
    """Extract the actual archive, then add the pinned read-only rollback binary."""
    source = Path(os.environ.get("SUPERLOOP_PACKAGE_ROOT", ROOT))
    bundle = source / package.BUNDLE
    digest = sha256(bundle.read_bytes()).hexdigest()
    assert Path(str(bundle) + ".sha256").read_text() == f"{digest}  {bundle.name}\n"
    if selected is None:
        expected = package.build()
    else:
        assert digest == selected.bundle
        expected = selected.files(ROOT, package.ASSETS)
    with tarfile.open(bundle) as archive:
        for item in archive:
            assert item.isfile() and item.name == str(Path(item.name))
            path = Path(item.name)
            assert (root / path).resolve().is_relative_to(root)
            assert archive.extractfile(item).read() == expected.pop(path)
            archive.extract(item, root, filter="data")
    assert not expected
    original = ROOT / "releases" / f"superloop-{OLD}-macos-arm64.tar.gz"
    assert sha256(original.read_bytes()).hexdigest() == historical.BUNDLES[OLD]
    (root / "releases" / original.name).write_bytes(original.read_bytes())
    with tarfile.open(original) as archive:
        for item in archive:
            assert item.isfile() and (root / item.name).resolve().is_relative_to(root)
            if item.name.startswith(f"releases/{OLD}/"):
                archive.extract(item, root, filter="data")
    doctor = pilot(root, "doctor")
    assert doctor["version"] == NEW and doctor["verified"] and doctor["A"]
    assert not doctor["real_projects"] and not doctor["desktop"]
    assert doctor["manifest"] == sha256((root / package.REL / "manifest.json").read_bytes()).hexdigest()


def setup(writer=None, missing=False, *, project="pure", replay=None):
    assert (project == "multi") == (replay is not None)
    prefix = f"offline-{NEW}-{project}-{writer or 'control'}-"
    root = Path(tempfile.mkdtemp(prefix=prefix, dir=ROOT / "var"))
    print("Local evidence:", root.name, flush=True)
    install(root)
    manifest = root / package.REL / "manifest.json"
    index = read(manifest)
    files = {}
    if replay is not None:
        binary, seed_first = replay
        seed_first(root)
        files[package.BIN] = binary.read_bytes()
    if writer:
        assert writer in ("A", "B")
        # Refuse an old local binary that could bypass the A replacement.
        assert b"extensions/pilot/direct.py" in (root / package.BIN).read_bytes()
        (root / "offline-only").touch()
        if missing:
            (root / "missing-end").touch()
        files[Path("extensions/pilot/direct.py")] = (HERE / "offline_direct.py").read_bytes()
        for name in ("scope_actor.py", "editor.py"):
            key = Path("extensions/pilot") / name
            files[key] = (HERE / "offline_writer.py").read_bytes()
        if str(SCOPED) in index["files"]:
            files[SCOPED] = (HERE / "offline_writer.py").read_bytes()
    if writer == "B":
        service = "service.js" if SCOPED in files else "server.js"
        for path in ("releases/0.3.4/vendor/bridge/mcp-server/dist/src/" + service,
                     "releases/0.3.4/vendor/rack/bin/agent-rack.js",
                     "var/phase3-6/session/worker/Library/Application Support/"
                     "CodeBuddyExtension/Data/Public/auth/Tencent-Cloud.coding-copilot.info"):
            stub = root / path
            stub.parent.mkdir(parents=True, exist_ok=True)
            stub.touch(exist_ok=False)
    for name, content in files.items():
        assert str(name) in index["files"]
        (root / name).write_bytes(content)
        index["files"][str(name)] = sha256(content).hexdigest()
    if files:
        manifest.write_text(json.dumps(index, sort_keys=True))
    pilot(root, "activate", NEW)
    return root


def writer_fault(root, mode, project="pure"):
    area = root / "var/phase3-27"
    runs = root / "var/phase3-24c"
    with (root / "guard.log").open("a") as log:
        guard = subprocess.Popen(command(root, "start"), cwd=root, stdout=subprocess.PIPE,
                                 text=True, stdin=subprocess.DEVNULL, stderr=log)
        w = json.loads(guard.stdout.readline())["window"]
        status = area / "windows" / w / "status.json"
        try:
            wait_for(guard, lambda: status.exists() and read(status)["open"])
            assert (root / "offline-only").is_file() and mode in ("A", "B")
            if mode == "A":
                assert (root / "extensions/pilot/direct.py").read_bytes() == (HERE / "offline_direct.py").read_bytes()
            else:
                for name in ("editor.py", "scope_actor.py"):
                    assert (root / "extensions/pilot" / name).read_bytes() == (HERE / "offline_writer.py").read_bytes()
                if (root / SCOPED).exists():
                    assert (root / SCOPED).read_bytes() == (HERE / "offline_writer.py").read_bytes()
            assert project in package.PROJECTS
            assert (root / "offline-first.json").exists() == (project == "multi")
            # Exactly one synthetic request, in the fixture installation only.
            subprocess.run([root / package.BIN, "pilot", "project", w, "offline", project, mode],
                           cwd=root, check=True, stdout=log, timeout=10)
            until = time.monotonic() + 60
            while not any(p.read_bytes().startswith(b"# partial") for p in runs.glob("C*/repo/units.py")):
                assert guard.poll() is None and time.monotonic() < until, "writer did not start"
                time.sleep(0.05)
            target, = runs.glob("C*/repo/units.py")
            assert target.read_bytes().startswith(b"# partial")
            with target.open("rb") as file:
                try:
                    fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    raise AssertionError("writer has no lock")
                except BlockingIOError:
                    pass
            for op, arg in (("backup", w), ("rollback", w), ("switch", OLD)):
                pilot(root, op, arg, reject=True)
        finally:
            (root / "interrupt").touch()
            if guard.poll() is None and not list(runs.glob("C*/vault/*-started.json")):
                pilot(root, "stop", w)
            guard.wait(timeout=30)
            guard.stdout.close()
    assert guard.returncode == 1
    state = pilot(root, "status", w)
    assert state["installation"] == "quarantined" and not state["open"]
    book = state["book"]
    assert book["frozen"] and not book["active"] and book["launches"] == 1
    step = 2 if project == "multi" else 1
    assert book["jobs"]["J001"]["order"]["text"] == f"project/{project}"
    component, = runs.glob(f"C*-{project}-S{step}-T1")
    assert (component / "repo/units.py").read_bytes().startswith(b"# partial")
    assert (component / "vault/cancel").read_bytes() == b""
    assert (component / "vault/used").read_text() == sha256((component / "vault/permit.json").read_bytes()).hexdigest()
    assert read(component / "evidence.json")["trial_receipts"] == []
    assert not read(component / "evidence.json")["proofs"]
    assert not (component / "vault/written.json").exists()
    return w, book, component, mode


def ledger(path, query):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        return db.execute(query).fetchall()


def reconcile(root, component, pin):
    command_line = [root / package.BIN, "pilot", "reconcile", component.name]
    result = json.loads(subprocess.check_output(command_line, cwd=root, timeout=10))
    assert not result["delivered"] and result["stage"] == "unresolved"
    assert result["raw_actual"] is None and result["supplemental"] is None
    assert {result["call_id"]: result["held"]} == pin["unsettled"]
    return result


def check_attempt(root, queue, component, mode, first):
    row, = ledger(queue, "SELECT mode,result FROM attempts")
    error = json.loads(row[1])
    assert row[0] == mode and error["status"] == "error"
    batch = component.name.split("-", 1)[0]
    expected = dict(batch=batch, step=1)
    if first is not None:
        assert batch == first["batch"] and mode == first["mode"]
        expected.update(step=2, completed={"returns.py": first["first"]})
    assert error["component"] == expected
    assert ledger(queue, "SELECT count(*) FROM proofs") == [(0,)]
    assert ledger(queue, "SELECT count(*) FROM receipts") == [(0,)]
    projects = root / "var/phase3-25"
    assert not any((projects / batch).iterdir())
    assert not any(projects.glob("*/report.json"))
    assert not any(projects.glob("*/project.sqlite3"))


def check_window(root, w, book, component=None, mode=None, *, first=None):
    area = root / "var/phase3-27"
    source = area / "windows" / w
    original = snapshot(source)
    runs = snapshot(root / "var/phase3-24c")
    backup = area / "backups" / w
    restored = area / "restored" / w
    assert not (source / "closed.json").exists()
    assert (source / "quarantine.json").is_file()
    for args in (("activate", NEW), ("control", w, "again", "J001", "1", "resume"),
                 ("restore", w), ("rollback", w), ("switch", OLD)):
        pilot(root, *args, reject=True)
    pin = pilot(root, "backup", w)
    assert pin == read(source / "quarantine.json")["pin"] and pin["receipts"] == 0
    pilot(root, "rollback", w, reject=True)
    pilot(root, "switch", OLD, reject=True)
    assert pilot(root, "restore", w) == pin
    assert pilot(root, "restored", w) == read(source / "status.json")
    assert snapshot(backup) == snapshot(restored)
    for name in ("queue.sqlite3", "status.json"):
        assert (source / name).read_bytes() == (restored / name).read_bytes()
    queue = restored / "queue.sqlite3"
    assert ledger(queue, "SELECT count(*) FROM receipts") == [(0,)]
    assert ledger(queue, "SELECT count(*) FROM requests") == [(1,)]
    assert ledger(queue, "SELECT count(*) FROM attempts") == [(int(component is not None),)]
    manifest = read(restored / "manifest.json")
    assert manifest["window"] == w and manifest["quarantined"] and not manifest["receipts"]
    assert snapshot(source / "requests") == snapshot(restored / "requests")
    assert manifest["requests"] == ["offline" if component else "offline1"]
    if component is not None:
        check_attempt(root, queue, component, mode, first)
        attempt = f"{w}-J001-S1-T1"
        copy = restored / "runs" / attempt / "components" / component.name
        assert manifest["interrupted"][attempt] == dict(run=component.name, writer_closed=True)
        if mode == "B":
            assert pin["unsettled"] == {component.name + "-call-7": 200000}
            before = reconcile(root, component, pin)
        calls = ledger(copy / "vault/supervisor.sqlite3", "SELECT call,actual,exit FROM calls ORDER BY rowid")
        assert len(calls) == len(set(c[0] for c in calls)) == (6 if mode == "A" else 7)
        prior = []
        if first is not None:
            prefix = first["first"]["run"]
            assert component.name == first["batch"] + "-multi-S2-T1"
            complete = copy.parent / prefix
            assert snapshot(complete) == first["hashes"] == snapshot(component.parent / prefix)
            db = complete / "vault/supervisor.sqlite3"
            assert ledger(db, "SELECT job FROM trial_receipt") == [(prefix,)]
            assert ledger(db, "SELECT count(*) FROM proof") == [(1,)]
            rows = ledger(db, "SELECT call,actual,exit FROM calls ORDER BY rowid")
            assert rows == first["calls"] and sum(row[1] for row in rows) == first["first"]["tokens"]
            prior = [c[0] for c in rows]
            assert not manifest["proofs"] and not manifest["receipts"]
        ids = prior + [c[0] for c in calls]
        assert len(ids) == len(set(ids)) and manifest["operations"] == {attempt: ids}
        if mode == "A":
            assert not pin["unsettled"]
            assert calls[-1][1:] == (0, 1)
            assert ledger(copy / "vault/supervisor.sqlite3",
                          "SELECT role, reserved, actual FROM calls ORDER BY rowid")[-3:] == [
                              ("scope", 80000, 3), ("author", 80000, 3), ("write", 0, 0)]
            start = read(component / "vault/direct-started.json")
            end = read(component / "vault/direct-ended.json")
            assert start["pgid"] == end["pgid"] != end["parent_pgid"]
            assert end["exit"] == -9 and end["writer_closed"] and end["lock_released"]
            assert not end["writer_verified"] and end["call_id"] == calls[-1][0]
            assert end["target_ref"] == sha256((component / "repo/units.py").read_bytes()).hexdigest()
            assert end["target_ref"] != end["content_ref"]
            for group in (end["pgid"], end["parent_pgid"]):
                try:
                    os.killpg(group, 0)
                except ProcessLookupError:
                    continue
                raise AssertionError("writer or grant process group still present")
        else:
            assert calls[-1][1:] == (None, 1)
        prefix = "direct" if mode == "A" else "buddy"
        for name in ("repo/units.py", "vault/supervisor.sqlite3", "vault/permit.json",
                     "vault/cancel", "vault/used", f"vault/{prefix}-started.json",
                     f"vault/{prefix}-ended.json", "evidence.json"):
            assert (component / name).read_bytes() == (copy / name).read_bytes()
        assert ledger(copy / "vault/supervisor.sqlite3", "SELECT count(*) FROM trial_receipt") == [(0,)]
        with (component / "repo/units.py").open("rb") as file:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            pilot(root, "rollback", w, reject=True)
    else:
        assert not pin["unsettled"] and not manifest["operations"]
    pilot(root, "switch", OLD, reject=True)
    for _ in range(2):
        assert pilot(root, "backup", w) == pilot(root, "restore", w) == pin
        assert pilot(root, "rollback", w)["phase"] == "quarantined"
    # Damage only the disposable restored copy. Never edit the live queue.
    extra = restored / "unregistered"
    extra.touch(exist_ok=False)
    pilot(root, "switch", OLD, reject=True)
    assert read(area / "control.json")["phase"] == "quarantined"
    extra.unlink()
    if first is not None:
        # Even after preparation, losing the previously accepted component must block handover.
        proof = complete / "evidence.json"
        saved = proof.with_suffix(".missing")
        proof.rename(saved)
        try:
            pilot(root, "switch", OLD, reject=True)
        finally:
            saved.rename(proof)
    if mode == "A":
        # Corrupt only the disposable copy after rollback preparation.
        proof = copy / "vault/direct-ended.json"
        prior = proof.read_bytes()
        try:
            proof.write_bytes(prior + b" ")
            pilot(root, "switch", OLD, reject=True)
        finally:
            proof.write_bytes(prior)
    if component is not None:
        with (component / "repo/units.py").open("rb") as file:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            pilot(root, "switch", OLD, reject=True)
    result = pilot(root, "switch", OLD)
    selected = result["selected"]
    assert result["changed"] and result["windows"][w]["pin"] == pin
    assert selected["version"] == OLD and selected["window"] == w
    assert selected["phase"] == "quarantined" and selected["owner"] == 0
    state = pilot(root, "status", version=OLD)
    assert not state["open"] and state["book"] == book and state["window"] == w
    pilot(root, "activate", OLD, version=OLD, reject=True)
    pilot(root, "control", w, "again", "J001", "1", "resume", version=OLD, reject=True)
    pilot(root, "switch", NEW, reject=True)
    if mode == "B":
        assert reconcile(root, component, pin) == before
    assert original == snapshot(source) and runs == snapshot(root / "var/phase3-24c")
    assert snapshot(backup) == snapshot(restored)
    print("Same window restored, rolled back read-only, still quarantined.", flush=True)
    return manifest


def main():
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        raise SystemExit("Run without -O and set SUPERLOOP_VOLUME to the registered volume.")
    os.umask(0o077)
    root = setup()
    healthy, before = exercise(root, fault=False)
    pin = pilot(root, "backup", healthy)
    assert pilot(root, "restore", healthy) == pin
    assert pilot(root, "rollback", healthy)["phase"] == "rolled_back"
    # A renamed or altered historical archive must block even a clean handover.
    original = root / "releases" / f"superloop-{OLD}-macos-arm64.tar.gz"
    saved = original.with_suffix(".offline")
    original.rename(saved)
    try:
        assert "缺少原发行包" in pilot(root, "switch", OLD, reject=True)
        original.write_bytes(b"invalid")
        assert "旧版压缩包不符" in pilot(root, "switch", OLD, reject=True)
    finally:
        saved.replace(original)
    assert pilot(root, "switch", OLD)["selected"]["version"] == OLD
    assert pilot(root, "status", healthy, version=OLD)["book"] == before
    assert pilot(root, "switch", NEW)["selected"]["phase"] == "ready"
    w, book = exercise(root, fault=True)
    assert w != healthy and pilot(root, "restored", healthy)["book"] == before
    check_window(root, w, book)
    for mode in ("A", "B"):
        root = setup(writer=mode)
        check_window(root, *writer_fault(root, mode))
        root = setup(writer=mode, missing=True)
        w, book, component, _ = writer_fault(root, mode)
        area = root / "var/phase3-27"
        assert not (area / "windows" / w / "quarantine.json").exists()
        assert not list(component.glob("vault/*-ended.json"))
        before = snapshot(area)
        for args in (("backup", w), ("restore", w), ("rollback", w), ("switch", OLD)):
            pilot(root, *args, reject=True)
        assert snapshot(area) == before and pilot(root, "status", w)["book"] == book
        print(mode, "missing writer exit proof kept isolated. No model calls.", flush=True)


if __name__ == "__main__":
    main()
