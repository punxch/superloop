"""Exercise the released pilot in a fresh, retained installation. No development jobs."""

from argparse import ArgumentParser
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
OLD = "0.3.27"
NEW = "0.3.27+4.1"
BUNDLES = {
    OLD: "6841855b6ef08f0a22489ada0bdc7e3de2daa3d45375823dbfd548849bcba7b6",
    NEW: "4f2a483dc55300a27c381b8a0f80d931f3a72c04bc48791182b78aa136e82abe",
}


def read(path):
    return json.loads(path.read_bytes())


def install(root):
    for version, digest in BUNDLES.items():
        bundle = ROOT / "releases" / f"superloop-{version}-macos-arm64.tar.gz"
        assert sha256(bundle.read_bytes()).hexdigest() == digest
        with tarfile.open(bundle) as archive:
            for item in archive:
                target = root / item.name
                assert item.isfile() and target.resolve().is_relative_to(root)
                if target.exists():
                    assert target.read_bytes() == archive.extractfile(item).read()
                else:
                    archive.extract(item, root, filter="data")
        (root / "releases" / version / "superloop").chmod(0o755)


def command(root, *args, version=NEW):
    # Only control-plane operations. Never submit a development request.
    assert args[0] in {"doctor", "activate", "start", "control", "status", "stop", "backup",
                       "restore", "restored", "rollback", "switch"}
    return [root / "releases" / version / "superloop", "pilot", *args]


def pilot(root, *args, version=NEW, reject=False):
    p = subprocess.run(command(root, *args, version=version), cwd=root, capture_output=True,
                       text=True, stdin=subprocess.DEVNULL, timeout=30)
    if reject:
        assert p.returncode == 1 and p.stderr.startswith("Error: "), (args, p.stderr)
        return p.stderr.splitlines()[0]
    assert p.returncode == 0, (args, p.stderr)
    return json.loads(p.stdout)


def wait_for(process, predicate):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        assert process.poll() is None, "pilot stopped before the control request was recorded"
        if predicate():
            return
        time.sleep(0.05)
    raise TimeoutError("pilot control request")


def exercise(root, fault, *, version=NEW):
    area = root / "var/phase3-27"
    with (root / "guard.log").open("a") as log:
        guard = subprocess.Popen(command(root, "start", version=version), cwd=root, stdout=subprocess.PIPE,
                                 text=True, stdin=subprocess.DEVNULL, stderr=log)
        opening = json.loads(guard.stdout.readline())
        w = opening["window"]
        folder = area / "windows" / w
        status = folder / "status.json"
        try:
            assert opening["guard"] == guard.pid and opening["version"] == version
            wait_for(guard, lambda: status.exists() and read(status)["open"])
            # The job does not exist. The queue records a reply without creating work.
            pilot(root, "control", w, "offline1", "J001", "1", "pause", version=version)
            wait_for(guard, lambda: read(status)["book"]["seq"] == 2)
            assert not read(status)["book"]["jobs"]
            if fault:
                inbox = folder / "inbox"
                saved = folder / "inbox.offline"
                inode = inbox.stat().st_ino
                inbox.rename(saved)
                try:
                    assert guard.wait(timeout=20) == 1
                finally:
                    saved.rename(inbox)
                assert inbox.stat().st_ino == inode
            else:
                pilot(root, "stop", w, version=version)
                assert guard.wait(timeout=20) == 0
        finally:
            if guard.poll() is None:
                pilot(root, "stop", w, version=version)
                guard.wait(timeout=20)
            guard.stdout.close()
    state = pilot(root, "status", w, version=version)
    assert not state["open"] and state["installation"] == ("quarantined" if fault else "stopped")
    assert not state["book"]["active"] and not state["book"]["jobs"]
    assert read(area / "control.json")["owner"] == 0
    assert read(folder / "exit-0.json") == dict(attempt=0, pid=state["pid"], exit=int(fault), signal=None)
    assert (folder / "closed.json").exists() is not fault
    uri = (folder / "queue.sqlite3").as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        events = db.execute("SELECT kind,detail FROM events ORDER BY seq").fetchall()
        assert [kind for kind, _ in events] == ["open", "request", "close"]
        assert json.loads(events[-1][1]) == {"clean": not fault, "held": []}
        assert db.execute("SELECT id FROM requests").fetchall() == [("offline1",)]
        for table in ("jobs", "attempts", "receipts"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
    return w, state["book"]


def snapshot(folder):
    return {p.relative_to(folder): sha256(p.read_bytes()).hexdigest()
            for p in folder.rglob("*") if p.is_file()}


def stage_backup(area, pin_path, manifest):
    """Copy a sealed historical window, never its live queue or installation control."""
    pin = read(pin_path)
    w = pin["window"]
    assert pin_path.name == f"{w}.json" and w.isalnum() and pin_path.parent.name == "pins"
    source = pin_path.parent.parent
    assert read(source / "windows" / w / "binding.json")["manifest"] == manifest
    assert not (area / "windows" / w).exists() and not pin["unsettled"]
    archive = source / "backups" / w
    assert not archive.is_symlink() and not any(p.is_symlink() for p in archive.rglob("*"))
    assert sha256((archive / "manifest.json").read_bytes()).hexdigest() == pin["sha256"]
    shutil.copytree(archive, area / "backups" / w)
    shutil.copyfile(pin_path, area / "pins" / pin_path.name)
    return pin, archive


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--prior-pin", type=Path, action="append", default=[],
                        help="optional existing +4.1 backup pin to replay after isolation")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        raise SystemExit("Run without -O and set SUPERLOOP_VOLUME to the registered volume.")
    os.umask(0o077)
    (ROOT / "var").mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="offline-quarantine-", dir=ROOT / "var"))
    print("Local evidence:", root.name, flush=True)
    install(root)
    area = root / "var/phase3-27"
    doctor = pilot(root, "doctor")
    assert doctor["verified"] and doctor["selected"] is None and not doctor["B"]
    assert not doctor["real_projects"] and not doctor["desktop"]
    pilot(root, "activate", NEW)
    healthy, prior = exercise(root, fault=False)
    pin = pilot(root, "backup", healthy)
    assert not pin["unsettled"] and pin["receipts"] == 0
    assert pilot(root, "restore", healthy) == pin
    assert pilot(root, "restored", healthy)["book"] == prior
    assert pilot(root, "rollback", healthy)["phase"] == "rolled_back"
    assert pilot(root, "switch", OLD)["selected"]["version"] == OLD
    assert pilot(root, "status", healthy, version=OLD)["book"] == prior
    assert pilot(root, "switch", NEW)["selected"]["phase"] == "ready"

    staged = [stage_backup(area, pin, doctor["manifest"]) for pin in args.prior_pin]
    isolated, _ = exercise(root, fault=True)
    assert healthy != isolated
    before = snapshot(area)
    denied = {}
    for args in [("backup", isolated), ("restore", isolated), ("restored", isolated),
                 ("rollback", isolated), ("switch", OLD), ("activate", NEW),
                 ("control", isolated, "offline2", "J001", "1", "pause")]:
        denied[args[0]] = pilot(root, *args, reject=True)
        assert snapshot(area) == before, args
    assert pilot(root, "restored", healthy)["book"] == prior
    assert pilot(root, "status", isolated)["installation"] == "quarantined"
    assert snapshot(area) == before
    historical = []
    for anchor, source in staged:
        w = anchor["window"]
        assert pilot(root, "restore", w) == pilot(root, "restore", w) == anchor
        assert snapshot(area / "restored" / w) == snapshot(source)
        card = pilot(root, "restored", w)
        assert card == read(source / "status.json") and not card["open"]
        jobs = card["book"]["jobs"].values()
        assert sum(bool(j["receipt"]) for j in jobs) == anchor["receipts"]
        historical.append(dict(receipts=anchor["receipts"], tokens=sum(j["tokens"] for j in jobs)))
    assert not (area / "restored" / isolated).exists()
    assert pilot(root, "status", isolated)["installation"] == "quarantined"
    assert not any((root / "var/phase3-24c").glob("*/vault/supervisor.sqlite3"))
    result = dict(version=NEW, healthy=healthy, isolated=isolated, rejected=denied,
                  historical=historical, previous_backup_readable=True, development_calls=0)
    (root / "result.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))
    print("Clean window restored and rolled back. Isolated window remains blocked.", flush=True)


if __name__ == "__main__":
    main()
