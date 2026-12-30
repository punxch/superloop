"""#9/#12. Kill only our idle, identified child after file rejection. Never submit work."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_rejections import (AREA, NEW, OLD, ROOT, card, check_lock, check_time, foreground,
                                install, interrupt, inventory, negatives, owner, pilot, read, readonly,
                                samples, stop_time, substitute, wait_for)
from offline_baseline import CURRENT
from offline_recovery import check_release, selected
from offline_card_archive import compile_pilot, stage_binary

COMPLETE = ("single", "stop", "second-stop", "exhausted")
CASES = COMPLETE + ("pending", "changed", "missing", "archive", "mixed", "missing-card",
                    "earlier-card", "changed-card")
INTERRUPTED = ("card-stop", "card-restart")


def verify_refusal(root, folder, ctl):
    area = root / AREA
    w = folder.name
    before = inventory(area)
    assert not (folder / "quarantine.json").exists()
    refusals = []
    for args in (("backup", w), ("restore", w), ("restored", w), ("rollback", w), ("switch", OLD)):
        refusals.append(pilot(root, *args, reject=True))
        assert inventory(area) == before and read(area / "control.json") == ctl
    assert not pilot(root, "status", w)["open"]
    return refusals


def verify_recovery(root, folder, status, exits, stopped, before, guard, rejects):
    w, area = folder.name, root / AREA
    original = inventory(folder)
    proof = read(folder / "quarantine.json")
    pin = proof["pin"]
    assert proof["exit"] == exits[-1] and proof["window"] == pin["window"] == w
    assert proof["queue"] == original["queue.sqlite3"] and proof["status"] == original["status.json"]
    assert pin["guard_exit"] == dict(exits=exits, stopped=stopped, guard=guard, prior_queue=before,
                                      rejections=rejects)
    assert not pin["receipts"] and not pin["reservations"] and not pin["unsettled"]
    assert not status["open"]
    backup, restored = area / "backups" / w, area / "restored" / w
    for _ in range(2):
        assert pilot(root, "backup", w) == pin == pilot(root, "restore", w)
        assert pilot(root, "restored", w) == status and inventory(backup) == inventory(restored)
        assert inventory(restored / "rejected") == inventory(folder / "inbox")
        for name in ("status.json", "queue.sqlite3"):
            assert (folder / name).read_bytes() == (restored / name).read_bytes()
        assert pilot(root, "rollback", w)["phase"] == "quarantined"
    negatives(root, folder, backup, restored)
    for name in ("owner-0", "exit-0.json", "quarantine.json", "cards/0002.md",
                 f"cards/{status['book']['seq']:04}.md"):
        with substitute(root, folder / name, b"{}"):
            pilot(root, "switch", OLD, reject=True)
    report = pilot(root, "switch", OLD)
    selected = report["selected"]
    assert report["changed"] and report["windows"][w]["pin"] == pin
    assert selected == read(area / "control.json") and selected["version"] == OLD
    assert not selected["owner"] and selected["phase"] == "quarantined" and selected["window"] == w
    view = pilot(root, "status", w, version=OLD)
    assert not view["open"] and view["book"] == status["book"] and view["installation"] == "quarantined"
    pilot(root, "start", version=OLD, reject=True)
    pilot(root, "activate", OLD, version=OLD, reject=True)
    pilot(root, "switch", NEW, reject=True)
    assert inventory(folder) == original and read(area / "control.json") == selected


def drill(case, deadline, expect_recovery, *, binary=None):
    check_time(deadline)
    interrupted = case in INTERRUPTED
    stopped = case not in ("exhausted", "card-restart")
    mixed = case == "mixed"
    root = Path(tempfile.mkdtemp(prefix="offline-rejected-fault-", dir=ROOT / "var"))
    print("Local evidence:", root.name, flush=True)
    install(root)
    if binary is not None:
        stage_binary(root, binary)
    area = root / AREA
    assert pilot(root, "activate", NEW)["phase"] == "ready"
    exits = []
    with foreground(root, root / "guard.log", fault=True) as (guard, folder):
        w = folder.name
        status = folder / "status.json"
        inbox = folder / "inbox"
        inputs = samples(w)
        if case == "single":
            inputs = {"format": inputs["format"]}
        pid = owner(root, guard, folder, 0)
        if mixed:
            pilot(root, "control", w, "offline1", "J001", "1", "pause")
            wait_for(guard, lambda: read(status)["book"]["seq"] == 2)
        # Split the files across workers in one case. Owner order must not
        # assume that all restart events precede all rejection events.
        batches = {"second-stop": (2, 2), "exhausted": (4, 0, 0)}.get(case, (len(inputs),))
        seen = []
        expected_kinds = ["open"] + ["request"] * mixed
        for attempt, count in enumerate(batches):
            check_time(deadline)
            if attempt:
                pid = owner(root, guard, folder, attempt, rejected=len(seen))
                expected_kinds.append("restart")
            for key in list(inputs)[len(seen):len(seen) + count]:
                with (inbox / (key + ".txt")).open("xb") as f:
                    f.write(inputs[key].encode())
                expected_kinds.append("reject")
                seen.append(key)
            seq = len(expected_kinds)
            archive = folder / "cards" / f"{seq:04}.md"
            # status.json is published before the archive. A signal in between
            # is a separate missing-evidence case, not a completed publication.
            if interrupted:
                marker = root / "offline-card-ready"
                wait_for(guard, lambda: marker.exists() and marker.read_text() == f"{pid}\n")
                assert seq == 5 and not archive.exists()
                temporary, = (p for p in archive.parent.iterdir() if p.name.startswith("."))
                assert temporary.is_file() and temporary.stat().st_nlink == 1
            else:
                wait_for(guard, lambda: read(status)["book"]["seq"] == seq and archive.is_file())
            view = read(status)
            assert view["book"]["seq"] == seq
            assert (temporary if interrupted else archive).read_bytes() == view["card"].encode()
            card(pilot(root, "status", w), seen)
            before = sha256((folder / "queue.sqlite3").read_bytes()).hexdigest()
            interrupt(root, guard, folder, pid, attempt, control=mixed)
            exits.append(dict(attempt=attempt, pid=pid, exit=None, signal=signal.SIGTERM))
        if stopped:
            # Only the new isolated copy may be challenged, after the child exited.
            if case == "missing-card":
                archive.rename(root / "original-card.md")
            if case in ("earlier-card", "changed-card"):
                prior = archive.parent / "0002.md"
                prior.rename(root / "original-card.md")
                if case == "changed-card":
                    with prior.open("xb") as f:
                        f.write(b"wrong card")
            if case == "pending":
                with (inbox / "pending.txt").open("xb") as f:
                    f.write(b"}")
            if case in ("changed", "missing"):
                (inbox / "format.txt").rename(root / "original.txt")
                if case == "changed":
                    with (inbox / "format.txt").open("xb") as f:
                        f.write(b"}")
            if case == "archive":
                with (folder / "requests/format.txt").open("xb") as f:
                    f.write(inputs["format"].encode())
            assert not pilot(root, "stop", w)["open"]
        guard.wait(timeout=15)
    if interrupted:
        assert not archive.exists() and temporary.read_bytes() == view["card"].encode()
        assert read(status) == view
        if case == "card-restart":
            # The new owner must refuse before committing a restart or taking work.
            replacement = read(folder / "owner-1")
            assert replacement > 1 and replacement != pid
            exits.append(dict(attempt=1, pid=replacement, exit=1, signal=None))
    ctl = read(area / "control.json")
    assert guard.returncode == 1 and ctl["owner"] == 0 and ctl["phase"] == "quarantined"
    assert ctl["window"] == w and ctl["version"] == NEW and not (folder / "closed.json").exists()
    assert [read(f) for f in sorted(folder.glob("exit-*.json"))] == exits
    assert [read(f) for f in sorted(folder.glob("owner-*"))] == [e["pid"] for e in exits]
    for lock in (root / "var/phase3-24c/slot", folder / "supervisor.lock"):
        check_lock(lock, False)
    assert not any((area / "deliveries").iterdir()) and not pilot(root, "status", w)["open"]
    pilot(root, "start", reject=True)
    pilot(root, "activate", NEW, reject=True)
    closed = (folder / "quarantine.json").is_file()
    with readonly(folder / "queue.sqlite3") as db:
        for table in ("requests", "deliveries", "jobs", "attempts", "proofs", "receipts"):
            expected = int(mixed and table in ("requests", "deliveries"))
            assert db.execute("SELECT count(*) FROM " + table).fetchone() == (expected,)
        events = list(db.execute("SELECT kind,detail FROM events ORDER BY seq"))
        assert [k for k, _ in events] == expected_kinds + ["close"] * closed
        assert "private_sample" not in str(events)
        rejects = [json.loads(v) for k, v in events if k == "reject"]
        assert sorted(rejects, key=lambda r: r["file"]) == [
            dict(file=k + ".txt", reason=k, sha256=sha256(inputs[k].encode()).hexdigest()) for k in sorted(inputs)]
        if closed:
            detail = json.loads(events[-1][1])
            assert not detail["clean"] and detail["guard_exit"] == read(folder / "quarantine.json")["pin"]["guard_exit"]
    errors = []
    if closed:
        assert case in COMPLETE
        verify_recovery(root, folder, read(status), exits, stopped, before, guard.pid, rejects)
    else:
        assert sha256((folder / "queue.sqlite3").read_bytes()).hexdigest() == before
        errors = verify_refusal(root, folder, ctl)
    result = dict(case=case, window=w, exits=exits, rejected=len(inputs), recovered=closed,
                  archive_interrupted=interrupted, source_binary=sha256(binary).hexdigest() if binary else None,
                  refusals=errors, selected=read(area / "control.json"))
    with (root / "verification.json").open("x") as f:
        json.dump(result, f, sort_keys=True)
    print(case, len(exits), "exits, isolated;", "restored and switched" if closed else "recovery blocked", flush=True)
    assert closed == (expect_recovery and case in COMPLETE), (case, "unexpected recovery outcome")


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--deadline", required=True, type=int)
    parser.add_argument("--case", choices=CASES + INTERRUPTED, action="append")
    parser.add_argument("--source", action="store_true", help="test current Rust source in isolated installs")
    parser.add_argument("--expect-recovery", action="store_true", help="check a separate source build")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME") or os.geteuid() == 0:
        parser.error("require assertions and registered volume under a non-root user")
    os.umask(0o077)
    end = stop_time(args.deadline)
    if not args.source and any(name in INTERRUPTED for name in args.case or ()):
        parser.error("interruption cases require --source")
    if args.source and (selected != CURRENT or args.expect_recovery):
        parser.error("use --source alone with SUPERLOOP_OFFLINE_BASELINE=" + CURRENT.version)
    if args.source or not args.expect_recovery:
        check_release()
    binaries = {}
    for name in args.case or (CASES + INTERRUPTED if args.source else CASES):
        pause = name in INTERRUPTED
        if args.source and pause not in binaries:
            check_time(end)
            binaries[pause] = compile_pilot(pause=pause)
        drill(name, end, args.source or args.expect_recovery, binary=binaries.get(pause))
