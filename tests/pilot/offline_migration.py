"""Offline +4.2 format migration and rollback drill for sealed, completed historical windows."""
from argparse import ArgumentParser
from collections import Counter
from contextlib import closing
from pathlib import Path
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from history_v2 import Refused, digest, history, inventory, migrate, raw, read, readonly, require
from offline_recovery import NEW, OLD, ROOT, install, package, pilot

AREA = Path("var/phase3-27")
VERSIONS = (OLD, OLD + "+1", OLD + "+2", OLD + "+3")


def check_time(deadline):
    if time.monotonic() + 240 >= deadline:
        raise TimeoutError("Reserve four minutes for rollback and reporting.")


def copy_files(src, dest):
    before = inventory(src)
    shutil.copytree(src, dest, symlinks=True)
    require(inventory(dest) == before, "copy changed")


def save(path, data):
    with path.open("xb") as f:
        f.write(data)


def capture(work):
    """Pin the last handover separately. Never activate, export or start in the source."""
    base = ROOT / AREA
    control = raw(base / "control.json")
    config = json.loads(control)
    require(config["version"] == NEW and config["owner"] == 0 and config["phase"] == "ready"
            and config["window"] is None and config["manifest"] == digest(raw(ROOT / package.REL / "manifest.json")),
            "source is not the idle baseline")
    versions = {digest(raw(ROOT / "releases" / version / "manifest.json")): version for version in VERSIONS}
    handover = raw(base / "versions" / (OLD + ".json"))
    anchors = json.loads(handover)["windows"]
    require(set(anchors) == {p.name for p in (base / "windows").iterdir()}, "handover incomplete")
    source = work / "source"
    source.mkdir()
    for w, anchor in sorted(anchors.items()):
        require(w.isalnum() and len(w) == 11 and anchor["manifest"] in versions, "unknown release")
        anchor["version"] = versions[anchor["manifest"]]
        live = base / "windows" / w
        require(not (live / "quarantine.json").exists() and not any(live.glob("queue.sqlite3-*")),
                "unsafe source")
        folder = source / w
        folder.mkdir()
        save(folder / "pin.json", raw(base / "pins" / (w + ".json")))
        require(read(folder / "pin.json") == anchor["pin"], "source pin")
        for file in ("binding.json", "closed.json", "queue.sqlite3", "status.json"):
            save(folder / file, raw(live / file))
        for name in ("requests", "inbox"):
            copy_files(live / name, folder / name)
        copy_files(base / "backups" / w, folder / "backup")
        runs = set(anchor["operations"])
        for run in runs:
            require(run.startswith(w + "-") and Path(run).name == run, "unsafe delivery")
            copy_files(base / "deliveries" / run, folder / "deliveries" / run)
        anchor["files"] = inventory(folder)
    require(raw(base / "control.json") == control and raw(base / "versions" / (OLD + ".json")) == handover,
            "source changed")
    save(work / "anchors.json", json.dumps(anchors, sort_keys=True).encode())
    return source, anchors


def restore(root, source, anchors):
    """Use only the release's restore API. Original paths and control records are not transplanted."""
    root.mkdir()
    install(root)
    require(raw(root / package.BIN) == raw(ROOT / package.BIN), "release binary")
    pilot(root, "activate", NEW)
    area = root / AREA
    for w, anchor in sorted(anchors.items()):
        backup = source / w / "backup"
        require(digest(raw(backup / "manifest.json")) == anchor["pin"]["sha256"], "source pin")
        copy_files(backup, area / "backups" / w)
        save(area / "pins" / (w + ".json"), raw(source / w / "pin.json"))
        require(not (area / "restored" / w).exists(), "restore destination occupied")
        require(pilot(root, "restore", w) == anchor["pin"], "native restore")
        require(pilot(root, "restored", w) == read(backup / "status.json"), "native query")
        require(inventory(area / "restored" / w) == inventory(backup), "restored tree")
    require(not any((area / "windows").iterdir()) and not any((area / "deliveries").iterdir()),
            "unexpected dispatch")
    print("Verified original format in", root.name, len(anchors), "windows", flush=True)


def journals(work, anchors):
    """A second, independent source for all call rows, not used to construct the target."""
    folder = work / "journals"
    folder.mkdir()
    components = {call.rsplit("-call-", 1)[0] for a in anchors.values()
                  for calls in a["operations"].values() for call in calls}
    for name in sorted(components):
        require(name.isascii() and name.replace("-", "").isalnum(), "invalid component")
        db = ROOT / "var/phase3-24c" / name / "vault/supervisor.sqlite3"
        require(not any(db.parent.glob(db.name + "-*")), "open journal")
        save(folder / (name + ".sqlite3"), raw(db))
    return inventory(folder)


def compare_calls(db, work):
    rows = db.execute("SELECT component,candidate,tokens FROM components").fetchall()
    require({p.name for p in (work / "journals").iterdir()} ==
            {name + ".sqlite3" for name, _, _ in rows}, "component set")
    for name, candidate, tokens in rows:
        with readonly(work / "journals" / (name + ".sqlite3")) as journal:
            original = journal.execute(
                "SELECT call,operation,role,reserved,actual,start,end,exit FROM calls ORDER BY rowid").fetchall()
            require(journal.execute("SELECT job FROM trial_receipt").fetchall() == [(name,)]
                    and journal.execute("SELECT candidate FROM proof").fetchall() == [(candidate,)],
                    "independent component proof")
        migrated = db.execute("""SELECT call,operation,role,reserved,actual,start,end,exit
                                 FROM operations WHERE component=? ORDER BY rowid""", (name,)).fetchall()
        require(migrated == original and sum(row[4] for row in original) == tokens, "independent call ledger")


def compare_history(root, source, anchors, target, sha):
    """Read both formats independently. Exercise natural keys and all artifact bytes."""
    with history(target, sha) as db:
        require(db.execute("SELECT count(*) FROM history").fetchone() == (len(anchors),), "extra window")
        totals = Counter()
        for win, anchor in sorted(anchors.items()):
            base = root / AREA / "restored" / win
            meta = read(base / "manifest.json")
            original = source / win
            with readonly(base / "queue.sqlite3") as src:
                def same(sql, query):
                    rows = src.execute(sql).fetchall()
                    require(rows == db.execute(query, (win,)).fetchall(), "history mismatch")

                same("SELECT code,pid,opened FROM window", "SELECT win,pid,opened FROM history WHERE win=?")
                same("SELECT seq,ts,kind,detail,snapshot FROM events ORDER BY seq",
                     "SELECT seq,ts,kind,detail,snapshot FROM timeline WHERE win=? ORDER BY seq")
                same("SELECT id,payload,reply FROM requests ORDER BY id",
                     "SELECT request,payload,reply FROM submissions WHERE win=? ORDER BY request")
                same("SELECT file,seq,request,session,result FROM deliveries ORDER BY seq",
                     "SELECT file,seq,request,session,result FROM arrivals WHERE win=? ORDER BY seq")
                same("SELECT id,version,phase,state FROM jobs ORDER BY id",
                     "SELECT job,version,phase,state FROM completed WHERE win=? ORDER BY job")
                same("SELECT run,job,step,mode,spec,started,finished,result FROM attempts ORDER BY run",
                     "SELECT run,job,step,mode,spec,started,finished,result FROM accepted WHERE win=? ORDER BY run")
                same("SELECT job,step,run,proof FROM proofs ORDER BY run",
                     "SELECT job,step,run,proof FROM accepted WHERE win=? ORDER BY run")
                same("SELECT job,receipt FROM receipts ORDER BY job",
                     "SELECT job,receipt FROM completed WHERE win=? ORDER BY job")
            version, pin, manifest, card = db.execute(
                "SELECT version,pin,manifest,card FROM history WHERE win=?", (win,)).fetchone()
            require(version == anchor["version"] and json.loads(pin) == anchor["pin"]
                    and manifest == raw(base / "manifest.json") and card == raw(base / "status.json"), "card")
            for file, body in db.execute("SELECT file,original FROM arrivals WHERE win=?", (win,)):
                require(body == raw(original / "requests" / file) == raw(original / "inbox" / file), "arrival")
            for run, job, report in db.execute("SELECT run,job,report FROM accepted WHERE win=?", (win,)):
                folder = original / "deliveries" / run
                require(report == raw(folder / "report.json"), "delivery report")
                stored = {name: data for name, data in
                          db.execute("SELECT name,content FROM assets WHERE run=?", (run,))}
                require(stored["diff.patch"] == raw(folder / "diff.patch") and
                        {k: digest(v) for k, v in stored.items()} == inventory(base / "runs" / run), "delivery")
                totals["assets"] += len(stored)
                lookup = db.execute("""
                    SELECT s.reply,c.receipt,c.tokens,sum(o.actual)
                      FROM submissions s JOIN completed c USING(win,request)
                      JOIN accepted a USING(win,job) JOIN components m USING(run)
                      JOIN operations o USING(component)
                     WHERE s.win=? AND c.job=? GROUP BY s.request,c.receipt,c.tokens""", (win, job)).fetchall()
                require(len(lookup) == 1, "missing history relation")
                reply, receipt, amount, actual = lookup[0]
                require(json.loads(reply)["jobs"] == [job] and receipt == meta["receipts"][job]
                        and amount == actual == json.loads(report)["tokens"], "usage or receipt")
                ids = [row[0] for row in db.execute("""SELECT o.call FROM operations o JOIN components USING(component)
                                                       WHERE run=? ORDER BY o.rowid""", (run,))]
                require(ids == meta["operations"][run], "operation order")
                totals["tokens"] += actual
        compare_calls(db, source.parent)
        require(totals["assets"] == db.execute("SELECT count(*) FROM assets").fetchone()[0], "extra assets")
        for table in ("history", "timeline", "submissions", "arrivals", "completed", "accepted",
                      "components", "operations"):
            totals[table] = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        require(totals["tokens"] == db.execute("SELECT sum(actual) FROM operations").fetchone()[0], "total usage")
        print("Cross-check", root.name, dict(totals), flush=True)
        return totals


def expect_refusal(reason, action):
    try:
        action()
    except Refused as error:
        if str(error) == reason:
            print("Stopped safely:", reason, flush=True)
            return
        raise
    raise AssertionError("Expected refusal: " + reason)


def bad_sources(work, source, anchors):
    """Fault the second window, after a complete first window has entered the staging DB."""
    first, second = sorted(anchors)[:2]
    pair = {w: anchors[w] for w in (first, second)}
    run = next(iter(pair[second]["operations"]))
    for case, reason in (
        ("unknown", "source format"), ("damaged", "source digest"), ("unread", "pending inbox"),
        ("unsettled", "unsettled usage"), ("active", "in flight"), ("wrong-pin", "source pin"),
        ("drift", "live drift"), ("delivery", "unregistered change"),
    ):
        test = work / case
        test.mkdir()
        for w in pair:
            copy_files(source / w, test / w)
        bad = test / second

        def change(name, **fields):
            path = bad / name
            data = read(path)
            data.update(fields)
            path.write_bytes(json.dumps(data).encode())

        if case == "unknown":
            change("backup/manifest.json", schema=99)
        elif case == "damaged":
            patch = bad / "backup/runs" / run / "diff.patch"
            patch.write_bytes(raw(patch)[:-1])
        elif case == "unread":
            save(bad / "inbox/pending.txt", raw(next((bad / "requests").iterdir())))
        elif case == "unsettled":
            call = pair[second]["operations"][run][0]
            change("pin.json", unsettled={call: 1})
        elif case == "active":
            book = read(bad / "status.json")["book"]
            book["active"] = {"run": run}
            change("status.json", open=True, book=book)
        elif case == "wrong-pin":
            change("pin.json", sha256="0" * 64)
        elif case == "drift":
            change("status.json", card="changed")
        elif case == "delivery":
            change(Path("deliveries") / run / "report.json", tokens=0)
        before = inventory(test)
        dest = work / (case + "-out")
        dest.mkdir()
        expect_refusal(reason, lambda: migrate(test, pair, dest))
        require(not any(dest.iterdir()) and inventory(test) == before, "partial publication")


def bad_targets(work, source, anchors, target, sha):
    expect_refusal("destination occupied", lambda: migrate(source, anchors, target.parent))
    require(digest(raw(target)) == sha, "overwritten target")
    for field in ("call", "receipt"):
        temp = work / (field + ".sqlite3")
        save(temp, raw(target))
        statement = ("""INSERT INTO operations SELECT call,'distinct-test-operation',component,role,
                        reserved,actual,start,end,exit FROM operations LIMIT 1""" if field == "call" else
                     "UPDATE completed SET receipt=(SELECT min(receipt) FROM completed)")
        with closing(sqlite3.connect(temp)) as db:
            try:
                # Let the transaction see the failure. Catching it inside the
                # transaction can commit a changed header even with no row edits.
                with db:
                    db.execute(statement)
            except sqlite3.IntegrityError as exc:
                require("UNIQUE constraint failed" in str(exc) and str(exc).endswith("." + field),
                        "wrong constraint")
            else:
                raise AssertionError("Duplicate accepted")
        require(digest(raw(temp)) == sha, "duplicate changed history")
        print("Duplicate refused:", field, flush=True)
    unknown = work / "unknown-target.sqlite3"
    save(unknown, raw(target))
    with closing(sqlite3.connect(unknown)) as db, db:
        db.execute("PRAGMA user_version=99")
    expect_refusal("target format", lambda: read_history(unknown, digest(raw(unknown))))
    broken = work / "damaged-target.sqlite3"
    save(broken, raw(target)[:-1])
    expect_refusal("target digest", lambda: read_history(broken, sha))


def read_history(target, sha):
    with history(target, sha) as db:
        return db.execute("SELECT win,job,receipt,tokens FROM completed ORDER BY win,job").fetchall()


def rollback(root, source, anchors, expected):
    # A format rollback reads the original backups. Do not rebuild a v1 queue from v2.
    restore(root, source, anchors)
    recovered = []
    for win in sorted(anchors):
        backup = root / AREA / "restored" / win
        with readonly(backup / "queue.sqlite3") as db:
            for job, receipt, state in db.execute(
                    "SELECT id,receipt,state FROM jobs JOIN receipts ON job=id ORDER BY id"):
                recovered.append((win, job, receipt, json.loads(state)["tokens"]))
    require(recovered == expected, "original history changed")
    print("Returned to original format:", len(recovered), "receipts", flush=True)


def legacy(root, anchors):
    # No live windows are installed. Only the original release's two native unit backups
    # are in scope for the additional read-only version compatibility check.
    selected = pilot(root, "switch", OLD)
    require(selected["changed"] and selected["selected"]["phase"] == "rolled_back"
            and selected["selected"]["version"] == OLD and not selected["windows"], "read-only selection")
    eligible = [w for w in anchors if anchors[w]["version"] == OLD]
    require(eligible, "no original-format sample")
    for w in eligible:
        prior = read(root / AREA / "restored" / w / "status.json")
        require(pilot(root, "restored", w, version=OLD) == prior, "legacy query")
    print("Native legacy queries:", len(eligible), flush=True)


def drill(work, deadline):
    before = inventory(ROOT / AREA)
    source, anchors = capture(work)
    calls = journals(work, anchors)
    save(work / "journals.json", json.dumps(calls, sort_keys=True).encode())
    check_time(deadline)
    restore(work / "baseline", source, anchors)
    expected = sorted((w, job, item["receipt"], item["tokens"]) for w in anchors
                      for job, item in read(source / w / "status.json")["book"]["jobs"].items())
    dest = work / "target"
    dest.mkdir()
    recovery = work / "rollback"
    try:
        check_time(deadline)
        path, sha = migrate(source, anchors, dest)
        save(work / "target.sha256", sha.encode())
        require(read_history(path, sha) == expected, "historical query")
        totals = compare_history(work / "baseline", source, anchors, path, sha)
        check_time(deadline)
        cases = work / "negative"
        cases.mkdir()
        bad_sources(cases, source, anchors)
        bad_targets(cases, source, anchors, path, sha)
    finally:
        # Even a failed conversion must leave a usable, independently restored source.
        require(all(inventory(source / w) == a["files"] for w, a in anchors.items()), "source drift")
        rollback(recovery, source, anchors, expected)
    require(compare_history(recovery, source, anchors, path, sha) == totals, "rollback mismatch")
    legacy(recovery, anchors)
    require(inventory(ROOT / AREA) == before and inventory(work / "journals") == calls, "original drift")
    require(not any((recovery / AREA / "windows").iterdir()), "unexpected window")
    require(time.monotonic() < deadline, "deadline exceeded")
    print("History verified. No development calls, dispatches or new receipts.", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True, help="Unix time fixed at first preparation")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        raise SystemExit("Use the registered volume and enable assertions.")
    os.umask(0o077)
    deadline = time.monotonic() + min(1800, args.deadline - time.time())
    check_time(deadline)
    work = Path(tempfile.mkdtemp(prefix="offline-migration-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    drill(work, deadline)


if __name__ == "__main__":
    main()
