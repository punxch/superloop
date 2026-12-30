"""Issue #11. Read frozen evidence through an isolated release. No live queue or notifier."""
from argparse import ArgumentParser
from contextlib import closing
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_baseline import LEGACY
from history_v2 import digest, raw, read, readonly
from notice_simulation import Event, Limits, Simulation
from offline_isolation import installation
from offline_migration import AREA, check_time, copy_files, save
from offline_orders import source_pair, stop_time
from offline_recovery import ROOT, check_release, package, pilot
from order_card import lookup


def sources(work):
    """One closed success window plus the release drill's empty and interrupted windows."""
    win, anchor, _ = source_pair(work)
    windows = {win: anchor}
    cases = {win: "success"}
    # These incident fixtures were sealed by +4.2, including when read by +4.3.
    index = read(ROOT / "var/v42742/windows.json")
    for mode in ("control", "A", "B"):
        row, = (r for r in index if r["kind"] == "fault" and r["project"] == "pure" and r["mode"] == mode)
        name, window = row["root"], row["window"]
        assert re.fullmatch(re.escape(f"offline-{LEGACY.version}-pure-{mode}-") + "[a-z0-9_]{8}", name)
        assert re.fullmatch("[A-Za-z0-9]{11}", window) and window not in windows
        root = ROOT / "var" / name
        assert digest(raw(root / LEGACY.directory / "superloop")) == LEGACY.binary
        area = root / AREA
        live = area / "windows" / window
        marker = read(live / "quarantine.json")
        pin = raw(area / "pins" / (window + ".json"))
        assert marker["window"] == window and marker["pin"] == json.loads(pin)
        assert not marker["pin"]["receipts"] and marker["queue"] == row["queue"]
        assert digest(raw(live / "binding.json")) == marker["binding"]
        assert read(live / "binding.json")["manifest"] == digest(raw(root / LEGACY.directory / "manifest.json"))
        dest = work / "source" / window
        dest.mkdir()
        save(dest / "pin.json", pin)
        copy_files(area / "backups" / window, dest / "backup")
        for key, path in (("status", "status.json"), ("queue", "queue.sqlite3")):
            data = raw(live / path)
            assert digest(data) == marker[key] and data == raw(dest / "backup" / path)
        windows[window] = dict(pin=marker["pin"])
        cases[window] = mode
    return windows, cases


def paused_question():
    """Only an explicit, outstanding question qualifies. Blocked jobs do not imply a question."""
    archive = ROOT / "archive/phase3-7"
    entries = read(archive / "CHECKPOINT-MANIFEST.json")["files"]
    base = archive / "checkpoint"

    def checked(path):
        item, = [i for i in entries if i["path"] == str(path.relative_to(ROOT))]
        assert digest(raw(path)) == item["sha256"]
        return path

    dbfile = checked(base / "paused.sqlite3")
    assert read(checked(base / "phase.json"))["sha256"] == digest(raw(dbfile))
    with readonly(dbfile) as db:
        db.row_factory = sqlite3.Row
        job, = db.execute("SELECT id,state,revision,done FROM jobs")
        assert job["state"] == "PAUSED" and job["done"] == 1
        events = [dict(r) for r in db.execute("SELECT * FROM events ORDER BY cursor")]
        notices = [dict(r) for r in db.execute("SELECT * FROM notices ORDER BY rowid")]
    assert events == read(checked(base / "events.json"))
    assert notices == read(checked(base / "notices.json"))
    event = events[-1]
    notice, = [n for n in notices if n["kind"] == "confirm"]
    assert event["kind"] == "CONFIRM_RETRY" and event["state"] == "PAUSED"
    assert event["id"] == job["id"] == notice["id"] and event["cursor"] == notice["origin"]
    content = json.loads(notice["content"])
    assert job["revision"] == json.loads(event["detail"])["revision"] == content["revision"]
    assert notice["consumed"] >= notice["published"] >= notice["available"] == notice["created"] + 20
    window = read(checked(archive / "window-start.json"))["id"]
    for side in ("out", "read"):
        packet = read(checked(base / "exchange" / side / "confirm.json"))
        assert packet == dict(window=window, kind="confirm", job=job["id"], code=notice["code"], data=content)
    assert not (base / "exchange/in/decision.json").exists()
    return Event(window, job["id"], job["revision"], notice["origin"], "confirmation", 20)


def replay(backup, case):
    status = read(backup / "status.json")
    window, book = status["window"], status["book"]
    assert window == backup.name and not status["open"]
    with readonly(backup / "queue.sqlite3") as db:
        rows = db.execute("SELECT seq,kind,detail,snapshot FROM events ORDER BY seq").fetchall()
        attempts = db.execute("SELECT job,run,mode,started,finished,result FROM attempts ORDER BY finished").fetchall()
        receipts = db.execute("SELECT job,receipt FROM receipts").fetchall()
        proofs = db.execute("SELECT job,proof FROM proofs").fetchall()
    assert len(rows) == book["seq"] and rows[-1][1] == "close" and json.loads(rows[-1][3]) == book
    assert len(attempts) == len(book["jobs"]) == {"success": 10, "control": 0, "A": 1, "B": 1}[case]
    assert len(receipts) == len(proofs) == (10 if case == "success" else 0)
    if case == "success":
        assert {(j["order"]["text"], j["order"]["mode"]) for j in book["jobs"].values()} == {
            ("project/" + p, m) for p in package.PROJECTS for m in ("A", "B")}
    feed = []
    for index, (seq, kind, detail, snapshot) in enumerate(rows, 1):
        snapshot = json.loads(snapshot)
        assert seq == index == snapshot["seq"]
        if kind != "finish":
            assert kind in ("open", "close", "progress", "claim", "request")
            feed.append(None)
            continue
        job, run, mode, start, _, result = next(a for a in attempts if a[4] == seq)
        claim = rows[start - 1]
        assert claim[1] == "claim" and start < seq and json.loads(claim[2])["job"] == job
        assert json.loads(claim[2])["run"] == run == f"{window}-{job}-S1-T1"
        result = json.loads(result)
        assert result == json.loads(detail)
        item = snapshot["jobs"][job]
        state = item["state"]
        assert item == book["jobs"][job] and item["order"]["mode"] == mode and state["epoch"] > 0
        if case == "success":
            assert result["status"] == "pass" and state["phase"] == "Succeeded" and state["success"]
            assert state["accepted"] == 1 and not state["cancelled"] and not state["pause"]
            assert item["receipt"] == dict(receipts)[job] == "OK-" + run
            proof, = item["proofs"]
            assert proof == json.loads(dict(proofs)[job]) and proof["run"] == run
            assert all(proof[k] == result[k] for k in ("candidate", "contract", "diff"))
            label = "complete"
        else:
            assert mode == case and result["status"] == "error" and state["phase"] == "Blocked"
            assert book["frozen"] and not state["success"] and not item["receipt"] and not item["proofs"]
            assert ("write 退出" if mode == "A" else "delegate 退出") in result["reason"]
            label = "failure"
        feed.append(Event(window, job, state["epoch"], seq, label))
    assert len({e.job for e in feed if e}) == len(attempts)
    return feed


def query(root, window):
    status = pilot(root, "restored", window)
    assert status == read(root / AREA / "restored" / window / "status.json")
    book = status["book"]
    for job, item in book["jobs"].items():
        if item["order"]["text"] == "project/pure":
            row = lookup(status["card"], window, book["seq"], job)
            assert row["label"] == {"Succeeded": "已成功", "Blocked": "待复核"}[item["state"]["phase"]]
            assert row["receipt"] == (item["receipt"] or "无")
    return status


def simulate(work, feed, question, check_queries):
    limits = Limits(frozenset({"failure", "confirmation", "complete"}), gap=2, count=13, units=13, timeout=3)
    assert len(feed) == 77
    events = [question] + [e for e in feed if e]
    failures = [e for e in events if e.kind == "failure"]
    assert len(events) == len({e.identity() for e in events}) == 13 and len(failures) == 2
    assert failures[0].job == failures[1].job and failures[0].window != failures[1].window
    with closing(sqlite3.connect(":memory:")) as db:
        disabled = Simulation(db)
        assert all(disabled.poll(e, 100) == "quiet" for e in events)
        assert not db.execute("SELECT * FROM simulated").fetchall()
    path = work / "virtual.sqlite3"
    with closing(sqlite3.connect(path)) as db:
        model = Simulation(db, limits)
        assert all(model.poll(None, tick) == "quiet" for tick in range(144))
        # Restart the virtual clock for a separate replay. No real timer is installed.
        assert model.poll(question, 19) == "quiet"
        assert not db.execute("SELECT * FROM simulated").fetchall()
        for index, e in enumerate([question, *feed]):
            tick = 20 + 2 * index
            if e is None:
                assert model.poll(None, tick) == "quiet"
                continue
            assert model.poll(e, tick) == "simulated" and model.pending() == 1
            assert model.poll(e, tick) == "repeat"
            assert model.observe(e, tick + 1, "mock-arrival") == "mock-confirmed"
            assert model.poll(e, tick + 1) == "repeat"
        assert not model.stopped() and not model.pending()
        observed = db.execute("SELECT win,job,generation,seq,kind,confirmed-tick FROM simulated ORDER BY tick")
        assert observed.fetchall() == [(*e.identity(), e.kind, 1) for e in events]
    with closing(sqlite3.connect(path)) as db:
        restarted = Simulation(db, limits)
        assert all(restarted.poll(e, 500) == "repeat" for e in reversed(events))
        assert not restarted.stopped() and not db.total_changes
    print("Dry run only: 13 events, 39 repeat scans, 144 empty ticks, no external deliveries", flush=True)

    # An ambiguous attempt remains pending. A local status read can never acknowledge it.
    for case in ("unconfirmed", "wrong-window", "duplicate", "interrupted", "timeout"):
        path = work / (case + ".sqlite3")
        with closing(sqlite3.connect(path)) as db:
            model = Simulation(db, limits)
            first, other = failures
            assert model.poll(first, 10) == "simulated"
            if case == "unconfirmed":
                assert model.observe(first, 11, "unknown") == "stopped"
            elif case == "wrong-window":
                wrong = replace(first, window=other.window)
                assert model.observe(wrong, 11, "mock-arrival") == "stopped"
            elif case == "duplicate":
                assert model.observe(first, 11, "mock-arrival") == "mock-confirmed"
                assert model.observe(first, 12, "mock-arrival") == "stopped"
            elif case == "timeout":
                assert model.poll(None, 13) == "stopped"
                assert model.observe(first, 14, "mock-arrival") == "stopped"
            # In the interrupted case the database is closed without any observation.
        with closing(sqlite3.connect(path)) as db:
            stopped = Simulation(db, limits)
            assert stopped.stopped() and stopped.pending() == int(case != "duplicate")
            reason = "unmatched" if case == "wrong-window" else case
            assert db.execute("SELECT reason FROM stopped").fetchall() == [(reason,)]
            before = db.total_changes
            check_queries()
            assert all(stopped.poll(e, 200) == "stopped" for e in events)
            assert db.total_changes == before and db.execute("SELECT count(*) FROM simulated").fetchone() == (1,)
        print("Latched stop:", case, flush=True)


def drill(work, deadline):
    check_time(deadline)
    check_release()
    windows, cases = sources(work)
    question = paused_question()
    check_time(deadline)
    with installation(work, windows) as root:
        before = {}
        feed = []
        for w, case in cases.items():
            check_time(deadline)
            before[w] = query(root, w)
            rows = replay(root / AREA / "restored" / w, case)
            print(case, "committed events:", len(rows), "eligible:", sum(e is not None for e in rows), flush=True)
            feed.extend(rows)

        def check_queries():
            for key, expected in before.items():
                assert query(root, key) == expected
            assert paused_question() == question

        check_time(deadline)
        simulate(work, feed, question, check_queries)
        check_queries()
        print("Read-only queries equal before, during suspension and after simulation", flush=True)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--deadline", required=True, type=int, help="shared absolute Unix deadline")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        parser.error("require assertions and registered volume")
    deadline = stop_time(args.deadline)
    os.umask(0o077)
    output = Path(tempfile.mkdtemp(prefix="offline-notices-", dir=ROOT / "var"))
    print("Local evidence:", output.name, flush=True)
    drill(output, deadline)
