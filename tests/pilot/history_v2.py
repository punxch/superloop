"""Experimental read-only history for the offline migration test. No pilot entry point."""
from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import tempfile

# Deliberately no live queue, execution leases, receipt generator or restart command.
# Request and job IDs are local to a window. Run, operation and call IDs are global.
SCHEMA = """
PRAGMA user_version=2;
PRAGMA foreign_keys=ON;
CREATE TABLE history(
  win TEXT PRIMARY KEY, version TEXT, pin TEXT, manifest BLOB, card BLOB, pid INTEGER, opened INTEGER
) STRICT;
CREATE TABLE timeline(
  win TEXT REFERENCES history, seq INTEGER, ts INTEGER, kind TEXT, detail TEXT, snapshot TEXT,
  PRIMARY KEY(win,seq)
) STRICT;
CREATE TABLE submissions(
  win TEXT REFERENCES history, request TEXT, payload TEXT, reply TEXT, PRIMARY KEY(win,request)
) STRICT;
CREATE TABLE arrivals(
  win TEXT, file TEXT, seq INTEGER, request TEXT, session TEXT, result TEXT, original BLOB,
  PRIMARY KEY(win,file), UNIQUE(win,seq), FOREIGN KEY(win,seq) REFERENCES timeline,
  FOREIGN KEY(win,request) REFERENCES submissions
) STRICT;
CREATE TABLE completed(
  win TEXT, job TEXT, request TEXT, version INTEGER, phase TEXT, state TEXT,
  tokens INTEGER NOT NULL CHECK(tokens>=0), receipt TEXT NOT NULL UNIQUE,
  PRIMARY KEY(win,job), UNIQUE(win,request), FOREIGN KEY(win,request) REFERENCES submissions
) STRICT;
CREATE TABLE accepted(
  run TEXT PRIMARY KEY, win TEXT, job TEXT, step INTEGER, mode TEXT, spec TEXT, started INTEGER,
  finished INTEGER NOT NULL CHECK(finished>started), result TEXT, proof TEXT, report BLOB,
  UNIQUE(win,job,step), FOREIGN KEY(win,job) REFERENCES completed,
  FOREIGN KEY(win,started) REFERENCES timeline, FOREIGN KEY(win,finished) REFERENCES timeline
) STRICT;
CREATE TABLE assets(
  run TEXT REFERENCES accepted, name TEXT, digest TEXT, content BLOB, PRIMARY KEY(run,name)
) STRICT;
CREATE TABLE components(
  component TEXT PRIMARY KEY, run TEXT REFERENCES accepted, name TEXT, candidate TEXT,
  tokens INTEGER NOT NULL CHECK(tokens>=0), UNIQUE(run,name)
) STRICT;
CREATE TABLE operations(
  call TEXT PRIMARY KEY, operation TEXT NOT NULL UNIQUE, component TEXT REFERENCES components,
  role TEXT, reserved INTEGER, actual INTEGER NOT NULL CHECK(actual BETWEEN 0 AND reserved),
  start INTEGER, end INTEGER NOT NULL CHECK(end>=start), exit INTEGER NOT NULL CHECK(exit=0)
) STRICT;
"""


class Refused(ValueError):
    """A stopped, complete and independently pinned source is required."""


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def digest(data):
    return sha256(data).hexdigest()


def raw(path):
    require(path.resolve() == path and path.is_file() and path.stat().st_nlink == 1, "unsafe file")
    return path.read_bytes()


def read(path):
    return json.loads(raw(path))


def inventory(folder):
    require(folder.is_dir() and folder.resolve() == folder, "unsafe directory")
    found = {}
    for p in folder.rglob("*"):
        require(not p.is_symlink(), "unsafe file")
        if not p.is_dir():
            found[p.relative_to(folder).as_posix()] = digest(raw(p))
    return found


@contextmanager
def readonly(path):
    require(not any(path.parent.glob(path.name + "-*")), "unsettled database")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "invalid database")
        yield db


@contextmanager
def history(path, expected):
    require(digest(raw(path)) == expected, "target digest")
    with readonly(path) as db:
        require(db.execute("PRAGMA user_version").fetchone() == (2,), "target format")
        require(not db.execute("PRAGMA foreign_key_check").fetchall(), "broken relation")
        yield db


def preflight(folder, anchor):
    """Check the detached manifest and the separate shutdown/inbox side of the snapshot."""
    win = folder.name
    backup = folder / "backup"
    pin = read(folder / "pin.json")
    meta = read(backup / "manifest.json")
    require(meta["schema"] == 1 and not meta.get("quarantined"), "source format")
    require(not pin["unsettled"] and not meta["unsettled"], "unsettled usage")
    require(pin == anchor["pin"] and pin["window"] == win == meta["window"], "source pin")
    require(read(folder / "binding.json")["manifest"] == anchor["manifest"], "source version")
    files = inventory(backup)
    require(files.pop("manifest.json") == pin["sha256"] and files == meta["files"], "source digest")
    require(all(meta[k] == anchor[k] for k in ("requests", "receipts", "operations")), "handover")
    require(pin["seq"] == meta["seq"] and len(meta["receipts"]) == pin["receipts"], "source totals")
    require(meta["reservations"] == pin["reservations"] and all(
        v == {"held": 0, "reservations": {}} for v in pin["reservations"].values()
    ), "unsettled usage")
    live = read(folder / "status.json")
    require(not live["open"] and not live["book"]["active"] and not live["book"]["ready"]
            and not live["book"]["frozen"], "in flight")
    require(read(folder / "closed.json") == dict(window=win, seq=meta["seq"],
            queue=files["queue.sqlite3"], status=files["status.json"]), "invalid seal")
    for name in ("queue.sqlite3", "status.json"):
        require(digest(raw(folder / name)) == files[name], "live drift")
    require(inventory(folder / "inbox") == inventory(folder / "requests"), "pending inbox")
    require(inventory(folder) == anchor["files"], "unregistered change")
    return meta, live["book"]


def ingest_requests(src, out, folder, meta):
    win = folder.name
    events = src.execute("SELECT seq,ts,kind,detail,snapshot FROM events ORDER BY seq").fetchall()
    require([r[0] for r in events] == list(range(1, meta["seq"] + 1)) and
            events[0][2] == "open" and events[-1][2] == "close" and
            json.loads(events[-1][3]) == dict(clean=True, held=[]), "incomplete window")
    out.executemany("INSERT INTO timeline VALUES(?,?,?,?,?,?)", [(win, *e) for e in events])
    rows = src.execute("SELECT id,payload,reply FROM requests ORDER BY rowid").fetchall()
    require([row[0] for row in rows] == meta["requests"], "request order")
    out.executemany("INSERT INTO submissions VALUES(?,?,?,?)", [(win, *row) for row in rows])
    first = {key: (json.loads(payload), json.loads(reply)) for key, payload, reply in rows}
    links, names, seen = {}, set(), set()
    for file, seq, key, session, result in src.execute(
            "SELECT file,seq,request,session,result FROM deliveries ORDER BY seq"):
        require(Path(file).name == file and file.endswith(".txt"), "request filename")
        event = events[seq - 1]
        detail = json.loads(event[3])
        original = raw(folder / "requests" / file)
        require(event[2] == "request" and detail["file"] == file and detail["id"] == key
                and detail["session"] == session and detail["reply"] == json.loads(result)
                and detail["first"] == (key not in seen), "arrival mismatch")
        require(json.loads(original) == dict(protocol_version=1, window=win, session=session,
                request_id=key, op=detail["op"]), "envelope mismatch")
        op, reply = first[key]
        if key not in seen:
            require(op["type"] == "submit" and len(reply["jobs"]) == 1, "unsupported request")
            job = reply["jobs"][0]
            require(job not in links, "duplicate assignment")
            links[job] = key
        require((op == detail["op"] and reply == detail["reply"]) or
                (key in seen and op != detail["op"] and detail["reply"]["result"] == "请求冲突"),
                "duplicate semantics")
        names.add(file)
        seen.add(key)
        out.execute("INSERT INTO arrivals VALUES(?,?,?,?,?,?,?)", (win, file, seq, key, session, result, original))
    require(seen == set(first) and names == set(inventory(folder / "requests")) and
            len(names) == sum(row[2] == "request" for row in events), "pending inbox")
    return links


def ingest_components(out, run, evidence, proof, tokens):
    parts = evidence.get("components", {}).get("components")
    if not parts:
        # Legacy single-file jobs have no project wrapper.
        parts = {"units.py": dict(run=run, candidate=proof["candidate"], tokens=tokens)}
    ids, total = [], 0
    for name, part in parts.items():
        component = part["run"]
        item = (evidence if component == run else
                json.loads(evidence["files"][f"runs/{component}/evidence.json"]))
        require(item["job"] == component and item["state"]["success"] and not item["unsettled"]
                and item["trial_receipts"] == [component] and len(item["proofs"]) == 1
                and item["proofs"][0]["candidate"] == part["candidate"], "component proof")
        out.execute("INSERT INTO components VALUES(?,?,?,?,?)",
                    (component, run, name, part["candidate"], part["tokens"]))
        subtotal = 0
        for obs in item["observations"]:
            if "operation_id" not in obs:
                continue
            require(obs["actual"] is not None and obs["exit"] == 0 and obs["group_closed"], "unsettled call")
            ids.append(obs["call_id"])
            subtotal += obs["actual"]
            out.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)",
                        (obs["call_id"], obs["operation_id"], component, obs["action"], obs["reserved"],
                         obs["actual"], obs["started_us"], obs["ended_us"], obs["exit"]))
        require(subtotal == part["tokens"], "component usage")
        total += subtotal
    require(total == tokens, "job usage")
    return ids


def ingest_steps(src, out, folder, meta, book, links):
    win = folder.name
    jobs = src.execute("SELECT id,version,phase,state FROM jobs ORDER BY id").fetchall()
    require(set(links) == set(book["jobs"]) == {j[0] for j in jobs} == set(meta["receipts"])
            == set(meta["reservations"]), "incomplete jobs")
    for key, version, phase, state in jobs:
        job = json.loads(state)
        require(job == book["jobs"][key] and job["state"]["success"] and not job["state"]["frozen"]
                and job["state"]["accepted"] == len(job["proofs"]) == 1
                and job["receipt"] == meta["receipts"][key], "unfinished job")
        out.execute("INSERT INTO completed VALUES(?,?,?,?,?,?,?,?)",
                    (win, key, links[key], version, phase, state, job["tokens"], job["receipt"]))

    rows = src.execute("""SELECT a.run,a.job,a.step,a.mode,a.spec,a.started,a.finished,a.result,
                          p.proof,r.receipt FROM attempts a
                          JOIN proofs p USING(run,job,step) JOIN receipts r USING(job)
                          ORDER BY a.started""").fetchall()
    require(len(rows) == len(jobs) and all(src.execute(f"SELECT count(*) FROM {table}").fetchone()
            == (len(rows),) for table in ("attempts", "proofs", "receipts")), "unmatched steps")
    runs = set()
    for run, key, step, mode, spec, start, end, result, proof, receipt in rows:
        job = book["jobs"][key]
        p, done = json.loads(proof), json.loads(result)
        require(run == f"{win}-{key}-S1-T1" and step == 1 and end and done["status"] == "pass"
                and done["run"] == run and done["tokens"] == job["tokens"]
                and mode == job["order"]["mode"] and receipt == job["receipt"] == "OK-" + run
                and p == meta["proofs"][run] == job["proofs"][0], "step mismatch")
        run_dir = folder / "backup/runs" / run
        delivery = folder / "deliveries" / run
        require({f.name for f in delivery.iterdir()} == {"report.json", "diff.patch"}, "delivery files")
        report = raw(delivery / "report.json")
        info = json.loads(report)
        require(info["window"] == win and info["job"] == key and info["mode"] == mode
                and info["proof"] == p and info["receipt"] == receipt and info["tokens"] == done["tokens"]
                and info["project"] == done.get("project", "units"), "delivery mismatch")
        require(raw(delivery / "diff.patch") == raw(run_dir / "diff.patch"), "patch mismatch")
        out.execute("INSERT INTO accepted VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (run, win, key, step, mode, spec, start, end, result, proof, report))
        candidate = "sealed/tree.json" if "project" in done else "sealed/units.py"
        for name, field in [(candidate, "candidate"), ("diff.patch", "diff"),
                            ("vault/contract.json", "contract"), ("evidence.json", "evidence")]:
            require(digest(raw(run_dir / name)) == p[field], "asset mismatch")
        for name, sha in sorted(inventory(run_dir).items()):
            out.execute("INSERT INTO assets VALUES(?,?,?,?)", (run, name, sha, raw(run_dir / name)))
        evidence = read(run_dir / "evidence.json")
        if "project" in done:
            require(info["project_receipt"] == done["project_receipt"] == evidence["report"]["receipt"]
                    and info["batch"] == evidence["report"]["batch"], "project receipt")
        calls = ingest_components(out, run, evidence, p, done["tokens"])
        require(calls == meta["operations"][run], "call sequence")
        runs.add(run)
    require(runs == set(meta["proofs"]) == set(meta["operations"])
            == {p.name for p in (folder / "deliveries").iterdir()}, "run set")


def migrate(source, anchors, target):
    """Use a single transaction and no-replace publication in an empty private directory."""
    require(target.resolve() == target and not any(target.iterdir()), "destination occupied")
    require(not target.is_relative_to(source) and not source.is_relative_to(target), "overlap")
    require(anchors and set(anchors) == {p.name for p in source.iterdir()}, "window set")
    final = target / "history.sqlite3"
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        path = Path(tmp) / final.name
        with closing(sqlite3.connect(path)) as out, out:
            out.executescript(SCHEMA)
            for win, anchor in sorted(anchors.items()):
                folder = source / win
                meta, book = preflight(folder, anchor)
                base = folder / "backup"
                with readonly(base / "queue.sqlite3") as src:
                    windows = src.execute("SELECT code,pid,opened FROM window").fetchall()
                    require(len(windows) == 1 and windows[0][0] == win, "window identity")
                    require(not src.execute("SELECT 1 FROM attempts WHERE finished IS NULL").fetchone(), "in flight")
                    out.execute("INSERT INTO history VALUES(?,?,?,?,?,?,?)",
                                (win, anchor["version"], json.dumps(anchor["pin"], sort_keys=True),
                                 raw(base / "manifest.json"), raw(base / "status.json"), *windows[0][1:]))
                    links = ingest_requests(src, out, folder, meta)
                    ingest_steps(src, out, folder, meta, book, links)
                require(inventory(folder) == anchor["files"], "source drift")
        sha = digest(raw(path))
        with history(path, sha):
            pass
        path.chmod(0o400)
        os.link(path, final)
    return final, sha
