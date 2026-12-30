"""Offline #8 drill. No desktop, supervisor start, model, or production queue writes."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from history_v2 import digest, inventory, raw, read, readonly
from offline_desktop import checked_files
from offline_migration import AREA, check_time, copy_files, restore, save
from offline_recovery import NEW, OLD, ROOT, package, pilot
from order_card import lookup


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError("negative control accepted")


def stop_time(epoch):
    # The operator supplies the same wall-clock deadline on every attempt. check_time
    # uses monotonic seconds so a wall clock adjustment cannot extend this run.
    now = time.monotonic()
    remaining = epoch - time.time()
    if remaining > 1800:
        raise ValueError("deadline beyond acceptance limit")
    deadline = now + remaining
    check_time(deadline)
    return deadline


def entry(work):
    # Only the archived file parser, never its desktop probe or dispatch loop.
    _, verify, _ = checked_files("identity")
    code = Path("extensions/phase3-25-identity")
    for name in ("stage.py", "dispatch.py"):
        verify(code / name)
    sys.path.insert(0, str(ROOT / code))
    import dispatch
    assert Path(dispatch.__file__) == ROOT / code / "dispatch.py"
    inbox = work / "fixture/inbox"
    inbox.mkdir(parents=True)
    uid = os.getuid()
    for mode, other in (("A", "B"), ("B", "A")):
        path = inbox / (mode.lower() + ".txt")
        line = f"fixture new pure {mode}"
        for bad in (f"closed new pure {mode}", f"fixture new pure {other}", line + " extra",
                    line + "\n" + line, line.replace("pure", "unregistered")):
            path.write_text(bad)
            reject(lambda: dispatch.check_request(path, uid, 0))
        path.write_text(line + "\n")
        stamp = path.stat().st_mtime_ns
        reject(lambda: dispatch.check_request(path, uid + 1, stamp))
        reject(lambda: dispatch.check_request(path, uid, stamp + 1))
        alias = path.with_suffix(".link")
        alias.hardlink_to(path)
        try:
            reject(lambda: dispatch.check_request(path, uid, stamp))
        finally:
            alias.unlink()
        good = dispatch.check_request(path, uid, stamp)
        assert good["mode"] == mode and good["sha256"] == digest(raw(path))
        print(mode, "archived syntax accepted, 8 invalid inputs refused", flush=True)


def old_readback():
    base, verify, record = checked_files("followup")
    report = record("desktop/report.json")
    card, reply = [verify(base / "desktop" / name).decode().splitlines()
                   for name in ("QUEUE.md", "readback.txt")]
    assert "入口关闭，仅可查询" in card[0] and reply[2] == "入口关闭，仅可查询" and report["window"] in card[1]
    expected = (("a.txt", "A", "verified"), ("b.txt", "B", "verified"),
                ("again.txt", "B", "duplicate"), ("old.txt", "B", "rejected"))
    receipts = {}
    for spec, event, row, ui in zip(expected, report["events"], card[4:], reply[4:], strict=True):
        name, mode, status = spec
        request, response = event["request"], event["response"]
        assert event["file"] == name and request == record("desktop/inbox/" + name)
        assert request["mode"] == mode and response["status"] == status
        count = 1 if mode == "A" else 2
        assert response["count"] == count
        if status == "rejected":
            assert request["window"] != report["window"] and "receipt" not in response
            receipt = "无回执"
        else:
            assert request["window"] == report["window"] and response["mode"] == mode
            assert response["id"] == request["id"]
            receipt = response["receipt"]
            if status == "verified":
                key = "\0".join([report["window"], request["id"], mode, response["patch"]])
                assert receipt == "RECHECK-" + digest(key.encode())
                assert response["restored"] == response["baseline"] and response["negative"]
                receipts[mode] = receipt
            else:
                assert receipt == receipts[mode]
        assert row == f"{name} {status} · 已验 {count} · {receipt}"
        assert ui.split("\t") == [name, status, str(count), receipt]
    assert len(set(receipts.values())) == 2
    print("Historical rechecks only: paired readback, duplicate, closed window", flush=True)


def source_pair(work):
    # Select by the handover manifest before examining outcomes. Restore the entire window.
    base = ROOT / AREA
    windows = read(base / "versions" / (OLD + ".json"))["windows"]
    manifest = digest(raw(ROOT / "releases" / (OLD + "+3") / "manifest.json"))
    w = min(key for key, a in windows.items() if a["manifest"] == manifest)
    assert re.fullmatch("[A-Za-z0-9]{11}", w)
    anchor = windows[w]
    live = base / "windows" / w
    assert read(live / "binding.json")["manifest"] == manifest
    assert not (live / "quarantine.json").exists() and not anchor["pin"]["unsettled"]
    dest = work / "source" / w
    dest.mkdir(parents=True)
    save(dest / "pin.json", raw(base / "pins" / (w + ".json")))
    assert read(dest / "pin.json") == anchor["pin"]
    copy_files(base / "backups" / w, dest / "backup")
    assert raw(live / "queue.sqlite3") == raw(dest / "backup/queue.sqlite3")
    assert raw(live / "status.json") == raw(dest / "backup/status.json")
    return w, anchor, live


def author(evidence, mode, calls, total):
    parts = evidence["components"]
    assert parts["mode"] == mode and parts["project"] == "pure" and list(parts["components"]) == ["units.py"]
    part = parts["components"]["units.py"]
    component = part["run"]
    assert component == parts["batch"] + "-pure-S1-T1" and re.fullmatch("[A-Za-z0-9-]+", component)
    assert part["status"] == "pass" and part["tokens"] == total
    prefix = f"runs/{component}/"
    files = evidence["files"]
    inner = json.loads(files[prefix + "evidence.json"])
    assert inner["job"] == component and inner["state"]["success"] and not inner["unsettled"]
    assert inner["trial_receipts"] == [component]
    proof, = inner["proofs"]
    assert proof["candidate"] == part["candidate"] and proof["contract"] == part["contract"]
    vault = ROOT / "var/phase3-24c" / component / "vault"
    observations = [x for x in inner["observations"] if "operation_id" in x]
    assert [x["call_id"] for x in observations] == calls and len(set(calls)) == len(calls)
    assert all(x["exit"] == 0 and x["group_closed"] and 0 <= x["actual"] <= x["reserved"]
               for x in observations)
    fields = ("operation_id", "call_id", "action", "reserved", "started_us", "actual", "exit", "ended_us")
    with readonly(vault / "supervisor.sqlite3") as db:
        rows = db.execute("SELECT operation,call,role,reserved,start,actual,exit,end FROM calls ORDER BY rowid")
        assert rows.fetchall() == [tuple(x[key] for key in fields) for x in observations]
        assert db.execute("SELECT candidate FROM proof").fetchall() == [(part["candidate"],)]
        assert db.execute("SELECT job FROM trial_receipt").fetchall() == [(component,)]
    billed = [x for x in observations if x["reserved"]]
    assert [x["action"] for x in billed] == (["scope", "author", "review"] if mode == "A"
                                             else ["scope", "scope", "delegate"])
    assert billed[0]["adapter"] == "codex_actor" and billed[0]["actual"] > 0
    assert sum(x["actual"] for x in observations) == total
    roles = [x["action"] for x in observations]
    writer = "write" if mode == "A" else "delegate"
    assert roles.count(writer) == roles.count("seal") == 1 and roles.index(writer) < roles.index("seal")
    assert roles[-2:] == ["verify", "verify"] and all(x["adapter"] == "verifier" for x in observations[-2:])
    permit, written = [read(vault / n) for n in ("permit.json", "written.json")]
    for key in ("permit.json", "written.json", "used", "revoked"):
        assert files[prefix + "vault/" + key].encode() == raw(vault / key)
    ref = digest(raw(vault / "permit.json"))
    assert ref == written["permit_ref"] == raw(vault / "used").decode() == raw(vault / "revoked").decode()
    assert permit["call_id"] == written["call_id"] == observations[roles.index(writer)]["call_id"]
    assert written["job_id"] == component and written["writer_closed"] and written["candidate_ref"] == part["candidate"]
    if mode == "B":
        start, end = [read(vault / ("buddy-" + name + ".json")) for name in ("started", "ended")]
        for key in ("job_id", "call_id", "operation_id", "pgid", "started_ns", "permit_ref"):
            assert start[key] == end[key]
        assert end["call_id"] == permit["call_id"] and end["exit"] == 0 and end["ended_ns"] >= start["started_ns"]
        assert end["writer_verified"] and end["writer_closed"]
    else:
        assert roles.index("author") < roles.index("write") < roles.index("seal") < roles.index("review")
    return billed[0]["call_id"]


def delivery(backup, anchor, job, record, result):
    proof, = record["proofs"]
    run, receipt = proof["run"], record["receipt"]
    report = read(ROOT / AREA / "deliveries" / run / "report.json")
    assert report["window"] == anchor["pin"]["window"] and report["job"] == job
    assert report["proof"] == proof and report["receipt"] == receipt == anchor["receipts"][job] == "OK-" + run
    assert result["status"] == "pass" and result["run"] == run
    assert all(proof[key] == result[key] for key in ("contract", "candidate", "diff"))
    assert record["tokens"] == report["tokens"] == result["tokens"]
    data = raw(backup / "runs" / run / "evidence.json")
    assert digest(data) == proof["evidence"]
    evidence = json.loads(data)
    assert evidence["job"] == run and evidence["project"] == report["project"] == "pure"
    mode = record["order"]["mode"]
    project = evidence["report"]
    assert mode == report["mode"] == project["mode"]
    assert result["batch"] == project["batch"] == report["batch"] == evidence["components"]["batch"]
    assert project["receipt"] == result["project_receipt"] == report["project_receipt"] == "P325-" + result["batch"]
    first = author(evidence, mode, anchor["operations"][run], result["tokens"])
    events = project["events"]
    initial, checked, *negative, applied, reversed_step = events
    assert [initial["stage"], checked["stage"]] == ["frozen", "verified"]
    assert [(e["stage"], e["branch"]) for e in (applied, reversed_step)] == [
        ("applied", "complete"), ("reversed", "complete")]
    assert all(not e["decision"]["state"]["success"] and e["decision"]["state"]["accepted"] == 0
               for e in events[1:-1])
    assert reversed_step["decision"]["state"]["success"] and reversed_step["decision"]["state"]["accepted"] == 1
    # This handover includes two additional A delivery controls. Neither may complete a step.
    if mode == "A":
        assert [(e["stage"], e["branch"]) for e in negative] == [
            ("applied", "wrong"), ("reversed", "wrong"), ("applied", "cancel"),
            ("cancel", "cancel"), ("reversed", "cancel")]
        wrong, cancel, late = negative[1], negative[3], negative[4]
        assert wrong["details"]["restored"] != wrong["details"]["original"]
        assert "Isolate" in wrong["decision"]["effects"] and wrong["decision"]["card"] == "待复核"
        assert cancel["decision"]["card"] == "已取消" and late["decision"]["effects"] == ["Archive"]
    else:
        assert not negative
    assess = checked["assessment"]
    assert assess["contract"] == initial["prepared"]["contract"] == proof["contract"]
    assert assess["verdicts"] == {"field": "Pass", "private": "Pass", "public": "Pass"}
    sealed = assess["proof"]
    files = evidence["files"]
    assert sealed == json.loads(files["project/permit/sealed.json"])
    assert sealed["sealed"] and sealed["writer_closed"] and sealed["lock_released"] and sealed["exit"] == 0
    assert sealed["permit_ref"] == digest(files["project/permit/permit.json"].encode())
    assert sealed["changed"] == sealed["written"] == ["units.py"]
    details = applied["details"]
    assert details["patch"] == assess["patch"] == proof["diff"] == digest(files["project/delivery.patch"].encode())
    assert details["after"] == assess["candidate"] == proof["candidate"]
    assert all(details["report"][key] for key in ("passed", "field", "public", "unchanged", "amounts"))
    baseline = initial["prepared"]["baseline"]
    assert details["before"] == baseline and reversed_step["details"] == dict(original=baseline, restored=baseline)
    assert checked["decision"]["card"] == applied["decision"]["card"] == "待交付"
    assert reversed_step["decision"]["card"] == "已成功"
    return first


LABELS = {"Queued": "排队中", "Running": "执行中", "Reviewing": "复核中", "Verifying": "验收中",
          "Succeeded": "已成功", "Blocked": "待复核"}


def query(work, window, job, seq, card, arrival, state):
    # Send only the public snapshot to fresh readers. No direct access to the supervisor is needed.
    result = lookup(card, window, seq, job)
    cmd = [sys.executable, "-IBS", HERE / "order_card.py", window, str(seq), job]
    for _ in range(2):
        stdout = subprocess.check_output(cmd, cwd=work, text=True, input=card, timeout=5)
        assert json.loads(stdout) == result
    assert result["arrival"] == arrival and result["label"] == LABELS[state["state"]["phase"]]
    assert result["receipt"] == (state["receipt"] or "无")
    assert result["row"].endswith(f' · 已计量 {state["tokens"]} token')
    if state["state"]["phase"] in ("Running", "Reviewing", "Verifying"):
        assert f'当前 {state["order"]["mode"]} 第1步 尝试1' in result["row"]
    if state["receipt"]:
        reject(lambda: lookup(card.replace(state["receipt"], "OK-other"), window, seq, job))
    else:
        reject(lambda: lookup(card.replace("回执 无", "回执 OK-other"), window, seq, job))
    reject(lambda: lookup(card, window + "x", seq, job))
    reject(lambda: lookup(card, window, seq + 1, job))
    reject(lambda: lookup(card, window, seq, "J999"))
    reject(lambda: lookup(card.replace(result["row"], (result["row"] + "\n") * 2), window, seq, job))
    return result


def trace(work, live, backup, job, anchor=None):
    """Join by window, request, job, step and attempt. Check each public reading against its event."""
    status = read(backup / "status.json")
    w, book = status["window"], status["book"]
    assert w == live.name and not status["open"] and not book["active"]
    record = book["jobs"][job]
    mode = record["order"]["mode"]
    assert mode in ("A", "B") and record["order"]["text"] == "project/pure"
    assert record["order"]["name"] == "project_pure" and record["order"]["steps"][0]["limit"] == 6
    with readonly(backup / "queue.sqlite3") as db:
        receipts = db.execute("SELECT receipt FROM receipts WHERE job=?", (job,)).fetchall()
        proofs = db.execute("SELECT proof FROM proofs WHERE job=?", (job,)).fetchall()
        assert receipts == ([(record["receipt"],)] if record["receipt"] else [])
        assert [json.loads(p) for p, in proofs] == record["proofs"]
        (request, payload, reply), = [(r, json.loads(op), json.loads(ans)) for r, op, ans in
                                      db.execute("SELECT * FROM requests") if job in json.loads(ans)["jobs"]]
        assert reply == dict(jobs=[job], receipt=None, result="已受理", version=1)
        assert payload == dict(type="submit", order=record["order"])
        (file, seq, session, answer), = db.execute(
            "SELECT file,seq,session,result FROM deliveries WHERE request=?", (request,))
        assert json.loads(answer) == reply and session == "pilot" and Path(file).name == file
        original = dict(window=w, protocol_version=1, session=session, request_id=request, op=payload)
        assert read(live / "requests" / file) == original == read(live / "inbox" / file)
        (run, step, actual_mode, start, end, result), = db.execute(
            "SELECT run,step,mode,started,finished,result FROM attempts WHERE job=?", (job,))
        result = json.loads(result)
        assert run == f"{w}-{job}-S1-T1" and mode == actual_mode and step == 1 and seq < start < end
        events = {n: (kind, json.loads(detail), json.loads(snapshot)) for n, kind, detail, snapshot in
                  db.execute("SELECT seq,kind,detail,snapshot FROM events ORDER BY seq")}
        assert max(events) == book["seq"] and events[book["seq"]][2] == book
        assert events[seq][:2] == ("request", dict(file=file, first=True, id=request, session=session,
                                                  op=payload, reply=reply))
        assert events[start][0] == "claim" and events[start][1]["run"] == run
        assert events[end][:2] == ("finish", result) and events[book["seq"]][0] == "close"
    arrival = f"{request} 已受理 {job} v1 · {file}"
    reads = []
    for n in [*range(seq, end + 1), book["seq"]]:
        kind, _, snapshot = events[n]
        card = raw(live / "cards" / f"{n:04}.md").decode()
        assert snapshot["seq"] == n
        if n == book["seq"]:
            assert card == status["card"] and "入口关闭，仅可查询" in card
        answer = query(work, w, job, n, card, arrival, snapshot["jobs"][job])
        reads.append(dict(seq=n, event=kind, answer=answer))
    assert [r["answer"]["label"] for r in reads] == (
        ["排队中", "执行中", "执行中", "复核中", "验收中", "已成功", "已成功"] if anchor else
        ["排队中", "执行中", "执行中", "待复核", "待复核"])
    first = None
    if anchor:
        assert request in anchor["requests"] and anchor["pin"]["window"] == w
        first = delivery(backup, anchor, job, record, result)
    else:
        assert result["status"] == "error" and not receipts and not proofs and not record["tokens"]
        assert ("write 退出" if mode == "A" else "delegate 退出") in result["reason"]
    save(work / f"{mode}-{'history' if anchor else 'interruption'}.json",
         json.dumps(dict(window=w, job=job, request=request, run=run, first=first, reads=reads)).encode())
    print(mode, "success" if anchor else "quarantine", len(reads), "events x 2 readers, 5 refusals each", flush=True)
    return first


def interruptions(work, index):
    cases = read(index)
    for mode in ("A", "B"):
        row, = [r for r in cases if r["kind"] == "fault" and r["project"] == "pure" and r["mode"] == mode]
        assert row["root"].startswith(f"offline-{NEW}-pure-{mode}-") and Path(row["root"]).name == row["root"]
        assert re.fullmatch("[A-Za-z0-9]{11}", row["window"])
        root = ROOT / "var" / row["root"]
        assert (root / "offline-only").is_file() and raw(root / package.BIN) == raw(ROOT / package.BIN)
        live = root / AREA / "windows" / row["window"]
        before = inventory(live)
        marker = read(live / "quarantine.json")
        assert read(live / "binding.json")["manifest"] == digest(raw(root / package.REL / "manifest.json"))
        assert marker["window"] == row["window"] and marker["queue"] == row["queue"] == before["queue.sqlite3"]
        assert marker["status"] == before["status.json"] and marker["binding"] == before["binding.json"]
        assert marker["pin"]["receipts"] == 0 and sum(marker["pin"]["unsettled"].values()) == row["reservations"]
        status = read(live / "status.json")
        job, = status["book"]["jobs"]
        assert status["book"]["jobs"][job]["order"]["mode"] == mode
        trace(work, live, live, job)
        assert before == inventory(live)


def drill(work, index, deadline):
    check_time(deadline)
    control = raw(ROOT / AREA / "control.json")
    config = json.loads(control)
    assert config["version"] == NEW and config["phase"] == "ready" and not config["owner"] and not config["window"]
    assert config["manifest"] == digest(raw(ROOT / package.REL / "manifest.json"))
    entry(work)
    old_readback()
    check_time(deadline)
    w, anchor, live = source_pair(work)
    root = work / "baseline"
    restore(root, work / "source", {w: anchor})
    area = root / AREA
    backup = area / "restored" / w
    before = inventory(area)
    try:
        status = pilot(root, "restored", w)
        assert status == read(backup / "status.json")
        pair = [(j["order"]["mode"], key) for key, j in status["book"]["jobs"].items()
                if j["order"]["text"] == "project/pure"]
        assert sorted(mode for mode, _ in pair) == ["A", "B"]
        seen = set()
        for _, job in sorted(pair):
            check_time(deadline)
            first = trace(work, live, backup, job, anchor)
            assert first and first not in seen
            seen.add(first)
            assert pilot(root, "restored", w) == status
        check_time(deadline)
        interruptions(work, index)
        assert before == inventory(area)
    finally:
        selected = pilot(root, "switch", OLD)
        assert selected["changed"] and not selected["windows"]
        assert selected["selected"]["version"] == OLD and selected["selected"]["phase"] == "rolled_back"
        assert inventory(backup) == inventory(work / "source" / w / "backup")
        assert raw(ROOT / AREA / "control.json") == control
        print("Disposable rollback complete, source selection unchanged", flush=True)
    print("PASS: offline evidence only. No desktop dispatch, worker or new model usage.")


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--deadline", required=True, type=int, help="absolute Unix stop time including prior attempts")
    parser.add_argument("--fault-index", required=True, type=Path, help="retained +4.2 offline validation index")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        parser.error("require assertions and registered volume")
    deadline = stop_time(args.deadline)
    os.umask(0o077)
    output = Path(tempfile.mkdtemp(prefix="offline-orders-", dir=ROOT / "var"))
    print("Local evidence:", output.name, flush=True)
    drill(output, args.fault_index.absolute(), deadline)
