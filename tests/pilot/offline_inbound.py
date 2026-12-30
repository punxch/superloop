"""Issue #14 preflight. Fixed offline vectors, no service, listener, client or stdio transport."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from history_v2 import inventory, raw, read, readonly
from inbound_fixture import Control, Denied, Registry, Status
from offline_concurrency import Window, check_lock
from offline_isolation import (AREA, NEW, OLD, ROOT, TAG_COMMIT, check_time, install, package,
                               pilot, record, save, stop_time)
from offline_login import foreground, owner
from test_inbound import WINDOW, args, control_vectors, encode, message, refusals


def transactions(work, deadline):
    """Compile the original intake policy and transaction code, adding only a cfg(test) module."""
    check_time(deadline)
    archive = work / "tag.tar"
    subprocess.run(["git", "archive", "-o", archive, TAG_COMMIT, "Cargo.toml", "Cargo.lock", "crates",
                    "extensions", "tests/phase3-25/projects", "tests/phase3-25/locks", "packaging/assets.txt"],
                   cwd=ROOT, check=True, timeout=30)
    source = work / "source"
    with tarfile.open(archive) as tar:
        assert all(m.isdir() or m.isfile() for m in tar)
        tar.extractall(source, filter="data")
    desk = source / "crates/adapters/src/desk"
    record(desk / "vectors.json", [p.request() for p in control_vectors(WINDOW)])
    save(desk / "inbound_transaction.rs", raw(HERE / "inbound_transaction.rs"))
    with (desk / "mod.rs").open("ab") as handle:
        handle.write(b"\n#[cfg(test)]\nmod inbound_transaction;\n")
    test = "desk::inbound_transaction::offline_inbound_controls"
    result = subprocess.run(["cargo", "test", "--offline", "--locked", "--target-dir", work / "target",
                             "-p", "superloop-adapters", "--lib", test, "--", "--exact"],
                            cwd=source, stdin=subprocess.DEVNULL, capture_output=True, timeout=225)
    save(work / "cargo.log", result.stderr + result.stdout)
    assert result.returncode == 0 and b"1 passed" in result.stdout, (result.stderr + result.stdout)[-1100:]
    print("Pinned transaction path: 8 controls, 5 unique ids, 1 synthetic cancelled seed, no claims or receipts.")


def permissions(work, deadline):
    from inbound_probe import PRIVATE, access, inert_program

    check_time(deadline)
    root = Path(tempfile.mkdtemp(prefix="offline-client-", dir="/private/tmp"))
    save(work / "fixture.path", str(root).encode())
    for name in ("inbound_fixture.py", "test_inbound.py", "inbound_probe.py"):
        save(root / name, raw(HERE / name))
    private = root / "private"
    private.mkdir()
    (root / "inbox").mkdir()
    record(root / "view.json", dict(window=WINDOW, open=True, book={"seq": 1}))
    for name in PRIVATE:
        save(private / name, b"TEST ONLY")
    # Verify that the same account really could access the dummy resources before restricting it.
    for path in [root / "view.json", *(private / name for name in PRIVATE)]:
        access(path, os.O_RDONLY)
        access(path, os.O_WRONLY)
    save(root / "inbox/positive", b"test")
    inert_program()
    before = inventory(root)
    policy = f"""(version 1)
(allow default)
(deny network*)
(deny file-write*)
(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath {json.dumps(str(private))}))
(deny process-exec (subpath "/usr/bin") (subpath "/bin"))"""
    save(work / "policy.sb", policy.encode())
    command = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS", root / "inbound_probe.py"]
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          cwd=root, start_new_session=True, env={"HOME": "/var/empty", "PATH": "/usr/bin:/bin",
                                                               "LANG": "en_US.UTF-8"}) as child:
        output, errors = child.communicate(timeout=30)
    save(work / "probe.stdout", output)
    save(work / "probe.stderr", errors)
    assert child.returncode == 0, errors[-500:]
    result = json.loads(output)
    assert result["pid"] == result["group"] == child.pid and result["uid"] == os.geteuid()
    expected = {name + "-" + op for name in PRIVATE for op in ("read", "write")}
    assert result["denied"] == dict.fromkeys(expected | {"view", "inbox", "program"}, True)
    assert result["rejected"] == refusals(WINDOW) and result["controls"] == 8
    assert result["view"] == {"open": True, "seq": 1} and inventory(root) == before
    try:
        os.killpg(child.pid, 0)
    except ProcessLookupError:
        pass
    else:
        raise AssertionError("test process still running")
    print("Restricted test process: 15 OS denials; projected read succeeded, no files changed, group gone.")


def query(window, registry, peer):
    request = encode(message("status", {"window": window.w}))
    plan = registry.check(peer, request)
    assert isinstance(plan, Status) and plan.window == window.w
    before = inventory(window.dir)
    value = plan.project(pilot(window.root, "status", window.w))
    assert value == {"open": True, "seq": window.book()["seq"]}
    assert inventory(window.dir) == before


def replay(window, work):
    """Use the existing CLI only. Never create an inbox file or write the queue here."""
    window.exclusive()
    before = inventory(window.dir)
    denied = refusals(window.w)
    assert before == inventory(window.dir) and not window.book()["jobs"]
    assert not any((window.dir / "inbox").iterdir()) and not any((window.dir / "requests").iterdir())
    record(work / "denials.json", denied)
    print(len(denied), "negative vectors left the window unchanged", flush=True)
    registry = Registry(window.w)
    reader, operator = registry.enroll()
    query(window, registry, reader)
    query(window, registry, operator)
    original = []
    expected = []

    def send(plan, result):
        check_time(window.deadline)
        assert isinstance(plan, Control) and plan.window == window.w and plan.job_id == "J001"
        assert plan.action in ("pause", "resume", "cancel")
        post = window.control(plan.request_id, plan.job_id, plan.expected_control_version, plan.action)
        answer, = window.replies(post)
        assert answer[0] == plan.request_id and answer[1]["result"] == result
        assert answer[1]["receipt"] is None and not answer[1]["jobs"]
        assert not window.book()["jobs"] and not window.book()["launches"]
        expected.append((post["file"], plan.request(), answer))
        return answer

    for number, key, action, result in [
        (1, "hold", "pause", "找不到任务"), (2, "hold", "pause", "找不到任务"),
        (3, "hold", "cancel", "请求冲突"), (1, "go", "resume", "找不到任务"),
        (4, "end", "cancel", "找不到任务"),
    ]:
        packet = encode(message("control", args(window.w, key, action), number))
        plan = registry.check(operator, packet)
        original.append(send(plan, result))
    assert original[0] == original[1]
    query(window, registry, reader)
    registry.close()
    before = inventory(window.dir)
    for peer, packet in [(operator, message("control", args(window.w, "legacy"))),
                         (reader, message("status", {"window": window.w}))]:
        try:
            registry.check(peer, encode(packet))
        except Denied as exc:
            assert str(exc) == "closed"
        else:
            raise AssertionError("closed fixture allowed an operation")
    assert inventory(window.dir) == before
    # Plain CLI operations after the simulated clients were revoked.
    assert send(Control(window.w, "hold", "J001", 1, "pause"), "找不到任务") == original[0]
    send(Control(window.w, "hold", "J001", 2, "pause"), "请求冲突")
    send(Control(window.w, "legacy", "J001", 1, "cancel"), "找不到任务")
    window.readonly()
    print("5 mapped controls + 3 native CLI controls. Queries and revocation verified.", flush=True)
    return expected


def audit(window, expected, index):
    assert len(expected) == 8 and not index["receipts"] and not index["unsettled"]
    assert not index["reservations"] and not index["operations"] and not index["proofs"]
    with readonly(window.db) as db:
        for table in ("attempts", "jobs", "proofs", "receipts"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
        rows = db.execute("SELECT file,request,session,result FROM deliveries ORDER BY seq").fetchall()
        requests = db.execute("SELECT id,payload,reply FROM requests").fetchall()
        events = db.execute("SELECT kind,detail,snapshot FROM events ORDER BY seq").fetchall()
    assert len(rows) == 8 and len(requests) == 4
    assert [e[0] for e in events] == ["open"] + ["request"] * 8 + ["close"]
    assert json.loads(events[-1][1])["clean"] is True
    assert all(json.loads(row[2]) == dict(window.book(), seq=i) for i, row in enumerate(events, 1))
    first = {}
    for row, (file, message_, answer), event in zip(rows, expected, events[1:-1], strict=True):
        key = message_["request_id"]
        assert row[:3] == (file, key, "pilot") and json.loads(row[-1]) == answer[1]
        archived = read(window.dir / "requests" / file)
        assert archived == message_ | {"op": message_["op"] | {"name": None, "next": None}}
        detail = json.loads(event[1])
        assert detail["first"] == (key not in first) and detail["op"] == archived["op"]
        first.setdefault(key, (archived["op"], answer[1]))
    assert {k: (json.loads(op), json.loads(reply)) for k, op, reply in requests} == first
    print("Verified 10 events, 8 deliveries, 4 unique requests; no jobs, attempts, proofs or receipts.")


def native(work, deadline):
    default = raw(ROOT / AREA / "control.json")
    config = json.loads(default)
    assert config["version"] == NEW and config["phase"] == "ready" and not config["window"] and not config["owner"]
    root = work / "isolated"
    root.mkdir()
    install(root)
    assert raw(root / package.BIN) == raw(ROOT / package.BIN)
    assert pilot(root, "activate", NEW)["phase"] == "ready"
    area = root / AREA
    assert not any((area / "windows").iterdir())
    check_time(deadline)
    window = None
    try:
        with foreground(root, work / "guard.log") as (guard, folder):
            window = Window(root, guard, {"window": folder.name}, deadline)
            worker = owner(root, guard, folder, 0)
            record(work / "owners.json", dict(guard=guard.pid, worker=worker))
            expected = replay(window, work)
    finally:
        assert raw(ROOT / AREA / "control.json") == default
        if window is not None:
            for path in window.locks:
                check_lock(path, False)
            assert read(area / "control.json")["phase"] == "stopped"
            pid = read(window.dir / "owner-0")
            assert read(window.dir / "exit-0.json") == dict(attempt=0, pid=pid, exit=0, signal=None)
            index = window.restore()
            assert read(area / "control.json")["version"] == OLD
            assert list((area / "windows").iterdir()) == [window.dir]
            assert not any((area / "deliveries").iterdir())
            assert raw(ROOT / AREA / "control.json") == default
    audit(window, expected, index)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--deadline", type=int, required=True)
    parts = {"transactions": transactions, "native": native, "permissions": permissions}
    parser.add_argument("--part", choices=parts, required=True)
    options = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME") or os.geteuid() == 0:
        parser.error("require assertions and registered volume under a non-root user")
    deadline = stop_time(options.deadline)
    os.umask(0o077)
    commit = subprocess.check_output(["git", "rev-parse", f"v{NEW}^{{commit}}"], cwd=ROOT, text=True)
    assert NEW == "0.3.27+4.2" and commit.strip() == TAG_COMMIT
    work = Path(tempfile.mkdtemp(prefix="offline-inbound-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    parts[options.part](work, deadline)
