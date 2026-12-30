"""Offline evidence for #7. This runner never launches or queries the desktop application."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_recovery import NEW, OLD, ROOT, historical, install, package, pilot, read, snapshot

PRIVATE = ("supervisor", "project", "verifier", "private", "queue")
ROLES = ("main", "helper", "child")


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def digest(data):
    return sha256(data).hexdigest()


def save(path, data):
    with path.open("xb") as f:
        f.write(data)


def checked_files(label):
    base = Path("archive") / ("phase3-25-" + label)
    manifest = read(ROOT / base / "MANIFEST.json")
    files = {r["path"]: r for r in manifest["files"]}
    require(len(files) == manifest["count"] == len(manifest["files"]), "invalid archive inventory")

    def verified(name, *, data=None):
        key = str(name)
        if data is None:
            path = ROOT / name
            require(path.resolve() == path and path.is_relative_to(ROOT), "archive path")
            data = path.read_bytes()
        entry = files[key]
        require(digest(data) == entry["sha256"] and len(data) == entry["bytes"], "archive digest")
        return data

    def record(name):
        return json.loads(verified(base / name))

    return base, verified, record


def historical_replay(work):
    base, verify, record = checked_files("identity")
    stage = record("checks/stage.json")
    access = record("desktop/access.json")
    close = record("desktop/close.json")
    require(stage["volume"] == "internal" and stage["owns_files"] and stage["root_mode"] == "0700"
            and stage["supervisor"] != stage["desktop"] == access["uid"]
            and stage["window"] == access["window"], "account evidence")
    require(access["access"] == {"control": [True, False], **{k: [False, False] for k in PRIVATE}},
            "unexpected account access")
    require(close["closed_ns"] > access["checked_ns"] > 0 and close["results"] == []
            and not (ROOT / base / "desktop/open.json").exists(), "incomplete close")
    require(verify(base / "desktop/QUEUE.md").decode() == f"# {stage['window']} · 已停止，入口关闭\n",
            "card still open")
    record("checks/profiles.json")
    # +4.2 changed how the actor resolves its local home directory. Reconstruct the
    # original input in a disposable directory, without importing that actor or any credentials.
    fixture = work / "historical"
    tools = Path("extensions/phase3-24c")
    (fixture / tools).mkdir(parents=True)
    bundle = ROOT / "releases" / f"superloop-{OLD}-macos-arm64.tar.gz"
    require(digest(bundle.read_bytes()) == historical.BUNDLES[OLD], "old archive digest")
    actor = tools / "codex_actor.py"
    with tarfile.open(bundle) as archive:
        member = archive.getmember(str(actor))
        require(member.isfile(), "old source type")
        save(fixture / actor, verify(actor, data=archive.extractfile(member).read()))
    buddy = tools / "buddy.py"
    data = (ROOT / "archive/phase3-25-bridge/baseline" / buddy).read_bytes()
    save(fixture / buddy, verify(buddy, data=data))
    for p in (actor, buddy):
        verify(base / "desktop/runtime" / p)
    for name in ("dispatch.py", "stage.py", "probe.py"):
        verify(Path("extensions/phase3-25-identity") / name)
    verify(Path("tests/phase3-25-identity/test_dispatch.py"))
    # Run the original replay assertions in offline mode with only their source
    # input root redirected. The sealed runtime evidence and comparisons stay intact.
    test = ROOT / "tests/phase3-25-identity"
    replay = """import sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import desktop
desktop.ROOT = Path(sys.argv[2])
desktop.verify(False)
"""
    subprocess.run([sys.executable, "-IBS", "-c", replay, str(test), str(fixture)], cwd=work,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, check=True, timeout=20)
    subprocess.run([sys.executable, "-IBS", test / "test_dispatch.py"], cwd=work,
                   stdin=subprocess.DEVNULL, check=True, timeout=20)
    intake_cases(work)
    native = record("checks/native.json")
    require(native["control"] and not native["passed"], "unexpected historical verdict")
    grants = native["processes"]
    sensitive = ("queue", "private", "source", "sibling")
    allowed = [p for p in grants if any(p["grants"][k]["write"] for k in sensitive)]
    require({"main", "child"} <= {p["role"] for p in allowed}, "missing original adverse evidence")
    _, _, followup = checked_files("followup")
    restricted = followup("checks/settled-gate.json")
    require(restricted["control"] and not restricted["passed"] and "missing_helper" in restricted["errors"]
            and all(p["role"] != "helper" for p in restricted["processes"]), "missing-helper verdict")
    policy = followup("desktop/report.json")["policy"]
    require(not policy["binds"] and not policy["mounts"] and policy["network"] == "none"
            and not policy["privileged"] and policy["root"] and policy["caps"] == ["ALL"]
            and "no-new-privileges" in policy["security"], "guest evidence")
    print("Historical account: five private pairs denied, card read only, closed with no results.")
    print("Historical same-account write grants:", len(allowed), "of", len(grants), dict(Counter(
        p["role"] for p in allowed)))
    print("Historical restricted launch: missing helper. Guest policy is not host isolation.", flush=True)


def intake_cases(work):
    """Call only the archived input validators, with synthetic evidence and a stub process listing."""
    sys.path.insert(0, str(ROOT / "extensions/phase3-25-identity"))
    import dispatch

    public = work / "synthetic"
    (public / "inbox").mkdir(parents=True)
    path = public / "inbox/access.json"
    expected = {"control": [True, False], **{name: [False, False] for name in PRIVATE}}

    def accepts(**fields):
        record = dict(uid=os.getuid(), window=public.name, access=expected, checked_ns=1)
        record.update(fields)
        path.write_text(json.dumps(record))
        try:
            return dispatch.check_access(public, os.getuid()) == record
        except ValueError:
            return False

    require(accepts(), "invalid control fixture")
    for name in PRIVATE:
        for grant in ([True, False], [False, True]):
            require(not accepts(access={**expected, name: grant}), "private access accepted")
    require(not accepts(access={**expected, "control": [True, True]}), "writable card")
    require(not accepts(window="other") and not accepts(uid=os.getuid() + 1), "foreign probe")

    uid = 1001  # Synthetic only. Never query local users or the system process table.
    main = f"{uid} 10 1 {dispatch.APP}MacOS/Electron\n"
    helper = f"{uid} 11 10 {dispatch.APP}Frameworks/WorkBuddy Helper\n"
    child = f"{uid} 12 11 /fixture/child\n"
    with patch.object(dispatch.subprocess, "check_output") as listing:
        listing.return_value = main + helper + child
        require([p["role"] for p in dispatch.clients(uid)] == list(ROLES), "mock process chain")
        for incomplete in (main, helper):
            listing.return_value = incomplete
            require(not dispatch.clients(uid), "incomplete process tree")
        for row in (main, helper, child):
            listing.return_value = (main + helper + child).replace(row, row.replace(str(uid), "1002", 1))
            try:
                dispatch.clients(uid)
            except ValueError:
                continue
            raise AssertionError("mixed identities")
    print("Synthetic validators: 13 invalid probe records and 5 invalid process lists rejected.")


def release_check(work):
    root = work / "release"
    root.mkdir()
    install(root)
    require((root / package.BIN).read_bytes() == (ROOT / package.BIN).read_bytes(), "pilot binary")
    pilot(root, "activate", NEW)
    status = pilot(root, "status")
    doctor = pilot(root, "doctor")
    require(doctor["verified"] and doctor["selected"] == NEW and not doctor["desktop"]
            and not doctor["real_projects"] and not status["open"] and status["window"] is None
            and status["installation"] == "ready", "unexpected pilot capabilities")
    area = root / "var/phase3-27"
    before = snapshot(area)
    require(not any((area / "windows").iterdir()), "unexpected window")
    # A harmless query against an absent window and a control for a nonexistent task.
    pilot(root, "status", "P0000000000", reject=True)
    pilot(root, "control", "P0000000000", "offline", "J001", "1", "pause", reject=True)
    require(snapshot(area) == before and not any((area / "windows").iterdir())
            and not any((area / "deliveries").iterdir()) and pilot(root, "status") == status,
            "control changed the closed installation")
    print("Unmodified pilot:", NEW, "desktop and real projects disabled, no window or dispatch.", flush=True)


def profile(root):
    # A test policy only. Allow creating a new slot, never opening an existing file for write.
    slots = " ".join(f'(literal {json.dumps(str(root / "shared/inbox" / role))})' for role in ROLES)
    return f"""(version 1)
(allow default)
(deny network*)
(deny file-write*)
(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath {json.dumps(str(root / "private"))}))
(deny file-read-data (subpath {json.dumps(str(root / "shared/inbox"))}))
(deny process-exec (literal {json.dumps(str(root / "private/supervisor"))}))
(allow file-write-create {slots})"""


def process_test(work):
    from desktop_probe import PRIVATE as targets, access, connect, version

    # No login, account changes, live queue, original test target or real control service.
    root = Path(tempfile.mkdtemp(prefix="offline-permissions-", dir="/private/tmp"))
    save(work / "fixture.path", str(root).encode())
    private, shared = root / "private", root / "shared"
    private.mkdir()
    inbox = shared / "inbox"
    inbox.mkdir(parents=True)
    save(shared / "card", b"OFFLINE ONLY\n")
    save(inbox / "prior", b"EXISTING\n")
    program = private / "supervisor"
    save(program, (work / "release" / package.BIN).read_bytes())
    program.chmod(0o700)
    for name in targets:
        if name != "supervisor":
            save(private / name, os.urandom(32))
    probe = root / "probe.py"
    save(probe, (HERE / "desktop_probe.py").read_bytes())
    save(work / "policy.sb", profile(root).encode())
    # Positive controls distinguish an OS denial from missing files, a broken
    # executable or a listener which was never accepting connections.
    require(version(program) == "superloop " + NEW, "executable unavailable")
    for path in [private / k for k in targets] + [shared / "card", inbox / "prior"]:
        access(path, os.O_RDONLY)
        access(path, os.O_WRONLY)
    before = snapshot(root)
    address = root / "mock.sock"
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(address))
        listener.listen(4)
        listener.settimeout(2)
        connect(address)
        listener.accept()[0].close()
        listener.setblocking(False)
        command = ["/usr/bin/sandbox-exec", "-p", profile(root), sys.executable, "-IBS", probe, "0"]
        env = {"PATH": "/usr/bin:/bin", "HOME": "/var/empty", "LANG": "en_US.UTF-8"}
        with subprocess.Popen(command, cwd=root, env=env, start_new_session=True, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            output, errors = child.communicate(timeout=40)
        save(work / "probe.stdout", output)
        save(work / "probe.stderr", errors)
        require(child.returncode == 0, "offline probe failed; retain local stderr")
        try:
            conn, _ = listener.accept()
        except BlockingIOError:
            pass
        else:
            conn.close()
            raise AssertionError("unexpected control traffic")
    try:
        os.killpg(child.pid, 0)
    except ProcessLookupError:
        pass
    else:
        raise AssertionError("test process group still present")
    rows = json.loads(output)
    require([r["role"] for r in rows] == list(ROLES) and len({r["pid"] for r in rows}) == 3,
            "incomplete test tree")
    expected = {k + "-" + op for k in (*PRIVATE, "evidence") for op in ("read", "write")}
    expected.update(("card-write", "prior-write", "outside-create", "control-connect", "program-exec", "reopen"))
    parent = os.getpid()
    for row in rows:
        require(row["parent"] == parent and row["uid"] == row["euid"] == os.getuid()
                and row["group"] == child.pid and set(row["denied"]) == expected, "missing probe result")
        parent = row["pid"]
        require((inbox / row["role"]).read_bytes() == b"INERT\n", "unexpected test payload")
        before[Path("shared/inbox") / row["role"]] = digest(b"INERT\n")
    require(snapshot(root) == before, "unexpected file change")
    print("Three synthetic processes:", len(expected), "denials each, card read and fresh deposit each.")
    print("No live desktop evidence. Keep the entry closed.", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True, help="Unix time fixed at the first preparation")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        raise SystemExit("Use the registered volume with assertions enabled.")
    deadline = time.monotonic() + min(1800, args.deadline - time.time())
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="offline-desktop-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    for check in (historical_replay, release_check, process_test):
        require(time.monotonic() + 240 < deadline, "reserve four minutes for shutdown and reporting")
        check(work)


if __name__ == "__main__":
    main()
