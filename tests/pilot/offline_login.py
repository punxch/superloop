"""#12 offline simulation. Foreground pilot processes in disposable, empty installations only."""
from argparse import ArgumentParser
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from history_v2 import digest, inventory, raw, read, readonly
from login_fixture import Denied, Profile, changed_mode, substitute
from offline_concurrency import check_lock
from offline_migration import AREA, check_time, copy_files, save
from offline_orders import stop_time
from offline_recovery import NEW, OLD, ROOT, command, install, package, pilot, wait_for


def expect(reason, fn, *args):
    try:
        fn(*args)
    except Denied as error:
        assert str(error) == reason, (reason, str(error))
        return
    raise AssertionError("unexpected approval: " + reason)


def checks(profile, deadline):
    root = profile.root
    uid = os.geteuid()
    before = inventory(root / AREA)
    refusals = {}

    def refuse(case, reason, user=uid):
        check_time(deadline)
        expect(reason, profile.evaluate, case, user)
        assert not profile.revoked
        expect("already checked", profile.evaluate, case, user)
        refusals[case] = reason
        print(case, "refused, no retry", flush=True)

    refuse("disabled", "settings")
    profile.register()
    refuse("other-user", "user", uid + 1)
    with changed_mode(profile.prefs, 0o755):
        refuse("shared-directory", "private directory")
    with changed_mode(profile.entry, 0o644):
        refuse("public-config", "private settings")
    with changed_mode(profile.binary, 0o600):
        refuse("no-execute", "not executable")
    # Exercise denied syscalls against synthetic targets only.
    with changed_mode(profile.entry, 0):
        try:
            raw(profile.entry)
        except PermissionError:
            pass
        else:
            raise AssertionError("fixture readable")
    with changed_mode(root / AREA, 0o500):
        try:
            profile.evaluate("read-only", uid)
        except PermissionError:
            pass
        else:
            raise AssertionError("runtime writable")
    expect("already checked", profile.evaluate, "read-only", uid)
    print("Fixture read and write denied by OS", flush=True)

    offline = profile.work / "absent"
    profile.mount.rename(offline)
    try:
        refuse("missing-mount", "directory")
        profile.mount.symlink_to(offline, target_is_directory=True)
        try:
            refuse("link-mount", "directory")
        finally:
            profile.mount.rename(profile.work / "rejected-link")
        # Preserve the entire installation while changing only the enclosing directory identity.
        profile.mount.mkdir()
        (offline / "isolated").rename(root)
        try:
            refuse("same-name", "identity")
        finally:
            root.rename(offline / "isolated")
            profile.mount.rename(profile.work / "replacement")
    finally:
        offline.rename(profile.mount)
    expect("already checked", profile.evaluate, "missing-mount", uid)
    print("Late return did not restart the prior simulated session", flush=True)

    with substitute(profile.entry, b"{}", profile.work):
        refuse("config-drift", "settings")
        expect("settings", profile.revoke)
        assert raw(profile.entry) == b"{}"
    with substitute(profile.binary, b"not executable", profile.work):
        refuse("binary-drift", "binary")
    with substitute(profile.manifest, raw(profile.manifest) + b"\n", profile.work):
        refuse("manifest-drift", "manifest")
        assert not pilot(root, "doctor")["verified"]
    ctl = read(profile.control)
    with substitute(profile.control, json.dumps(ctl | {"manifest": "changed"}).encode(), profile.work):
        refuse("control-drift", "control")
        assert not pilot(root, "doctor")["verified"]

    for label, name in (("missing", None), ("unmounted", "unmounted-" + profile.work.name)):
        env = os.environ.copy()
        env.pop("SUPERLOOP_VOLUME", None)
        if name:
            env["SUPERLOOP_VOLUME"] = name
        report = json.loads(subprocess.check_output(command(root, "doctor"), cwd=root, env=env, timeout=10))
        assert not report["verified"] and not report["volume"]
        print("Release rejected volume:", label, flush=True)
    asset = root / "extensions/pilot/direct.py"
    with substitute(asset, b"# rejected fixture", profile.work):
        assert not pilot(root, "doctor")["verified"]
        assert "版本文件变化" in pilot(root, "start", reject=True)
    slot = root / "var/phase3-24c/slot"
    with slot.open("xb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert "已被占用" in pilot(root, "start", reject=True)
    check_lock(slot, False)
    assert inventory(root / AREA) == before and not any((root / AREA / "windows").iterdir())
    profile.evaluate("fresh-session", uid)
    profile.revoke()
    profile.revoke()
    expect("revoked", profile.evaluate, "withdrawn", uid)
    save(profile.work / "checks.json", json.dumps(refusals).encode())
    print("No windows. Refused asset drift and busy slot. Manual state restored", flush=True)


def owner(root, guard, folder, attempt):
    status = folder / "status.json"
    record = folder / f"owner-{attempt}"
    wait_for(guard, lambda: record.exists() and status.exists() and read(status)["open"]
             and read(status)["book"]["seq"] == attempt + 1)
    view = pilot(root, "status", folder.name)
    pid = view["pid"]
    assert view["open"] and view["installation"] == "running" and not view["book"]["jobs"]
    assert not view["book"]["active"] and view["book"]["launches"] == 0
    assert read(record) == read(folder / "supervisor.lock") == pid
    assert pid > 1 and pid != guard.pid and os.getpgid(pid) == os.getpgid(guard.pid) == guard.pid
    assert read(root / AREA / "control.json")["owner"] == guard.pid
    for path in (root / "var/phase3-24c/slot", folder / "supervisor.lock"):
        check_lock(path, True)
    return pid


@contextmanager
def foreground(root, log, *, fault=False):
    # Each guard gets its own process group and empty, private inbox. No shell or service manager.
    with log.open("xb") as errors:
        guard = subprocess.Popen(command(root, "start"), cwd=root, start_new_session=True,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors)
        try:
            opening = json.loads(guard.stdout.readline())
            w = opening["window"]
            assert re.fullmatch("P[A-Za-z0-9]{10}", w)
            assert opening["guard"] == guard.pid and opening["version"] == NEW
            yield guard, root / AREA / "windows" / w
        finally:
            try:
                ctl = read(root / AREA / "control.json")
                if guard.poll() is None and ctl["owner"] == guard.pid and ctl["window"]:
                    assert not pilot(root, "stop", ctl["window"])["open"]
            finally:
                guard.stdout.close()
                guard.wait(timeout=30)
        assert guard.returncode in ((0, 1) if fault else (0,))
        try:
            os.killpg(guard.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("guard process group survived")


def interrupt_empty(root, guard, folder, attempt):
    """Signal only the current empty worker attested by this private guard and its lock."""
    pid = owner(root, guard, folder, attempt)
    assert not any((folder / "inbox").iterdir()) and not any((folder / "requests").iterdir())
    assert guard.poll() is None and os.getpgid(pid) == guard.pid
    start = time.monotonic_ns()
    os.kill(pid, signal.SIGTERM)
    return start, dict(attempt=attempt, pid=pid, signal=signal.SIGTERM, exit=None)


def recover_empty(root, guard, folder, deadline):
    elapsed = []
    for attempt in range(2):
        check_time(deadline)
        start, expected = interrupt_empty(root, guard, folder, attempt)
        exit_file = folder / f"exit-{attempt}.json"
        wait_for(guard, exit_file.exists)
        assert read(exit_file) == expected
        assert not pilot(root, "status", folder.name)["open"]
        next_owner = folder / f"owner-{attempt+1}"
        wait_for(guard, next_owner.exists)
        ms = (time.monotonic_ns() - start) / 1_000_000
        assert ms >= 300 * (attempt + 1)
        assert owner(root, guard, folder, attempt + 1) != expected["pid"]
        elapsed.append(round(ms, 1))
    return elapsed


def audit(root, folder, restarts):
    w = folder.name
    status = pilot(root, "status", w)
    assert not status["open"] and status["installation"] == "stopped"
    assert not status["book"]["jobs"] and status["book"]["launches"] == 0
    assert not any((folder / "requests").iterdir()) and not any((folder / "inbox").iterdir())
    assert (folder / "STOP").is_file() and (folder / "closed.json").is_file()
    assert read(folder / f"exit-{restarts}.json") == dict(pid=status["pid"], attempt=restarts, exit=0, signal=None)
    assert len(list(folder.glob("owner-*"))) == len(list(folder.glob("exit-*.json"))) == restarts + 1
    for path in (root / "var/phase3-24c/slot", folder / "supervisor.lock"):
        check_lock(path, False)
    with readonly(folder / "queue.sqlite3") as db:
        assert [e[0] for e in db.execute("SELECT kind FROM events ORDER BY seq")] == (
            ["open"] + ["restart"] * restarts + ["close"])
        for table in ("requests", "attempts", "proofs", "receipts"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
    pin = pilot(root, "backup", w)
    assert not pin["receipts"] and not pin["unsettled"]
    assert pilot(root, "restore", w) == pin
    assert pilot(root, "restored", w) == read(folder / "status.json")
    assert inventory(root / AREA / "backups" / w) == inventory(root / AREA / "restored" / w)
    assert raw(root / AREA / "restored" / w / "queue.sqlite3") == raw(folder / "queue.sqlite3")


def lifecycle(profile, deadline):
    root = profile.root
    profile.register()
    after = inventory(profile.prefs)
    profile.evaluate("login", os.geteuid())
    report = pilot(root, "doctor")
    assert report["verified"] and report["volume"] and report["A"] and report["phase"] == "ready"
    assert not report["desktop"] and not report["real_projects"]
    check_time(deadline)
    with foreground(root, profile.work / "guard.log") as (guard, folder):
        owner(root, guard, folder, 0)
        assert "已有活动窗口" in pilot(root, "start", reject=True)
        assert list(folder.parent.iterdir()) == [folder]
        expect("already checked", profile.evaluate, "login", os.geteuid())
        print("Empty foreground window ready, duplicate instance rejected", flush=True)
        delays = recover_empty(root, guard, folder, deadline)
        print("Signal to replacement owner marker (ms):", delays, flush=True)
    audit(root, folder, 2)
    print("Same window recovered twice, stopped and restored, locks and process group gone", flush=True)
    profile.revoke()
    expect("revoked", profile.evaluate, "later-login", os.geteuid())
    assert len(list(folder.parent.iterdir())) == 1
    check_time(deadline)
    with foreground(root, profile.work / "manual.log") as (manual, second):
        assert folder != second
        owner(root, manual, second, 0)
        assert not pilot(root, "status", folder.name)["open"]
    audit(root, second, 0)
    final = inventory(profile.prefs)
    assert profile.before == final and list(after.keys() - final.keys()) == [profile.entry.name]
    state = dict(before=profile.before, simulated=after, after=final, elapsed_ms=delays,
                 windows=[folder.name, second.name], guard_groups=[guard.pid, manual.pid])
    save(profile.work / "result.json", json.dumps(state, sort_keys=True).encode())
    print("Revocation verified, explicit manual start/stop and restoration successful", flush=True)


def boundary(profile, deadline, part):
    root = profile.root
    profile.register()
    profile.evaluate("login", os.geteuid())
    during_delay = part == "stop-in-delay"
    count = 0 if during_delay else 2
    with foreground(root, profile.work / "guard.log", fault=True) as (guard, folder):
        w = folder.name
        delays = [] if during_delay else recover_empty(root, guard, folder, deadline)
        check_time(deadline)
        owner(root, guard, folder, count)
        prior_queue = digest(raw(folder / "queue.sqlite3"))
        start, expected = interrupt_empty(root, guard, folder, count)
        last_exit = folder / f"exit-{count}.json"
        if during_delay:
            wait_for(guard, last_exit.exists)
            assert not pilot(root, "stop", w)["open"]
            profile.revoke()
            assert (folder / "STOP").is_file() and not (folder / "owner-1").exists()
            print("STOP recorded before replacement at", round((time.monotonic_ns() - start) / 1e6, 1), "ms", flush=True)
        guard.wait(timeout=15)
        assert read(last_exit) == expected
    profile.revoke()
    expect("revoked", profile.evaluate, "another-login", os.geteuid())
    view = pilot(root, "status", w)
    assert not view["open"] and not view["book"]["jobs"] and view["book"]["launches"] == 0
    assert not any((folder / "requests").iterdir()) and not any((folder / "inbox").iterdir())
    for path in (root / "var/phase3-24c/slot", folder / "supervisor.lock"):
        check_lock(path, False)
    records = [read(p) for p in sorted(folder.glob("exit-*.json"))]
    assert len(records) == len(list(folder.glob("owner-*"))) <= 3
    assert all(read(folder / f"owner-{i}") == row["pid"] for i, row in enumerate(records))
    if not during_delay:
        assert len(records) == 3 and "两次重启上限" in (profile.work / "guard.log").read_text()
    report = dict(case=part, pid=guard.pid, guard_exit=guard.returncode, elapsed_ms=delays,
                  supervisor_exits=records, phase=view["installation"], public_open=view["open"],
                  stored_open=read(folder / "status.json")["open"], closure=(folder / "closed.json").is_file(),
                  fault_record=(folder / "quarantine.json").is_file(), prior_queue=prior_queue, jobs=0)
    save(profile.work / "result.json", json.dumps(report).encode())
    print(part, "worker exits:", len(records), "phase:", report["phase"], "intake closed, group gone", flush=True)


def check_quarantine(profile, ctl):
    root, w = profile.root, ctl["window"]
    area = root / AREA
    folder = area / "windows" / w
    original = inventory(folder)
    assert ctl["owner"] == 0 and not pilot(root, "status", w)["open"]
    assert "入口关闭" in pilot(root, "start", reject=True)
    results = {}
    for action, arg in (("backup", w), ("restore", w), ("rollback", w), ("switch", OLD)):
        result = subprocess.run(command(root, action, arg), cwd=root, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=30)
        save(profile.work / (action + ".log"), result.stdout + result.stderr)
        results[action] = result.returncode
        print(action, "accepted" if result.returncode == 0 else "refused", flush=True)
    assert inventory(folder) == original and not any((area / "deliveries").iterdir())
    assert not any((folder / "requests").iterdir())
    if any(results.values()):
        assert read(profile.control) == ctl
        assert not pilot(root, "status", w)["open"]
        raise RuntimeError("Recovery incomplete. Original isolated window retained without retry.")
    assert read(profile.control)["version"] == OLD and not pilot(root, "status", w, version=OLD)["open"]


def refusal_checks(profile, folder):
    """Challenge only the new test installation. Never touch a retained incident."""
    root = profile.root
    w = folder.name
    area = root / AREA
    before = inventory(area)
    rejected = profile.work / "rejected"
    rejected.mkdir()

    def refuse():
        pilot(root, "switch", OLD, reject=True)
        assert read(profile.control)["phase"] == "quarantined"
        assert not pilot(root, "status", w)["open"]

    with (folder / "supervisor.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        refuse()
    exits = sorted(folder.glob("exit-*.json"))
    previous = read(exits[0])
    assert previous["signal"] == signal.SIGTERM
    for i, (path, change) in enumerate((
        (folder / "quarantine.json", None),
        (folder / "owner-0", b"0"),
        (exits[0], None),
        (exits[0], json.dumps(previous | {"signal": int(signal.SIGKILL)}).encode()),
        (exits[-1], json.dumps(read(exits[-1]) | {"exit": 1, "signal": None}).encode()),
        (area / "restored" / w / "status.json", b"{}"),
        (area / "pins" / (w + ".rollback"), b"{}"),
    )):
        held = rejected / f"held-{i}"
        path.rename(held)
        try:
            if change is not None:
                save(path, change)
            refuse()
        finally:
            if path.exists():
                path.rename(rejected / f"input-{i}")
            held.rename(path)
    stop = folder / "STOP"
    if stop.exists():
        stop.rename(rejected / "held-stop")
        try:
            refuse()
        finally:
            (rejected / "held-stop").rename(stop)
    else:
        save(stop, b"")
        try:
            refuse()
        finally:
            stop.rename(rejected / "extra-stop")
    extra = folder / "inbox/unregistered.txt"
    save(extra, b"offline")
    try:
        refuse()
    finally:
        extra.rename(rejected / "inbox")
    assert before == inventory(area)
    print("10 inconsistent, missing or busy handovers refused; original fixtures restored", flush=True)


def verify_repair(profile, ctl, part):
    root, w = profile.root, ctl["window"]
    area = root / AREA
    folder = area / "windows" / w
    assert list((area / "windows").iterdir()) == [folder]
    report = read(profile.work / "result.json")
    assert report["phase"] == "quarantined" and report["guard_exit"] == 1
    assert not report["stored_open"] and not report["public_open"] and not report["closure"]
    assert report["fault_record"] and len(report["supervisor_exits"]) == (1 if part == "stop-in-delay" else 3)
    before = inventory(folder)
    marker = read(folder / "quarantine.json")
    assert marker["window"] == w and marker["exit"] == report["supervisor_exits"][-1]
    assert marker["queue"] == before["queue.sqlite3"] and marker["status"] == before["status.json"]
    status = read(folder / "status.json")
    with readonly(folder / "queue.sqlite3") as db:
        events = db.execute("SELECT kind,detail,snapshot FROM events ORDER BY seq").fetchall()
        assert [e[0] for e in events] == ["open"] + ["restart"] * (len(report["supervisor_exits"]) - 1) + ["close"]
        detail = json.loads(events[-1][1])
        assert not detail["clean"] and detail["guard_exit"]["exits"] == report["supervisor_exits"]
        assert detail["guard_exit"]["guard"] == report["pid"]
        assert detail["guard_exit"]["prior_queue"] == report["prior_queue"]
        assert detail["guard_exit"] == marker["pin"]["guard_exit"]
        assert detail["guard_exit"]["stopped"] == (part == "stop-in-delay")
        assert json.loads(events[-1][2]) == status["book"]
        for table in ("requests", "deliveries", "attempts", "jobs", "proofs", "receipts"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
    assert "入口关闭" in pilot(root, "start", reject=True)
    pilot(root, "activate", NEW, reject=True)
    pin = marker["pin"]
    assert pin["window"] == w and not pin["unsettled"] and not pin["reservations"] and not pin["receipts"]
    for _ in range(2):
        assert pilot(root, "backup", w) == pin == pilot(root, "restore", w)
        assert pilot(root, "restored", w) == status
        assert inventory(area / "backups" / w) == inventory(area / "restored" / w)
        for name in ("queue.sqlite3", "status.json"):
            assert raw(folder / name) == raw(area / "restored" / w / name)
        assert pilot(root, "rollback", w)["window"] == w
    print("Same quarantine, exact backup and restore, rollback registered twice", flush=True)
    refusal_checks(profile, folder)
    selected = pilot(root, "switch", OLD)["selected"]
    assert selected["version"] == OLD and selected["phase"] == "quarantined" and selected["window"] == w
    old = pilot(root, "status", w, version=OLD)
    assert old["installation"] == "quarantined" and not old["open"] and old["book"] == status["book"]
    pilot(root, "start", version=OLD, reject=True)
    pilot(root, "activate", OLD, version=OLD, reject=True)
    pilot(root, "switch", NEW, reject=True)
    assert inventory(folder) == before and read(profile.control) == selected
    print("Same-window read-only handover; reactivation and restart refused", flush=True)


def retained(work, source, deadline):
    """Read the original two incidents under their prior independent inventory.

    Restoring a file tree is deliberately separate from certifying a closed
    window. No command in this check can promote the copy into a live queue.
    """
    assert re.fullmatch("issue12-[A-Za-z0-9]{8}", source)
    prior = ROOT / "var" / source
    pins = read(prior / "faults.json")
    output = subprocess.check_output(
        ["cargo", "test", "--offline", "--locked", "-p", "superloop-adapters", "--lib",
         "--no-run", "--message-format=json"], cwd=ROOT, timeout=100)
    test, = [Path(item["executable"]) for line in output.splitlines()
             if (item := json.loads(line)).get("executable") and item["target"]["name"] == "superloop_adapters"]
    assert test.parent == ROOT / "target/debug/deps" and test.resolve() == test
    for part in ("stop-in-delay", "exhausted"):
        check_time(deadline)
        log = prior / (part + "1.log")
        assert digest(raw(log)) == pins[str(log)]
        name = raw(log).decode().splitlines()[0].split()[-1]
        assert re.fullmatch("offline-login-[a-z0-9_]{8}", name)
        site = ROOT / "var" / name
        prefix = str(site.relative_to(ROOT)) + "/"
        expected = {p[len(prefix):]: v for p, v in pins.items() if p.startswith(prefix)}
        assert inventory(site) == expected
        root = site / "stand-in/isolated"
        ctl = read(root / AREA / "control.json")
        assert ctl["phase"] == "quarantined" and ctl["owner"] == 0
        window = ctl["window"]
        assert re.fullmatch("P[A-Za-z0-9]{10}", window)
        folder = root / AREA / "windows" / window
        check_lock(root / "var/phase3-24c/slot", False)
        check_lock(folder / "supervisor.lock", False)
        assert raw(root / package.BIN) == raw(ROOT / package.BIN)
        assert read(site / "result.json")["case"] == part
        backup = work / "evidence" / window
        copy = work / "restored" / window
        copy_files(folder, backup)
        copy_files(backup, copy)
        assert inventory(copy) == inventory(folder)
        assert not any((copy / "requests").iterdir()) and not any((copy / "inbox").iterdir())
        assert (copy / "queue.sqlite3").stat().st_ino != (folder / "queue.sqlite3").stat().st_ino
        env = dict(os.environ, SUPERLOOP_TEST_RETAINED_WINDOW=str(copy))
        result = subprocess.run([test, "--exact", "pilot::switch::tests::unsealed_empty_window_is_not_a_handover"],
                                env=env, cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=25)
        save(work / (part + ".log"), result.stdout + result.stderr)
        assert result.returncode == 0 and b"1 passed" in result.stdout, result.stdout[-550:]
        assert inventory(site) == expected and inventory(copy) == inventory(backup)
        print(part, "original and restored evidence replayed; unsealed handover correctly refused", flush=True)


def run(work, part, deadline, candidate):
    check_time(deadline)
    assert NEW == "0.3.27+4.2" and os.geteuid() != 0
    original = raw(ROOT / AREA / "control.json")
    default = json.loads(original)
    assert default["version"] == NEW and default["phase"] == "ready" and not default["owner"] and not default["window"]
    root = work / "stand-in/isolated"
    root.mkdir(parents=True)
    install(root)
    assert raw(root / package.BIN) == raw(ROOT / package.BIN)
    assert digest(raw(root / package.REL / "manifest.json")) == default["manifest"]
    if candidate:
        # Only replace the executable inside the new private installation.
        binary = root / package.BIN
        manifest = root / package.REL / "manifest.json"
        index = read(manifest)
        compiled = (ROOT / "target/debug/superloop").read_bytes()
        staged = binary.with_suffix(".candidate")
        save(staged, compiled)
        staged.chmod(0o700)
        staged.replace(binary)
        index["files"][str(package.BIN)] = digest(compiled)
        manifest.write_text(json.dumps(index, sort_keys=True))
        assert pilot(root, "doctor")["verified"]
    assert pilot(root, "activate", NEW)["phase"] == "ready"
    profile = Profile(work)
    try:
        if part in ("checks", "lifecycle"):
            (checks if part == "checks" else lifecycle)(profile, deadline)
        else:
            boundary(profile, deadline, part)
    finally:
        assert raw(ROOT / AREA / "control.json") == original
        if profile.entry.exists():
            profile.revoke()
        ctl = read(profile.control)
        assert ctl["owner"] == 0
        if candidate and part in ("stop-in-delay", "exhausted") and sys.exception() is None:
            assert ctl["phase"] == "quarantined"
            verify_repair(profile, ctl, part)
        elif ctl["phase"] == "quarantined":
            check_quarantine(profile, ctl)
        else:
            assert ctl["phase"] in ("ready", "stopped")
            if ctl["window"]:
                assert pilot(root, "rollback", ctl["window"])["phase"] == "rolled_back"
            selected = pilot(root, "switch", OLD)
            assert selected["selected"]["version"] == OLD and selected["selected"]["phase"] == "rolled_back"
        for folder in (root / AREA / "windows").iterdir():
            status = pilot(root, "status", folder.name, version=OLD)
            assert not status["open"] and not status["book"]["jobs"]
        assert not any((root / AREA / "deliveries").iterdir())
        assert raw(ROOT / AREA / "control.json") == original
        print("Read-only rollback complete. Default unchanged.", flush=True)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--deadline", required=True, type=int, help="absolute Unix stop time for all attempts")
    parser.add_argument("--part", required=True, choices=["checks", "lifecycle", "stop-in-delay", "exhausted", "retained"])
    parser.add_argument("--prior", help="original local acceptance folder name under var, retained mode only")
    parser.add_argument("--candidate", action="store_true", help="use the local debug build only in a new installation")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        parser.error("require assertions and registered volume")
    if (args.part == "retained") != bool(args.prior) or (args.part == "retained" and not args.candidate):
        parser.error("use --prior only with --candidate --part retained")
    deadline = stop_time(args.deadline)
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="login-repair-" if args.candidate else "offline-login-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    if args.part == "retained":
        retained(work, args.prior, deadline)
    else:
        run(work, args.part, deadline, args.candidate)
