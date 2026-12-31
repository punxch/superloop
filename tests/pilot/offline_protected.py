"""#7 packaged control and isolated storage experiments. No real desktop or service."""

from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_baseline import CURRENT
from offline_recovery import ROOT, check_release, package, selected
from protected_store import Refused, Store, directory, volume

TEMP = Path("/private/tmp")
A, B = b"fixture new pure A\n", b"fixture new pure B\n"
CONFIG = Path("boot.json")
DEPENDENCY = Path("extensions/phase3-24c/verifier.py")


def put(path, data, mode=0o400):
    path.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_EXCL | os.O_CREAT, mode), "wb") as stream:
        stream.write(data)


def refused(action, reason=None):
    try:
        action()
    except Refused as error:
        if reason is not None:
            assert str(error) == reason
    else:
        raise AssertionError("expected a refusal")


class Trial:
    def __init__(self, work, end):
        self.work, self.end = work, end
        self.root = Path(tempfile.mkdtemp(prefix="offline-protected-", dir=TEMP))
        put(work / "fixture.path", str(self.root).encode())
        with directory(TEMP) as fd:
            self.approved = volume(fd)
        self.files = CURRENT.files(ROOT, package.ASSETS)
        self.files[CONFIG] = b'{"window":"fixture","service":false,"execution":false}\n'
        self.files[Path("protected_store.py")] = (HERE / "protected_store.py").read_bytes()
        self.files[Path("protected_fs.py")] = (ROOT / "packaging/protected_fs.py").read_bytes()
        for marker in ("project", "marker", "queue"):
            self.files[Path(marker)] = os.urandom(32)
        self.pins = {name: (0o500 if name == package.BIN else 0o400, sha256(data).digest())
                     for name, data in self.files.items()}

    def reserve(self):
        if time.monotonic() + 300 >= self.end:
            raise TimeoutError("reserve five minutes for cleanup and reporting")

    def layout(self, label):
        self.reserve()
        base = self.root / label
        for name in ("private", "trusted", "public"):
            (base / name).mkdir(parents=True)
        for rel, data in self.files.items():
            put(base / "trusted" / rel, data, self.pins[rel][0])
        put(base / "public/card", b"OFFLINE ONLY\n", 0o600)
        return base

    def open(self, root):
        return Store(root, self.approved, self.pins)

    def volumes(self):
        with directory(ROOT) as fd:
            original = volume(fd)
        assert original.uuid != self.approved.uuid and original.device != self.approved.device
        refused(lambda: original.check(self.approved))
        root = self.layout("volume")
        self.open(root)
        v = self.approved
        for other in (replace(v, uuid=original.uuid), replace(v, device=original.device),
                      replace(v, flags=v.flags | 0x200000), replace(v, flags=v.flags & ~0x1000),
                      replace(v, flags=v.flags | 1), replace(v, flags=v.flags | 4)):
            refused(lambda: Store(root, other, self.pins), "volume changed")
            if other.flags != v.flags:
                refused(lambda: other.check(other), "mount policy")
        refused(lambda: replace(v, uuid=bytes(16)).check(v), "volume id unavailable")
        print("Volumes: local ownership enforced, original refused, UUID/device/flags/absent ID refused.")

    def replacements(self):
        for label in ("root", "trusted", "private", "public", "symlink", "binary", "verifier",
                      "config", "same-bytes", "mode", "extra", "alias"):
            root = self.layout(label)
            trusted = root / "trusted"
            store = self.open(root)
            saved = self.root / ("original-" + label)
            if label in ("root", "trusted", "private", "public", "symlink"):
                target = root if label == "root" else root / ("private" if label == "symlink" else label)
                target.rename(saved)
                if label == "symlink":
                    target.symlink_to(saved, target_is_directory=True)
                elif label == "root":
                    self.layout(label)
                else:
                    target.mkdir()
            elif label == "extra":
                put(trusted / "unknown", b"unexpected")
            elif label == "alias":
                saved.hardlink_to(trusted / CONFIG)
            else:
                rel = {"verifier": DEPENDENCY, "config": CONFIG}.get(label, package.BIN)
                (trusted / rel).rename(saved)
                data = self.files[rel] if label in ("same-bytes", "mode") else b"changed"
                put(trusted / rel, data, 0o400 if label == "mode" else self.pins[rel][0])
                if label != "same-bytes":
                    refused(lambda: self.open(root), "untrusted initial installation")
            try:
                store.receive(store.peer, "r1", A)
            except Refused as error:
                assert str(error) in {"installation root changed", "directory changed",
                                      "program or config changed", "file type or alias"}
            except OSError as error:
                assert label == "symlink" and error.errno in (errno.ELOOP, errno.ENOTDIR)
            else:
                raise AssertionError(label)
            assert store.closed and not store.slots
            assert not any((root / "private").iterdir())
            refused(lambda: store.receive(store.peer, "r2", B), "closed")
            print("Held before intake:", label)

    def intake(self):
        store = self.open(self.layout("valid"))
        invalid = [b"", A + B, A.rstrip(), A + b"control", A + b"path", b"x" * 1025, A + b"\0",
                   b"expired new pure A\n", b"fixture stop\n", b"fixture new real A\n", A + b"uid"]
        for bad in invalid:
            refused(lambda: store.receive(store.peer, "r1", bad))
        refused(lambda: store.receive(object(), "r1", A))
        refused(lambda: store.receive(store.peer, "../r1", A))
        assert not any((store.root / "private").iterdir())
        payload = bytearray(A)
        assert store.receive(store.peer, "r1", payload) == "captured"
        payload[:] = B
        assert store.receive(store.peer, "r1", payload) == "conflict"
        assert store.receive(store.peer, "r2", A) == "conflict"
        assert store.receive(store.peer, "r1", A) == "replay"
        assert store.receive(store.peer, "r2", B) == "captured"
        assert [p.read_bytes() for p in sorted((store.root / "private").iterdir())] == [A, B]
        print("Intake: 13 malformed/unauthorized refused, 2 captures, 2 conflicts, 1 replay.")
        for label, messages, other in (("duplicate", (A, A), "replay"), ("conflict", (A, B), "conflict")):
            store = self.open(self.layout(label))
            ready = threading.Barrier(2, timeout=5)

            def submit(data):
                ready.wait()
                return store.receive(store.peer, "r1", data)

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(submit, messages))
            assert sorted(results) == ["captured", other] and len(store.slots) == 1
            assert (store.root / "private/r1").read_bytes() == messages[results.index("captured")]
            print("Concurrent intake:", label, "one capture")

    def faults(self):
        for label in ("interrupted", "missing", "edited", "linked"):
            store = self.open(self.layout(label))
            path = store.root / "private/r1"
            if label == "interrupted":
                try:
                    store.receive(store.peer, "r1", A, interrupt=True)
                except InterruptedError:
                    assert store.closed and not store.slots and path.read_bytes() == A
                else:
                    raise AssertionError("interruption not reached")
                refused(lambda: self.open(store.root), "initial state not empty")
            else:
                assert store.receive(store.peer, "r1", A) == "captured"
                if label == "missing":
                    path.rename(self.root / "saved-r1")
                elif label == "edited":
                    path.write_bytes(B)
                else:
                    (self.root / "other-name").hardlink_to(path)
                refused(lambda: store.receive(store.peer, "r2", B))
                assert store.closed
            refused(lambda: store.receive(store.peer, "r2", B), "closed")
            assert not (path.parent / "r2").exists()
            print("State held:", label)


def process_probes(trial):
    root = trial.layout("roles")
    trusted, data = root / "trusted", root / "private"
    probe = trial.root / "protected_probe.py"
    put(probe, (HERE / probe.name).read_bytes())
    enrolled = trial.open(root)
    for path in trial.files:
        assert (trusted / path).read_bytes() == trial.files[path]
    assert subprocess.check_output([trusted / package.BIN, "--version"], cwd=root, timeout=5).strip() == (
        "superloop " + CURRENT.version).encode()
    assert all(os.access(p, os.W_OK | os.X_OK) for p in (root, trusted, data, root / "public"))
    common = """(version 1)
(allow default)
(deny network*)
(deny file-write*)
(deny file-read* (subpath "/Users") (subpath "/Volumes"))"""
    client = common + f"""
(deny file-read* (subpath {json.dumps(str(trusted))}) (subpath {json.dumps(str(data))}))
(deny process-exec (subpath {json.dumps(str(trusted))}))"""
    def run(action, policy, request=None, cwd=root):
        trial.reserve()
        command = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS", probe, action]
        env = {"PATH": "/usr/bin:/bin", "HOME": "/var/empty", "LANG": "en_US.UTF-8"}
        with subprocess.Popen(command, cwd=cwd, start_new_session=True, env=env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as result:
            output, errors = result.communicate(json.dumps(request).encode(), timeout=30)
        put(trial.work / (action + ".out"), output)
        put(trial.work / (action + ".err"), errors)
        try:
            os.killpg(result.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("probe group still active")
        if action == "interrupt":
            assert result.returncode == 75 and not output and not errors
            return
        assert result.returncode == 0, "probe failed: see retained stderr"
        value = json.loads(output)
        rows = value["rows"] if action == "0" else [value]
        group, parent = rows[0]["group"], os.getpid()
        assert group == rows[0]["pid"] == result.pid and group > 1
        for row in rows:
            assert row["group"] == group
            if action != "read":
                assert row["uid"] == row["euid"] == os.getuid()
            if action == "0":
                assert row["parent"] == parent
                parent = row["pid"]
        return value

    sent = run("0", client)
    assert [(r["index"], r["denied"]) for r in sent["rows"]] == [(0, 21), (1, 21), (2, 21)]
    assert not os.listdir(data) and sent["messages"] == [A.decode(), B.decode()]
    with enrolled.checked():
        pass
    print("Client roles: 3 card reads, 63 denials, private directory untouched.")

    def receive(action, pin):
        spec = asdict(trial.approved)
        spec["uuid"] = trial.approved.uuid.hex()
        policy = common + f'\n(allow file-write* (subpath {json.dumps(str(pin.root / "private"))}))'
        request = dict(volume=spec, root=pin.root_id, dirs=pin.dirs,
                       pins={str(k): (mode, v.hex()) for k, (mode, v) in trial.pins.items()},
                       messages=sent["messages"])
        return run(action, policy, request, pin.root)

    result = receive("receive", enrolled)
    assert result["denied"] == 7 and result["captured"] == 2
    assert sorted(os.listdir(data)) == ["r1", "r2"]
    print("Receiver: 7 denials, 2 isolated snapshots.")
    put(root / "public/result", f"{result['captured']} captured, no dispatch\n".encode(), 0o600)
    assert run("read", client)["denied"] == 5
    assert [(data / k).read_bytes() for k in ("r1", "r2")] == [A, B]
    assert all((trusted / k).read_bytes() == v for k, v in trial.files.items())
    print("Reader: sanitized status, 5 denials, protected bytes unchanged.")
    fault = trial.layout("interrupted")
    receive("interrupt", trial.open(fault))
    assert sorted(os.listdir(fault / "private")) == ["r1"] and (fault / "private/r1").read_bytes() == A
    refused(lambda: trial.open(fault), "initial state not empty")
    print("Receiver exited after sync with no response. Unknown state blocked. All probe groups exited.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", required=True, type=int)
    parser.add_argument("--probes", action="store_true", help="run only temporary macOS process probes")
    args = parser.parse_args()
    remaining = args.deadline - time.time()
    if (not __debug__ or not 300 < remaining <= 1800 or selected != CURRENT or ROOT != Path.cwd()
            or sys.platform != "darwin" or os.getuid() != os.geteuid() or not os.getuid()):
        parser.error("Require original deadline, pinned +4.3, assertions and unprivileged macOS test user.")
    end = time.monotonic() + remaining
    os.umask(0o077)
    original = check_release()
    work = Path(tempfile.mkdtemp(prefix="protected-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    try:
        trial = Trial(work, end)
        if args.probes:
            process_probes(trial)
        else:
            trial.volumes()
            trial.replacements()
            trial.intake()
            trial.faults()
    finally:
        assert original == check_release()
    print("Offline fixtures only. No deployment or real desktop authority.", flush=True)


if __name__ == "__main__":
    main()
