"""#7 internal-volume installation acceptance. Only fresh, disposable macOS copies."""

from argparse import ArgumentParser
from dataclasses import replace
import errno
import json
from multiprocessing import get_context
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_baseline import CURRENT
from offline_recovery import ROOT, check_release, selected
from protected_runtime import source_binding
from protected_fs import Refused, directory, inventory
import internal_install as install
from internal_install import ENV, PROGRAM_DIR, READY, STATE_DIR, TEMP, ReleasePins, Staging

PINS = ReleasePins(CURRENT.version, CURRENT.bundle, CURRENT.manifest)
POLICY = """(version 1)
(allow default)
(deny network*)
(deny file-write*)
(deny file-read* (subpath "/Users") (subpath "/Volumes"))"""


def refused(fn):
    try:
        fn()
    except (Refused, OSError):
        return
    raise AssertionError("expected refusal")


class ProbeHarness:
    worker_name = "internal_install_probe.py"
    modules = ("internal_install.py", "protected_fs.py")

    def __init__(self, work, end, source):
        self.work, self.end, self.source = work, end, source
        self.blob = (ROOT / CURRENT.archive).read_bytes()
        self.probes = self.launches = 0
        self.bootstrap = Path(tempfile.mkdtemp(prefix="internal-bootstrap-", dir=TEMP))
        self.worker = self.bootstrap / self.worker_name
        with directory(self.bootstrap) as fd:
            for path in (HERE / self.worker.name, *(ROOT / "packaging" / m for m in self.modules)):
                install.create(fd, path.name, path.read_bytes(), 0o400)
            os.fchmod(fd, 0o500)
            self.scripts = inventory(fd, os.fstat(fd).st_dev)
        self.save("bootstrap", self.bootstrap)

    def save(self, label, data):
        with (self.work / label).open("x") as f:
            print(data, file=f)

    def reserve(self):
        if time.monotonic() + 360 >= self.end:
            raise TimeoutError("reserve six minutes for verification and reporting")

    def fresh(self, label):
        self.reserve()
        stage = Staging.fresh()
        assert stage.disk.uuid != self.source[0] and stage.disk.device != self.source[1]
        self.save(label + ".path", stage.root)
        return stage

    def run(self, cwd, command, request=b"", extra=None, *, policy=POLICY):
        self.reserve()
        with directory(self.bootstrap) as fd:
            assert inventory(fd, os.fstat(fd).st_dev) == self.scripts
        with subprocess.Popen(["/usr/bin/sandbox-exec", "-p", policy, *command],
                              cwd=cwd, start_new_session=True, env={**ENV, **(extra or {})},
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            out, err = p.communicate(request, timeout=10)
        try:
            os.killpg(p.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("child process group survived")
        self.save(f"{self.probes:03}-{self.launches:03}.json", json.dumps(dict(
            pid=p.pid, exit=p.returncode, out=out.decode(), err=err.decode())))
        assert not err, err[-300:]
        return p.returncode, out.strip()


class Trial(ProbeHarness):
    def ready(self, label):
        stage = self.fresh(label)
        pin = stage.install(PINS, self.blob)
        return stage, pin

    def verify(self, stage, pin, *, accept=False, extra=None, fields=None):
        self.probes += 1
        disk = stage.disk
        request = json.dumps(dict(root=stage.root_id, pin=pin, **(fields or {}),
                                  volume=[disk.uuid.hex(), disk.device, disk.flags])).encode()
        status, message = self.run(stage.root, [sys.executable, "-IBS", self.worker], request, extra)
        if not accept:
            assert status == 2 and message != b"verified", (status, message)
            return message.decode()
        assert (status, message) == (0, b"verified"), (status, message)
        stage.verify(pin)
        self.launches += 1
        program = stage.root / PROGRAM_DIR
        result = self.run(program, [program / PINS.executable, "--version"])
        assert result == (0, ("superloop " + PINS.version).encode())
        stage.verify(pin)
        assert not (program / "var").exists()

    def normal(self):
        stage, pin = self.ready("valid")
        self.verify(stage, pin, accept=True)
        self.verify(stage, pin, accept=True)
        refused(lambda: stage.install(PINS, self.blob))
        stage.verify(pin)
        assert {p.name for p in (stage.root / STATE_DIR).iterdir()} == set(install.STATE_NAMES)
        print("Fresh install and two cold version checks passed. Overwrite refused.", flush=True)

    def concurrent(self):
        stage = self.fresh("concurrent")
        context = get_context("fork")

        def attempt(channel):
            channel.send("ready")
            assert channel.poll(10) and channel.recv() == "start"
            try:
                pin = stage.install(PINS, self.blob)
            except FileExistsError:
                pin = None
            except Refused as error:
                assert str(error) == "installation root not empty"
                pin = None
            channel.send(pin)
            channel.close()

        children = []
        try:
            for _ in range(2):
                parent, child = context.Pipe()
                worker = context.Process(target=attempt, args=(child,))
                worker.start()
                child.close()
                children.append((worker, parent))
            for _, channel in children:
                assert channel.poll(10) and channel.recv() == "ready"
            for _, channel in children:
                channel.send("start")
            pins = []
            for worker, channel in children:
                assert channel.poll(10)
                pins.append(channel.recv())
                worker.join(timeout=10)
                assert worker.exitcode == 0
        finally:
            for worker, channel in children:
                channel.close()
                worker.join(timeout=12)
                assert not worker.is_alive()
                worker.close()
        pin, = [p for p in pins if p is not None]
        self.verify(stage, pin, accept=True)
        print("Two installer processes, one registration.", flush=True)

    def no_service(self):
        stage, pin = self.ready("inspection-only")
        for fields in ({"action": "start"}, {"state": "elsewhere"}, {"progress": "current"}):
            assert self.verify(stage, pin, fields=fields) == "unexpected launch argument"
        assert self.verify(stage, pin, extra={"HOME": str(stage.root)}) == "unexpected environment"
        assert (stage.root / PROGRAM_DIR / "boot.json").read_bytes() == install.BOOT
        stage.verify(pin)
        print("Client action, storage path, progress and changed HOME refused.", flush=True)

    def registration(self):
        stage = self.fresh("invalid")
        for pins, blob in ((PINS, self.blob[:-1]), (replace(PINS, manifest="0" * 64), self.blob),
                           (replace(PINS, version="wrong"), self.blob)):
            refused(lambda: stage.install(pins, blob))
            assert not os.listdir(stage.root)
        d = stage.disk
        for other in (replace(d, uuid=bytes(16)), replace(d, device=-1),
                      replace(d, flags=d.flags | 0x200000), replace(d, flags=d.flags | 1),
                      replace(d, flags=d.flags | 4), replace(d, flags=d.flags & ~0x1000)):
            refused(lambda: replace(stage, disk=other).install(PINS, self.blob))
            assert not os.listdir(stage.root)
        for present, code in ((True, 0), (False, errno.EACCES), (False, 0)):
            refused(lambda: install._no_acl(present, code))
        print("Pre-write: 3 package, 6 volume and 3 synthetic ACL refusals.", flush=True)

    def interrupts(self):
        for point in ("program", "state", "marker"):
            stage = self.fresh("cut-" + point)
            make, create = install._new_dir, install.create

            def mkdir(fd, name):
                make(fd, name)
                if (point, name) in (("program", "private"), ("state", "queue")):
                    os._exit(75)

            def write(fd, name, data, mode=0o600):
                create(fd, name, data, mode)
                if point == "marker" and name == READY:
                    os._exit(75)

            pid = os.fork()
            if pid == 0:
                try:
                    with patch.object(install, "_new_dir", mkdir), patch.object(install, "create", write):
                        stage.install(PINS, self.blob)
                finally:
                    os._exit(76)
            _, status = os.waitpid(pid, 0)
            assert os.waitstatus_to_exitcode(status) == 75
            assert (stage.root / READY).exists() == (point == "marker")
            assert (stage.root / PROGRAM_DIR / PINS.executable).is_file()
            assert self.verify(stage, None) == "missing launcher pin"
            self.verify(stage, "0" * 64)
            refused(lambda: stage.install(PINS, self.blob))
            print("Held interrupted installation:", point, flush=True)

    def drift(self):
        other, foreign_pin = self.ready("other")
        retained = Path(tempfile.mkdtemp(prefix="internal-kept-", dir=TEMP))
        self.save("kept.path", retained)
        for case, expected in {
            "foreign": "untrusted registration", "missing": "missing launcher pin",
            "environment": "unexpected environment", "receipt": "untrusted registration",
            "program": "installation drift", "boot": "installation drift",
            "dependency": "installation drift", "alias": "file type or alias",
            "program-parent": "installation drift", "state-parent": "installation drift",
            "link": ("OSError", "NotADirectoryError"), "queue": "installation drift",
            "prior-data": "private state already in use", "permissions": "fixture owner or mode",
        }.items():
            stage, pin = self.ready(case)
            root, program, data = stage.root, stage.root / PROGRAM_DIR, stage.root / STATE_DIR
            # The fixture owner simulates changes only inside the disposable installation.
            saved = retained / case
            extra = None
            if case == "foreign":
                pin = foreign_pin
            elif case == "missing":
                pin = None
            elif case == "environment":
                extra = {"PYTHONPATH": str(root)}
            elif case == "receipt":
                path = root / READY
                path.rename(saved)
                path.write_bytes(saved.read_bytes())
                path.chmod(0o400)
            elif case == "alias":
                saved.hardlink_to(program / PINS.executable)
            elif case in ("program", "boot", "dependency"):
                name = dict(program=PINS.executable, boot=Path("boot.json"),
                            dependency=Path("extensions/phase3-24c/verifier.py"))[case]
                path = program / name
                path.parent.chmod(0o700)
                path.rename(saved)
                path.write_bytes(saved.read_bytes() if case == "program" else b"changed")
                path.chmod(0o500 if case == "program" else 0o400)
                path.parent.chmod(0o500)
            elif case in ("program-parent", "state-parent"):
                branch = program if case == "program-parent" else data
                before = branch.stat()
                branch.parent.rename(saved)
                branch.parent.mkdir()
                # Darwin requires write permission on the moved directory when
                # changing its parent. Restore fixture modes before the check.
                moved = saved / branch.name
                moved.chmod(0o700)
                moved.rename(branch)
                branch.chmod(before.st_mode & 0o777)
                assert os.path.samestat(before, branch.stat())
                assert branch.stat().st_mode == before.st_mode
            elif case == "link":
                (data / "ledger").rename(saved)
                (data / "ledger").symlink_to(other.root / STATE_DIR / "ledger")
            elif case == "queue":
                (data / "queue").rename(saved)
                (data / "queue").mkdir()
            elif case == "prior-data":
                (data / "evidence/unexpected").write_bytes(b"unrecognized")
            elif case == "permissions":
                (data / "ledger").chmod(0o750)
            reason = self.verify(stage, pin, extra=extra)
            assert reason in ((expected,) if isinstance(expected, str) else expected), (case, reason)
            print("Refused before execution:", case, reason, flush=True)
        other.verify(foreign_pin)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", required=True, type=int)
    remaining = parser.parse_args().deadline - time.time()
    if (not __debug__ or not 360 < remaining <= 1800 or selected != CURRENT or ROOT != Path.cwd()
            or sys.version_info[:2] != (3, 14) or sys.platform != "darwin"
            or os.getuid() != os.geteuid() or not os.getuid()):
        parser.error("Use original deadline, pinned +4.3, unprivileged macOS and Python 3.14.")
    end = time.monotonic() + remaining
    os.umask(0o077)
    source = source_binding(ROOT)
    original = check_release()
    work = Path(tempfile.mkdtemp(prefix="internal-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    try:
        trial = Trial(work, end, source)
        trial.normal()
        trial.registration()
        trial.interrupts()
        trial.concurrent()
        trial.no_service()
        trial.drift()
        print("Read-only probes:", trial.probes, "version checks:", trial.launches, flush=True)
    finally:
        assert source_binding(ROOT) == source and check_release() == original


if __name__ == "__main__":
    main()
