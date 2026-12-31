"""#7 integration drill on disposable, independently pinned +4.3 copies."""

from argparse import ArgumentParser
from copy import copy
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_arbiter_log import DurableArbiter
from offline_baseline import CURRENT
from offline_history import Harness
from offline_partition import commit
from offline_peer import inventory, record
from offline_protected import CONFIG, TEMP, Trial, put, refused
from offline_recovery import ROOT, check_release, package, selected
from protected_runtime import Location, ProtectedArbiter, Witness, source_binding
from protected_store import directory, identity, volume
from restart_fixture import BOOT, ENV, PROGRAM


class Staging(Trial):
    def __init__(self, work, end, source):
        super().__init__(work, end)
        self.source = source
        self.checks = 0
        self.independent = Path(tempfile.mkdtemp(prefix="progress-", dir=TEMP))
        put(work / "progress.path", str(self.independent).encode())
        with directory(self.root) as fd:
            volume(fd).check(self.approved)
            self.parent = identity(fd)
        # Only fixed release files and an inert launch policy cross the volume boundary.
        self.files = {**CURRENT.files(ROOT, package.ASSETS), CONFIG: BOOT}
        self.pins = {p: (0o500 if p == PROGRAM else 0o400, sha256(data).digest())
                     for p, data in self.files.items()}

    def layout(self, label):
        assert source_binding(ROOT) == self.source
        with directory(self.root) as fd:
            volume(fd).check(self.approved)
            assert identity(fd) == self.parent
        return super().layout(label)


class Run:
    def __init__(self, staging, label):
        staging.reserve()
        self.label = label
        self.staging = staging
        self.root = staging.layout("nested/parent" if label == "parent" else label)
        self.location = Location(ROOT, staging.source, self.root, staging.approved, staging.pins)
        evidence = staging.work / label
        evidence.mkdir()
        self.h = Harness(evidence, staging.end, private=self.location.private)
        self.authority = Witness(staging.independent / label, self.location)
        self.installation, self.site, self.head, _ = self.open().enroll(label)

    def open(self):
        return ProtectedArbiter(self.h, self.location, self.authority)

    def append(self, label):
        self.head = commit(self.h, self.open(), self.label, self.installation, label)

    def read(self, result="current", held=False):
        self.h.check(self.open(), self.installation, self.site, group=self.label,
                     expect=result, expect_held=held)

    def blocked(self, reason):
        before = inventory(self.location.private)
        head = self.authority.head
        decision = self.h.blocked(self.open(), self.label, self.installation,
                                  self.site, self.head, self.label)
        assert decision == "held" and self.authority.failure == reason, self.authority.failure
        self.read("unknown", True)
        assert inventory(self.location.private) == before and self.authority.head == head

    def finish(self):
        self.staging.checks += self.h.serial
        print(self.label, self.h.serial, "checks", self.authority.failure or "completed", flush=True)


def normal(staging):
    run = Run(staging, "normal")
    # Execute the verified copy with no service, working directory inheritance or dispatch.
    with run.authority.access(run.location, write=False):
        trusted = run.root / "trusted"
        policy = '(version 1)(allow default)(deny network*)(deny file-write*)(deny file-read* (subpath "/Volumes"))'
        version = subprocess.check_output(["/usr/bin/sandbox-exec", "-p", policy,
                                           trusted / PROGRAM, "--version"], cwd=trusted,
                                          env=ENV, stdin=subprocess.DEVNULL, timeout=5)
        assert version.strip() == ("superloop " + CURRENT.version).encode()
    run.append("second")
    run.read()
    next_site, binding = run.open().prepare_handover(run.installation, "successor")
    row = record(run.installation, 3, "third", generation=2)
    result, = run.h.run_workers(run.open(), run.label, [
        dict(site=run.site, old=run.head, new=row, next_binding=binding)])
    assert result["decision"] == "appended"
    run.site, run.head = next_site, row
    run.read()
    run.append("fourth")
    run.read()
    assert run.authority.head.serial == 5
    run.finish()


def competition(staging):
    run = Run(staging, "competition")
    first, second = [record(run.installation, 2, label) for label in ("first", "second")]
    results = run.h.run_workers(run.open(), run.label, [
        dict(site=run.site, old=run.head, new=row) for row in (first, second)])
    assert [r["decision"] for r in results] == ["appended", "conflict"]
    assert run.open().states[run.installation]["rows"] == [run.head, first]
    run.read(held=True)
    assert run.h.blocked(run.open(), run.label, run.installation, run.site, first,
                         "after-conflict") == "held"
    run.finish()


def stale_writer(staging):
    run = Run(staging, "superseded")
    # Two loaders saw the same authority. A later caller must recheck after locking.
    prior = copy(run.authority)
    run.append("winner")
    current, run.authority = run.authority, prior
    run.blocked("independent progress unavailable")
    assert (prior.path / "hold").is_file()
    run.authority = current
    run.blocked("isolated")
    run.finish()


def joint_rollback(staging, *, with_witness=False):
    run = Run(staging, "all-copies" if with_witness else "joint")
    run.append("second")
    before = inventory(run.location.private)
    old = run.head
    run.append("third")
    run.append("fourth")
    # Move only new files out. All old bytes, path names, directory and file
    # identities remain exactly as they were at the second accepted record.
    retained = staging.root / ("retained-" + run.label)
    retained.mkdir()
    moved = []
    for rel in inventory(run.location.private).keys() - before.keys():
        src = run.location.private / rel
        assert src.is_file()
        backup = retained / str(len(moved))
        src.rename(backup)
        moved.append((src, backup))
    assert len(moved) == 8
    run.head = old
    # A fresh witness must not adopt an existing site as its initial state.
    refused(lambda: Witness(staging.independent / "substitute", run.location))
    assert not (staging.independent / "substitute").exists()
    reason = "progress mismatch"
    if with_witness:
        for serial in (3, 4):
            for suffix in ("intent", "commit"):
                path = run.authority.path / f"{serial}.{suffix}"
                path.rename(retained / path.name)
                moved.append((path, retained / path.name))
        reason = "independent progress unavailable"
    run.blocked(reason)  # First operation after restore is a write.
    for path, backup in moved:
        backup.rename(path)
    run.blocked(reason)  # No automatic release on returning current bytes.
    run.finish()


def faults(staging):
    for label in ("missing", "lost-pin", "reverted-witness", "interrupted", "after-site", "journal", "node"):
        run = Run(staging, label)
        run.append("second")
        w = run.authority
        expected = "independent progress unavailable"
        if label == "missing":
            w.path.rename(staging.independent / "unavailable")
            expected = "FileNotFoundError"
        elif label == "lost-pin":
            w.head = None
        elif label == "reverted-witness":
            for suffix in ("intent", "commit"):
                (w.path / f"2.{suffix}").rename(staging.independent / f"saved.{suffix}")
        elif label in ("interrupted", "after-site"):
            # Stop before or after the durable site change, without a witness commit.
            pid = os.fork()
            if pid == 0:
                try:
                    with w.access(run.location, write=True):
                        if label == "after-site":
                            DurableArbiter(run.h, "protected").prepare_handover(run.installation, "cut")
                        os._exit(78)
                finally:
                    os._exit(79)
            _, status = os.waitpid(pid, 0)
            assert os.waitstatus_to_exitcode(status) == 78
            assert (w.path / "3.intent").exists() and not (w.path / "3.commit").exists()
            assert (run.location.private / "arbiters/protected/entries/00000003").exists() == (
                label == "after-site")
        else:
            path = (run.location.private / "arbiters/protected/entries/00000002"
                    if label == "journal" else run.site / "node/history/2")
            path.rename(staging.root / (label + "-saved"))
            expected = "progress mismatch"
        run.blocked(expected)
        if label == "missing":
            (staging.independent / "unavailable").rename(w.path)
            run.blocked(expected)
        run.finish()


def placement(staging):
    source = staging.source
    with directory(ROOT) as fd:
        origin = volume(fd)
    refused(lambda: Location(ROOT, source, ROOT, origin, staging.pins), "source cannot host runtime")
    root = staging.layout("wrong-binding")
    refused(lambda: Location(ROOT, (*source[:-1], -1), root, staging.approved, staging.pins),
            "source changed")
    for bad in (replace(staging.approved, device=-1), replace(staging.approved, uuid=bytes(16)),
                replace(staging.approved, flags=staging.approved.flags | 0x200000)):
        refused(lambda: Location(ROOT, source, root, bad, staging.pins), "volume changed")
    assert not any((root / "private").iterdir())
    print("Registration: original, wrong source, target device, UUID and flags refused.", flush=True)

    for label in ("substitute", "program", "startup", "parent"):
        run = Run(staging, label)
        if label == "parent":
            # Move the same installation into an identically named, new parent.
            old = staging.root / "old-parent"
            run.root.parent.rename(old)
            run.root.parent.mkdir()
            (old / label).rename(run.root)
            expected = "parent changed"
        elif label == "substitute":
            (run.root / "public").rename(staging.root / "original-public")
            (run.root / "public").mkdir()
            expected = "directory changed"
        else:
            rel = PROGRAM if label == "program" else CONFIG
            path = run.root / "trusted" / rel
            path.rename(staging.root / ("old-" + label))
            put(path, staging.files[rel] if label == "program" else b"{}", staging.pins[rel][0])
            expected = "program or config changed"
        run.blocked(expected)
        run.finish()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", required=True, type=int)
    remaining = parser.parse_args().deadline - time.time()
    if (not __debug__ or not 360 < remaining <= 1800 or selected != CURRENT or ROOT != Path.cwd()
            or sys.version_info[:2] != (3, 14) or sys.platform != "darwin"
            or os.getuid() != os.geteuid() or not os.getuid()):
        parser.error("Use the original deadline, +4.3, non-root macOS and Python 3.14 with assertions.")
    end = time.monotonic() + remaining
    os.umask(0o077)
    pinned = source_binding(ROOT)
    original = check_release()
    work = Path(tempfile.mkdtemp(prefix="protected-runtime-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    try:
        staging = Staging(work, end, pinned)
        normal(staging)
        competition(staging)
        stale_writer(staging)
        joint_rollback(staging)
        joint_rollback(staging, with_witness=True)
        faults(staging)
        placement(staging)
        print("Finished", staging.checks, "process checks. No service or desktop access.")
    finally:
        assert source_binding(ROOT) == pinned and check_release() == original


if __name__ == "__main__":
    main()
