"""#7 whole-image rollback drill with an independent, test-only checkpoint source."""

from argparse import ArgumentParser
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_baseline import CURRENT
from offline_protected import TEMP, put
from offline_recovery import ROOT, check_release, selected
from offline_restart import Restart, durable
from protected_store import directory, fingerprint
from restart_fixture import ENV, encode
from rollback_probe import inventory_digest, measure


class Witness:
    """The independent coordinator retains a high-water mark outside the images.

    A restarted coordinator without that mark cannot enroll from local files.
    This does not implement a hardware counter or a remote trust service.
    """

    def __init__(self, parent, case, *, reconnect=False):
        self.base = parent / case
        if not reconnect:
            self.base.mkdir()
        else:
            assert self.base.is_dir()
        self.provisioning = not reconnect
        self.head = None
        self.held = False

    def publish(self, root):
        # Only the driver provisioning a known reference image can advance this.
        assert self.provisioning and root.name == self.base.name and not self.held
        assert not (self.base / "hold").exists()
        history = self.history() if self.head is not None else []
        assert history is not None
        mark = measure(root)
        assert mark not in history
        raw = encode(dict(case=root.name, history=history + [mark]))
        seq = len(history) + 1
        durable(self.base, str(seq), raw)
        self.head = seq, sha256(raw).digest()
        return mark

    def history(self):
        if self.head is None:
            return None
        seq, digest = self.head
        try:
            raw = (self.base / str(seq)).read_bytes()
        except OSError:
            return None
        if sha256(raw).digest() != digest:
            return None
        return json.loads(raw)["history"]

    def reply(self, request):
        assert set(request) == {"case", "nonce"} and request["case"] == self.base.name
        held = self.held or (self.base / "hold").exists()
        return encode(dict(**request, held=held, head=self.history()))

    def isolate(self):
        self.held = True
        if not (self.base / "hold").exists():
            durable(self.base, "hold", b"stop\n")


def move_image(root, image, *, restore=False):
    """Swap complete fixture objects while preserving the original inodes."""
    paths = {"installation": root}
    for name in ("registry", "authority", "vault", "proof"):
        paths[name] = root.parent / name / root.name
    if not restore:
        image.mkdir()
    for key, path in paths.items():
        source, target = (image / key, path) if restore else (path, image / key)
        assert not target.exists()
        source.rename(target)


def second_generation(root, device):
    """Advance a freshly provisioned, still empty fixture without changing its case name."""
    parent = root.parent
    record = parent / "registry" / root.name
    anchor = parent / "authority" / root.name
    new = encode(dict(json.loads(record.read_bytes()), generation=2))
    record.write_bytes(new)
    dbpath = parent / "vault" / root.name / "witness.sqlite"
    with closing(sqlite3.connect(dbpath)) as db:
        assert db.execute("SELECT count(*) FROM capture").fetchone() == (0,)
        db.execute("UPDATE enrollment SET pin=?", (sha256(new).hexdigest(),))
        db.commit()
    with directory(record.parent) as fd:
        mark = fingerprint(fd, root.name, device)
    anchor.write_bytes(encode(dict(json.loads(anchor.read_bytes()), generation=2, record=mark)))


class Rollback(Restart):
    def __init__(self, work, end):
        super().__init__(work, end)
        self.outside = Path(tempfile.mkdtemp(prefix="offline-witness-", dir=TEMP))
        put(work / "witness.path", str(self.outside).encode())
        self.images = self.root / "images"
        self.images.mkdir()
        put(self.root / "bootstrap/rollback_probe.py", (HERE / "rollback_probe.py").read_bytes())
        self.probes = 0
        self.nonces = set()

    def check(self, root, witness, expected, *, response=None, change=None):
        self.reserve()
        self.probes += 1
        before = inventory_digest(root)
        policy = f"""(version 1)
(allow default)
(deny network*)
(deny file-write*)
(deny file-read* (subpath "/Users") (subpath "/Volumes")
    (subpath {json.dumps(str(self.outside))}) (subpath {json.dumps(str(self.images))}))"""
        command = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS",
                   self.root / "bootstrap/rollback_probe.py"]
        reply = b""
        try:
            with subprocess.Popen(command, cwd=root, env=ENV, start_new_session=True, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as proc:
                if not select.select([proc.stdout], [], [], 10)[0]:
                    raise TimeoutError("no challenge")
                line = proc.stdout.readline(512)
                if line == b"unverified\n":
                    # Invalid local evidence can stop the probe before it requests a checkpoint.
                    request = None
                    out, err = proc.communicate(timeout=10)
                    out = line + out
                else:
                    request = json.loads(line)
                    assert request["nonce"] not in self.nonces
                    self.nonces.add(request["nonce"])
                    reply = witness.reply(request)
                    if change is not None:
                        change()
                        before = inventory_digest(root)
                    if response is not None:
                        reply = response
                    out, err = proc.communicate(reply, timeout=10)
            put(self.work / f"check-{self.probes:03}.json", encode(dict(case=root.name, pid=proc.pid,
                challenge=request, out=out.decode(), err=err.decode(), code=proc.returncode)))
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                pass
            else:
                raise AssertionError("probe group survived")
            assert proc.returncode == 0 and err == (b"version only\n" if expected == "current" else b""), err[-300:]
            actual = out.decode().strip()
            assert before == inventory_digest(root), "read-only gate changed the image"
        except BaseException:
            witness.isolate()
            raise
        if actual != "current":
            witness.isolate()
        assert actual == expected, (root.name, actual, expected)
        return reply

    def cross_generation(self, *, control=False):
        label = "cross"
        root = self.enroll(label)
        witness = Witness(self.outside, root.name)
        assert self.invoke(root, "r1") == dict(saved=1, replay=False)
        old = witness.publish(root)
        if not control:
            self.check(root, witness, "current")
        move_image(root, self.images / "old")
        self.enroll(label)
        second_generation(root, self.approved.device)
        assert self.invoke(root, "r1") == dict(saved=1, replay=False)
        new = witness.publish(root)
        if not control:
            self.check(root, witness, "current")
        move_image(root, self.images / "new")
        move_image(root, self.images / "old", restore=True)
        assert measure(root) == old != new
        if control:
            # Both snapshots were already confirmed. This never attempts to recover an old request.
            result = self.invoke(root)
            assert result == dict(saved=1, recovered=0) and measure(root) == old
            print("Local-only gap: original full enrollment and one confirmed slot still accepted.")
            return
        self.check(root, witness, "stale")
        move_image(root, self.images / "rejected")
        move_image(root, self.images / "new", restore=True)
        assert measure(root) == new
        self.check(root, witness, "held")
        print("Cross-generation: exact old image caught, newer image still held.")

    def same_generation(self, kind, *, control=False):
        root = self.enroll(kind)
        witness = Witness(self.outside, root.name)
        db = self.root / "vault" / root.name / "witness.sqlite"
        proof = self.root / "proof" / root.name
        saved = self.images / kind
        saved.mkdir()
        if kind == "pending":
            self.invoke(root, "r1", "after-witness")
        elif kind != "empty":
            assert self.invoke(root, "r1") == dict(saved=1, replay=False)
        old = witness.publish(root)
        put(saved / "old.sqlite", db.read_bytes())
        if kind == "pending":
            assert self.invoke(root) == dict(saved=1, recovered=1)
        else:
            slot = "r1" if kind == "empty" else "r2"
            assert self.invoke(root, slot)["replay"] is False
        new = witness.publish(root)
        put(saved / "new.sqlite", db.read_bytes())
        if not control:
            self.check(root, witness, "current")
        # Unchanged artifacts retain their identities. Move only the later additions aside.
        slot = "r2" if kind == "shorter" else "r1"
        (proof / slot).rename(saved / "proof")
        if kind != "pending":
            (root / "private" / slot).rename(saved / "data")
        db.write_bytes((saved / "old.sqlite").read_bytes())
        assert measure(root) == old != new
        if control:
            assert kind == "shorter"
            assert self.invoke(root) == dict(saved=1, recovered=0) and measure(root) == old
            print("Local-only gap: one of two slots disappeared without a local inconsistency.")
            return
        self.check(root, witness, "stale")
        self.check(root, witness, "held")
        print("Same generation held before any reconciliation:", kind)

    def unavailable(self):
        # Even a complete, locally valid and formerly accepted snapshot cannot
        # supply its own expected checkpoint after an outage or a coordinator loss.
        for label, expected in (("missing", "no-evidence"), ("damaged", "no-evidence"),
                                ("lost-coordinator", "no-evidence"), ("replay", "unbound"),
                                ("offline", "no-evidence"), ("truncated", "unverified"),
                                ("newer", "unrecognized"), ("drift", "unstable")):
            root = self.enroll(label)
            witness = Witness(self.outside, root.name)
            assert self.invoke(root, "r1") == dict(saved=1, replay=False)
            witness.publish(root)
            previous = self.check(root, witness, "current")
            checkpoint = witness.base / "1"
            response = change = None
            if label == "missing":
                checkpoint.rename(witness.base / "unavailable")
            elif label == "damaged":
                checkpoint.write_bytes(b"invalid")
            elif label == "lost-coordinator":
                witness = Witness(self.outside, root.name, reconnect=True)
            elif label == "replay":
                response = previous
            elif label == "offline":
                response = b""
            elif label == "truncated":
                response = b"{"
            elif label == "newer":
                # This newer local state was never published to the independent source.
                assert self.invoke(root, "r2") == dict(saved=2, replay=False)
            elif label == "drift":
                def change():
                    (root / "public/card").write_bytes(b"changed during check")
            self.check(root, witness, expected, response=response, change=change)
            # A new supervisor instance has no cached decision, and still sees the separate hold.
            self.check(root, Witness(self.outside, root.name, reconnect=True), "held")
            print("No automatic admission:", label, expected, flush=True)

    def lost_all_copies(self):
        # Preserve an earlier coherent set including its on-disk checkpoint copy.
        label = "lost-all"
        root = self.enroll(label)
        witness = Witness(self.outside, root.name)
        assert self.invoke(root, "r1") == dict(saved=1, replay=False)
        old = witness.publish(root)
        self.check(root, witness, "current")
        move_image(root, self.images / "old-set")
        mirror = self.outside / "old-set"
        witness.base.rename(mirror)
        witness.base.mkdir()
        durable(witness.base, "1", (mirror / "1").read_bytes())

        self.enroll(label)
        second_generation(root, self.approved.device)
        assert self.invoke(root, "r2") == dict(saved=1, replay=False)
        witness.publish(root)
        self.check(root, witness, "current")
        self.check(root, witness, "no-evidence", response=b"")
        assert (witness.base / "hold").is_file()

        move_image(root, self.images / "held-set")
        move_image(root, self.images / "old-set", restore=True)
        witness.base.rename(self.outside / "held-set")
        mirror.rename(witness.base)
        assert not (witness.base / "hold").exists()
        assert measure(root) == old == json.loads((witness.base / "1").read_bytes())["history"][-1]
        # The old checkpoint matches perfectly. A new coordinator has no independent
        # current reference, so it must refuse to bootstrap from that copy.
        fresh = Witness(self.outside, root.name, reconnect=True)
        self.check(root, fresh, "no-evidence")
        self.check(root, Witness(self.outside, root.name, reconnect=True), "held")
        print("All stored copies reverted, prior isolation marker lost, no trusted head: isolated again.")

    def missing_registration(self):
        root = self.enroll("lost-registration")
        witness = Witness(self.outside, root.name)
        assert self.invoke(root, "r1") == dict(saved=1, replay=False)
        witness.publish(root)
        record = self.root / "registry" / root.name
        saved = self.images / "missing-registration"
        record.rename(saved)
        self.check(root, witness, "unverified")
        saved.rename(record)
        self.check(root, witness, "held")
        print("Missing registration refused before challenge, then held after restoration.")

    def external_rollback(self):
        root = self.enroll("mirror")
        witness = Witness(self.outside, root.name)
        assert self.invoke(root, "r1") == dict(saved=1, replay=False)
        old = witness.publish(root)
        reply = self.check(root, witness, "current")
        db = self.root / "vault" / root.name / "witness.sqlite"
        snapshot = db.read_bytes()
        assert self.invoke(root, "r2") == dict(saved=2, replay=False)
        witness.publish(root)
        self.check(root, witness, "current")
        # Roll back the entire local image AND the disk copy of the independent
        # checkpoint. The mock external coordinator still expects the later head.
        put(self.images / "mirror-new.sqlite", db.read_bytes())
        db.write_bytes(snapshot)
        (root / "private/r2").rename(self.images / "mirror-request")
        (self.root / "proof" / root.name / "r2").rename(self.images / "mirror-proof")
        assert measure(root) == old
        (witness.base / "2").rename(witness.base / "withdrawn")
        assert witness.history() is None and json.loads(reply)["head"] == [old]
        self.check(root, witness, "no-evidence")
        (witness.base / "withdrawn").rename(witness.base / "2")
        self.check(root, witness, "held")
        print("Checkpoint copy also rewound: missing current evidence. Restoring it did not clear hold.")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True)
    parser.add_argument("--control", action="store_true", help="reproduce the local-only evidence gap")
    args = parser.parse_args()
    remaining = args.deadline - time.time()
    if (not __debug__ or not 300 < remaining <= 1800 or selected != CURRENT or ROOT != Path.cwd()
            or sys.platform != "darwin" or not os.getuid() or os.getuid() != os.geteuid()):
        parser.error("Require original deadline, pinned +4.3 and an unprivileged macOS user.")
    end = time.monotonic() + remaining
    os.umask(0o077)
    original = check_release()
    work = Path(tempfile.mkdtemp(prefix="rollback-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    try:
        trial = Rollback(work, end)
        trial.cross_generation(control=args.control)
        trial.same_generation("shorter", control=args.control)
        if not args.control:
            trial.same_generation("empty")
            trial.same_generation("pending")
            trial.external_rollback()
            trial.lost_all_copies()
            trial.missing_registration()
            trial.unavailable()
        print("Fixture workers:", trial.count, "read-only probes:", trial.probes)
    finally:
        assert check_release() == original


if __name__ == "__main__":
    main()
