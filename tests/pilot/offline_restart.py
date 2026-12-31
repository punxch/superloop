"""Offline #7 enrollment and process restart drill on an unmodified +4.3 fixture."""

from argparse import ArgumentParser
from contextlib import closing
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_baseline import CURRENT
from offline_protected import CONFIG, DEPENDENCY, Trial, put
from offline_recovery import ROOT, check_release, selected
from protected_store import create, directory, fingerprint, identity
from restart_fixture import BOOT, ENV, PROGRAM, SAMPLES, binding, encode, ledger_id


def durable(parent, name, data):
    with directory(parent) as fd:
        create(fd, name, data)


class Restart(Trial):
    def __init__(self, work, end):
        super().__init__(work, end)
        self.files[CONFIG] = BOOT
        self.pins[CONFIG] = (0o400, sha256(BOOT).digest())
        self.count = 0
        for name in ("bootstrap", "registry", "authority", "vault", "proof"):
            (self.root / name).mkdir()
        # This separate test bootstrap stands in for an administrator-provisioned launcher.
        put(self.root / "bootstrap/protected_fs.py", self.files[Path("protected_fs.py")])
        for name in ("protected_store.py", "restart_fixture.py"):
            put(self.root / "bootstrap" / name, (HERE / name).read_bytes())

    def enroll(self, label, **simulated):
        root = self.layout("case-" + label)
        self.open(root)  # Compare all package bytes and modes against the external release pins first.
        with directory(self.root) as parent:
            record = binding(root, parent)
        record.update(simulated)
        raw = encode(dict(record, generation=1))
        registry = self.root / "registry"
        durable(registry, root.name, raw)
        vault = self.root / "vault" / root.name
        vault.mkdir()
        proof = self.root / "proof" / root.name
        proof.mkdir()
        durable(vault, "gate", b"single-writer")
        with closing(sqlite3.connect(vault / "witness.sqlite")) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE enrollment(pin TEXT NOT NULL)")
            db.execute("CREATE TABLE capture(slot TEXT PRIMARY KEY, mark BLOB NOT NULL, "
                       "confirmed INTEGER NOT NULL CHECK(confirmed IN (0,1)))")
            db.execute("INSERT INTO enrollment VALUES (?)", (sha256(raw).hexdigest(),))
            db.commit()
        with directory(registry) as records, directory(vault) as fd, directory(proof) as done:
            seal = dict(record=fingerprint(records, root.name, self.approved.device),
                        registry=identity(records), vault=identity(fd),
                        proof=identity(done), generation=1,
                        gate=fingerprint(fd, "gate", self.approved.device), ledger=ledger_id(fd),
                        case=root.name)
            os.fsync(fd)
        durable(self.root / "authority", root.name, encode(seal))
        return root

    def invoke(self, root, action="inspect", point="none", *, launch=True, extra=None):
        self.reserve()
        self.count += 1
        vault = self.root / "vault" / root.name
        proof = self.root / "proof" / root.name
        targets = [folder / slot for folder in (proof, root / "private") for slot in SAMPLES]
        targets.append(vault / "hold")
        slots = " ".join(f"(literal {json.dumps(str(path))})" for path in targets)
        policy = f"""(version 1)
(allow default)
(deny network*)
(deny file-read* (subpath "/Users") (subpath "/Volumes"))
(deny file-write*)"""
        if action == "client":
            hidden = [root / "trusted", root / "private", vault, proof, self.root / "registry",
                      self.root / "authority"]
            policy += "\n(deny file-read* " + " ".join(f"(subpath {json.dumps(str(p))})" for p in hidden) + ")"
        else:
            policy += f"""
(allow file-write* (literal {json.dumps(str(vault / 'witness.sqlite'))})
                   (literal {json.dumps(str(vault / 'witness.sqlite-journal'))}))
(allow file-write-create {slots})"""
        command = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS",
                   self.root / "bootstrap/restart_fixture.py", action, point]
        with subprocess.Popen(command, cwd=root, start_new_session=True, env={**ENV, **(extra or {})},
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
            out, err = worker.communicate(timeout=20)
        put(self.work / f"{self.count:03}.json", encode(dict(case=root.name, action=action, point=point,
            pid=worker.pid, code=worker.returncode, out=out.decode(), err=err.decode())))
        try:
            os.killpg(worker.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("worker group still active")
        assert err == (b"verified version\n" if launch else b""), (root.name, self.count, err[-300:])
        if point != "none":
            assert worker.returncode == 75 and not out, (point, worker.returncode)
            return None
        assert worker.returncode == 0
        return json.loads(out)

    def startup_cases(self):
        for label in ("boot", "binary", "verifier", "dependency", "extra", "symlink", "environment",
                      "registry", "replacement", "missing", "volume", "device", "ownership", "data-dir"):
            wrong = dict(volume=dict(uuid=bytes(16)), device=dict(device=-1),
                         ownership=dict(flags=self.approved.flags | 0x200000))
            root = self.enroll(label, **wrong.get(label, {}))
            if label not in wrong:
                assert self.invoke(root) == dict(saved=0, recovered=0)
            trusted, record = root / "trusted", self.root / "registry" / root.name
            backup = self.root / ("original-" + label)
            extra, reason = {}, "installation drift"
            if label in ("boot", "binary", "verifier", "dependency", "symlink"):
                name = dict(boot=CONFIG, binary=PROGRAM, verifier=DEPENDENCY,
                            dependency=Path("protected_store.py"), symlink=DEPENDENCY)[label]
                path = trusted / name
                path.rename(backup)
                if label == "symlink":
                    path.symlink_to(backup)
                    reason = "unexpected file type"
                elif label == "boot":
                    put(path, BOOT.replace(b"false", b"true"))
                    reason = "startup policy"
                else:
                    put(path, self.files[name] if label == "binary" else b"altered", self.pins[name][0])
            elif label == "environment":
                extra = {"PYTHONPATH": str(root / "public")}
                reason = "unexpected startup environment"
            elif label == "extra":
                put(trusted / "shadow.py", b"unexpected")
            elif label == "registry":
                record.write_bytes(b"{}")
                reason = "untrusted registration"
            elif label in ("replacement", "missing"):
                record.rename(backup)
                if label == "replacement":
                    put(record, backup.read_bytes(), 0o600)
                    reason = "untrusted registration"
                else:
                    reason = "FileNotFoundError"
            elif label == "data-dir":
                (root / "private").rename(backup)
                (root / "private").mkdir()
            result = self.invoke(root, launch=False, extra=extra)
            assert result == dict(result="isolated", reason=reason), (label, result)
            assert not os.listdir(root / "private")
            assert self.invoke(root, launch=False) == {"result": "held"}
            print("Stopped before version check:", label, flush=True)

    def older_registration(self):
        # Simulate a second approved enrollment on an empty fixture. The one-shot
        # receiver cannot change either the registration or its independent anchor.
        root = self.enroll("generation")
        assert self.invoke(root) == dict(saved=0, recovered=0)
        record = self.root / "registry" / root.name
        authority = self.root / "authority" / root.name
        vault = self.root / "vault" / root.name
        old = record.read_bytes()
        newer = encode(dict(json.loads(old), generation=2))
        record.write_bytes(newer)
        with closing(sqlite3.connect(vault / "witness.sqlite")) as db:
            db.execute("UPDATE enrollment SET pin=?", (sha256(newer).hexdigest(),))
            db.commit()
        with directory(record.parent) as parent:
            mark = fingerprint(parent, root.name, self.approved.device)
        authority.write_bytes(encode(dict(json.loads(authority.read_bytes()), generation=2, record=mark)))
        assert self.invoke(root) == dict(saved=0, recovered=0)
        record.write_bytes(old)
        assert self.invoke(root, launch=False) == dict(result="isolated", reason="untrusted registration")
        record.write_bytes(newer)
        assert self.invoke(root, launch=False) == {"result": "held"}
        print("Old valid registration refused. Restoring its successor did not clear isolation.")

    def rewind_cases(self):
        for label in ("rewind", "after-db", "missing-proof", "changed-proof"):
            root = self.enroll(label)
            vault = self.root / "vault" / root.name
            db = vault / "witness.sqlite"
            proof = self.root / "proof" / root.name / "r1"
            self.invoke(root, "r1", "after-witness")
            earlier = db.read_bytes()
            reason = "confirmation mismatch"
            if label == "after-db":
                self.invoke(root, point="after-db")
                assert not proof.exists() and rows(vault) == [("r1", 1)]
            else:
                assert self.invoke(root) == dict(saved=1, recovered=1)
                if label == "rewind":
                    put(self.work / "before-rewind.sqlite", db.read_bytes())
                    db.write_bytes(earlier)
                elif label == "missing-proof":
                    proof.rename(self.root / "saved-confirmation")
                else:
                    proof.write_bytes(b"invalid")
                    reason = "confirmation content"
            before = snapshot(root), rows(vault)
            assert self.invoke(root) == dict(result="isolated", reason=reason)
            assert self.invoke(root, launch=False) == {"result": "held"}
            assert before == (snapshot(root), rows(vault))
            print("Disagreement held:", label, flush=True)

    def restart_cases(self):
        root = self.enroll("restart")
        vault = self.root / "vault" / root.name
        assert self.invoke(root) == dict(saved=0, recovered=0)
        self.invoke(root, "r1", "after-witness")
        first = snapshot(root)
        assert rows(vault) == [("r1", 0)]
        with (vault / "gate").open("rb") as gate:
            fcntl.flock(gate, fcntl.LOCK_EX)
            assert self.invoke(root, launch=False) == {"result": "busy"}
        self.invoke(root, point="during-recovery")
        assert self.invoke(root) == dict(saved=1, recovered=1)
        assert self.invoke(root) == dict(saved=1, recovered=0)
        assert self.invoke(root, "r1") == dict(saved=1, replay=True)
        assert snapshot(root) == first and rows(vault) == [("r1", 1)]
        self.invoke(root, "r2", "after-witness")
        both = snapshot(root)
        assert rows(vault) == [("r1", 1), ("r2", 0)]
        self.invoke(root, point="after-confirm")
        assert self.invoke(root) == dict(saved=2, recovered=0)
        assert self.invoke(root, "r2") == dict(saved=2, replay=True)
        assert rows(vault) == [("r1", 1), ("r2", 1)] and both == snapshot(root)
        assert all((root / "private" / slot).read_bytes() == raw for slot, raw in SAMPLES.items())
        assert self.invoke(root, "writer", launch=False) == {"denied": 11}
        assert self.invoke(root, "client", launch=False) == {"denied": 20}
        assert self.invoke(root) == dict(saved=2, recovered=0) and both == snapshot(root)
        print("Restart: busy refused, rollback of interrupted recovery, post-commit reply loss, A/B stable.")
        print("Writer: 11 denials. Client: card read and 20 denials.")

    def held_cases(self):
        for label in ("orphan", "lost", "partial", "swapped", "linked", "unknown",
                      "lost-witness", "foreign-ledger", "prior-drift", "boot-drift"):
            root = self.enroll(label)
            vault = self.root / "vault" / root.name
            if label == "prior-drift":
                assert self.invoke(root, "r1") == dict(saved=1, replay=False)
            self.invoke(root, "r2", "bytes-only" if label == "orphan" else "after-witness")
            path = root / "private/r2"
            saved = self.root / ("old-" + label)
            reason = "unwitnessed state"
            if label in ("lost", "swapped"):
                path.rename(saved)
                if label == "swapped":
                    put(path, saved.read_bytes(), 0o600)
                    reason = "snapshot differs"
            if label == "partial":
                path.write_bytes(b"fixture")
                reason = "snapshot differs"
            if label == "linked":
                saved.hardlink_to(path)
                reason = "file type or alias"
            if label == "unknown":
                put(path.with_name("other"), b"unknown")
            if label in ("lost-witness", "foreign-ledger"):
                with closing(sqlite3.connect(vault / "witness.sqlite")) as db:
                    if label == "lost-witness":
                        db.execute("DELETE FROM capture")
                    else:
                        db.execute("UPDATE enrollment SET pin='foreign'")
                        reason = "stale ledger"
                    db.commit()
            if label == "prior-drift":
                path.with_name("r1").write_bytes(SAMPLES["r2"])
                reason = "snapshot differs"
            if label == "boot-drift":
                (root / "trusted" / CONFIG).rename(saved)
                put(root / "trusted" / CONFIG, b"{}")
                reason = "startup policy"
            before = snapshot(root), rows(vault)
            result = self.invoke(root, launch=label != "boot-drift")
            assert result == dict(result="isolated", reason=reason), (label, result)
            assert self.invoke(root, launch=False) == dict(result="held")
            assert before == (snapshot(root), rows(vault))
            print("Isolated without intake or progress:", label, flush=True)


def snapshot(root):
    return {p.name: (p.stat().st_ino, p.stat().st_mtime_ns, sha256(p.read_bytes()).digest())
            for p in (root / "private").iterdir()}


def rows(vault):
    with closing(sqlite3.connect((vault / "witness.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute("SELECT slot,confirmed FROM capture ORDER BY slot").fetchall()


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True)
    args = parser.parse_args()
    remaining = args.deadline - time.time()
    if (not __debug__ or not 300 < remaining <= 1800 or selected != CURRENT or ROOT != Path.cwd()
            or sys.platform != "darwin" or not os.getuid() or os.getuid() != os.geteuid()):
        parser.error("Require original deadline, pinned +4.3 and an unprivileged macOS user.")
    end = time.monotonic() + remaining
    os.umask(0o077)
    original = check_release()
    work = Path(tempfile.mkdtemp(prefix="restart-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    try:
        trial = Restart(work, end)
        trial.restart_cases()
        trial.older_registration()
        trial.rewind_cases()
        trial.startup_cases()
        trial.held_cases()
        print("New one-shot workers:", trial.count, flush=True)
    finally:
        assert check_release() == original


if __name__ == "__main__":
    main()
