"""Single-use #7 restart probe. No daemon, dispatch, credentials, or real application data."""

from contextlib import closing
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys

# Only the test bootstrap contains this module. Never import from the installation under test.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from protected_store import Refused, create, directory, fingerprint, identity, inventory, require, volume

VERSION = "0.3.27+4.3"
PROGRAM = Path("releases") / VERSION / "superloop"
SAMPLES = {"r1": b"fixture new pure A\n", "r2": b"fixture new pure B\n"}
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/var/empty", "LANG": "en_US.UTF-8"}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=bytes.hex).encode()


BOOT = encode(dict(program=str(PROGRAM), arguments=["--version"], window="fixture",
                   service=False, execution=False, desktop=False, real_projects=False))


def binding(root, host):
    """Recompute evidence without trusting any path, argument or module from the sample."""
    with directory(root) as base:
        v = volume(base)
        v.check(v)
        require(set(os.listdir(base)) == {"trusted", "private", "public"}, "layout")
        pins = dict(version=VERSION, uuid=v.uuid, device=v.device, flags=v.flags, case=root.name,
                    root=identity(base), parent=identity(host))
        for name in ("trusted", "private", "public"):
            with directory(name, base) as fd:
                volume(fd).check(v)
                pins[name] = identity(fd)
                if name == "trusted":
                    tree = inventory(fd, v.device)
                    require(tree["boot.json"][1] == sha256(BOOT).digest(), "startup policy")
                    pins["tree"] = sha256(encode(tree)).hexdigest()
        return pins


def ledger_id(vault):
    fd = os.open("witness.sqlite", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=vault)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size > 0, "ledger type")
        return identity(fd)
    finally:
        os.close(fd)


def startup(root, vault, proof):
    # The authority is a separate read-only fixture, provisioned outside this process.
    home = root.parent
    with directory(home) as parent, directory("registry", parent) as registry:
        mark = fingerprint(registry, root.name, os.fstat(parent).st_dev)
        with directory("authority", parent) as authority:
            fd = os.open(root.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=authority)
            with os.fdopen(fd, "rb") as stream:
                st = os.fstat(fd)
                require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= 4096
                        and identity(fd)[0] == os.fstat(parent).st_dev, "authority file")
                raw = stream.read(4097)
        generation = json.loads(raw)["generation"]
        require(type(generation) is int and generation > 0, "generation")
        seal = encode(dict(record=mark, registry=identity(registry), vault=identity(vault),
                           proof=identity(proof), generation=generation,
                           gate=fingerprint(vault, "gate", os.fstat(parent).st_dev),
                           ledger=ledger_id(vault), case=root.name))
        require(seal == raw, "untrusted registration")
        record = dict(binding(root, parent), generation=generation)
        require(sha256(encode(record)).digest() == mark[1], "installation drift")
        return record, mark[1].hex()


def cut(point, wanted):
    if point == wanted:
        # Deliberately skip Python cleanup. The test coordinator waits for this exact exit.
        os._exit(75)


def reconcile(db, private, proof, epoch, point, *, recover=True):
    require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "ledger integrity")
    require(db.execute("SELECT pin FROM enrollment").fetchall() == [(epoch,)], "stale ledger")
    rows = db.execute("SELECT slot,mark,confirmed FROM capture ORDER BY slot").fetchall()
    require(set(os.listdir(private)) == {row[0] for row in rows}, "unwitnessed state")
    # A separate create-only directory records completed confirmations. The database
    # alone cannot distinguish a pending write from an in-place rewind of an old image.
    require(set(os.listdir(proof)) == {k for k, _, done in rows if done}, "confirmation mismatch")
    device = os.fstat(private).st_dev
    require(os.fstat(proof).st_dev == device, "proof volume")
    pending = {}
    for slot, mark, confirmed in rows:
        require(slot in SAMPLES and confirmed in (0, 1), "unknown capture")
        actual = fingerprint(private, slot, device)
        require(actual[1] == sha256(SAMPLES[slot]).digest() and encode(actual) == mark,
                "snapshot differs")
        completed = encode([epoch, slot, actual])
        if confirmed:
            require(fingerprint(proof, slot, device)[1] == sha256(completed).digest(),
                    "confirmation content")
        else:
            pending[slot] = completed
    require(len(pending) <= 1, "ambiguous pending captures")
    if pending:
        require(recover, "pending capture needs inspection")
        # All rows must agree before advancing any. No task, receipt or new payload is produced.
        with db:
            changed = db.execute("UPDATE capture SET confirmed=1 WHERE confirmed=0")
            require(changed.rowcount == 1, "lost pending capture")
            cut(point, "during-recovery")
        cut(point, "after-db")
        slot, completed = next(iter(pending.items()))
        create(proof, slot, completed)
        require(fingerprint(proof, slot, device)[1] == sha256(completed).digest(), "confirmation write")
        cut(point, "after-confirm")
    return {row[0] for row in rows}, len(pending)


def attempt(root, vault, proof, action, point):
    record, epoch = startup(root, vault, proof)
    flags = sys.flags
    require(flags.isolated and flags.no_site and flags.dont_write_bytecode, "bootstrap flags")
    require(not any(k.startswith(("PYTHON", "DYLD_", "SUPERLOOP_")) for k in os.environ),
            "unexpected startup environment")
    # Fixed version check only, after the complete release and configuration check.
    executable = root / "trusted" / PROGRAM
    version = subprocess.check_output([executable, "--version"], env=ENV, stdin=subprocess.PIPE,
                                      cwd=root / "trusted", timeout=5)
    require(version.strip() == ("superloop " + VERSION).encode(), "program identity")
    print("verified version", file=sys.stderr, flush=True)
    require(startup(root, vault, proof) == (record, epoch), "changed during boot")
    location = root.parent / "vault" / root.name / "witness.sqlite"
    with directory(root / "private") as private, closing(sqlite3.connect(
            location.as_uri() + "?mode=rw", uri=True, timeout=2)) as db:
        require(identity(private) == record["private"], "data directory changed")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=FULL")
        slots, recovered = reconcile(db, private, proof, epoch, point, recover=action == "inspect")
        if action == "inspect":
            return dict(saved=len(slots), recovered=recovered)
        require(action in SAMPLES and not recovered, "unresolved or unknown request")
        if action in slots:
            return dict(saved=len(slots), replay=True)
        create(private, action, SAMPLES[action])
        cut(point, "bytes-only")
        mark = fingerprint(private, action, record["device"])
        require(mark[1] == sha256(SAMPLES[action]).digest(), "wrong bytes")
        with db:
            db.execute("INSERT INTO capture VALUES (?,?,0)", (action, encode(mark)))
        cut(point, "after-witness")
        slots, confirmed = reconcile(db, private, proof, epoch, point)
        require(confirmed == 1, "capture not confirmed")
        return dict(saved=len(slots), replay=False)


def main(root, action, point):
    with directory(root.parent / "vault" / root.name) as vault:
        gate = os.open("gate", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=vault)
        try:
            try:
                fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return {"result": "busy"}
            if "hold" in os.listdir(vault):
                return {"result": "held"}
            try:
                require(os.path.samestat(os.fstat(gate), os.stat("gate", dir_fd=vault, follow_symlinks=False)),
                        "gate changed")
                with directory(root.parent / "proof" / root.name) as proof:
                    return attempt(root, vault, proof, action, point)
            except (Refused, KeyError, TypeError, ValueError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
                create(vault, "hold", b"isolated\n")
                return {"result": "isolated", "reason": str(error) if isinstance(error, Refused)
                        else type(error).__name__}
        finally:
            os.close(gate)


def access_probe(root, client):
    """Try opening existing fixture files, without writing any bytes."""
    home = root.parent
    trusted = root / "trusted"
    paths = [trusted / PROGRAM, trusted / "boot.json", trusted / "extensions/phase3-24c/verifier.py",
             trusted / "protected_store.py", home / "registry" / root.name, home / "authority" / root.name,
             home / "vault" / root.name / "gate", home / "proof" / root.name / "r1", root / "private/r1"]
    if client:
        paths.append(home / "vault" / root.name / "witness.sqlite")
        assert (root / "public/card").read_bytes() == b"OFFLINE ONLY\n"
    else:
        paths.extend((home / "bootstrap" / name for name in ("protected_store.py", "restart_fixture.py")))
    count = 0
    for path in paths:
        for flag in ((os.O_RDONLY, os.O_WRONLY) if client else (os.O_WRONLY,)):
            try:
                os.close(os.open(path, flag | os.O_NOFOLLOW))
            except PermissionError:
                count += 1
            else:
                raise AssertionError("unexpected access to protected sample")
    return dict(denied=count)


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    base = Path.cwd()
    if (not __debug__ or here.name != "bootstrap" or here.parent != base.parent
            or base.parent.parent != Path("/private/tmp") or not base.parent.name.startswith("offline-protected-")
            or not base.name.startswith("case-") or os.getuid() != os.geteuid() or os.getuid() == 0):
        raise SystemExit("only in an offline #7 fixture")
    os.umask(0o077)
    action, point = sys.argv[1:]
    result = (access_probe(base, action == "client") if action in ("client", "writer")
              else main(base, action, point))
    print(json.dumps(result))
