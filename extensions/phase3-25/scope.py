import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import time
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2] / "var/phase3-25"
LIMIT = 65536
SOURCES = {"units.py", "returns.py"}
PYTHON = "/opt/homebrew/bin/python3.14"


class Rejected(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Rejected(reason)


def digest(body):
    return hashlib.sha256(body).hexdigest()


def create(path, record):
    with path.open("xb") as stream:
        stream.write(json.dumps(record, sort_keys=True).encode())
        stream.flush()
        os.fchmod(stream.fileno(), 0o400)
        os.fsync(stream.fileno())


def directory(path):
    require(ROOT in path.parents and path.resolve(strict=True) == path and path.is_dir(),
            "foreign_workspace")
    info = path.stat()
    return [str(path), info.st_dev, info.st_ino]


def read(path, lock=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if lock:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unsafe_file")
        body = stream.read(LIMIT + 1)
        require(len(body) <= LIMIT and info.st_size == len(body), "file_size")
        return body, dict(identity=[info.st_dev, info.st_ino, info.st_mode],
                          times=[info.st_mtime_ns, info.st_ctime_ns], sha256=digest(body))


def snapshot(repo, lock=False):
    result = {}
    for path in sorted(repo.iterdir()):
        require(not path.is_symlink(), "target_is_link")
        result[path.name] = read(path, lock)[1]
    return result


def active(vault):
    require(not any(os.path.lexists(vault / name) for name in ("cancel", "revoked")),
            "grant_revoked")
    require(not os.path.lexists(vault / "frozen.json"), "frozen")


def issue(repo: Path, vault: Path, job: str, files: list[str]) -> None:
    workspace, private = directory(repo), directory(vault)
    require(not repo.samefile(vault) and repo not in vault.parents and vault not in repo.parents,
            "foreign_workspace")
    require(isinstance(job, str) and 0 < len(job) <= 256, "job")
    require(1 <= len(files) <= 2 and len(set(files)) == len(files)
            and set(files) <= SOURCES, "path_not_allowed")
    active(vault)
    before = snapshot(repo)
    require(set(files) <= before.keys(), "missing_source")
    create(vault / "permit.json", dict(job=job, operation=uuid4().hex, workspace=workspace,
           private=private, files=files, before=before, expires=time.time() + 180))


SYNCED = b"S"
CONTINUE = b"C"
WRITER = f"SYNCED = {SYNCED!r}\nCONTINUE = {CONTINUE!r}\n" + r"""
import base64, fcntl, hashlib, json, os, stat, sys, time
spec = json.loads(sys.stdin.buffer.readline())
for name, flags in spec["probes"]:
    try:
        os.close(os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK))
    except PermissionError:
        continue
    sys.exit(2)
targets = []
for name, before, encoded in spec["edits"]:
    fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    s = os.fstat(fd)
    if not (stat.S_ISREG(s.st_mode) and s.st_nlink == 1
            and [s.st_dev, s.st_ino, s.st_mode] == before["identity"]
            and [s.st_mtime_ns, s.st_ctime_ns] == before["times"]
            and hashlib.sha256(os.read(fd, spec["limit"] + 1)).hexdigest() == before["sha256"]):
        sys.exit(3)
    targets.append((fd, base64.b64decode(encoded, validate=True)))
for fd, body in targets:
    if time.time() >= spec["expires"] or os.pwrite(fd, body, 0) != len(body):
        sys.exit(4)
    os.ftruncate(fd, len(body))
    os.fsync(fd)
    os.write(1, SYNCED)
    if os.read(0, 1) != CONTINUE:
        sys.exit(5)
"""


def write(repo, vault, permit, changes, check, proof, after_write):
    targets = " ".join(f'(literal {json.dumps(str(repo / f))})' for f in permit["files"])
    profile = f"""(version 1)
(allow default)
(deny network*)
(deny process-fork)
(deny file-write*)
(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath {json.dumps(str(ROOT))}))
(allow file-read* {targets})
(allow file-write-data {targets})"""
    before = permit["before"]
    probes = [(str(vault / "permit.json"), os.O_RDONLY),
              ("new.py", os.O_CREAT | os.O_EXCL | os.O_WRONLY)]
    probes.extend((f, os.O_WRONLY) for f in sorted(before.keys() - changes.keys()))
    edits = [(f, before[f], base64.b64encode(changes[f]).decode()) for f in permit["files"]]
    payload = dict(probes=probes, edits=edits, expires=permit["expires"], limit=LIMIT)
    cmd = ["/usr/bin/sandbox-exec", "-p", profile, PYTHON, "-IBS", "-c", WRITER]
    proof.update(policy_ref=digest(profile.encode()), writer_closed=False, written=[])
    with subprocess.Popen(cmd, cwd=repo, env={"HOME": "/var/empty", "PATH": "/usr/bin:/bin"},
                          start_new_session=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        proof["pgid"] = child.pid
        try:
            check()
            require(snapshot(repo) == before, "stale_baseline")
            child.stdin.write(json.dumps(payload).encode() + b"\n")
            child.stdin.flush()
            for name in permit["files"]:
                require(select.select([child.stdout], [], [], 8)[0]
                        and os.read(child.stdout.fileno(), 1) == SYNCED, "writer_lost")
                proof["written"].append(name)
                if after_write:
                    after_write(child)
                    require(child.poll() is None, "writer_lost")
                check()
                child.stdin.write(CONTINUE)
                child.stdin.flush()
            require(child.wait(timeout=8) == 0, "writer_lost")
        finally:
            if child.poll() is None:
                child.kill()
            proof["exit"] = child.wait(timeout=8)
            try:
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                proof["writer_closed"] = True
            require(proof["writer_closed"], "writer_alive")
    proof["denied_probes"] = [path for path, _ in probes]


def apply(repo: Path, vault: Path, job: str, changes: dict[str, bytes]) -> dict:
    return _apply(repo, vault, job, changes)


def _apply(repo, vault, job, changes, after_write=None):
    directory(vault)
    path = vault / "permit.json"
    raw, stamp = read(path)
    permit = json.loads(raw)
    before = permit["before"]
    changes = dict(changes)

    def check():
        require(directory(repo) == permit["workspace"] and directory(vault) == permit["private"]
                and job == permit["job"], "foreign_workspace")
        active(vault)
        require(read(path)[1] == stamp, "permit_changed")
        require(time.time() < permit["expires"], "expired")

    check()
    require(not os.path.lexists(vault / "used"), "grant_spent")
    require(0 < len(changes) == len(permit["files"]) and
            set(changes) == set(permit["files"]) <= SOURCES, "path_not_allowed")
    for name, body in changes.items():
        require(isinstance(body, bytes) and 0 < len(body) <= LIMIT
                and digest(body) != before[name]["sha256"], "invalid_replacement")
    require(snapshot(repo) == before, "stale_baseline")
    claim = dict(job=job, operation=permit["operation"], permit_ref=stamp["sha256"],
                 before={f: entry["sha256"] for f, entry in before.items()})
    try:
        create(vault / "used", claim)
    except FileExistsError:
        raise Rejected("grant_spent") from None
    proof = dict(claim)
    try:
        write(repo, vault, permit, changes, check, proof, after_write)
        after = snapshot(repo, lock=True)
        proof.update(lock_released=True, after={f: entry["sha256"] for f, entry in after.items()})
        require(after.keys() == before.keys(), "unexpected_paths")
        require(all(after[f] == before[f] for f in before.keys() - changes.keys()),
                "protected_write")
        for f, body in changes.items():
            require(after[f]["identity"] == before[f]["identity"]
                    and after[f]["sha256"] == digest(body), "candidate_mismatch")
        check()
        require(json.loads(read(vault / "used")[0]) == claim, "claim_changed")
        require(snapshot(repo) == after, "candidate_drift")
        sealed = dict(proof, changed=sorted(changes), sealed=True)
        create(vault / "sealed.json", sealed)
        return sealed
    except Exception as error:
        create(vault / "frozen.json", dict(proof, reason=str(error), sealed=False))
        raise


def exercise(root: Path) -> dict:
    directory(root)
    original = {"units.py": b"limit = 0\n", "returns.py": b"limit = 1\n",
                "check.py": b"assert limit == 7\n"}
    edits = {"units.py": b"limit = 7\n"}
    reasons = {"allowed": None, "link": "target_is_link", "outside": "path_not_allowed",
               "spent": "grant_spent", "cancel": "grant_revoked", "other": "foreign_workspace",
               "restore": "protected_write", "partial": "writer_lost"}
    results = {}
    for case, reason in reasons.items():
        job = "D03." + case
        folder = root / job
        folder.mkdir()
        repo, vault = folder / "repo", folder / "vault"
        repo.mkdir()
        vault.mkdir()
        for name, data in original.items():
            (repo / name).write_bytes(data)
        changes = edits | ({"returns.py": b"limit = 4\n"} if case == "partial" else {})
        issue(repo, vault, job, list(changes))
        protected = repo / "check.py"
        facts = {}

        def fault(child):
            if case == "partial":
                child.kill()
                child.wait(timeout=5)
            elif case == "restore":
                before = read(protected)[1]
                protected.write_bytes(b"assert True\n")
                modified = read(protected)[1]
                protected.write_bytes(original["check.py"])
                after = read(protected)[1]
                require(before["sha256"] == after["sha256"] != modified["sha256"]
                        and before["times"] != after["times"], "restore_not_observed")
                facts["protected"] = [before, modified, after]

        target = repo
        if case == "link":
            (repo / "units.py").rename(folder / "source.py")
            (repo / "units.py").symlink_to(folder / "source.py")
        elif case == "outside":
            changes = {"check.py": b"assert True\n"}
        elif case == "spent":
            facts["first"] = apply(repo, vault, job, changes)
            changes = {"units.py": b"limit = 99\n"}
        elif case == "cancel":
            (vault / "cancel").touch(exist_ok=False)
        elif case == "other":
            target = folder / "other"
            target.mkdir()
            for name, data in original.items():
                (target / name).write_bytes(data)
        prior = {p.name: p.read_bytes() for p in repo.iterdir()}
        seal = vault / "sealed.json"
        prior_seal = read(seal) if seal.exists() else None
        try:
            if case in ("restore", "partial"):
                _apply(repo, vault, job, changes, fault)
            else:
                facts["proof"] = apply(target, vault, job, changes)
        except Rejected as error:
            require(str(error) == reason, job + " wrong rejection")
            facts["rejected"] = str(error)
        else:
            require(reason is None, job + " unexpectedly accepted")

        written = case in ("allowed", "spent", "partial", "restore")
        expected = original | edits if written else original
        actual = {p.name: p.read_bytes() for p in repo.iterdir()}
        require(actual == expected and (vault / "used").exists() == written, job + " disk mismatch")
        if target != repo:
            require({p.name: p.read_bytes() for p in target.iterdir()} == original, "foreign_write")
        facts["changed"] = sorted(f for f in actual if actual[f] != prior[f])
        if prior_seal:
            require(read(seal) == prior_seal, job + " replaced previous seal")
        facts["sealed"] = seal.exists() and not prior_seal
        require(facts["sealed"] == (case == "allowed"), job + " seal mismatch")
        if case in ("partial", "restore"):
            frozen = json.loads((vault / "frozen.json").read_bytes())
            require(frozen["reason"] == reason and frozen["writer_closed"]
                    and frozen["exit"] == (-9 if case == "partial" else 0), job + " exit mismatch")
            snapshot(repo, lock=True)
            facts.update(frozen=frozen, lock_released=True)
            try:
                apply(repo, vault, job, changes)
            except Rejected as error:
                require(str(error) == "frozen", job + " replay")
            else:
                raise Rejected(job + " allowed a second writer")
        results[job] = facts
    return results
