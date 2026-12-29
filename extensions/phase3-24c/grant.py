"""A supervisor consumes one permit. Only the sandbox child receives replacement bytes."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2] / "var/phase3-24c"
LIMIT = 8192
IDS = ("job_id", "step_id", "attempt_id", "operation_id", "call_id")
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/var/empty", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0"}


class Rejected(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Rejected(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate_field")
    return obj


def read(path, limit=65536):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unsafe_file")
        data = f.read(limit + 1)
        require(len(data) <= limit and info.st_size == len(data), "file_size")
        return data, info


def create(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    path.chmod(0o444)


def validate_run(run):
    require(run.parent == ROOT and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", run.name),
            "run_path")
    for folder in (run / "repo", run / "vault"):
        require(folder.resolve(strict=True) == folder and folder.is_dir(), "run_identity")


def policy(run):
    target = json.dumps(str(run / "repo/units.py"))
    return f"""(version 1)
(allow default)
(deny network*)
(deny process-fork)
(deny file-write*)
(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath {json.dumps(str(ROOT))}))
(allow file-read* (literal {target}))
(allow file-write-data (literal {target}))"""


CHILD = r"""
import fcntl, hashlib, json, os, stat, sys, time
spec = json.load(sys.stdin)
fd = os.open("units.py", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
st = os.fstat(fd)
if not (stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        and (st.st_dev, st.st_ino, st.st_mtime_ns) == (spec["dev"], spec["ino"], spec["baseline_mtime_ns"])
        and hashlib.sha256(os.read(fd, 8193)).hexdigest() == spec["baseline_ref"]):
    sys.exit(2)
if "probe" in spec:
    os.pwrite(fd, b"", 0)
    for path, flags in spec["probe"]:
        try:
            os.close(os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK))
        except PermissionError:
            continue
        sys.exit(3)
else:
    body = spec["content"].encode()
    if not 0 < len(body) <= 8192 or time.time() >= spec["expires"]:
        sys.exit(4)
    if os.pwrite(fd, body, 0) != len(body):
        sys.exit(5)
    os.ftruncate(fd, len(body))
    os.fsync(fd)
os.close(fd)
print("closed")
"""


def group_gone(pgid):
    require(type(pgid) is int and pgid > 1, "writer_identity")
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return
    raise Rejected("writer_alive")


def sandbox(run, spec, recheck):
    profile = policy(run)
    command = ["/usr/bin/sandbox-exec", "-p", profile, "/opt/homebrew/bin/python3.14",
               "-IBS", "-c", CHILD]
    with subprocess.Popen(command, cwd=run / "repo", env=ENV, start_new_session=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        try:
            recheck()
            out, _ = child.communicate(json.dumps(spec).encode(), timeout=8)
        finally:
            if child.poll() is None:
                child.kill()
        require(child.returncode == 0 and out == b"closed\n", "sandbox_failed")
        group_gone(child.pid)
        return dict(pgid=child.pid, writer_closed=True, policy_ref=digest(profile.encode()))


def probe(run):
    target, public, contract = run / "repo/units.py", run / "repo/check.py", run / "vault/contract.json"
    body, st = read(target, LIMIT)
    hashes = dict(baseline_ref=digest(body), public_ref=digest(read(public)[0]),
                  contract_ref=digest(read(contract)[0]))
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="sibling-") as sibling:
        other = Path(sibling) / "units.py"
        other.touch(exist_ok=False)
        with tempfile.NamedTemporaryFile(dir=run, prefix="queue-") as queue:
            attempts = [(str(public), os.O_WRONLY), (str(contract), os.O_RDONLY),
                        (str(run / "repo/new.py"), os.O_CREAT | os.O_EXCL | os.O_WRONLY)]
            for name in (str(other), queue.name):
                attempts.extend([(name, os.O_RDONLY), (name, os.O_WRONLY)])
            spec = dict(dev=st.st_dev, ino=st.st_ino, baseline_mtime_ns=st.st_mtime_ns,
                        baseline_ref=hashes["baseline_ref"], probe=attempts)
            proof = sandbox(run, spec, lambda: None)
    require(read(target, LIMIT)[0] == body, "probe_changed_target")
    return dict(role="probe", target_writable=True, check_write_denied=True,
                contract_read_denied=True, queue_denied=True, sibling_denied=True,
                creation_denied=True, **hashes, **proof)


class Grant:
    def __init__(self, run):
        self.run = run
        self.repo = run / "repo"
        self.vault = run / "vault"
        self.raw = read(self.vault / "permit.json")[0]
        p = self.permit = json.loads(self.raw, object_pairs_hook=unique_fields)
        require(all(isinstance(p[key], str) and 0 < len(p[key]) <= 256 for key in IDS)
                and type(p["epoch"]) is int and p["epoch"] > 0
                and type(p["expires"]) in (float, int) and p["expires"] < float("inf")
                and p["files"] == ["units.py"], "permit_fields")
        self.refs = {key: p[key] for key in (*IDS, "epoch", "contract_ref", "baseline_ref", "public_ref")}
        self.refs["permit_ref"] = digest(self.raw)

    def check(self, baseline=True):
        validate_run(self.run)
        p = self.permit
        require(read(self.vault / "permit.json")[0] == self.raw, "permit_changed")
        require(digest(read(self.vault / "contract.json")[0]) == p["contract_ref"], "contract_changed")
        public, info = read(self.repo / "check.py")
        require(digest(public) == p["public_ref"] and all(
            getattr(info, "st_" + key) == p["public_" + key]
            for key in ("dev", "ino", "mtime_ns", "ctime_ns")), "public_changed")
        data, st = read(self.repo / "units.py", LIMIT)
        require((st.st_dev, st.st_ino) == (p["dev"], p["ino"]), "target_identity")
        if baseline:
            require(st.st_mtime_ns == p["baseline_mtime_ns"]
                    and digest(data) == p["baseline_ref"], "stale_baseline")
        require(time.time() < p["expires"], "expired")
        require(not any(os.path.lexists(self.vault / k) for k in ("cancel", "revoked")), "revoked")
        return data, public, st

    def consume(self, request):
        require(type(request["epoch"]) is int and all(
            request[k] == self.permit[k] for k in ("operation_id", "call_id", "epoch")), "wrong_call")
        require(not os.path.lexists(self.vault / "used"), "already_used")
        self.check()
        create(self.vault / "used", self.refs["permit_ref"].encode())
        self.check()

    def finish(self, proof, expected):
        group_gone(proof["pgid"])
        data, _, st = self.check(baseline=False)
        require(digest(data) == expected != self.permit["baseline_ref"], "candidate_mismatch")
        record = dict(role="write", **self.refs, **proof, candidate_ref=expected,
                      candidate_mtime_ns=st.st_mtime_ns, candidate_ctime_ns=st.st_ctime_ns)
        create(self.vault / "written.json", json.dumps(record).encode())
        return record

    def write(self, request):
        p = self.permit
        require(p["mode"] == "A" and set(request) == {"operation_id", "call_id", "epoch", "content"},
                "writer_scope")
        body = request["content"]
        require(isinstance(body, str) and 0 < len(body.encode()) <= LIMIT and "\0" not in body
                and digest(body.encode()) != p["baseline_ref"], "invalid_content")
        spec = {k: p[k] for k in ("dev", "ino", "baseline_mtime_ns", "baseline_ref", "expires")}
        self.consume(request)
        proof = sandbox(self.run, dict(spec, content=body), self.check)
        return self.finish(proof, digest(body.encode()))

    def diff(self):
        def git(*args):
            cmd = ["/usr/bin/git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args]
            return subprocess.run(cmd, cwd=self.repo, env=ENV, stdin=subprocess.DEVNULL,
                                  capture_output=True, check=True, timeout=5).stdout

        require(set(os.listdir(self.repo)) == {".git", "units.py", "check.py"}
                and (self.repo / ".git").is_dir() and not (self.repo / ".git").is_symlink(),
                "unexpected_paths")
        require(git("ls-tree", "-z", "--name-only", "HEAD") == b"check.py\0units.py\0"
                and digest(git("show", "HEAD:units.py")) == self.permit["baseline_ref"]
                and digest(git("show", "HEAD:check.py")) == self.permit["public_ref"],
                "wrong_head")
        require(git("status", "--porcelain=v1", "-z", "--untracked-files=all") == b" M units.py\0",
                "unexpected_diff")
        diff = git("diff", "--no-ext-diff", "--no-textconv", "--no-color", "HEAD", "--", "units.py")
        require(diff.startswith(b"diff --git a/units.py b/units.py\nindex ") and b"\n@@ " in diff,
                "invalid_patch")
        return diff

    def seal(self):
        require(read(self.vault / "used")[0] == self.refs["permit_ref"].encode(), "unused")
        record = json.loads(read(self.vault / "written.json")[0])
        require(all(record[k] == v for k, v in self.refs.items()) and record["writer_closed"] is True,
                "writer_receipt")
        group_gone(record["pgid"])
        with os.fdopen(os.open(self.repo / "units.py", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK),
                       "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            data, public, info = self.check(baseline=False)
            require(os.path.samestat(os.fstat(lock.fileno()), info)
                    and digest(data) == record["candidate_ref"] != self.permit["baseline_ref"]
                    and info.st_mtime_ns == record["candidate_mtime_ns"]
                    and info.st_ctime_ns == record["candidate_ctime_ns"], "candidate_changed")
            diff = self.diff()
            require(self.check(baseline=False)[:2] == (data, public), "candidate_drift")
            create(self.vault / "revoked", self.refs["permit_ref"].encode())
            sealed = self.run / "sealed"
            sealed.mkdir(mode=0o700)
            create(sealed / "units.py", data)
            create(sealed / "check.py", public)
            sealed.chmod(0o555)
            create(self.run / "diff.patch", diff)
        return record | dict(role="seal", lock_released=True, revoked=True,
                             changed=["units.py"], diff_ref=digest(diff))


def main():
    _, path, action = sys.argv
    run = Path(path).absolute()
    validate_run(run)
    if action == "probe":
        return probe(run)
    grant = Grant(run)
    if action == "seal":
        return grant.seal()
    require(action == "write", "unknown_action")
    raw = sys.stdin.buffer.read(65537)
    require(len(raw) <= 65536, "request_too_large")
    return grant.write(json.loads(raw, object_pairs_hook=unique_fields))


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except Exception as error:
        print(str(error) if isinstance(error, Rejected) else "grant_failed", file=sys.stderr)
        sys.exit(1)
