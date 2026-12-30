"""Observe the independent A sandbox process, including unsuccessful writes."""
import fcntl
from importlib import import_module
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
grant = import_module("phase3-24c.grant")


def command(profile):
    return ["/usr/bin/sandbox-exec", "-p", profile, "/opt/homebrew/bin/python3.14",
            "-IBS", "-c", grant.CHILD]


def record(vault, name, data):
    grant.create(vault / name, json.dumps(data, sort_keys=True).encode())
    fd = os.open(vault, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def locked_digest(repo, spec):
    fd = os.open(repo / "units.py", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(fd)
        grant.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                      and (info.st_dev, info.st_ino) == (spec["dev"], spec["ino"]), "target_identity")
        data = file.read(grant.LIMIT + 1)
        grant.require(len(data) == info.st_size <= grant.LIMIT, "file_size")
        return grant.digest(data)


def sandbox(run, spec, recheck, refs):
    repo, vault = run / "repo", run / "vault"
    profile = grant.policy(run)
    grant.require(not os.path.lexists(vault / "direct-ended.json"), "prior_exit")
    with subprocess.Popen(command(profile), cwd=repo, env=grant.ENV, start_new_session=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        try:
            # The child cannot write until it receives the checked bytes on stdin.
            common = dict(refs, mode="A", pgid=child.pid, parent_pgid=os.getpgrp(),
                          started_ns=time.time_ns(), policy_ref=grant.digest(profile.encode()),
                          content_ref=grant.digest(spec["content"].encode()))
            record(vault, "direct-started.json", dict(common, writer_closed=False, writer_verified=False))
            recheck()
            timed_out = False
            try:
                out, _ = child.communicate(json.dumps(spec).encode(), timeout=8)
            except subprocess.TimeoutExpired:
                timed_out = True
                child.kill()
                out, _ = child.communicate()
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()
        grant.group_gone(child.pid)
        target = locked_digest(repo, spec)
        success = (not timed_out and child.returncode == 0 and out == b"closed\n"
                   and target == common["content_ref"])
        record(vault, "direct-ended.json",
               dict(common, writer_closed=True, lock_released=True, writer_verified=success,
                    target_ref=target, ended_ns=time.time_ns(), exit=child.returncode,
                    error=None if success else ("writer_timeout" if timed_out else "interrupted")))
        grant.require(success, "sandbox_failed")
        return dict(pgid=child.pid, writer_closed=True, policy_ref=common["policy_ref"])


def main():
    grant.require(sys.argv[2:] == ["write"], "writer_scope")
    # Keep the shared grant's input validation, one-shot consumption and finish checks.
    def observed(run, spec, recheck):
        return sandbox(run, spec, recheck, recheck.__self__.refs)

    grant.sandbox = observed
    try:
        print(json.dumps(grant.main()))
    except Exception as error:
        print(str(error) if isinstance(error, grant.Rejected) else "grant_failed", file=sys.stderr)
        sys.exit(1)
