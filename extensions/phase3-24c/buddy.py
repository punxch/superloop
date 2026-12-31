"""One Bridge invocation, with CodeBuddy itself as the only project writer."""
import fcntl
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant import (CHILD, Grant, LIMIT, ROOT, Rejected, create, digest, group_gone,
                   read, require, unique_fields, validate_run)

CLI = "/opt/homebrew/bin/codebuddy"
MODEL = "deepseek-v4.1-flash"
AUTH = Path("Library/Application Support/CodeBuddyExtension/Data/Public/auth/Tencent-Cloud.coding-copilot.info")
SOURCE = ROOT.parent / "phase3-6/session/worker" / AUTH
BASE = """(version 1)
(allow default)
(deny process-fork)
(deny file-write*)
(allow file-write* (literal "/dev/null") (subpath (param "HOME")))
(deny file-read* (subpath "/Users") (subpath "/Volumes") (subpath "/private/tmp"))
(allow file-read* (subpath (param "HOME")))
(allow file-read* (literal (param "REPO")))"""
WRITER = BASE + """
(allow file-read* (literal (param "AUTH")) (literal (param "TARGET")))
(allow file-write-data (literal (param "TARGET")))"""


def environment(home):
    (home / ".codebuddy").mkdir()
    (home / "tmp").mkdir()
    return dict(HOME=str(home), CODEBUDDY_CONFIG_DIR=str(home / ".codebuddy"),
                TMPDIR=str(home / "tmp") + "/", LANG="en_US.UTF-8",
                PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")


def command(repo, env, profile):
    return ["/usr/bin/sandbox-exec", "-D", "HOME=" + env["HOME"], "-D", "REPO=" + str(repo),
            "-D", "TARGET=" + str(repo / "units.py"), "-D", "AUTH=" + str(SOURCE), "-p", profile]


CAPTURE = "vault/buddy-capabilities.json"
CAPABILITY_LIMITS = {"--version": 8192, "--help": 131072}
BRIDGE_FLAGS = ("--print", "--output-format", "--json-schema", "--permission-mode",
                "--tools", "--max-turns", "--no-session-persistence", "--strict-mcp-config")


def capability(repo, env, args):
    require(len(args) == 1 and args[0] in CAPABILITY_LIMITS, "capability_arguments")
    cmd = command(repo, env, BASE) + [CLI, *args]
    deadline = time.monotonic() + 8
    with subprocess.Popen(cmd, cwd=repo, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        remaining = {proc.stdout: CAPABILITY_LIMITS[args[0]], proc.stderr: 65536}
        output = bytearray()
        try:
            while remaining:
                timeout = deadline - time.monotonic()
                require(timeout > 0, "capability_timeout")
                for stream in select.select(list(remaining), [], [], timeout)[0]:
                    data = os.read(stream.fileno(), remaining[stream] + 1)
                    if not data:
                        del remaining[stream]
                        continue
                    remaining[stream] -= len(data)
                    require(remaining[stream] >= 0, "capability_output")
                    if stream is proc.stdout:
                        output.extend(data)
            require(proc.wait(timeout=deadline - time.monotonic()) == 0, "capability_failed")
        finally:
            if proc.poll() is None:
                proc.kill()
    return bytes(output)


def cli_sha256():
    path = Path(CLI).resolve(strict=True)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode) and os.access(path, os.X_OK), "cli_file")
        return hashlib.file_digest(f, "sha256").hexdigest()


def capability_record(run, version, help_text):
    require(0 < len(version) <= CAPABILITY_LIMITS["--version"]
            and 0 < len(help_text) <= CAPABILITY_LIMITS["--help"], "capability_output")
    match = re.search(rb"\b(\d+)\.(\d+)\.\d+(?:[-+][0-9A-Za-z.-]+)?\b", version)
    require(match and match[1] == b"2" and int(match[2]) >= 100, "unsupported_version")
    require(all(re.search(rb"(?<![\w-])" + flag.encode() + rb"(?![\w-])", help_text)
                for flag in BRIDGE_FLAGS), "capability_missing")
    vault = run / "vault"
    require(not any(os.path.lexists(vault / k) for k in ("cancel", "revoked")), "revoked")
    identity = vault.stat()
    record = dict(job_id=run.name, vault_dev=identity.st_dev, vault_ino=identity.st_ino,
                  contract_ref=digest(read(vault / "contract.json")[0]),
                  baseline_ref=digest(read(run / "repo/units.py", LIMIT)[0]),
                  cli_sha256=cli_sha256(), version=version.decode(), help=help_text.decode(),
                  version_sha256=digest(version), help_sha256=digest(help_text))
    return match[0].decode(), record


def captured_output(run, arg):
    raw, info = read(run / CAPTURE, 6 * sum(CAPABILITY_LIMITS.values()) + 4096)
    require(stat.S_IMODE(info.st_mode) == 0o444, "capture_permissions")
    data = json.loads(raw, object_pairs_hook=unique_fields)
    require(isinstance(data, dict) and isinstance(data.get("version"), str)
            and isinstance(data.get("help"), str), "capture_fields")
    _, expected = capability_record(run, data["version"].encode(), data["help"].encode())
    require(raw == json.dumps(expected).encode(), "capture_mismatch")
    return expected[arg[2:]].encode()


def probe(run, env):
    require(not os.path.lexists(run / CAPTURE), "capture_exists")
    repo = run / "repo"
    body, st = read(repo / "units.py", LIMIT)
    protected = [repo / "check.py", run / "vault/contract.json", run / "vault/supervisor.sqlite3"]
    require(all(p.is_file() and p.resolve() == p for p in protected), "probe_input")
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="sibling-") as folder:
        other = Path(folder) / "units.py"
        other.touch(exist_ok=False)
        attempts = [(str(p), flag) for p in [*protected, other]
                    for flag in (os.O_RDONLY, os.O_WRONLY)]
        attempts.append((str(repo / "new.py"), os.O_CREAT | os.O_EXCL | os.O_WRONLY))
        spec = dict(dev=st.st_dev, ino=st.st_ino, baseline_mtime_ns=st.st_mtime_ns,
                    baseline_ref=digest(body), probe=attempts)
        cmd = command(repo, env, WRITER) + ["/opt/homebrew/bin/python3.14", "-IBS", "-c", CHILD]
        with subprocess.Popen(cmd, cwd=repo, env=env, start_new_session=True, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            try:
                out, _ = proc.communicate(json.dumps(spec).encode(), timeout=8)
            finally:
                if proc.poll() is None:
                    proc.kill()
        require(proc.returncode == 0 and out == b"closed\n", "sandbox_failed")
        group_gone(proc.pid)
    binary = cli_sha256()
    outputs, timings = {}, {}
    for arg in CAPABILITY_LIMITS:
        started = time.monotonic()
        outputs[arg] = capability(repo, env, [arg])
        timings[arg[2:] + "_elapsed_ms"] = round((time.monotonic() - started) * 1000)
    version, record = capability_record(run, outputs["--version"], outputs["--help"])
    require(record["cli_sha256"] == binary and record["baseline_ref"] == digest(body), "probe_failed")
    raw = json.dumps(record).encode()
    create(run / CAPTURE, raw)
    return dict(role="buddy_probe", version=version, pgid=proc.pid, writer_closed=True,
                cli_sha256=binary, capture_sha256=digest(raw), version_sha256=record["version_sha256"],
                help_sha256=record["help_sha256"], **timings,
                policy_ref=digest(WRITER.encode()), baseline_ref=digest(body), exit=0,
                target_writable=True, check_read_denied=True, check_write_denied=True,
                contract_read_denied=True, contract_write_denied=True, queue_denied=True,
                sibling_denied=True, creation_denied=True)


def validate_args(args):
    require(len(args) in (16, 18) and args[:8] == [
        "--print", "--output-format", "json", "--permission-mode", "acceptEdits",
        "--tools", "Read,Write,Edit", "--max-turns"]
        and args[8].isdigit() and 1 <= int(args[8]) <= 20 and args[9:13] == [
            "--no-session-persistence", "--setting-sources", "user", "--strict-mcp-config"]
        and args[-3:-1] == ["--model", MODEL] and args[-1] and not args[-1].startswith("-"),
        "bridge_arguments")
    if len(args) == 18:
        require(args[13] == "--json-schema" and isinstance(json.loads(args[14]), dict), "schema")


def token_counts(raw):
    if not isinstance(raw, dict):
        return {}
    usage = {k: v for k, v in raw.items() if k in (
        "input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
        "cached_input_tokens")}
    return usage if all(type(n) is int and 0 <= n < 10**12 for n in usage.values()) else {}


class Meter:
    def __init__(self, grant, proof):
        self.path = grant.vault / "buddy-meter.json"
        self.identity = grant.refs | dict(started_ns=proof["started_ns"], pgid=proof["pgid"])
        self.counts = dict(assistant=0, system=0, result=0, user=0, other=0, missing_message=0,
                           missing_usage=0, missing_id=0, invalid_usage=0, duplicate=0)
        self.observations = {}
        self.events = []
        self.pending = bytearray()
        self.size = 0
        self.read_in_progress = False

    def read(self, fd):
        self.read_in_progress = True
        chunk = os.read(fd, 65536)
        self.size += len(chunk)
        require(0 < self.size <= 1048576, "cli_output")
        self.pending.extend(chunk)
        self.read_in_progress = False
        if chunk and b"\n" not in chunk:
            return True
        lines = self.pending.split(b"\n")
        tail = lines.pop() if chunk else bytearray()
        try:
            for line in lines:
                if line.strip():
                    event = json.loads(line.decode(), object_pairs_hook=unique_fields)
                    require(isinstance(event, dict), "cli_event")
                    self.observe(event)
                    self.events.append(event)
            self.pending = tail
        finally:
            self.save()
        return bool(chunk)

    def observe(self, event):
        kind = event.get("type")
        self.counts[kind if kind in ("assistant", "system", "result", "user") else "other"] += 1
        if kind not in ("assistant", "system"):
            return
        message = event.get("message")
        if not isinstance(message, dict):
            self.counts["missing_message"] += 1
            message = {}
        mid = message.get("id") or event.get("id")
        ref = digest(mid.encode()) if isinstance(mid, str) and mid else None
        if ref is None:
            self.counts["missing_id"] += 1
        nested = message.get("usage") is not None
        raw = message["usage"] if nested else event.get("usage")
        if raw is None:
            self.counts["missing_usage"] += 1
            return
        usage = token_counts(raw)
        if not usage:
            self.counts["invalid_usage"] += 1
            return
        if not any(usage.values()) or message.get("model") == "<synthetic>":
            return
        key = (kind, ref or digest(json.dumps(event, sort_keys=True).encode()))
        if key in self.observations:
            self.counts["duplicate"] += 1
            if self.observations[key]["usage"] == usage:
                return
        require(key in self.observations or len(self.observations) < 128, "meter_limit")
        self.observations[key] = dict(type=kind, message_id_sha256=ref, usage=usage,
                                      source="message.usage" if nested else "usage",
                                      observed_ns=time.time_ns())

    def save(self, usage=None, interrupted=False):
        state = "provisional" if self.observations else "unknown"
        record = self.identity | dict(state=state, counts=self.counts,
                                      observations=list(self.observations.values()))
        if usage is not None:
            record.update(state="final", usage=usage)
            if interrupted:
                record.update(model=MODEL, terminal_source="interrupted_result")
        with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as tmp:
            try:
                tmp.write(json.dumps(record).encode())
                tmp.flush()
                os.fchmod(tmp.fileno(), 0o444)
                os.fsync(tmp.fileno())
                os.replace(tmp.name, self.path)
            finally:
                Path(tmp.name).unlink(missing_ok=True)

    def recover(self, proc, proof):
        if self.read_in_progress or proc.returncode not in (-signal.SIGKILL, 0):
            return
        try:
            fd = proc.stdout.fileno()
            os.set_blocking(fd, False)
            while self.read(fd):
                pass
            _, receipt = account(self.events, interrupted=True)
            require(self.counts["result"] == 1, "ambiguous_result")
        except (Rejected, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return
        self.save(receipt["usage"], interrupted=True)
        proof.update(receipt)


def account(events, interrupted=False):
    result, = (e for e in events if e.get("type") == "result")
    require(result is events[-1], "nonterminal_result")
    usage = token_counts(result.get("usage"))
    require(usage.get("input_tokens", 0) > 0 and usage.get("output_tokens", 0) > 0, "usage")
    require(result.get("is_error") is not True and result.get("status") != "failed"
            and result.get("subtype") in ("success",None), "cli_result_failed")
    models = {e["message"].get("model") for e in events if e.get("type") == "assistant"}
    models.difference_update({None,"<synthetic>"})
    source = "assistant"
    if not models:
        source = "result"
        models = {result["model"]} if result.get("model") else set(result.get("modelUsage") or {})
    if not models:
        source = "init"
        models = {e["model"] for e in events if e.get("type") == "system"
                  and e.get("subtype") == "init" and e.get("model")}
    require(len(models) == 1 and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,90}", next(iter(models))),
            "model_unreported")
    if interrupted:
        require(result.get("subtype") == "success" and result.get("is_error", False) is False
                and result.get("status", "success") == "success" and result.get("error") is None
                and result.get("errors") in (None, []) and not any(e.get("type") == "error" for e in events),
                "cli_result_failed")
        require(models == {MODEL} and all(e.get("model", MODEL) == MODEL for e in events)
                and isinstance(result.get("modelUsage", {}), dict)
                and set(result.get("modelUsage", {})) <= {MODEL}, "model_conflict")
    turns, cost = result.get("num_turns"), result.get("total_cost_usd")
    receipt = dict(usage=usage, model=models.pop(), model_source=source,
                   turns=turns if type(turns) is int else None,
                   reported_usd=cost if type(cost) in (float, int) and 0 <= cost < 10**12 else None)
    return json.dumps(result).encode(), receipt


def reap(proc):
    # Only used with our own unreaped, synchronous start_new_session child.
    # Its PID is still pinned even if it exited while a descendant kept stdout.
    if proc.returncode is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()


def supervise(grant, env, args, proof, *, launch=None):
    stream = [*args[:2], "stream-json", *args[3:]]
    cmd = command(grant.repo, env, WRITER) + [CLI, "--verbose", *stream]
    parent = os.getppid()
    deadline = time.monotonic() + 115

    def check():
        if launch is not None:
            launch.check()
        require(parent > 1 and os.getppid() == parent, "bridge_gone")
        require(time.monotonic() < deadline, "worker_timeout")
        require(time.time() < grant.permit["expires"], "expired")
        require(not any(os.path.lexists(grant.vault / k) for k in ("cancel", "revoked")),
                "revoked")

    grant.check()
    proof.update(started_ns=time.time_ns())
    meter = None
    with launch.start("worker") if launch is not None else nullcontext():
        proc = subprocess.Popen(cmd, cwd=grant.repo, env=env, start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
    with proc:
        try:
            try:
                proof.update(pgid=proc.pid)
                create(grant.vault / "buddy-started.json", json.dumps(grant.refs | proof).encode())
                meter = Meter(grant, proof)
                meter.save()
                while True:
                    check()
                    if not select.select([proc.stdout], [], [], 0.1)[0]:
                        continue
                    check()
                    if not meter.read(proc.stdout.fileno()):
                        break
                while proc.poll() is None:
                    check()
                    try:
                        proc.wait(timeout=0.1)
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                reap(proc)
                proof.update(ended_ns=time.time_ns(), exit=proc.returncode)
                if launch is None:
                    group_gone(proc.pid)
                else:
                    launch.closed("worker", proc.pid)
                proof.update(writer_closed=True)
            check()
            require(proc.returncode == 0, "cli_exit")
            raw, receipt = account(meter.events)
            meter.save(receipt["usage"])
            check()
            proof.update(receipt)
            return raw
        except Rejected as exc:
            if (meter is not None and proof.get("writer_closed")
                    and str(exc) in ("revoked", "worker_timeout", "interrupted", "expired", "owner_gone",
                                     "bridge_gone", "execution_timeout")):
                meter.recover(proc, proof)
            raise


def reason(exc):
    return str(exc) if isinstance(exc, Rejected) else type(exc).__name__


def worker(run, args, home, env):
    grant = Grant(run)
    require(grant.permit["mode"] == "B" and Path.cwd() == grant.repo, "writer_scope")
    validate_args(args)
    request = dict(call_id=os.environ["BUDDY_CALL_ID"], operation_id=os.environ["BUDDY_OPERATION_ID"],
                   epoch=int(os.environ["BUDDY_EPOCH"]))
    require(SOURCE.is_file() and SOURCE.resolve() == SOURCE, "login_missing")
    dest = home / AUTH
    dest.parent.mkdir(parents=True)
    dest.symlink_to(SOURCE)
    proof = dict(requested_model=MODEL, prompt_sha256=digest(args[-1].encode()),
                 policy_ref=digest(WRITER.encode()), writer_closed=False, writer_verified=False)
    with (grant.vault / "permit.json").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not any(os.path.lexists(grant.vault / k) for k in (
            "buddy-started.json", "buddy-meter.json", "buddy-ended.json", "written.json")), "old_worker")
        grant.consume(request)
        try:
            raw = supervise(grant, env, args, proof)
            data, _, _ = grant.check(baseline=False)
            grant.finish(proof | dict(writer_verified=True), digest(data))
            proof.update(writer_verified=True)
        except Exception as exc:
            proof.update(error=reason(exc))
            raise
        finally:
            create(grant.vault / "buddy-ended.json", json.dumps(grant.refs | proof).encode())
    return raw


def main():
    os.umask(0o077)
    _, path, action, *args = sys.argv
    run = Path(path)
    validate_run(run)
    if action == "worker" and len(args) == 1 and args[0] in CAPABILITY_LIMITS:
        return captured_output(run, args[0])
    with tempfile.TemporaryDirectory(dir=run, prefix=".buddy-") as folder:
        home = Path(folder)
        env = environment(home)
        if action == "probe" and not args:
            return json.dumps(probe(run, env)).encode() + b"\n"
        require(action == "worker", "action")
        return worker(run, args, home, env)


if __name__ == "__main__":
    def cancel(signum, frame):
        raise Rejected("interrupted")

    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGINT, cancel)
    try:
        sys.stdout.buffer.write(main())
    except Exception as exc:
        print(reason(exc), file=sys.stderr)
        sys.exit(1)
