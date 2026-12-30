"""#7 isolated handoff write-competition experiment. No network, service, or task API."""

from argparse import ArgumentParser
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_peer import CURRENT, ROOT, check_release, check_reply, record, selected
from peer_probe import append_file, encode, successor


def binding_keys():
    return {"installation", "sequence", "generation", "previous", "old", "new", "quarantine"}


def make_commit(binding):
    value = json.dumps(binding, sort_keys=True, separators=(",", ":"))
    return dict(binding=binding, row=record(binding["installation"], binding["sequence"],
                value, generation=binding["generation"]))


def binding_valid(binding):
    if not isinstance(binding, dict) or set(binding) != binding_keys():
        return False
    def hx(value, size):
        return (isinstance(value, str) and len(value) == size
                and all(c in "0123456789abcdef" for c in value))
    return (hx(binding["installation"], 32) and hx(binding["old"], 32)
            and hx(binding["new"], 32) and hx(binding["quarantine"], 32)
            and hx(binding["previous"], 64)
            and type(binding["sequence"]) is int and binding["sequence"] > 0
            and type(binding["generation"]) is int and binding["generation"] > 0)


def inventory(root):
    result = {}
    for path in [root, *root.rglob("*")]:
        stat = path.lstat()
        assert not path.is_symlink()
        result[path.relative_to(root)] = (stat.st_ino, stat.st_mtime_ns, stat.st_mode,
                                           path.read_bytes() if path.is_file() else None)
    return result


class Trial:
    def __init__(self, work, end):
        self.work, self.end = work, end
        self.root = Path(tempfile.mkdtemp(prefix="offline-handoff-", dir="/private/tmp"))
        append_file(work / "fixture.path", str(self.root).encode())
        self.script = Path(__file__).resolve()
        self.counts = Counter()
        self.serial = 0
        self.nonces = set()

    def reserve(self):
        if time.monotonic() + 360 >= self.end:
            raise TimeoutError("reserve six minutes for verification and reporting")

    def start(self, name):
        self.reserve()
        self.case = self.root / ("case-" + name)
        self.case.mkdir()
        for folder in ("old/history", "new/history", "ledger", "evidence", "quarantine", "confirmation"):
            (self.case / folder).mkdir(parents=True)
        append_file(self.case / "lock", b"fixture\n")
        self.installation = secrets.token_hex(16)
        self.old_id = secrets.token_hex(16)
        self.new_id = secrets.token_hex(16)
        self.next_id = secrets.token_hex(16)
        self.incumbent = self.old_id
        self.chain = []
        self.confirmed = 0
        self.saved_reply = None
        genesis = self.binding(1, 1, "0" * 64, self.old_id, self.old_id, "0" * 32)
        self.apply(make_commit(genesis), confirm=True)
        self.counts["cases"] += 1

    def binding(self, sequence, generation, previous, old, new, quarantine):
        return dict(installation=self.installation, sequence=sequence, generation=generation,
                    previous=previous, old=old, new=new, quarantine=quarantine)

    def apply(self, commit, *, confirm):
        binding, row = commit["binding"], commit["row"]
        seq = str(row["sequence"])
        append_file(self.case / "ledger" / seq, encode(commit))
        append_file(self.case / "evidence" / seq, encode(binding))
        for side in ("old", "new"):
            folder = self.case / side / "history"
            if row["sequence"] == 1 or (folder / str(row["sequence"] - 1)).exists():
                append_file(folder / seq, encode(row))
        if binding["old"] != binding["new"]:
            append_file(self.case / "quarantine" / binding["old"],
                        encode(dict(token=binding["quarantine"], sequence=binding["sequence"])))
        self.chain.append(commit)
        self.incumbent = binding["new"]
        if confirm:
            append_file(self.case / "confirmation" / seq,
                        encode(dict(sequence=binding["sequence"], digest=row["digest"])))
            self.confirmed = binding["sequence"]

    def confirm(self):
        assert self.confirmed == len(self.chain) - 1
        commit = self.chain[-1]
        seq = str(commit["row"]["sequence"])
        append_file(self.case / "confirmation" / seq,
                    encode(dict(sequence=commit["row"]["sequence"], digest=commit["row"]["digest"])))
        self.confirmed = commit["row"]["sequence"]

    def proof_status(self):
        try:
            ledger = sorted((self.case / "ledger").iterdir(), key=lambda p: int(p.name))
            if [p.name for p in ledger] != [str(i) for i in range(1, len(self.chain) + 1)]:
                return "invalid-proof"
            for commit, path in zip(self.chain, ledger, strict=True):
                binding, row = commit["binding"], commit["row"]
                if path.read_bytes() != encode(commit) or make_commit(binding) != commit:
                    return "invalid-proof"
                evidence = self.case / "evidence" / str(row["sequence"])
                if not evidence.exists():
                    return "no-proof"
                if evidence.read_bytes() != encode(binding):
                    return "invalid-proof"
                if binding["old"] != binding["new"]:
                    quarantined = self.case / "quarantine" / binding["old"]
                    if not quarantined.exists():
                        return "no-proof"
                    expected = dict(token=binding["quarantine"], sequence=binding["sequence"])
                    if quarantined.read_bytes() != encode(expected):
                        return "invalid-proof"
            if self.confirmed > len(self.chain):
                return "invalid-proof"
            confirmations = sorted((self.case / "confirmation").iterdir(),
                                   key=lambda p: int(p.name))
            if [p.name for p in confirmations] != [str(i) for i in range(1, self.confirmed + 1)]:
                return "invalid-proof"
            for index, path in enumerate(confirmations, 1):
                expected = dict(sequence=index, digest=self.chain[index - 1]["row"]["digest"])
                if path.read_bytes() != encode(expected):
                    return "invalid-proof"
            for old, new in zip(self.chain, self.chain[1:]):
                if not successor(old["row"], new["row"]) or new["binding"]["previous"] != old["row"]["digest"]:
                    return "invalid-proof"
            return None
        except (OSError, ValueError, KeyError, TypeError):
            return "invalid-proof"

    def decide(self, role, request):
        if not request.get("connected", True):
            return "offline", True
        proof = self.proof_status()
        if proof:
            return proof, True
        if (self.case / "hold").exists():
            return "held", True
        if request.get("operation") == "read":
            return ("recorded", False) if self.confirmed == len(self.chain) else ("unconfirmed-tail", True)
        if request.get("operation") != "append":
            return "invalid", True
        if self.confirmed != len(self.chain):
            return "unconfirmed-tail", True
        identity = self.old_id if role == "old" else self.new_id if role == "new" else None
        binding = request.get("binding")
        if not binding_valid(binding):
            return "invalid", True
        revoked = {c["binding"]["old"] for c in self.chain
                   if c["binding"]["old"] != c["binding"]["new"]}
        if identity != self.incumbent:
            return ("revoked" if identity in revoked else "not-incumbent"), True
        if binding["new"] in revoked:
            return "revoked", True
        candidate = make_commit(binding)
        if any(candidate == commit for commit in self.chain):
            return "duplicate", False
        previous = self.chain[-1]["row"]
        if (binding["installation"] != self.installation or binding["previous"] != previous["digest"]
                or binding["sequence"] != previous["sequence"] + 1):
            return "wrong-parent", True
        if binding["old"] != self.incumbent:
            return "wrong-old", True
        if binding["generation"] != previous["generation"] + 1:
            return "invalid-generation", True
        if binding["old"] == binding["new"] or binding["quarantine"] == "0" * 32:
            return "invalid", True
        if not successor(previous, candidate["row"]):
            return "invalid", True
        self.apply(candidate, confirm=False)
        return "appended", False

    def group(self, items, *, drop_reply=False):
        self.reserve()
        policy = "(version 1)(allow default)(deny network*)(deny file-write*)"
        command = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS", str(self.script), "--worker"]
        prepared = []
        for role, task in items:
            nonce = secrets.token_hex(24)
            assert nonce not in self.nonces
            self.nonces.add(nonce)
            task = dict(task, nonce=nonce)
            prepared.append((role, task))
        results = []
        with ExitStack() as stack:
            processes = []
            for role, task in prepared:
                process = stack.enter_context(subprocess.Popen(
                    command, cwd=self.case, env={"PATH": "/usr/bin:/bin"}, start_new_session=True,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0))
                processes.append((role, process, task))
                process.stdin.write(encode(task))
            for _, process, _ in processes:
                if not select.select([process.stdout], [], [], 10)[0] or process.stdout.readline(64) != b"ready\n":
                    raise AssertionError(("barrier", process.poll(),
                                          process.stderr.read(300) if process.poll() is not None else b""))
            for _, process, _ in processes:
                process.stdin.write(b"go\n")
            for role, process, task in processes:
                out, err = process.communicate(timeout=10)
                self.serial += 1
                if task.get("cut") == "mid-exit":
                    assert process.returncode == 73 and not out, (process.returncode, out, err)
                    request, result, held, reply = None, "interrupted", True, None
                else:
                    assert process.returncode == 0, (process.returncode, err)
                    assert not err, err[-300:]
                    request = json.loads(out)
                    assert request["nonce"] == task["nonce"]
                    result, held = self.decide(role, request)
                    reply = dict(nonce=request["nonce"], result=result, held=held)
                    if result == "appended" and not drop_reply:
                        self.confirm()
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    pass
                else:
                    raise AssertionError("worker group survived")
                log = dict(case=self.case.name, role=role, pid=process.pid, code=process.returncode,
                           request=request or task, reply=reply, result=result, held=held,
                           delivered=True if result != "appended" else not drop_reply,
                           participants=len(processes))
                append_file(self.work / f"check-{self.serial:03}.json", encode(log))
                key = role + "/" + ((request or task).get("operation") or "cut") + "/" + result
                self.counts[key] += 1
                results.append((role, result, held, reply, request or task))
        return results

    def request(self, operation, binding=None, *, claim, connected=True, cut=""):
        return dict(operation=operation, prefix=[self.chain[-1]["row"]], binding=binding,
                    claim=claim, connected=connected, cut=cut)

    def probe(self, role, task, expected, *, isolated=False):
        before = inventory(self.case)
        (item,) = self.group([(role, task)])
        _, result, held, reply, request = item
        assert result == expected, (self.case.name, expected, result, request)
        if expected not in ("appended", "interrupted"):
            assert inventory(self.case) == before, self.case.name
        if isolated:
            assert held is True and reply["held"] is True
        return item

    def verify(self, sides=("old", "new")):
        assert self.proof_status() is None
        for old, new in zip(self.chain, self.chain[1:]):
            assert successor(old["row"], new["row"])
            assert make_commit(new["binding"]) == new
            assert new["binding"]["previous"] == old["row"]["digest"]
            assert new["binding"]["generation"] == old["row"]["generation"] + 1
        seqs = {str(i) for i in range(1, len(self.chain) + 1)}
        assert {p.name for p in (self.case / "ledger").iterdir()} == seqs
        assert {p.name for p in (self.case / "evidence").iterdir()} == seqs
        confirmed = {str(i) for i in range(1, self.confirmed + 1)}
        assert {p.name for p in (self.case / "confirmation").iterdir()} == confirmed
        expected = [commit["row"] for commit in self.chain]
        for side in sides:
            folder = self.case / side / "history"
            rows = [json.loads((folder / str(i)).read_bytes()) for i in range(1, len(self.chain) + 1)]
            assert rows == expected

    def race(self, name, reverse):
        self.start(name)
        previous = self.chain[-1]["row"]
        quarantine = secrets.token_hex(16)
        binding = self.binding(2, 2, previous["digest"], self.old_id, self.new_id, quarantine)
        old_task = self.request("append", binding, claim=self.old_id)
        new_task = self.request("append", binding, claim=self.new_id)
        assert old_task["prefix"] == new_task["prefix"] == [previous]
        assert old_task["binding"] == new_task["binding"]
        items = [("new", new_task), ("old", old_task)] if reverse else [("old", old_task), ("new", new_task)]
        got = {role: (result, held, reply) for role, result, held, reply, _ in self.group(items)}
        assert got["old"][0] == "appended" and got["old"][1] is False
        if reverse:
            assert got["new"][0] == "not-incumbent" and got["new"][1] is True
        else:
            assert got["new"][0] == "duplicate" and got["new"][1] is False
        assert len(self.chain) == 2 and self.confirmed == 2 and self.incumbent == self.new_id
        assert json.loads((self.case / "quarantine" / self.old_id).read_bytes())["token"] == quarantine
        self.verify()

    def sequence(self):
        self.start("handoff-sequence")
        backup = self.case / "backup-old"
        backup.mkdir()
        append_file(backup / "1", encode(self.chain[0]["row"]))
        previous = self.chain[-1]["row"]
        q2 = secrets.token_hex(16)
        b2 = self.binding(2, 2, previous["digest"], self.old_id, self.new_id, q2)
        (_, result, held, reply, _), = self.group([("old", self.request("append", b2, claim=self.old_id))])
        assert result == "appended" and held is False
        self.saved_reply = reply
        self.verify()
        q3 = secrets.token_hex(16)
        b3 = self.binding(3, 3, self.chain[-1]["row"]["digest"], self.new_id, self.next_id, q3)
        old_task = self.request("append", b3, claim=self.old_id)
        self.probe("old", old_task, "revoked", isolated=True)
        (self.case / "old/history").rename(self.case / "saved-old-history")
        (self.case / "old/history").mkdir()
        append_file(self.case / "old/history" / "1", (backup / "1").read_bytes())
        self.probe("old", old_task, "revoked", isolated=True)
        assert self.confirmed == 2 and {p.name for p in (self.case / "ledger").iterdir()} == {"1", "2"}
        duplicate = self.request("append", b2, claim=self.new_id)
        self.probe("new", duplicate, "duplicate")
        old_duplicate = self.request("append", b2, claim=self.new_id)
        self.probe("old", old_duplicate, "revoked", isolated=True)
        fake_task = self.request("append", b3, claim=self.new_id)
        self.probe("old", fake_task, "revoked", isolated=True)
        back = self.binding(3, 3, self.chain[-1]["row"]["digest"], self.new_id,
                            self.old_id, secrets.token_hex(16))
        self.probe("new", self.request("append", back, claim=self.new_id), "revoked", isolated=True)
        assert len(self.chain) == 2 and self.confirmed == 2
        assert {p.name for p in (self.case / "ledger").iterdir()} == {"1", "2"}
        self.probe("new", self.request("append", b3, claim=self.new_id), "appended")
        assert self.incumbent == self.next_id and self.confirmed == 3
        self.verify(sides=("new",))
        assert sorted(p.name for p in (self.case / "new/history").iterdir()) == ["1", "2", "3"]
        assert sorted(p.name for p in (self.case / "old/history").iterdir()) == ["1"]
        before = inventory(self.case)
        read_item = self.probe("new", self.request("read", claim=self.new_id), "recorded")
        fresh_nonce = read_item[3]["nonce"]
        assert self.saved_reply["result"] == "appended" and self.saved_reply["nonce"] != fresh_nonce
        assert check_reply(self.saved_reply, fresh_nonce) == "unverified"
        append_file(self.work / f"replay-{self.serial:03}.json", encode(self.saved_reply))
        self.counts["replayed-reply"] += 1
        assert inventory(self.case) == before

    def failure(self, kind):
        self.start("fault-" + kind)
        previous = self.chain[-1]["row"]
        q2 = secrets.token_hex(16)
        b2 = self.binding(2, 2, previous["digest"], self.old_id, self.new_id, q2)
        task2 = self.request("append", b2, claim=self.old_id)
        if kind == "mid-exit":
            (_, result, held, reply, request), = self.group([("old", dict(task2, cut="mid-exit"))])
            assert result == "interrupted" and reply is None
            assert len(self.chain) == 1 and self.confirmed == 1
        elif kind == "offline":
            self.probe("old", dict(task2, connected=False), "offline", isolated=True)
            assert len(self.chain) == 1 and self.confirmed == 1
        elif kind == "lost-reply":
            (_, result, held, reply, request), = self.group([("old", task2)], drop_reply=True)
            assert result == "appended" and held is False
            assert len(self.chain) == 2 and self.confirmed == 1
            assert len(list((self.case / "confirmation").iterdir())) == 1
            unconfirmed = self.binding(3, 3, self.chain[-1]["row"]["digest"], self.new_id,
                                       self.next_id, secrets.token_hex(16))
            self.probe("new", self.request("append", unconfirmed, claim=self.new_id),
                       "unconfirmed-tail", isolated=True)
        else:
            (_, result, held, reply, request), = self.group([("old", task2)])
            assert result == "appended" and self.confirmed == 2
            (self.case / "evidence" / "2").rename(self.case / "saved-evidence-2")
        append_file(self.case / "hold", b"isolate\n")
        before = inventory(self.case)
        history_count = len(self.chain)
        confirm_count = len(list((self.case / "confirmation").iterdir()))
        expected = "no-proof" if kind == "missing-proof" else "held"
        self.probe("new", self.request("read", claim=self.new_id), expected, isolated=True)
        if len(self.chain) == 1:
            role, binding = "old", b2
        else:
            binding = self.binding(3, 3, self.chain[-1]["row"]["digest"], self.new_id,
                                   self.next_id, secrets.token_hex(16))
            role = "new"
        self.probe(role, self.request("append", binding, claim=self.new_id), expected, isolated=True)
        assert inventory(self.case) == before and (self.case / "hold").exists()
        assert len(self.chain) == history_count
        assert len(list((self.case / "confirmation").iterdir())) == confirm_count
        assert len(list((self.case / "ledger").iterdir())) == history_count

    def run(self):
        self.race("race-old-first", False)
        self.race("race-new-first", True)
        self.sequence()
        for kind in ("mid-exit", "offline", "lost-reply", "missing-proof"):
            self.failure(kind)
        assert self.serial == len(self.nonces)
        print("Finished", self.serial, "fresh processes", dict(sorted(self.counts.items())), flush=True)


def worker():
    root = Path.cwd()
    if (not __debug__ or root.parent.parent != Path("/private/tmp")
            or not root.parent.name.startswith("offline-handoff-") or not root.name.startswith("case-")):
        raise SystemExit("isolated fixture required")
    task = json.loads(sys.stdin.buffer.readline())
    print("ready", flush=True)
    if sys.stdin.buffer.readline() != b"go\n":
        raise SystemExit("missing barrier")
    if task.get("cut") == "mid-exit":
        os._exit(73)
    request = {key: task.get(key) for key in
               ("operation", "nonce", "prefix", "binding", "claim", "connected")}
    if request["operation"] not in ("read", "append") or not request["nonce"]:
        raise SystemExit("invalid operation")
    sys.stdout.buffer.write(encode(request))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int)
    parser.add_argument("--worker", action="store_true")
    args = parser.parse_args()
    if args.worker:
        worker()
        return
    if args.deadline is None:
        parser.error("--deadline is required")
    if sys.version_info[:2] != (3, 14) or not __debug__:
        parser.error("Use Python 3.14 with assertions enabled.")
    if os.geteuid() == 0:
        parser.error("Do not run as root.")
    volume = os.environ.get("SUPERLOOP_VOLUME", "")
    if not volume or volume in (".", "..") or Path(volume).name != volume:
        parser.error("SUPERLOOP_VOLUME must be one volume name under /Volumes.")
    volume_root = Path("/Volumes") / volume
    try:
        on_volume = (ROOT.is_relative_to(volume_root)
                     and ROOT.stat().st_dev == volume_root.stat().st_dev)
    except OSError:
        on_volume = False
    if not on_volume:
        parser.error("ROOT must be on SUPERLOOP_VOLUME with the same device.")
    remaining = args.deadline - time.time()
    if not __debug__ or not 360 < remaining <= 1800:
        parser.error("Use the original deadline with assertions enabled.")
    end = time.monotonic() + remaining
    assert selected == CURRENT and ROOT == Path.cwd()
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="handoff-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    original = check_release()
    try:
        trial = Trial(work, end)
        try:
            trial.run()
        except BaseException:
            if hasattr(trial, "case") and (trial.case / "ledger").is_dir() and not (trial.case / "hold").exists():
                append_file(trial.case / "hold", b"isolate\n")
            raise
    finally:
        assert check_release() == original


if __name__ == "__main__":
    main()
