"""#7 isolated progress protocol experiment. No network, service, or task API."""

from argparse import ArgumentParser
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_baseline import CURRENT
from offline_recovery import ROOT, check_release, selected
from peer_probe import append_file, encode, history

CUTS = {
    "before-node": (71, "parent-only"),
    "partial-node": (72, "invalid-node"),
    "after-node": (73, "unconfirmed-tail"),
    "partial-proof": (74, "invalid-proof"),
    "after-proof": (75, "recorded"),
}


def inventory(root):
    result = {}
    for path in [root, *root.rglob("*")]:
        stat = path.lstat()
        assert not path.is_symlink()
        result[path.relative_to(root)] = (stat.st_ino, stat.st_mtime_ns, stat.st_mode,
                                           path.read_bytes() if path.is_file() else None)
    return result


def record(installation, sequence, value, generation=1, held=False):
    return dict(installation=installation, sequence=sequence, generation=generation,
                digest=sha256(value.encode()).hexdigest(), held=held)


def check_reply(reply, nonce):
    if (not isinstance(reply, dict) or set(reply) != {"nonce", "result", "held"}
            or reply["nonce"] != nonce or type(reply["held"]) is not bool):
        return "unverified"
    return reply["result"]


class Trial:
    def __init__(self, work, end):
        self.work, self.end = work, end
        self.root = Path(tempfile.mkdtemp(prefix="offline-peer-", dir="/private/tmp"))
        append_file(work / "fixture.path", str(self.root).encode())
        self.probe = self.root / "peer_probe.py"
        append_file(self.probe, (HERE / self.probe.name).read_bytes())
        self.counts = Counter()
        self.serial = 0
        self.nonces = set()

    def reserve(self):
        if time.monotonic() + 300 >= self.end:
            raise TimeoutError("reserve five minutes for verification and reporting")

    def start(self, name):
        self.reserve()
        self.case = self.root / ("case-" + name)
        self.case.mkdir()
        ident = secrets.token_hex(16)
        self.first = record(ident, 1, "initial")
        self.second = record(ident, 2, "second")
        self.other = record(ident, 2, "alternative")
        self.third = record(ident, 3, "third", generation=2)
        for name in ("node", "client/history", "witness/history", "witness/intents"):
            folder = self.case / name
            folder.mkdir(parents=True)
            if name != "witness/intents":
                append_file(folder / "1", encode(self.first))
        append_file(self.case / "witness/lock", b"fixture\n")
        self.counts["cases"] += 1

    def stop(self, *, local_only=False):
        # Supervisor action, outside the read-only probes and progress histories.
        for place in (("client",) if local_only else ("client", "witness")):
            marker = self.case / place / "hold"
            if not marker.exists():
                append_file(marker, b"stop\n")
            assert marker.read_bytes() == b"stop\n"

    def group(self, requests):
        self.reserve()
        read = requests[0]["operation"] == "read"
        assert all((r["operation"] == "read") == read for r in requests)
        policy = "(version 1)(allow default)(deny network*)(deny file-write*)"
        if not read:
            for folder in ("node", "witness/history", "witness/intents"):
                policy += "(allow file-write* (subpath " + json.dumps(str(self.case / folder)) + "))"
        cmd = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS", self.probe]
        results = []
        with ExitStack() as stack:
            processes = []
            for request in requests:
                request["nonce"] = secrets.token_hex(24)
                assert request["nonce"] not in self.nonces
                self.nonces.add(request["nonce"])
                p = stack.enter_context(subprocess.Popen(
                    cmd, cwd=self.case, env={"PATH": "/usr/bin:/bin"}, start_new_session=True,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0))
                processes.append(p)
                p.stdin.write(encode(request))
            for p in processes:
                if not select.select([p.stdout], [], [], 10)[0] or p.stdout.readline(64) != b"ready\n":
                    raise AssertionError(("barrier", p.poll(), p.stderr.read(300) if p.poll() is not None else b""))
            for p in processes:
                p.stdin.write(b"go\n")
            for p, request in zip(processes, requests, strict=True):
                out, err = p.communicate(timeout=10)
                self.serial += 1
                log = dict(case=self.case.name, pid=p.pid, code=p.returncode, request=request,
                           out=out.decode(), err=err.decode(), participants=len(processes))
                append_file(self.work / f"check-{self.serial:03}.json", encode(log))
                try:
                    os.killpg(p.pid, 0)
                except ProcessLookupError:
                    pass
                else:
                    raise AssertionError("worker group survived")
                assert not err, err[-300:]
                if request["cut"]:
                    assert p.returncode == CUTS[request["cut"]][0] and not out
                    result = "interrupted"
                else:
                    assert p.returncode == 0
                    reply = json.loads(out)
                    result = check_reply(reply, request["nonce"])
                    assert result != "unverified"
                    if result == "appended":
                        assert reply["held"] is request["new"]["held"]
                    elif result not in ("recorded", "parent-only", "duplicate"):
                        assert reply["held"] is True
                    if read:
                        if not request["connected"] or not request["proof"] or any(
                                (self.case / side / "hold").exists() for side in ("client", "witness")):
                            assert reply["held"] is True
                        self.last_reply = reply
                results.append(result)
                self.counts[request["operation"] + "/" + result] += 1
        return results

    def request(self, old, new, *, write=False, cut="", connected=True, proof=True):
        return dict(operation="append" if write else "read", old=old, new=new,
                    proof=proof, connected=connected, cut=cut)

    def check(self, old, new, expected, *, write=False, diagnostic=False, substitute=None, **options):
        # All diagnostics and rejected appends must leave even a torn tail untouched.
        before = inventory(self.case)
        actual, = self.group([self.request(old, new, write=write, **options)])
        assert actual == expected, (self.case.name, expected, actual)
        if expected not in ("appended", "interrupted"):
            assert inventory(self.case) == before, self.case.name
        if substitute is not None:
            observed = check_reply(substitute, self.last_reply["nonce"])
            append_file(self.work / f"replay-{self.serial}.json", encode(substitute))
            assert observed == "unverified"
            self.counts["replayed-reply"] += 1
            actual = observed
        if actual == "appended":
            self.receive(new)
        elif not diagnostic and (actual not in ("duplicate", "recorded", "held")
                                 or (not write and self.last_reply["held"] and actual != "held")):
            if not any((self.case / place / "hold").exists() for place in ("client", "witness")):
                self.stop(local_only=not options.get("connected", True))

    def receive(self, new):
        assert history(self.case / "node") == history(self.case / "witness/history")
        assert history(self.case / "node")[-1] == new
        assert (self.case / "witness/intents" / str(new["sequence"])).read_bytes() == encode(new)
        append_file(self.case / "client/history" / str(new["sequence"]), encode(new))

    def held(self, old, new, observed):
        self.check(old, new, observed)
        assert self.last_reply["held"]
        self.check(old, new, "held", write=True)
        self.counts["held-rechecks"] += 1

    def advance(self):
        self.check(self.first, self.second, "appended", write=True)

    def normal(self):
        self.start("normal")
        self.advance()
        self.check(self.second, self.third, "appended", write=True)
        self.check(self.first, self.second, "recorded")
        self.check(self.second, self.third, "recorded")
        assert not self.last_reply["held"]
        self.check(self.first, self.second, "duplicate", write=True)
        self.check(self.first, self.other, "conflict", write=True, diagnostic=True)
        bad_parent = dict(self.third, digest=self.first["digest"])
        fourth = record(self.first["installation"], 4, "fourth", generation=2)
        self.check(bad_parent, fourth, "wrong-parent", write=True, diagnostic=True)
        for bad in (dict(fourth, sequence=5), dict(fourth, sequence=1), dict(fourth, generation=1),
                    dict(fourth, generation=4), dict(fourth, installation="0"*32),
                    dict(fourth, digest=""), dict(fourth, held=0), dict(fourth, extra="bad")):
            self.check(self.third, bad, "invalid", write=True, diagnostic=True)
        assert history(self.case / "node") == [self.first, self.second, self.third]

    def race(self, identical, round_no):
        self.start(("repeat-" if identical else "conflict-") + str(round_no))
        candidates = [self.second, self.second if identical else self.other]
        if round_no % 2:
            candidates.reverse()
        results = self.group([self.request(self.first, row, write=True) for row in candidates])
        assert sorted(results) == ["appended", "duplicate" if identical else "conflict"]
        self.receive(candidates[results.index("appended")])
        assert len(history(self.case / "node")) == 2
        assert len(list((self.case / "witness/intents").iterdir())) == 1
        if "conflict" in results:
            self.stop()
        for row, status in zip(candidates, results, strict=True):
            self.check(self.first, row, "conflict" if status == "conflict" else "recorded")
        if not identical:
            self.held(self.first, candidates[results.index("conflict")], "conflict")

    def interruption(self, cut, expected):
        self.start(cut)
        self.check(self.first, self.second, "interrupted", write=True, cut=cut)
        assert history(self.case / "client/history") == [self.first]
        assert (self.case / "witness/intents/2").read_bytes() == encode(self.second)
        self.check(self.first, self.second, expected)
        self.held(self.first, self.second, expected)
        assert history(self.case / "client/history") == [self.first]

    def missing_supervisor(self, cut, expected):
        # Skip the supervisor's isolation step to model its loss during the same crash.
        self.start("cold-" + cut)
        result, = self.group([self.request(self.first, self.second, write=True, cut=cut)])
        assert result == "interrupted"
        before = inventory(self.case)
        self.check(self.first, self.second, expected, diagnostic=True)
        assert self.last_reply["held"] and inventory(self.case) == before
        # Challenge the write gate before any side marker is present. A distinct
        # synthetic successor must not overwrite an intent or an incomplete commit.
        old, new = (self.second, self.third) if cut == "after-proof" else (self.first, self.other)
        denial = "pending" if cut in ("before-node", "after-proof") else expected
        self.check(old, new, denial, write=True)
        self.held(self.first, self.second, expected)

    def dropped_response(self):
        # The transport observes a complete successful response but delivers
        # nothing to the offline client. Do not invoke receive() on reconnect.
        self.start("dropped-response")
        result, = self.group([self.request(self.first, self.second, write=True)])
        assert result == "appended"
        self.counts["dropped-response"] += 1
        self.stop(local_only=True)
        self.check(self.first, self.second, "offline", connected=False)
        self.held(self.first, self.second, "recorded")
        assert history(self.case / "client/history") == [self.first]
        assert history(self.case / "node") == [self.first, self.second]
        assert history(self.case / "witness/history") == [self.first, self.second]

    def retreat(self, name):
        # Move the entire progressed image aside. Keep both versions on disk.
        folder = self.case / name
        saved = self.case / ("saved-" + name.replace("/", "-"))
        folder.rename(saved)
        folder.mkdir()
        append_file(folder / "1", (saved / "1").read_bytes())

    def rollback(self):
        for label in ("node-only", "both", "fork", "missing-proof", "all-old"):
            self.start(label)
            self.advance()
            self.retreat("node")
            status = "node-behind"
            if label in ("both", "all-old"):
                self.retreat("client/history")
            if label == "fork":
                append_file(self.case / "node/2", encode(self.other))
                status = "diverged"
            if label == "missing-proof":
                (self.case / "witness/history").rename(self.case / "saved-proof")
                status = "invalid-proof"
            if label == "all-old":
                self.retreat("witness/history")
                (self.case / "witness/intents").rename(self.case / "saved-intents")
                (self.case / "witness/intents").mkdir()
                # Deliberately misplaced trust: a new nonce cannot expose a joint rewind.
                self.check(self.first, self.second, "parent-only", diagnostic=True)
                self.check(self.first, self.second, "no-proof", proof=False)
            else:
                self.check(self.first, self.second, status)
            self.check(self.first, self.other, "held", write=True)
            for name, old in (("node", "saved-node"), ("witness/history", "saved-proof"),
                              ("witness/history", "saved-witness-history"),
                              ("witness/intents", "saved-intents"), ("client/history", "saved-client-history")):
                if (self.case / old).exists():
                    path = self.case / name
                    if path.exists():
                        path.rename(self.case / ("isolated-" + name.replace("/", "-")))
                    shutil.copytree(self.case / old, path)
            self.held(self.second, self.third, "parent-only")
            assert history(self.case / "node") == [self.first, self.second]

        self.start("restore-before-append")
        self.advance()
        self.retreat("node")
        self.retreat("client/history")
        self.check(self.first, self.other, "node-behind", write=True)
        self.held(self.first, self.other, "node-behind")

        self.start("lost-proof-before-append")
        self.advance()
        self.check(self.second, self.third, "no-proof", write=True, proof=False)
        self.held(self.second, self.third, "parent-only")

        self.start("lost-intent")
        self.advance()
        (self.case / "witness/intents/2").rename(self.case / "saved-intent")
        self.check(self.first, self.second, "recorded", diagnostic=True)
        assert self.last_reply["held"]
        self.check(self.second, self.third, "pending", write=True)
        self.held(self.first, self.second, "recorded")

    def reconnect(self):
        for write in (False, True):
            self.start("offline-" + ("append" if write else "read"))
            self.advance()
            before = inventory(self.case / "witness")
            self.check(self.second, self.third, "offline", write=write, connected=False)
            assert inventory(self.case / "witness") == before
            self.held(self.first, self.second, "recorded")
            self.check(self.second, self.third, "held", write=True)

        self.start("stale-reply")
        self.advance()
        self.check(self.first, self.second, "recorded")
        old_reply = self.last_reply
        self.check(self.second, self.third, "appended", write=True)
        self.check(self.first, self.second, "recorded", substitute=old_reply)
        self.held(self.second, self.third, "recorded")

        self.start("lost-reply-offline")
        self.check(self.first, self.second, "interrupted", write=True, cut="after-proof")
        self.check(self.first, self.second, "offline", connected=False)
        self.held(self.first, self.second, "recorded")
        # Roll the local hold away too. The independent hold must still block a write.
        (self.case / "client/hold").rename(self.case / "saved-local-hold")
        self.held(self.first, self.second, "recorded")

        self.start("held-head")
        frozen = dict(self.second, held=True)
        self.check(self.first, frozen, "appended", write=True)
        assert not any((self.case / place / "hold").exists() for place in ("client", "witness"))
        self.check(frozen, self.third, "held", write=True)
        self.check(self.first, frozen, "held")
        self.held(self.first, frozen, "held")
        self.retreat("node")
        self.held(self.first, self.other, "held")

    def run(self):
        self.normal()
        for i in range(4):
            for same in (False, True):
                self.race(same, i)
        for cut, (_, expected) in CUTS.items():
            self.interruption(cut, expected)
            self.missing_supervisor(cut, expected)
        self.dropped_response()
        self.rollback()
        self.reconnect()
        assert self.serial == len(self.nonces)
        print("Finished", self.serial, "fresh processes", dict(sorted(self.counts.items())), flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True)
    args = parser.parse_args()
    remaining = args.deadline - time.time()
    if not __debug__ or not 300 < remaining <= 1800:
        parser.error("Use the original deadline with assertions enabled.")
    end = time.monotonic() + remaining
    assert selected == CURRENT and ROOT == Path.cwd()
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="peer-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    original = check_release()
    try:
        trial = Trial(work, end)
        try:
            trial.run()
        except BaseException:
            if hasattr(trial, "case") and (trial.case / "witness").is_dir():
                trial.stop()
            raise
    finally:
        assert check_release() == original


if __name__ == "__main__":
    main()
