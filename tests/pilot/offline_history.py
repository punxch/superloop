"""#7 offline history backup, handover, revocation and conflict drills."""

from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
import os
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_baseline import CURRENT
from offline_peer import check_reply, inventory, record
from offline_recovery import ROOT, check_release, selected
from history_probe import validate_chain
from peer_probe import append_file, encode, successor, valid


def chain_prefixes(rows, initial_binding, certs):
    digest = sha256()
    digest.update(encode(initial_binding))
    prefixes = []
    for row in rows:
        digest.update(encode(row))
        cert = certs.get(row["sequence"])
        if cert is not None:
            digest.update(encode(cert))
        prefixes.append(digest.hexdigest())
    return prefixes


def binding_digest(binding):
    return sha256(encode(binding)).hexdigest()


def valid_binding(value):
    return (isinstance(value, dict)
            and set(value) == {"installation", "generation", "node", "token"}
            and isinstance(value["installation"], str)
            and re.fullmatch(r"[0-9a-f]{32}", value["installation"]) is not None
            and type(value["generation"]) is int and value["generation"] > 0
            and isinstance(value["node"], str)
            and re.fullmatch(r"[0-9a-f]{32}", value["node"]) is not None
            and isinstance(value["token"], str)
            and re.fullmatch(r"[0-9a-f]{64}", value["token"]) is not None)


def tree_bytes(root):
    return {path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob("*") if path.is_file()}


class Coordinator:
    """Single-writer, in-memory high-water authority. Never rebuilt from disk."""

    def __init__(self, harness, tag="main"):
        self.harness = harness
        self.states = {}
        self.held = {}
        self.node_held = {}
        self.isolation_dir = harness.work / (tag + "-isolation")
        self.isolation_dir.mkdir(exist_ok=True)
        for marker in self.isolation_dir.iterdir():
            if marker.is_file() and marker.name.endswith(".hold"):
                base = marker.name[:-5]
                installation, key = base.split("-", 1)
                if key == "active":
                    self.held[installation] = True
                else:
                    self.node_held[(installation, key)] = True

    def isolate(self, installation, *, active=False, key=None):
        if active:
            self.held[installation] = True
            marker_key = "active"
        else:
            self.node_held[(installation, key)] = True
            marker_key = key
        marker = self.isolation_dir / f"{installation}-{marker_key}.hold"
        if not marker.exists():
            append_file(marker, b"stop\n")

    def is_held(self, installation, target_digest=None):
        if self.held.get(installation, False):
            return True
        state = self.states.get(installation)
        if state is not None and state["held"]:
            return True
        if target_digest and (state is None or target_digest != state["digest"]):
            return self.node_held.get((installation, target_digest), False)
        return False

    def enroll(self, label):
        installation = secrets.token_hex(16)
        binding = dict(installation=installation, generation=1,
                       node=secrets.token_hex(16), token=secrets.token_hex(32))
        row = record(installation, 1, "genesis-" + label, generation=1)
        site = self.harness.new_case(label)
        for name in ("node/history", "independent/history", "client/history", "handovers"):
            (site / name).mkdir(parents=True)
        append_file(site / "registration.json", encode(binding))
        append_file(site / "node/binding.json", encode(binding))
        for name in ("node/history", "independent/history", "client/history"):
            append_file(site / name / "1", encode(row))
        state = dict(installation=installation, rows=[row],
                     prefixes=chain_prefixes([row], binding, {}),
                     initial_binding=binding, certs={},
                     binding=binding, digest=binding_digest(binding), held=False,
                     active_site=site, pending={}, retired=set())
        self.states[installation] = state
        return installation, site, row, binding

    def evidence(self, installation, target_digest=None):
        state = self.states.get(installation)
        if state is None:
            return None
        held = self.held.get(installation, False) or state["held"]
        if target_digest and target_digest != state["digest"]:
            held = held or self.node_held.get((installation, target_digest), False)
        return dict(installation=installation, sequence=len(state["rows"]),
                    chain_digest=state["prefixes"][-1], prefixes=list(state["prefixes"]),
                    generation=state["binding"]["generation"],
                    binding_digest=state["digest"], held=held)

    def reply(self, challenge, installation):
        head = self.evidence(installation, challenge.get("binding"))
        return encode(dict(nonce=challenge["nonce"], installation=installation, head=head))

    def prepare_handover(self, installation, label):
        state = self.states[installation]
        new_site = self.harness.clone_site(state["active_site"], label + "-new")
        new_binding = dict(installation=installation,
                           generation=state["binding"]["generation"] + 1,
                           node=secrets.token_hex(16), token=secrets.token_hex(32))
        old_binding_path = new_site / "node/binding.json"
        old_binding_path.rename(new_site / ("binding.previous-" + secrets.token_hex(4) + ".json"))
        append_file(old_binding_path, encode(new_binding))
        digest = binding_digest(new_binding)
        state["pending"][digest] = (new_site, new_binding)
        return new_site, new_binding

    def handle_proposal(self, proposal, *, deliver=True):
        try:
            installation = proposal["installation"]
            binding = proposal["binding"]
            old = proposal["old"]
            new = proposal["new"]
        except (KeyError, TypeError):
            return "invalid"
        state = self.states.get(installation)
        if state is None:
            return "no-evidence"
        if not valid_binding(binding) or binding["installation"] != installation:
            return "invalid"
        if binding_digest(binding) != state["digest"] or binding != state["binding"]:
            return "revoked"
        if self.is_held(installation, state["digest"]):
            return "held"
        rows = state["rows"]
        if (not valid(old) or not valid(new)
                or old["installation"] != installation or new["installation"] != installation):
            self.isolate(installation, active=True)
            return "invalid"
        if old["sequence"] < 1 or old["sequence"] > len(rows) or rows[old["sequence"] - 1] != old:
            self.isolate(installation, active=True)
            return "conflict"
        if new["sequence"] <= len(rows):
            if rows[new["sequence"] - 1] == new:
                return "duplicate"
            self.isolate(installation, active=True)
            return "conflict"
        if old["sequence"] != len(rows) or new["sequence"] != len(rows) + 1 or not successor(old, new):
            self.isolate(installation, active=True)
            return "conflict"
        next_binding = proposal.get("next_binding")
        site = state["active_site"]
        if new["generation"] == old["generation"]:
            if next_binding is not None:
                self.isolate(installation, active=True)
                return "invalid"
            for name in ("node/history", "independent/history"):
                append_file(site / name / str(new["sequence"]), encode(new))
            if deliver:
                append_file(site / "client/history" / str(new["sequence"]), encode(new))
        elif new["generation"] == old["generation"] + 1:
            if (next_binding is None or not valid_binding(next_binding)
                    or next_binding["installation"] != installation
                    or next_binding["generation"] != new["generation"]
                    or next_binding["node"] == state["binding"]["node"]
                    or next_binding["token"] == state["binding"]["token"]):
                self.isolate(installation, active=True)
                return "invalid"
            next_digest = binding_digest(next_binding)
            pending = state["pending"].get(next_digest)
            if pending is None or pending[1] != next_binding:
                self.isolate(installation, active=True)
                return "invalid"
            next_site = pending[0]
            cert = dict(installation=installation, sequence=new["sequence"],
                        generation=new["generation"], predecessor=old["digest"],
                        previous_node=state["binding"]["node"], previous_binding=state["digest"],
                        new_binding=next_binding)
            for name in ("node/history", "independent/history"):
                append_file(next_site / name / str(new["sequence"]), encode(new))
            if deliver:
                append_file(next_site / "client/history" / str(new["sequence"]), encode(new))
            append_file(next_site / "handovers" / str(new["sequence"]), encode(cert))
            state["certs"][new["sequence"]] = cert
            state["retired"].add(state["digest"])
            state["binding"] = next_binding
            state["digest"] = next_digest
            state["active_site"] = next_site
            del state["pending"][next_digest]
        else:
            self.isolate(installation, active=True)
            return "invalid"
        state["rows"].append(new)
        state["prefixes"] = chain_prefixes(state["rows"], state["initial_binding"],
                                           state["certs"])
        state["held"] = state["held"] or new["held"]
        return "appended"


class Harness:
    def __init__(self, work, end, *, private=None):
        self.work = work if private is None else private
        self.logs = work / "logs"
        self.end = end
        self.root = Path(tempfile.mkdtemp(prefix="offline-history-", dir="/private/tmp"))
        self.sites = self.root if private is None else private
        append_file(work / "fixture.path", str(self.root).encode())
        self.probe = self.root / "history_probe.py"
        append_file(self.probe, (HERE / "history_probe.py").read_bytes())
        append_file(self.root / "peer_probe.py", (HERE / "peer_probe.py").read_bytes())
        self.case_no = 0
        self.serial = 0
        self.nonces = set()
        self.groups = {}
        self.counts = Counter()
        self.last_response = b""

    def reserve(self):
        if time.monotonic() + 360 >= self.end:
            raise TimeoutError("reserve six minutes for verification and reporting")

    def new_case(self, label):
        self.reserve()
        self.case_no += 1
        path = self.sites / f"case-{self.case_no:03}-{label}"
        path.mkdir()
        return path

    def clone_site(self, source, label):
        target = self.new_case(label)
        shutil.copytree(source, target, dirs_exist_ok=True)
        return target

    def count(self, group, key):
        self.groups.setdefault(group, Counter())[key] += 1
        self.counts[group + "/" + key] += 1

    def log(self, group, entry):
        self.serial += 1
        folder = self.logs / group
        folder.mkdir(parents=True, exist_ok=True)
        append_file(folder / f"{self.serial:04d}.json", encode(entry))

    def variant(self, base, label, rows, *, binding=None, handovers=None, mtime=None,
                client_rows=None):
        target = self.new_case(label)
        for name in ("node/history", "independent/history", "client/history", "handovers"):
            (target / name).mkdir(parents=True)
        append_file(target / "registration.json", (base / "registration.json").read_bytes())
        binding_raw = ((base / "node/binding.json").read_bytes() if binding is None
                       else encode(binding))
        append_file(target / "node/binding.json", binding_raw)
        for source in ("node", "independent", "client"):
            source_rows = client_rows if source == "client" and client_rows is not None else rows
            for row in source_rows:
                append_file(target / source / "history" / str(row["sequence"]), encode(row))
        if handovers is None:
            for item in (base / "handovers").iterdir():
                if item.is_file():
                    append_file(target / "handovers" / item.name, item.read_bytes())
        else:
            for seq, cert in handovers.items():
                append_file(target / "handovers" / str(seq), encode(cert))
        if mtime is not None:
            for path in [target, *target.rglob("*")]:
                os.utime(path, (mtime, mtime))
        return target

    def commit_next(self, coord, installation, value, *, generation=None, held=False, deliver=True):
        state = coord.states[installation]
        head = state["rows"][-1]
        row = record(installation, head["sequence"] + 1, value,
                     generation=head["generation"] if generation is None else generation, held=held)
        site = state["active_site"]
        binding = json.loads((site / "node/binding.json").read_bytes())
        proposal = dict(nonce=secrets.token_hex(24), installation=installation,
                        binding=binding, old=head, new=row)
        decision = coord.handle_proposal(proposal, deliver=deliver)
        assert decision == "appended", decision
        return row

    def handover_direct(self, coord, installation, value, *, deliver=True):
        new_site, new_binding = coord.prepare_handover(installation, value)
        state = coord.states[installation]
        head = state["rows"][-1]
        row = record(installation, head["sequence"] + 1, value,
                     generation=head["generation"] + 1)
        old_binding = json.loads((state["active_site"] / "node/binding.json").read_bytes())
        proposal = dict(nonce=secrets.token_hex(24), installation=installation,
                        binding=old_binding, old=head, new=row, next_binding=new_binding)
        decision = coord.handle_proposal(proposal, deliver=deliver)
        assert decision == "appended", decision
        return new_site, new_binding, row

    def run_writer(self, group, request, write_root, *, expect_code=0):
        self.reserve()
        policy = ("(version 1)(allow default)(deny network*)(deny file-write*)"
                  "(allow file-write* (subpath " + json.dumps(str(write_root)) + "))")
        command = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS",
                   self.probe, "writer"]
        process = subprocess.Popen(command, cwd=self.root, env={"PATH": "/usr/bin:/bin"},
                                   start_new_session=True, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        out, err = process.communicate(encode(request), timeout=10)
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("writer group survived")
        self.log(group, dict(pid=process.pid, code=process.returncode, request=request,
                             response="", out=out.decode(), err=err.decode()))
        assert not err, err[-300:]
        assert process.returncode == expect_code, (request.get("mode"), process.returncode, expect_code)
        self.count(group, "writer/" + ("cut" if expect_code else "complete"))
        return process.pid

    def copy_process(self, group, source, target, *, cut="", cut_name="", expect_code=0):
        request = dict(mode="copy", source=str(source), target=str(target),
                       cut=cut, cut_name=cut_name)
        return self.run_writer(group, request, target, expect_code=expect_code)

    def write_half(self, group, site, relative, raw, *, expect_code=83):
        request = dict(mode="write-half", target=str(site), path=relative, raw_hex=raw.hex())
        return self.run_writer(group, request, site, expect_code=expect_code)

    def check(self, coord, installation, site, *, group, expect=None, expect_held=None,
              head_override=None, substitution=None):
        self.reserve()
        before = inventory(site)
        policy = "(version 1)(allow default)(deny network*)(deny file-write*)"
        command = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS",
                   self.probe, "verify"]
        process = subprocess.Popen(command, cwd=site, env={"PATH": "/usr/bin:/bin"},
                                   start_new_session=True, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            if not select.select([process.stdout], [], [], 10)[0]:
                raise TimeoutError("no challenge")
            line = process.stdout.readline(8192)
            if not line:
                raise AssertionError(("challenge missing", process.poll()))
            challenge = json.loads(line)
            nonce = challenge["nonce"]
            assert nonce not in self.nonces
            self.nonces.add(nonce)
            target = challenge.get("binding")
            was_held = coord.is_held(installation, target)
            if head_override is not None:
                response = encode(dict(nonce=nonce, installation=installation, head=head_override))
            elif substitution is not None:
                response = substitution
            else:
                response = coord.reply(challenge, installation)
            self.last_response = response
            out, err = process.communicate(response, timeout=10)
        except BaseException:
            if process.poll() is None:
                process.kill()
                process.wait()
            raise
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("probe group survived")
        self.log(group, dict(case=site.name, pid=process.pid, code=process.returncode,
                             challenge=challenge, response=response.decode(errors="replace"),
                             out=out.decode(errors="replace"), err=err.decode(errors="replace")))
        assert not err, err[-300:]
        assert process.returncode == 0, process.returncode
        reply = json.loads(out)
        result = check_reply(reply, nonce)
        assert result != "unverified", reply
        held = reply["held"]
        assert inventory(site) == before, "read-only check changed fixture"
        assert held is (was_held or result != "current"), (
            group, site.name, result, held, was_held)
        if result != "current" or held:
            state = coord.states.get(installation)
            if target and state is not None and target in state["retired"]:
                coord.isolate(installation, key=target, active=False)
            else:
                coord.isolate(installation, active=True)
        if expect is not None:
            assert result == expect, (group, site.name, result, expect)
        if expect_held is not None:
            assert was_held is expect_held, (group, site.name, was_held, expect_held)
        self.count(group, "fresh/" + result)
        self.count(group, "held/" + ("yes" if held else "no"))
        return result, held

    def run_workers(self, coord, group, specs, *, deliver=True, reply_drop=False):
        self.reserve()
        policy = "(version 1)(allow default)(deny network*)(deny file-write*)"
        command = ["/usr/bin/sandbox-exec", "-p", policy, sys.executable, "-IBS",
                   self.probe, "worker"]
        workers = []
        for spec in specs:
            process = subprocess.Popen(command, cwd=spec["site"], env={"PATH": "/usr/bin:/bin"},
                                       start_new_session=True, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
            config = {key: spec[key] for key in ("old", "new", "next_binding", "offline", "nonce")
                      if spec.get(key) is not None}
            workers.append((process, spec, config))
            process.stdin.write(encode(config))
        for process, spec, config in workers:
            if not select.select([process.stdout], [], [], 10)[0] \
                    or process.stdout.readline(64) != b"ready\n":
                if process.poll() is None:
                    process.kill()
                    process.wait()
                raise AssertionError(("barrier", spec["site"].name, process.poll()))
        for process, spec, config in workers:
            process.stdin.write(b"go\n")
        results = []
        for process, spec, config in workers:
            proposal = None
            response = None
            line = b""
            if select.select([process.stdout], [], [], 10)[0]:
                line = process.stdout.readline(65536)
            if not line:
                process.stdin.close()
                process.wait(timeout=10)
                rest = process.stdout.read()
                err = process.stderr.read()
                try:
                    os.killpg(process.pid, 0)
                except ProcessLookupError:
                    pass
                else:
                    raise AssertionError("worker group survived")
                code = process.returncode
                decision = "offline" if code == 76 else "error"
                self.log(group, dict(case=spec["site"].name, pid=process.pid, code=code,
                                     config=config, proposal=None, response=None,
                                     out=rest.decode(errors="replace"), err=err.decode(errors="replace")))
                assert not err, err[-300:]
                assert code == 76, (spec.get("label"), code)
                self.count(group, "worker/" + decision)
                results.append(dict(decision=decision, code=code, pid=process.pid,
                                    proposal=None, response=None, site=spec["site"]))
                continue
            proposal = json.loads(line)
            decision = coord.handle_proposal(proposal, deliver=deliver)
            if reply_drop:
                process.stdin.close()
                response = None
            else:
                response = encode(dict(nonce=proposal.get("nonce"), decision=decision))
                process.stdin.write(response)
                process.stdin.close()
            process.wait(timeout=10)
            rest = process.stdout.read()
            err = process.stderr.read()
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                pass
            else:
                raise AssertionError("worker group survived")
            code = process.returncode
            self.log(group, dict(case=spec["site"].name, pid=process.pid, code=code,
                                 config=config, proposal=proposal,
                                 response=response.decode() if response else None,
                                 out=(line + rest).decode(errors="replace"),
                                 err=err.decode(errors="replace")))
            assert not err, err[-300:]
            assert code == (77 if reply_drop else 0), (spec.get("label"), code)
            self.count(group, "worker/" + decision)
            results.append(dict(decision=decision, code=code, pid=process.pid,
                                proposal=proposal, response=response, site=spec["site"]))
        return results

    def blocked(self, coord, group, installation, site, head, label):
        before = inventory(site)
        new = record(installation, head["sequence"] + 1, "blocked-" + label,
                     generation=head["generation"])
        result, = self.run_workers(coord, group, [dict(site=site, old=head, new=new)])
        assert result["decision"] in ("held", "revoked", "no-evidence", "conflict"), result
        assert inventory(site) == before
        self.count(group, "blocked/proposal")
        return result["decision"]

    def group1(self):
        g = "1-backup"
        coord = self.coord
        # Complete backup, restore to a new copy, and verify against the live head.
        installation, site, _, _ = coord.enroll("g1-full")
        self.commit_next(coord, installation, "g1-full-2")
        backup = self.new_case("g1-full-backup")
        self.copy_process(g, site, backup)
        restored = self.new_case("g1-full-restored")
        self.copy_process(g, backup, restored)
        assert tree_bytes(restored) == tree_bytes(site)
        self.check(coord, installation, restored, group=g, expect="current", expect_held=False)
        self.count(g, "item/full-backup-restore")

        # A real backup process exits halfway through writing one file.
        installation, site, _, _ = coord.enroll("g1-bcut")
        self.commit_next(coord, installation, "g1-bcut-2")
        before = inventory(site)
        target = self.new_case("g1-bcut-target")
        self.copy_process(g, site, target, cut="mid-file", cut_name="node/history/2",
                          expect_code=81)
        partial = target / "node/history/2"
        assert partial.is_file()
        assert 0 < len(partial.read_bytes()) < len((site / "node/history/2").read_bytes())
        assert inventory(site) == before
        self.count(g, "item/backup-half-exit")
        self.check(coord, installation, target, group=g, expect="unknown", expect_held=False)
        self.check(coord, installation, target, group=g, expect="unknown", expect_held=True)

        # A real restore process exits halfway through writing one file.
        installation, site, _, _ = coord.enroll("g1-rcut")
        self.commit_next(coord, installation, "g1-rcut-2")
        backup = self.new_case("g1-rcut-backup")
        self.copy_process(g, site, backup)
        before = inventory(site)
        target = self.new_case("g1-rcut-target")
        self.copy_process(g, backup, target, cut="mid-file", cut_name="node/history/2",
                          expect_code=81)
        partial = target / "node/history/2"
        assert partial.is_file()
        assert 0 < len(partial.read_bytes()) < len((backup / "node/history/2").read_bytes())
        assert inventory(site) == before
        self.count(g, "item/restore-half-exit")
        self.check(coord, installation, target, group=g, expect="unknown", expect_held=False)
        self.check(coord, installation, target, group=g, expect="unknown", expect_held=True)
        self.check(coord, installation, site, group=g, expect="current", expect_held=True)

        # Old, missing, corrupt, truncated and missing-middle records.
        for kind in ("old", "missing", "corrupt", "truncated", "middle"):
            installation, site, _, _ = coord.enroll("g1-" + kind)
            self.commit_next(coord, installation, "g1-" + kind + "-2")
            old_snapshot = (self.clone_site(site, "g1-" + kind + "-snap2")
                            if kind == "old" else None)
            self.commit_next(coord, installation, "g1-" + kind + "-3")
            if kind == "old":
                case = old_snapshot
            else:
                case = self.clone_site(site, "g1-" + kind + "-bad")
                if kind == "missing":
                    (case / "node/history").rename(case / "saved-node-history")
                elif kind == "corrupt":
                    (case / "independent/history/3").rename(case / "saved-independent-3")
                    append_file(case / "independent/history/3", b"not-json\n")
                elif kind == "truncated":
                    raw = (case / "client/history/3").read_bytes()
                    (case / "client/history/3").rename(case / "saved-client-3")
                    append_file(case / "client/history/3", raw[:len(raw) // 2])
                else:
                    (case / "node/history/2").rename(case / "saved-node-2")
            expected = "stale" if kind == "old" else "unknown"
            self.check(coord, installation, case, group=g, expect=expected, expect_held=False)
            self.check(coord, installation, case, group=g, expect=expected, expect_held=True)
            head = coord.states[installation]["rows"][-1]
            self.blocked(coord, g, installation, case, head, kind)
            self.count(g, "item/" + kind)

        # Separate retreats of client, node and independent history.
        for kind in ("client", "node", "independent"):
            installation, site, _, _ = coord.enroll("g1-retreat-" + kind)
            self.commit_next(coord, installation, "g1-retreat-" + kind + "-2")
            self.commit_next(coord, installation, "g1-retreat-" + kind + "-3")
            case = self.clone_site(site, "g1-retreat-" + kind + "-bad")
            (case / kind / "history/3").rename(case / ("saved-" + kind + "-3"))
            self.check(coord, installation, case, group=g, expect="stale", expect_held=False)
            self.check(coord, installation, case, group=g, expect="stale", expect_held=True)
            head = coord.states[installation]["rows"][-1]
            self.blocked(coord, g, installation, case, head, "retreat-" + kind)
            self.count(g, "item/retreat-" + kind)

        # Joint rollback: retained external head catches it; old evidence would miss.
        installation, site, _, _ = coord.enroll("g1-joint")
        self.commit_next(coord, installation, "g1-joint-2")
        past = self.clone_site(site, "g1-joint-past2")
        past_bytes = tree_bytes(past)
        old_evidence = coord.evidence(installation)
        self.commit_next(coord, installation, "g1-joint-3")
        rollback = self.clone_site(past, "g1-joint-rollback")
        assert tree_bytes(rollback) == past_bytes
        # Negative control: identical bytes and a trusted old head would pass.
        self.check(coord, installation, rollback, group=g, expect="current",
                   expect_held=False, head_override=old_evidence)
        self.count(g, "negative/old-evidence-would-miss")
        self.check(coord, installation, rollback, group=g, expect="stale", expect_held=False)
        self.check(coord, installation, rollback, group=g, expect="stale", expect_held=True)
        head = coord.states[installation]["rows"][-1]
        self.blocked(coord, g, installation, rollback, head, "joint-rollback")
        # Complete loss of the in-memory head: no evidence, never treated as latest.
        lost = Coordinator(self, "g1-lost")
        self.check(lost, installation, rollback, group=g, expect="unknown", expect_held=False)
        before = inventory(rollback)
        result = self.run_workers(lost, g, [dict(site=rollback, old=head,
                                                 new=record(installation, head["sequence"] + 1,
                                                            "g1-lost-write",
                                                            generation=head["generation"]))])
        assert result[0]["decision"] == "no-evidence", result
        assert inventory(rollback) == before
        self.count(g, "item/joint-retained-and-lost")

        # Restoring the latest copy after isolation keeps the quarantine.
        installation, site, _, _ = coord.enroll("g1-quarantine")
        self.commit_next(coord, installation, "g1-quarantine-2")
        stale = self.clone_site(site, "g1-quarantine-stale")
        self.commit_next(coord, installation, "g1-quarantine-3")
        latest = self.clone_site(site, "g1-quarantine-latest")
        self.check(coord, installation, stale, group=g, expect="stale", expect_held=False)
        self.check(coord, installation, stale, group=g, expect="stale", expect_held=True)
        restored_latest = self.clone_site(latest, "g1-quarantine-restored")
        self.check(coord, installation, restored_latest, group=g,
                   expect="current", expect_held=True)
        head = coord.states[installation]["rows"][-1]
        self.blocked(coord, g, installation, restored_latest, head, "restored-quarantine")
        self.count(g, "item/restore-quarantine")

    def group2(self):
        g = "2-handover"
        coord = self.coord
        # Normal handover by an independent old-node process, then takeover.
        installation, old_site, _, _ = coord.enroll("g2-normal")
        self.commit_next(coord, installation, "g2-normal-2")
        state = coord.states[installation]
        row2 = state["rows"][-1]
        new_site, new_binding = coord.prepare_handover(installation, "g2-normal")
        handover_row = record(installation, 3, "g2-normal-handover", generation=2)
        result, = self.run_workers(coord, g, [dict(site=old_site, old=row2, new=handover_row,
                                                     next_binding=new_binding)])
        assert result["decision"] == "appended", result
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        before_new = inventory(new_site)
        result, = self.run_workers(coord, g, [dict(site=old_site, old=row2,
                                                     new=record(installation, 3, "g2-old-try",
                                                                generation=1))])
        assert result["decision"] == "revoked", result
        assert inventory(new_site) == before_new
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        self.commit_next(coord, installation, "g2-normal-4")
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        self.count(g, "item/normal-handover")

        # Handover request is lost in the network before reaching the coordinator.
        installation, old_site, _, _ = coord.enroll("g2-offline")
        self.commit_next(coord, installation, "g2-offline-2")
        state = coord.states[installation]
        row2 = state["rows"][-1]
        new_site, new_binding = coord.prepare_handover(installation, "g2-offline")
        result, = self.run_workers(coord, g, [dict(site=old_site, offline=True)])
        assert result["decision"] == "offline" and result["code"] == 76, result
        coord.isolate(installation, active=True)
        reopened = Coordinator(self, "main")
        assert reopened.is_held(installation)
        assert (coord.isolation_dir / f"{installation}-active.hold").is_file()
        self.check(coord, installation, old_site, group=g, expect="current", expect_held=True)
        self.check(coord, installation, old_site, group=g, expect="current", expect_held=True)
        assert not (new_site / "node/history/3").exists()
        assert self.blocked(coord, g, installation, old_site, row2, "network-break") == "held"
        self.count(g, "item/network-break")

        # Handover writer process exits after writing half of the handover row.
        installation, old_site, _, _ = coord.enroll("g2-exit")
        self.commit_next(coord, installation, "g2-exit-2")
        state = coord.states[installation]
        row2 = state["rows"][-1]
        new_site, new_binding = coord.prepare_handover(installation, "g2-exit")
        raw = encode(record(installation, 3, "g2-exit-handover", generation=2))
        self.write_half(g, new_site, "node/history/3", raw, expect_code=83)
        partial = new_site / "node/history/3"
        assert partial.is_file() and 0 < len(partial.read_bytes()) < len(raw)
        self.check(coord, installation, new_site, group=g, expect="unknown", expect_held=False)
        self.check(coord, installation, new_site, group=g, expect="unknown", expect_held=True)
        self.check(coord, installation, old_site, group=g, expect="current", expect_held=True)
        self.blocked(coord, g, installation, old_site, row2, "handover-exit")
        self.count(g, "item/process-exit")

        # Handover reply is lost after a durable commit: client is not confirmed.
        installation, old_site, _, _ = coord.enroll("g2-reply-lost")
        self.commit_next(coord, installation, "g2-reply-lost-2")
        state = coord.states[installation]
        row2 = state["rows"][-1]
        new_site, new_binding = coord.prepare_handover(installation, "g2-reply-lost")
        handover_row = record(installation, 3, "g2-reply-lost-handover", generation=2)
        result, = self.run_workers(coord, g, [dict(site=old_site, old=row2, new=handover_row,
                                                     next_binding=new_binding)],
                                   deliver=False, reply_drop=True)
        assert result["decision"] == "appended" and result["code"] == 77, result
        assert (new_site / "node/history/3").is_file()
        assert (new_site / "independent/history/3").is_file()
        assert (new_site / "handovers/3").is_file()
        assert not (new_site / "client/history/3").exists()
        coord.isolate(installation, active=True)
        self.check(coord, installation, new_site, group=g, expect="stale", expect_held=True)
        assert not (new_site / "client/history/3").exists()
        self.check(coord, installation, new_site, group=g, expect="stale", expect_held=True)
        assert not (new_site / "client/history/3").exists()
        assert self.blocked(coord, g, installation, new_site, handover_row, "reply-lost") == "held"
        self.count(g, "item/reply-lost-reconnect")

        # Handover certificate missing, then restored: quarantine does not clear.
        installation, old_site, _, _ = coord.enroll("g2-missing")
        self.commit_next(coord, installation, "g2-missing-2")
        new_site, new_binding, handover_row = self.handover_direct(coord, installation, "g2-missing-h")
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        cert = new_site / "handovers/3"
        cert.rename(new_site / "saved-handover-3")
        self.check(coord, installation, new_site, group=g, expect="unknown", expect_held=False)
        self.check(coord, installation, new_site, group=g, expect="unknown", expect_held=True)
        (new_site / "saved-handover-3").rename(cert)
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=True)
        self.blocked(coord, g, installation, new_site, handover_row, "missing-handover")
        self.count(g, "item/missing-handover-evidence")

        # A replayed coordinator reply is rejected by the independent nonce.
        installation, site, _, _ = coord.enroll("g2-replay")
        self.commit_next(coord, installation, "g2-replay-2")
        self.check(coord, installation, site, group=g, expect="current", expect_held=False)
        old_response = self.last_response
        self.check(coord, installation, site, group=g, expect="unknown", expect_held=False,
                   substitution=old_response)
        self.check(coord, installation, site, group=g, expect="current", expect_held=True)
        self.count(g, "item/response-replay")

        # Old revoked node and active new node race on the same predecessor.
        for order in ("old-first", "new-first"):
            installation, old_site, _, _ = coord.enroll("g2-race-" + order)
            self.commit_next(coord, installation, "g2-race-" + order + "-2")
            state = coord.states[installation]
            row2 = state["rows"][-1]
            new_site, new_binding = coord.prepare_handover(installation, "g2-race-" + order)
            handover_row = record(installation, 3, "g2-race-" + order + "-h", generation=2)
            result, = self.run_workers(coord, g, [dict(site=old_site, old=row2, new=handover_row,
                                                         next_binding=new_binding)])
            assert result["decision"] == "appended"
            old_attempt = record(installation, 4, "g2-old-race-" + order, generation=2)
            new_attempt = record(installation, 4, "g2-new-race-" + order, generation=2)
            old_spec = dict(site=old_site, old=handover_row, new=old_attempt, label="old")
            new_spec = dict(site=new_site, old=handover_row, new=new_attempt, label="new")
            specs = [old_spec, new_spec] if order == "old-first" else [new_spec, old_spec]
            before_old = inventory(old_site)
            results = self.run_workers(coord, g, specs)
            decisions = sorted(item["decision"] for item in results)
            assert decisions == ["appended", "revoked"], decisions
            assert inventory(old_site) == before_old
            winner = next(item for item in results if item["decision"] == "appended")
            assert winner["proposal"]["binding"] == new_binding
            assert len(coord.states[installation]["rows"]) == 4
            self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
            self.count(g, "item/race-" + order)

        # Two active proposals after the same predecessor produce one successor.
        installation, site, _, _ = coord.enroll("g2-active-race")
        self.commit_next(coord, installation, "g2-active-race-2")
        state = coord.states[installation]
        head = state["rows"][-1]
        results = self.run_workers(coord, g, [
            dict(site=site, old=head, new=record(installation, 3, "g2-race-a", generation=1)),
            dict(site=site, old=head, new=record(installation, 3, "g2-race-b", generation=1)),
        ])
        assert sorted(item["decision"] for item in results) == ["appended", "conflict"]
        assert len(coord.states[installation]["rows"]) == 3
        for name in ("node", "independent", "client"):
            assert len(list((site / name / "history").iterdir())) == 3
        self.check(coord, installation, site, group=g, expect="current", expect_held=True)
        self.count(g, "item/unique-progress-successor")

        # Two handover proposals after the same predecessor produce one successor.
        installation, old_site, _, _ = coord.enroll("g2-handover-race")
        self.commit_next(coord, installation, "g2-handover-race-2")
        row2 = coord.states[installation]["rows"][-1]
        site1, binding1 = coord.prepare_handover(installation, "g2-h1")
        site2, binding2 = coord.prepare_handover(installation, "g2-h2")
        results = self.run_workers(coord, g, [
            dict(site=old_site, old=row2, new=record(installation, 3, "g2-h-a", generation=2),
                 next_binding=binding1),
            dict(site=old_site, old=row2, new=record(installation, 3, "g2-h-b", generation=2),
                 next_binding=binding2),
        ])
        assert sorted(item["decision"] for item in results) == ["appended", "revoked"]
        assert len(coord.states[installation]["rows"]) == 3
        self.check(coord, installation, coord.states[installation]["active_site"], group=g,
                   expect="current", expect_held=False)
        self.count(g, "item/unique-handover-successor")

    def group3(self):
        g = "3-revoked"
        coord = self.coord
        installation, old_site, row1, _ = coord.enroll("g3")
        backup_seq1 = self.clone_site(old_site, "g3-seq1")
        self.commit_next(coord, installation, "g3-2")
        state = coord.states[installation]
        row2 = state["rows"][-1]
        new_site, new_binding = coord.prepare_handover(installation, "g3")
        handover_row = record(installation, 3, "g3-handover", generation=2)
        result, = self.run_workers(coord, g, [dict(site=old_site, old=row2, new=handover_row,
                                                     next_binding=new_binding)])
        assert result["decision"] == "appended"
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)

        # Old node comes back online: stale and quarantined separately, new node stays open.
        self.check(coord, installation, old_site, group=g, expect="stale", expect_held=False)
        assert coord.states[installation]["held"] is False
        old_response = self.last_response
        self.check(coord, installation, old_site, group=g, expect="stale", expect_held=True)
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        self.count(g, "item/reonline-old-query")

        before_new = inventory(new_site)
        old_new = record(installation, 3, "g3-old-online", generation=1)
        reonline = self.run_workers(coord, g, [dict(site=old_site, old=row2, new=old_new)])
        assert reonline[0]["decision"] == "revoked", reonline
        assert inventory(new_site) == before_new
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        restored = self.run_workers(coord, g, [dict(site=backup_seq1, old=row1,
                                                     new=record(installation, 2, "g3-old-backup",
                                                                generation=1))])
        assert restored[0]["decision"] == "revoked", restored
        assert inventory(new_site) == before_new
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        self.count(g, "item/old-backup-rejected")

        # Replay the exact old proposal and nonce: still revoked, no mutation.
        replayed = self.run_workers(coord, g, [dict(site=old_site, old=row2, new=old_new,
                                                     nonce=reonline[0]["proposal"]["nonce"])])
        assert replayed[0]["decision"] == "revoked", replayed
        assert inventory(new_site) == before_new
        self.count(g, "item/replayed-proposal")

        # Duplicate an already-recorded active proposal: idempotent, no second row.
        active_row = record(installation, 4, "g3-active-4", generation=2)
        first = self.run_workers(coord, g, [dict(site=new_site, old=handover_row,
                                                 new=active_row)])
        assert first[0]["decision"] == "appended", first
        before_duplicate = inventory(new_site)
        duplicate = self.run_workers(coord, g, [dict(site=new_site, old=handover_row,
                                                      new=active_row,
                                                      nonce=first[0]["proposal"]["nonce"])])
        assert duplicate[0]["decision"] == "duplicate", duplicate
        assert inventory(new_site) == before_duplicate
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        self.count(g, "item/duplicate-active")

        # A late old reply replayed to the old copy is rejected; active copy untouched.
        self.check(coord, installation, old_site, group=g, expect="unknown", expect_held=True,
                   substitution=old_response)
        assert coord.states[installation]["held"] is False
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        self.count(g, "item/late-reply")

        # New node still owns the only write right.
        final = self.run_workers(coord, g, [dict(site=new_site, old=active_row,
                                                  new=record(installation, 5, "g3-active-5",
                                                             generation=2))])
        assert final[0]["decision"] == "appended"
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        self.count(g, "item/new-node-still-writes")

    def fresh_progress(self, label, count=4):
        installation, site, _, binding = self.coord.enroll(label)
        for index in range(2, count + 1):
            self.commit_next(self.coord, installation, f"{label}-{index}")
        rows = list(self.coord.states[installation]["rows"])
        return installation, site, rows, binding

    def group4(self):
        g = "4-conflict"
        coord = self.coord

        # Same sequence, different digest at the head.
        installation, site, rows, _ = self.fresh_progress("g4-same-seq")
        alt = record(installation, 4, "g4-alt-head", generation=1)
        variant = self.variant(site, "g4-same-seq-alt", rows[:3] + [alt],
                               client_rows=rows)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=False)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=True)
        self.blocked(coord, g, installation, variant, rows[-1], "same-seq")
        self.count(g, "item/same-seq-diff-digest")

        # Same parent, different successor.
        installation, site, rows, _ = self.fresh_progress("g4-parent")
        variant = self.variant(site, "g4-parent-alt",
                               [rows[0], record(installation, 2, "g4-alt-successor", generation=1)],
                               client_rows=rows)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=False)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=True)
        self.blocked(coord, g, installation, variant, rows[-1], "same-parent")
        self.count(g, "item/same-parent-different-successor")

        # Same first and last record, different middle.
        installation, site, rows, _ = self.fresh_progress("g4-middle")
        variant = self.variant(site, "g4-middle-alt",
                               [rows[0], record(installation, 2, "g4-mid-alt", generation=1),
                                rows[2], rows[3]], client_rows=rows)
        assert (variant / "node/history/1").read_bytes() == (site / "node/history/1").read_bytes()
        assert (variant / "node/history/4").read_bytes() == (site / "node/history/4").read_bytes()
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=False)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=True)
        self.blocked(coord, g, installation, variant, rows[-1], "middle-fork")
        self.count(g, "item/middle-fork")

        # Longer copy with later timestamps: never chosen by length, time or majority.
        installation, site, rows, _ = self.fresh_progress("g4-longer")
        longer = rows[:3] + [record(installation, 4, "g4-longer-fork-4", generation=1),
                             record(installation, 5, "g4-longer-fork-5", generation=1)]
        variant = self.variant(site, "g4-longer-newer", longer, client_rows=rows,
                               mtime=time.time() + 3600)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=False)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=True)
        self.blocked(coord, g, installation, variant, rows[-1], "longer-newer")
        self.count(g, "item/longer-newer")

        # Isolation differs inside an otherwise consistent history.
        installation, site, rows, _ = self.fresh_progress("g4-isolation")
        sealed = record(installation, 4, "g4-isolation-4", generation=1, held=True)
        variant = self.variant(site, "g4-isolation-alt", rows[:3] + [sealed],
                               client_rows=rows)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=False)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=True)
        self.blocked(coord, g, installation, variant, rows[-1], "isolation")
        self.count(g, "item/isolation-difference")

        # Different generation binding: same rows, valid local handover, other node binding.
        installation, site, _, _ = coord.enroll("g4-generation")
        self.commit_next(coord, installation, "g4-generation-2")
        new_site, new_binding, _ = self.handover_direct(coord, installation, "g4-generation-h")
        rows = list(coord.states[installation]["rows"])
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=False)
        cert = json.loads((new_site / "handovers/3").read_bytes())
        altered = dict(installation=installation, generation=2,
                       node=secrets.token_hex(16), token=secrets.token_hex(32))
        altered_cert = dict(cert)
        altered_cert["new_binding"] = altered
        variant = self.variant(new_site, "g4-generation-alt", rows,
                               binding=altered, handovers={3: altered_cert})
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=False)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=True)
        self.blocked(coord, g, installation, variant, rows[-1], "generation")
        assert self.blocked(coord, g, installation, new_site, rows[-1], "generation") == "held"
        self.check(coord, installation, new_site, group=g, expect="current", expect_held=True)
        self.count(g, "item/generation-binding")

        # Strict prefix is provably stale.
        installation, site, rows, _ = self.fresh_progress("g4-prefix")
        variant = self.variant(site, "g4-prefix-old", rows[:2])
        self.check(coord, installation, variant, group=g, expect="stale", expect_held=False)
        self.check(coord, installation, variant, group=g, expect="stale", expect_held=True)
        self.blocked(coord, g, installation, variant, rows[-1], "prefix")
        self.count(g, "item/progress-prefix")

        # A partially unreachable history cannot prove freshness.
        installation, site, rows, _ = self.fresh_progress("g4-unreachable")
        variant = self.clone_site(site, "g4-unreachable-bad")
        (variant / "independent/history").rename(variant / "independent/saved-history")
        self.check(coord, installation, variant, group=g, expect="unknown", expect_held=False)
        self.check(coord, installation, variant, group=g, expect="unknown", expect_held=True)
        self.blocked(coord, g, installation, variant, rows[-1], "unreachable")
        self.count(g, "item/partially-unreachable")

        # An expired restore copy is refused even though it is internally consistent.
        installation, site, _, _ = coord.enroll("g4-expired")
        self.commit_next(coord, installation, "g4-expired-2")
        past = self.clone_site(site, "g4-expired-past2")
        self.commit_next(coord, installation, "g4-expired-3")
        self.commit_next(coord, installation, "g4-expired-4")
        rows = list(coord.states[installation]["rows"])
        self.check(coord, installation, past, group=g, expect="stale", expect_held=False)
        self.check(coord, installation, past, group=g, expect="stale", expect_held=True)
        self.blocked(coord, g, installation, past, rows[-1], "expired")
        self.count(g, "item/expired-restore")

        # Simultaneous rollback with and without the in-memory head.
        installation, site, _, _ = coord.enroll("g4-rollback")
        self.commit_next(coord, installation, "g4-rollback-2")
        past = self.clone_site(site, "g4-rollback-past2")
        self.commit_next(coord, installation, "g4-rollback-3")
        self.commit_next(coord, installation, "g4-rollback-4")
        rows = list(coord.states[installation]["rows"])
        self.check(coord, installation, past, group=g, expect="stale", expect_held=False)
        self.check(coord, installation, past, group=g, expect="stale", expect_held=True)
        self.blocked(coord, g, installation, past, rows[-1], "rollback-retained")
        lost = Coordinator(self, "g4-lost")
        self.check(lost, installation, past, group=g, expect="unknown", expect_held=False)
        before = inventory(past)
        result = self.run_workers(lost, g, [dict(site=past, old=rows[-1],
                                                  new=record(installation, 5, "g4-lost-write",
                                                             generation=1))])
        assert result[0]["decision"] == "no-evidence", result
        assert inventory(past) == before
        self.count(g, "item/simultaneous-rollback")

    def group5(self):
        g = "5-continuity"
        coord = self.coord
        installation, site_a, _, binding_a = coord.enroll("g5")
        self.commit_next(coord, installation, "g5-a2")
        old_a = self.clone_site(site_a, "g5-old-a")
        site_b, binding_b, row_b = self.handover_direct(coord, installation, "g5-b")
        self.commit_next(coord, installation, "g5-b2")
        old_b = self.clone_site(site_b, "g5-old-b")
        site_c, binding_c, row_c = self.handover_direct(coord, installation, "g5-c")
        self.commit_next(coord, installation, "g5-c2")
        old_c = self.clone_site(site_c, "g5-old-c")
        site_d, binding_d, _ = self.handover_direct(coord, installation, "g5-d")
        self.commit_next(coord, installation, "g5-d2")
        rows = list(coord.states[installation]["rows"])
        backup = self.new_case("g5-backup")
        self.copy_process(g, site_d, backup)
        restored = self.new_case("g5-restored")
        self.copy_process(g, backup, restored)
        assert tree_bytes(restored) == tree_bytes(site_d)
        self.check(coord, installation, restored, group=g, expect="current", expect_held=False)
        self.count(g, "item/abcd-backup-restore")

        skip_inst, skip_site, _, _ = coord.enroll("g5-skip")
        skip_head = coord.states[skip_inst]["rows"][-1]
        before = inventory(skip_site)
        result, = self.run_workers(coord, g, [dict(
            site=skip_site, old=skip_head,
            new=record(skip_inst, 3, "g5-skip", generation=1))])
        assert result["decision"] == "conflict", result
        assert inventory(skip_site) == before
        self.count(g, "item/no-skip-successor")

        for label, old_site, old_binding, tail in (
                ("a", old_a, binding_a, rows[1]),
                ("b", old_b, binding_b, rows[3]),
                ("c", old_c, binding_c, rows[5])):
            self.check(coord, installation, old_site, group=g, expect="stale", expect_held=False)
            assert not coord.is_held(installation)
            self.check(coord, installation, old_site, group=g, expect="stale", expect_held=True)
            self.check(coord, installation, site_d, group=g, expect="current", expect_held=False)
            before = inventory(site_d)
            result, = self.run_workers(coord, g, [dict(
                site=old_site, old=tail,
                new=record(installation, tail["sequence"] + 1,
                           "g5-replay-" + label, generation=tail["generation"]))])
            assert result["decision"] == "revoked", result
            assert inventory(site_d) == before
            self.count(g, "item/replay-old-" + label)

        self.commit_next(coord, installation, "g5-d3")
        rows = list(coord.states[installation]["rows"])
        self.check(coord, installation, site_d, group=g, expect="current", expect_held=False)
        self.count(g, "item/new-node-writes")

        handovers = {}
        for item in (site_d / "handovers").iterdir():
            if item.is_file():
                handovers[int(item.name)] = json.loads(item.read_bytes())
        replaced = dict(installation=installation, generation=binding_b["generation"],
                        node=secrets.token_hex(16), token=secrets.token_hex(32))
        handovers[row_b["sequence"]] = dict(handovers[row_b["sequence"]], new_binding=replaced)
        handovers[row_c["sequence"]] = dict(
            handovers[row_c["sequence"]], previous_node=replaced["node"],
            previous_binding=binding_digest(replaced))
        variant = self.variant(site_d, "g5-replaced-b", rows, handovers=handovers)
        for name in ("node", "independent", "client"):
            for seq in range(1, len(rows) + 1):
                assert ((variant / name / "history" / str(seq)).read_bytes()
                        == (site_d / name / "history" / str(seq)).read_bytes())
        assert (variant / "node/binding.json").read_bytes() == (site_d / "node/binding.json").read_bytes()
        registration = json.loads((variant / "registration.json").read_bytes())
        local = validate_chain(rows, registration, variant / "handovers")
        assert local["active_digest"] == binding_digest(binding_d)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=False)
        self.check(coord, installation, variant, group=g, expect="conflict", expect_held=True)
        self.blocked(coord, g, installation, variant, rows[-1], "replaced-b")
        assert coord.is_held(installation)
        self.check(coord, installation, site_d, group=g, expect="current", expect_held=True)
        self.blocked(coord, g, installation, site_d, rows[-1], "current-isolated")
        latest = self.new_case("g5-latest-restored")
        self.copy_process(g, site_d, latest)
        self.check(coord, installation, latest, group=g, expect="current", expect_held=True)
        self.blocked(coord, g, installation, latest, rows[-1], "restore-isolated")
        self.count(g, "item/replaced-b-isolated")

        lost = Coordinator(self, "g5-lost")
        self.check(lost, installation, latest, group=g, expect="unknown", expect_held=False)
        before = inventory(latest)
        result, = self.run_workers(lost, g, [dict(
            site=latest, old=rows[-1],
            new=record(installation, rows[-1]["sequence"] + 1, "g5-lost-write",
                       generation=rows[-1]["generation"]))])
        assert result["decision"] == "no-evidence", result
        assert inventory(latest) == before
        self.count(g, "item/lost-coordinator-readonly")

    def run(self):
        self.coord = Coordinator(self, "main")
        self.group1()
        self.group2()
        self.group3()
        self.group4()
        self.group5()
        for group in sorted(self.groups):
            print(group, dict(sorted(self.groups[group].items())), flush=True)
        print("Finished", self.serial, "checks and", dict(sorted(self.counts.items())), flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True)
    args = parser.parse_args()
    remaining = args.deadline - time.time()
    if (not __debug__ or sys.version_info[:2] != (3, 14)
            or not 360 < remaining <= 1800
            or selected != CURRENT or ROOT != Path.cwd() or sys.platform != "darwin"
            or os.geteuid() == 0):
        parser.error("Use Python 3.14 with assertions enabled as a non-root user on macOS.")
    volume_name = os.environ.get("SUPERLOOP_VOLUME")
    if (not volume_name or "/" in volume_name or volume_name in (".", "..")
            or Path(volume_name).name != volume_name):
        parser.error("Set SUPERLOOP_VOLUME to a single volume name.")
    volume = Path("/Volumes") / volume_name
    try:
        volume_stat = os.stat(volume)
        root_stat = os.stat(ROOT)
    except OSError:
        parser.error("Registered volume is unavailable.")
    if (volume.parent != Path("/Volumes") or not volume.is_dir()
            or volume.resolve() != volume or not ROOT.is_relative_to(volume)
            or root_stat.st_dev != volume_stat.st_dev):
        parser.error("Registered volume does not contain the working tree on the same device.")
    end = time.monotonic() + remaining
    original = check_release()
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="history-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    try:
        Harness(work, end).run()
    finally:
        assert check_release() == original


if __name__ == "__main__":
    main()
