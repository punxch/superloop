"""#13 offline only. No command line target, patch, approval, remote, worker or model."""
from argparse import ArgumentParser
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from history_v2 import digest, inventory, raw, read
from offline_isolation import (AREA, NEW, PROJECTS, ROOT, TAG_COMMIT, WORK, baseline,
                               check_time, installation, package, pilot, record, scope_for,
                               source_pair, source_state, stage_pair, stop_time)
from offline_migration import save
from writeback_fixture import ACTIONS, Refused, Sample, approved, identity, require, state


def historical_checks(data, patch, candidate, scope, proof):
    """Validate the independent report, including the negative branches in the first fixture."""
    require(digest(data) == proof["evidence"], "evidence")
    evidence = json.loads(data)
    report = evidence["report"]
    files = evidence["files"]
    require(json.loads(files["project/report.json"]) == report, "report")
    require(files["project/delivery.patch"].encode() == patch and digest(patch) == proof["diff"], "diff")
    require(digest(files["project/contract.json"].encode()) == proof["contract"], "contract")
    require(report["mode"] == scope["mode"] and report["project"] == scope["project"], "scope")
    require(json.loads(files["project/negative.json"])["passed"] is False, "negative")
    frozen, verified, *branches = report["events"]
    require(frozen["stage"] == "frozen" and verified["stage"] == "verified", "stages")
    base, checks = scope["baseline"], scope["checks"]
    require(frozen["prepared"] == dict(baseline=base, contract=proof["contract"],
                                       rejected=True, checks=checks), "baseline")
    assessment = verified["assessment"]
    require(assessment["checks"] == checks and assessment["report"]["passed"] is True and
            assessment["verdicts"] == {key: "Pass" for key in checks}, "verdicts")
    require(assessment["candidate"] == proof["candidate"] == baseline(candidate) and
            assessment["contract"] == proof["contract"] and assessment["patch"] == proof["diff"], "proof")
    seal = json.loads(files["project/permit/sealed.json"])
    require(seal == assessment["proof"] and seal["sealed"] and seal["writer_closed"] and
            seal["lock_released"] and seal["exit"] == 0 and seal["changed"] == seal["written"] == scope["write"]
            and seal["after"] == candidate and baseline(seal["before"]) == base, "seal")
    # A delivery is authorized by neither a passing intermediate test nor a cancelled branch.
    order = [(row["branch"], row["stage"]) for row in branches]
    expected = [("complete", "applied"), ("complete", "reversed")]
    if (scope["project"], scope["mode"]) == ("pure", "A"):
        expected = [("wrong", "applied"), ("wrong", "reversed"), ("cancel", "applied"),
                    ("cancel", "cancel"), ("cancel", "reversed")] + expected
    require(order == expected, "delivery order")
    for row in branches:
        decision = row["decision"]
        final = row["branch"] == "complete" and row["stage"] == "reversed"
        require(decision["state"]["success"] is final and ("Finish" in decision["effects"]) == final,
                "delivery decision")
        if row["stage"] == "applied":
            delivery = row["details"]
            require(delivery["before"] == base and delivery["after"] == proof["candidate"]
                    and delivery["patch"] == proof["diff"] and delivery["report"]["passed"] is True,
                    "retest evidence")
        elif row["branch"] == "wrong":
            require(decision["state"]["phase"] == "Blocked" and
                    row["details"]["restored"] != base, "wrong reversal")
        elif row["branch"] == "cancel":
            require(decision["state"]["phase"] == "Cancelled", "cancelled reversal")
        else:
            require(row["details"] == dict(original=base, restored=base) and
                    decision["state"]["phase"] == "Succeeded", "reversal")


@contextmanager
def probe_file(sample, path, content, label):
    """Preserve replaced test inputs outside the tree, never touch a source fixture."""
    kept = sample.folder.parent / label
    kept.mkdir()
    old = kept / "old"
    if path.exists():
        path.rename(old)
    try:
        save(path, content)
        yield
    finally:
        if path.exists():
            path.rename(kept / "probe")
        if old.exists():
            old.rename(path)


def reject(sample, results, label, reason, operation):
    before = state(sample.folder)
    flags = sample.used, sample.applied
    try:
        operation()
    except Refused as exc:
        assert str(exc) == reason, (label, str(exc))
    else:
        raise AssertionError("unexpected approval: " + label)
    assert before == state(sample.folder) and flags == (sample.used, sample.applied), label
    assert label not in results
    results[label] = reason


def controls(s, grant, scope, patch, candidate, results):
    def refuse(label, reason, *args):
        reject(s, results, label, reason, lambda: s.apply(*args))

    args = grant, patch, candidate
    decisions = {action: grant | {"action": action} for action in ACTIONS}
    for issued in ACTIONS:
        for requested in ACTIONS:
            assert approved(s.scope, decisions[issued], requested) == (issued == requested)
        if issued != "writeback":
            refuse("only-" + issued, "authorization", decisions[issued], patch, candidate)
    refuse("no-approval", "authorization", None, patch, candidate)
    refuse("isolation-only", "authorization", scope, patch, candidate)
    for key in grant:
        reduced = {k: v for k, v in grant.items() if k != key}
        refuse("missing-" + key, "authorization", reduced, patch, candidate)
    changes = dict(target=[], base=s.drift, reviewer="other-reviewer", approved=False, rollback="overwrite",
                   files=grant["files"] + ["regression.json"], checks=[], push=True, receipt="other",
                   proof=grant["proof"] | {"evidence": "wrong"}, mode="B" if scope["mode"] == "A" else "A")
    for key, value in changes.items():
        refuse("changed-" + key, "authorization", grant | {key: value}, patch, candidate)
    extra = (b"diff --git a/extra.py b/extra.py\nnew file mode 100644\n"
             b"--- /dev/null\n+++ b/extra.py\n@@ -0,0 +1 @@\n+unexpected\n")
    refuse("extra-file", "patch scope", grant, patch + extra, candidate)
    refuse("patch-differs", "patch", grant, patch + b"\n", candidate)
    refuse("sealed-differs", "candidate", grant, patch, candidate | {"units.py": "wrong"})
    # Same files but a different HEAD must still be refused.
    s.git("update-ref", "HEAD", s.drift, s.base)
    try:
        refuse("revision-drift", "revision", *args)
    finally:
        s.git("update-ref", "HEAD", s.base, s.drift)
    target = s.tree / "units.py"  # second patch target in the multi-file project
    with probe_file(s, target, b"# local edit\n", "unstaged"):
        refuse("unstaged", "content", *args)
    index = s.meta / "index"
    saved = raw(index)
    try:
        with probe_file(s, target, b"# staged edit\n", "staged"):
            s.git("add", "--", "units.py")
        s.verify_tree(s.before)
        refuse("staged-only", "index", *args)
    finally:
        index.rename(s.folder.parent / "staged-index")
        save(index, saved)
    with probe_file(s, s.tree / "local.txt", b"untracked", "untracked"):
        refuse("untracked", "paths", *args)
    config = s.meta / "config"
    with probe_file(s, config, raw(config) + b"\n# changed\n", "config"):
        refuse("changed-config", "config", *args)
    with probe_file(s, target, raw(target), "link"):
        target.rename(s.folder.parent / "link-target")
        target.symlink_to(s.folder.parent / "link-target")
        refuse("target-link", "identity", *args)
    s.verify_base()
    s.verify_tree(s.before)


def exercise(sample, grant, patch, candidate, check, refusals):
    """On failure, reverse only a complete, untouched postimage. Leave other trees isolated."""
    try:
        sample.apply(grant, patch, candidate)
        result = check()
        require(result["passed"] is True, "retest failed")
        with probe_file(sample, sample.tree / "units.py", b"# later work\n", "later-edit"):
            reject(sample, refusals, "unsafe-reversal", "content", lambda: sample.reverse(patch, candidate))
        reject(sample, refusals, "other-reversal", "patch", lambda: sample.reverse(patch + b"\n", candidate))
    finally:
        if sample.applied:
            sample.reverse(patch, candidate)
    reject(sample, refusals, "reused-approval", "spent",
           lambda: sample.apply(grant, patch, candidate))
    reject(sample, refusals, "repeated-reversal", "not applied", lambda: sample.reverse(patch, candidate))
    return result


def simulated_review(sample, backup, job, scope):
    """Test data only. Assemble the decision from the restored order, independently of Sample.scope."""
    order = read(backup / "status.json")["book"]["jobs"][job]
    proof, = order["proofs"]
    assert scope["isolated"] and scope["writeback"] is False and scope["visible_to_model"] == []
    assert baseline(inventory(sample.tree)) == scope["baseline"]
    request = dict(target=[identity(p) for p in (sample.folder, sample.tree, sample.meta)],
                   project=order["order"]["text"].removeprefix("project/"), mode=order["order"]["mode"],
                   files=scope["write"], base=sample.git("rev-parse", "HEAD").strip().decode(),
                   checks=scope["checks"], proof=proof, receipt=order["receipt"], isolated=True,
                   reviewer="fixture-reviewer", rollback="reverse-exact-patch", action="writeback", approved=True)
    path = sample.folder.parent / "decision.json"
    record(path, request)
    return read(path)


def run_pair(root, backup, anchor, job, alias, mode, project, deadline):
    scope = scope_for(root, alias, mode)
    label = alias + "-" + mode
    folder = root / WORK / label
    folder.mkdir(parents=True)
    batch, proof, originals = stage_pair(root, backup, anchor, job, scope)
    entry = backup / "runs" / proof["run"]
    patch, candidate = raw(entry / "diff.patch"), read(entry / "sealed/tree.json")
    data = raw(entry / "evidence.json")
    historical_checks(data, patch, candidate, scope, proof)
    receipt = anchor["receipts"][job]
    source = root / PROJECTS / alias
    before = source_state(root), source_state(ROOT)
    for name, component in read(root / WORK / batch / "components.json")["components"].items():
        assert candidate[name] == component["candidate"]
    print(label, "receipt, report, components, delivery and independent verdicts verified", flush=True)
    prepared = project.prepare(folder, alias, mode)
    assert prepared["baseline"] == scope["baseline"] and prepared["checks"] == scope["checks"]
    assert prepared["rejected"] and read(folder / "negative.json")["passed"] is False
    _, key, cfg, site, original = project.current(folder)
    assert key == alias and original == source
    check_time(deadline)
    sample = Sample(source, folder, mode, scope["write"], proof, receipt, scope["checks"])
    grant = simulated_review(sample, backup, job, scope)
    refusals = {}
    reject(sample, refusals, "modified-evidence", "evidence",
           lambda: historical_checks(data + b" ", patch, candidate, scope, proof))
    controls(sample, grant, scope, patch, candidate, refusals)
    print(label, len(refusals), "preflight refusals, target and metadata unchanged", flush=True)

    def retest():
        project.current(folder)
        result = project.test(sample.tree, project.folder(folder / "retest"), site, cfg, alias)
        project.current(folder)
        record(folder / "results.json", result)
        return result

    result = exercise(sample, grant, patch, candidate, retest, refusals)
    if alias == "web":
        assert result["closed"] and result["chromium"] and result["port_rebound"]
    if alias == "multi":
        # A second, independent approval for a different disposable sample.
        trial = folder / "failed-retest"
        trial.mkdir()
        other = Sample(source, trial, mode, scope["write"], proof, receipt, scope["checks"])
        assert not approved(other.scope, grant, "writeback")
        retry_grant = simulated_review(other, backup, job, scope)
        try:
            exercise(other, retry_grant, patch, candidate, lambda: {"passed": False}, {})
        except Refused as exc:
            assert str(exc) == "retest failed" and other.used and not other.applied
        else:
            raise AssertionError("forced retest failure missed")
        other.verify_tree(other.before)
        other.verify_base()
    assert before == (source_state(root), source_state(ROOT))
    assert all(inventory(path) == expected for path, expected in originals.items())
    assert not sample.applied and sample.used and not any((root / AREA / "deliveries").iterdir())
    record(folder / "refusals.json", refusals)
    print(label, "applied, retested, reversed. Total refusals:", len(refusals), flush=True)
    return dict(sample=label, checks=scope["checks"], components=len(scope["write"]),
                refusals=len(refusals), forced_failure=alias == "multi", restored=True)


def run(work, deadline, selection):
    commit = subprocess.check_output(["git", "rev-parse", f"v{NEW}^{{commit}}"], cwd=ROOT, text=True)
    assert NEW == "0.3.27+4.2" and commit.strip() == TAG_COMMIT
    window, anchor, _ = source_pair(work)
    with installation(work, {window: anchor}) as root:
        # Import only the package's verified, local fixture checks.
        sys.path.insert(0, str(root / "extensions/pilot"))
        from project_git import project
        assert project.ROOT == root and project.FIXTURES == root / PROJECTS
        backup = root / AREA / "restored" / window
        initial = inventory(backup)
        book = read(backup / "status.json")["book"]
        jobs = {(j["order"]["text"].removeprefix("project/"), j["order"]["mode"]): key
                for key, j in book["jobs"].items()}
        plan = [(name, mode) for name in package.PROJECTS for mode in ("A", "B")]
        assert set(plan) == set(jobs) and len(book["jobs"]) == len(set(anchor["receipts"].values())) == 10
        operations = [op for group in anchor["operations"].values() for op in group]
        assert len(set(operations)) == len(operations) and not anchor["pin"]["unsettled"]
        results = []
        for name, mode in plan:
            if selection != "all" and name != selection:
                continue
            check_time(deadline)
            results.append(run_pair(root, backup, anchor, jobs[name, mode], name, mode, project, deadline))
        assert len(results) == (10 if selection == "all" else 2)
        assert pilot(root, "restored", window) == read(backup / "status.json")
        assert inventory(backup) == initial
        record(work / "results.json", results)
        print("Checked", len(results), "deliveries. No new jobs or receipts.", flush=True)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--deadline", type=int, required=True)
    parser.add_argument("--sample", choices=["all", *package.PROJECTS], default="all")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME") or os.geteuid() == 0:
        parser.error("require assertions and registered volume under a non-root user")
    deadline = stop_time(args.deadline)
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="offline-writeback-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    run(work, deadline, args.sample)
