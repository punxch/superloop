"""Issue #10 simulation. The only inputs are registered fixtures and sealed local test history."""
from argparse import ArgumentParser
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from history_v2 import digest, inventory, raw, read, readonly
from offline_migration import AREA, check_time, copy_files, restore, save
from offline_orders import reject, source_pair, stop_time
from offline_recovery import NEW, OLD, ROOT, install, package, pilot

PROJECTS = Path("tests/phase3-25/projects")
PROFILES = Path("extensions/phase3-25")
WORK = Path("var/phase3-25")
COMPONENTS = Path("var/phase3-24c")


def record(path, value):
    save(path, json.dumps(value, sort_keys=True, ensure_ascii=False).encode())


TAG_COMMIT = "0878cab59d18c5301a5832f1f766ae1ff1b07973"


def build(work):
    # Compile the selected baseline, not the current checkout or the default installation.
    commit = subprocess.check_output(["git", "rev-parse", f"v{NEW}^{{commit}}"], cwd=ROOT, text=True).strip()
    assert commit == TAG_COMMIT
    archive = work / "source.tar"
    subprocess.run(["git", "archive", "--format=tar", "-o", archive, commit, "Cargo.toml", "Cargo.lock",
                    "crates", "extensions", "tests/phase3-25/projects", "tests/phase3-25/locks",
                    "packaging/assets.txt"], cwd=ROOT, check=True)
    source = work / "source"
    with tarfile.open(archive) as tar:
        assert all(m.isdir() or m.isfile() for m in tar)
        tar.extractall(source, filter="data")
    driver = HERE / "isolated_recheck.rs"
    out = source / "crates/adapters/examples"
    out.mkdir()
    save(out / driver.name, raw(driver))
    target = work / "target"
    subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "superloop-adapters",
                    "--example", driver.stem, "--target-dir", target], cwd=source, check=True, timeout=240)
    binary = target / "debug/examples" / driver.stem
    # Cargo may hardlink the build artifact. Keep an independent, pinned copy for the drill.
    save(work / "driver", binary.read_bytes())
    (work / "driver").chmod(0o500)
    record(work / "build.json", dict(commit=commit, source=digest(raw(driver)), binary=digest(raw(work / "driver"))))


def stage_driver(root, name):
    assert name and re.fullmatch("offline-isolation-[a-z0-9_]{8}", name)
    base = ROOT / "var" / name
    binary = raw(base / "driver")
    assert read(base / "build.json") == dict(commit=TAG_COMMIT, source=digest(raw(HERE / "isolated_recheck.rs")),
                                              binary=digest(binary))
    save(root / "offline-only", b"")
    save(root / "driver", binary)
    (root / "driver").chmod(0o500)


def project_command(root, log, batch=None, *, reject=None):
    # No arbitrary project, path, command or online development entry point.
    args = ["isolation"]
    if batch is not None:
        assert re.fullmatch("C[A-Za-z0-9]{10}", batch)
        args = ["recheck", batch]
    base = root / WORK
    prior = set(base.iterdir()) if base.exists() else set()
    result = subprocess.run([root / "driver", *args], cwd=root,
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=100,
                            env={"HOME": str(root), "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
                                 "SUPERLOOP_VOLUME": os.environ["SUPERLOOP_VOLUME"]})
    save(log, result.stdout + result.stderr)
    created = set(base.iterdir()) - prior
    if reject:
        assert result.returncode != 0 and reject in result.stderr.decode(), result.stderr[-500:]
        assert not result.stdout
        if not created:  # Registry mismatches stop before workspace allocation.
            return
    folder, = created
    assert folder.resolve() == folder and folder.is_dir()
    if reject:
        assert not any((folder / name).exists() for name in
                       ("report.json", "permit", "repo", "sealed", "delivery.patch", "complete"))
    else:
        assert result.returncode == 0 and result.stdout.strip().endswith(b" checked"), result.stderr[-800:]
        assert (folder / "report.json").is_file()
    assert not (folder / "project.sqlite3").exists()
    return folder


@contextmanager
def installation(work, selection=None):
    control = raw(ROOT / AREA / "control.json")
    config = json.loads(control)
    assert config["version"] == NEW and config["phase"] == "ready" and not config["owner"] and not config["window"]
    assert config["manifest"] == digest(raw(ROOT / package.REL / "manifest.json"))
    root = work / "isolated"
    if selection:
        restore(root, work / "source", selection)
    else:
        root.mkdir()
        install(root)
        pilot(root, "activate", NEW)
    area = root / AREA
    try:
        before = inventory(area)
        assets = {p: digest(raw(root / p)) for p in package.ASSETS}
        assert raw(root / package.BIN) == raw(ROOT / package.BIN)
        doctor = pilot(root, "doctor")
        assert doctor["verified"] and doctor["version"] == NEW and not doctor["desktop"] and not doctor["real_projects"]
        assert set(doctor["projects"]) == set(package.PROJECTS)
        yield root
    finally:
        selected = pilot(root, "switch", OLD)
        assert selected["changed"] and not selected["windows"]
        assert selected["selected"]["version"] == OLD and selected["selected"]["phase"] == "rolled_back"
        assert raw(ROOT / AREA / "control.json") == control
        print("Isolated read-only rollback complete. Default unchanged.", flush=True)
    assert not any((area / "windows").iterdir()) and not any((area / "deliveries").iterdir())
    assert all(digest(raw(area / name)) == sha for name, sha in before.items() if name != "control.json")
    assert all(digest(raw(root / name)) == sha for name, sha in assets.items())


def controls(work, deadline, driver):
    with installation(work) as root:
        check_time(deadline)
        # Verify the actual release continues to refuse non-pilot commands.
        gate = subprocess.run([root / package.BIN, "projects", "isolation"], cwd=root, capture_output=True, timeout=8)
        assert gate.returncode and "只开放 pilot" in gate.stderr.decode() and not (root / WORK).exists()
        stage_driver(root, driver)
        folder = project_command(root, work / "isolation.log")
        results = read(folder / "report.json")
        assert len(results) == 13 and results["D03.allowed"]["proof"]["writer_closed"]
        for case, reason in dict(link="target_is_link", outside="path_not_allowed", spent="grant_spent",
                                cancel="grant_revoked", other="foreign_workspace", restore="protected_write",
                                partial="writer_lost").items():
            row = results["D03." + case]
            assert row["rejected"] == reason and not row["sealed"]
            if case in ("restore", "partial"):
                assert row["frozen"]["writer_closed"] and row["lock_released"]
        assert {k for k in results if k.startswith("D02.")} == {
            "D02.versions", "D02.shared", "D02.drift", "D02.partial", "D02.complete"}
        print("13 package controls: 5 dependency checks, 8 write-scope checks", flush=True)


def fingerprint(path):
    info = path.stat()
    return [info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns, digest(raw(path))]


def source_state(root):
    return {str(path.relative_to(root)): fingerprint(path) for path in (root / PROJECTS).rglob("*")
            if path.is_file()}


def baseline(tree):
    return digest(json.dumps(tree, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode())


def scope_for(root, alias, mode):
    if alias not in package.PROJECTS or mode not in ("A", "B"):
        raise ValueError("unregistered pair")
    profile = read(root / PROFILES / "profiles.json")[alias]
    sources = read(root / PROFILES / "sources.json")[alias]
    assert mode in profile["modes"] and inventory(root / PROJECTS / alias) == sources
    assert set(profile["limits"]) == ({"units.py", "returns.py"} if alias == "multi" else {"units.py"})
    return dict(project=alias, mode=mode, baseline=baseline(sources), read=sorted(sources),
                write=sorted(profile["limits"]), checks=profile["checks"], visible_to_model=[],
                outputs=["delivery.patch", "report.json"], isolated=True, writeback=False)


def authorize(root, grant, alias, mode):
    # Bind the simulated scope to the independently selected job. No external path parameter.
    expected = scope_for(root, alias, mode)
    if json.dumps(grant, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("scope mismatch")


def stage_component(root, evidence, part, ids, mode):
    component = part["run"]
    source = ROOT / COMPONENTS / component
    target = root / COMPONENTS / component
    (target / "vault").mkdir(parents=True)
    (target / "sealed").mkdir()
    for name in ("vault/step.json", "vault/contract.json", "evidence.json", "sealed/units.py", "diff.patch"):
        data = raw(source / name)
        assert data == evidence["files"][f"runs/{component}/{name}"].encode()
        save(target / name, data)
    inner = read(target / "evidence.json")
    assert inner["job"] == component and inner["trial_receipts"] == [component]
    assert inner["state"]["mode"] == mode and inner["state"]["success"] and not inner["unsettled"]
    observations = [x for x in inner["observations"] if "operation_id" in x]
    assert [x["call_id"] for x in observations] == ids
    assert all(x["group_closed"] and x["exit"] == 0 and 0 <= x["actual"] <= x["reserved"]
               for x in observations)
    roles = [x["action"] for x in observations]
    assert roles[-2:] == ["verify", "verify"] and all(x["adapter"] == "verifier" for x in observations[-2:])
    assert roles.count("author" if mode == "A" else "delegate") == 1
    writer = "write" if mode == "A" else "delegate"
    assert roles.count(writer) == roles.count("seal") == 1 and roles.index(writer) < roles.index("seal")
    journal = source / "vault/supervisor.sqlite3"
    assert not any(journal.parent.glob(journal.name + "-*"))
    db_path = target / "vault/supervisor.sqlite3"
    save(db_path, raw(journal))
    with readonly(db_path) as db:
        assert db.execute("SELECT candidate,contract FROM proof").fetchall() == [(part["candidate"], part["contract"])]
        assert db.execute("SELECT job FROM trial_receipt").fetchall() == [(component,)]
        calls = db.execute("SELECT operation,call,role,reserved,start,actual,exit,end FROM calls ORDER BY rowid")
        fields = ("operation_id", "call_id", "action", "reserved", "started_us", "actual", "exit", "ended_us")
        assert calls.fetchall() == [tuple(x[k] for k in fields) for x in observations]
    assert sum(x["actual"] for x in observations) == part["tokens"]
    assert digest(raw(target / "sealed/units.py")) == part["candidate"]
    assert digest(raw(target / "diff.patch")) == part["diff"]
    assert digest(raw(target / "vault/contract.json")) == part["contract"]
    return inventory(target)


def stage_pair(root, backup, anchor, job, grant):
    assert re.fullmatch("J[0-9]{3}", job)
    run = f"{backup.name}-{job}-S1-T1"
    record_ = read(backup / "status.json")["book"]["jobs"][job]
    alias = record_["order"]["text"].removeprefix("project/")
    mode = record_["order"]["mode"]
    assert record_["order"]["text"] == "project/" + alias
    authorize(root, grant, alias, mode)
    proof, = record_["proofs"]
    receipt = anchor["receipts"][job]
    assert proof["run"] == run and record_["receipt"] == receipt == "OK-" + run
    report = read(ROOT / AREA / "deliveries" / run / "report.json")
    assert report["job"] == job and report["window"] == backup.name and report["proof"] == proof
    assert report["project"] == alias and report["mode"] == mode and report["required_checks"] == grant["checks"]
    assert report["receipt"] == receipt and report["tokens"] == record_["tokens"]
    with readonly(backup / "queue.sqlite3") as queue:
        assert queue.execute("SELECT job FROM receipts WHERE receipt=?", (receipt,)).fetchall() == [(job,)]
        assert queue.execute("SELECT run,mode FROM attempts WHERE job=?", (job,)).fetchall() == [(run, mode)]
        row, = queue.execute("SELECT proof FROM proofs WHERE job=?", (job,))
        assert json.loads(row[0]) == proof
    folder = backup / "runs" / run
    data = raw(folder / "evidence.json")
    assert digest(data) == proof["evidence"]
    evidence = json.loads(data)
    manifest = evidence["components"]
    batch = manifest["batch"]
    assert re.fullmatch("C[A-Za-z0-9]{10}", batch) and report["batch"] == batch
    assert manifest["project"] == alias and manifest["mode"] == mode
    assert report["project_receipt"] == evidence["report"]["receipt"] == "P325-" + batch
    assert digest(raw(folder / "sealed/tree.json")) == proof["candidate"]
    assert digest(raw(folder / "diff.patch")) == proof["diff"]
    assert raw(folder / "diff.patch") == raw(ROOT / AREA / "deliveries" / run / "diff.patch")
    entries = manifest["components"]
    assert sorted(entries) == grant["write"] and sum(p["tokens"] for p in entries.values()) == report["tokens"]
    prior = ROOT / WORK / batch
    assert read(prior / "components.json") == manifest and raw(prior / "delivery.lock") == b""
    dest = root / WORK / batch
    dest.mkdir(parents=True)
    for name in ("components.json", "delivery.lock"):
        save(dest / name, raw(prior / name))
    originals = {dest: inventory(dest)}
    calls = anchor["operations"][run]
    matched = []
    for index, name in enumerate(grant["write"], 1):
        part = entries[name]
        expected = f"{batch}-{alias}-S{index}-T1"
        assert part["run"] == expected and part["status"] == "pass"
        ids = [c for c in calls if c.startswith(expected + "-call-")]
        originals[root / COMPONENTS / expected] = stage_component(root, evidence, part, ids, mode)
        matched.extend(ids)
    assert matched == calls and len(set(calls)) == len(calls)
    return batch, proof, originals


def validate_replay(root, folder, grant, batch, proof):
    manifest = read(root / WORK / batch / "components.json")
    alias = manifest["project"]
    authorize(root, grant, alias, manifest["mode"])
    cfg = read(folder / "contract.json")
    assert cfg["alias"] == alias and cfg["profile"] == read(root / PROFILES / "profiles.json")[alias]
    assert not read(folder / "negative.json")["passed"]
    report = read(folder / "report.json")
    assert report == dict(rechecked=batch, patch=proof["diff"], candidate=proof["candidate"],
                          restored=grant["baseline"], contract=digest(raw(folder / "contract.json")))
    source = inventory(root / PROJECTS / alias)
    assert source == inventory(folder / "before") == inventory(folder / "complete/copy")
    sealed = inventory(folder / "sealed")
    assert baseline(sealed) == proof["candidate"] and sealed.keys() == source.keys()
    assert sorted(k for k in source if sealed[k] != source[k]) == grant["write"]
    for name in source:
        paths = [root / PROJECTS / alias, folder / "before", folder / "repo", folder / "sealed",
                 folder / "complete/copy"]
        assert len({(p / name).stat().st_ino for p in paths}) == len(paths)
    vault = folder / "permit"
    permit, used, seal = [read(vault / p) for p in ("permit.json", "used", "sealed.json")]
    assert permit["files"] == seal["written"] == seal["changed"] == grant["write"]
    assert seal["before"] == source and seal["after"] == sealed
    assert used["permit_ref"] == seal["permit_ref"] == digest(raw(vault / "permit.json"))
    assert used["operation"] == permit["operation"] == seal["operation"]
    assert seal["writer_closed"] and seal["exit"] == 0 and seal["lock_released"] and seal["sealed"]
    assert not (vault / "frozen.json").exists()
    probes = set(seal["denied_probes"])
    assert probes == {str(vault / "permit.json"), "new.py"} | (set(source) - set(grant["write"]))
    patch = raw(folder / "delivery.patch")
    assert digest(patch) == report["patch"]
    assert b"diff --git " in patch and str(root).encode() not in patch
    return patch, len(probes)


def pairs(work, deadline, driver):
    window, anchor, _ = source_pair(work)
    with installation(work, {window: anchor}) as root:
        stage_driver(root, driver)
        backup = root / AREA / "restored" / window
        book = read(backup / "status.json")["book"]
        jobs = {(j["order"]["text"].removeprefix("project/"), j["order"]["mode"]): key
                for key, j in book["jobs"].items()}
        assert len(book["jobs"]) == len(jobs) == len(anchor["receipts"]) == 10
        assert set(jobs) == {(name, mode) for name in package.PROJECTS for mode in ("A", "B")}
        assert len(set(anchor["receipts"].values())) == 10 and not anchor["pin"]["unsettled"]
        operations = [op for group in anchor["operations"].values() for op in group]
        assert len(anchor["operations"]) == 10 and len(set(operations)) == len(operations)
        before = source_state(root), source_state(ROOT)
        grants = [scope_for(root, name, m) for name in package.PROJECTS for m in ("A", "B")]
        record(work / "grants.json", grants)
        exports = work / "outputs"
        exports.mkdir()
        seen, components, denied = set(), 0, 0
        for grant in grants:
            check_time(deadline)
            key = grant["project"], grant["mode"]
            label = "-".join(key)
            batch, proof, originals = stage_pair(root, backup, anchor, jobs[key], grant)
            assert batch not in seen
            seen.add(batch)
            folder = project_command(root, work / (label + ".log"), batch)
            patch, probes = validate_replay(root, folder, grant, batch, proof)
            assert before == (source_state(root), source_state(ROOT))
            assert all(inventory(p) == state for p, state in originals.items())
            assert not any((root / AREA / "deliveries").iterdir())
            destination = exports / label
            destination.mkdir()
            save(destination / "delivery.patch", patch)
            record(destination / "report.json", dict(sample=key[0], mode=key[1], checks=grant["checks"],
                                                     retested=True, restored=True, new_receipts=0))
            assert sorted(inventory(destination)) == grant["outputs"]
            components += len(grant["write"])
            denied += probes
            print(label, "sealed, retested and reversed. Denied probes:", probes, flush=True)
        assert components == 12 and len(seen) == 10
        assert pilot(root, "restored", window) == read(backup / "status.json")
        print("Registered pairs:", len(seen), "components:", components, "denied probes:", denied,
              "old operations:", len(operations), flush=True)


def scope_faults(root, work):
    grant = scope_for(root, "pure", "A")
    variants = {"missing-" + key: {k: v for k, v in grant.items() if k != key} for key in grant}
    changes = dict(project="unregistered", mode="B", baseline="drift", read=grant["read"] + ["private.txt"],
                   write=grant["write"] + ["regression.json"], checks=grant["checks"][:-1],
                   visible_to_model=grant["read"], isolated=False, writeback=True,
                   outputs=grant["outputs"] + ["deploy"], push=True)
    variants.update({"changed-" + k: grant | {k: v} for k, v in changes.items()})
    record(work / "invalid-scopes.json", variants)
    for variant in variants.values():
        reject(lambda: authorize(root, variant, "pure", "A"))
    print("Simulated scope refusals:", len(variants), flush=True)


def faults(work, deadline, driver):
    window, anchor, _ = source_pair(work)
    with installation(work, {window: anchor}) as root:
        backup = root / AREA / "restored" / window
        scope_faults(root, work)
        book = read(backup / "status.json")["book"]
        originals, batches = {}, {}
        for mode in ("A", "B"):
            job, = [key for key, j in book["jobs"].items() if
                    j["order"]["text"] == "project/pure" and j["order"]["mode"] == mode]
            batches[mode], _, files = stage_pair(root, backup, anchor, job, scope_for(root, "pure", mode))
            originals.update(files)
        batch = batches["A"]
        run = COMPONENTS / (batch + "-pure-S1-T1")
        alternate = COMPONENTS / (batches["B"] + "-pure-S1-T1")
        journal = "vault/supervisor.sqlite3"
        cases = {
            "unregistered": "未登记工程", "profiles": "登记表发生变化", "sources": "样本登记发生变化",
            "drift": "registered source changed", "no-lock": "未投递或路径异常",
            "sealed": "组件与已提交的凭证不符", "missing-journal": "os error 2",
            "foreign-journal": "Query returned no rows", "unsettled": "component evidence differs",
            "wrong-receipt": "component evidence differs",
        }
        for label, reason in cases.items():
            check_time(deadline)
            case = work / "faults" / label / "isolated"
            case.mkdir(parents=True)
            for name in ("extensions", "tests", WORK / batch, run):
                copy_files(root / name, case / name)
            stage_driver(case, driver)
            folder = case / WORK / batch
            evidence = case / run / "evidence.json"
            if label == "unregistered":
                path = folder / "components.json"
                path.write_text(json.dumps(read(path) | {"project": "unregistered"}))
            elif label in ("profiles", "sources", "drift", "sealed"):
                path = case / {"profiles": PROFILES / "profiles.json", "sources": PROFILES / "sources.json",
                               "drift": PROJECTS / "pure/units.py", "sealed": run / "sealed/units.py"}[label]
                path.write_bytes(raw(path) + b"\n")
            elif label == "no-lock":
                (folder / "delivery.lock").rename(folder / "held")
            elif label == "missing-journal":
                (case / run / journal).rename(case / run / "held")
            elif label == "foreign-journal":
                (case / run / journal).write_bytes(raw(root / alternate / journal))
            elif label in ("unsettled", "wrong-receipt"):
                key = "unsettled" if label == "unsettled" else "trial_receipts"
                evidence.write_text(json.dumps(read(evidence) | {key: ["synthetic"]}))
            else:
                raise AssertionError(label)
            before = source_state(case), inventory(folder), inventory(case / run)
            project_command(case, case.parent / "refusal.log", batch, reject=reason)
            assert before == (source_state(case), inventory(folder), inventory(case / run))
            assert not any(case.rglob("project.sqlite3")) and not (case / AREA).exists()
            print(label, "refused before permit", flush=True)
        assert all(inventory(p) == state for p, state in originals.items())
        assert pilot(root, "restored", window) == read(backup / "status.json")


def main():
    parser = ArgumentParser()
    parser.add_argument("--deadline", required=True, type=int, help="Unix deadline shared by all attempts")
    parser.add_argument("--part", required=True, choices=["build", "controls", "pairs", "faults"])
    parser.add_argument("--driver-dir", help="retained build directory name, relative to local var")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME"):
        parser.error("require assertions and registered volume")
    deadline = stop_time(args.deadline)
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="offline-isolation-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    if args.part == "build":
        build(work)
    else:
        action = {"controls": controls, "pairs": pairs, "faults": faults}[args.part]
        action(work, deadline, args.driver_dir)


if __name__ == "__main__":
    main()
