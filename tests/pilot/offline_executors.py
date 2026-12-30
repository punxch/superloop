"""#15. Replay closed fixture records with the pinned core, without running any AI tool."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from executor_fixture import variants
from offline_isolation import (AREA, COMPONENTS, NEW, OLD, ROOT, TAG_COMMIT, WORK, check_time, digest,
                               inventory, package, raw, read, readonly, record, save, scope_for,
                               stage_pair, stop_time, validate_replay)
from offline_writeback import historical_checks


def unpack(work):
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
    return source


def verify_reports(history, calls, part, permit):
    contract = history["contract"]
    assert contract["contract_ref"] == permit["contract_ref"] == part["contract"]
    assert contract["baseline_ref"] == permit["baseline_ref"]
    assert contract["public_ref"] == permit["public_ref"]
    frozen = calls[0]["result"]
    assert all(frozen[k] == contract[k] for k in ("required", "environment_ref", "contract_ref"))
    assert contract["required"] == ["public", "private", "repeat", "unchanged"]
    regs = [o for o in history["observations"] if "registration" in o]
    assert [o["phase"] for o in regs] == ["Verifying", "Delivering"]
    for reg, call in zip(regs, calls[-2:], strict=True):
        result = call["result"]
        assert call["adapter"] == "verifier" and call["action"] == "verify"
        assert result["environment_ref"] == reg["environment_ref"] == contract["environment_ref"]
        assert result["candidate_ref"] == part["candidate"] and reg["verification"] == regs[0]["verification"]
        for k in ("job_id", "step_id", "attempt_id", "epoch", "contract_ref"):
            assert reg["registration"][k] == result[k] == permit[k]
        for k in ("operation_id", "call_id"):
            assert reg["registration"][k] == result[k] == call[k]
        assert reg["registration"]["candidate_ref"] == result["candidate_ref"]
        assert result["checks"] == [dict(id=k, status="PASS") for k in contract["required"]]
    delivery, = [x["delivery"] for x in history["observations"] if "delivery" in x]
    assert delivery == dict(before=permit["baseline_ref"], after=part["candidate"],
                            reverted=permit["baseline_ref"], diff_ref=part["diff"])
    return [{"check": [regs[0]["verification"], c["id"], "Pass"]} for c in calls[-2]["result"]["checks"]]


def project(identity, output, reports):
    # Called only after validating the host journal, grant, seal, reports and reversal.
    # The Rust test independently derives B inspection facts from the delegation trace.
    delegated = output["role"] == "delegated"
    assert delegated == (identity["mode"] == "B")
    delegation = ["delegation_verified"] if delegated else []
    return dict(submit=["valid"], freeze=[],
                start=["bridge_present", "role_binding_valid"] if delegated else ["a_ready"],
                write=["grant_valid", "identity_matches", "write_completed", "writer_reaped",
                       "grant_closed", "diff_matches"] + delegation,
                review=delegation + ["delivery_verified", "review_verified"], verify=reports,
                deliver=["clean_base", "patch_applied", "candidate_digest_matches", "retest_pass",
                         "reverted", "baseline_digest_matches", "materials_ready"])


def component(source, files, part, mode):
    root = source / COMPONENTS / part["run"]
    history = read(root / "evidence.json")
    with readonly(root / "vault/supervisor.sqlite3") as db:
        for key, order in (("events", "revision"), ("observations", "rowid")):
            rows = db.execute(f"SELECT data FROM {key} ORDER BY {order}")
            assert [json.loads(r[0]) for r in rows] == history[key]
    obs = history["observations"]
    calls = [o for o in obs if "operation_id" in o]
    direct = mode == "A"
    steps = (["scope", "author", "write", "seal", "review"] if direct else
             ["probe", "scope", "scope", "delegate", "seal"])
    assert [x["action"] for x in calls] == ["freeze", "probe", "probe", *steps, "verify", "verify"]
    assert len({x["operation_id"] for x in calls}) == len({x["call_id"] for x in calls}) == 10
    assert all(c["started_us"] <= c["ended_us"] and c["group_closed"] and c["exit"] == 0 for c in calls)
    for probe in (calls[1:2] if direct else calls[1:4:2]):
        assert all(probe["result"][k] is True for k in ("target_writable", "writer_closed", "queue_denied",
                                                       "contract_read_denied", "check_write_denied",
                                                       "sibling_denied", "creation_denied"))
    assert all(calls[2]["result"][k] is True for k in ("auth_read_denied", "units_write_denied",
                                                      "queue_read_denied", "contract_read_denied"))
    roles = [x["result"] for x in calls if "thread" in x["result"]]
    assert len({r["thread"] for r in roles if r["thread"]}) == len(roles) == 3
    assert all(r["files"] == ["units.py"] and r["exit"] == 0 for r in roles)
    assert [r["role"] for r in roles] == (["scope", "author", "review"] if direct else
                                          ["scope", "scope", "delegate"])
    writer, closer = calls[5:7] if direct else calls[6:8]
    seal = closer["result"]
    review = roles[-1]
    assert review["diff_ok"] and review["public_ok"]
    leader = None if direct else review
    if direct:
        assert roles[1]["content_ref"] == part["candidate"]
    else:
        assert leader["ack"] and calls[3]["result"]["role"] == "buddy_probe"
    prefix = f"runs/{part['run']}/vault/"
    grant = files[prefix + "permit.json"]
    permit = json.loads(grant)
    written = json.loads(files[prefix + "written.json"])
    assert written == (writer["result"] if direct else leader["writer"])
    issued, = [o for o in obs if "issued" in o]
    assert issued["mode"] == permit["mode"] == mode
    assert issued["scope"] == permit["files"] == seal["changed"] == ["units.py"]
    assert issued["call"] == permit["call_id"] == writer["call_id"]
    assert permit["operation_id"] == writer["operation_id"] and permit["job_id"] == part["run"]
    for key in ("job_id", "step_id", "attempt_id", "operation_id", "call_id", "epoch", "baseline_ref",
                "contract_ref", "public_ref"):
        assert permit[key] == written[key] == seal[key]
    assert files[prefix + "used"] == files[prefix + "revoked"] == digest(grant.encode()) == seal["permit_ref"]
    assert written["permit_ref"] == seal["permit_ref"] and written["writer_closed"]
    assert seal["writer_closed"] and seal["lock_released"] and seal["revoked"]
    assert seal["candidate_ref"] == written["candidate_ref"] == part["candidate"] and seal["diff_ref"] == part["diff"]
    reports = verify_reports(history, calls, part, permit)
    samples = {}
    for fmt, identity, output, rejected in variants(permit, written, seal, leader):
        samples[fmt] = dict(facts=project(identity, output, reports), files=output["files"],
                            candidate=output["candidate"], denied=rejected)
    assert history["events"][-1]["decision"]["state"] == history["state"]
    return dict(events=history["events"], mode=mode, leader=leader, candidate=part["candidate"], samples=samples)


def collect(source, previous, deadline):
    root = previous / "isolated"
    area = root / AREA
    assert root.resolve() == root and raw(root / package.BIN) == raw(ROOT / package.BIN)
    control = read(area / "control.json")
    assert control["phase"] == "rolled_back" and control["version"] == OLD
    assert not any((area / "windows").iterdir()) and not any((area / "deliveries").iterdir())
    backup, = (area / "restored").iterdir()
    anchor = read(ROOT / AREA / "versions" / (OLD + ".json"))["windows"][backup.name]
    assert digest(raw(backup / "manifest.json")) == anchor["pin"]["sha256"] and not anchor["pin"]["unsettled"]
    assert inventory(backup) == inventory(area / "backups" / backup.name) == inventory(ROOT / AREA / "backups" / backup.name)
    jobs = read(backup / "status.json")["book"]["jobs"]
    assert len(jobs) == len(anchor["receipts"]) == 10
    cases, pairs, ids = [], set(), []
    for key, job in jobs.items():
        check_time(deadline)
        mode = job["order"]["mode"]
        alias = job["order"]["text"].removeprefix("project/")
        scope = scope_for(source, alias, mode)
        batch, proof, _ = stage_pair(source, backup, anchor, key, scope)
        original = backup / "runs" / proof["run"]
        data = raw(original / "evidence.json")
        patch = raw(original / "diff.patch")
        historical_checks(data, patch, read(original / "sealed/tree.json"), scope, proof)
        recheck, = [p.parent for p in (root / WORK).glob("*/report.json") if read(p)["rechecked"] == batch]
        assert not (recheck / "project.sqlite3").exists()
        actual, _ = validate_replay(root, recheck, scope, batch, proof)
        assert actual == patch == raw(previous / "outputs" / f"{alias}-{mode}" / "delivery.patch")
        evidence = json.loads(data)
        for name in scope["write"]:
            part = evidence["components"]["components"][name]
            cases.append(component(source, evidence["files"], part, mode))
        pairs.add((alias, mode))
        ids.extend(anchor["operations"][proof["run"]])
        print(alias, mode, len(scope["write"]), "component(s) matched", flush=True)
    assert len(pairs) == 10 and len(cases) == 12 and len(set(ids)) == len(ids) == 120
    return cases


def main():
    parser = ArgumentParser()
    parser.add_argument("--deadline", required=True, type=int, help="Original cumulative Unix deadline")
    parser.add_argument("--pairs", required=True, help="Completed offline_isolation pairs directory under var")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("SUPERLOOP_VOLUME") or not re.fullmatch("offline-isolation-[a-z0-9_]{8}", args.pairs):
        parser.error("require assertions, registered volume and isolated pairs")
    os.umask(0o077)
    deadline = stop_time(args.deadline)
    work = Path(tempfile.mkdtemp(prefix="offline-executors-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    control = raw(ROOT / AREA / "control.json")
    cfg = json.loads(control)
    assert cfg["version"] == NEW and cfg["phase"] == "ready" and not cfg["owner"] and not cfg["window"]
    source = unpack(work)
    cases = collect(source, ROOT / "var" / args.pairs, deadline)
    trial = source / "crates/adapters/src/trial"
    record(trial / "cases.json", cases)
    save(trial / "executor_replay.rs", raw(HERE / "executor_replay.rs"))
    with (trial / "mod.rs").open("a") as f:
        f.write("\n#[cfg(test)] mod executor_replay;\n")
    check_time(deadline)
    subprocess.run(["cargo", "test", "--locked", "--offline", "--target-dir", work / "target",
                    "-p", "superloop-adapters", "--lib", "trial::executor_replay::same_facts",
                    "--", "--exact", "--nocapture"], cwd=source, check=True, timeout=220)
    assert read(trial / "replayed.json") == dict(events=90, comparisons=180, guards=360, denied=300)
    assert raw(ROOT / AREA / "control.json") == control
    print("Read-only replay complete. Default unchanged.", flush=True)


if __name__ == "__main__":
    main()
