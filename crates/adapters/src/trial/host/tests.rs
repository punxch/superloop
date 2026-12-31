use super::*;

const NO_DIFF: &str = "CVhn7ZV9uai";
const TIMEOUT: &str = "Cr6vL6CpWdN";

#[test]
fn resumed_review_cannot_reset_an_expired_or_nearly_spent_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let vault = dir.path().join("vault");
    fs::create_dir(&vault)?;
    let permit = vault.join("permit.json");
    for left in [0, 15, 25] {
        fs::write(&permit, json!({"expires":now()/1_000_000+left}).to_string())?;
        assert!(review_seconds(dir.path()).is_err());
    }
    fs::write(&permit, json!({"expires":now()/1_000_000+60}).to_string())?;
    assert!((26..=60).contains(&review_seconds(dir.path())?));
    Ok(())
}

#[test]
fn project_cancel_reaps_silent_scope_before_returning_the_slot() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let runs = temp.path().canonicalize()?;
    let job = runs.join("component");
    fs::create_dir_all(job.join("vault"))?;
    let script = job.join(B_SCOPE);
    fs::create_dir_all(script.parent().unwrap())?;
    fs::write(
        &script,
        r#"import os, signal, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
if os.fork():
    Path("../.cancel-parent").touch()
time.sleep(2)
"#,
    )?;
    let (pid, code, _, _) = run(
        &job,
        &script,
        "scope",
        &Value::Null,
        5,
        None,
        Some("parent"),
        None,
    )?;
    assert_ne!(code, 0);
    assert_eq!(
        test_kill_process_group(Pid::from_raw(pid as i32).unwrap()),
        Err(rustix::io::Errno::SRCH)
    );
    Ok(())
}

#[test]
fn delegation_exit_cannot_release_a_locked_or_unaccounted_writer() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let job = temp.path().canonicalize()?.join("component");
    let vault = job.join("vault");
    let target = job.join("repo/units.py");
    let script = job.join(B_DISPATCH);
    fs::create_dir_all(&vault)?;
    fs::create_dir_all(target.parent().unwrap())?;
    fs::create_dir_all(script.parent().unwrap())?;
    fs::write(&script, "import sys\nsys.exit(1)")?;
    fs::write(&target, "source")?;
    let info = target.metadata()?;
    let permit = vault.join("permit.json");
    create(&permit, &json!({"dev":info.dev(),"ino":info.ino()}))?;
    let invoke = || run(&job, &script, "delegate", &Value::Null, 5, None, None, None);
    let rereview = || run(&job, &script, "rereview", &Value::Null, 5, None, None, None);
    for file in [&permit, &target] {
        let writer = File::open(file)?;
        writer.lock()?;
        assert!(invoke().is_err());
        assert!(rereview().is_err());
    }
    assert_eq!(invoke()?.1, 1);
    let id = digest(&fs::read(&permit)?);
    create(
        &vault.join("worker-intent.json"),
        &json!({"role":"worker","permit_ref":id}),
    )?;
    assert!(invoke().is_err());
    assert!(rereview().is_err());
    create(
        &vault.join("worker-closed.json"),
        &json!({"role":"worker","permit_ref":id,
        "pgid":rustix::process::getpgrp().as_raw_nonzero()}),
    )?;
    assert!(invoke().is_err());
    Ok(())
}

#[test]
fn wake_requires_separate_turns_ordered_after_author_exit_and_balanced_usage() {
    let usage = |n| json!({"input_tokens":n,"output_tokens":1,"cached_input_tokens":0});
    let mut data = json!({"thread":"parent","usage":{"input_tokens":9,"output_tokens":2,"cached_input_tokens":0},
        "dispatch":{"thread":"parent","usage":usage(4)},"review":{"thread":"fresh","usage":usage(5)},
        "started_ns":1,"claimed_ns":2,"writer":{"started_ns":4,"ended_ns":9},
        "bridge":{"started_ns":3,"ended_ns":10},"wake_ns":11,"ended_ns":17,
        "evidence":[{"kind":"diff","command":"git diff -- units.py","started_ns":12,
                     "ended_ns":13,"exit":0,"output_sha256":digest(b"patch")},
                    {"kind":"public","command":"/opt/homebrew/bin/python3.14 -IB check.py",
                     "started_ns":14,"ended_ns":15,"exit":0,"output_sha256":digest(b"SL324_PUBLIC_OK\n")}]});
    assert_eq!(review_thread(&data).unwrap(), "fresh");
    for (path, wrong) in [
        ("/review/thread", json!("parent")),
        ("/dispatch/thread", json!("other")),
        ("/claimed_ns", json!(0)),
        ("/claimed_ns", json!(5)),
        ("/wake_ns", json!(9)),
        ("/wake_ns", json!(13)),
        ("/writer/ended_ns", json!(12)),
        ("/review/usage/output_tokens", json!(2)),
        ("/usage/input_tokens", json!(4)),
        ("/evidence/1/started_ns", json!(12)),
        ("/evidence/1/output_sha256", json!(digest(b"forged"))),
        ("/evidence/0/command", json!("read another file")),
        ("/evidence", json!([{"started_ns":12}])),
    ] {
        let before = data.pointer(path).unwrap().clone();
        *data.pointer_mut(path).unwrap() = wrong;
        assert!(review_thread(&data).is_err(), "{path}");
        *data.pointer_mut(path).unwrap() = before;
    }
}

#[test]
fn project_delegate_binds_cancel_directory_before_issuing_permit() -> Result<()> {
    for cancelled in [false, true] {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let parent = root.join("var/phase3-24c/parent/vault");
        fs::create_dir_all(&parent)?;
        if cancelled {
            fs::write(parent.join("cancel"), "")?;
        }
        let step = step::Step::from_value(
            json!({"run":"R1","job":"J1","step":1,"mode":Mode::B,"project_run":"parent",
                   "limit":12,"attempt":1,"challenge":false,"delay":0,"text":"test"}),
            std::sync::mpsc::channel().0,
        )?;
        let mut lab = Lab::setup(root.clone(), root.clone(), Some(step))?;
        lab.state.phase = Phase::Running;
        lab.state.mode = Some(Mode::B);
        fs::create_dir(root.join("repo"))?;
        fs::write(root.join("repo/units.py"), "source")?;
        fs::write(root.join("repo/check.py"), "public")?;
        let result = lab.permit(Mode::B);
        if cancelled {
            assert!(result.is_err());
            assert!(!root.join("vault/permit.json").exists());
        } else {
            let meta = fs::metadata(parent)?;
            assert_eq!(
                result?["project"],
                json!({"run":"parent","dev":meta.dev(),"ino":meta.ino()})
            );
        }
    }
    Ok(())
}

#[test]
fn registered_b_requires_two_independent_in_scope_proposals_before_permit() -> Result<()> {
    let proposal = |thread: &str, file: &str| json!({"thread":thread,"files":[file]});
    let first = proposal("one", "units.py");
    let outside = proposal("two", "check.py");
    for (a, b, permitted) in [
        (first.clone(), Value::Null, false),
        (first.clone(), json!({"thread":"two"}), false),
        (first.clone(), outside.clone(), false),
        (first.clone(), first.clone(), false),
        (proposal("one", "check.py"), outside, false),
        (first, proposal("two", "units.py"), true),
    ] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let step = step::Step::from_value(
            json!({"run":"R1","job":"J1","step":1,"mode":Mode::B,
                   "limit":12,"attempt":1,"challenge":false,"delay":0,"text":"test"}),
            std::sync::mpsc::channel().0,
        )?;
        let mut lab = Lab::setup(root.into(), root.into(), Some(step))?;
        lab.state.phase = Phase::Running;
        lab.state.mode = Some(Mode::B);
        fs::create_dir(root.join("repo"))?;
        fs::write(root.join("repo/units.py"), "source")?;
        fs::write(root.join("repo/check.py"), "public")?;
        lab.contract = json!({"baseline_ref":digest(b"source"),"public_ref":digest(b"public")});
        fs::create_dir_all(root.join("extensions/pilot"))?;
        let adapter = "extensions/pilot/scope_actor.py";
        fs::write(
            root.join(adapter),
            r#"import json, os, sys
from pathlib import Path
assert sys.argv[2] == "scope" and json.load(sys.stdin) is None
assert os.environ["HOME"] != "/var/empty"
reply = Path("first.json")
if not reply.exists():
    reply = Path("second.json")
data = json.loads(reply.read_text())
reply.unlink()
if data is None:
    sys.exit(0)
print(json.dumps(dict(role="scope", exit=0, usage=dict(input_tokens=1, output_tokens=1), **data)))
"#,
        )?;
        lab.register(adapter)?;
        create(&root.join("first.json"), &a)?;
        create(&root.join("second.json"), &b)?;
        lab.delegated_candidate().unwrap_err();
        assert_eq!(
            root.join("vault/permit.json").try_exists()?,
            permitted,
            "{a} {b}"
        );
    }
    Ok(())
}

fn replay(batch: &str, change: impl FnOnce(&mut Lab, &Path) -> Result<()>) -> Result<Value> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = root.join("archive/phase3-25/rejected").join(batch);
    let evidence = json_file(&source.join("evidence.json"))?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(format!("{batch}-pure-S1-T1"));
    let repo = path.join("repo");
    let output = path.join("output");
    fs::create_dir_all(&repo)?;
    fs::create_dir(&output)?;
    let mut lab = Lab::setup(dir.path().into(), path.clone(), None)?;
    lab.state.phase = Phase::Running;
    lab.state.mode = Some(Mode::B);
    lab.calls = 6;
    lab.contract = evidence["contract"].clone();
    fs::copy(
        root.join("tests/phase3-25/projects/pure/units.py"),
        repo.join("units.py"),
    )?;
    fs::write(repo.join("check.py"), "")?;
    lab.permit(Mode::B)?;
    for name in [
        "usage.json",
        "activity.jsonl",
        "leader-error.json",
        "units.py",
    ] {
        fs::copy(source.join(name), output.join(name))?;
    }
    if batch == TIMEOUT {
        let permit = hash(path.join("vault/permit.json"))?;
        fs::write(output.join("used"), &permit)?;
        let mut end = json_file(&source.join("buddy-ended.json"))?;
        end["permit_ref"] = json!(permit);
        end["step_id"] = json!("units");
        end["attempt_id"] = json!("first");
        create(&output.join("buddy-ended.json"), &end)?;
        for key in ["error", "ended_ns", "exit"] {
            end.as_object_mut().unwrap().remove(key);
        }
        end["writer_closed"] = json!(false);
        create(&output.join("buddy-started.json"), &end)?;
        let mut bridge = json_file(&source.join("bridge.jsonl"))?;
        bridge["cwd"] = json!(repo);
        create(&output.join("bridge.jsonl"), &bridge)?;
    }
    let adapter = "extensions/phase3-24c/delegate.py";
    fs::create_dir_all(lab.root.join("extensions/phase3-24c"))?;
    fs::write(
        lab.root.join(adapter),
        r#"import sys
from pathlib import Path
sys.stdin.read()
for p in Path("output").iterdir():
    p.replace(Path("repo" if p.name == "units.py" else "vault") / p.name)
sys.exit(Path("diagnostic").read_text() if Path("diagnostic").exists() else "rack_exit")
"#,
    )?;
    lab.register(adapter)?;
    change(&mut lab, &output)?;
    failed_call(lab, Value::Null)
}

fn failed_call(mut lab: Lab, request: Value) -> Result<Value> {
    let err = lab.call("delegate", "delegate", request).unwrap_err();
    assert!(!err.to_string().contains("PRIVATE_MARKER"));
    lab.quarantine()?;
    lab.archive()?;
    let saved = json_file(&lab.path.join("evidence.json"))?;
    assert!(!saved.to_string().contains("PRIVATE_MARKER"));
    assert_eq!(saved["proofs"], json!([]));
    assert_eq!(saved["trial_receipts"], json!([]));
    let calls = saved["observations"].as_array().unwrap();
    assert_eq!(calls.last().unwrap()["retry"], false);
    let call = calls.iter().find(|r| r["action"] == "delegate").unwrap();
    assert_eq!(call["exit"], 1);
    assert_eq!(call["reserved"], 200000);
    let billed: i64 = lab
        .db
        .query_row("SELECT coalesce(actual,reserved) FROM calls", [], |r| {
            r.get(0)
        })?;
    assert_eq!(billed, call["actual"].as_i64().unwrap_or(200000));
    assert_eq!(
        saved["unsettled"].as_array().unwrap().len(),
        usize::from(call["actual"].is_null())
    );
    Ok(call.clone())
}

fn no_change_fixture(fault: &Value) -> Result<(Lab, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let step = step::Step::from_value(
        json!({"run":"R1","job":"J1","step":1,"mode":Mode::B,
               "limit":12,"attempt":1,"challenge":false,"delay":0,"text":"test"}),
        std::sync::mpsc::channel().0,
    )?;
    let mut lab = Lab::setup(root.into(), root.into(), Some(step))?;
    lab.state.phase = Phase::Running;
    lab.state.mode = Some(Mode::B);
    fs::create_dir(root.join("repo"))?;
    fs::write(root.join("repo/units.py"), "source")?;
    fs::write(root.join("repo/check.py"), "public")?;
    fs::write(root.join("vault/contract.json"), "{}")?;
    lab.contract = json!({"baseline_ref":digest(b"source"),"public_ref":digest(b"public"),
                          "contract_ref":digest(b"{}")});
    lab.permit(Mode::B)?;
    if fault == "stale" {
        fs::write(root.join("vault/buddy-meter.json"), "old")?;
    }
    let adapter = B_DISPATCH;
    fs::create_dir_all(root.join(adapter).parent().unwrap())?;
    fs::write(
        root.join(adapter),
        r#"import hashlib, json, sys, time
from datetime import datetime, timezone
from pathlib import Path

fault = json.load(sys.stdin)
vault = Path("vault")
permit = (vault / "permit.json").read_bytes()
p = json.loads(permit)
identity = {k:p[k] for k in ("job_id", "step_id", "attempt_id", "operation_id", "call_id",
                             "epoch", "contract_ref", "baseline_ref", "public_ref")}
identity.update(permit_ref=hashlib.sha256(permit).hexdigest(), pgid=32, started_ns=time.time_ns())
(vault / "used").write_text(identity["permit_ref"])
model = "deepseek-v4.1-flash"
start = dict(identity, requested_model=model, writer_closed=False, writer_verified=False,
             prompt_sha256="a"*64, system_prompt_sha256="b"*64, policy_ref="c"*64)
def usage(i, o, cached):
    return dict(input_tokens=i, output_tokens=o, cache_creation_input_tokens=0,
                cache_read_input_tokens=cached)
def message(mid, counts):
    return dict(type="assistant", source="message.usage", usage=counts,
                message_id_sha256=mid*64, observed_ns=time.time_ns())
messages = [message("d", usage(5037, 89, 0)), message("e", usage(5342, 387, 4864))]
counts = dict(assistant=4, system=2, result=1, user=1, other=0, missing_message=2,
              missing_usage=2, missing_id=2, invalid_usage=1, duplicate=0)
meter = dict(identity, observations=messages, state="final", counts=counts, usage=usage(10379,476,4864))
end = dict(start, writer_closed=True, ended_ns=time.time_ns(), exit=0, error="candidate_mismatch",
           model=model, model_source="assistant", turns=6, reported_usd=0, usage=meter["usage"].copy())
def iso(ns):
    return datetime.fromtimestamp(ns//1000000/1000,timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]+"Z"
bridge = dict(invocation_id="wb_18eae960-7cfb-4067-b588-09c768629247", operation="execute",
              task_label="sl324-"+p["job_id"].lower(), cwd=str(Path(sys.argv[1])/"repo"),
              started_at=iso(start["started_ns"]), completed_at=iso(end["ended_ns"]),
              outcome="failed", error_code="PROCESS_FAILED")
first = dict(stage="STARTED", policy="read-only", at=start["started_ns"]//1000000/1000, sessionId="rack")
last = dict(stage="EXIT", status="failed", exit=1, ack=False, problem="INCOMPLETE", at=time.time_ns()//1000000/1000)
leader = dict(thread="01a2c319-e0a1-7c73-882e-0e8b6a571493", model="gpt-6.3-astra",
              usage=dict(input_tokens=17016, output_tokens=94, cached_input_tokens=15580))
error = dict(error="no_diff")
if fault == "replace":
    Path("replacement").write_text("source")
    Path("replacement").replace("repo/units.py")
elif fault == "changed":
    Path("repo/units.py").write_text("changed")
elif fault == "public":
    Path("replacement").write_text("public")
    Path("replacement").replace("repo/check.py")
elif fault in ("interrupted", "cache_conflict", "duplicate_result"):
    end["error"] = "interrupted"
    meter.update(model=model, terminal_source="interrupted_result")
    if fault == "cache_conflict":
        meter["usage"]["cache_read_input_tokens"] = end["usage"]["cache_read_input_tokens"] = 11000
    if fault == "duplicate_result":
        meter["counts"]["duplicate"] = 1
elif fault == "cache":
    messages[1]["usage"]["cache_read_input_tokens"] = 6000
    meter["usage"]["cache_read_input_tokens"] = end["usage"]["cache_read_input_tokens"] = 6000
elif isinstance(fault, list):
    target, key, value = fault
    if target == "file":
        Path("replacement").write_text(value)
        Path("replacement").replace(vault / key)
    else:
        records = dict(start=start, end=end, bridge=bridge, error=error, meter=meter, counts=counts,
                       message=messages[1], tokens=messages[1]["usage"], lead=leader["usage"], last=last)
        records[target][key] = value
for name, data in [("buddy-started.json", start), ("buddy-ended.json", end),
                   ("buddy-meter.json", meter), ("usage.json", leader), ("leader-error.json", error),
                   ("bridge.jsonl", bridge)]:
    (vault / name).write_text(json.dumps(data))
(vault / "activity.jsonl").write_text(json.dumps(first)+"\n"+json.dumps(last)+"\n")
sys.exit("rack_exit")
"#,
    )?;
    lab.register(adapter)?;
    Ok((lab, dir))
}

fn no_change(fault: Value) -> Result<Value> {
    let (lab, _dir) = no_change_fixture(&fault)?;
    let call = failed_call(lab, fault.clone())?;
    assert_eq!(call["stderr_ref"], digest(b"rack_exit\n"), "{fault}");
    Ok(call)
}

#[test]
fn stale_evidence_or_an_unverifiable_writer_lock_holds_the_whole_reservation() -> Result<()> {
    for fault in [
        json!("stale"),
        json!("replace"),
        json!(["file", "permit.json", "{}"]),
    ] {
        let (mut lab, dir) = no_change_fixture(&fault)?;
        assert!(lab.call("delegate", "delegate", fault.clone()).is_err());
        if fault == "stale" {
            assert!(!dir.path().join("vault/used").exists());
        }
        let held: i64 = lab.db.query_row(
            "SELECT reserved FROM calls WHERE actual IS NULL AND exit IS NULL",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(held, 200_000);
        lab.quarantine()?;
        lab.archive()?;
        let saved = json_file(&lab.path.join("evidence.json"))?;
        assert_eq!(saved["proofs"], json!([]));
        assert_eq!(saved["trial_receipts"], json!([]));
        assert_eq!(saved["unsettled"].as_array().unwrap().len(), 1);
    }
    Ok(())
}

#[test]
fn worker_no_change_bills_both_roles_but_still_fails() -> Result<()> {
    let call = no_change(Value::Null)?;
    assert_eq!(call["result"]["stage"], "worker_no_change");
    assert_eq!(call["result"]["leader_tokens"], 17110);
    assert_eq!(call["result"]["writer_tokens"], 10855);
    assert!(call["result"]["meter_ref"].is_string());
    assert_eq!(call["actual"], 27965);
    let at_limit = no_change(json!(["lead", "input_tokens", 189051]))?;
    assert_eq!(at_limit["actual"], 200000);
    let interrupted = no_change(json!("interrupted"))?;
    assert_eq!(interrupted["result"]["stage"], "worker_interrupted");
    assert_eq!(interrupted["actual"], 27965);
    Ok(())
}

#[test]
fn worker_no_change_requires_original_target_and_unambiguous_receipts() -> Result<()> {
    let faults = json!([
        "changed",
        "cache_conflict",
        "duplicate_result",
        "public",
        "cache",
        ["file", "contract.json", "other"],
        ["file", "written.json", "{}"],
        ["file", "cancel", ""],
        ["file", "used", "reused"],
        ["error", "error", "missing_command"],
        ["last", "problem", "AUTH_REQUIRED"],
        ["bridge", "error_code", "TIMEOUT"],
        ["bridge", "invocation_id", ""],
        ["bridge", "task_label", "other"],
        ["bridge", "completed_at", "2025-01-01T00:00:00.000Z"],
        ["end", "error", "worker_timeout"],
        ["end", "error", "interrupted"],
        ["end", "exit", -9],
        ["end", "writer_closed", false],
        ["end", "writer_verified", true],
        ["end", "model", "wrong"],
        ["end", "model_source", "init"],
        ["end", "usage", {}],
        ["end", "ended_ns", 1],
        ["end", "operation_id", "other"],
        ["start", "requested_model", "other"],
        ["start", "pgid", 999],
        ["start", "policy_ref", "other"],
        ["meter", "state", "provisional"],
        ["meter", "permit_ref", "other"],
        ["meter", "model", "other"],
        ["meter", "terminal_source", "interrupted_result"],
        ["meter", "observations", []],
        ["counts", "result", 2],
        ["counts", "duplicate", 1],
        ["counts", "assistant", 1],
        ["message", "type", "system"],
        ["message", "source", "usage"],
        ["message", "message_id_sha256", "d".repeat(64)],
        ["message", "message_id_sha256", null],
        ["message", "observed_ns", 1],
        ["tokens", "input_tokens", 5343],
        ["tokens", "output_tokens", 0],
        ["tokens", "cache_read_input_tokens", 4863],
        ["tokens", "cache_creation_input_tokens", null],
        ["tokens", "extra", 0],
        ["lead", "cached_input_tokens", 17017],
        ["lead", "input_tokens", 189052]
    ]);
    for fault in faults.as_array().unwrap() {
        let call = no_change(fault.clone())?;
        assert_eq!(call["actual"], Value::Null, "{fault}");
        assert!(call["result"].get("writer_tokens").is_none(), "{fault}");
    }
    Ok(())
}

#[test]
#[ignore = "requires local phase3-25 archive"]
fn worker_timeout_with_unchanged_target_keeps_the_reservation() -> Result<()> {
    let call = replay(TIMEOUT, |lab, output| {
        fs::copy(lab.path.join("repo/units.py"), output.join("units.py"))?;
        fs::write(output.join("leader-error.json"), br#"{"error":"no_diff"}"#)?;
        Ok(())
    })?;
    assert_eq!(call["actual"], Value::Null);
    assert_eq!(
        call["result"],
        json!({"stage":"worker_timeout","leader_tokens":28780})
    );
    Ok(())
}

#[test]
#[ignore = "requires local phase3-25 archive"]
fn contradictory_evidence_never_releases_a_reservation() -> Result<()> {
    for name in [
        "used",
        "buddy-started.json",
        "buddy-meter.json",
        "bridge.jsonl",
        "written.json",
        "units.py",
        "activity.jsonl",
        "diagnostic",
    ] {
        let call = replay(NO_DIFF, |lab, output| {
            let dir = if name == "diagnostic" {
                &lab.path
            } else {
                output
            };
            fs::write(dir.join(name), "PRIVATE_MARKER")?;
            Ok(())
        })?;
        assert_eq!(call["actual"], Value::Null, "{name}");
        assert_eq!(
            call["result"],
            json!({"stage":"unknown","leader_tokens":18818})
        );
    }
    let call = replay(TIMEOUT, |_, output| {
        fs::write(output.join("used"), "another-permit")?;
        Ok(())
    })?;
    assert_eq!(
        call["result"],
        json!({"stage":"unknown","leader_tokens":28780})
    );
    Ok(())
}

#[test]
#[ignore = "requires local phase3-25 archive"]
fn untrusted_or_missing_usage_is_never_charged_as_zero() -> Result<()> {
    for case in [
        "stale",
        "missing",
        "linked",
        "reused",
        "cached",
        "overflow",
        "negative",
        "wrong_permit",
    ] {
        let call = replay(NO_DIFF, |lab, output| {
            let path = output.join("usage.json");
            let mut turn = json_file(&path)?;
            match case {
                "stale" => {
                    fs::copy(path, lab.path.join("vault/usage.json"))?;
                }
                "missing" => {
                    fs::rename(path, lab.path.join("other"))?;
                }
                "linked" => {
                    let other = lab.path.join("other");
                    fs::rename(&path, &other)?;
                    std::os::unix::fs::symlink(other, path)?;
                }
                "reused" => {
                    lab.threads
                        .insert(turn["thread"].as_str().unwrap().to_owned());
                }
                "wrong_permit" => {
                    fs::write(output.join("permit.json"), "{}")?;
                }
                invalid => {
                    match invalid {
                        "cached" => turn["usage"]["cached_input_tokens"] = json!(99999),
                        "overflow" => turn["usage"]["input_tokens"] = json!(u64::MAX),
                        "negative" => turn["usage"]["output_tokens"] = json!(-1),
                        _ => unreachable!(),
                    }
                    fs::write(path, serde_json::to_vec(&turn)?)?;
                }
            }
            Ok(())
        })?;
        assert_eq!(call["actual"], Value::Null, "{case}");
        assert_eq!(
            call["result"],
            json!({"stage":"unknown","leader_tokens":null})
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires local phase3-25 archive"]
fn rejected_delegates_only_settle_proven_leader_only_calls() -> Result<()> {
    for (batch, tokens, stage, actual) in [
        (NO_DIFF, 18818, "no_diff", Some(18818)),
        ("Cgp2McnNrwU", 18780, "no_diff", Some(18780)),
        (TIMEOUT, 28780, "written_timeout", None),
    ] {
        let call = replay(batch, |_, _| Ok(()))?;
        assert_eq!(call["actual"], json!(actual));
        assert_eq!(
            call["result"],
            json!({"stage":stage,"leader_tokens":tokens})
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires local phase3-25 archive"]
fn cancelling_with_a_partial_meter_keeps_the_reservation() -> Result<()> {
    for conflict in [false, true] {
        let call = replay(TIMEOUT, |lab, output| {
            let mut end = json_file(&output.join("buddy-ended.json"))?;
            end["error"] = json!("revoked");
            let replacement = lab.path.join("new-end.json");
            create(&replacement, &end)?;
            fs::rename(replacement, output.join("buddy-ended.json"))?;
            fs::write(output.join("cancel"), "")?;
            let mut meter = json_file(&output.join("buddy-started.json"))?;
            meter["state"] = json!("provisional");
            meter["observations"] =
                json!([{"type":"assistant","usage":{"input_tokens":811,"output_tokens":12}}]);
            if conflict {
                meter["call_id"] = json!("different");
            }
            create(&output.join("buddy-meter.json"), &meter)?;
            Ok(())
        })?;
        assert_eq!(call["actual"], Value::Null);
        assert_eq!(call["result"]["stage"], "worker_interrupted");
        assert_eq!(call["result"]["leader_tokens"], 28780);
        assert_eq!(call["result"]["meter_ref"].is_string(), !conflict);
    }
    Ok(())
}

#[test]
#[ignore = "requires local phase3-25 archive"]
fn bridge_timeout_requires_an_unspent_grant_and_no_writer() -> Result<()> {
    for fault in [
        "none",
        "used",
        "buddy-started.json",
        "buddy-meter.json",
        "buddy-ended.json",
        "identity",
        "outcome",
    ] {
        let call = replay(NO_DIFF, |lab, output| {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../archive/phase3-25-identity/series/rejected/Cgkj68bY47O/vault");
            fs::rename(output.join("units.py"), lab.path.join("unused-source"))?;
            let mut bridge = json_file(&dir.join("bridge.jsonl"))?;
            bridge["cwd"] = json!(lab.path.join("repo"));
            bridge["task_label"] = json!(format!("sl324-{}", lab.job.to_lowercase()));
            match fault {
                "none" => (),
                "identity" => bridge["task_label"] = json!("other"),
                "outcome" => bridge["outcome"] = json!("completed"),
                name => fs::write(output.join(name), "unexpected")?,
            }
            for file in ["usage.json", "activity.jsonl", "leader-error.json"] {
                fs::copy(dir.join(file), output.join(file))?;
            }
            create(&output.join("bridge.jsonl"), &bridge)?;
            Ok(())
        })?;
        if fault == "none" {
            assert_eq!(call["result"]["stage"], "bridge_timeout_before_worker");
            assert_eq!(call["actual"], 18927);
        } else {
            assert_eq!(call["actual"], Value::Null);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires local phase3-25 archive"]
fn interrupted_final_is_billed_only_with_matching_author_and_eof() -> Result<()> {
    for fault in [
        "none",
        "closed",
        "usage",
        "repeat",
        "zero",
        "missing",
        "source",
        "wrong_model",
        "identity",
        "exit",
        "over_limit",
        "changed_permit",
        "cache",
        "unknown_field",
        "unconfirmed",
    ] {
        let call = replay(TIMEOUT, |lab, output| {
            let mut end = json_file(&output.join("buddy-ended.json"))?;
            let mut meter = json_file(&output.join("buddy-started.json"))?;
            let usage =
                json!({"input_tokens":200,"output_tokens":22,"cache_read_input_tokens":100});
            meter["usage"] = usage.clone();
            meter["state"] = json!("final");
            meter["model"] = end["requested_model"].clone();
            meter["terminal_source"] = json!("interrupted_result");
            meter["counts"] = json!({"result":1});
            meter["observations"] = json!([]);
            end["usage"] = usage;
            end["model"] = meter["model"].clone();
            end["model_source"] = json!("assistant");
            end["error"] = json!("revoked");
            fs::write(output.join("cancel"), "")?;
            match fault {
                "none" => (),
                "closed" => end["exit"] = json!(0),
                "usage" => end["usage"]["input_tokens"] = json!(201),
                "repeat" => meter["counts"]["result"] = json!(2),
                "missing" => meter["usage"] = Value::Null,
                "source" => meter["terminal_source"] = json!("assistant"),
                "wrong_model" => meter["model"] = json!("other"),
                "identity" => meter["step_id"] = json!("other"),
                "exit" => end["exit"] = json!(3),
                "changed_permit" => meter["permit_ref"] = json!("other"),
                "unconfirmed" => end["writer_closed"] = json!(false),
                item => {
                    let (field, value) = match item {
                        "zero" => ("output_tokens", json!(0)),
                        "cache" => ("cache_read_input_tokens", json!(-1)),
                        "unknown_field" => ("mystery", json!(99)),
                        _ => ("input_tokens", json!(200000)),
                    };
                    meter["usage"][field] = value.clone();
                    end["usage"][field] = value;
                }
            }
            let replacement = lab.path.join("end.json");
            create(&replacement, &end)?;
            fs::rename(replacement, output.join("buddy-ended.json"))?;
            create(&output.join("buddy-meter.json"), &meter)?;
            Ok(())
        })?;
        if matches!(fault, "none" | "closed") {
            assert_eq!(call["actual"], 29002, "{fault}");
            assert_eq!(call["result"]["stage"], "worker_interrupted");
            assert_eq!(call["result"]["writer_tokens"], 222);
        } else {
            assert_eq!(call["actual"], Value::Null, "{fault}");
        }
    }
    Ok(())
}

#[test]
fn delivery_applies_and_reverts_inside_an_outer_repository() -> Result<()> {
    let root = tempfile::tempdir()?;
    let base = root.path().canonicalize()?;
    git(&base, &["init", "-q"])?;
    let tree = base.join("sealed");
    fs::create_dir(&tree)?;
    let patch = base.join("diff.patch");
    fs::write(
        &patch,
        "--- a/units.py\n+++ b/units.py\n@@ -1 +1 @@\n-old\n+new\n",
    )?;
    fs::write(tree.join("units.py"), "old\n")?;
    fs::write(base.join("units.py"), "outer\n")?;
    let path = patch.to_str().unwrap();
    git(&tree, &["apply", path])?;
    assert_eq!(fs::read(tree.join("units.py"))?, b"new\n");
    git(&tree, &["apply", "--reverse", path])?;
    assert_eq!(fs::read(tree.join("units.py"))?, b"old\n");
    assert_eq!(fs::read(base.join("units.py"))?, b"outer\n");
    Ok(())
}
