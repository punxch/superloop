use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redelivery_requires_bound_bridge_and_balanced_sender_usage() -> Result<()> {
        let mut handoff = json!({"dispatch":{"thread":"sender","usage":{"input_tokens":12,"output_tokens":4,"cached_input_tokens":9}},
            "claimed_ns":1000000,"invocation_id":"i","bridge":{"task_label":"sl324-r1","started_ns":2000000,
            "ended_ns":4000000,"invocation_id":"i","outcome":"completed","changed_files":1}});
        let writer = json!({"started_ns":2100000,"ended_ns":4100000,"usage":{"input_tokens":16,"output_tokens":4}});
        assert_eq!(delegation::handoff_usage("R1", &handoff, &writer)?, 36);
        handoff["bridge"]["invocation_id"] = json!("stale");
        assert!(delegation::handoff_usage("R1", &handoff, &writer).is_err());
        handoff["bridge"]["invocation_id"] = json!("i");
        handoff["dispatch"]["usage"]["cached_input_tokens"] = json!(13);
        assert!(delegation::handoff_usage("R1", &handoff, &writer).is_err());
        Ok(())
    }
}

use delivery::{Binding, Record};

fn bound(lab: &Lab, record: &Record) -> Result<()> {
    let key = &record.binding;
    let v = lab.path.join("vault");
    let grant = json_file(&v.join("permit.json"))?;
    let (step, attempt) = lab.step_ids();
    ensure!(
        key.run == lab.job
            && key.epoch == lab.state.epoch
            && key.project_run.as_deref() == lab.step.as_ref().and_then(step::Step::project_run)
            && key.permit_ref == hash(v.join("permit.json"))?
            && grant["job_id"] == lab.job
            && grant["mode"] == "B"
            && grant["epoch"] == key.epoch
            && grant["step_id"] == step
            && grant["attempt_id"] == attempt
            && grant["operation_id"] == key.operation
            && grant["call_id"] == key.call
            && grant["contract_ref"] == key.contract_ref
            && lab.contract["contract_ref"] == key.contract_ref
            && hash(v.join("contract.json"))? == key.contract_ref
            && fs::read_to_string(v.join("used"))? == key.permit_ref
            && hash(v.join("review-units.py"))? == key.candidate_ref
            && hash(lab.path.join("repo/units.py"))? == key.candidate_ref
            && hash(lab.path.join("repo/check.py"))? == grant["public_ref"]
            && !lab.state.frozen
            && !lab.state.cancelled
            && !v.join("cancel").try_exists()?
            && !v.join("execution-timeout").try_exists()?,
        "委派已失效或归属漂移"
    );
    host::delegation_closed(&lab.path)?;
    let start = json_file(&v.join("delegate-started.json"))?;
    ensure!(start["permit_ref"] == key.permit_ref);
    gone(start["pgid"].as_u64().context("旧主控进程不明")?)?;
    lab.check_tools()
}

fn approval(key: &Binding, v: &Path) -> Result<Value> {
    Ok(
        json!({"candidate_ref":key.candidate_ref,"permit_ref":key.permit_ref,
        "invocation_id":key.invocation,"diff_ref":hash(v.join("review.patch"))?}),
    )
}

pub(super) fn sealed_record(lab: &Lab) -> Result<Record> {
    let record = delivery::inspect(&lab.db)?.context("旧版无投递凭据，停止恢复")?;
    bound(lab, &record)?;
    verify_files(lab)?;
    let key = &record.binding;
    let v = lab.path.join("vault");
    ensure!(
        lab.state.candidate.as_ref() == Some(&key.candidate_ref)
            && hash(lab.path.join("diff.patch"))? == hash(v.join("review.patch"))?
            && json_file(&v.join("review-allow.json"))? == approval(key, &v)?,
        "复核材料与封存候选不符"
    );
    Ok(record)
}

pub(super) fn verified_review(lab: &mut Lab, candidate: &str) -> Result<()> {
    let mut cmd = Command::new(Kind::Review);
    cmd.candidate = Some(candidate.into());
    lab.apply(
        cmd,
        vec![DelegationVerified, DeliveryVerified, ReviewVerified],
        Effect::Verify,
    )
}

fn gate(lab: &Lab) -> Result<File> {
    let runs = lab.path.parent().context("运行目录")?;
    let gate = File::open(runs)?;
    gate.lock()?;
    ensure!(
        !lab.path.join("vault/cancel").try_exists()?
            && !runs.join(format!(".cancel-{}", lab.job)).try_exists()?
    );
    Ok(gate)
}

pub(super) fn review_once(lab: &mut Lab, record: &Record, repair: bool) -> Result<Value> {
    let key = &record.binding;
    let (op, call) = lab.ids();
    let v = lab.path.join("vault");
    ensure!(
        !v.join("rereview-intent.json").try_exists()?
            && !v.join("rereview-closed.json").try_exists()?
    );
    let guard = gate(lab)?;
    ensure!(
        lab.db.query_row(
            "SELECT sum(coalesce(actual,reserved))<=420000 AND count(actual)=count(*) FROM calls",
            [],
            |r| r.get::<_, bool>(0)
        )?,
        "补审额度不足"
    );
    if repair {
        delivery::authorize_repair(&lab.db, key, delivery::Repair::Rereview, &op)?;
    } else {
        delivery::intent(&lab.db, key, record.owner)?;
    }
    drop(guard);
    let result = lab.call(
        "codex_actor",
        "rereview",
        json!({"operation_id":op,"call_id":call,
        "candidate_ref":key.candidate_ref,"contract_ref":key.contract_ref}),
    )?;
    host::host_review(&result, &result["evidence"])?;
    let material = &result["material"];
    ensure!(
        material["operation_id"] == op
            && material["call_id"] == call
            && material["invocation_id"] == key.invocation
            && material["candidate_ref"] == key.candidate_ref
            && material["permit_ref"] == key.permit_ref
            && material["contract_ref"] == key.contract_ref
            && material["baseline_ref"] == lab.contract["baseline_ref"]
            && material["public_ref"] == lab.contract["public_ref"]
            && material["diff_ref"] == hash(v.join("review.patch"))?
            && result["public_ok"] == true
            && result["diff_ok"] == true,
        "复核答复归属不符"
    );
    let passed = result["accepted"].as_bool().context("无复核结论")?;
    verify_files(lab)?;
    let _guard = gate(lab)?;
    if repair {
        delivery::finish_rereview(&lab.db, key, &op, passed)?;
    } else {
        delivery::acknowledge(&lab.db, key, record.owner, passed)?;
    }
    publish(lab)?;
    ensure!(passed, "复核未通过");
    Ok(result)
}

fn publish(lab: &Lab) -> Result<()> {
    if let Some(a) = lab.step.as_ref().and_then(|s| s.activity.as_ref()) {
        a.delivery(delivery::snapshot(&lab.db)?.context("无投递状态")?);
    }
    Ok(())
}

// Settle only the two finished turns. Exit 75 identifies the interrupted
// composite invocation, not an invented successful reviewer transcript.
fn settle(lab: &mut Lab, key: &Binding, request: &Value, writer: &Value) -> Result<()> {
    let v = lab.path.join("vault");
    let start = json_file(&v.join("delegate-started.json"))?;
    let actual = delegation::handoff_usage(&lab.job, request, writer)?;
    let sender = &request["dispatch"];
    ensure!(
        lab.threads.insert(
            sender["thread"]
                .as_str()
                .context("派发会话缺失")?
                .to_owned()
        )
    );
    let tx = lab.db.transaction()?;
    let began: i64 = tx.query_row(
        "SELECT start FROM calls WHERE operation=?1 AND call=?2 AND role='delegate'
            AND reserved=200000 AND actual IS NULL AND exit IS NULL AND end IS NULL",
        params![key.operation, key.call],
        |row| row.get(0),
    )?;
    let now = now();
    ensure!(
        u64::try_from(began)? <= request["claimed_ns"].as_u64().context("缺少领取时序")? / 1000
            && writer["ended_ns"].as_u64().context("缺少作者终态")? / 1000 <= now
    );
    let row = json!({"operation_id":key.operation,"call_id":key.call,"adapter":"delegate","action":"delegate",
        "reserved":200000,"actual":actual,"started_us":began,"ended_us":now,"pgid":start["pgid"],
        "group_closed":true,"exit":75,"result":{"interrupted":true,"writer":writer,
        "dispatch":sender,"thread":sender["thread"],"usage":sender["usage"],
        "claimed_ns":request["claimed_ns"],"bridge":request["bridge"]}});
    ensure!(
        tx.execute(
            "UPDATE calls SET actual=?1,end=?2,exit=75 WHERE call=?3 AND actual IS NULL",
            params![i64::try_from(actual)?, i64::try_from(now)?, key.call]
        )? == 1
    );
    tx.execute(
        "INSERT INTO observations(data) VALUES(?1)",
        [row.to_string()],
    )?;
    tx.commit()?;
    lab.calls += 1;
    Ok(())
}

fn reclaim(lab: &mut Lab) -> Result<(Value, Value)> {
    let _guard = gate(lab)?;
    let v = lab.path.join("vault");
    let record = delivery::inspect(&lab.db)?.context("没有可恢复的投递")?;
    let key = &record.binding;
    ensure!(
        lab.state.phase == Phase::Running
            && lab.state.mode == Some(Mode::B)
            && !lab.state.grant_used
            && key.project_run.is_none()
            && lab.ids() == (key.operation.clone(), key.call.clone()),
        "不可恢复的尝试"
    );
    bound(lab, &record)?;
    let epoch = record.owner.checked_add(1).context("代次耗尽")?;
    if record.intent {
        delivery::recover(&lab.db, key, epoch)?;
        publish(lab)?;
        anyhow::bail!("已提交复核意图，禁止重放");
    }
    let permit = json_file(&v.join("permit.json"))?;
    let request = json_file(&v.join("handoff.json"))?;
    let writer = json_file(&v.join("written.json"))?;
    for name in [
        "review-allow.json",
        "review-intent.json",
        "review-closed.json",
        "rereview-intent.json",
        "rereview-closed.json",
        "revoked",
        "handoff-denied",
    ] {
        ensure!(!v.join(name).try_exists()?, "已有复核或撤销证据");
    }
    for role in ["sender", "editor", "worker"] {
        ensure!(
            v.join(format!("{role}-closed.json")).is_file(),
            "退出记录不全"
        );
    }
    for name in [
        "job_id",
        "step_id",
        "attempt_id",
        "operation_id",
        "call_id",
        "epoch",
        "contract_ref",
        "baseline_ref",
        "public_ref",
    ] {
        ensure!(writer[name] == permit[name], "作者归属冲突");
    }
    ensure!(
        writer["permit_ref"] == key.permit_ref
            && writer["writer_closed"] == true
            && writer["writer_verified"] == true
            && writer["exit"] == 0
            && writer["candidate_ref"] == key.candidate_ref
            && permit["expires"]
                .as_u64()
                .is_some_and(|t| t > now() / 1_000_000 + 25)
            && request["invocation_id"] == key.invocation
            && request["permit_ref"] == key.permit_ref
            && request["candidate_ref"] == key.candidate_ref
            && request["diff_ref"] == hash(v.join("review.patch"))?,
        "待办过期或交接材料漂移"
    );
    gone(writer["pgid"].as_u64().context("作者进程组不明")?)?;
    delegation::handoff_usage(&lab.job, &request, &writer)?;
    ensure!(delivery::recover(&lab.db, key, epoch)?, "待办不可重领");
    publish(lab)?;
    settle(lab, key, &request, &writer)?;
    create(&v.join("review-allow.json"), &approval(key, &v)?)?;
    Ok((request, writer))
}

fn continue_attempt(lab: &mut Lab) -> Result<Value> {
    let (request, writer) = reclaim(lab)?;
    let trace = lab.step.as_ref().and_then(|s| s.activity.clone());
    if let Some(a) = &trace {
        a.recovered_writer(&request["dispatch"], &writer);
    }
    let permit = json_file(&lab.path.join("vault/permit.json"))?;
    let candidate = lab.seal(&permit, &writer)?;
    let record = sealed_record(lab)?;
    let mut review = review_once(lab, &record, false)?;
    review["bridge"] = request["bridge"].clone();
    review["writer"] = writer;
    let facts = delegation::inspect(&review, &candidate)?;
    ensure!(facts.last() == Some(&ReviewAfterDelivery));
    let mut inspect = Command::new(Kind::Inspect);
    inspect.mode = Some(Mode::B);
    lab.apply(inspect, facts, Effect::PreserveEvidence)?;
    verified_review(lab, &candidate)?;
    if let Some(a) = trace {
        a.begin("seal");
    }
    lab.accept_step()
}

pub(crate) fn resume(
    spec: Value,
    send: mpsc::Sender<Value>,
    activity: Option<activity::Recorder>,
) -> Result<Value> {
    let root = std::env::current_dir()?.canonicalize()?;
    let runs = root.join("var/phase3-24c");
    resume_at(root, &runs, spec, send, activity)
}

fn resume_at(
    root: PathBuf,
    runs: &Path,
    spec: Value,
    send: mpsc::Sender<Value>,
    activity: Option<activity::Recorder>,
) -> Result<Value> {
    let run = spec["run"].as_str().context("运行编号")?;
    ensure!(spec["mode"] == "B" && superloop_contracts::desk::identifier(run));
    let path = runs.join(run);
    let v = path.join("vault");
    ensure!(v.canonicalize()? == v && !path.join("evidence.json").try_exists()?);
    let lease = File::options()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(v.join("owner.lock"))?;
    lease.try_lock().context("旧监督器仍在运行")?;
    ensure!(
        lease.metadata()?.nlink() == 1
            && fs::read_to_string(v.join("owner.lock"))? == hash(v.join("permit.json"))?
    );
    let mut step = step::Step::from_value(spec, send)?;
    step.activity = activity;
    let mut lab = load_lab(root, path, step, true)?;
    let mut scopes = Vec::new();
    {
        let mut stmt=lab.db.prepare("SELECT data FROM observations WHERE json_extract(data,'$.action')='scope' ORDER BY rowid")?;
        for row in stmt.query_map([], |row| row.get::<_, String>(0))? {
            scopes.push(serde_json::from_str::<Value>(&row?)?);
        }
    }
    ensure!(
        scopes.len() == 2
            && scopes[0]["result"]["thread"] != scopes[1]["result"]["thread"]
            && scopes.iter().all(|s| s["actual"]
                .as_u64()
                .is_some_and(|n| (1..=80000).contains(&n))
                && s["result"]["files"] == json!(["units.py"])),
        "缺少独立定界证明"
    );
    if let Some(a) = lab.step.as_ref().and_then(|s| s.activity.as_ref()) {
        for scope in scopes {
            a.begin("scope");
            a.settled(
                "scope",
                &scope["result"],
                scope["actual"].as_u64().unwrap(),
                0,
                0,
            );
        }
        a.begin("delegate");
    }
    let result = continue_attempt(&mut lab);
    if result.is_err() {
        lab.quarantine()?;
    }
    lab.archive()?;
    result
}

use std::os::unix::fs::OpenOptionsExt;

#[cfg(all(test, target_os = "macos"))]
mod offline;
