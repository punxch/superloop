use super::*;
mod pending;
use Fact::*;
pub(crate) use pending::{Recovery, resume};
use rustix::process::{Pid, test_kill_process_group};
use std::{
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Command as Process, Stdio},
    sync::mpsc,
    time::Duration,
};

fn setup(spec: &Value, send: mpsc::Sender<Value>) -> Result<(PathBuf, PathBuf, step::Step)> {
    let job = spec["run"].as_str().context("无操作号")?;
    ensure!(superloop_contracts::desk::identifier(job) && job.starts_with('R'));
    let root = std::env::current_dir()?;
    let path = root.join("var/phase3-24c").join(job);
    Ok((root, path, step::Step::from_value(spec.clone(), send)?))
}

fn fresh(spec: &Value, send: mpsc::Sender<Value>, mode: Mode) -> Result<Lab> {
    ensure!(spec["mode"] == json!(mode));
    let (root, path, step) = setup(spec, send)?;
    fs::create_dir(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    let mut lab = Lab::setup(root, path, Some(step))?;
    lab.preflight()?;
    lab.start(mode)?;
    Ok(lab)
}

fn gone(id: u64) -> Result<()> {
    let pgid = Pid::from_raw(id.try_into()?).context("进程组无效")?;
    ensure!(
        id > 1 && test_kill_process_group(pgid) == Err(rustix::io::Errno::SRCH),
        "未确认旧进程组退出"
    );
    Ok(())
}

fn verify_files(lab: &Lab) -> Result<()> {
    lab.check_tools()?;
    let p = &lab.path;
    let v = p.join("vault");
    ensure!(!v.join("cancel").try_exists()? && !lab.state.cancelled && !lab.state.frozen);
    ensure!(hash(v.join("contract.json"))? == lab.contract["contract_ref"]);
    let permit = hash(v.join("permit.json"))?;
    let grant = json_file(&v.join("permit.json"))?;
    ensure!(
        grant["job_id"] == lab.job
            && grant["contract_ref"] == lab.contract["contract_ref"]
            && grant["epoch"] == lab.state.epoch
            && grant["mode"] == json!(lab.state.mode)
    );
    ensure!(fs::read_to_string(v.join("revoked"))? == permit);
    if lab.state.grant_used {
        ensure!(fs::read_to_string(v.join("used"))? == permit);
        let writer = json_file(&v.join("written.json"))?;
        ensure!(writer["permit_ref"] == permit && writer["writer_closed"] == true);
        gone(writer["pgid"].as_u64().context("缺少写入组")?)?;
        for name in ["sealed", "repo"] {
            use delivery::Rejection::{CandidateChanged, WrongContract};
            ensure!(
                Some(&hash(p.join(name).join("units.py")).context(CandidateChanged)?)
                    == lab.state.candidate.as_ref(),
                CandidateChanged
            );
            ensure!(
                hash(p.join(name).join("check.py")).context(WrongContract)?
                    == lab.contract["public_ref"],
                WrongContract
            );
        }
        ensure!(
            writer["candidate_ref"] == json!(lab.state.candidate) && writer["job_id"] == lab.job
        );
    } else {
        ensure!(
            !v.join("used").try_exists()?
                && !v.join("written.json").try_exists()?
                && !p.join("sealed").try_exists()?
        );
        for (k, original) in [("units.py", "baseline_ref"), ("check.py", "public_ref")] {
            ensure!(hash(p.join("repo").join(k))? == lab.contract[original]);
        }
    }
    let target = File::open(p.join("repo/units.py"))?;
    target.try_lock()?;
    Ok(())
}

fn reopen(spec: &Value, send: mpsc::Sender<Value>) -> Result<Lab> {
    let (root, path, step) = setup(spec, send)?;
    let lab = load_lab(root, path, step, false)?;
    verify_files(&lab)?;
    Ok(lab)
}

fn load_lab(root: PathBuf, path: PathBuf, step: step::Step, pending: bool) -> Result<Lab> {
    let v = path.join("vault");
    ensure!(v.canonicalize()? == v);
    let db = Connection::open_with_flags(
        v.join("supervisor.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
    let (revision, record): (i64, String) = db.query_row(
        "SELECT revision,data FROM events ORDER BY revision DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let state: State = serde_json::from_value(
        serde_json::from_str::<Value>(&record)?["decision"]["state"].clone(),
    )?;
    let mut contract = json_file(&v.join("contract.json"))?;
    contract["contract_ref"] = json!(hash(v.join("contract.json"))?);
    ensure!(contract["contract_ref"] == json!(state.contract));
    contract
        .as_object_mut()
        .context("合同无效")?
        .remove("private");
    let mut tools = BTreeMap::new();
    let mut threads = BTreeSet::new();
    let mut calls = 0u64;
    let job = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("无运行编号")?
        .to_owned();
    step.check_binding(&path, &db)?;
    {
        let mut stmt = db.prepare("SELECT data FROM observations ORDER BY rowid")?;
        for raw in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let event: Value = serde_json::from_str(&raw?)?;
            if let Some(tool) = event["tool"].as_str() {
                let name = root.join(tool);
                let sha = event["sha256"].as_str().context("未登记")?;
                ensure!(tools.insert(name, sha.into()).is_none());
            }
            if event.get("call_id").is_some() {
                calls += 1;
                ensure!(
                    event["call_id"] == format!("{job}-call-{calls}")
                        && event["operation_id"] == format!("{job}-op-{calls}")
                        && event["exit"] == 0
                        && event["group_closed"] == true
                );
                let (role,actual):(String,i64)=db.query_row(
                    "SELECT role,actual FROM calls WHERE operation=?1 AND call=?2 AND exit=0 AND end>=start AND actual BETWEEN 0 AND reserved",
                    params![format!("{job}-op-{calls}"),format!("{job}-call-{calls}")],
                    |r|Ok((r.get(0)?,r.get(1)?)))?;
                ensure!(
                    event["action"] == role && event["actual"] == actual,
                    "调用账与终态记录不符"
                );
                gone(event["pgid"].as_u64().context("缺少退出信息")?)?;
                if let Some(t) = event["result"]["thread"].as_str() {
                    ensure!(threads.insert(t.to_owned()));
                }
                if event["action"] == "delegate"
                    && tools.contains_key(root.join(B_ENQUEUE).as_path())
                {
                    ensure!(threads.insert(host::review_thread(&event["result"])?.to_owned()));
                }
                if event["action"] == "seal" {
                    ensure!(event["result"]["diff_ref"] == hash(path.join("diff.patch"))?);
                }
            }
        }
    }
    ensure!(!tools.is_empty() && db.query_row("SELECT count(*)=?1+?2 AND count(actual)=?1 AND count(end)=?1
        AND count(exit)=?1 AND min(exit)=0 AND max(exit)=0 AND min(actual)>=0 AND sum(coalesce(actual,reserved))<=500000
        AND NOT EXISTS(SELECT 1 FROM proof) AND NOT EXISTS(SELECT 1 FROM trial_receipt) FROM calls",
        params![i64::try_from(calls)?,pending],|r|r.get::<_,bool>(0))?, "调用、预留或凭证冲突");
    let lab = Lab {
        root,
        path,
        db,
        state,
        job,
        calls,
        revision: revision.try_into()?,
        threads,
        tools,
        contract,
        step: Some(step),
    };
    Ok(lab)
}

fn recover(lab: &mut Lab, facts: Vec<Fact>, effect: Effect) -> Result<Value> {
    lab.state.phase = Phase::Recovering;
    lab.apply(Command::new(Kind::Recover), facts, effect)?;
    let data: String = lab.db.query_row(
        "SELECT data FROM events WHERE revision=?1",
        [i64::try_from(lab.revision)?],
        |r| r.get(0),
    )?;
    Ok(serde_json::from_str::<Value>(&data)?["decision"].clone())
}

pub(crate) fn seal(spec: &Value, tx: mpsc::Sender<Value>) -> Result<Value> {
    let mut lab = fresh(spec, tx, Mode::B)?;
    let (_, candidate) = match lab.delegated_candidate() {
        Ok(value) => value,
        Err(e) => {
            lab.quarantine()?;
            lab.archive()?;
            return Err(e);
        }
    };
    verify_files(&lab)?;
    Ok(
        json!({"candidate":candidate,"contract":lab.state.contract,"calls":lab.calls,"revision":lab.revision}),
    )
}

pub(crate) fn review(spec: &Value, tx: mpsc::Sender<Value>) -> Result<Value> {
    let mut lab = reopen(spec, tx)?;
    let decision = confirm_review(&mut lab, true)?;
    stage_report(&mut lab, decision)
}

fn confirm_review(lab: &mut Lab, allow_rereview: bool) -> Result<Value> {
    ensure!(lab.state.phase == Phase::Reviewing && lab.state.delegated && lab.state.grant_used);
    let candidate = lab.state.candidate.clone().context("无候选")?;
    let leader: String = lab.db.query_row(
        "SELECT data FROM observations WHERE json_extract(data,'$.action')='delegate'",
        [],
        |r| r.get(0),
    )?;
    let row = serde_json::from_str::<Value>(&leader)?;
    let result = &row["result"];
    let record = pending::sealed_record(lab)?;
    ensure!(
        row["call_id"] == record.binding.call
            && row["operation_id"] == record.binding.operation
            && result["ack"] == true
            && result["review"]["accepted"] == true
            && result["bridge"]["invocation_id"] == record.binding.invocation,
        "原委派与投递不符"
    );
    let inspection = delegation::inspect(result, &candidate)?;
    ensure!(
        inspection.last() == Some(&ReviewAfterDelivery)
            && result["writer"] == json_file(&lab.path.join("vault/written.json"))?
    );
    let repair = record.snapshot.state == delivery::State::Delivered;
    let decision = if repair {
        ensure!(record.rereview.is_none(), "补审已有操作，禁止重放");
        ensure!(allow_rereview, "未授权本次补审");
        recover(
            lab,
            vec![
                CandidateSealed,
                WriterExitVerified,
                NoRoleConfirmation,
                DelegationVerified,
                DeliveryVerified,
            ],
            Effect::Review,
        )?
    } else {
        ensure!(record.snapshot.review == Some(true), "未核实原复核答复");
        Value::Null
    };
    let mut inspect = Command::new(Kind::Inspect);
    inspect.mode = Some(Mode::B);
    lab.apply(inspect, inspection, Effect::PreserveEvidence)?;
    if repair {
        pending::review_once(lab, &record, true)?;
    }
    pending::verified_review(lab, &candidate)?;
    Ok(decision)
}

fn stage_report(lab: &mut Lab, decision: Value) -> Result<Value> {
    let path = lab.path.clone();
    let (facts, _) = lab.check_report(&path, false)?.context("验收中断")?;
    complete_report(&lab.state, facts)?;
    let row: String = lab.db.query_row(
        "SELECT data FROM observations ORDER BY rowid DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let report = serde_json::from_str::<Value>(&row)?["result"].clone();
    let file = path.join("report.pending");
    create(&file, &report)?;
    Ok(
        json!({"decision":decision,"report":hash(file)?,"op":report["operation_id"],"generation":lab.state.verification}),
    )
}

pub(crate) fn verify(
    spec: &Value,
    tx: mpsc::Sender<Value>,
    expected: &Value,
) -> Result<(Value, Value)> {
    verify_pending(reopen(spec, tx)?, expected)
}

fn verify_pending(mut lab: Lab, expected: &Value) -> Result<(Value, Value)> {
    let result = reverify(&mut lab, Some(expected))?;
    lab.archive()?;
    Ok(result)
}

fn reverify(lab: &mut Lab, expected: Option<&Value>) -> Result<(Value, Value)> {
    ensure!(lab.state.phase == Phase::Verifying && lab.state.grant_used);
    let path = lab.path.join("report.pending");
    let row: String = lab.db.query_row(
        "SELECT data FROM observations ORDER BY rowid DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let observed: Value = serde_json::from_str(&row)?;
    ensure!(
        observed["action"] == "verify" && observed["exit"] == 0 && observed["group_closed"] == true,
        "未核实上次验收退出"
    );
    if let Some(reference) = expected {
        ensure!(&hash(&path)? == reference);
    } else if !path.try_exists()? {
        // A live supervisor persists the report in its observation transaction.
        // Isolate that exact copy before issuing a fresh verification.
        create(&path, &observed["result"])?;
    }
    let original = json_file(&path)?;
    ensure!(
        observed["result"] == original
            && observed["operation_id"] == original["operation_id"]
            && observed["call_id"] == original["call_id"]
            && !lab.path.join("vault/report.isolated").try_exists()?,
        "旧报告与原验收操作冲突"
    );
    let report: Report = serde_json::from_value(original)?;
    ensure!(
        report.binding.epoch == lab.state.epoch
            && report.environment_ref == lab.contract["environment_ref"]
            && report.binding.job_id == lab.job
            && Some(&report.binding.candidate_ref) == lab.state.candidate.as_ref()
            && Some(&report.binding.contract_ref) == lab.state.contract.as_ref()
    );
    let registration: String = lab.db.query_row(
        "SELECT data FROM observations WHERE json_extract(data,'$.registration.operation_id')=?1 ORDER BY rowid DESC LIMIT 1",
        [&report.binding.operation_id],|r|r.get(0))?;
    let (step, attempt) = lab.step_ids();
    ensure!(
        report.binding.step_id == step
            && report.binding.attempt_id == attempt
            && serde_json::from_str::<Value>(&registration)?
                == json!({"registration":report.binding,
            "verification":lab.state.verification,"environment_ref":report.environment_ref,"phase":Phase::Verifying}),
        "验收登记不符"
    );
    complete_report(
        &lab.state,
        report.facts(
            &report.binding,
            &report.environment_ref,
            lab.state.verification,
        )?,
    )?;
    let record = pending::sealed_record(lab)?;
    ensure!(record.reverify.is_none(), "已存在补验操作");

    delivery::authorize_repair(
        &lab.db,
        &record.binding,
        delivery::Repair::Reverify,
        &lab.ids().0,
    )?;
    let decision = recover(
        lab,
        vec![
            CandidateSealed,
            ReviewOk,
            ReportFileOnly,
            NoProofCommit,
            InputsMatch,
        ],
        Effect::Reverify,
    )?;
    fs::rename(path, lab.path.join("vault/report.isolated"))?;
    let result = lab.accept_step()?;
    ensure!(result["status"] == "pass");
    Ok((decision, result))
}

fn interrupt_cli(dir: &Path) -> Result<Value> {
    use rustix::process::{Signal, kill_process_group};
    let home = tempfile::Builder::new().prefix("cli-").tempdir_in(dir)?;
    let mut child = Process::new("/opt/homebrew/bin/codex")
        .args([
            "exec",
            "--ephemeral",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "-",
        ])
        .current_dir(home.path())
        .env_clear()
        .env("HOME", home.path())
        .env("CODEX_HOME", home.path())
        .env("PATH", "/opt/homebrew/bin:/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let id = child.id();
    std::thread::sleep(Duration::from_millis(700));
    ensure!(child.try_wait()?.is_none(), "空输入 CLI 提早退出");
    kill_process_group(
        Pid::from_raw(id.try_into()?).context("无效进程组")?,
        Signal::KILL,
    )?;
    let status = child.wait()?;
    ensure!(status.signal() == Some(9));
    gone(id.into())?;
    Ok(
        json!({"tool":"codex","pgid":id,"signal":status.signal(),"sent_bytes":0,"group_closed":true}),
    )
}

pub(crate) fn interrupt(spec: &Value, tx: mpsc::Sender<Value>) -> Result<Value> {
    let lab = fresh(spec, tx, Mode::A)?;
    let cli = interrupt_cli(&lab.path)?;
    let permit = lab.permit(Mode::A)?;
    let dir = &lab.path;
    let mut child = Process::new(PY)
        .arg("-IBS")
        .arg(lab.root.join("extensions/phase3-24c/grant.py"))
        .arg(dir)
        .arg("write")
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
        .env("HOME", "/var/empty")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .process_group(0)
        .spawn()?;
    let pid = child.id();
    std::thread::sleep(Duration::from_millis(400));
    ensure!(child.try_wait()?.is_none(), "写入进程提早退出");
    child.kill()?;
    let status = child.wait()?;
    gone(pid.into())?;
    ensure!(status.signal() == Some(9));
    let v = dir.join("vault");
    let revoked = File::create_new(v.join("revoked"))?;
    std::io::Write::write_all(&mut &revoked, hash(v.join("permit.json"))?.as_bytes())?;
    revoked.sync_all()?;
    verify_files(&lab)?;
    let exit = json!({"cli":cli,"pgid":pid,"signal":status.signal(),"writer_closed":true,"sent_bytes":0,"operation":permit["operation_id"],"call":permit["call_id"],"contract":lab.state.contract});
    lab.observe(json!({"interrupted_before_input":exit}))?;
    Ok(exit)
}

pub(crate) fn clean(spec: &Value, tx: mpsc::Sender<Value>, exit: &Value) -> Result<Value> {
    let mut lab = reopen(spec, tx)?;
    ensure!(
        lab.state.phase == Phase::Running
            && !lab.state.grant_used
            && exit["signal"] == 9
            && exit["sent_bytes"] == 0
    );
    gone(exit["pgid"].as_u64().context("写入者不明")?)?;
    let d = recover(
        &mut lab,
        vec![
            WriterExited,
            GrantUnused,
            NoEffectConfirmed,
            BudgetAvailable,
        ],
        Effect::RetryAuthor,
    )?;
    lab.archive()?;
    Ok(d)
}
