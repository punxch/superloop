use super::*;
use rustix::fs::{Mode as FileMode, OFlags, open};
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize)]
pub(super) struct Failure {
    stage: Stage,
    leader_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    meter_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    writer_tokens: Option<u64>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    NoDiff,
    BridgeTimeoutBeforeWorker,
    WrittenTimeout,
    WorkerTimeout,
    WorkerInterrupted,
    WorkerNoChange,
    #[default]
    Unknown,
}

impl Failure {
    pub(super) fn reason(&self) -> delivery::Reason {
        use delivery::Reason;
        match self.stage {
            Stage::NoDiff | Stage::WorkerNoChange => Reason::NoChange,
            Stage::BridgeTimeoutBeforeWorker | Stage::WorkerInterrupted | Stage::WorkerTimeout => {
                Reason::AuthorFailed
            }
            Stage::WrittenTimeout | Stage::Unknown => Reason::Uncertain,
        }
    }

    pub(super) fn actual(&self) -> Option<u64> {
        match self.stage {
            Stage::NoDiff | Stage::BridgeTimeoutBeforeWorker => self.leader_tokens,
            Stage::WrittenTimeout
            | Stage::WorkerTimeout
            | Stage::WorkerInterrupted
            | Stage::WorkerNoChange => self.leader_tokens?.checked_add(self.writer_tokens?),
            Stage::Unknown => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Turn {
    thread: String,
    model: String,
    usage: Usage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Usage {
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaderError {
    error: String,
}

pub(super) fn bytes(path: &Path) -> Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(open(path, flags, FileMode::empty())?);
    let info = file.metadata()?;
    ensure!(info.is_file() && info.nlink() == 1);
    read(file)
}

pub(super) fn record(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&bytes(path)?)?)
}

fn absent(vault: &Path, names: &[&str]) -> bool {
    names.iter().all(|name| {
        matches!(fs::symlink_metadata(vault.join(name)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    })
}

pub(in crate::trial) fn delegation_closed(path: &Path) -> Result<()> {
    let vault = path.join("vault");
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let permit = File::from(open(vault.join("permit.json"), flags, FileMode::empty())?);
    permit.try_lock().context("写入许可仍被占用")?;
    let target = File::from(open(path.join("repo/units.py"), flags, FileMode::empty())?);
    target.try_lock().context("写锁未释放")?;
    let info = target.metadata()?;
    let raw = read(permit.try_clone()?)?;
    let issued: Value = serde_json::from_slice(&raw)?;
    ensure!(
        info.is_file()
            && info.nlink() == 1
            && issued["dev"] == info.dev()
            && issued["ino"] == info.ino()
    );
    let reference = digest(&raw);
    for role in ["sender", "editor", "worker", "review", "rereview"] {
        let intent = format!("{role}-intent.json");
        let closed = format!("{role}-closed.json");
        if absent(&vault, &[&intent, &closed]) {
            continue;
        }
        let start = record(&vault.join(intent))?;
        let end = record(&vault.join(closed))?;
        for record in [&start, &end] {
            ensure!(
                record["role"] == role && record["permit_ref"] == reference,
                "进程归属错误"
            );
        }
        let pgid = end["pgid"]
            .as_i64()
            .and_then(|id| i32::try_from(id).ok())
            .filter(|id| *id > 1)
            .and_then(Pid::from_raw)
            .context("缺少进程组")?;
        ensure!(
            test_kill_process_group(pgid) == Err(rustix::io::Errno::SRCH),
            "角色进程组未退出"
        );
    }
    Ok(())
}

const WORKER: &[&str] = &[
    "used",
    "buddy-started.json",
    "buddy-meter.json",
    "buddy-ended.json",
];

fn no_worker_evidence(vault: &Path) -> bool {
    absent(vault, WORKER)
}

pub(super) fn validate_fresh_permit(lab: &Lab) -> Result<String> {
    let vault = lab.path.join("vault");
    if lab.step.is_some() {
        for role in ["sender", "editor", "worker", "review", "rereview"] {
            ensure!(
                absent(
                    &vault,
                    &[
                        &format!("{role}-intent.json"),
                        &format!("{role}-closed.json")
                    ]
                ),
                "孤立角色记录"
            );
        }
        ensure!(absent(
            &vault,
            &[
                "owner.lock",
                "dispatch-start.json",
                "delegate-started.json",
                "review.patch",
                "review-units.py",
                "handoff.json",
                "handoff-ready",
                "review-allow.json",
                "handoff-denied",
                "execution-timeout"
            ]
        ));
    }
    ensure!(
        fs::symlink_metadata(&vault)?.is_dir()
            && no_worker_evidence(&vault)
            && absent(&vault, &["bridge.jsonl"])
            && absent(
                &vault,
                &[
                    "usage.json",
                    "activity.jsonl",
                    "leader-error.json",
                    "leader.json",
                    "written.json",
                    "revoked"
                ]
            )
    );
    let raw = bytes(&vault.join("permit.json"))?;
    let p: Value = serde_json::from_slice(&raw)?;
    let (op, call) = lab.ids();
    let (step, attempt) = lab.step_ids();
    ensure!(
        p["mode"] == "B"
            && lab.state.mode == Some(Mode::B)
            && p["job_id"] == lab.job
            && p["step_id"] == step
            && p["attempt_id"] == attempt
            && p["operation_id"] == op
            && p["call_id"] == call
            && p["epoch"] == lab.state.epoch
            && p["files"] == json!(["units.py"])
            && p["contract_ref"] == lab.contract["contract_ref"]
            && p["baseline_ref"] == lab.contract["baseline_ref"]
            && p["public_ref"] == lab.contract["public_ref"]
    );
    Ok(digest(&raw))
}

pub(super) fn inspect(lab: &Lab, permit: Option<String>, rack_failed: bool) -> Result<Failure> {
    let permit = permit.context("缺少本次委派许可")?;
    lab.check_tools()?;
    let vault = lab.path.join("vault");
    ensure!(
        fs::symlink_metadata(&vault)?.is_dir()
            && digest(&bytes(&vault.join("permit.json"))?) == permit
    );
    let mut result = Failure {
        meter_ref: meter_digest(lab, &vault, &permit).ok(),
        ..Default::default()
    };
    if let Ok(usage) = leader_usage(lab, &vault) {
        let tokens = usage.input_tokens + usage.output_tokens;
        result.leader_tokens = Some(tokens);
        // usage.json is the sender's single receipt. Once a second turn
        // might have started, this evidence cannot settle the whole call.
        if rack_failed
            && tokens <= 200_000
            && absent(&vault, &["review-intent.json", "review-closed.json"])
        {
            result.stage = stage(lab, &vault, &permit).unwrap_or_default();
            let no_change = matches!(result.stage, Stage::WorkerNoChange);
            if (no_change && usage.input_tokens > 0)
                || matches!(
                    result.stage,
                    Stage::WorkerInterrupted | Stage::WorkerTimeout | Stage::WrittenTimeout
                )
            {
                result.writer_tokens = result
                    .meter_ref
                    .as_ref()
                    .and_then(|reference| terminal_usage(&vault, reference, no_change).ok())
                    .filter(|writer| tokens + writer <= 200_000);
            }
        }
    }
    Ok(result)
}

fn meter_digest(lab: &Lab, vault: &Path, permit: &str) -> Result<String> {
    let data = bytes(&vault.join("buddy-meter.json"))?;
    let meter: Value = serde_json::from_slice(&data)?;
    let start = record(&vault.join("buddy-started.json"))?;
    let (op, call) = lab.ids();
    ensure!(bytes(&vault.join("used"))? == permit.as_bytes());
    ensure!(
        meter["job_id"] == lab.job
            && meter["operation_id"] == op
            && meter["call_id"] == call
            && meter["permit_ref"] == permit
            && meter["epoch"] == lab.state.epoch
            && meter["started_ns"].as_u64().is_some_and(|n| n > 0)
            && meter["pgid"].as_u64().is_some_and(|n| n > 0)
            && matches!(
                meter["state"].as_str(),
                Some("unknown" | "provisional" | "final")
            )
            && meter["observations"].is_array()
    );
    let issued = record(&vault.join("permit.json"))?;
    for field in [
        "step_id",
        "attempt_id",
        "baseline_ref",
        "public_ref",
        "contract_ref",
    ] {
        ensure!(meter[field] == issued[field] && meter[field] == start[field]);
    }
    for field in [
        "job_id",
        "operation_id",
        "call_id",
        "permit_ref",
        "epoch",
        "started_ns",
        "pgid",
    ] {
        ensure!(meter[field] == start[field]);
    }
    Ok(digest(&data))
}

fn terminal_usage(vault: &Path, reference: &str, no_change: bool) -> Result<u64> {
    let data = bytes(&vault.join("buddy-meter.json"))?;
    ensure!(digest(&data) == reference);
    let meter: Value = serde_json::from_slice(&data)?;
    let end = record(&vault.join("buddy-ended.json"))?;
    ensure!(
        meter["state"] == "final"
            && meter["counts"]["result"] == 1
            && end["model"] == "deepseek-v4.1-flash"
            && end["requested_model"] == end["model"]
    );
    for key in [
        "job_id",
        "step_id",
        "attempt_id",
        "operation_id",
        "call_id",
        "epoch",
        "permit_ref",
        "contract_ref",
        "baseline_ref",
        "public_ref",
        "started_ns",
        "pgid",
        "usage",
    ] {
        ensure!(meter[key] == end[key]);
    }
    if no_change {
        return normal_usage(&meter, &end);
    }
    ensure!(
        meter["terminal_source"] == "interrupted_result"
            && meter["model"] == end["model"]
            && meter["counts"].get("duplicate").is_none_or(|n| n == 0)
            && matches!(
                end["model_source"].as_str(),
                Some("assistant" | "result" | "init")
            )
    );
    let usage = meter["usage"].as_object().context("缺少作者最终计量")?;
    for (key, value) in usage {
        ensure!(
            matches!(
                key.as_str(),
                "input_tokens"
                    | "output_tokens"
                    | "cache_creation_input_tokens"
                    | "cache_read_input_tokens"
                    | "cached_input_tokens"
            ) && value.as_u64().is_some_and(|n| n < 1_000_000_000_000)
        );
    }
    let input = meter["usage"]["input_tokens"]
        .as_u64()
        .context("缺少作者输入计量")?;
    let output = meter["usage"]["output_tokens"]
        .as_u64()
        .context("缺少作者输出计量")?;
    let cache = |name: &str| usage.get(name).and_then(Value::as_u64).unwrap_or(0);
    ensure!(
        input > 0
            && output > 0
            && cache("cached_input_tokens") <= input
            && cache("cache_creation_input_tokens") + cache("cache_read_input_tokens") <= input
    );
    Ok(input + output)
}

fn sha256(value: &Value) -> Result<&str> {
    let hash = value.as_str().context("缺少摘要")?;
    ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    );
    Ok(hash)
}

fn message_usage(usage: &Value) -> Result<[u64; 4]> {
    ensure!(usage.as_object().is_some_and(|v| v.len() == 4));
    let count = |key: &str| {
        usage[key]
            .as_u64()
            .filter(|n| *n <= 200_000)
            .context("作者计量无效")
    };
    let input = count("input_tokens")?;
    let output = count("output_tokens")?;
    let created = count("cache_creation_input_tokens")?;
    let read = count("cache_read_input_tokens")?;
    ensure!(input > 0 && output > 0 && created + read <= input);
    Ok([input, output, created, read])
}

fn normal_usage(meter: &Value, end: &Value) -> Result<u64> {
    ensure!(
        meter.get("terminal_source").is_none()
            && meter.get("model").is_none()
            && end["model_source"] == "assistant"
    );
    let messages = meter["observations"].as_array().context("缺少作者消息")?;
    let counts = &meter["counts"];
    let count = |key: &str| {
        counts[key]
            .as_u64()
            .filter(|n| *n < 1_048_576)
            .context("事件计数无效")
    };
    let assistant = count("assistant")?;
    let system = count("system")?;
    ensure!(
        (1..=128).contains(&messages.len())
            && counts["duplicate"] == 0
            && counts["other"] == 0
            && count("missing_message")? <= system
            && count("missing_id")? <= system
            && count("missing_usage")? <= system
            && messages.len() as u64 + count("invalid_usage")? <= assistant
            && end["turns"] == assistant + count("user")? + 1
    );
    let mut seen = BTreeSet::new();
    let mut previous = end["started_ns"].as_u64().context("缺少作者启动时间")?;
    let ended = end["ended_ns"].as_u64().context("缺少作者退出时间")?;
    let mut totals = [0; 4];
    for message in messages {
        let at = message["observed_ns"].as_u64().context("缺少消息时间")?;
        ensure!(
            message["type"] == "assistant"
                && message["source"] == "message.usage"
                && seen.insert(sha256(&message["message_id_sha256"])?)
                && previous <= at
                && at <= ended
        );
        previous = at;
        for (sum, n) in totals.iter_mut().zip(message_usage(&message["usage"])?) {
            *sum += n;
        }
    }
    ensure!(totals == message_usage(&meter["usage"])?);
    Ok(totals[0] + totals[1])
}

fn leader_usage(lab: &Lab, vault: &Path) -> Result<Usage> {
    let turn: Turn = serde_json::from_slice(&bytes(&vault.join("usage.json"))?)?;
    let u = turn.usage;
    ensure!(
        turn.thread.len() == 36
            && turn
                .thread
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f' | b'-'))
            && !lab.threads.contains(&turn.thread)
            && (1..=90).contains(&turn.model.len())
            && turn
                .model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:/-".contains(&b))
            && u.cached_input_tokens <= u.input_tokens
            && u.input_tokens < 1_000_000_000_000
            && (1..1_000_000_000_000).contains(&u.output_tokens)
    );
    Ok(u)
}

fn original_target(repo: &Path, vault: &Path, bridge: &Value) -> Result<Value> {
    let info = fs::symlink_metadata(repo.join("units.py"))?;
    let issued = record(&vault.join("permit.json"))?;
    ensure!(
        bridge["invocation_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
            && issued["dev"] == info.dev()
            && issued["ino"] == info.ino()
            && issued["baseline_mtime_ns"] == info.mtime() * 1_000_000_000 + info.mtime_nsec()
    );
    Ok(issued)
}

fn check_timing(lab: &Lab, first: &Value, last: &Value, bridge: &Value, end: &Value) -> Result<()> {
    let (operation, call) = lab.ids();
    let (start, finish): (i64, Option<i64>) = lab.db.query_row(
        "SELECT start / 1000, end / 1000 FROM calls
         WHERE operation=?1 AND call=?2 AND role='delegate' AND reserved=200000
         AND ((exit IS NULL AND end IS NULL) OR (exit=1 AND end IS NOT NULL))",
        [operation, call],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let vault = lab.path.join("vault");
    ensure!(
        absent(&vault, &["cancel"])
            || (finish.is_some() && bytes(&vault.join("cancel"))?.is_empty())
    );
    let bridge_ms = |key: &str| -> Result<i64> {
        let iso = bridge[key].as_str().context("缺少桥接时间")?;
        Ok(lab.db.query_row(
            "SELECT CAST(round(unixepoch(?1,'subsec') * 1000) AS INTEGER)
             WHERE strftime('%Y-%m-%dT%H:%M:%fZ', ?1) = ?1",
            [iso],
            |r| r.get(0),
        )?)
    };
    let rack_ms = |event: &Value| -> Result<i64> {
        Ok((event["at"].as_f64().context("缺少主控时间")? * 1000.).round() as i64)
    };
    let ordered = [
        start,
        rack_ms(first)?,
        bridge_ms("started_at")?,
        end["started_ns"].as_i64().context("缺少作者启动时间")? / 1_000_000,
        end["ended_ns"].as_i64().context("缺少作者退出时间")? / 1_000_000,
        bridge_ms("completed_at")?,
        rack_ms(last)?,
        finish.unwrap_or_else(|| (now() / 1000) as i64),
    ];
    ensure!(ordered.is_sorted());
    Ok(())
}

fn stage(lab: &Lab, vault: &Path, permit: &str) -> Result<Stage> {
    let activity = bytes(&vault.join("activity.jsonl"))?;
    let mut events = serde_json::Deserializer::from_slice(&activity).into_iter::<Value>();
    let first = events.next().context("缺少主控启动记录")??;
    let last = events.try_fold(Value::Null, |previous, event| -> Result<_> {
        ensure!(previous.is_null() || previous["stage"] == "EVENTS");
        Ok(event?)
    })?;
    ensure!(
        first["stage"] == "STARTED"
            && first["policy"] == "read-only"
            && last["stage"] == "EXIT"
            && last["status"] == "failed"
            && last["exit"] == 1
            && last["ack"] == false
    );
    ensure!(absent(vault, &["written.json", "leader.json", "revoked"]));
    let repo = lab.path.join("repo");
    ensure!(fs::symlink_metadata(&repo)?.is_dir());
    let changed = digest(&bytes(&repo.join("units.py"))?) != lab.contract["baseline_ref"];
    let error: LeaderError = serde_json::from_slice(&bytes(&vault.join("leader-error.json"))?)?;
    let untouched = error.error == "no_diff" && !changed && no_worker_evidence(vault);
    if untouched && absent(vault, &["bridge.jsonl"]) {
        return Ok(Stage::NoDiff);
    }
    let bridge = record(&vault.join("bridge.jsonl"))?;
    ensure!(
        bridge["operation"] == "execute"
            && bridge["outcome"] == "failed"
            && bridge["cwd"] == json!(repo)
            && bridge["task_label"] == format!("sl324-{}", lab.job.to_lowercase())
    );
    if untouched {
        ensure!(bridge["error_code"] == "TIMEOUT");
        original_target(&repo, vault, &bridge)?;
        return Ok(Stage::BridgeTimeoutBeforeWorker);
    }
    ensure!(bytes(&vault.join("used"))? == permit.as_bytes());
    let start = record(&vault.join("buddy-started.json"))?;
    let end = record(&vault.join("buddy-ended.json"))?;
    let (op, call) = lab.ids();
    for r in [&start, &end] {
        ensure!(
            r["permit_ref"] == permit
                && r["job_id"] == lab.job
                && r["call_id"] == call
                && r["operation_id"] == op
                && r["epoch"] == lab.state.epoch
                && r["writer_verified"] == false
        );
    }
    ensure!(
        start["writer_closed"] == false
            && end["writer_closed"] == true
            && start["pgid"] == end["pgid"]
            && start["pgid"].as_u64().is_some_and(|n| n > 0)
            && start["started_ns"] == end["started_ns"]
            && end["started_ns"].as_u64().context("缺少作者启动时间")?
                < end["ended_ns"].as_u64().context("缺少作者退出时间")?
            && (end["exit"] == -9 || end["exit"] == 0)
    );
    match end["error"].as_str() {
        Some("candidate_mismatch") => {
            ensure!(
                !changed
                    && error.error == "no_diff"
                    && end["exit"] == 0
                    && last["problem"] == "INCOMPLETE"
                    && bridge["error_code"] == "PROCESS_FAILED"
                    && bridge.get("changed_files").is_none()
            );
            let issued = original_target(&repo, vault, &bridge)?;
            let public = repo.join("check.py");
            let info = fs::symlink_metadata(&public)?;
            ensure!(
                issued["contract_ref"] == digest(&bytes(&vault.join("contract.json"))?)
                    && issued["public_ref"] == digest(&bytes(&public)?)
                    && issued["public_dev"] == info.dev()
                    && issued["public_ino"] == info.ino()
                    && issued["public_mtime_ns"]
                        == info.mtime() * 1_000_000_000 + info.mtime_nsec()
                    && issued["public_ctime_ns"]
                        == info.ctime() * 1_000_000_000 + info.ctime_nsec()
                    && end["ended_ns"].as_u64().context("缺少作者退出时间")? / 1_000_000_000
                        < issued["expires"].as_u64().context("缺少许可期限")?
            );
            ensure!(start["requested_model"] == end["requested_model"]);
            for key in ["policy_ref", "prompt_sha256", "system_prompt_sha256"] {
                ensure!(sha256(&start[key])? == end[key]);
            }
            check_timing(lab, &first, &last, &bridge, &end)?;
            return Ok(Stage::WorkerNoChange);
        }
        Some("revoked") if bytes(&vault.join("cancel"))?.is_empty() => {
            return Ok(Stage::WorkerInterrupted);
        }
        Some("interrupted") => return Ok(Stage::WorkerInterrupted),
        Some("execution_timeout" | "expired" | "owner_gone" | "bridge_gone") => {
            return Ok(Stage::WorkerInterrupted);
        }
        Some("worker_timeout") => {}
        _ => return Ok(Stage::Unknown),
    }
    match (changed, error.error.as_str()) {
        (true, "missing_command" | "editor_failed") => Ok(Stage::WrittenTimeout),
        (false, "no_diff") => Ok(Stage::WorkerTimeout),
        _ => Ok(Stage::Unknown),
    }
}
