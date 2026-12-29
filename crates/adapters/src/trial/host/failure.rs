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
    #[default]
    Unknown,
}

impl Failure {
    pub(super) fn actual(&self) -> Option<u64> {
        match self.stage {
            Stage::NoDiff | Stage::BridgeTimeoutBeforeWorker => self.leader_tokens,
            Stage::WrittenTimeout | Stage::WorkerTimeout | Stage::WorkerInterrupted => {
                self.leader_tokens?.checked_add(self.writer_tokens?)
            }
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

fn bytes(path: &Path) -> Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(open(path, flags, FileMode::empty())?);
    let info = file.metadata()?;
    ensure!(info.is_file() && info.nlink() == 1);
    read(file)
}

fn record(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&bytes(path)?)?)
}

fn absent(vault: &Path, names: &[&str]) -> bool {
    names.iter().all(|name| {
        matches!(fs::symlink_metadata(vault.join(name)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    })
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
    if let Ok(tokens) = leader_usage(lab, &vault) {
        result.leader_tokens = Some(tokens);
        if rack_failed {
            result.stage = stage(lab, &vault, &permit).unwrap_or_default();
            if matches!(
                result.stage,
                Stage::WorkerInterrupted | Stage::WorkerTimeout | Stage::WrittenTimeout
            ) {
                result.writer_tokens = result
                    .meter_ref
                    .as_ref()
                    .and_then(|reference| terminal_usage(&vault, reference).ok())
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

fn terminal_usage(vault: &Path, reference: &str) -> Result<u64> {
    let data = bytes(&vault.join("buddy-meter.json"))?;
    ensure!(digest(&data) == reference);
    let meter: Value = serde_json::from_slice(&data)?;
    let end = record(&vault.join("buddy-ended.json"))?;
    ensure!(
        meter["state"] == "final"
            && meter["terminal_source"] == "interrupted_result"
            && meter["counts"]["result"] == 1
            && meter["model"] == "deepseek-v4.1-flash"
            && end["requested_model"] == meter["model"]
            && matches!(
                end["model_source"].as_str(),
                Some("assistant" | "result" | "init")
            )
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
        "model",
        "usage",
    ] {
        ensure!(meter[key] == end[key]);
    }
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
    ensure!(input > 0 && output > 0);
    Ok(input + output)
}

fn leader_usage(lab: &Lab, vault: &Path) -> Result<u64> {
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
    Ok(u.input_tokens + u.output_tokens)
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
        use std::os::unix::fs::MetadataExt;
        let info = fs::symlink_metadata(repo.join("units.py"))?;
        let issued = record(&vault.join("permit.json"))?;
        ensure!(
            bridge["error_code"] == "TIMEOUT"
                && bridge["invocation_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty())
                && issued["dev"] == info.dev()
                && issued["ino"] == info.ino()
                && issued["baseline_mtime_ns"] == info.mtime() * 1_000_000_000 + info.mtime_nsec()
        );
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
        Some("revoked") if bytes(&vault.join("cancel"))?.is_empty() => {
            return Ok(Stage::WorkerInterrupted);
        }
        Some("interrupted") => return Ok(Stage::WorkerInterrupted),
        Some("worker_timeout") => {}
        _ => return Ok(Stage::Unknown),
    }
    match (changed, error.error.as_str()) {
        (true, "missing_command") => Ok(Stage::WrittenTimeout),
        (false, "no_diff") => Ok(Stage::WorkerTimeout),
        _ => Ok(Stage::Unknown),
    }
}
