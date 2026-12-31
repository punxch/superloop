use super::*;
use serde::{Deserialize, Serialize};
use std::sync::mpsc::Sender;
use superloop_core::{Fact::*, Verdict};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    run: String,
    job: String,
    step: u64,
    mode: Mode,
    project_run: Option<String>,
    #[serde(flatten)]
    settings: Settings,
}

#[derive(Deserialize, Serialize)]
struct Settings {
    limit: u64,
    attempt: u64,
    challenge: bool,
    delay: u64,
    text: String,
}

pub(super) struct Step {
    spec: Spec,
    pub(super) activity: Option<activity::Recorder>,
    send: Sender<Value>,
}

impl Step {
    pub(super) fn from_value(spec: Value, send: Sender<Value>) -> Result<Self> {
        Ok(Self {
            spec: serde_json::from_value(spec)?,
            activity: None,
            send,
        })
    }
    pub(super) fn prepare(&self, lab: &Lab) -> Result<()> {
        let s = &self.spec;
        create(
            &lab.path.join("vault/step.json"),
            &serde_json::to_value(&s.settings)?,
        )?;
        lab.observe(json!({"step":{"run":s.run,"job":s.job,"step":s.step,
                                  "mode":s.mode,"attempt":s.settings.attempt}}))
    }

    pub(super) fn delay(&self) -> u64 {
        self.spec.settings.delay
    }

    pub(super) fn check_binding(&self, path: &Path, db: &Connection) -> Result<()> {
        let s = &self.spec;
        let stored: String = db.query_row(
            "SELECT json_extract(data,'$.step') FROM observations WHERE json_type(data,'$.step')='object' LIMIT 1",
            [], |row| row.get(0))?;
        ensure!(
            path.file_name().and_then(|v| v.to_str()) == Some(s.run.as_str())
                && serde_json::from_str::<Value>(&stored)?
                    == json!({"run":s.run,"job":s.job,"step":s.step,
                "mode":s.mode,"attempt":s.settings.attempt})
                && json_file(&path.join("vault/step.json"))? == serde_json::to_value(&s.settings)?,
            "恢复步骤与原请求不符"
        );
        Ok(())
    }

    pub(super) fn project_run(&self) -> Option<&str> {
        self.spec.project_run.as_deref()
    }
}

/// Run one isolated attempt. The desk holds the execution slot and owns the queue.
pub fn run_step(spec: Value, send: Sender<Value>) -> Result<Value> {
    run_observed(spec, send, None)
}

pub(crate) fn run_observed(
    spec: Value,
    send: Sender<Value>,
    activity: Option<activity::Recorder>,
) -> Result<Value> {
    let spec: Spec = serde_json::from_value(spec)?;
    ensure!(
        !spec.run.is_empty()
            && !matches!(spec.run.as_str(), "." | "..")
            && spec
                .run
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "无效运行编号"
    );
    ensure!(
        spec.settings.attempt > 0
            && (3..=99).contains(&spec.settings.limit)
            && spec.settings.delay <= 180,
        "步骤参数超出登记范围"
    );
    let root = std::env::current_dir()?.canonicalize()?;
    let parent = root.join("var/phase3-24c");
    fs::create_dir_all(&parent)?;
    ensure!(parent.canonicalize()? == parent, "运行目录不能是链接");
    let path = parent.join(&spec.run);
    fs::create_dir(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    let mode = spec.mode;
    let mut lab = Lab::setup(
        root,
        path,
        Some(Step {
            spec,
            send,
            activity,
        }),
    )?;
    let result = lab
        .preflight()
        .and_then(|_| lab.produce(mode))
        .and_then(|_| lab.accept_step());
    if result.is_err() {
        lab.quarantine()?;
    }
    lab.archive()?;
    result
}

impl Lab {
    pub(super) fn step_ids(&self) -> (String, String) {
        match &self.step {
            Some(s) => (s.spec.step.to_string(), s.spec.settings.attempt.to_string()),
            None => ("units".into(), "first".into()),
        }
    }

    pub(super) fn notify(&self) -> Result<()> {
        if let Some(step) = &self.step {
            step.send
                .send(json!({"run":self.job,"phase":self.state.phase,"generation":self.state.verification,
                "contract":self.state.contract,"candidate":self.state.candidate}))
                .context("监督器已断开")?;
        }
        Ok(())
    }

    pub(super) fn cancel_if_requested(&mut self) -> Result<bool> {
        if self.step.is_none() || !self.path.join("vault/cancel").try_exists()? {
            return Ok(false);
        }
        let candidate = self.state.candidate.as_ref().context("尚未封存")?;
        ensure!(
            matches!(self.state.phase, Phase::Verifying | Phase::Delivering)
                && self.state.grant_used
                && !self.state.writer_unknown
                && self.path.join("vault/cancel").is_file()
                && fs::read_to_string(self.path.join("vault/revoked"))?
                    == hash(self.path.join("vault/permit.json"))?
                && hash(self.path.join("vault/contract.json"))? == self.contract["contract_ref"],
            "取消时未确认授权已关闭"
        );
        for dir in ["repo", "sealed"] {
            let tree = self.path.join(dir);
            ensure!(
                hash(tree.join("units.py"))? == *candidate
                    && hash(tree.join("check.py"))? == self.contract["public_ref"],
                "取消时文件摘要冲突"
            );
        }
        self.apply(
            Command::new(Kind::Cancel),
            vec![CancelCommitted, ProcessReaped, EffectsKnown],
            Effect::ConfirmCancel,
        )?;
        Ok(true)
    }

    pub(super) fn accept_step(&mut self) -> Result<Value> {
        ensure!(self.state.phase == Phase::Verifying);
        let mut result = json!({"run":self.job,"contract":self.state.contract,
            "candidate":self.state.candidate,"diff":hash(self.path.join("diff.patch"))?});
        self.notify()?;
        let path = self.path.clone();
        let first = self.check_report(&path, false)?;
        if !self.cancel_if_requested()? {
            let (mut facts, checks) = first.context("验收中断但未收到取消")?;
            result["checks"] = checks;
            let command = verification(&self.state, Kind::Verify);
            let private_fail = Check(self.state.verification, "private".into(), Verdict::Fail);
            if facts.contains(&private_fail) {
                let step = &self.step.as_ref().context("缺少步骤参数")?.spec;
                ensure!(
                    step.mode == Mode::A
                        && step.settings.challenge
                        && step.settings.attempt == 1
                        && facts
                            .iter()
                            .all(|f| *f == private_fail || matches!(f, Check(_, _, Verdict::Pass))),
                    "非登记反例，停止派发"
                );
                let repeat = self.check_report(&path, false)?;
                if !self.cancel_if_requested()? {
                    ensure!(repeat.context("缺少反例复验报告")?.0 == facts, "反例未复现");
                    facts.extend([Repeatable, BudgetAvailable]);
                    self.apply(command, facts, Effect::RetryAuthor)?;
                }
            } else {
                complete_report(&self.state, facts.clone())?;
                self.apply(command, facts.clone(), Effect::WaitDelivery)?;
                self.delivery(&facts)?;
            }
        }
        let tokens: i64 = self.db.query_row(
            "SELECT SUM(actual) FROM calls HAVING count(*) = count(actual) AND count(*) = count(exit)",
            [], |row| row.get(0))?;
        result["tokens"] = json!(u64::try_from(tokens)?);
        result["status"] = json!(match self.state.phase {
            Phase::Cancelled => "cancelled",
            Phase::Running => "retry",
            Phase::Succeeded => "pass",
            _ => anyhow::bail!("步骤结果不明确"),
        });
        Ok(result)
    }
}
