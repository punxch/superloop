use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use superloop_core::{Fact, Verdict};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub job_id: String,
    pub step_id: String,
    pub attempt_id: String,
    pub epoch: u64,
    pub operation_id: String,
    pub call_id: String,
    pub candidate_ref: String,
    pub contract_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub id: String,
    pub status: Status,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Status {
    Pass,
    Fail,
    Skipped,
    Error,
    Inconclusive,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pub pid: u32,
    pub exit_code: i32,
    pub reaped: bool,
    pub stdout_ref: String,
    pub stderr_ref: String,
}

#[derive(Deserialize)]
pub struct Report {
    #[serde(flatten)]
    pub binding: Binding,
    pub environment_ref: String,
    pub checks: Vec<Check>,
    pub processes: Vec<Process>,
}

impl Report {
    pub fn facts(&self, binding: &Binding, environment: &str, operation: u64) -> Result<Vec<Fact>> {
        ensure!(
            &self.binding == binding && self.environment_ref == environment,
            "验收报告与当前操作登记不符"
        );
        ensure!(
            self.processes.len() == 3
                && self.processes.iter().all(|p| p.reaped
                    && p.pid > 1
                    && p.stdout_ref.len() == 64
                    && p.stderr_ref.len() == 64),
            "验收进程记录不完整"
        );
        ensure!(
            self.processes.iter().all(|p| p.exit_code == 0)
                || self
                    .checks
                    .iter()
                    .any(|c| c.id == "public" && c.status == Status::Fail),
            "进程与验收结论冲突"
        );
        Ok(self
            .checks
            .iter()
            .map(|c| {
                Fact::Check(
                    operation,
                    c.id.clone(),
                    match c.status {
                        Status::Pass => Verdict::Pass,
                        Status::Fail => Verdict::Fail,
                        Status::Error => Verdict::Error,
                        Status::Inconclusive => Verdict::Inconclusive,
                        Status::Skipped => Verdict::Skipped,
                    },
                )
            })
            .collect())
    }
}
