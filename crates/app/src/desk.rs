use Fact::*;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use superloop_contracts::desk::{Action, Control, InvalidField, Order, Step};
use superloop_core::{
    Command, Decision, Effect, Fact, Input, Kind, Mode, Phase, State, Verdict, decide,
};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Book {
    pub seq: u64,
    pub jobs: BTreeMap<String, Job>,
    pub ready: VecDeque<String>,
    pub active: Option<Flight>,
    pub frozen: bool,
    pub launches: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Flight {
    pub run: String,
    pub job: String,
    pub step: u64,
    pub attempt: u64,
    pub mode: Mode,
    pub spec: Step,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Job {
    pub order: Order,
    pub state: State,
    pub note: String,
    pub parent: Option<String>,
    pub replace: Vec<String>,
    pub inherited: Vec<Proof>,
    pub proofs: Vec<Proof>,
    pub receipt: Option<String>,
    pub tokens: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Proof {
    pub run: String,
    pub contract: String,
    pub candidate: String,
    pub diff: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reply {
    pub result: String,
    pub jobs: Vec<String>,
    pub version: Option<u64>,
    pub receipt: Option<String>,
    // Absent on old replies. A duplicate request must not be judged again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub batch_errors: Vec<BatchError>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BatchError {
    Size,
    Capacity,
    Item {
        item: usize,
        #[serde(flatten)]
        field: InvalidField,
    },
}

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (item, field) = match self {
            Self::Size => return f.write_str("items 应包含 1 至 8 项"),
            Self::Capacity => return f.write_str("加入整批后将超过窗口上限 32 项"),
            Self::Item { item, field } => (item, field),
        };
        write!(f, "第 {item} 项")?;
        match field {
            InvalidField::Name => f.write_str("的 name 应为 1 至 24 个字母、数字、连字符或下划线"),
            InvalidField::Text => f.write_str("的 text 须非空白、不含控制字符且不超过 800 字节"),
            InvalidField::Steps => f.write_str("的 steps 应包含 1 至 4 步"),
            InvalidField::Limit { step } => write!(f, "第 {step} 步的 limit 应为 3 至 99"),
            InvalidField::Delay { step } => write!(f, "第 {step} 步的 delay 不能超过 180"),
            InvalidField::Challenge { step } => {
                write!(f, "第 {step} 步的 challenge 仅可在 A 模式启用")
            }
        }
    }
}

impl std::fmt::Display for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.result)?;
        for error in &self.batch_errors {
            write!(f, "（{error}）")?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Ready {
    pub a: bool,
    pub b: bool,
    pub corrupt: Vec<String>,
}

impl Ready {
    fn mode(&self, m: Mode) -> bool {
        match m {
            Mode::A => self.a,
            Mode::B => self.b,
        }
    }
}

impl Reply {
    pub fn empty(result: &str) -> Self {
        Self {
            result: result.into(),
            jobs: vec![],
            version: None,
            receipt: None,
            batch_errors: Vec::new(),
        }
    }
}

fn decision(s: &State, command: Command, facts: Vec<Fact>) -> Decision {
    decide(
        s.clone(),
        &Input {
            command,
            facts,
            tick: s.seq,
        },
    )
}

impl Job {
    fn new(order: Order, id: &str) -> Self {
        let mut c = Command::new(Kind::Submit);
        c.mode = Some(order.mode);
        c.request = Some(id.into());
        let mut state = decision(&State::default(), c, vec![Valid]).state;
        state.plan = vec![order.mode; order.steps.len()];
        state.control = 1;
        state.queue.clear();
        if order.hold {
            state.phase = Phase::Paused;
            state.next = Some(order.mode);
        }
        let note = if order.hold { "已暂存" } else { "已受理" };
        Self {
            state,
            order,
            note: note.into(),
            parent: None,
            replace: vec![],
            inherited: vec![],
            proofs: vec![],
            receipt: None,
            tokens: 0,
        }
    }
    pub fn label(&self) -> &'static str {
        match self.state.phase {
            Phase::Queued => "排队中",
            Phase::Preparing => "准备中",
            Phase::Paused => "已暂停",
            Phase::Running => "执行中",
            Phase::Reviewing => "复核中",
            Phase::Verifying => "验收中",
            Phase::Delivering => "交付中",
            Phase::Cancelling => "取消中",
            Phase::Cancelled => "已取消",
            Phase::Stopped => "已停止",
            Phase::Succeeded => "已成功",
            Phase::Waiting => "等待父版",
            Phase::Blocked => "待复核",
            Phase::Planning => "可规划",
            _ => "待处理",
        }
    }
    pub fn next(&self) -> Mode {
        self.state
            .next
            .or(self.state.mode)
            .unwrap_or(self.order.mode)
    }
    fn settle_parent(&mut self, parent: &Job, proof_ok: bool) {
        let mut c = Command::new(if self.replace.is_empty() {
            Kind::Append
        } else {
            Kind::Change
        });
        c.parent = self.parent.clone();
        c.project = Some("units".into());
        c.replace = self.replace.clone();
        let mut facts = vec![ChildReceived, ParentProject("units".into()), FieldApproved];
        match parent.state.phase {
            Phase::Succeeded => {
                facts.push(ParentSucceeded);
                if proof_ok {
                    facts.push(ParentProofVerified)
                }
            }
            Phase::Cancelled => facts.push(ParentCancelled),
            Phase::Stopped | Phase::Blocked => facts.push(ParentStopped),
            _ => facts.push(ParentRunning),
        };
        let d = decision(&State::default(), c, facts);
        self.note = d.reason;
        self.state.phase = d.state.phase;
        if d.effects.contains(&Effect::Inherit) || d.effects.contains(&Effect::Amend) {
            self.inherited = parent
                .inherited
                .iter()
                .chain(&parent.proofs)
                .cloned()
                .collect();
            self.state.phase = if self.order.hold {
                Phase::Paused
            } else {
                Phase::Queued
            };
            self.note = d.card;
        }
    }
}

impl Book {
    fn insert(&mut self, o: Order, parent: Option<(&str, Vec<String>, bool)>) -> String {
        let id = format!("J{:03}", self.jobs.len() + 1);
        let mut j = Job::new(o, &id);
        if let Some((key, replace, ok)) = parent {
            j.parent = Some(key.into());
            j.replace = replace;
            j.settle_parent(&self.jobs[key], ok);
        }
        if j.state.phase == Phase::Queued {
            self.ready.push_back(id.clone());
        }
        self.jobs.insert(id.clone(), j);
        id
    }
    pub fn receive(&mut self, op: &Action, ready: &Ready) -> Reply {
        if let Action::Control {
            action,
            job_id,
            name,
            expected_control_version: v,
            next,
        } = op
        {
            let ids: Vec<_> = self
                .jobs
                .iter()
                .filter(|(k, j)| {
                    job_id.as_ref().is_none_or(|id| id == *k)
                        && name.as_ref().is_none_or(|n| n == &j.order.name)
                })
                .map(|(k, _)| k.clone())
                .collect();
            if ids.is_empty() || job_id.is_none() && name.is_none() {
                return Reply::empty("找不到任务");
            }
            if ids.len() > 1 {
                return Reply {
                    jobs: ids,
                    ..Reply::empty("待澄清")
                };
            }
            let id = &ids[0];
            let j = self.jobs.get_mut(id).unwrap();
            let s = &j.state;
            let mut cmd = Command::new(match action {
                Control::Pause => Kind::Pause,
                Control::PauseAndSwitch => Kind::PauseAndSwitch,
                Control::Switch => Kind::Switch,
                Control::Resume => Kind::Resume,
                Control::Cancel => Kind::Cancel,
            });
            if matches!(action, Control::PauseAndSwitch | Control::Switch) != next.is_some() {
                return Reply::empty("分工参数无效");
            }
            let next_mode = next.unwrap_or_else(|| j.next());
            cmd.next = Some(next_mode);
            cmd.expected_version = Some(*v);
            cmd.name = name.clone();
            let mut facts = vec![OneExactMatch];
            if ready.mode(next_mode) {
                facts.extend([
                    CapabilityReady,
                    if next_mode == Mode::A { AReady } else { BReady },
                ]);
            } else if next_mode == Mode::B {
                facts.push(BridgeMissing);
            }
            if matches!(action, Control::Switch | Control::PauseAndSwitch) && !ready.mode(next_mode)
            {
                return Reply::empty("目标工具不可用");
            }
            if *action == Control::Resume {
                facts.push(if ready.corrupt.contains(id) {
                    ProofDigestMismatch
                } else {
                    ProofMatches
                });
            }
            if *action == Control::PauseAndSwitch {
                facts.extend([Accepted, WriterActive]);
            }
            let active = self.active.as_ref().is_some_and(|f| &f.job == id);
            if *action == Control::Cancel {
                facts.push(CancelCommitted);
                if !active {
                    facts.extend([ProcessReaped, EffectsKnown]);
                }
            }
            let mut current = s.clone();
            if *action == Control::PauseAndSwitch
                && matches!(s.phase, Phase::Reviewing | Phase::Verifying)
            {
                current.phase = Phase::Running;
            }
            let mut d = decision(&current, cmd, facts);
            if d.state.phase == Phase::Running && current.phase != s.phase {
                d.state.phase = s.phase;
            }
            if d.state != *s {
                if d.effects.contains(&Effect::EnqueueTail) {
                    self.ready.push_back(id.clone());
                }
                if d.state.phase != Phase::Queued {
                    self.ready.retain(|k| k != id);
                }
                d.state.queue.clear();
                j.state = d.state;
                j.note = d.card.clone();
            }
            let reply = Reply {
                result: d.card,
                version: Some(j.state.control),
                jobs: ids.clone(),
                receipt: j.receipt.clone(),
                batch_errors: Vec::new(),
            };
            self.parents(ready);
            return reply;
        }
        if self.jobs.len() >= 32 {
            return Reply::empty("窗口容量已满");
        }
        let mut reply = Reply::empty("已受理");
        match op {
            Action::Submit { order } => {
                if !order.valid() {
                    return Reply::empty("派单无效");
                }
                reply.jobs.push(self.insert(order.clone(), None));
            }
            Action::Batch { items } => {
                if !(1..=8).contains(&items.len()) {
                    reply.batch_errors.push(BatchError::Size);
                } else if self.jobs.len() + items.len() > 32 {
                    reply.batch_errors.push(BatchError::Capacity);
                } else {
                    for (index, order) in items.iter().enumerate() {
                        for field in order.invalid_fields() {
                            reply.batch_errors.push(BatchError::Item {
                                item: index + 1,
                                field,
                            });
                        }
                    }
                }
                if !reply.batch_errors.is_empty() {
                    reply.result = "整批拒绝".into();
                    return reply;
                }
                for item in items {
                    reply.jobs.push(self.insert(item.clone(), None));
                }
                reply.result = "整批已受理".into()
            }
            Action::Change {
                parent,
                project,
                order,
                ..
            }
            | Action::Append {
                parent,
                project,
                order,
            } => {
                if project != "units" || !order.valid() || !self.jobs.contains_key(parent) {
                    return Reply::empty("关联被拒");
                }
                let mut replace = vec![];
                if let Action::Change {
                    replace: fields, ..
                } = op
                {
                    let source = &self.jobs[parent].order;
                    if fields != &["limit"]
                        || source.mode != order.mode
                        || source.steps.len() != order.steps.len()
                        || source
                            .steps
                            .iter()
                            .zip(&order.steps)
                            .any(|(a, b)| a.challenge != b.challenge || a.delay != b.delay)
                    {
                        return Reply::empty("关联被拒");
                    }
                    replace = fields.clone();
                }
                let id = self.insert(
                    order.clone(),
                    Some((parent, replace, !ready.corrupt.contains(parent))),
                );
                reply.result = self.jobs[&id].note.clone();
                reply.jobs.push(id);
            }
            _ => unreachable!(),
        }
        reply.version = Some(1);
        reply
    }

    pub fn parents(&mut self, ready: &Ready) {
        let pending: Vec<_> = self
            .jobs
            .iter()
            .filter(|(_, j)| j.state.phase == Phase::Waiting)
            .map(|(k, j)| (k.clone(), j.parent.clone().unwrap()))
            .collect();
        for (k, p) in pending {
            let parent = self.jobs[&p].clone();
            let child = self.jobs.get_mut(&k).unwrap();
            child.settle_parent(&parent, !ready.corrupt.contains(&p));
            if child.state.phase != Phase::Waiting {
                child.state.control += 1;
            }
            if child.state.phase == Phase::Queued {
                self.ready.push_back(k);
            }
        }
    }
    pub fn claim(&mut self, window: &str, ready: &Ready) -> Option<Flight> {
        if self.active.is_some() || self.frozen {
            return None;
        }
        while let Some(id) = self.ready.pop_front() {
            let j = self.jobs.get_mut(&id).unwrap();
            let mode = if j.state.attempt > 1 {
                j.state.mode.unwrap()
            } else {
                j.next()
            };
            let s = &mut j.state;
            s.control += 1;
            if ready.corrupt.contains(&id) {
                s.phase = Phase::Blocked;
                j.note = "凭证摘要不符".into();
                continue;
            }
            if !ready.mode(mode) {
                s.phase = Phase::Paused;
                j.note = "交接时工具不可用".into();
                continue;
            }
            if self.launches >= 10 {
                s.phase = Phase::Stopped;
                j.note = "本窗口的执行预算已耗尽".into();
                continue;
            }
            let step = s.accepted + 1;
            let spec = j.order.steps[(step - 1) as usize].clone();
            if spec.challenge && mode != Mode::A {
                s.phase = Phase::Blocked;
                j.note = "故障注入限 A".into();
                continue;
            }
            s.last_step = step as usize == s.plan.len();
            s.phase = Phase::Running;
            s.mode = Some(mode);
            if s.attempt == 1 {
                s.next = None;
            }
            j.note = "已登记执行".into();
            let f = Flight {
                run: format!("{window}-{id}-S{step}-T{}", s.attempt),
                job: id,
                step,
                attempt: s.attempt,
                mode,
                spec,
            };
            self.active = Some(f.clone());
            self.launches += 1;
            return Some(f);
        }
        None
    }
}

impl Book {
    pub fn progress(&mut self, run: &str, phase: Phase, refs: Option<(&str, &str)>) -> Result<()> {
        let f = self
            .active
            .as_ref()
            .filter(|f| f.run == run)
            .context("非当前操作")?;
        let j = self.jobs.get_mut(&f.job).unwrap();
        let s = &mut j.state;
        if s.cancelled {
            return Ok(());
        }
        match (s.phase, phase) {
            (Phase::Running, Phase::Running | Phase::Reviewing) => (),
            (Phase::Reviewing, Phase::Verifying) => {
                let (contract, candidate) = refs.context("缺少验收登记")?;
                ensure!(
                    f.attempt == 1 || s.contract.as_deref() == Some(contract),
                    "返工合同改变"
                );
                s.contract = Some(contract.into());
                s.candidate = Some(candidate.into());
                s.required_checks = ["public", "private", "repeat", "unchanged"]
                    .map(str::to_string)
                    .to_vec();
                s.verification += 1;
                s.grant_used = true;
                s.delegated = f.mode == Mode::B;
            }
            _ => anyhow::bail!("越序执行事件"),
        }
        s.phase = phase;
        Ok(())
    }
    pub fn finish(
        &mut self,
        proof: Proof,
        checks: Vec<(String, Verdict)>,
        tokens: u64,
        retry: bool,
    ) -> Result<()> {
        let f = self.active.clone().context("没有活动步骤")?;
        ensure!(f.run == proof.run);
        let job = self.jobs.get_mut(&f.job).unwrap();
        let s = &job.state;
        ensure!(
            s.phase == Phase::Verifying
                && s.candidate.as_ref() == Some(&proof.candidate)
                && s.contract.as_ref() == Some(&proof.contract)
        );
        let mut facts: Vec<_> = checks
            .into_iter()
            .map(|(k, v)| Check(s.verification, k, v))
            .collect();
        if retry {
            ensure!(f.attempt == 1 && f.spec.challenge && f.mode == Mode::A);
            facts.extend([Repeatable, BudgetAvailable]);
        }
        let mut d = decision(s, crate::trial::verification(s, Kind::Verify), facts);
        if retry {
            ensure!(d.effects.contains(&Effect::RetryAuthor) && d.state.mode == s.mode);
            job.note = format!("{:?} 返工", f.mode);
        } else {
            if d.effects.contains(&Effect::WaitDelivery) {
                d = decision(
                    &d.state,
                    crate::trial::verification(&d.state, Kind::Deliver),
                    vec![
                        CleanBase,
                        PatchApplied,
                        CandidateDigestMatches,
                        RetestPass,
                        Reverted,
                        BaselineDigestMatches,
                        MaterialsReady,
                    ],
                );
            }
            ensure!(d.effects.contains(&Effect::AcceptStep) && d.state.accepted == s.accepted + 1);
            job.proofs.push(proof);
            if d.effects.contains(&Effect::Finish) {
                job.receipt = Some(format!("OK-{}", f.run));
            }
            job.note = d.card;
        }
        job.tokens = job.tokens.checked_add(tokens).context("计量溢出")?;
        job.state = d.state;
        job.state.control += 1;
        self.active = None;
        if !job.state.success && job.state.phase != Phase::Paused {
            job.state.phase = Phase::Queued;
            self.ready.push_front(f.job);
        }
        Ok(())
    }
    pub fn recovered(&mut self, run: &str, known: bool, tokens: u64) -> Result<()> {
        let f = self
            .active
            .as_ref()
            .filter(|f| f.run == run)
            .context("未知操作")?;
        let j = self.jobs.get_mut(&f.job).unwrap();
        ensure!(j.state.cancelled);
        let d = decision(
            &j.state,
            Command::new(Kind::Cancel),
            if known {
                vec![ProcessReaped, EffectsKnown]
            } else {
                vec![WriteUnknown]
            },
        );
        j.state = d.state;
        j.note = d.card;
        j.state.control += 1;
        j.tokens += tokens;
        self.frozen |= !known;
        self.active = None;
        Ok(())
    }
    pub fn isolate(&mut self, reason: &str) {
        self.frozen = true;
        if let Some(f) = self.active.take() {
            let j = self.jobs.get_mut(&f.job).unwrap();
            j.state.phase = Phase::Blocked;
            j.state.frozen = true;
            j.state.control += 1;
            j.note = reason.into();
        }
    }
}
