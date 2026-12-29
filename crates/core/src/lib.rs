#![forbid(unsafe_code)]
mod checks;
mod model;
mod queue;
mod recovery;
pub use model::*;

impl Command {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            mode: None,
            next: None,
            candidate: None,
            request: None,
            parent: None,
            project: None,
            step: None,
            name: None,
            contract: None,
            call: None,
            operation: None,
            lock: None,
            expected_version: None,
            epoch: None,
            limit: None,
            used: None,
            cost: None,
            reserved: None,
            actual: None,
            seq: None,
            plan: Vec::new(),
            required: Vec::new(),
            files: Vec::new(),
            items: Vec::new(),
            locks: Vec::new(),
            replace: Vec::new(),
        }
    }
}

impl Default for State {
    fn default() -> Self {
        Self {
            phase: Phase::Receiving,
            plan: Vec::new(),
            delivery_stage: 0,
            reaped: false,
            effects_known: false,
            accepted: 0,
            required_checks: Vec::new(),
            success: false,
            last_step: false,
            mode: None,
            next: None,
            pause: false,
            cancelled: false,
            frozen: false,
            control: 0,
            epoch: 1,
            attempt: 1,
            verification: 1,
            seq: 0,
            held: 0,
            spent: 0,
            settled: Default::default(),
            call: None,
            operation: None,
            reservations: Default::default(),
            responses: Default::default(),
            requests: Default::default(),
            candidate: None,
            contract: None,
            writer_unknown: false,
            progress_tick: 0,
            grant_used: false,
            queue: Vec::new(),
            grant_revoked: false,
            delegated: false,
        }
    }
}
pub fn decide(s: State, i: &Input) -> Decision {
    use Kind::*;
    let kind = i.command.kind;
    if kind == Query {
        let view = match s.phase {
            Phase::Verifying => "验收中",
            Phase::Succeeded => "已成功",
            Phase::Cancelled => "已取消",
            Phase::Paused => "已暂停",
            Phase::Stopped => "已停止",
            _ => "原任务状态",
        };
        return s.result(view, &[Effect::ReadOnly], "只读已提交的任务视图");
    }
    if i.command
        .request
        .as_ref()
        .is_some_and(|id| s.requests.contains_key(id))
    {
        return queue::decide(s, i);
    }
    if matches!(
        s.phase,
        Phase::Succeeded | Phase::Cancelled | Phase::Stopped
    ) && !matches!(kind, Settle | Recover | Cancel | Submit | SubmitBatch)
    {
        return s.result("原终态不变", &[Effect::Archive], "终态拒绝新的状态变化");
    }
    if (s.frozen || s.cancelled)
        && !matches!(kind, Settle | Recover | Cancel | Submit | SubmitBatch)
    {
        return s.result(
            "待复核",
            &[Effect::Archive],
            "保留取消或冻结意图，禁止启动新操作",
        );
    }
    match kind {
        Pause if i.command.step.is_some() => checks::decide(s, i),
        Submit | SubmitBatch | Pause | PauseAndSwitch | PauseThenSwitch | Switch | Resume
        | Append | Change | Cancel | Deliver => queue::decide(s, i),
        Write if i.command.epoch.is_none() => checks::decide(s, i),
        Accept | Inspect | Review | Reverify | Verify | Register | Freeze | Seal => {
            checks::decide(s, i)
        }
        Start | Handoff | Prepare | Recover | Progress | Finish | Claim | Write | Lookup
        | Observe | Reserve | Settle => recovery::decide(s, i),
        Query => unreachable!(),
    }
}
