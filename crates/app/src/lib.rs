#![forbid(unsafe_code)]
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use superloop_core::{Decision, Effect, Input, Kind, Phase, State, decide};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Snapshot {
    pub revision: u64,
    pub state: State,
    pub proofs: u64,
    pub receipts: u64,
    pub view: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    pub revision: u64,
    pub slot: u64,
    pub effect: Effect,
    pub operation: String,
    pub call: String,
}

impl Action {
    pub fn scheduled(d: &Decision, rev: u64) -> Vec<Self> {
        use Effect::*;
        d.effects
            .iter()
            .filter(|e| {
                if (**e == Review && d.effects.contains(&Verify))
                    || (**e == Reverify && d.effects.contains(&AcceptStep))
                {
                    return false;
                }
                matches!(
                    e,
                    PrepareAuthor
                        | RetryAuthor
                        | Review
                        | Verify
                        | Reverify
                        | Reap
                        | Reconcile
                        | ReissueBusiness
                        | RebuildEnvironment
                )
            })
            .enumerate()
            .map(|(n, &effect)| {
                let mut operation = format!("sim-op-{rev}-{n}");
                let mut call = format!("sim-call-{rev}-{n}");
                if effect == ReissueBusiness {
                    operation = d.state.operation.clone().expect("业务操作须有原编号");
                    call = d.state.call.clone().expect("补写须有新调用编号");
                }
                Action {
                    revision: rev,
                    slot: n as u64,
                    effect,
                    operation,
                    call,
                }
            })
            .collect()
    }
}

pub trait StateStore {
    fn load(&self) -> Result<Snapshot>;
    fn commit(
        &mut self,
        expected: u64,
        input: &Input,
        decision: &Decision,
        actions: &[Action],
    ) -> Result<bool>;
    fn claim(&mut self, action: &Action) -> Result<bool>;
    fn finish(&mut self, action: &Action) -> Result<()>;
    fn pending(&self) -> Result<Vec<Action>>;
}

pub trait AgentExecutor {
    fn execute(&mut self, a: &Action) -> Result<()>;
}
pub trait Verifier {
    fn verify(&mut self, a: &Action) -> Result<()>;
}
pub trait Supervisor {
    fn observe(&mut self, a: &Action) -> Result<()>;
}

pub fn dispatch(
    store: &mut impl StateStore,
    host: &mut (impl AgentExecutor + Verifier + Supervisor),
) -> Result<Vec<Action>> {
    let mut dispatched = Vec::new();
    for action in store.pending()? {
        if !store.claim(&action)? {
            continue;
        }
        match action.effect {
            Effect::RetryAuthor | Effect::PrepareAuthor | Effect::Review => {
                host.execute(&action)?
            }
            Effect::Verify | Effect::Reverify => host.verify(&action)?,
            _ => host.observe(&action)?,
        }
        store.finish(&action)?;
        dispatched.push(action);
    }
    Ok(dispatched)
}

#[derive(Serialize, Debug)]
pub struct Card {
    pub simulation: bool,
    pub tick: u64,
    pub card: String,
    pub reason: String,
    pub effects: Vec<Effect>,
    pub snapshot: Snapshot,
    pub dispatched: Vec<Action>,
}

fn validate_changes(prev: &Snapshot, d: &Decision) -> Result<()> {
    let s = &d.state;
    let proof = prev.proofs + u64::from(d.effects.contains(&Effect::AcceptStep));
    let success = prev.receipts + u64::from(d.effects.contains(&Effect::Finish));
    ensure!(
        proof == s.accepted && success == u64::from(s.success),
        "凭证或回执增量不一致"
    );
    ensure!(
        (s.phase == Phase::Succeeded) == s.success,
        "提交状态与回执不一致"
    );
    if success > prev.receipts {
        ensure!(
            proof == prev.proofs + 1 && !s.cancelled && !s.frozen && !s.writer_unknown,
            "成功条件不完整"
        );
    }
    if s.frozen
        || s.cancelled
        || matches!(
            s.phase,
            Phase::Cancelled | Phase::Stopped | Phase::Succeeded
        )
    {
        ensure!(
            !d.effects.iter().any(|e| matches!(
                e,
                Effect::RetryAuthor
                    | Effect::Review
                    | Effect::PrepareAuthor
                    | Effect::ReissueBusiness
                    | Effect::Verify
                    | Effect::Reverify
            )),
            "终态或冻结后不得派工"
        );
    }
    Ok(())
}

pub fn apply(
    store: &mut impl StateStore,
    host: &mut (impl AgentExecutor + Verifier + Supervisor),
    input: &Input,
) -> Result<Card> {
    for _ in 0..4 {
        let current = store.load()?;
        let d = decide(current.state.clone(), input);
        let query = input.command.kind == Kind::Query;
        if query || (d.state == current.state && d.effects == [Effect::ReturnOriginal]) {
            return Ok(Card {
                simulation: true,
                tick: input.tick,
                card: if query {
                    current.view.clone().unwrap_or(d.card)
                } else {
                    d.card
                },
                reason: d.reason,
                effects: d.effects,
                snapshot: current,
                dispatched: Vec::new(),
            });
        }
        validate_changes(&current, &d)?;
        let actions = Action::scheduled(&d, current.revision + 1);
        if !store.commit(current.revision, input, &d, &actions)? {
            continue;
        }
        let dispatched = dispatch(store, host)?;
        let snapshot = store.load()?;
        ensure!(
            snapshot.state == d.state && snapshot.revision == current.revision + 1,
            "提交后读回不一致"
        );
        return Ok(Card {
            simulation: true,
            tick: input.tick,
            card: d.card,
            reason: d.reason,
            effects: d.effects,
            snapshot,
            dispatched,
        });
    }
    bail!("提交冲突，未分发本次动作")
}

pub mod trial;

pub mod desk;
