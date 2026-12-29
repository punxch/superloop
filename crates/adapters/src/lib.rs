#![forbid(unsafe_code)]
pub mod direct;
pub mod pilot;
pub mod reliability;
mod store;
use anyhow::{Result, ensure};
pub use store::Scratch;
use superloop_app::{Action, AgentExecutor, Card, StateStore, Supervisor, Verifier, apply};
use superloop_contracts::{MockReply, MockResult, Replay, Turn};
use superloop_core::{Command, Effect, Fact, Input, Kind, Mode, State};

#[derive(Default)]
pub struct Simulation {
    clock: u64,
    pub authors: Vec<String>,
    pub reviews: Vec<String>,
    pub verifications: Vec<String>,
    pub observations: Vec<String>,
}
impl AgentExecutor for Simulation {
    fn execute(&mut self, a: &Action) -> Result<()> {
        match a.effect {
            Effect::Review => self.reviews.push(a.call.clone()),
            Effect::RetryAuthor | Effect::PrepareAuthor => self.authors.push(a.call.clone()),
            _ => anyhow::bail!("模拟执行器不支持该动作"),
        }
        Ok(())
    }
}
impl Verifier for Simulation {
    fn verify(&mut self, a: &Action) -> Result<()> {
        ensure!(
            matches!(a.effect, Effect::Verify | Effect::Reverify),
            "模拟验收器拒绝非验收调用"
        );
        self.verifications.push(a.call.clone());
        Ok(())
    }
}
impl Supervisor for Simulation {
    fn observe(&mut self, a: &Action) -> Result<()> {
        ensure!(
            matches!(
                a.effect,
                Effect::Reconcile
                    | Effect::ReissueBusiness
                    | Effect::RebuildEnvironment
                    | Effect::Reap
            ),
            "模拟监督器拒绝未登记调用"
        );
        self.observations.push(a.call.clone());
        Ok(())
    }
}
impl Simulation {
    fn respond(&mut self, reply: MockReply, s: &State, cmd: &Command) -> Result<Vec<Fact>> {
        use Fact::*;
        self.clock = reply.tick;
        match reply.result {
            MockResult::Delivery {
                delegated,
                matching,
            } => {
                ensure!(
                    cmd.kind == Kind::Write
                        && cmd.candidate.is_some()
                        && self.authors.pop().as_ref() == Some(&reply.call),
                    "模拟交付与作者调用不匹配"
                );
                let mut facts = vec![
                    GrantValid,
                    IdentityMatches,
                    WriteCompleted,
                    WriterReaped,
                    GrantClosed,
                ];
                if s.mode == Some(Mode::B) {
                    facts.push(if delegated {
                        DelegationVerified
                    } else {
                        DelegationMissing
                    });
                }
                facts.push(if matching {
                    DiffMatches
                } else {
                    DigestMismatch
                });
                Ok(facts)
            }
            MockResult::Review { approved } => {
                ensure!(
                    cmd.kind == Kind::Review && self.reviews.pop().as_ref() == Some(&reply.call),
                    "模拟复核与调用不匹配"
                );
                let mut facts = Vec::new();
                if s.mode == Some(Mode::B) && s.delegated {
                    facts.push(DelegationVerified);
                }
                facts.push(DeliveryVerified);
                facts.push(if approved {
                    ReviewVerified
                } else {
                    DigestMismatch
                });
                Ok(facts)
            }
            MockResult::Report(results) => {
                ensure!(
                    cmd.kind == Kind::Verify
                        && self.verifications.pop().as_ref() == Some(&reply.call),
                    "模拟报告与验收操作不匹配"
                );
                Ok(results
                    .into_iter()
                    .map(|(id, v)| Check(s.verification, id, v))
                    .collect())
            }
        }
    }
    fn input(&mut self, turn: Turn, s: &State) -> Result<Input> {
        let mut facts = match turn.reply {
            Some(reply) => self.respond(reply, s, &turn.command)?,
            None => Vec::new(),
        };
        for event in turn.events {
            ensure!(event.tick > self.clock, "模拟时钟不能倒退");
            self.clock = event.tick;
            facts.push(event.fact);
        }
        Ok(Input {
            command: turn.command,
            facts,
            tick: self.clock,
        })
    }
}

pub fn replay(script: Replay) -> Result<Vec<Card>> {
    script.validate()?;
    let mut store = Scratch::new(&script.initial)?;
    let mut sim = Simulation::default();
    let mut cards = Vec::new();
    for turn in script.steps {
        let input = sim.input(turn, &store.load()?.state)?;
        let card = apply(&mut store, &mut sim, &input)?;
        store = store.reopen()?;
        ensure!(store.load()? == card.snapshot, "重开临时库后快照不一致");
        cards.push(card);
    }
    store.check()?;
    Ok(cards)
}

pub mod trial;

pub mod desk;
pub mod projects;
