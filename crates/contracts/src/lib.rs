#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use serde::Deserialize;
use superloop_core::{Command, Fact, Kind, Phase, State, Verdict};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replay {
    pub protocol_version: u8,
    pub initial: State,
    pub steps: Vec<Turn>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Turn {
    pub command: Command,
    pub events: Vec<Event>,
    pub reply: Option<MockReply>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MockReply {
    pub tick: u64,
    pub call: String,
    pub result: MockResult,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MockResult {
    Delivery { delegated: bool, matching: bool },
    Review { approved: bool },
    Report(Vec<(String, Verdict)>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub tick: u64,
    pub fact: Fact,
}

impl Replay {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.protocol_version == 1, "只接受离线协议 v1");
        ensure!((1..=1024).contains(&self.steps.len()), "命令数越界");
        let s = &self.initial;
        ensure!(
            s.success == (s.phase == Phase::Succeeded)
                && (!s.success || (s.accepted > 0 && !s.cancelled)),
            "起始终态不一致"
        );
        ensure!(
            s.accepted <= 10000
                && [
                    s.held,
                    s.spent,
                    s.control,
                    s.epoch,
                    s.attempt,
                    s.verification,
                    s.seq,
                    s.queue.len() as u64
                ]
                .iter()
                .all(|n| *n <= i64::MAX as u64),
            "状态数值越界"
        );
        ensure!(s.requests.keys().eq(s.responses.keys()), "请求与答复不匹配");
        ensure!(
            s.delivery_stage <= 7 && (s.delivery_stage == 0 || s.candidate.is_some()),
            "交付进度无效"
        );
        ensure!(
            s.plan.is_empty() || s.accepted <= s.plan.len() as u64,
            "已验收步数越界"
        );
        let mut tick = 0;
        for turn in &self.steps {
            let cmd = &turn.command;
            ensure!(turn.events.len() <= 4096, "单步观察过多");
            ensure!(
                [
                    &cmd.request,
                    &cmd.call,
                    &cmd.candidate,
                    &cmd.contract,
                    &cmd.operation,
                    &cmd.parent,
                    &cmd.project,
                    &cmd.name,
                    &cmd.step
                ]
                .into_iter()
                .flatten()
                .all(|v| !v.trim().is_empty()),
                "标识不得为空"
            );
            ensure!(
                cmd.required.iter().all(|v| !v.trim().is_empty()),
                "检查项不得为空"
            );
            if cmd.kind == Kind::Submit {
                ensure!(cmd.request.is_some(), "缺请求编号")
            }
            if cmd.kind == Kind::SubmitBatch {
                ensure!(!cmd.items.is_empty(), "空批次")
            }
            if let Some(reply) = &turn.reply {
                ensure!(
                    reply.tick > tick
                        && reply.tick <= i64::MAX as u64
                        && !reply.call.is_empty()
                        && turn.events.is_empty(),
                    "模拟答复须有独立时序且不能与外部观察混用"
                );
                tick = reply.tick;
            }
            for e in &turn.events {
                ensure!(
                    e.tick > tick && e.tick <= i64::MAX as u64,
                    "逻辑时钟必须递增"
                );
                tick = e.tick;
            }
        }
        Ok(())
    }
}

pub mod trial;

pub mod desk;

pub mod monitor;
