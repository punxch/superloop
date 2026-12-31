//! A deterministic playback cursor. No task handles, file access or executor.
use crate::monitor::{Mode, Snapshot, Status};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Scenario {
    #[default]
    Success,
    Cancel,
    Mismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub at: u64,
    pub node: usize,
    pub title: &'static str,
    pub tokens: u32,
    pub status: Status,
}

fn event(at: u64, node: usize, title: &'static str, tokens: u32) -> Event {
    Event {
        at,
        node,
        title,
        tokens,
        status: Status::Busy,
    }
}

fn script(mode: Mode, scenario: Scenario) -> Vec<Event> {
    use Scenario::*;
    let mut events = vec![
        event(0, 0, "接收任务，分配唯一执行位", 0),
        event(3, 0, "两份提案均限定为 units.py", 0),
    ];
    match mode {
        Mode::B => events.extend([
            event(6, 1, "主控提交一次性票号", 328),
            event(9, 1, "收到 accepted，派发回合退出", 116),
            event(12, 2, "审计通过，子 Agent 读取副本", 608),
            event(16, 2, "子 Agent 修改数量边界", 853),
        ]),
        Mode::A => events.extend([
            event(6, 1, "Codex 只读分析数量边界", 864),
            event(9, 1, "提交候选内容，生成回合退出", 732),
            event(12, 2, "写入器核对一次性许可", 0),
            event(16, 2, "写入临时副本中的 units.py", 0),
        ]),
    }
    if scenario == Cancel {
        events.extend([
            Event {
                status: Status::Cancelling,
                ..event(19, 2, "收到取消，撤销许可并等待退出", 0)
            },
            Event {
                status: Status::Cancelled,
                ..event(23, 2, "忽略迟到结果，释放执行位", 0)
            },
        ]);
        return events;
    }
    events.push(event(20, 2, "写入者退出，宿主核对候选文件", 0));
    if scenario == Mismatch {
        events.push(Event {
            status: Status::Blocked,
            ..event(23, 2, "候选摘要不符，隔离任务并停止", 0)
        });
        return events;
    }
    events.push(match mode {
        Mode::B => event(23, 3, "核验通过，主动唤醒只读主控", 264),
        Mode::A => event(23, 3, "封存候选，开启独立复核", 264),
    });
    events.extend([
        event(27, 3, "新会话核对差异与公开测试", 596),
        event(31, 4, "监督器独立验收并核对凭证", 0),
        Event {
            status: Status::Done,
            ..event(35, 4, "签发回执，释放执行位", 0)
        },
    ]);
    events
}

pub struct Demo {
    pub mode: Mode,
    pub scenario: Scenario,
    pub playing: bool,
    pub speed: u32,
    pub repeat: bool,
    events: Vec<Event>,
    elapsed: Duration,
}

impl Demo {
    pub fn new(mode: Mode, scenario: Scenario) -> Self {
        Self {
            mode,
            scenario,
            playing: true,
            repeat: true,
            speed: 1,
            events: script(mode, scenario),
            elapsed: Duration::ZERO,
        }
    }

    pub fn select(&mut self, mode: Mode, scenario: Scenario) {
        self.events = script(mode, scenario);
        self.mode = mode;
        self.scenario = scenario;
        self.restart();
    }

    pub fn restart(&mut self) {
        self.elapsed = Duration::ZERO;
        self.playing = true;
    }

    pub fn duration(&self) -> u64 {
        self.events.last().unwrap().at
    }

    pub fn seconds(&self) -> u64 {
        self.elapsed.as_secs().min(self.duration())
    }

    pub fn progress(&self) -> f32 {
        (self.elapsed.as_secs_f32() / self.duration() as f32).min(1.)
    }

    pub fn history(&self) -> &[Event] {
        &self.events[..self.events.partition_point(|e| e.at <= self.seconds())]
    }

    pub fn current(&self) -> Event {
        *self.history().last().unwrap()
    }

    pub fn snapshot(&self) -> Snapshot {
        let e = self.current();
        Snapshot {
            status: e.status,
            node: Some(e.node),
            hint: Some(e.title),
            running: matches!(e.status, Status::Busy | Status::Cancelling),
            task: Some(("DEMO".into(), self.mode)),
            ..Default::default()
        }
    }

    pub fn stage_seconds(&self, node: usize) -> Option<u64> {
        let history = self.history();
        let start = history.iter().find(|e| e.node == node)?.at;
        let end = history
            .iter()
            .find(|e| e.node > node)
            .map_or(self.seconds(), |e| e.at);
        Some(end - start)
    }

    pub fn tokens(&self, node: Option<usize>) -> u32 {
        self.history()
            .iter()
            .filter(|e| node.is_none_or(|n| n == e.node))
            .map(|e| e.tokens)
            .sum()
    }

    pub fn step(&mut self, forward: bool) {
        let i = self.history().len() - 1;
        let next = if forward {
            (i + 1).min(self.events.len() - 1)
        } else {
            i.saturating_sub(1)
        };
        self.seek(self.events[next].at);
    }

    pub fn seek(&mut self, second: u64) {
        self.elapsed = Duration::from_secs(second.min(self.duration()));
        self.playing = false;
    }

    pub fn toggle(&mut self) {
        if !self.playing && self.seconds() == self.duration() {
            self.restart();
        } else {
            self.playing = !self.playing;
        }
    }

    pub fn advance(&mut self, delta: Duration) {
        if !self.playing {
            return;
        }
        self.elapsed += delta * self.speed;
        if self.seconds() == self.duration() {
            if !self.repeat {
                self.playing = false;
            } else if self.elapsed.as_secs() >= self.duration() + 5 {
                self.restart();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_verified_success_reaches_review_and_receipt() {
        for mode in [Mode::A, Mode::B] {
            for scenario in [Scenario::Success, Scenario::Cancel, Scenario::Mismatch] {
                let mut demo = Demo::new(mode, scenario);
                demo.repeat = false;
                for _ in 0..40 {
                    let frame = demo.snapshot();
                    assert_eq!(frame.running, demo.seconds() < demo.duration());
                    assert_eq!(frame.pending, 0);
                    let stage_time: u64 = (0..5).filter_map(|n| demo.stage_seconds(n)).sum();
                    assert_eq!(stage_time, demo.seconds());
                    assert_eq!(
                        demo.tokens(None),
                        (0..5).map(|n| demo.tokens(Some(n))).sum::<u32>()
                    );
                    demo.advance(Duration::from_secs(1));
                }
                let success = scenario == Scenario::Success;
                assert!(!demo.playing);
                assert_eq!(demo.current().status == Status::Done, success);
                assert_eq!(demo.history().iter().any(|e| e.node >= 3), success);
                assert_eq!(
                    demo.history()
                        .iter()
                        .filter(|e| e.title.contains("唤醒"))
                        .count(),
                    usize::from(success && mode == Mode::B)
                );
                assert!(
                    demo.history()
                        .windows(2)
                        .all(|w| w[0].at < w[1].at && w[0].node <= w[1].node)
                );
            }
        }
    }

    #[test]
    fn cancellation_keeps_the_slot_until_exit_and_never_reaches_review() {
        let mut demo = Demo::new(Mode::B, Scenario::Cancel);
        demo.seek(19);
        assert_eq!(demo.snapshot().status, Status::Cancelling);
        assert!(demo.snapshot().running);
        demo.step(true);
        assert_eq!(demo.snapshot().status, Status::Cancelled);
        assert!(!demo.snapshot().running);
        demo.step(true);
        assert_eq!(demo.snapshot().node, Some(2));
        demo.toggle();
        assert_eq!(demo.history().len(), 1);
        assert!(demo.playing);
    }

    #[test]
    fn stepping_pauses_and_rewinds_metrics_then_resets() {
        let mut demo = Demo::new(Mode::B, Scenario::Success);
        demo.speed = 2;
        demo.advance(Duration::from_secs(6));
        assert_eq!(demo.current().node, 2);
        demo.step(false);
        demo.advance(Duration::from_secs(30));
        assert_eq!(demo.seconds(), 9);
        assert_eq!(demo.tokens(Some(2)), 0);
        demo.step(true);
        assert_eq!(demo.seconds(), 12);
        demo.select(Mode::A, Scenario::Cancel);
        assert_eq!(demo.history().len(), 1);
        assert_eq!(demo.tokens(None), 0);
        demo.advance(Duration::from_secs(12));
        assert_eq!(demo.current().status, Status::Cancelled);
        demo.advance(Duration::from_secs(2));
        assert_eq!(demo.seconds(), 0);
        assert!(demo.playing);
    }
}
