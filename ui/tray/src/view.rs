#[cfg(feature = "visual-tests")]
pub mod visual;

use crate::{
    demo::{Demo, Scenario},
    feed::Feed,
    monitor::{Mode, Snapshot, Status},
};
use gpui_kit::{
    assets::IconName,
    component::{Icon, Sizable, spinner::Spinner, tooltip::Tooltip},
    prelude::FluentBuilder,
    *,
};
use std::{
    cell::RefCell,
    rc::Rc,
    time::{Duration, Instant},
};

pub struct Dashboard {
    current: Rc<RefCell<Feed>>,
    preview: Mode,
    demo: Option<Demo>,
    pinned: Option<usize>,
    dark: Option<bool>,
    observed: Observed,
}

// Prefer host events. Old installations only expose the changes seen by this panel.
#[derive(Default)]
struct Observed {
    last: Option<Snapshot>,
    since: Option<Instant>,
    events: Vec<(u64, String)>,
}

impl Observed {
    fn record(&mut self, s: &Snapshot) {
        if self.last.as_ref() == Some(s) {
            return;
        }
        if self.last.as_ref().is_none_or(|p| {
            p.window != s.window
                || p.task != s.task
                || p.running != s.running && s.running
                || p.activity.is_some() != s.activity.is_some()
        }) || s.task.is_none()
        {
            self.events.clear();
            self.since = Some(Instant::now());
        }
        if let Some(a) = &s.activity {
            self.events = a
                .events
                .iter()
                .enumerate()
                .map(|(i, e)| {
                    let name = if e.stage == superloop_contracts::monitor::Stage::Scope
                        && s.task.as_ref().is_some_and(|(_, mode)| *mode == Mode::B)
                    {
                        if i > 0 && a.events[i - 1].part == e.part {
                            "核对第二份范围提案"
                        } else {
                            "核对第一份范围提案"
                        }
                    } else {
                        crate::monitor::title(e.stage)
                    };
                    let label = if a.parts > 1 {
                        format!("{} · {name}", e.part)
                    } else {
                        name.to_owned()
                    };
                    (e.at_ms / 1000, label)
                })
                .collect();
            if s.delivery.is_some() {
                self.events.push((
                    s.elapsed_ms.unwrap_or(0) / 1000,
                    s.delivery_label().to_owned(),
                ));
            }
            if s.status != Status::Busy || s.closing || s.paused_after {
                self.events
                    .push((s.elapsed_ms.unwrap_or(0) / 1000, description(s)));
            }
            self.last = Some(s.clone());
            return;
        }
        let label = description(s);
        if self.events.last().is_none_or(|(_, v)| *v != label) {
            if self.events.len() == 32 {
                self.events.remove(0);
            }
            self.events
                .push((self.since.unwrap().elapsed().as_secs(), label));
        }
        self.last = Some(s.clone());
    }
}

struct Palette {
    surface: Hsla,
    card: Hsla,
    line: Hsla,
    ink: Hsla,
    sub: Hsla,
    teal: Hsla,
    ice: Hsla,
    wash: Hsla,
    amber: Hsla,
    iris: Hsla,
    red: Hsla,
    solid: Hsla,
}

impl Palette {
    fn new(dark: bool) -> Self {
        let color = |light, night| Hsla::from(rgb(if dark { night } else { light }));
        Self {
            surface: color(0xf4f6f8, 0x171a20),
            card: color(0xffffff, 0x22262e),
            line: color(0xdde3e9, 0x383e49),
            ink: color(0x182536, 0xf1f4fa),
            sub: color(0x5c6c80, 0xabb6c7),
            teal: color(0x007566, 0x63dfc3),
            ice: color(0xe4f6f1, 0x183d38),
            wash: color(0xedf1f5, 0x2e3440),
            amber: color(0x995400, 0xffbf6d),
            iris: color(0x5856b6, 0xb5aaff),
            red: color(0xb63840, 0xff929a),
            solid: color(0xffffff, 0x102924),
        }
    }

    fn accent(&self, status: Status) -> Hsla {
        match status {
            Status::Blocked | Status::Unknown => self.red,
            Status::Cancelled | Status::Cancelling | Status::Paused => self.amber,
            Status::Stopped | Status::Older | Status::Ready | Status::Loading => self.sub,
            _ => self.teal,
        }
    }
}

struct Step {
    actor: &'static str,
    role: &'static str,
    detail: &'static str,
    edge: &'static str,
    model: Option<&'static str>,
    access: &'static str,
    context: &'static str,
    icon: IconName,
}

fn steps(mode: Mode) -> [Step; 5] {
    let codex = Some("GPT-5.4");
    let (prepare, write) = match mode {
        Mode::B => (
            Step {
                actor: "Codex",
                role: "主控派发",
                icon: IconName::Send,
                detail: "在空目录提交一次性票号",
                edge: "异步受理 · 派发回合退出",
                model: codex,
                access: "仅 workbuddy_execute",
                context: "一次性票号 · 禁用 Shell",
            },
            Step {
                actor: "CodeBuddy",
                role: "子 Agent",
                icon: IconName::CodeXml,
                detail: "在临时副本内编辑指定文件",
                edge: "核验作者退出和候选文件",
                model: Some("DeepSeek V4.1 Flash"),
                access: "Read / Edit · 仅 units.py",
                context: "临时副本 · 不继承主控对话",
            },
        ),
        Mode::A => (
            Step {
                actor: "Codex",
                role: "生成候选",
                icon: IconName::Bot,
                detail: "只读分析，生成目标文件内容",
                edge: "提交候选内容",
                model: codex,
                access: "只读 · 无写入权",
                context: "任务说明与目标文件",
            },
            Step {
                actor: "写入器",
                role: "授权写入",
                icon: IconName::FilePenLine,
                detail: "消费一次性许可，写入临时副本",
                edge: "写入者退出 · 封存候选",
                model: None,
                access: "一次性写入指定文件",
                context: "候选内容与临时副本",
            },
        ),
    };
    [
        Step {
            actor: "Superloop",
            role: "收件与定界",
            icon: IconName::Layers,
            detail: "核对两份范围提案，分配执行位",
            edge: "确认编辑范围",
            model: None,
            access: "受理任务 · 约束可写范围",
            context: "任务要求与两份范围提案",
        },
        prepare,
        write,
        Step {
            actor: "Codex",
            role: "只读复核",
            icon: IconName::ScanSearch,
            detail: "新会话检查实际差异和公开测试",
            edge: "提交复核结果",
            model: codex,
            access: if mode == Mode::B {
                "仅公开材料 · 无命令权限"
            } else {
                "只读复核 · 禁止委派"
            },
            context: "差异与公开测试 · 无作者对话",
        },
        Step {
            actor: "Superloop",
            role: "独立验收",
            icon: IconName::ShieldCheck,
            detail: "核对凭证和测试结果，签发回执",
            edge: "",
            model: None,
            access: "独立测试 · 签发交付回执",
            context: "封存的候选文件与凭证",
        },
    ]
}

fn description(s: &Snapshot) -> String {
    if s.closing {
        return "正在关闭收件窗口".into();
    }
    if s.paused_after {
        return "当前步骤结束后暂停".into();
    }
    match s.status {
        Status::Busy => {
            let part = s
                .step
                .map(|(i, n)| format!("组件 {i}/{n} · "))
                .unwrap_or_default();
            return format!(
                "{part}{}",
                s.hint.unwrap_or(match s.node {
                    Some(3) => "复核候选文件",
                    Some(4) => "独立验收与交付",
                    _ => "准备执行环境",
                })
            );
        }
        Status::Done => "已收到交付回执，执行位已释放",
        Status::Cancelled => "已取消，未签发成功回执",
        Status::Loading => "正在读取本机状态，仍可离线演示",
        Status::Ready => "后台服务未启动，可离线预览流程",
        Status::Older => "已切换版本，请打开对应版本托盘",
        Status::Unknown => "无法确认当前窗口，已隐藏进度",
        Status::Blocked => "任务已隔离，等待人工复核",
        Status::Waiting if s.task.is_some() => "已受理，正在等待执行位",
        _ => s.status.label(),
    }
    .to_owned()
}

fn icon(name: IconName, size: f32, color: Hsla) -> Icon {
    Icon::new(name).with_size(px(size)).text_color(color)
}

fn text(value: impl Into<SharedString>, size: f32, color: Hsla) -> Div {
    div()
        .text_size(px(size))
        .line_height(px(size + 6.))
        .text_color(color)
        .child(value.into())
}

fn bold(value: impl Into<SharedString>, size: f32, color: Hsla) -> Div {
    text(value, size, color).font_weight(FontWeight::SEMIBOLD)
}

fn row(gap: f32) -> Div {
    div().flex().items_center().gap(px(gap))
}

fn col(gap: f32) -> Div {
    div().flex().flex_col().gap(px(gap))
}

fn clock(sec: u64) -> String {
    format!("{:02}:{:02}", sec / 60, sec % 60)
}

fn token_count(tokens: impl Into<u64>) -> String {
    let tokens = tokens.into();
    if tokens >= 1_000_000 {
        format!(
            "{},{:03},{:03}",
            tokens / 1_000_000,
            tokens / 1000 % 1000,
            tokens % 1000
        )
    } else if tokens >= 1000 {
        format!("{},{:03}", tokens / 1000, tokens % 1000)
    } else {
        tokens.to_string()
    }
}

fn segment(
    id: &'static str,
    label: &'static str,
    selected: bool,
    c: &Palette,
    cx: &mut Context<Dashboard>,
    click: impl Fn(&mut Dashboard) + 'static,
) -> AnyElement {
    let hover = c.line;
    row(5.)
        .id(id)
        .h(px(30.))
        .px(px(12.))
        .rounded(px(7.))
        .justify_center()
        .cursor_pointer()
        .when(selected, |d| d.bg(c.card).shadow_sm())
        .when(!selected, |d| d.hover(move |s| s.bg(hover)))
        .active(move |s| s.opacity(0.72))
        .child(bold(label, 12., if selected { c.teal } else { c.sub }))
        .on_click(cx.listener(move |this, _, _, cx| {
            click(this);
            cx.notify();
        }))
        .test_support()
        .into_any_element()
}

fn group(c: &Palette) -> Div {
    row(2.).p(px(3.)).bg(c.wash).rounded(px(10.))
}

fn tool(
    id: &'static str,
    name: IconName,
    tip: &'static str,
    c: &Palette,
    cx: &mut Context<Dashboard>,
    click: impl Fn(&mut Dashboard) + 'static,
) -> Stateful<Div> {
    let hover = c.wash;
    row(0.)
        .id(id)
        .size(px(36.))
        .rounded(px(9.))
        .justify_center()
        .cursor_pointer()
        .hover(move |s| s.bg(hover))
        .active(|s| s.opacity(0.6))
        .child(icon(name, 17., c.ink))
        .tooltip(move |window, cx| Tooltip::new(tip).build(window, cx))
        .on_click(cx.listener(move |this, _, _, cx| {
            click(this);
            cx.notify();
        }))
}

fn metric(label: &'static str, value: String, c: &Palette) -> Div {
    col(4.)
        .w(px(89.))
        .flex_shrink_0()
        .child(text(label, 12., c.sub))
        .child(bold(value, 17., c.ink).font_family("Menlo"))
}

fn line(c: &Palette) -> Div {
    div().w_full().h(px(1.)).flex_shrink_0().bg(c.line)
}

impl Dashboard {
    pub fn new(current: Rc<RefCell<Feed>>, cx: &mut Context<Self>) -> Self {
        cx.spawn(async move |this, cx| {
            let mut then = Instant::now();
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                let now = Instant::now();
                if this
                    .update(cx, |this, cx| {
                        if let Some(demo) = &mut this.demo
                            && demo.playing
                        {
                            demo.advance(now - then);
                            cx.notify();
                        }
                    })
                    .is_err()
                {
                    break;
                }
                then = now;
            }
        })
        .detach();
        let demo = current.borrow().read_generation().is_none();
        Self {
            current,
            preview: Mode::B,
            demo: demo.then(|| Demo::new(Mode::B, Scenario::Success)),
            pinned: None,
            dark: None,
            observed: Observed::default(),
        }
    }

    fn source(&mut self, offline: bool) {
        if self.demo.is_some() == offline {
            return;
        }
        self.current.borrow_mut().select(offline);
        self.demo = offline.then(|| Demo::new(self.preview, Scenario::Success));
        self.pinned = None;
        self.observed = Observed::default();
    }

    fn route(&mut self, mode: Mode) {
        if let Some(demo) = &mut self.demo {
            if mode != demo.mode {
                demo.select(mode, demo.scenario);
            }
        } else {
            self.preview = mode;
        }
        self.pinned = None;
    }

    // Build a separate display value. The real snapshot belongs to the monitor.
    fn snapshot(&mut self) -> Snapshot {
        if let Some(d) = &self.demo {
            d.snapshot()
        } else {
            let s = self.current.borrow().snapshot();
            if self
                .observed
                .last
                .as_ref()
                .is_some_and(|p| p.window != s.window || p.task != s.task)
            {
                self.pinned = None;
            }
            self.observed.record(&s);
            s
        }
    }

    fn state_label(&self, s: &Snapshot) -> &'static str {
        match s.status {
            Status::Busy if self.demo.as_ref().is_some_and(|d| !d.playing) => "演示暂停",
            Status::Blocked if self.demo.is_some() => "已隔离",
            Status::Cancelling => "回收中",
            _ => s.status.label(),
        }
    }

    fn header(&self, dark: bool, c: &Palette, cx: &mut Context<Self>) -> Div {
        let offline = self.demo.is_some();
        let hover = c.wash;
        row(12.)
            .h(px(56.))
            .px(px(18.))
            .pl(px(94.))
            .flex_shrink_0()
            .bg(c.card)
            .border_b_1()
            .border_color(c.line)
            .child(
                row(8.)
                    .flex_1()
                    .h_full()
                    .on_mouse_down(MouseButton::Left, |_, window, _| window.start_window_move())
                    .child(icon(IconName::Workflow, 20., c.teal))
                    .child(bold("Superloop", 17., c.ink)),
            )
            .child(
                group(c)
                    .child(segment("live", "实时监控", !offline, c, cx, |v| {
                        v.source(false)
                    }))
                    .child(segment("demo", "离线演示", offline, c, cx, |v| {
                        v.source(true)
                    })),
            )
            .child(
                tool(
                    "theme",
                    if dark { IconName::Sun } else { IconName::Moon },
                    if dark {
                        "切换到浅色"
                    } else {
                        "切换到深色"
                    },
                    c,
                    cx,
                    move |v| v.dark = Some(!dark),
                )
                .test_support(),
            )
            .child(div().w(px(1.)).h(px(18.)).bg(c.line))
            .child(
                row(5.)
                    .id("quit")
                    .rounded(px(8.))
                    .h(px(34.))
                    .px(px(8.))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover))
                    .child(icon(IconName::Power, 14., c.sub))
                    .child(text("退出托盘", 12., c.sub))
                    .on_click(|_, _, cx| cx.quit()),
            )
    }

    fn summary(&self, s: &Snapshot, c: &Palette) -> Div {
        let (title, detail) = if let Some(d) = &self.demo {
            (
                "修正数量汇总的边界条件".to_string(),
                d.current().title.to_owned(),
            )
        } else {
            let name = s
                .task
                .as_ref()
                .map_or("暂无执行任务".into(), |(id, _)| format!("任务 {id}"));
            (name, description(s))
        };
        let missing = matches!(
            s.status,
            Status::Loading | Status::Older | Status::Unknown | Status::Blocked
        ) && s.task.is_none();
        let value = |n: usize| {
            if missing {
                "—".to_owned()
            } else {
                n.to_string()
            }
        };
        let slots = if missing {
            "—"
        } else if s.running {
            "1 / 1"
        } else {
            "0 / 1"
        };
        let color = c.accent(s.status);
        let metrics = row(16.).child(metric("执行位", slots.into(), c));
        let metrics = if let Some(d) = &self.demo {
            metrics
                .child(metric("模拟耗时", clock(d.seconds()), c))
                .child(metric("模拟 Token", token_count(d.tokens(None)), c))
        } else if s.activity.is_some() || s.settled_tokens.is_some() {
            let tokens = s.settled_tokens.or_else(|| s.activity.as_ref()?.measured());
            metrics
                .child(metric(
                    "执行耗时",
                    s.elapsed_ms.map_or("—".into(), |t| clock(t / 1000)),
                    c,
                ))
                .child(metric(
                    "核准 Token",
                    tokens.map_or("—".into(), token_count),
                    c,
                ))
                .when_some(
                    s.activity
                        .as_ref()
                        .and_then(|a| a.held_tokens)
                        .filter(|n| *n > 0),
                    |row, n| row.child(metric("预留 Token", token_count(n), c)),
                )
        } else {
            metrics
                .child(metric("排队", value(s.pending), c))
                .child(metric("已交付", value(s.completed), c))
        };
        row(12.)
            .h(px(92.))
            .flex_shrink_0()
            .child(
                col(6.)
                    .flex_1()
                    .min_w_0()
                    .child(
                        row(12.).child(bold(title, 20., c.ink)).child(
                            row(6.)
                                .rounded_full()
                                .bg(if color == c.teal { c.ice } else { c.wash })
                                .px(px(10.))
                                .py(px(3.))
                                .child(div().size(px(6.)).rounded_full().bg(color))
                                .child(bold(self.state_label(s), 12., color)),
                        ),
                    )
                    .child(text(detail, 13., c.sub).truncate()),
            )
            .child(metrics)
    }

    fn card(
        &self,
        i: usize,
        step: &Step,
        s: &Snapshot,
        c: &Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let done = s.completed_stage(i);
        let delegated = s.task.as_ref().is_some_and(|(_, mode)| *mode == Mode::B);
        let focus = !done && s.node == Some(i);
        let stopped = matches!(
            s.status,
            Status::Cancelled | Status::Cancelling | Status::Blocked | Status::Stopped
        );
        let playing = self.demo.as_ref().is_none_or(|d| d.playing);
        let color = if done {
            c.teal
        } else if focus {
            c.accent(s.status)
        } else {
            c.sub
        };
        let selected = self.pinned == Some(i);
        let border = if selected {
            c.iris
        } else if focus {
            color
        } else {
            c.line
        };
        let tile = if focus {
            color
        } else if done {
            c.ice
        } else {
            c.wash
        };
        let marker = if done {
            row(6.).child(icon(IconName::CircleCheck, 17., c.teal))
        } else if focus {
            let mark = if s.status == Status::Busy && playing {
                Spinner::new()
                    .with_size(px(15.))
                    .color(color)
                    .into_any_element()
            } else {
                icon(
                    if stopped {
                        IconName::CircleAlert
                    } else {
                        IconName::CirclePause
                    },
                    16.,
                    color,
                )
                .into_any_element()
            };
            row(5.)
                .child(mark)
                .child(bold(self.state_label(s), 12., color))
        } else {
            row(0.).child(text(
                if s.node.is_some_and(|n| i < n) {
                    "未确认".to_owned()
                } else if stopped && s.node.is_some() {
                    "未执行".to_owned()
                } else if s.running && s.node.is_some() {
                    "待执行".into()
                } else {
                    format!("0{}", i + 1)
                },
                12.,
                c.sub,
            ))
        };
        let label = self
            .demo
            .as_ref()
            .and_then(|d| d.stage_seconds(i))
            .or_else(|| s.stage_seconds(i));
        let hover = if focus || selected {
            border
        } else {
            c.sub.opacity(0.55)
        };
        let row = row(11.)
            .id(("step", i))
            .h(px(66.))
            .px(px(14.))
            .rounded(px(12.))
            .border_1()
            .border_color(border)
            .bg(if focus && color == c.teal {
                c.ice
            } else {
                c.card
            })
            .cursor_pointer()
            .hover(move |s| s.border_color(hover))
            .active(|s| s.opacity(0.85))
            .on_click(cx.listener(move |v, _, _, cx| {
                v.pinned = if v.pinned == Some(i) { None } else { Some(i) };
                cx.notify();
            }))
            .child(
                div()
                    .size(px(36.))
                    .rounded(px(10.))
                    .bg(tile)
                    .flex()
                    .items_center()
                    .justify_center()
                    .flex_shrink_0()
                    .child(icon(step.icon, 19., if focus { c.solid } else { color })),
            )
            .child(
                col(3.)
                    .flex_1()
                    .min_w_0()
                    .child(
                        row(9.)
                            .child(bold(step.actor, 15., c.ink))
                            .child(text(step.role, 12., c.sub)),
                    )
                    .child(text(step.detail, 12., c.sub).truncate()),
            )
            .when_some(label, |d, secs| {
                d.child(text(format!("{secs}s"), 12., c.sub).font_family("Menlo"))
            })
            .child(marker.flex_shrink_0());
        let edge_color = if done { c.teal } else { c.sub };
        col(0.)
            .flex_shrink_0()
            .child(row.test_support())
            .when(i < 4, |d| {
                d.child(
                    div()
                        .flex()
                        .items_center()
                        .pl(px(25.))
                        .h(px(28.))
                        .gap(px(18.))
                        .child(icon(IconName::ArrowDown, 16., edge_color))
                        .child(text(
                            if i == 2 && delegated {
                                s.delivery_label()
                            } else if focus && stopped {
                                "交接中止"
                            } else {
                                step.edge
                            },
                            12.,
                            edge_color,
                        )),
                )
            })
    }

    fn flow(
        &self,
        steps: &[Step],
        mode: Mode,
        s: &Snapshot,
        c: &Palette,
        cx: &mut Context<Self>,
    ) -> Div {
        let choices = if self.demo.is_some() || s.task.is_none() {
            group(c)
                .child(segment("direct", "A 直接", mode == Mode::A, c, cx, |v| {
                    v.route(Mode::A)
                }))
                .child(segment(
                    "delegate",
                    "B 委派",
                    mode == Mode::B,
                    c,
                    cx,
                    |v| v.route(Mode::B),
                ))
        } else {
            bold(
                if mode == Mode::A {
                    "A · 直接开发"
                } else {
                    "B · 异步委派"
                },
                12.,
                c.teal,
            )
        };
        col(10.)
            .flex_1()
            .min_w_0()
            .child(
                row(8.)
                    .h(px(36.))
                    .justify_between()
                    .child(bold("Agent 执行流程", 15., c.ink))
                    .child(choices),
            )
            .child(
                col(0.).children(
                    steps
                        .iter()
                        .enumerate()
                        .map(|(i, step)| self.card(i, step, s, c, cx)),
                ),
            )
    }

    fn inspector(&self, steps: &[Step], s: &Snapshot, c: &Palette, cx: &mut Context<Self>) -> Div {
        let i = self
            .pinned
            .or(s.node)
            .unwrap_or(if s.status == Status::Done { 4 } else { 0 });
        let step = &steps[i];
        let field = |name, value: String| {
            row(8.)
                .child(text(name, 12., c.sub).w(px(64.)).flex_shrink_0())
                .child(text(value, 13., c.ink).truncate())
        };
        let measured = s.stage_events(i).filter_map(|e| e.model).last();
        let model = match (step.model, &self.demo) {
            (_, None) if measured.is_some() => measured.unwrap().label().to_owned(),
            (_, None) if i == 0 && s.activity.is_some() => "未上报".to_owned(),
            (None, _) => "本地规则".to_owned(),
            (Some(m), Some(_)) => format!("{m} · 模拟"),
            _ => "未上报".to_owned(),
        };
        let usage = if let Some(d) = &self.demo {
            d.stage_seconds(i).map_or("尚未执行".into(), |secs| {
                format!(
                    "{}   ·   {} Token",
                    clock(secs),
                    token_count(d.tokens(Some(i)))
                )
            })
        } else if let Some(sec) = s.stage_seconds(i) {
            let tokens = s
                .stage_events(i)
                .filter_map(|e| e.tokens)
                .reduce(|a, b| a + b);
            let usage = match tokens {
                Some(n) => format!("{} Token", token_count(n)),
                None if i != 0 && step.model.is_none() => "本地执行".to_owned(),
                None => "用量未上报".to_owned(),
            };
            format!("{}   ·   {usage}", clock(sec))
        } else {
            "未上报".to_owned()
        };
        let pinned = self.pinned.is_some();
        let hover = c.wash;
        let heading = row(8.)
            .justify_between()
            .h(px(36.))
            .child(bold("节点详情", 15., c.ink))
            .child(
                row(5.)
                    .id("follow")
                    .h(px(30.))
                    .rounded(px(7.))
                    .px(px(7.))
                    .child(icon(
                        if pinned {
                            IconName::CornerDownRight
                        } else {
                            IconName::Radio
                        },
                        14.,
                        if pinned { c.iris } else { c.sub },
                    ))
                    .child(text(
                        if pinned {
                            "恢复跟随"
                        } else if s.node.is_none() {
                            "点击卡片查看"
                        } else {
                            "跟随流程"
                        },
                        12.,
                        if pinned { c.iris } else { c.sub },
                    ))
                    .when(pinned, |d| {
                        d.cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.pinned = None;
                                cx.notify();
                            }))
                    })
                    .test_support(),
            );
        let details = col(10.)
            .p(px(16.))
            .bg(c.card)
            .border_1()
            .border_color(c.line)
            .rounded(px(12.))
            .child(
                row(8.)
                    .child(icon(step.icon, 18., c.teal))
                    .child(bold(step.actor, 15., c.ink))
                    .child(text(step.role, 13., c.sub)),
            )
            .child(line(c))
            .child(field("模型", model))
            .child(field("权限", step.access.into()))
            .child(field("上下文", step.context.into()))
            .child(field(
                if self.demo.is_some() {
                    "模拟用量"
                } else {
                    "耗时用量"
                },
                usage,
            ));
        col(10.)
            .w(relative(0.424))
            .min_w_0()
            .child(heading)
            .child(details)
            .child(self.timeline(s, c, cx))
    }

    fn timeline(&self, s: &Snapshot, c: &Palette, cx: &mut Context<Self>) -> Div {
        let entries: Vec<_> = match &self.demo {
            Some(d) => d.history().iter().rev().map(|e| (e.at, e.title)).collect(),
            None => self
                .observed
                .events
                .iter()
                .rev()
                .map(|(t, n)| (*t, n.as_str()))
                .collect(),
        };
        let accent = c.accent(s.status);
        let count = entries.len();
        col(10.)
            .flex_1()
            .min_h_0()
            .p(px(16.))
            .pb(px(9.))
            .bg(c.card)
            .rounded(px(12.))
            .border_1()
            .border_color(c.line)
            .child(
                row(6.)
                    .justify_between()
                    .child(row(7.).child(icon(IconName::Clock, 16., c.sub)).child(bold(
                        "事件时间线",
                        14.,
                        c.ink,
                    )))
                    .child(text(
                        if self.demo.is_some() {
                            format!("{count} 条 · 点击回看")
                        } else {
                            if s.activity.is_some() {
                                format!("{count} 条 · 本次执行")
                            } else {
                                "本次观察".to_owned()
                            }
                        },
                        12.,
                        c.sub,
                    )),
            )
            .child(line(c))
            .child(
                col(0.)
                    .id("events")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(entries.into_iter().enumerate().map(|(n, (at, title))| {
                        let current = n == 0;
                        let dot = if current { accent } else { c.sub };
                        let hover = c.wash;
                        row(10.)
                            .id(("event", n))
                            .when(self.demo.is_some(), |d| {
                                d.cursor_pointer()
                                    .rounded(px(5.))
                                    .hover(move |s| s.bg(hover))
                                    .on_click(cx.listener(move |v, _, _, cx| {
                                        if let Some(d) = &mut v.demo {
                                            d.seek(at);
                                            v.pinned = None;
                                        }
                                        cx.notify();
                                    }))
                            })
                            .min_h(px(32.))
                            .flex_shrink_0()
                            .child(
                                text(clock(at), 12., if current { accent } else { c.sub })
                                    .font_family("Menlo")
                                    .flex_shrink_0(),
                            )
                            .child(
                                col(0.)
                                    .items_center()
                                    .flex_shrink_0()
                                    .child(
                                        div().w(px(1.)).h(px(12.)).when(!current, |d| d.bg(c.line)),
                                    )
                                    .child(div().size(px(7.)).rounded_full().bg(dot))
                                    .child(
                                        div()
                                            .w(px(1.))
                                            .h(px(13.))
                                            .when(n + 1 < count, |d| d.bg(c.line)),
                                    ),
                            )
                            .child(
                                text(title.to_owned(), 12., if current { accent } else { c.ink })
                                    .flex_1()
                                    .when(current, |d| d.font_weight(FontWeight::SEMIBOLD)),
                            )
                            .test_support()
                    }))
                    .test_support(),
            )
    }

    fn footer(&self, s: &Snapshot, c: &Palette, cx: &mut Context<Self>) -> Div {
        let base = col(0.)
            .flex_shrink_0()
            .bg(c.card)
            .border_t_1()
            .border_color(c.line);
        let Some(d) = &self.demo else {
            let bg = c.teal;
            return base.child(
                row(8.)
                    .px(px(22.))
                    .h(px(77.))
                    .child(icon(IconName::LockKeyhole, 15., c.teal))
                    .child(
                        text(
                            if s.activity.is_some() || s.settled_tokens.is_some() {
                                format!(
                                    "只读监控   ·   单执行位   ·   排队 {}   ·   已交付 {}",
                                    s.pending, s.completed
                                )
                            } else {
                                "只读监控   ·   单执行位   ·   每 800 ms 刷新".to_owned()
                            },
                            12.,
                            c.sub,
                        )
                        .flex_1(),
                    )
                    .child(
                        row(7.)
                            .id("start-demo")
                            .h(px(38.))
                            .px(px(16.))
                            .rounded(px(10.))
                            .cursor_pointer()
                            .bg(bg)
                            .hover(|s| s.opacity(0.88))
                            .child(icon(IconName::Play, 15., c.solid))
                            .child(bold("演示完整流程", 13., c.solid))
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.source(true);
                                cx.notify();
                            }))
                            .test_support(),
                    ),
            );
        };
        let scenario = |id, title, scenario, cx: &mut Context<Self>| {
            segment(id, title, d.scenario == scenario, c, cx, move |v| {
                if let Some(d) = &mut v.demo {
                    d.select(d.mode, scenario);
                    v.pinned = None;
                }
            })
        };
        let hover = c.wash;
        let button = |id, name, tip, cx: &mut Context<Self>, f: fn(&mut Demo)| {
            tool(id, name, tip, c, cx, move |v| {
                if let Some(d) = &mut v.demo {
                    f(d);
                }
            })
        };
        let player = row(3.)
            .child(
                button("reset", IconName::RotateCcw, "从头播放", cx, Demo::restart).test_support(),
            )
            .child(
                button("prev", IconName::StepBack, "上一事件", cx, |d| {
                    d.step(false)
                })
                .test_support(),
            )
            .child(
                row(0.)
                    .id("play")
                    .size(px(40.))
                    .rounded_full()
                    .bg(c.teal)
                    .cursor_pointer()
                    .justify_center()
                    .hover(|s| s.opacity(0.88))
                    .active(|s| s.opacity(0.75))
                    .child(icon(
                        if d.playing {
                            IconName::Pause
                        } else {
                            IconName::Play
                        },
                        19.,
                        c.solid,
                    ))
                    .tooltip({
                        let tip = if d.playing {
                            "暂停演示"
                        } else {
                            "播放演示"
                        };
                        move |window, cx| Tooltip::new(tip).build(window, cx)
                    })
                    .on_click(cx.listener(|v, _, _, cx| {
                        if let Some(d) = &mut v.demo {
                            d.toggle();
                        }
                        cx.notify();
                    }))
                    .test_support(),
            )
            .child(
                button("next", IconName::StepForward, "下一事件", cx, |d| {
                    d.step(true)
                })
                .test_support(),
            )
            .child(
                button(
                    "repeat",
                    IconName::Repeat,
                    if d.repeat {
                        "关闭循环"
                    } else {
                        "开启循环"
                    },
                    cx,
                    |d| d.repeat = !d.repeat,
                )
                .when(d.repeat, |b| b.bg(c.ice))
                .test_support(),
            )
            .child(
                row(0.)
                    .id("speed")
                    .h(px(36.))
                    .w(px(40.))
                    .justify_center()
                    .rounded(px(8.))
                    .hover(move |s| s.bg(hover))
                    .cursor_pointer()
                    .child(bold(format!("{}×", d.speed), 14., c.ink))
                    .on_click(cx.listener(|v, _, _, cx| {
                        if let Some(d) = &mut v.demo {
                            d.speed = if d.speed == 1 { 2 } else { 1 };
                        }
                        cx.notify();
                    }))
                    .test_support(),
            );
        base.child(
            div()
                .w_full()
                .h(px(3.))
                .bg(c.line)
                .child(div().h_full().w(relative(d.progress())).bg(c.teal)),
        )
        .child(
            row(12.)
                .h(px(74.))
                .px(px(22.))
                .justify_between()
                .child(player)
                .child(
                    text(
                        format!("{} / {}", clock(d.seconds()), clock(d.duration())),
                        12.,
                        c.sub,
                    )
                    .font_family("Menlo"),
                )
                .child(
                    row(8.).child(
                        group(c)
                            .child(scenario("success", "成功", Scenario::Success, cx))
                            .child(scenario("cancel", "取消", Scenario::Cancel, cx))
                            .child(scenario("timeout", "超时", Scenario::Timeout, cx))
                            .child(scenario("host-lost", "失联", Scenario::HostLost, cx))
                            .child(scenario("mismatch", "缺证", Scenario::Mismatch, cx))
                            .when(d.mode == Mode::B, |bar| {
                                bar.child(scenario("resume", "恢复", Scenario::Resume, cx))
                            }),
                    ),
                ),
        )
    }
}

impl Render for Dashboard {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = self.dark.unwrap_or(matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        ));
        let c = Palette::new(dark);
        let s = self.snapshot();
        let mode = s.task.as_ref().map_or(self.preview, |(_, mode)| *mode);
        let steps = steps(mode);
        col(0.)
            .size_full()
            .bg(c.surface)
            .text_color(c.ink)
            .id("panel")
            .overflow_x_scroll()
            .child(
                col(0.)
                    .w_full()
                    .min_w(px(800.))
                    .h_full()
                    .flex_shrink_0()
                    .child(self.header(dark, &c, cx))
                    .child(
                        col(0.)
                            .flex_1()
                            .min_h_0()
                            .id("content")
                            .overflow_y_scroll()
                            .px(px(22.))
                            .pb(px(16.))
                            .child(self.summary(&s, &c))
                            .child(
                                div()
                                    .flex()
                                    .w_full()
                                    .gap(px(20.))
                                    .h(px(488.))
                                    .flex_shrink_0()
                                    .child(self.flow(&steps, mode, &s, &c, cx))
                                    .child(self.inspector(&steps, &s, &c, cx)),
                            ),
                    )
                    .child(self.footer(&s, &c, cx)),
            )
    }
}
