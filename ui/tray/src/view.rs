use crate::monitor::{Mode, Snapshot, Status};
use gpui_kit::{
    assets::IconName,
    component::{
        Icon, Sizable,
        button::{Button, ButtonVariants},
        spinner::Spinner,
    },
    prelude::FluentBuilder,
    *,
};
use std::{cell::RefCell, rc::Rc};

pub struct Dashboard {
    current: Rc<RefCell<Snapshot>>,
    preview: Mode,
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
}

impl Palette {
    fn new(window: &Window) -> Self {
        let dark = matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        let color = |light, night| Hsla::from(rgb(if dark { night } else { light }));
        Self {
            surface: color(0xf5f7f9, 0x171a21),
            card: color(0xffffff, 0x222630),
            line: color(0xdfe4ea, 0x363d49),
            ink: color(0x192435, 0xf2f5fa),
            sub: color(0x59687a, 0xa4afbe),
            teal: color(0x007667, 0x61dec6),
            ice: color(0xe1f6f0, 0x133e39),
            wash: color(0xeff2f6, 0x2c323f),
            amber: color(0x9d5404, 0xffbf6d),
            iris: color(0x5952b7, 0xb4a5ff),
        }
    }
}

struct Step {
    actor: &'static str,
    role: &'static str,
    detail: &'static str,
    edge: &'static str,
    icon: IconName,
}

fn steps(mode: Mode) -> [Step; 5] {
    let (prepare, write) = match mode {
        Mode::B => (
            Step {
                actor: "Codex",
                role: "主控派发",
                detail: "在空目录提交一次性票号",
                edge: "受理票号，启动作者",
                icon: IconName::Send,
            },
            Step {
                actor: "CodeBuddy",
                role: "子 Agent",
                detail: "在临时副本内读取和编辑指定文件",
                edge: "作者退出，核验后唤醒主控",
                icon: IconName::CodeXml,
            },
        ),
        Mode::A => (
            Step {
                actor: "Codex",
                role: "生成候选",
                detail: "只读分析，生成目标文件内容",
                edge: "提交候选内容",
                icon: IconName::Bot,
            },
            Step {
                actor: "写入器",
                role: "授权写入",
                detail: "消费一次性许可，写入临时副本",
                edge: "写入者退出，封存候选",
                icon: IconName::FilePenLine,
            },
        ),
    };
    [
        Step {
            actor: "Superloop",
            role: "收件与定界",
            detail: "核对两份范围提案，分配单执行位",
            edge: "确认编辑范围",
            icon: IconName::Layers,
        },
        prepare,
        write,
        Step {
            actor: "Codex",
            role: "只读复核",
            detail: "新会话检查实际差异和公开测试",
            edge: "提交复核结果",
            icon: IconName::ScanSearch,
        },
        Step {
            actor: "Superloop",
            role: "独立验收",
            detail: "核对凭证和测试结果，签发回执",
            edge: "",
            icon: IconName::ShieldCheck,
        },
    ]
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

fn metric(name: &'static str, value: String, c: &Palette) -> Div {
    div()
        .flex_1()
        .flex()
        .flex_col()
        .items_center()
        .gap(px(2.))
        .child(text(name, 12., c.sub))
        .child(text(value, 17., c.ink).font_weight(FontWeight::SEMIBOLD))
}

fn badge(s: &Snapshot, c: &Palette) -> Div {
    let (fg, bg) = match s.status {
        Status::Blocked | Status::Unknown | Status::Cancelling | Status::Paused => {
            (c.amber, c.wash)
        }
        Status::Stopped | Status::Older | Status::Cancelled => (c.sub, c.wash),
        _ => (c.teal, c.ice),
    };
    div()
        .flex()
        .items_center()
        .gap(px(6.))
        .px(px(10.))
        .py(px(4.))
        .rounded_full()
        .bg(bg)
        .child(div().size(px(6.)).rounded_full().bg(fg))
        .child(text(s.status.label(), 12., fg).font_weight(FontWeight::MEDIUM))
}

fn segment(
    mode: Mode,
    current: Mode,
    c: &Palette,
    cx: &mut Context<Dashboard>,
) -> impl IntoElement {
    let (id, title) = match mode {
        Mode::A => ("direct", "A  直接"),
        Mode::B => ("delegate", "B  委派"),
    };
    let chosen = mode == current;
    div()
        .id(id)
        .cursor_pointer()
        .px(px(10.))
        .py(px(4.))
        .rounded(px(6.))
        .when(chosen, |d| d.bg(c.card).shadow_sm())
        .child(
            text(title, 12., if chosen { c.teal } else { c.sub }).font_weight(FontWeight::SEMIBOLD),
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            this.preview = mode;
            cx.notify();
        }))
}

fn subtitle(s: &Snapshot) -> String {
    if s.status == Status::Unknown {
        return "无法确认运行状态，暂不显示进度".into();
    }
    if s.status == Status::Blocked {
        return "任务已隔离，等待人工复核".into();
    }
    if s.status == Status::Older {
        return "当前安装版本没有可用的状态快照".into();
    }
    if s.status == Status::Cancelling {
        return "正在回收执行进程，执行位仍被占用".into();
    }
    if s.paused_after {
        return "当前步骤完成后暂停".into();
    }
    if s.closing {
        return "收件已关闭，等待当前窗口结束".into();
    }
    if s.task.is_none() {
        return "流程预览 · 当前没有执行中的任务".into();
    }
    match s.status {
        Status::Busy => {
            let part = s
                .step
                .map(|(i, n)| format!("组件 {i}/{n}  ·  "))
                .unwrap_or_default();
            format!(
                "{part}{}",
                s.hint.unwrap_or(match s.node {
                    Some(3) => "复核候选文件",
                    Some(4) => "独立验收与交付",
                    _ => "准备执行环境",
                })
            )
        }
        Status::Done => "已收到交付回执，执行位已释放".into(),
        Status::Waiting => "已受理，正在等待执行位".into(),
        Status::Paused => "任务暂停，等待恢复".into(),
        Status::Cancelled => "任务已取消，未签发成功回执".into(),
        _ => "任务已停止".into(),
    }
}

fn step_card(step: &Step, i: usize, s: &Snapshot, c: &Palette) -> Div {
    let active = s.node == Some(i) && s.status == Status::Busy;
    let done =
        s.status == Status::Done || (s.status == Status::Busy && s.node.is_some_and(|n| i < n));
    let accent = if active || done {
        c.teal
    } else if i == 2 {
        c.iris
    } else {
        c.sub
    };
    let mark = if active {
        div()
            .flex()
            .gap(px(6.))
            .items_center()
            .child(Spinner::new().with_size(px(14.)).color(c.teal))
            .child(text("进行中", 12., c.teal))
    } else if done {
        div()
            .flex()
            .items_center()
            .child(icon(IconName::CircleCheck, 18., c.teal))
    } else {
        let label = if s.task.is_none() || !matches!(s.status, Status::Busy | Status::Waiting) {
            format!("0{}", i + 1)
        } else if s.status == Status::Busy && s.node.is_none() {
            "—".to_owned()
        } else {
            "待执行".to_owned()
        };
        text(label, 12., c.sub)
    };
    let row = div()
        .flex()
        .items_center()
        .w_full()
        .h(px(62.))
        .px(px(13.))
        .gap(px(12.))
        .rounded(px(12.))
        .border_1()
        .border_color(if active { c.teal } else { c.line })
        .bg(if active { c.ice } else { c.card })
        .child(
            div()
                .flex()
                .items_center()
                .justify_center()
                .size(px(34.))
                .flex_shrink_0()
                .rounded(px(9.))
                .bg(if active {
                    c.teal
                } else if done {
                    c.ice
                } else {
                    c.wash
                })
                .child(icon(step.icon, 19., if active { c.card } else { accent })),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(9.))
                        .child(text(step.actor, 14., c.ink).font_weight(FontWeight::SEMIBOLD))
                        .child(text(step.role, 12., c.sub)),
                )
                .child(text(step.detail, 12., c.sub).truncate()),
        )
        .child(mark.flex_shrink_0());
    let line = if done { c.teal } else { c.sub };
    div()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .child(row)
        .when(!step.edge.is_empty(), |d| {
            d.child(
                div()
                    .pl(px(23.))
                    .flex()
                    .items_center()
                    .gap(px(16.))
                    .h(px(26.))
                    .child(icon(IconName::ArrowDown, 16., line))
                    .child(text(step.edge, 11., line)),
            )
        })
}

impl Dashboard {
    pub fn new(current: Rc<RefCell<Snapshot>>) -> Self {
        Self {
            current,
            preview: Mode::B,
        }
    }
}

impl Render for Dashboard {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = Palette::new(window);
        let s = self.current.borrow().clone();
        let mode = s.task.as_ref().map(|(_, m)| *m).unwrap_or(self.preview);
        let missing = matches!(s.status, Status::Older | Status::Unknown | Status::Blocked)
            && s.task.is_none();
        let value = |n| {
            if missing {
                "—".into()
            } else {
                format!("{n}")
            }
        };
        let header = div()
            .flex()
            .flex_shrink_0()
            .h(px(56.))
            .items_center()
            .justify_between()
            .pl(px(94.))
            .pr(px(20.))
            .bg(c.card)
            .border_b_1()
            .border_color(c.line)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(7.))
                    .child(icon(IconName::Workflow, 18., c.teal))
                    .child(text("Superloop", 16., c.ink).font_weight(FontWeight::SEMIBOLD)),
            )
            .child(badge(&s, &c));
        let metrics = div()
            .flex()
            .items_center()
            .h(px(68.))
            .flex_shrink_0()
            .child(metric(
                if s.status == Status::Done {
                    "最近交付"
                } else {
                    "任务号"
                },
                s.task
                    .as_ref()
                    .map(|(id, _)| id.clone())
                    .unwrap_or("—".into()),
                &c,
            ))
            .child(metric(
                "执行位",
                if missing {
                    "—".into()
                } else if s.running {
                    "1 / 1".into()
                } else {
                    "0 / 1".into()
                },
                &c,
            ))
            .child(metric("排队", value(s.pending), &c))
            .child(metric("已交付", value(s.completed), &c));
        let mode_view = if s.task.is_some() {
            text(
                match mode {
                    Mode::A => "A 模式 · 直接开发",
                    Mode::B => "B 模式 · 异步委派",
                },
                12.,
                c.teal,
            )
            .font_weight(FontWeight::MEDIUM)
        } else {
            div()
                .flex()
                .gap(px(2.))
                .p(px(3.))
                .rounded(px(8.))
                .bg(c.line)
                .child(segment(Mode::A, mode, &c, cx))
                .child(segment(Mode::B, mode, &c, cx))
        };
        let title = div()
            .flex()
            .flex_col()
            .flex_shrink_0()
            .pt(px(12.))
            .pb(px(12.))
            .gap(px(3.))
            .border_t_1()
            .border_color(c.line)
            .child(
                div()
                    .flex()
                    .h(px(32.))
                    .items_center()
                    .justify_between()
                    .child(text("Agent 流程", 17., c.ink).font_weight(FontWeight::SEMIBOLD))
                    .child(mode_view),
            )
            .child(text(subtitle(&s), 12., c.sub).truncate());
        let flow = div()
            .id("flow")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .px(px(20.))
            .pb(px(12.))
            .flex()
            .flex_col()
            .child(metrics)
            .child(title)
            .children(
                steps(mode)
                    .iter()
                    .enumerate()
                    .map(|(i, st)| step_card(st, i, &s, &c)),
            );
        let footer = div()
            .flex()
            .items_center()
            .justify_between()
            .h(px(46.))
            .flex_shrink_0()
            .pl(px(20.))
            .pr(px(12.))
            .border_t_1()
            .border_color(c.line)
            .bg(c.card)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(icon(IconName::Lock, 13., c.sub))
                    .child(text(
                        concat!("只读  ·  v", env!("CARGO_PKG_VERSION")),
                        12.,
                        c.sub,
                    )),
            )
            .child(
                Button::new("quit")
                    .ghost()
                    .small()
                    .label("退出托盘")
                    .on_click(|_, _, cx| cx.quit()),
            );
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(c.surface)
            .text_color(c.ink)
            .child(header)
            .child(flow)
            .child(footer)
    }
}
