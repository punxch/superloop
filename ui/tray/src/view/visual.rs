//! Opt-in rendering smoke test. Only the synthetic panel is rendered, offscreen.
use crate::{
    demo::{Demo, Scenario},
    feed::Feed,
    monitor::{Mode, Snapshot, Status},
    status_item,
    view::Dashboard,
};
use gpui_kit::{test::TestWindowExt, *};
use std::{cell::RefCell, rc::Rc, time::Duration};

impl Dashboard {
    pub fn preview_frame(&mut self, name: &str, second: Option<u64>, dark: bool) {
        self.dark = Some(dark);
        let mut feed = self.current.borrow_mut();
        feed.select(second.is_some());
        if let Some(generation) = feed.read_generation() {
            let mut snapshot = Snapshot {
                status: Status::Ready,
                ..Default::default()
            };
            if name == "monitor-v2" {
                let card: serde_json::Value =
                    serde_json::from_str(include_str!("../../../../tests/pilot/monitor-v2.json"))
                        .unwrap();
                let activity: superloop_contracts::monitor::Activity =
                    serde_json::from_value(card["task"]["activity"].clone()).unwrap();
                assert!(activity.valid("P0000000001-J001-S1-T1", true, true));
                snapshot = Snapshot {
                    status: Status::Busy,
                    running: true,
                    task: Some(("J001".into(), Mode::B)),
                    node: Some(3),
                    hint: Some(crate::monitor::title(activity.events.last().unwrap().stage)),
                    elapsed_ms: Some(16000),
                    pending: 1,
                    activity: Some(activity),
                    ..Default::default()
                };
            }
            feed.publish(generation, snapshot);
        }
        self.demo = second.map(|t| {
            let scenario = match name {
                "cancel" => Scenario::Cancel,
                "blocked" => Scenario::Mismatch,
                _ => Scenario::Success,
            };
            let mut d = Demo::new(Mode::B, scenario);
            d.seek(t);
            d
        });
    }
}

// GPUI dispatches these clicks in the hidden test window only.
fn interactions(window: &mut Window, view: &Entity<Dashboard>, cx: &mut App) {
    window.render_frame(cx);
    let real = view.read(cx).current.borrow().snapshot();
    window.click("start-demo", cx);
    window.click("play", cx);
    assert!(!view.read(cx).demo.as_ref().unwrap().playing);
    for _ in 0..5 {
        window.click("next", cx);
    }
    assert_eq!(view.read(cx).demo.as_ref().unwrap().seconds(), 16);
    window.click(("step", 1usize), cx);
    assert_eq!(view.read(cx).pinned, Some(1));
    window.click("follow", cx);
    assert_eq!(view.read(cx).pinned, None);
    window.click(("event", 1usize), cx);
    assert_eq!(view.read(cx).demo.as_ref().unwrap().seconds(), 12);
    window.click("prev", cx);
    assert_eq!(view.read(cx).demo.as_ref().unwrap().seconds(), 9);
    window.click("direct", cx);
    assert_eq!(view.read(cx).demo.as_ref().unwrap().mode, Mode::A);
    window.click("delegate", cx);
    window.click("repeat", cx);
    window.click("speed", cx);
    window.click("cancel", cx);
    assert_eq!(
        view.read(cx).demo.as_ref().unwrap().scenario,
        Scenario::Cancel
    );
    window.click("mismatch", cx);
    let demo = view.read(cx).demo.as_ref().unwrap();
    assert_eq!(demo.mode, Mode::B);
    assert_eq!(demo.scenario, Scenario::Mismatch);
    assert_eq!(demo.speed, 2);
    assert!(!demo.repeat);
    window.click("success", cx);
    window.click("reset", cx);
    assert_eq!(view.read(cx).demo.as_ref().unwrap().seconds(), 0);
    window.click("theme", cx);
    assert!(view.read(cx).dark.is_some());
    window.click("live", cx);
    assert!(view.read(cx).demo.is_none());
    let feed = view.read(cx).current.clone();
    assert_eq!(feed.borrow().snapshot().status, Status::Loading);
    let generation = feed.borrow().read_generation().unwrap();
    assert!(feed.borrow_mut().publish(generation, real.clone()));
    assert_eq!(feed.borrow().snapshot(), real);
    window.click("demo", cx);
    assert!(view.read(cx).demo.is_some());
    assert!(feed.borrow().read_generation().is_none());
    window.hover("follow", cx);
    println!("GPUI interaction checks passed");
}

pub fn run() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .with_quit_mode(QuitMode::Explicit)
        .run(|cx| {
            cx.set_activation_policy(ActivationPolicy::Accessory);
            gpui_kit::init(cx);
            let options = WindowOptions {
                show: false,
                focus: false,
                ..status_item::panel(None, cx)
            };
            let panel = gpui_kit::open_window(options, cx, |_, cx| {
                let mut feed = Feed::new(false, |_| {});
                feed.publish(
                    feed.read_generation().unwrap(),
                    Snapshot {
                        status: Status::Ready,
                        ..Default::default()
                    },
                );
                cx.new(|cx| Dashboard::new(Rc::new(RefCell::new(feed)), cx))
            });
            cx.spawn(async move |cx| {
                let (handle, view) = panel.await.unwrap();
                let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/previews");
                std::fs::create_dir_all(&dir).unwrap();
                cx.update(|cx| {
                    cx.update_window(handle, |_, window, cx| interactions(window, &view, cx))
                        .unwrap()
                });
                for (name, second, dark) in [
                    ("idle", None, false),
                    ("monitor-v2", None, true),
                    ("edit", Some(16), false),
                    ("review", Some(25), true),
                    ("done", Some(35), false),
                    ("cancel", Some(23), false),
                    ("blocked", Some(23), true),
                ] {
                    cx.update(|cx| {
                        view.update(cx, |v, cx| {
                            v.preview_frame(name, second, dark);
                            cx.notify();
                        })
                    });
                    cx.background_executor()
                        .timer(Duration::from_millis(180))
                        .await;
                    cx.update(|cx| {
                        cx.update_window(handle, |_, window, cx| {
                            window.simulate_next_frame(cx);
                            window.render_frame(cx);
                            window
                                .render_to_image()
                                .unwrap()
                                .save(dir.join(format!("{name}.png")))
                                .unwrap();
                        })
                        .unwrap()
                    });
                }
                cx.update(|cx| cx.quit());
            })
            .detach();
        });
}
