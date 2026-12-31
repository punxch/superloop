mod demo;
mod feed;
mod monitor;
mod status_item;
mod view;

use gpui_kit::{ActivationPolicy, App, AppContext, KeyBinding, QuitMode};
use monitor::Snapshot;
use std::{cell::RefCell, rc::Rc, time::Duration};

gpui_kit::actions!(superloop, [Dismiss, QuitTray]);

fn main() {
    #[cfg(feature = "visual-tests")]
    if std::env::args_os().any(|arg| arg == "--gallery") {
        return view::visual::run();
    }
    let demo = std::env::args_os().any(|arg| arg == "--demo");
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .with_quit_mode(QuitMode::Explicit)
        .run(move |cx| {
            cx.set_activation_policy(ActivationPolicy::Accessory);
            gpui_kit::init(cx);
            cx.bind_keys([
                KeyBinding::new("escape", Dismiss, None),
                KeyBinding::new("cmd-w", Dismiss, None),
                KeyBinding::new("cmd-q", QuitTray, None),
            ]);
            cx.on_action(|_: &QuitTray, cx: &mut App| cx.quit());
            cx.on_action(|_: &Dismiss, cx: &mut App| {
                if let Some(handle) = cx.active_window() {
                    let _ = cx.update_window(handle, |_, window, _| window.remove_window());
                }
            });
            let (tx, rx) = async_channel::bounded(1);
            if demo {
                tx.try_send(None).expect("empty panel channel");
            }
            let tray = status_item::Tray::install(tx);
            let current = Rc::new(RefCell::new(feed::Feed::new(demo, move |s| tray.update(s))));
            let poller = current.clone();

            cx.spawn(async move |cx| {
                loop {
                    // Permission prompts and a sleeping external drive can block open(2).
                    // Do not issue any filesystem requests for an offline launch.
                    let generation = poller.borrow().read_generation();
                    if let Some(generation) = generation {
                        let next = cx
                            .background_executor()
                            .spawn(async {
                                monitor::installation()
                                    .map(|root| Snapshot::load(&root))
                                    .unwrap_or_default()
                            })
                            .await;
                        if poller.borrow_mut().publish(generation, next) {
                            cx.update(|cx| cx.refresh_windows());
                        }
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(800))
                        .await;
                }
            })
            .detach();

            cx.spawn(async move |cx| {
                while let Ok(anchor) = rx.recv().await {
                    let open = cx.update(|cx| {
                        if let Some(handle) = cx.windows().first().copied() {
                            let _ = cx.update_window(handle, |_, window, cx| {
                                if window.is_window_active() {
                                    window.remove_window();
                                } else {
                                    cx.activate(true);
                                    window.activate_window();
                                }
                            });
                            return None;
                        }
                        cx.activate(true);
                        let snapshot = current.clone();
                        Some(gpui_kit::open_window(
                            status_item::panel(anchor, cx),
                            cx,
                            move |_, cx| cx.new(|cx| view::Dashboard::new(snapshot, cx)),
                        ))
                    });
                    if let Some(task) = open
                        && let Err(err) = task.await
                    {
                        eprintln!("无法打开状态面板 {err}");
                    }
                }
            })
            .detach();
        });
}
