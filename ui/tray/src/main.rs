mod monitor;
mod status_item;
mod view;

use gpui_kit::{ActivationPolicy, App, AppContext, KeyBinding, QuitMode};
use monitor::Snapshot;
use std::{cell::RefCell, rc::Rc, time::Duration};

gpui_kit::actions!(superloop, [Dismiss, QuitTray]);

fn main() {
    let root = monitor::installation().expect("请在 Superloop 安装目录中打开托盘应用");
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
            let tray = status_item::Tray::install(tx);
            let current = Rc::new(RefCell::new(Snapshot::load(&root)));
            tray.update(current.borrow().status);
            let snapshot = current.clone();

            cx.spawn(async move |cx| {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(800))
                        .await;
                    let path = root.clone();
                    let next = cx
                        .background_executor()
                        .spawn(async move { Snapshot::load(&path) })
                        .await;
                    if *snapshot.borrow() != next {
                        tray.update(next.status);
                        *snapshot.borrow_mut() = next;
                        cx.update(|cx| cx.refresh_windows());
                    }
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
                            status_item::panel(anchor),
                            cx,
                            move |_, cx| cx.new(|_| view::Dashboard::new(snapshot)),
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
