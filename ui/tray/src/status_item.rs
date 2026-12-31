use crate::monitor::Status;
use async_channel::Sender;
use gpui_kit::{Bounds, DisplayId, TitlebarOptions, WindowBounds, WindowOptions, point, px, size};
use objc2::{DefinedClass, MainThreadOnly, define_class, msg_send, rc::Retained, sel};
use objc2_app_kit::{
    NSImage, NSStatusBar, NSStatusBarButton, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{MainThreadMarker, NSObject, NSObjectProtocol, NSString, ns_string};

// AppKit coordinates are global, bottom-left based. GPUI uses display-local,
// top-left based points. Keep the panel under the clicked item on that display.
pub struct Anchor {
    display: DisplayId,
    x: f32,
    y: f32,
    width: f32,
    height: f32,
}

const WIDTH: f32 = 872.;
const HEIGHT: f32 = 730.;

impl Anchor {
    fn from_button(button: &NSStatusBarButton) -> Option<Self> {
        let bar = button.window()?;
        let screen = bar.screen()?;
        let frame = screen.frame();
        let visible = screen.visibleFrame();
        let number = screen
            .deviceDescription()
            .objectForKey(ns_string!("NSScreenNumber"))?;
        // SAFETY: AppKit defines NSScreenNumber as an NSNumber containing CGDirectDisplayID.
        let id: u32 = unsafe { msg_send![&*number, unsignedIntValue] };
        let width = (visible.size.width - 24.).clamp(320., WIDTH.into());
        let height = (visible.size.height - 24.).clamp(320., HEIGHT.into());
        let center = bar.frame().origin.x + bar.frame().size.width / 2.;
        let left = visible.origin.x + 12.;
        let right = (visible.origin.x + visible.size.width - width - 12.).max(left);
        Some(Self {
            display: DisplayId::new(id.into()),
            x: ((center - width / 2.).clamp(left, right) - frame.origin.x) as f32,
            y: (frame.origin.y + frame.size.height - visible.origin.y - visible.size.height + 8.)
                as f32,
            width: width as f32,
            height: height as f32,
        })
    }
}

pub fn panel(anchor: Option<Anchor>, cx: &gpui_kit::App) -> WindowOptions {
    let mut options = WindowOptions {
        is_resizable: false,
        is_minimizable: false,
        titlebar: Some(TitlebarOptions {
            title: Some("Superloop".into()),
            appears_transparent: true,
            traffic_light_position: Some(point(px(19.), px(21.))),
        }),
        ..Default::default()
    };
    let bounds = if let Some(anchor) = anchor {
        options.display_id = Some(anchor.display);
        Bounds::new(
            point(px(anchor.x), px(anchor.y)),
            size(px(anchor.width), px(anchor.height)),
        )
    } else {
        Bounds::centered(None, size(px(WIDTH), px(HEIGHT)), cx)
    };
    options.window_bounds = Some(WindowBounds::Windowed(bounds));
    options
}

define_class!(
    // SAFETY: NSObject has no additional subclass invariants. Actions run on
    // the main thread and never re-enter GPUI while AppKit dispatches events.
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[ivars = Sender<Option<Anchor>>]
    struct SuperloopStatusTarget;

    unsafe impl NSObjectProtocol for SuperloopStatusTarget {}

    impl SuperloopStatusTarget {
        #[unsafe(method(showFlow:))]
        fn show_flow(&self, button: &NSStatusBarButton) {
            let _ = self.ivars().try_send(Anchor::from_button(button));
        }
    }
);

pub struct Tray {
    item: Retained<NSStatusItem>,
    button: Retained<NSStatusBarButton>,
    _target: Retained<SuperloopStatusTarget>,
}

impl Tray {
    pub fn install(tx: Sender<Option<Anchor>>) -> Self {
        let mtm = MainThreadMarker::new().expect("AppKit requires the main thread");
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        let button = item.button(mtm).expect("menu bar button");
        let this = SuperloopStatusTarget::alloc(mtm).set_ivars(tx);
        // SAFETY: NSObject init, and a target retained for the life of this
        // item. Only this status button sends the matching showFlow: action.
        let target: Retained<SuperloopStatusTarget> = unsafe { msg_send![super(this), init] };
        unsafe {
            button.setTarget(Some(&target));
            button.setAction(Some(sel!(showFlow:)));
        }
        Self {
            item,
            button,
            _target: target,
        }
    }

    pub fn update(&self, status: Option<Status>) {
        let symbol = match status {
            None => "play.circle",
            Some(Status::Busy) => "arrow.triangle.2.circlepath.circle.fill",
            Some(Status::Blocked | Status::Unknown) => "exclamationmark.triangle",
            Some(Status::Done) => "checkmark.circle",
            Some(Status::Paused | Status::Stopped) => "pause.circle",
            _ => "arrow.triangle.2.circlepath",
        };
        let tip = NSString::from_str(&format!(
            "Superloop · {}",
            status.map_or("离线演示", Status::label)
        ));
        self.button.setToolTip(Some(&tip));
        let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str(symbol),
            Some(&tip),
        );
        if let Some(image) = &image {
            image.setTemplate(true);
            self.button.setTitle(ns_string!(""));
        } else {
            self.button.setTitle(ns_string!("SL"));
        }
        self.button.setImage(image.as_deref());
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        NSStatusBar::systemStatusBar().removeStatusItem(&self.item);
    }
}
