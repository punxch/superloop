//! Read only the public projections. Never follow a task into its working copy,
//! authorizations, queue database, conversation or evidence files.
use serde::{Deserialize, de::DeserializeOwned};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use superloop_contracts::monitor::{
    Activity, Delivery, DeliveryReason, DeliveryState, Event, MAX_MS, SCHEMA, Stage,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub enum Mode {
    A,
    #[default]
    B,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Status {
    Loading,
    Ready,
    Waiting,
    Busy,
    Done,
    Paused,
    Cancelling,
    Cancelled,
    Stopped,
    Blocked,
    Older,
    #[default]
    Unknown,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Loading => "读取中",
            Self::Ready => "就绪 · 未启动",
            Self::Waiting => "等待任务",
            Self::Busy => "执行中",
            Self::Done => "已交付",
            Self::Paused => "已暂停",
            Self::Cancelling => "取消中",
            Self::Cancelled => "已取消",
            Self::Stopped => "已停止",
            Self::Blocked => "待复核",
            Self::Older => "版本已切换",
            Self::Unknown => "状态不可用",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub status: Status,
    pub window: Option<String>,
    pub seq: u64,
    pub activity: Option<Activity>,
    pub delivery: Option<Delivery>,
    pub elapsed_ms: Option<u64>,
    pub settled_tokens: Option<u64>,
    pub task: Option<(String, Mode)>,
    pub pending: usize,
    pub completed: usize,
    pub running: bool,
    pub paused_after: bool,
    pub closing: bool,
    pub step: Option<(usize, usize)>,
    pub node: Option<usize>,
    pub hint: Option<&'static str>,
}

#[derive(Deserialize, PartialEq)]
struct Control {
    version: String,
    root: [u64; 2],
    phase: String,
    owner: u32,
    window: Option<String>,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Card {
    schema: Option<u8>,
    seq: u64,
    window: String,
    pid: u32,
    open: bool,
    frozen: bool,
    pending: usize,
    completed: usize,
    task: Option<Job>,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Job {
    activity: Option<Activity>,
    settled_tokens: Option<u64>,
    id: String,
    mode: Mode,
    phase: String,
    pause_pending: bool,
    run: Option<String>,
    receipt: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flow {
    run: String,
    stage: String,
    child: Option<String>,
    step: Option<usize>,
    total: Option<usize>,
}

fn read<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let limit = if path.file_name()? == "monitor.json" {
        8192
    } else {
        4096
    };
    if path.canonicalize().ok()? != path {
        return None;
    }
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let stat = file.metadata().ok()?;
    if !stat.is_file() || stat.nlink() != 1 || stat.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 == stat.len()).then(|| serde_json::from_slice(&bytes).ok())?
}

fn alive(pid: u32) -> bool {
    // Signal 0 only checks existence. No signal is delivered.
    pid > 1 && pid <= i32::MAX as u32 && unsafe { libc::kill(pid as i32, 0) == 0 }
}

fn marker(root: &Path, run: &str) -> Option<Flow> {
    if run.len() > 96
        || !run
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let flow: Flow = read(&root.join("var/phase3-24c").join(run).join("flow.json"))?;
    (flow.run == run).then_some(flow)
}

fn stage(root: &Path, run: &str, mode: Mode, view: &mut Snapshot) -> Option<usize> {
    let mut f = marker(root, run)?;
    if f.stage == "component" {
        let (step, total) = (f.step?, f.total?);
        if !(1..=total).contains(&step) || total > 2 {
            return None;
        }
        view.step = Some((step, total));
        let child = f.child?;
        let (batch, tail) = child.split_once('-')?;
        if batch.len() != 11
            || !batch.starts_with('C')
            || !batch.bytes().all(|b| b.is_ascii_alphanumeric())
            || !["pure", "multi", "web", "modules", "database"]
                .iter()
                .any(|name| tail == format!("{name}-S{step}-T1"))
        {
            return None;
        }
        f = marker(root, &child)?;
    }
    let (node, hint) = match (mode, f.stage.as_str()) {
        (_, "scope") => (0, "独立核对编辑范围"),
        (Mode::A, "author") => (1, "生成候选内容"),
        (Mode::A, "write") => (2, "一次性授权写入"),
        (Mode::B, "delegate") => (1, "提交一次性票号"),
        (Mode::B, "edit") => (2, "受限编辑"),
        (Mode::B, "handoff") => (2, "核对作者退出与候选文件"),
        (_, "review" | "rereview") => (3, "核对差异与公开测试"),
        (Mode::A, "seal") => (2, "封存候选文件"),
        (Mode::B, "seal") => (3, "复核完成，封存候选文件"),
        (_, "verify") => (4, "独立验收"),
        _ => return None,
    };
    view.hint = Some(hint);
    Some(node)
}

pub fn title(stage: Stage) -> &'static str {
    match stage {
        Stage::Scope => "独立核对编辑范围",
        Stage::Dispatch => "主控提交一次性票号",
        Stage::Edit => "派发已受理，进入受限编辑",
        Stage::Handoff => "写入者退出，核对候选文件",
        Stage::Wake => "主动唤醒主控，进入只读复核",
        Stage::Author => "生成候选内容",
        Stage::Write => "授权写入临时副本",
        Stage::Seal => "封存候选文件",
        Stage::Review => "独立复核差异和公开测试",
        Stage::Verify => "启动独立验收",
    }
}

impl Snapshot {
    pub fn completed_stage(&self, node: usize) -> bool {
        if self.status == Status::Done {
            return true;
        }
        if self.node.is_none_or(|at| node >= at) {
            return false;
        }
        if self.task.as_ref().is_some_and(|(_, mode)| *mode == Mode::B) {
            match node {
                2 => {
                    return self.delivery.is_some_and(|d| {
                        !matches!(d.state, DeliveryState::Uncertain | DeliveryState::Disposed)
                    });
                }
                3 => return self.delivery.is_some_and(|d| d.review == Some(true)),
                _ => {}
            }
        }
        self.status == Status::Busy
    }

    pub fn delivery_label(&self) -> &'static str {
        use DeliveryState::*;
        match self.delivery {
            Some(d) => match d.state {
                Pending => "待投递 · 等待主控领取",
                Claimed => "已领取 · 等待送达凭据",
                Delivered => "已送达 · 等待主控答复",
                Acknowledged if d.review == Some(true) => "已确认 · 复核通过",
                Acknowledged => "已确认 · 复核未通过",
                Disposed => match d.reason {
                    Some(DeliveryReason::Cancelled) => "已作废 · 取消",
                    Some(DeliveryReason::AuthorFailed) => "已作废 · 作者失败",
                    Some(DeliveryReason::NoChange) => "已作废 · 没有改动",
                    _ => "已作废 · 授权失效",
                },
                Uncertain => "结果未知 · 等待核对",
            },
            None if self.activity.as_ref().is_some_and(|a| a.revision.is_some())
                && self.node.is_some_and(|n| n <= 2) =>
            {
                "等待作者退出与候选核验"
            }
            None => "投递状态未知",
        }
    }

    // Per-card details are scoped to the current component. The summary covers
    // the attempt as a whole, including any finished components.
    pub fn stage_events(&self, node: usize) -> impl Iterator<Item = &Event> {
        let delegated = self.task.as_ref().is_some_and(|(_, m)| *m == Mode::B);
        let part = self.step.map_or(0, |(p, _)| p as u8);
        self.activity
            .iter()
            .flat_map(|a| &a.events)
            .filter(move |e| e.part == part && e.stage.node(delegated) == node)
    }

    pub fn stage_seconds(&self, node: usize) -> Option<u64> {
        let first = self.stage_events(node).next()?;
        let delegated = self.task.as_ref()?.1 == Mode::B;
        let end = self
            .activity
            .as_ref()?
            .events
            .iter()
            .find(|e| e.part == first.part && e.stage.node(delegated) > node)
            .map(|e| e.at_ms)
            .or(self.elapsed_ms)?;
        Some(end.saturating_sub(first.at_ms) / 1000)
    }

    pub fn load(root: &Path) -> Self {
        Self::load_checked(root).unwrap_or_default()
    }

    fn load_checked(root: &Path) -> Option<Self> {
        let base = root.join("var/phase3-27");
        let control = base.join("control.json");
        let state: Control = read(&control)?;
        let stat = fs::metadata(&base).ok()?;
        if state.root != [stat.dev(), stat.ino()] {
            return None;
        }
        let mut view = Self::default();
        if state.version != VERSION {
            view.status = Status::Older;
            return Some(view);
        }
        view.status = match state.phase.as_str() {
            "ready" if state.owner == 0 => Status::Ready,
            "stopped" | "rolled_back" if state.owner == 0 => Status::Stopped,
            "quarantined" => Status::Blocked,
            "running" if alive(state.owner) => Status::Waiting,
            _ => return None,
        };
        if view.status != Status::Waiting {
            return Some(view);
        }
        let w = state.window.as_deref()?;
        if !w.starts_with('P') || w.len() != 11 || !w.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        let dir = base.join("windows").join(w);
        let path = dir.join("monitor.json");
        let card: Card = read(&path)?;
        // An interrupted publication may leave an old projection behind.
        // Compare metadata only, without opening the full queue snapshot.
        if fs::symlink_metadata(dir.join("status.json"))
            .ok()?
            .modified()
            .ok()?
            > fs::symlink_metadata(&path).ok()?.modified().ok()?
        {
            return None;
        }
        if card.schema.is_some_and(|n| !matches!(n, 2 | SCHEMA))
            || card.pending > 32
            || card.completed > 32
            || card.window != w
            || !alive(card.pid)
            || read::<u32>(&dir.join("supervisor.lock"))? != card.pid
        {
            return None;
        }
        view.window = Some(w.to_owned());
        view.seq = card.seq;
        view.pending = card.pending;
        view.completed = card.completed;
        view.closing = !card.open || dir.join("STOP").exists();
        if let Some(job) = &card.task {
            if !matches!(
                job.id.as_bytes(),
                [b'J', b'0'..=b'9', b'0'..=b'9', b'0'..=b'9']
            ) {
                return None;
            }
            if !(1..=32).contains(&job.id[1..].parse::<u8>().ok()?)
                || job.receipt != (job.phase == "Succeeded")
            {
                return None;
            }
            view.running = job.run.is_some();
            view.paused_after = job.pause_pending;
            if let Some(run) = &job.run {
                if run != &format!("{w}-{}-S1-T1", job.id) {
                    return None;
                }
                // The new producer owns component lookup. Only legacy projections
                // may consult a separate role-only marker.
                if card.schema.is_none() {
                    view.node = stage(root, run, job.mode, &mut view);
                }
            }
            if card.schema.is_none() && (job.activity.is_some() || job.settled_tokens.is_some()) {
                return None;
            }
            if job
                .settled_tokens
                .is_some_and(|v| view.running || !(1..=1_000_000).contains(&v))
            {
                return None;
            }
            view.settled_tokens = job.settled_tokens;
            if let Some(activity) = &job.activity {
                let delegated = job.mode == Mode::B;
                let expected = format!("{w}-{}-S1-T1", job.id);
                if (card.schema == Some(SCHEMA)) != activity.revision.is_some()
                    || !activity.valid(&expected, delegated, view.running)
                    || card.schema == Some(SCHEMA)
                        && job.receipt
                        && (activity.held_tokens != Some(0)
                            || activity.failed_tokens.is_some()
                            || delegated && activity.delivery.and_then(|d| d.review) != Some(true))
                {
                    return None;
                }
                let elapsed = match activity.duration_ms {
                    Some(ms) => ms,
                    None => {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .ok()?
                            .as_millis() as u64;
                        now.checked_sub(activity.started_ms)?.min(MAX_MS)
                    }
                };
                if activity
                    .events
                    .last()
                    .is_some_and(|e| e.at_ms > elapsed + 1000)
                {
                    return None;
                }
                view.elapsed_ms = Some(elapsed);
                view.delivery = activity.delivery;
                if let Some(e) = activity.events.last() {
                    view.node = Some(e.stage.node(delegated));
                    view.hint = Some(title(e.stage));
                    if activity.parts > 0 {
                        view.step = Some((e.part as usize, activity.parts as usize));
                    }
                }
                view.activity = Some(activity.clone());
            }
            view.status = match (job.phase.as_str(), view.running) {
                ("Running", true) => Status::Busy,
                ("Reviewing", true) => {
                    view.node = Some(3);
                    view.hint = None;
                    Status::Busy
                }
                ("Verifying" | "Delivering", true) => {
                    view.node = Some(4);
                    view.hint = None;
                    Status::Busy
                }
                ("Cancelling", true) => Status::Cancelling,
                ("Succeeded", false) if job.receipt => Status::Done,
                ("Paused", false) => Status::Paused,
                ("Queued" | "Waiting" | "Preparing", false) => Status::Waiting,
                ("Cancelled", false) => Status::Cancelled,
                ("Stopped", false) => Status::Stopped,
                ("Blocked", _) => Status::Blocked,
                _ => return None,
            };
            view.task = Some((job.id.clone(), job.mode));
        }
        if card.frozen {
            view.status = Status::Blocked;
        }
        if read::<Control>(&control)? != state
            || read::<Card>(&path)? != card
            || read::<u32>(&dir.join("supervisor.lock"))? != card.pid
            || fs::symlink_metadata(dir.join("status.json"))
                .ok()?
                .modified()
                .ok()?
                > fs::symlink_metadata(&path).ok()?.modified().ok()?
        {
            return None;
        }
        Some(view)
    }
}

// Locate this installation from the signed executable, independent of Finder's cwd.
pub fn installation() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let dir = exe.ancestors().nth(4)?;
    if dir.file_name()? == VERSION && dir.parent()?.file_name()? == "releases" {
        return Some(dir.parent()?.parent()?.to_owned());
    }
    // Cargo builds live at ui/tray/target/{debug,release}/superloop-tray.
    let dev = exe.ancestors().nth(3)?;
    dev.ends_with("ui/tray")
        .then(|| dev.parent()?.parent().map(Path::to_owned))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture() -> (tempfile::TempDir, PathBuf, Value) {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap().join("var/phase3-27");
        let mut card: Value =
            serde_json::from_str(include_str!("../../../tests/pilot/monitor-v2.json")).unwrap();
        let pid = std::process::id();
        let dir = base.join("windows").join(card["window"].as_str().unwrap());
        fs::create_dir_all(&dir).unwrap();
        let m = base.metadata().unwrap();
        fs::write(
            base.join("control.json"),
            json!({"version":VERSION,"root":[m.dev(),m.ino()],
            "phase":"running","window":card["window"],"owner":pid})
            .to_string(),
        )
        .unwrap();
        fs::write(dir.join("supervisor.lock"), pid.to_string()).unwrap();
        // The full queue and even the run directory are deliberately unavailable.
        fs::write(dir.join("status.json"), "NOT A READABLE QUEUE").unwrap();
        card["pid"] = json!(pid);
        card["task"]["activity"]["started_ms"] = json!(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
                - 16_000
        );
        (temp, dir.join("monitor.json"), card)
    }

    fn load(path: &Path, card: &Value) -> Snapshot {
        fs::write(path, card.to_string()).unwrap();
        Snapshot::load(path.ancestors().nth(5).unwrap())
    }

    #[test]
    fn recovered_receipt_needs_no_reconstructed_activity() {
        let (_tmp, path, mut card) = fixture();
        card["schema"] = json!(SCHEMA);
        card["completed"] = json!(1);
        card["pending"] = json!(0);
        card["task"] = serde_json::from_str(include_str!(
            "../../../tests/pilot/monitor-recovered-task.json"
        ))
        .unwrap();
        let done = load(&path, &card);
        assert_eq!(done.status, Status::Done);
        assert_eq!(done.settled_tokens, Some(31));
        assert!(done.activity.is_none());
    }

    #[test]
    fn v2_uses_only_the_public_card_and_requires_committed_delivery() {
        let (_tmp, path, mut card) = fixture();
        let snap = load(&path, &card);
        assert_eq!(snap.status, Status::Busy);
        assert_eq!(snap.node, Some(3));
        assert_eq!(snap.stage_seconds(2), Some(6));
        assert_eq!(snap.activity.unwrap().measured(), Some(3282));
        card["task"]["phase"] = json!("Cancelling");
        assert!(load(&path, &card).running);
        card["task"]["phase"] = json!("Cancelled");
        card["task"]["run"] = Value::Null;
        card["task"]["activity"]["duration_ms"] = json!(18500);
        let cancelled = load(&path, &card);
        assert!(!cancelled.running);
        assert_eq!(cancelled.status, Status::Cancelled);
        card["task"]["phase"] = json!("Succeeded");
        assert_eq!(load(&path, &card).status, Status::Unknown);
        card["task"]["receipt"] = json!(true);
        card["task"]["settled_tokens"] = json!(3282);
        let done = load(&path, &card);
        assert_eq!(done.status, Status::Done);
        assert_eq!(done.settled_tokens, Some(3282));
        assert_eq!(done.elapsed_ms, Some(18500));
    }

    #[test]
    fn v3_binds_the_review_to_the_current_part_without_granting_a_receipt() {
        let (_tmp, path, mut card) = fixture();
        card["schema"] = json!(3);
        let activity = &mut card["task"]["activity"];
        activity["revision"] = json!(12);
        activity["held_tokens"] = json!(0);
        activity["delivery"] = json!({"part":0,"version":4,"state":"acknowledged","review":false});
        let rejected = load(&path, &card);
        assert_eq!(rejected.status, Status::Busy);
        assert_eq!(rejected.node, Some(3));
        for (field, value) in [
            ("delivery/part", json!(1)),
            ("delivery/version", json!(1)),
            ("delivery/review", Value::Null),
            ("delivery/state", json!("claimed")),
            ("held_tokens", json!(200001)),
            ("revision", json!(0)),
        ] {
            let mut bad = card.clone();
            *bad.pointer_mut(&format!("/task/activity/{field}")).unwrap() = value;
            assert_eq!(load(&path, &bad).status, Status::Unknown, "{field}");
        }
        card["task"]["phase"] = json!("Succeeded");
        card["task"]["receipt"] = json!(true);
        card["task"]["run"] = Value::Null;
        card["task"]["activity"]["duration_ms"] = json!(16000);
        assert_eq!(load(&path, &card).status, Status::Unknown);
    }

    #[test]
    fn sampled_review_does_not_confirm_handoff_or_mark_a_stage_complete() {
        let (_tmp, path, mut card) = fixture();
        card["schema"] = json!(3);
        let trace = &mut card["task"]["activity"];
        trace["revision"] = json!(7);
        trace["held_tokens"] = json!(200000);
        trace["events"].as_array_mut().unwrap().truncate(2);
        for (index, stage) in ["dispatch", "edit", "handoff", "review"]
            .into_iter()
            .enumerate()
        {
            trace["events"].as_array_mut().unwrap().push(json!({
                "stage":stage,"part":0,"at_ms":2000+index
            }));
        }
        let view = load(&path, &card);
        assert_eq!(view.node, Some(3));
        assert_eq!(view.delivery_label(), "投递状态未知");
        assert!(!view.completed_stage(2));
        assert!(!view.completed_stage(3));
        card["task"]["activity"]["delivery"] = json!({"part":0,"version":3,"state":"claimed"});
        let view = load(&path, &card);
        assert_eq!(view.delivery_label(), "已领取 · 等待送达凭据");
        assert!(view.completed_stage(2));
        assert!(!view.completed_stage(3));
    }

    #[test]
    fn rejects_foreign_stale_oversized_and_untrusted_projections() {
        let (_tmp, path, card) = fixture();
        for (pointer, value) in [
            ("/schema", json!(3)),
            ("/window", json!("P0000000002")),
            ("/task/activity/run", json!("P0000000001-J002-S1-T1")),
            ("/task/mode", json!("A")),
            ("/task/receipt", json!(true)),
            ("/task/activity/events/4/at_ms", json!(0)),
            ("/task/activity/events/2/model", json!("/private/secret")),
            ("/task/activity/events/3/tokens", json!(200001)),
            ("/task/activity/events/3/part", json!(2)),
            ("/task/activity/events/4/stage", json!("wake")),
            ("/task/activity/duration_ms", json!(6000)),
            ("/task/settled_tokens", json!(1)),
        ] {
            let mut bad = card.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert_eq!(load(&path, &bad), Snapshot::default(), "{pointer}");
        }
        let mut repeated = card.clone();
        let events = repeated["task"]["activity"]["events"]
            .as_array_mut()
            .unwrap();
        events.push(events.last().unwrap().clone());
        assert_eq!(load(&path, &repeated), Snapshot::default());
        let mut bad = card.clone();
        bad["task"]["activity"]["prompt"] = json!("private");
        assert_eq!(load(&path, &bad), Snapshot::default());
        bad["task"]["activity"]["prompt"] = json!("x".repeat(8192));
        assert_eq!(load(&path, &bad), Snapshot::default());
        fs::write(path.with_file_name("supervisor.lock"), "1").unwrap();
        assert_eq!(load(&path, &card), Snapshot::default());
    }

    #[test]
    fn v2_never_follows_legacy_markers_and_links_are_refused() {
        let (_tmp, path, mut card) = fixture();
        let root = path.ancestors().nth(5).unwrap();
        let run = card["task"]["run"].as_str().unwrap();
        let dir = root.join("var/phase3-24c").join(run);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("flow.json"),
            json!({"run":run,"stage":"edit"}).to_string(),
        )
        .unwrap();
        card["task"].as_object_mut().unwrap().remove("activity");
        assert_eq!(load(&path, &card).node, None);
        card.as_object_mut().unwrap().remove("schema");
        let old = load(&path, &card);
        assert_eq!(old.node, Some(2));
        assert!(old.activity.is_none() && old.elapsed_ms.is_none());
        let other = path.with_file_name("copy");
        fs::hard_link(&path, &other).unwrap();
        assert_eq!(Snapshot::load(root), Snapshot::default());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert_eq!(Snapshot::load(root), Snapshot::default());
    }
}
