//! Read only the public projections. Never follow a task into its working copy,
//! authorizations, queue database, conversation or evidence files.
use serde::{Deserialize, de::DeserializeOwned};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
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

#[derive(Deserialize)]
struct Card {
    window: String,
    pid: u32,
    open: bool,
    frozen: bool,
    pending: usize,
    completed: usize,
    task: Option<Job>,
}

#[derive(Deserialize)]
struct Job {
    id: String,
    mode: Mode,
    phase: String,
    pause_pending: bool,
    run: Option<String>,
    receipt: bool,
}

#[derive(Deserialize)]
struct Flow {
    run: String,
    stage: String,
    child: Option<String>,
    step: Option<usize>,
    total: Option<usize>,
}

fn read<T: DeserializeOwned>(path: &Path) -> Option<T> {
    if path.canonicalize().ok()? != path {
        return None;
    }
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let stat = file.metadata().ok()?;
    if !stat.is_file() || stat.nlink() != 1 || stat.len() > 4096 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes).ok()?;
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
        if !child.starts_with('C') || !child.ends_with(&format!("-S{step}-T1")) {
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

impl Snapshot {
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
        if card.window != w
            || !alive(card.pid)
            || read::<u32>(&dir.join("supervisor.lock"))? != card.pid
        {
            return None;
        }
        view.pending = card.pending;
        view.completed = card.completed;
        view.closing = !card.open || dir.join("STOP").exists();
        if let Some(job) = card.task {
            if !matches!(
                job.id.as_bytes(),
                [b'J', b'0'..=b'9', b'0'..=b'9', b'0'..=b'9']
            ) {
                return None;
            }
            view.running = job.run.is_some();
            view.paused_after = job.pause_pending;
            if let Some(run) = &job.run {
                if run != &format!("{w}-{}-S1-T1", job.id) {
                    return None;
                }
                view.node = stage(root, run, job.mode, &mut view);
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
            view.task = Some((job.id, job.mode));
        }
        if card.frozen {
            view.status = Status::Blocked;
        }
        if read::<Control>(&control)? != state {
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
