pub(crate) mod backup;
mod guard;
mod package;
mod switch;
use anyhow::{Context, Result, bail, ensure};
pub(crate) use guard::check_runtime;
pub(crate) use package::{buddy_ready, project_ready};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use superloop_app::desk::Book;
use superloop_contracts::desk::{Request, identifier};
const VERSION: &str = env!("CARGO_PKG_VERSION");
const BASE: &str = "var/phase3-27";
const RUNS: &str = "var/phase3-24c";
pub const HELP: &str = "superloop pilot  3.27 本机试用，仅限内置临时工程
  doctor | version                     检查版本、环境和当前入口
  activate 0.3.27+4.4 | start              选择已安装试用版，手动前台启动
  start --allow-rereview-for 请求号      仅授权本窗该 B 请求一次只读补审，消耗模型额度
  switch 0.3.27+4.4|0.3.27              停机核账后切换，回到首版只开放查询
  switch 0.3.27+4.3                     两版都未开过窗口时恢复上一版
  project 窗口 请求号 工程 A|B          派发 pure|multi|database|web|modules，消耗模型额度
  card 窗口 | status [窗口]             查看中文任务卡或完整 JSON
  status 窗口 任务号                    只读查询单项进度、控制版本和回执
  submit 窗口 请求号 A|B 限幅值         派发一次，消耗模型额度
  control 窗口 请求号 任务号 版本 pause|resume|cancel
  reconcile 组件编号                   只读核对已隔离组件的失败用量
  export 窗口 任务号                    提取已验收补丁与报告
  stop 窗口                            关闭收件，等待当前步骤退出
  backup 窗口 | restore 窗口 | restored 窗口
  rollback 窗口                        当前版回退，关闭入口并保留查询";
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Ready,
    Running,
    Stopped,
    Quarantined,
    RolledBack,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    version: String,
    manifest: String,
    phase: Phase,
    window: Option<String>,
    root: [u64; 2],
    owner: u32,
}
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn raw(p: &Path) -> Result<Vec<u8>> {
    let m = p.symlink_metadata()?;
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.len() <= 32 * 1024 * 1024
            && p.canonicalize()? == std::path::absolute(p)?,
        "文件身份无效 {}",
        p.display()
    );
    Ok(fs::read(p)?)
}
fn read(p: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&raw(p)?)?)
}
pub(crate) fn save(p: &Path, v: &impl Serialize) -> Result<()> {
    let parent = p.parent().context("目录不存在")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(tmp.as_file_mut(), v)?;
    tmp.as_file_mut().write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist(p)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
pub(crate) fn volume_root() -> Result<PathBuf> {
    let name =
        std::env::var_os("SUPERLOOP_VOLUME").context("请用 SUPERLOOP_VOLUME 指定外置卷名")?;
    ensure!(
        Path::new(&name).file_name() == Some(name.as_os_str()),
        "SUPERLOOP_VOLUME 只能填写单个卷名"
    );
    Ok(Path::new("/Volumes").join(name))
}

fn volume_identity() -> Result<[u64; 2]> {
    let volume = identity(&volume_root()?).context("无法核对指定外置卷")?;
    ensure!(
        volume[0] != identity(Path::new("/Volumes"))?[0]
            && volume[0] == identity(&std::env::current_dir()?)?[0],
        "挂载身份不符"
    );
    Ok(volume)
}

fn identity(path: &Path) -> Result<[u64; 2]> {
    let m = path.symlink_metadata()?;
    ensure!(
        m.is_dir() && path.canonicalize()? == std::path::absolute(path)?,
        "目录身份不符 {}",
        path.display()
    );
    Ok([m.dev(), m.ino()])
}
fn make(dir: &Path) -> Result<()> {
    if !dir.try_exists()? {
        fs::create_dir(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    identity(dir)?;
    Ok(())
}
fn open_lock(p: &Path) -> Result<File> {
    let f = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(p)?;
    ensure!(
        f.metadata()?.is_file() && f.metadata()?.nlink() == 1,
        "锁文件异常"
    );
    Ok(f)
}
fn admin(base: &Path) -> Result<File> {
    let f = open_lock(&base.join("admin.lock"))?;
    f.lock()?;
    Ok(f)
}
fn lock(p: &Path) -> Result<File> {
    let f = open_lock(p)?;
    f.try_lock().context("执行位或管理操作已被占用")?;
    Ok(f)
}
fn home() -> Result<PathBuf> {
    let base = std::env::current_dir()?.join(BASE);
    identity(&base)?;
    Ok(base)
}
fn control(base: &Path) -> Result<Control> {
    let state: Control = serde_json::from_slice(
        &raw(&base.join("control.json")).context("尚未激活，先运行 pilot activate 0.3.27+4.4")?,
    )?;
    ensure!(
        state.version == VERSION && state.root == identity(base)?,
        "版本或运行区变化"
    );
    Ok(state)
}
fn window(base: &Path, w: &str) -> Result<PathBuf> {
    ensure!(
        w.len() == 11 && w.starts_with('P') && w.bytes().all(|c| c.is_ascii_alphanumeric()),
        "无效窗口号"
    );
    let dir = base.join("windows").join(w);
    identity(&dir)?;
    Ok(dir)
}
fn card(dir: &Path, w: &str) -> Result<Value> {
    let v = read(&dir.join("status.json")).context("任务卡尚未发布")?;
    ensure!(v["window"] == w, "任务卡窗口不符");
    Ok(v)
}
fn query(base: &Path, state: &Control, w: &str) -> Result<Value> {
    let dir = window(base, w)?;
    let mut v = card(&dir, w)?;
    let running = state.phase == Phase::Running
        && state.window.as_deref() == Some(w)
        && !dir.join("STOP").try_exists()?
        && !dir.join("closed.json").try_exists()?
        && guard::serving(&dir, &v);
    if !running {
        v["open"] = json!(false);
        if let Some(text) = v["card"].as_str() {
            v["card"] = json!(text.replace("可派单", "入口关闭，仅可查询"));
        }
    }
    v["installation"] = json!(state.phase);
    Ok(v)
}

// Project one committed pilot snapshot. Do not parse the card, read the worker's
// files or turn a status read into a queue command.
pub(crate) fn task_status(mut snapshot: Value, w: &str, id: &str) -> Result<Value> {
    use superloop_core::{Kind, Mode, Phase};
    ensure!(snapshot["window"] == w, "任务卡窗口不符");
    ensure!(
        matches!(id.as_bytes(), [b'J', b'0'..=b'9', b'0'..=b'9', b'0'..=b'9']),
        "任务号无效"
    );
    let open = snapshot["open"].as_bool().context("缺少入口状态")?;
    let book: Book = serde_json::from_value(snapshot["book"].take())
        .map_err(|_| anyhow::anyhow!("任务快照无效"))?;
    let j = book.jobs.get(id).context("找不到任务")?;
    let s = &j.state;
    let flight = book.active.as_ref().filter(|f| f.job == id);
    let working = matches!(
        s.phase,
        Phase::Running | Phase::Reviewing | Phase::Verifying | Phase::Cancelling
    );
    // Pilot orders have one queue step, including projects with several components.
    let run = format!("{w}-{id}-S1-T1");
    ensure!(
        s.requests.get(id).is_some_and(|c| c.kind == Kind::Submit
            && c.request.as_deref() == Some(id)
            && c.mode == Some(j.order.mode))
            && j.order.steps.len() == 1
            && s.attempt == 1
            && working == flight.is_some()
            && flight.is_none_or(|f| f.mode == j.order.mode
                && f.step == 1
                && f.attempt == 1
                && f.run == run),
        "任务与派单不符"
    );
    ensure!(
        s.success == (s.phase == Phase::Succeeded)
            && s.success == j.receipt.is_some()
            && s.accepted == u64::from(s.success)
            && s.accepted == j.proofs.len() as u64,
        "任务状态与凭证不符"
    );
    if let Some(receipt) = &j.receipt {
        ensure!(
            !s.cancelled
                && j.proofs.last().is_some_and(|p| p.run == run)
                && receipt == &format!("OK-{run}"),
            "回执与任务不符"
        );
    }
    let author = flight.map(|f| match f.mode {
        Mode::A => "Codex",
        Mode::B => "CodeBuddy",
    });
    Ok(json!({
        "window":w, "seq":book.seq, "open":open, "job_id":id, "control_version":s.control,
        "phase":s.phase, "mode":j.order.mode, "author":author, "pause_pending":s.pause && working && !s.cancelled,
        "accepted_steps":s.accepted, "total_steps":j.order.steps.len(), "tokens":j.tokens,
        "result_available":matches!(s.phase, Phase::Succeeded | Phase::Cancelled | Phase::Stopped),
        "receipt":j.receipt,
    }))
}

fn post(base: &Path, state: &Control, w: &str, id: &str, op: Value) -> Result<Value> {
    ensure!(identifier(id), "无效请求号");
    let dir = window(base, w)?;
    ensure!(
        query(base, state, w)?["open"] == true,
        "入口已关闭或窗口已变更"
    );
    guard::verify_paths(&dir, w)?;
    let msg = serde_json::from_value::<Request>(
        json!({"protocol_version":1,"window":w,"session":"pilot","request_id":id,"op":op}),
    )?;
    let mut tmp = tempfile::Builder::new()
        .prefix("M")
        .rand_bytes(16)
        .tempfile_in(dir.join("inbox"))?;
    serde_json::to_writer(tmp.as_file_mut(), &msg)?;
    tmp.as_file().sync_all()?;
    let path = tmp.path().with_extension("txt");
    tmp.persist_noclobber(&path)?;
    File::open(dir.join("inbox"))?.sync_all()?;
    Ok(
        json!({"window":w,"request_id":id,"file":path.file_name().and_then(|n|n.to_str()),"status":"已投递，受理结果以任务卡为准"}),
    )
}
fn submit(base: &Path, state: &Control, w: &str, id: &str, mode: &str, s: &str) -> Result<Value> {
    let limit: u8 = s.parse().context("限幅值须为 3 至 99 的整数")?;
    ensure!((3..=99).contains(&limit), "限幅值超出范围");
    ensure!(matches!(mode, "A" | "B"), "仅支持 A 或 B");
    ensure!(
        mode != "B" || buddy_ready(),
        "缺少 B 模式依赖或登录，不改派 A"
    );
    let order = json!({"mode":mode,"name":format!("临时限幅{limit}"),"text":format!("按件限幅 {limit}"),"steps":[{"limit":limit}]});
    post(base, state, w, id, json!({"type":"submit","order":order}))
}
fn project(
    base: &Path,
    state: &Control,
    w: &str,
    id: &str,
    alias: &str,
    mode: &str,
) -> Result<Value> {
    let (limit, _) = crate::projects::pilot::spec(
        alias,
        serde_json::from_value(json!(mode)).context("仅支持 A 或 B")?,
    )?;
    ensure!(project_ready(alias), "工程依赖未就绪");
    ensure!(
        mode != "B" || buddy_ready(),
        "缺少 B 模式依赖或登录，不改派 A"
    );
    let order = json!({"mode":mode,"name":format!("project_{alias}"),"text":format!("project/{alias}"),"steps":[{"limit":limit}]});
    post(base, state, w, id, json!({"type":"submit","order":order}))
}
fn export(base: &Path, state: &Control, w: &str, job: &str) -> Result<Value> {
    let snapshot = query(base, state, w)?;
    let book: Book = serde_json::from_value(snapshot["book"].clone())?;
    let j = book.jobs.get(job).context("任务不存在")?;
    ensure!(
        identifier(job) && j.state.success && j.proofs.len() == 1,
        "只提取已成功的单步任务"
    );
    let proof = &j.proofs[0];
    ensure!(
        identifier(&proof.run)
            && proof.run.starts_with(&format!("{w}-{job}-"))
            && j.receipt.as_deref() == Some(&format!("OK-{}", proof.run)),
        "回执不符"
    );
    let db_path = window(base, w)?.join("queue.sqlite3");
    let db = rusqlite::Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    let (record,receipt):(String,String)=db.query_row(
        "SELECT p.proof,r.receipt FROM proofs p JOIN receipts r USING(job) JOIN window w WHERE p.job=?1 AND p.step=1 AND p.run=?2 AND w.code=?3",
        rusqlite::params![job,proof.run,w],|r|Ok((r.get(0)?,r.get(1)?)))?;
    ensure!(
        serde_json::from_str::<Value>(&record)? == json!(proof)
            && j.receipt.as_deref() == Some(&receipt),
        "原库与回执不符"
    );
    let run = Path::new(RUNS).join(&proof.run);
    let alias = j.order.text.strip_prefix("project/");
    let candidate = if alias.is_some() {
        "sealed/tree.json"
    } else {
        "sealed/units.py"
    };
    let patch = raw(&run.join("diff.patch"))?;
    let evidence = raw(&run.join("evidence.json"))?;
    ensure!(
        sha(&patch) == proof.diff
            && sha(&evidence) == proof.evidence
            && sha(&raw(&run.join(candidate))?) == proof.candidate
            && sha(&raw(&run.join("vault/contract.json"))?) == proof.contract,
        "交付摘要变化"
    );
    let mut report = json!({"window":w,"job":job,"project":alias.unwrap_or("units"),"receipt":j.receipt,"mode":j.order.mode,"tokens":j.tokens,
        "proof":proof,"checks":"独立验收、应用复测与撤回通过"});
    if let Some(name) = alias {
        let bundle: Value = serde_json::from_slice(&evidence)?;
        ensure!(
            bundle["job"] == proof.run
                && bundle["project"] == name
                && bundle["report"]["mode"] == json!(j.order.mode),
            "工程凭证不符"
        );
        report["project_receipt"] = bundle["report"]["receipt"].clone();
        report["batch"] = bundle["report"]["batch"].clone();
        report["required_checks"] = json!(crate::projects::pilot::spec(name, j.order.mode)?.1);
    }
    let dir = base.join("deliveries");
    identity(&dir)?;
    let dest = dir.join(&proof.run);
    if !dest.try_exists()? {
        let stage = tempfile::tempdir_in(&dir)?;
        fs::write(stage.path().join("diff.patch"), &patch)?;
        save(&stage.path().join("report.json"), &report)?;
        fs::rename(stage.path(), &dest)?;
    }
    ensure!(
        read(&dest.join("report.json"))? == report && raw(&dest.join("diff.patch"))? == patch,
        "历史交付已变化"
    );
    Ok(json!({"delivery":dest,"report":report}))
}

fn activate(v: &str) -> Result<Value> {
    ensure!(v == VERSION, "没有兼容的统一版本，不允许切换到历史实验");
    let manifest = package::check(true)?;
    volume_identity()?;
    make(Path::new("var"))?;
    make(Path::new(RUNS))?;
    make(Path::new(BASE))?;
    let base = home()?;
    let _gate = admin(&base)?;
    for sub in ["windows", "deliveries", "backups", "restored", "pins"] {
        make(&base.join(sub))?;
    }
    let mut ctl = if base.join("control.json").try_exists()? {
        let old = control(&base)?;
        ensure!(
            !matches!(old.phase, Phase::Quarantined | Phase::Running),
            "窗口未安全关闭"
        );
        ensure!(
            old.manifest == manifest,
            "当前试用版内容与上次不符，不能覆盖原安装"
        );
        old
    } else {
        ensure!(
            fs::read_dir(base.join("windows"))?.next().is_none(),
            "存在历史窗口，缺少版本记录"
        );
        Control {
            version: v.into(),
            manifest,
            phase: Phase::Ready,
            window: None,
            root: identity(&base)?,
            owner: 0,
        }
    };
    ctl.phase = Phase::Ready;
    save(&base.join("control.json"), &ctl)?;
    Ok(json!(ctl))
}
fn archived(base: &Path, w: &str, action: &str, fault: bool) -> Result<Value> {
    ensure!(
        w.len() == 11 && w.starts_with('P') && w.bytes().all(|c| c.is_ascii_alphanumeric()),
        "无效窗口号"
    );
    let backups = base.join("backups");
    let restored = base.join("restored");
    for p in [&backups, &restored, &base.join("pins")] {
        identity(p)?;
    }
    let pin = base.join("pins").join(format!("{w}.json"));
    let original = backups.join(w);
    let copy = restored.join(w);
    let exists = original.try_exists()?;
    if action == "backup" && (!exists || fault) {
        let dir = window(base, w)?;
        let stage = tempfile::tempdir_in(&backups)?;
        let result = if fault {
            let state = control(base)?;
            ensure!(
                state.phase == Phase::Quarantined
                    && state.window.as_deref() == Some(w)
                    && state.owner == 0
                    && package::check(true)? == state.manifest
                    && read(&dir.join("binding.json"))?["manifest"] == state.manifest
            );
            guard::verify_paths(&dir, w)?;
            let source = backup::create_fault(&dir, w, stage.path())?;
            guard::fault(&dir, w, &source)?;
            if exists || pin.try_exists()? {
                ensure!(read(&pin)? == source, "隔离原件与登记备份不符");
            }
            source
        } else {
            let seal = guard::closed(&dir, w)?;
            let result = backup::create(&dir, w, stage.path())?;
            ensure!(
                result["seq"] == seal["seq"] && seal == guard::closed(&dir, w)?,
                "备份时原库发生变化"
            );
            result
        };
        if !exists {
            save(&pin, &result)?;
            fs::rename(stage.path(), &original)?;
            File::open(&backups)?.sync_all()?;
            return Ok(result);
        }
    }
    let expected = read(&pin).context("缺少可信备份记录")?;
    if fault {
        guard::fault(&window(base, w)?, w, &expected)?;
    }
    let digest = expected["sha256"].as_str().context("备份摘要无效")?;
    let prior = action == "restored" || (action == "restore" && copy.try_exists()?);
    let src = if prior { &copy } else { &original };
    identity(src)?;
    let stage = tempfile::tempdir_in(&restored)?;
    let result = backup::restore(src, w, digest, stage.path())?;
    ensure!(result == expected, "恢复结果与备份登记不符");
    if action == "restore" && !prior {
        fs::rename(stage.path(), &copy)?;
        File::open(&restored)?.sync_all()?;
    }
    if action == "restored" {
        return card(&copy, w);
    }
    Ok(result)
}

fn manage(args: &[&str]) -> Result<Value> {
    let base = home()?;
    let _gate = admin(&base)?;
    let mut state = control(&base)?;
    match args {
        ["status", w, job] => task_status(query(&base, &state, w)?, w, job),
        ["status", w] => query(&base, &state, w),
        ["status"] => match &state.window {
            Some(w) => query(&base, &state, w),
            None => Ok(json!({"open":false,"installation":state.phase,"window":null})),
        },
        ["project", w, id, name, mode] => project(&base, &state, w, id, name, mode),
        ["submit", w, id, mode, limit] => submit(&base, &state, w, id, mode, limit),
        ["control", w, id, job, version, act] => {
            ensure!(
                identifier(job) && matches!(*act, "pause" | "cancel" | "resume"),
                "控制参数无效"
            );
            post(
                &base,
                &state,
                w,
                id,
                json!({"type":"control","action":act,"job_id":job,"expected_control_version":version.parse::<u64>()?}),
            )
        }
        ["export", w, job] => export(&base, &state, w, job),
        ["stop", w] => {
            ensure!(state.window.as_deref() == Some(*w), "已切换窗口");
            let dir = window(&base, w)?;
            if state.phase == Phase::Running {
                verify_stop(&dir, w)?;
            }
            Ok(
                json!({"window":w,"phase":state.phase,"open":false,"notice":"停止收件，等待当前步骤退出后核对停机状态"}),
            )
        }
        ["rollback", w] => {
            ensure!(state.window.as_deref() == Some(*w), "回退目标不匹配");
            ensure!(
                state.phase != Phase::Running,
                "先运行 pilot stop 并等待退出"
            );
            if state.phase == Phase::Quarantined {
                let _slot = lock(&Path::new(RUNS).join("slot"))?;
                return switch::prepare_fault(&base, &state, w);
            }
            let dir = window(&base, w)?;
            let seal = guard::closed(&dir, w)?;
            state.phase = Phase::RolledBack;
            save(&base.join("control.json"), &state)?;
            Ok(json!({"window":w,"phase":state.phase,"open":false,"seal":seal,"fallback":"仅查询"}))
        }
        [act @ ("backup" | "restore" | "restored"), w] => {
            ensure!(
                *act == "restored" || state.phase != Phase::Running,
                "先停止派发并确认进程退出"
            );
            let _slot = (*act == "backup" && state.phase == Phase::Quarantined)
                .then(|| lock(&Path::new(RUNS).join("slot")))
                .transpose()?;
            archived(
                &base,
                w,
                act,
                state.phase == Phase::Quarantined && state.window.as_deref() == Some(*w),
            )
        }
        _ => bail!(HELP),
    }
}
fn verify_stop(dir: &Path, w: &str) -> Result<()> {
    guard::verify_paths(dir, w)?;
    let p = dir.join("STOP");
    if !p.try_exists()? {
        File::create_new(p)?.sync_all()?;
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

pub fn execute(args: &[String]) -> Result<()> {
    let argv: Vec<_> = args.iter().map(String::as_str).collect();
    let value = match argv.as_slice() {
        ["card", w] => {
            let view = manage(&["status", w])?;
            print!("{}", view["card"].as_str().context("任务卡无效")?);
            return Ok(());
        }
        ["--worker", w] => return guard::worker(w),
        [] | ["--help"] => {
            println!("{HELP}");
            return Ok(());
        }
        ["version"] => {
            json!({"version":VERSION,"schema":1,"project":"units","projects":package::PROJECTS})
        }
        ["doctor"] => package::doctor(),
        ["reconcile", run] => crate::trial::reconcile(run)?,
        ["switch", v] => switch::select(v)?,
        ["activate", v] => activate(v)?,
        ["start"] => return guard::start(None),
        ["start", "--allow-rereview-for", request] => return guard::start(Some(request)),
        rest => manage(rest)?,
    };
    println!("{}", serde_json::to_string(&value)?);
    Ok(())
}
