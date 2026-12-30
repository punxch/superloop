use super::*;
use rustix::process::getppid;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::Duration;

fn paths(dir: &Path) -> Result<Value> {
    let root = std::env::current_dir()?;
    let volume = volume_identity()?;
    let dirs = [
        root.clone(),
        root.join("var"),
        home()?,
        root.join(RUNS),
        dir.to_owned(),
        dir.join("inbox"),
        dir.join("requests"),
        dir.join("cards"),
    ];
    let ids = dirs
        .iter()
        .map(|p| identity(p))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        ids.iter().all(|m| m[0] == volume[0]),
        "请在指定的本机卷运行"
    );
    Ok(json!({"directories":ids,"volume":volume}))
}

pub(super) fn verify_paths(dir: &Path, w: &str) -> Result<()> {
    let b = read(&dir.join("binding.json"))?;
    ensure!(
        b["window"] == w && b["paths"] == paths(dir)?,
        "窗口或目录身份变化"
    );
    Ok(())
}

pub(crate) fn check_runtime(dir: &Path, w: &str) -> Result<()> {
    let ctl = control(&home()?)?;
    ensure!(
        ctl.phase == Phase::Running
            && ctl.window.as_deref() == Some(w)
            && getppid().map(|p| p.as_raw_pid() as u32) == Some(ctl.owner),
        "守护已退出或窗口失效"
    );
    verify_paths(dir, w)?;
    ensure!(package::check(false)? == ctl.manifest, "运行清单变化");
    Ok(())
}

pub(super) fn serving(dir: &Path, snapshot: &Value) -> bool {
    let path = dir.join("supervisor.lock");
    let Ok(slot) = File::open(&path) else {
        return false;
    };
    matches!(slot.try_lock(), Err(std::fs::TryLockError::WouldBlock))
        && read(&path).is_ok_and(|pid| pid == snapshot["pid"])
}

pub(super) fn worker(w: &str) -> Result<()> {
    let dir = window(&home()?, w)?;
    check_runtime(&dir, w)?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let ticket: Value = serde_json::from_str(&line)?;
    let file = ticket["name"].as_str().context("缺少启动凭证")?;
    ensure!(identifier(file) && file.starts_with("ticket") && read(&dir.join(file))? == ticket);
    let attempt = ticket["attempt"].as_u64().context("未指定恢复次数")?;
    ensure!(attempt <= 2);
    let mut owner = lock(&dir.join("supervisor.lock"))?;
    owner.set_len(0)?;
    writeln!(owner, "{}", std::process::id())?;
    owner.sync_all()?;
    snapshot_owner(&dir, attempt)?;
    crate::desk::serve_pilot(&dir, w, attempt != 0)?;
    let state = card(&dir, w)?;
    ensure!(
        state["open"] == false
            && state["book"]["active"].is_null()
            && state["book"]["frozen"] == false,
        "退出状态待核对"
    );
    let seal = json!({"seq":state["book"]["seq"],"window":w,"queue":sha(&raw(&dir.join("queue.sqlite3"))?),
        "status":sha(&raw(&dir.join("status.json"))?)});
    save(&dir.join("closed.json"), &seal)
}

fn snapshot_owner(dir: &Path, attempt: u64) -> Result<()> {
    let mut f = File::create_new(dir.join(format!("owner-{attempt}")))?;
    writeln!(f, "{}", std::process::id())?;
    f.sync_all()?;
    Ok(())
}
pub(super) fn closed(dir: &Path, w: &str) -> Result<Value> {
    verify_paths(dir, w)?;
    ensure!(
        dir.join("quarantine.json")
            .symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "隔离记录与正常关闭冲突"
    );
    let seal = read(&dir.join("closed.json"))?;
    ensure!(
        seal["window"] == w
            && seal["queue"] == sha(&raw(&dir.join("queue.sqlite3"))?)
            && seal["status"] == sha(&raw(&dir.join("status.json"))?),
        "原库或任务卡已变化"
    );
    Ok(seal)
}

// Only the waiting parent can record this at the point of abnormal exit.
// Never backfill a missing seal from an old installation during recovery.
fn fault_record(dir: &Path, w: &str, attempt: u64, pid: u32, pin: &Value) -> Result<Value> {
    ensure!(attempt <= 2 && pid > 1);
    let status = card(dir, w)?;
    let exit = read(&dir.join(format!("exit-{attempt}.json")))?;
    let supervisor = dir.join("supervisor.lock");
    ensure!(
        dir.join("closed.json")
            .symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            && status["pid"] == pid
            && status["open"] == false
            && status["book"]["active"].is_null()
            && status["book"]["seq"] == pin["seq"]
            && pin["window"] == w
            && exit == json!({"pid":pid,"attempt":attempt,"exit":1,"signal":null})
            && read(&dir.join(format!("owner-{attempt}")))? == pid
            && read(&supervisor)? == pid,
        "未确认异常关闭或监督器退出"
    );
    let idle = File::open(supervisor)?;
    idle.try_lock().context("监督器仍在运行")?;
    Ok(json!({"window":w,"seq":pin["seq"],"pin":pin,"exit":exit,
        "binding":sha(&raw(&dir.join("binding.json"))?),
        "queue":sha(&raw(&dir.join("queue.sqlite3"))?),
        "status":sha(&raw(&dir.join("status.json"))?)}))
}

pub(super) fn fault(dir: &Path, w: &str, pin: &Value) -> Result<Value> {
    verify_paths(dir, w)?;
    let record = read(&dir.join("quarantine.json")).context("缺少隔离时的关闭证据")?;
    let attempt = serde_json::from_value(record["exit"]["attempt"].clone())?;
    let pid = serde_json::from_value(record["exit"]["pid"].clone())?;
    ensure!(
        record == fault_record(dir, w, attempt, pid, pin)?,
        "隔离现场或备份已变化"
    );
    Ok(record)
}

fn supervise(dir: &Path, w: &str) -> Result<()> {
    for n in 0..=2 {
        if n > 0 {
            std::thread::sleep(Duration::from_millis(300 * n));
        }
        let ticket = tempfile::Builder::new()
            .prefix("ticket")
            .rand_bytes(22)
            .tempfile_in(dir)?;
        let args = json!({"name":ticket.path().file_name().unwrap().to_str().unwrap(),"attempt":n});
        serde_json::to_writer(ticket.as_file(), &args)?;
        ticket.as_file().sync_all()?;
        let mut child = Command::new(std::env::current_exe()?)
            .args(["pilot", "--worker", w])
            .stdin(Stdio::piped())
            .spawn()?;
        let sent = writeln!(child.stdin.take().unwrap(), "{args}");
        let exit = child.wait()?;
        save(
            &dir.join(format!("exit-{n}.json")),
            &json!({"pid":child.id(),"attempt":n,"signal":exit.signal(),"exit":exit.code()}),
        )?;
        sent?;
        if exit.success() && dir.join("closed.json").is_file() {
            return Ok(());
        }
        if exit.code() == Some(1) {
            let backups = home()?.join("backups");
            identity(&backups)?;
            let stage = tempfile::tempdir_in(backups)?;
            let pin =
                backup::create_fault(dir, w, stage.path()).context("无法确认隔离现场，保持停派")?;
            let record = fault_record(dir, w, n, child.id(), &pin)?;
            save(&dir.join("quarantine.json"), &record)?;
        }
        ensure!(
            exit.signal().is_some() && !dir.join("STOP").try_exists()?,
            "监督器退出异常，停止派发"
        );
        verify_paths(dir, w)?;
    }
    bail!("已达到两次重启上限，执行位隔离")
}

pub(super) fn start() -> Result<()> {
    let base = home()?;
    let gate = admin(&base)?;
    let mut state = control(&base)?;
    ensure!(
        matches!(state.phase, Phase::Ready | Phase::Stopped),
        "入口关闭或已有活动窗口"
    );
    ensure!(package::check(true)? == state.manifest, "版本内容变化");
    let _slot = lock(&Path::new(RUNS).join("slot"))?;
    identity(&base.join("windows"))?;
    let dir = tempfile::Builder::new()
        .prefix("P")
        .rand_bytes(10)
        .tempdir_in(base.join("windows"))?
        .keep();
    let w = dir.file_name().unwrap().to_str().unwrap();
    for sub in ["requests", "inbox", "cards"] {
        make(&dir.join(sub))?;
    }
    save(
        &dir.join("binding.json"),
        &json!({"paths":paths(&dir)?,"window":w,"manifest":state.manifest,"previous":state.window}),
    )?;
    state.phase = Phase::Running;
    state.window = Some(w.into());
    state.owner = std::process::id();
    save(&base.join("control.json"), &state)?;
    drop(gate);
    println!(
        "{}",
        json!({"window":w,"guard":state.owner,"version":VERSION})
    );
    std::io::stdout().flush()?;
    let outcome = supervise(&dir, w);
    let _gate = admin(&base)?;
    ensure!(state.root == identity(&base)? && control(&base)?.owner == state.owner);
    state.phase = if outcome.is_ok() {
        Phase::Stopped
    } else {
        Phase::Quarantined
    };
    state.owner = 0;
    save(&base.join("control.json"), &state)?;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolation_needs_matching_owner_exit_and_idle_lock() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().canonicalize()?;
        let pid = std::process::id();
        let w = "P0123456789";
        let pin = json!({"seq":2,"window":w});
        let record = || fault_record(&dir, w, 0, pid, &pin);
        save(
            &dir.join("status.json"),
            &json!({"window":w,"open":false,"pid":pid,
            "book":{"seq":2,"active":null}}),
        )?;
        fs::write(dir.join("queue.sqlite3"), "queue")?;
        fs::write(dir.join("binding.json"), "binding")?;
        snapshot_owner(&dir, 0)?;
        let lock = dir.join("supervisor.lock");
        save(&lock, &pid)?;
        let exit = dir.join("exit-0.json");
        assert!(record().is_err());
        save(
            &exit,
            &json!({"pid":pid,"attempt":0,"exit":null,"signal":9}),
        )?;
        assert!(record().is_err());
        save(
            &exit,
            &json!({"pid":pid,"attempt":0,"exit":1,"signal":null}),
        )?;
        let busy = File::open(&lock)?;
        busy.try_lock()?;
        assert!(record().is_err());
        drop(busy);
        assert_eq!(record()?["pin"], pin);
        save(&lock, &json!(pid + 1))?;
        assert!(record().is_err());
        save(&lock, &pid)?;
        save(&dir.join("closed.json"), &json!({}))?;
        assert!(record().is_err());
        Ok(())
    }
}
