//! The live guard can close a never-used queue after reaping its workers.
//! No recovery command may generate this evidence from an old status card.
use super::*;
use crate::desk::{Store, pilot_card};
use rusqlite::{Connection, OpenFlags};

pub(super) fn stop_requested(dir: &Path) -> Result<bool> {
    let stop = dir.join("STOP");
    match stop.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
        Ok(_) => {
            ensure!(raw(&stop)?.is_empty(), "停止标记异常");
            Ok(true)
        }
    }
}

fn chain(dir: &Path, db: &Connection, exits: &[Value], stopped: bool) -> Result<u32> {
    ensure!((1..=3).contains(&exits.len()) && (stopped || exits.len() == 3));
    ensure!(stop_requested(dir)? == stopped, "停止条件变化");
    for sub in ["requests", "inbox"] {
        ensure!(
            fs::read_dir(dir.join(sub))?.next().is_none(),
            "存在收件，不能按空窗关闭"
        );
    }
    let path = dir.join("queue.sqlite3");
    let meta = path.symlink_metadata()?;
    let mut pid: u32 = db.query_row("SELECT pid FROM window", [], |r| r.get(0))?;
    for (n, exit) in exits.iter().enumerate() {
        let (kind, detail): (String, String) = db.query_row(
            "SELECT kind,detail FROM events WHERE seq=?1",
            [n as i64 + 1],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let detail: Value = serde_json::from_str(&detail)?;
        if n == 0 {
            ensure!(
                kind == "open" && detail == json!({"dev":meta.dev(),"ino":meta.ino()}),
                "空窗队列身份变化"
            );
        } else {
            pid = serde_json::from_value(detail["pid"].clone())?;
            ensure!(kind == "restart" && detail == json!({"pid":pid}));
        }
        let sig = exit["signal"].as_i64().context("缺少退出信号")?;
        ensure!(
            pid > 1
                && sig > 0
                && *exit == json!({"pid":pid,"attempt":n,"signal":sig,"exit":null})
                && read(&dir.join(format!("owner-{n}")))? == pid
                && read(&dir.join(format!("exit-{n}.json")))? == *exit,
            "空窗监督器与退出记录不符"
        );
    }
    for prefix in ["owner-", "exit-"] {
        let mut count = 0;
        for entry in fs::read_dir(dir)? {
            if entry?
                .file_name()
                .as_encoded_bytes()
                .starts_with(prefix.as_bytes())
            {
                count += 1;
            }
        }
        ensure!(count == exits.len(), "存在额外监督器记录");
    }
    ensure!(read(&dir.join("supervisor.lock"))? == pid);
    Ok(pid)
}

fn empty(book: &Book, seq: usize) -> Result<()> {
    ensure!(
        book.seq == seq as u64
            && book.active.is_none()
            && book.jobs.is_empty()
            && book.ready.is_empty()
            && book.launches == 0
            && !book.frozen,
        "仅允许无业务事件的空窗口"
    );
    Ok(())
}

pub(super) fn close(dir: &Path, w: &str, exits: &[Value], stopped: bool) -> Result<()> {
    // Caller holds the execution slot and admin lock. Occupy the last
    // supervisor lock until the exceptional close is durably published.
    verify_paths(dir, w)?;
    let ctl = control(&home()?)?;
    ensure!(
        ctl.owner == std::process::id()
            && ctl.phase == Phase::Running
            && ctl.window.as_deref() == Some(w)
            && ctl.manifest == package::check(true)?
            && read(&dir.join("binding.json"))?["manifest"] == ctl.manifest
    );
    for file in ["closed.json", "quarantine.json"] {
        ensure!(
            dir.join(file)
                .symlink_metadata()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        );
    }
    let lockfile = File::open(dir.join("supervisor.lock"))?;
    lockfile.try_lock().context("监督器仍在运行")?;
    let path = dir.join("queue.sqlite3");
    let before = sha(&raw(&path)?);
    let db = backup::stopped_db(&path)?;
    let book = backup::audit(&db, w, None)?;
    empty(&book, exits.len())?;
    let pid = chain(dir, &db, exits, stopped)?;
    let previous = card(dir, w)?;
    let prior = Store {
        db,
        window: w.to_owned(),
        book,
    };
    let original_card = pilot_card(&prior, true)?;
    ensure!(
        previous
            == json!({"window":w,"pid":pid,"open":true,"book":prior.book,
                                "card":original_card}),
        "空窗末次任务卡不符"
    );
    let archive = dir.join("cards").join(format!("{:04}.md", prior.book.seq));
    ensure!(raw(&archive)? == original_card.as_bytes());
    let db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
    ensure!(
        chain(dir, &db, exits, stopped)? == pid
            && sha(&raw(&path)?) == before
            && card(dir, w)? == previous
    );
    let mut store = Store {
        db,
        window: w.to_owned(),
        book: prior.book,
    };
    let detail = json!({"clean":false,"held":[],"guard_exit":{"guard":ctl.owner,"stopped":stopped,
                        "exits":exits,"prior_queue":before}});
    store.commit("close", detail, store.book.clone())?;
    let text = pilot_card(&store, false)?;
    let status = json!({"window":w,"pid":pid,"open":false,"book":store.book,"card":text});
    backup::write(
        &dir.join("cards").join(format!("{:04}.md", store.book.seq)),
        text.as_bytes(),
    )?;
    save(&dir.join("status.json"), &status)?;
    drop(store);
    drop(lockfile);
    seal_fault(dir, w, exits.len() as u64 - 1, pid)
}

pub(super) fn verify(
    dir: &Path,
    w: &str,
    attempt: u64,
    pid: u32,
    exit: &Value,
    pin: &Value,
) -> Result<()> {
    let db = backup::stopped_db(&dir.join("queue.sqlite3"))?;
    let book = backup::audit(&db, w, Some(&card(dir, w)?))?;
    empty(&book, attempt as usize + 2)?;
    let detail: String = db.query_row("SELECT detail FROM events WHERE kind='close'", [], |r| {
        r.get(0)
    })?;
    let detail: Value = serde_json::from_str(&detail)?;
    let evidence = &detail["guard_exit"];
    let exits = evidence["exits"].as_array().context("缺少守护退出记录")?;
    let stopped = evidence["stopped"].as_bool().context("缺少停止条件")?;
    ensure!(
        detail["clean"] == false
            && pin["guard_exit"] == *evidence
            && exits.len() == attempt as usize + 1
            && exits.last() == Some(exit)
            && evidence["guard"].as_u64().is_some_and(|p| p > 1)
            && evidence["prior_queue"]
                .as_str()
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            && chain(dir, &db, exits, stopped)? == pid
            && pin["receipts"] == 0
            && pin["reservations"] == json!({})
            && pin["unsettled"] == json!({}),
        "空窗异常关闭证据不符"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_workers_need_exact_ownership_and_an_empty_inbox() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        for sub in ["inbox", "requests"] {
            fs::create_dir(dir.join(sub))?;
        }
        let path = dir.join("queue.sqlite3");
        let mut store = Store::open(&path, "fixture".into())?;
        let meta = path.metadata()?;
        let stamp = json!({"dev":meta.dev(), "ino":meta.ino()});
        store.commit("open", stamp, Book::default())?;
        let pid = std::process::id();
        let exits = [json!({"pid":pid,"attempt":0,"signal":15,"exit":null})];
        let verify = || chain(&dir, &store.db, &exits, true);
        save(&dir.join("supervisor.lock"), &pid)?;
        snapshot_owner(&dir, 0)?;
        let exit = dir.join("exit-0.json");
        let stop = dir.join("STOP");
        fs::write(&stop, [])?;
        assert!(verify().is_err());
        record_once(&exit, &exits[0])?;
        assert!(record_once(&exit, &json!({})).is_err());
        assert_eq!(verify()?, pid);
        assert!(chain(&dir, &store.db, &exits, false).is_err());
        fs::write(&stop, "changed")?;
        assert!(verify().is_err());
        fs::remove_file(&stop)?;
        std::os::unix::fs::symlink("absent", &stop)?;
        assert!(stop_requested(&dir).is_err());
        fs::remove_file(&stop)?;
        assert!(verify().is_err());
        fs::write(&stop, [])?;
        for sub in ["inbox", "requests"] {
            let file = dir.join(sub).join("pending");
            fs::write(&file, [])?;
            assert!(verify().is_err());
            fs::remove_file(file)?;
        }
        assert_eq!(verify()?, pid);
        snapshot_owner(&dir, 1)?;
        assert!(verify().is_err());
        Ok(())
    }

    #[test]
    fn active_or_previously_used_queues_are_not_empty() -> Result<()> {
        let mut book = Book {
            seq: 1,
            ..Default::default()
        };
        empty(&book, 1)?;
        assert!(empty(&book, 2).is_err());
        book.launches = 1;
        assert!(empty(&book, 1).is_err());
        book.launches = 0;
        book.frozen = true;
        assert!(empty(&book, 1).is_err());
        book.frozen = false;
        book.ready.push_back("pending".into());
        assert!(empty(&book, 1).is_err());
        Ok(())
    }
}
