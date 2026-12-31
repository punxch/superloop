use super::sha as hash;
use crate::desk::Store;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use superloop_app::desk::{Book, Flight};
use superloop_contracts::desk::identifier;

#[path = "delivery_backup.rs"]
mod deliveries;
#[cfg(test)]
#[path = "delivery_backup_tests.rs"]
mod delivery_tests;
#[path = "interrupted.rs"]
mod interrupted;
#[path = "project_backup.rs"]
mod project;

pub(crate) fn read(path: &Path) -> Result<Vec<u8>> {
    ensure!(path.canonicalize()? == path, "备份路径含链接");
    let mut file = File::options()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let info = file.metadata()?;
    ensure!(info.is_file() && info.nlink() == 1 && info.len() <= 32 * 1024 * 1024);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == info.len());
    Ok(bytes)
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::create_dir_all(path.parent().unwrap())?;
    let mut file = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn stopped_db(path: &Path) -> Result<Connection> {
    for suffix in ["sqlite3-wal", "sqlite3-shm", "sqlite3-journal"] {
        ensure!(
            matches!(path.with_extension(suffix).symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            "数据库有未清理的日志"
        );
    }
    ensure!(
        path.canonicalize()? == path
            && path.symlink_metadata()?.is_file()
            && path.metadata()?.nlink() == 1
    );
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF")?;
    let check: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    ensure!(check == "ok", "数据库损坏");
    Ok(db)
}

fn rows(db: &Connection, query: &str) -> rusqlite::Result<Vec<Vec<rusqlite::types::Value>>> {
    let mut stmt = db.prepare(query)?;
    let n = stmt.column_count();
    stmt.query_map([], |row| (0..n).map(|i| row.get(i)).collect())?
        .collect()
}

pub(crate) fn audit(db: &Connection, window: &str, status: Option<&Value>) -> Result<Book> {
    replay(db, window, status, None, false)
}

// Only live windows have the original sequence of task cards. A restored copy
// is checked against its pin and must never be used to fill gaps in that sequence.
pub(crate) fn audit_live(
    db: &Connection,
    window: &str,
    status: Option<&Value>,
    dir: &Path,
) -> Result<Book> {
    replay(db, window, status, Some(dir), false)
}

// Only the live supervisor may recover an active attempt. Archive and
// rollback readers continue to require a completely quiescent window.
pub(crate) fn audit_restarting(db: &Connection, window: &str, dir: &Path) -> Result<Book> {
    replay(db, window, None, Some(dir), true)
}

fn replay(
    db: &Connection,
    window: &str,
    status: Option<&Value>,
    live: Option<&Path>,
    restarting: bool,
) -> Result<Book> {
    let mut replay = Store::open(Path::new(":memory:"), window.into())?;
    let schema = "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY name";
    ensure!(
        rows(db, schema)? == rows(&replay.db, schema)?,
        "队列结构不兼容"
    );
    ensure!(rows(db, "SELECT code FROM window")? == rows(&replay.db, "SELECT code FROM window")?);
    // A restart must not hide an interrupted publication. Check each card at
    // its own replay position, before later rejections change the visible list.
    let rejection_window = match live {
        Some(dir) if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM events WHERE kind='reject')
             AND NOT EXISTS(SELECT 1 FROM events WHERE kind NOT IN ('open','restart','reject','close'))",
            [],
            |r| r.get::<_, bool>(0),
        )? => Some(dir),
        _ => None,
    };
    let mut stmt = db.prepare("SELECT seq,kind,detail,snapshot FROM events ORDER BY seq")?;
    let mut events = stmt.query([])?;
    let mut closed = false;
    let mut pid: u32 = db.query_row("SELECT pid FROM window", [], |r| r.get(0))?;
    while let Some(row) = events.next()? {
        let seq = u64::try_from(row.get::<_, i64>(0)?)?;
        let kind: String = row.get(1)?;
        let detail: Value = serde_json::from_str(&row.get::<_, String>(2)?)?;
        let snapshot: Book = serde_json::from_str(&row.get::<_, String>(3)?)?;
        ensure!(
            !closed && seq == replay.book.seq + 1 && snapshot.seq == seq,
            "事件序号不连续"
        );
        ensure!(
            matches!(
                kind.as_str(),
                "open"
                    | "request"
                    | "reject"
                    | "claim"
                    | "progress"
                    | "finish"
                    | "restart"
                    | "close"
            ),
            "未知事件"
        );
        ensure!((seq == 1) == (kind == "open"));
        if kind == "restart" {
            pid = serde_json::from_value(detail["pid"].clone())?;
        }
        closed = kind == "close";
        if closed {
            ensure!(detail["held"] == json!(snapshot.ready) && detail["clean"].is_boolean());
        }
        if matches!(kind.as_str(), "open" | "close" | "restart" | "reject") {
            let mut previous = json!(replay.book);
            previous["seq"] = json!(seq);
            ensure!(previous == json!(snapshot), "非业务事件改变了队列");
        }
        let started = replay.book.active.is_none() && snapshot.active.is_some();
        let finished = replay.book.active.is_some() && snapshot.active.is_none();
        ensure!((!started || kind == "claim") && finished == (kind == "finish"));
        if kind == "claim" {
            ensure!(detail == json!(snapshot.active));
        }
        if let Some(f) = &snapshot.active {
            ensure!(
                identifier(&f.job)
                    && f.run == format!("{window}-{}-S{}-T{}", f.job, f.step, f.attempt)
            );
            let job = snapshot.jobs.get(&f.job).context("未登记任务")?;
            ensure!(
                f.step == job.state.accepted.checked_add(1).context("步骤溢出")?
                    && job.order.steps.get(job.proofs.len()) == Some(&f.spec)
            );
            if !started {
                ensure!(json!(f) == json!(replay.book.active));
            }
        }
        if rejection_window.is_some() && kind == "reject" {
            // Both the restarting inbox and the closing guard validate the
            // bound bytes. Old unbound notices are only historical evidence.
            ensure!(detail.get("sha256").is_some(), "拒绝事件未绑定原件");
        }
        replay.commit(&kind, detail, snapshot)?;
        if let Some(dir) = rejection_window {
            let path = dir.join("cards").join(format!("{seq:04}.md"));
            ensure!(
                read(&path)? == crate::desk::pilot_card(&replay, !closed)?.as_bytes(),
                "拒绝窗口第 {seq} 条任务卡与事件不符"
            );
        }
    }
    let book = &replay.book;
    ensure!(
        book.seq > 0 && closed == status.is_some() && (restarting || book.active.is_none()),
        "窗口状态不一致"
    );
    if let Some(dir) = rejection_window
        && !closed
    {
        ensure!(
            super::card(dir, window)?
                == json!({"window":window,"pid":pid,"open":true,
                "book":book,"card":crate::desk::pilot_card(&replay, true)?}),
            "拒绝窗口末次状态与任务卡不符"
        );
    }
    ensure!(
        db.query_row("SELECT count(*) FROM attempts", [], |r| r.get::<_, i64>(0))?
            == i64::try_from(book.launches)?
    );
    if let Some(status) = status {
        ensure!(book.jobs.values().flat_map(|j| &j.proofs).all(|p| {
            [&p.candidate, &p.diff]
                .iter()
                .all(|s| s.len() == 64 && s.is_ascii())
        }));
        ensure!(
            *status
                == json!({"window":window,"pid":pid,"open":false,"book":book,"card":crate::desk::pilot_card(&replay,false)?}),
            "缺少一致的停机记录"
        );
    }
    for table in [
        "requests",
        "deliveries",
        "attempts",
        "jobs",
        "proofs",
        "receipts",
    ] {
        let query = format!("SELECT * FROM {table} ORDER BY rowid");
        ensure!(
            rows(db, &query)? == rows(&replay.db, &query)?,
            "事件与 {table} 不一致"
        );
    }
    Ok(replay.book)
}

fn calls(db: &Connection) -> Result<Value> {
    let mut stmt = db.prepare("SELECT json_object('operation',operation,'call',call,'role',role,'reserved',reserved,'start',start,'actual',actual,'exit',exit,'end',end) FROM calls ORDER BY rowid")?;
    let list = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|r| Ok(serde_json::from_str(&r?)?))
        .collect::<Result<Vec<Value>>>()?;
    Ok(Value::Array(list))
}

fn observed_calls(evidence: &Value) -> Result<Vec<Value>> {
    Ok(evidence["observations"]
        .as_array()
        .context("缺少调用记录")?
        .iter()
        .filter(|v| v.get("operation_id").is_some())
        .map(|v| {
            json!({"operation":v["operation_id"],"call":v["call_id"],"role":v["action"],
                    "reserved":v["reserved"],"start":v["started_us"],"actual":v["actual"],
                    "exit":v["exit"],"end":v["ended_us"]})
        })
        .collect())
}

fn available(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(info) => {
            ensure!(!info.is_symlink());
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn export_run(
    root: &Path,
    output: &Path,
    offline: bool,
    f: &Flight,
    result: &Value,
    book: &Book,
    index: &mut Value,
) -> Result<()> {
    let run = &f.run;
    let src = root.join(run);
    let dest = output.join("runs").join(run);
    let job = book.jobs.get(&f.job).context("未登记任务")?;
    if result["status"] == "error"
        && (result.get("component").is_some() || available(&src.join("vault/permit.json"))?)
    {
        ensure!(
            book.frozen
                && job.state.frozen
                && !job.state.success
                && job.receipt.is_none()
                && job.proofs.iter().all(|p| p.run != *run)
        );
        return interrupted::export(root, &dest, offline, f, result, job, index);
    }
    if let Some(alias) = job.order.text.strip_prefix("project/")
        && job.order.name == format!("project_{alias}")
    {
        return project::export(root, &dest, offline, f, result, job, index);
    }
    let proof = job.proofs.iter().find(|p| p.run == *run);
    let complete = matches!(
        result["status"].as_str(),
        Some("pass" | "retry" | "cancelled")
    );
    let mut evidence = Value::Null;
    let mut hashes = BTreeMap::new();
    for name in [
        "evidence.json",
        "vault/step.json",
        "vault/contract.json",
        "sealed/units.py",
        "sealed/check.py",
        "diff.patch",
    ] {
        let path = src.join(name);
        if !complete && !available(&path)? {
            continue;
        }
        let bytes = read(&path)?;
        if name == "evidence.json" {
            evidence = serde_json::from_slice(&bytes)?;
            ensure!(evidence["schema"] == 1 && evidence["job"] == *run);
        } else if name == "vault/step.json" {
            let step: Value = serde_json::from_slice(&bytes)?;
            ensure!(
                step == json!({"attempt":f.attempt,"limit":f.spec.limit,"challenge":f.spec.challenge,"delay":f.spec.delay,"text":job.order.text})
            );
        }
        write(&dest.join(name), &bytes)?;
        hashes.insert(name, hash(&bytes));
    }
    let ledger = if offline {
        src.join("calls.json")
    } else {
        src.join("vault/supervisor.sqlite3")
    };
    let mut pending = vec![];
    let mut total = 0u64;
    let mut ids = Vec::new();
    {
        let records = if offline {
            serde_json::from_slice(&read(&ledger)?)?
        } else {
            let db = stopped_db(&ledger)?;
            if evidence.get("completion_delivery").is_some() {
                project::verify_journal(&db, &evidence)?;
            } else {
                deliveries::compare(&db, &evidence)?;
            }
            calls(&db)?
        };
        if complete {
            let observed = observed_calls(&evidence)?;
            ensure!(records == json!(observed), "调用账与证据不符");
        }
        for (i, r) in records
            .as_array()
            .context("调用账格式错误")?
            .iter()
            .enumerate()
        {
            let id = format!("{run}-call-{}", i + 1);
            ensure!(r["call"] == id && r["operation"] == format!("{run}-op-{}", i + 1));
            let reserved = r["reserved"].as_u64().context("缺少预留量")?;
            if r["actual"].is_null() || r["exit"].is_null() {
                index["unsettled"][&id] = json!(reserved);
                pending.push(id.clone());
            } else {
                let actual = r["actual"].as_u64().context("计量错误")?;
                ensure!(actual <= reserved);
                total = total.checked_add(actual).context("计量溢出")?;
            }
            ids.push(id);
        }
        let bytes = serde_json::to_vec(&records)?;
        write(&dest.join("calls.json"), &bytes)?;
        hashes.insert("calls.json", hash(&bytes));
    }
    if !evidence.is_null() {
        ensure!(evidence["unsettled"] == json!(pending), "未结算调用不一致");
    }
    if evidence.get("completion_delivery").is_some() {
        ensure!(f.mode == superloop_core::Mode::B);
        let permit = read(&src.join("vault/permit.json"))?;
        deliveries::record(index, run, None, &evidence, &permit)?;
        write(&dest.join("vault/permit.json"), &permit)?;
        hashes.insert("vault/permit.json", hash(&permit));
    }
    if complete {
        ensure!(
            !ids.is_empty()
                && pending.is_empty()
                && result["tokens"] == total
                && result["run"] == *run
        );
        ensure!(
            result["contract"] == hashes["vault/contract.json"]
                && result["candidate"] == hashes["sealed/units.py"]
                && result["diff"] == hashes["diff.patch"]
                && evidence["contract"]["contract_ref"] == result["contract"]
                && evidence["contract"]["public_ref"] == hashes["sealed/check.py"],
            "交付材料不一致"
        );
    } else {
        ensure!(book.frozen && proof.is_none(), "未确认的尝试必须隔离");
    }
    if let Some(p) = proof {
        let delivery = &evidence["observations"]
            .as_array()
            .and_then(|a| a.last())
            .context("缺少交付记录")?["delivery"];
        ensure!(
            delivery["after"] == p.candidate
                && delivery["diff_ref"] == p.diff
                && delivery["before"] == evidence["contract"]["baseline_ref"]
                && delivery["reverted"] == delivery["before"]
        );
        ensure!(
            result["status"] == "pass"
                && result["candidate"] == p.candidate
                && result["diff"] == p.diff
                && result["contract"] == p.contract
                && hashes["evidence.json"] == p.evidence
                && evidence["trial_receipts"] == json!([run])
                && evidence["proofs"][0]["candidate"] == p.candidate
                && evidence["proofs"][0]["contract"] == p.contract,
            "验收凭证冲突"
        );
        index["proofs"][run] = json!(p);
    }
    index["operations"][run] = json!(ids);
    for (name, sha) in hashes {
        index["files"][format!("runs/{run}/{name}")] = json!(sha);
    }
    Ok(())
}

fn build(
    dir: &Path,
    runs: &Path,
    window: &str,
    output: &Path,
    trusted: Option<&Value>,
    fault: bool,
) -> Result<Value> {
    ensure!(
        identifier(window)
            && dir.canonicalize()? == dir
            && output.canonicalize()? == output
            && !output.starts_with(dir)
            && fs::read_dir(output)?.next().is_none()
    );
    let mut index = json!({"schema":1,"window":window,"files":{},"requests":[],"operations":{},"proofs":{},"receipts":{},"reservations":{},"unsettled":{}});
    for file in ["queue.sqlite3", "status.json"] {
        let bytes = read(&dir.join(file))?;
        let sha = hash(&bytes);
        if let Some(expected) = trusted {
            ensure!(expected["files"][file] == sha, "备份文件摘要不符");
        }
        index["files"][file] = json!(sha);
        write(&output.join(file), &bytes)?;
    }
    let db = stopped_db(&output.join("queue.sqlite3"))?;
    let status: Value = serde_json::from_slice(&read(&output.join("status.json"))?)?;
    let book = audit(&db, window, Some(&status))?;
    archive_rejections(&db, dir, output, window, trusted.is_some(), &mut index)?;
    index["seq"] = json!(book.seq);
    let requests = db
        .prepare("SELECT id FROM requests ORDER BY rowid")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    index["requests"] = json!(requests);
    let mut attempts = db.prepare("SELECT spec,result FROM attempts ORDER BY started")?;
    let mut rows = attempts.query([])?;
    let mut failed = false;
    while let Some(row) = rows.next()? {
        let f: Flight = serde_json::from_str(&row.get::<_, String>(0)?)?;
        let result: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
        export_run(
            runs,
            output,
            trusted.is_some(),
            &f,
            &result,
            &book,
            &mut index,
        )?;
        if fault {
            ensure!(!failed, "隔离后又有派发");
            match result["status"].as_str() {
                Some("error") => {
                    ensure!(index["interrupted"][&f.run].is_object(), "缺少作者退出证据");
                    failed = true;
                }
                Some("pass" | "retry" | "cancelled") => {}
                _ => anyhow::bail!("尝试结果不明"),
            }
        }
    }
    if fault {
        ensure!(book.frozen == failed, "隔离与尝试记录不符");
    }
    for (id, job) in &book.jobs {
        for (step, p) in job.proofs.iter().enumerate() {
            ensure!(
                p.run.starts_with(&format!("{window}-{id}-S{}-T", step + 1))
                    && index["proofs"][&p.run] == json!(p)
            );
        }
        for p in &job.inherited {
            ensure!(index["proofs"][&p.run] == json!(p));
        }
        if let Some(receipt) = &job.receipt {
            ensure!(*receipt == format!("OK-{}", job.proofs.last().context("回执缺少凭证")?.run));
            index["receipts"][id] = json!(receipt);
        }
        index["reservations"][id] =
            json!({"held":job.state.held,"reservations":job.state.reservations});
    }
    if fault {
        archive_fault_requests(&db, dir, output, &status, &mut index, trusted.is_none())?;
    }
    let bytes = serde_json::to_vec_pretty(&index)?;
    if let Some(expected) = trusted {
        ensure!(*expected == index, "备份索引不一致");
    }
    write(&output.join("manifest.json"), &bytes)?;
    let mut pin = json!({"window":window,"seq":book.seq,"sha256":hash(&bytes),
        "receipts":index["receipts"].as_object().unwrap().len(),
        "reservations":index["reservations"],"unsettled":index["unsettled"]});
    if let Some(proof) = index.get("guard_exit") {
        pin["guard_exit"] = proof.clone();
    }
    Ok(pin)
}

pub(super) fn create(dir: &Path, window: &str, output: &Path) -> Result<Value> {
    snapshot(dir, window, output, false)
}

pub(super) fn create_fault(dir: &Path, window: &str, output: &Path) -> Result<Value> {
    snapshot(dir, window, output, true)
}

fn snapshot(dir: &Path, window: &str, output: &Path, fault: bool) -> Result<Value> {
    let runs = std::env::current_dir()?.join("var/phase3-24c");
    let _db = stopped_db(&dir.join("queue.sqlite3"))?;
    let reply = build(dir, &runs, window, output, None, fault)?;
    for file in ["queue.sqlite3", "status.json"] {
        ensure!(
            read(&dir.join(file))? == read(&output.join(file))?,
            "停机记录在备份时发生变化"
        );
    }
    Ok(reply)
}

// Preserve rejected bytes privately, separate from the accepted request archive.
// Restore replays the same check against the pinned copy, never the live inbox.
fn archive_rejections(
    db: &Connection,
    dir: &Path,
    output: &Path,
    window: &str,
    restoring: bool,
    index: &mut Value,
) -> Result<()> {
    let source = dir.join(if restoring { "rejected" } else { "inbox" });
    let mut stmt = db.prepare("SELECT detail FROM events WHERE kind='reject' ORDER BY seq")?;
    for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
        let event: Value = serde_json::from_str(&row?)?;
        let file = event["file"].as_str().context("缺少拒绝文件名")?;
        let bytes = crate::desk::rejected_file(&source, window, &event)?;
        ensure!(
            !dir.join("requests").join(file).try_exists()?,
            "拒绝文件与请求归档冲突"
        );
        let path = format!("rejected/{file}");
        write(&output.join(&path), &bytes)?;
        index["files"][&path] = event["sha256"].clone();
    }
    Ok(())
}

fn archive_fault_requests(
    db: &Connection,
    dir: &Path,
    output: &Path,
    status: &Value,
    index: &mut Value,
    live: bool,
) -> Result<()> {
    index["quarantined"] = json!(true);
    if live {
        let stamp: String = db.query_row(
            "SELECT detail FROM events WHERE seq=1 AND kind='open'",
            [],
            |r| r.get(0),
        )?;
        let info = dir.join("queue.sqlite3").symlink_metadata()?;
        ensure!(
            serde_json::from_str::<Value>(&stamp)? == json!({"dev":info.dev(),"ino":info.ino()}),
            "隔离队列身份已变化"
        );
    }
    let mut requests = db.prepare("SELECT detail FROM events WHERE kind='request' ORDER BY seq")?;
    let mut count = 0;
    for row in requests.query_map([], |r| r.get::<_, String>(0))? {
        let event: Value = serde_json::from_str(&row?)?;
        let file = event["file"].as_str().context("缺少请求文件名")?;
        ensure!(file.strip_suffix(".txt").is_some_and(identifier));
        let path = format!("requests/{file}");
        let bytes = read(&dir.join(&path))?;
        let original: super::Request = serde_json::from_slice(&bytes)?;
        ensure!(
            json!(original)
                == json!({"protocol_version":1,"window":status["window"],
            "request_id":event["id"],"session":event["session"],"op":event["op"]}),
            "隔离请求与原始事件不符"
        );
        index["files"][&path] = json!(hash(&bytes));
        write(&output.join(&path), &bytes)?;
        count += 1;
    }
    if live {
        ensure!(
            fs::read_dir(dir.join("requests"))?.count() == count,
            "存在未登记的请求"
        );
    }
    let detail: String = db.query_row(
        "SELECT detail FROM events WHERE kind='close' ORDER BY seq DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let detail: Value = serde_json::from_str(&detail)?;
    ensure!(detail["clean"] == false, "缺少异常关闭事件");
    if let Some(proof) = detail.get("guard_exit") {
        ensure!(proof.is_object() && count == 0 && status["book"]["jobs"] == json!({}));
        index["guard_exit"] = proof.clone();
    }
    Ok(())
}

fn compare_tree(source: &Path, staged: &Path) -> Result<()> {
    ensure!(source.symlink_metadata()?.is_dir());
    let expected = fs::read_dir(staged)?.collect::<std::io::Result<Vec<_>>>()?;
    ensure!(
        fs::read_dir(source)?.count() == expected.len(),
        "备份含未登记文件"
    );
    for entry in expected {
        let path = source.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            compare_tree(&path, &entry.path())?;
        } else {
            ensure!(read(&path)? == read(&entry.path())?, "恢复内容不一致");
        }
    }
    Ok(())
}

pub(super) fn restore(backup: &Path, window: &str, digest: &str, output: &Path) -> Result<Value> {
    let bytes = read(&backup.join("manifest.json"))?;
    ensure!(hash(&bytes) == digest, "备份索引摘要不符");
    let expected: Value = serde_json::from_slice(&bytes)?;
    ensure!(expected["window"] == window && matches!(expected["schema"].as_u64(), Some(1 | 2)));
    let reply = build(
        backup,
        &backup.join("runs"),
        window,
        output,
        Some(&expected),
        expected["quarantined"] == true,
    )?;
    compare_tree(backup, output)?;
    ensure!(reply["sha256"] == digest);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use superloop_app::desk::Ready;
    use tempfile::TempDir;

    fn queue() -> Result<(TempDir, Store)> {
        queue_with("A")
    }

    fn queue_with(mode: &str) -> Result<(TempDir, Store)> {
        let dir = TempDir::new()?;
        let mut store = Store::open(&dir.path().join("queue.sqlite3"), "pilot".into())?;
        store.commit("open", json!({}), Book::default())?;
        let req = json!({"protocol_version":1,"session":"local","window":"pilot","request_id":"one",
            "op":{"type":"submit","order":{"name":"甲","text":"逐项限幅","mode":mode,"steps":[{"limit":13}]}}});
        store.accept("one.txt", serde_json::from_value(req)?, &Ready::default())?;
        Ok((dir, store))
    }

    pub(super) fn close(dir: &TempDir, mut store: Store) -> Result<()> {
        store.commit(
            "close",
            json!({"clean":!store.book.frozen,"held":store.book.ready}),
            store.book.clone(),
        )?;
        let status = json!({"book":store.book,"window":"pilot","open":false,"pid":std::process::id(),"card":crate::desk::pilot_card(&store,false)?});
        fs::write(dir.path().join("status.json"), status.to_string())?;
        Ok(())
    }

    fn sample() -> Result<TempDir> {
        let (dir, store) = queue()?;
        close(&dir, store)?;
        Ok(dir)
    }

    #[test]
    fn isolated_queue_requires_original_database_and_exact_request_archive() -> Result<()> {
        let tmp = TempDir::new()?;
        let dir = tmp.path().canonicalize()?;
        let path = dir.join("queue.sqlite3");
        let mut store = Store::open(&path, "pilot".into())?;
        let info = path.metadata()?;
        store.commit(
            "open",
            json!({"dev":info.dev(),"ino":info.ino()}),
            Book::default(),
        )?;
        let request = json!({"protocol_version":1,"window":"pilot","session":"pilot","request_id":"one",
            "op":{"type":"submit","order":{"name":"甲","text":"逐项限幅","mode":"A","steps":[{"limit":13}]}}});
        store.accept(
            "one.txt",
            serde_json::from_value(request.clone())?,
            &Ready::default(),
        )?;
        store.commit(
            "close",
            json!({"clean":false,"held":store.book.ready}),
            store.book.clone(),
        )?;
        let status = json!({"book":store.book,"window":"pilot","open":false,"pid":std::process::id(),
            "card":crate::desk::pilot_card(&store,false)?});
        drop(store);
        fs::write(dir.join("status.json"), status.to_string())?;
        let file = dir.join("requests/one.txt");
        let capture = || -> Result<Value> {
            let temp = TempDir::new()?;
            create_fault(&dir, "pilot", &temp.path().canonicalize()?)
        };
        assert!(capture().is_err());
        let mut changed = request.clone();
        changed["request_id"] = json!("two");
        write(&file, &serde_json::to_vec(&changed)?)?;
        assert!(capture().is_err());
        fs::write(&file, request.to_string())?;
        let archive = TempDir::new()?;
        let source = archive.path().canonicalize()?;
        let pin = create_fault(&dir, "pilot", &source)?;
        assert_eq!(pin["receipts"], 0);
        fs::rename(&path, dir.join("original"))?;
        fs::copy(dir.join("original"), &path)?;
        assert!(capture().is_err());
        tmp.close()?;
        let copy = TempDir::new()?;
        let out = copy.path().canonicalize()?;
        assert_eq!(
            restore(&source, "pilot", pin["sha256"].as_str().unwrap(), &out)?,
            pin
        );
        assert_eq!(super::super::read(&out.join("requests/one.txt"))?, request);
        assert_eq!(
            super::super::read(&out.join("status.json"))?["book"]["ready"],
            json!(["J001"])
        );
        Ok(())
    }

    fn claimed() -> Result<(TempDir, Store, Flight)> {
        claimed_with("A")
    }

    pub(super) fn claimed_with(mode: &str) -> Result<(TempDir, Store, Flight)> {
        let (dir, mut store) = queue_with(mode)?;
        let mut next = store.book.clone();
        let f = next
            .claim(
                "pilot",
                &Ready {
                    a: true,
                    b: true,
                    ..Default::default()
                },
            )
            .unwrap();
        store.commit("claim", json!(f), next.clone())?;
        Ok((dir, store, f))
    }

    #[test]
    fn accepted_patch_and_receipt_survive_offline_restore() -> Result<()> {
        use superloop_core::Phase;
        let (dir, mut store, f) = claimed()?;
        let runs = dir.path().canonicalize()?.join("runs");
        let folder = runs.join(&f.run);
        let run = &f.run;
        let patch = b"delivery";
        let contract = hash(b"{}");
        let candidate = hash(b"units");
        let diff = hash(patch);
        let op = format!("{run}-op-1");
        let call = format!("{run}-call-1");
        let evidence = json!({"schema":1,"job":run,"unsettled":[],"trial_receipts":[run],
            "contract":{"contract_ref":contract,"public_ref":hash(b"check"),"baseline_ref":"base"},
            "proofs":[{"candidate":candidate,"contract":contract}],
            "observations":[{"operation_id":op,"call_id":call,"action":"author","reserved":80000,
            "actual":12,"started_us":1,"ended_us":2,"exit":0},
            {"delivery":{"after":candidate,"before":"base","reverted":"base","diff_ref":diff}}]});
        let step = json!({"attempt":1,"limit":13,"delay":0,"challenge":false,"text":"逐项限幅"});
        write(
            &folder.join("evidence.json"),
            &serde_json::to_vec(&evidence)?,
        )?;
        write(&folder.join("vault/step.json"), &serde_json::to_vec(&step)?)?;
        write(&folder.join("vault/contract.json"), b"{}")?;
        write(&folder.join("sealed/units.py"), b"units")?;
        write(&folder.join("sealed/check.py"), b"check")?;
        write(&folder.join("diff.patch"), patch)?;
        let db = Connection::open(folder.join("vault/supervisor.sqlite3"))?;
        db.execute_batch(
            "CREATE TABLE calls(operation,call,role,reserved,start,actual,exit,end);",
        )?;
        db.execute(
            "INSERT INTO calls VALUES(?1,?2,'author',80000,1,12,0,2)",
            [op, call],
        )?;
        drop(db);
        let checks =
            ["public", "private", "repeat", "unchanged"].map(|id| json!({"id":id,"status":"PASS"}));
        let result = json!({"run":run,"tokens":12,"status":"pass","candidate":candidate,"contract":contract,"diff":diff,"checks":checks});
        let mut next = store.book.clone();
        next.progress(run, Phase::Reviewing, None)?;
        next.progress(run, Phase::Verifying, Some((&contract, &candidate)))?;
        store.commit("progress", json!({"run":run}), next.clone())?;
        crate::desk::finish_in(&mut next, &result, &runs)?;
        store.commit("finish", result, next)?;
        close(&dir, store)?;
        let backup = TempDir::new()?;
        let path = backup.path().canonicalize()?;
        let info = build(
            &dir.path().canonicalize()?,
            &runs,
            "pilot",
            &path,
            None,
            false,
        )?;
        dir.close()?;
        let out = TempDir::new()?;
        let digest = info["sha256"].as_str().unwrap();
        let restored = restore(&path, "pilot", digest, &out.path().canonicalize()?)?;
        assert_eq!(restored["receipts"], 1);
        let file = Path::new("runs").join(run).join("diff.patch");
        assert_eq!(fs::read(out.path().join(&file))?, patch);
        fs::write(path.join(file), "changed")?;
        let dst = TempDir::new()?;
        assert!(restore(&path, "pilot", digest, &dst.path().canonicalize()?).is_err());
        Ok(())
    }

    #[test]
    fn interrupted_attempt_preserves_full_reservation_after_source_disappears() -> Result<()> {
        let (dir, mut store, f) = claimed()?;
        let mut next = store.book.clone();
        next.isolate("隔离");
        let state = &mut next.jobs.get_mut("J001").unwrap().state;
        state.held = 1;
        state.reservations.insert("intent".into(), 1);
        store.commit("finish", json!({"status":"error"}), next)?;
        close(&dir, store)?;
        let runs = dir.path().canonicalize()?.join("runs");
        let folder = runs.join(&f.run);
        fs::create_dir_all(folder.join("vault"))?;
        let id = format!("{}-call-1", f.run);
        let db = Connection::open(folder.join("vault/supervisor.sqlite3"))?;
        db.execute_batch(
            "CREATE TABLE calls(operation,call,role,reserved,start,actual,exit,end);",
        )?;
        db.execute(
            "INSERT INTO calls VALUES(?1,?2,'author',80000,1,NULL,NULL,NULL)",
            [format!("{}-op-1", f.run), id.clone()],
        )?;
        drop(db);
        fs::write(
            folder.join("evidence.json"),
            json!({"schema":1,"job":f.run,"unsettled":[id]}).to_string(),
        )?;
        let backup = TempDir::new()?;
        let path = backup.path().canonicalize()?;
        let info = build(
            &dir.path().canonicalize()?,
            &runs,
            "pilot",
            &path,
            None,
            false,
        )?;
        dir.close()?;
        let dst = TempDir::new()?;
        let restored = restore(
            &path,
            "pilot",
            info["sha256"].as_str().unwrap(),
            &dst.path().canonicalize()?,
        )?;
        assert_eq!(restored["unsettled"][&id], 80000);
        assert_eq!(
            restored["reservations"]["J001"]["reservations"]["intent"],
            1
        );
        assert_eq!(restored["receipts"], 0);
        Ok(())
    }

    #[test]
    fn offline_restore_keeps_queued_work_without_resubmitting() -> Result<()> {
        let src = sample()?;
        let backup = TempDir::new()?;
        let dst = TempDir::new()?;
        let path = backup.path().canonicalize()?;
        fs::write(src.path().join("secret"), "not included")?;
        let info = create(&src.path().canonicalize()?, "pilot", &path)?;
        assert_eq!(info["seq"], 3);
        assert_eq!(info["receipts"], 0);
        assert!(!path.join("secret").exists());
        src.close()?;
        let digest = info["sha256"].as_str().unwrap();
        let out = dst.path().canonicalize()?;
        assert!(restore(&path, "other", digest, &out).is_err());
        assert!(restore(&path, "pilot", "bad", &out).is_err());
        assert_eq!(restore(&path, "pilot", digest, &out)?, info);
        let db = stopped_db(&out.join("queue.sqlite3"))?;
        assert_eq!(
            db.query_row("SELECT id FROM requests", [], |r| r.get::<_, String>(0))?,
            "one"
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM attempts", [], |r| r.get::<_, i64>(0))?,
            0
        );
        assert!(restore(&path, "pilot", digest, &out).is_err());
        Ok(())
    }

    #[test]
    fn rejects_unindexed_files_links_and_changed_database() -> Result<()> {
        let src = sample()?;
        let backup = TempDir::new()?;
        let path = backup.path().canonicalize()?;
        let info = create(&src.path().canonicalize()?, "pilot", &path)?;
        let check = || -> Result<()> {
            let out = TempDir::new()?;
            assert!(
                restore(
                    &path,
                    "pilot",
                    info["sha256"].as_str().unwrap(),
                    &out.path().canonicalize()?
                )
                .is_err()
            );
            Ok(())
        };
        fs::write(path.join("extra"), "extra")?;
        check()?;
        fs::remove_file(path.join("extra"))?;
        fs::remove_file(path.join("status.json"))?;
        std::os::unix::fs::symlink(src.path().join("status.json"), path.join("status.json"))?;
        check()?;
        fs::remove_file(path.join("status.json"))?;
        fs::copy(src.path().join("status.json"), path.join("status.json"))?;
        Connection::open(path.join("queue.sqlite3"))?.execute("DELETE FROM requests", [])?;
        check()?;
        let output = TempDir::new()?;
        assert!(create(&path, "pilot", &output.path().canonicalize()?).is_err());
        Ok(())
    }
}
