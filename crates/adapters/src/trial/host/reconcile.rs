use super::*;
use rusqlite::OpenFlags;

#[derive(serde::Deserialize)]
struct Invocation {
    n: u64,
    op: String,
    cid: String,
    role: String,
    amount: u64,
    actual: Option<u64>,
    exit: Option<i64>,
    start: u64,
    end: Option<u64>,
}

fn closed_db(vault: &Path) -> Result<Connection> {
    let file = vault.join("supervisor.sqlite3");
    let meta = file.symlink_metadata()?;
    ensure!(meta.is_file() && meta.nlink() == 1);
    for suffix in ["-wal", "-shm", "-journal"] {
        ensure!(
            !vault
                .join(format!("supervisor.sqlite3{suffix}"))
                .try_exists()?
        );
    }
    let db = Connection::open_with_flags(
        file,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN")?;
    ensure!(db.query_row("SELECT count(*) FROM proof", [], |r| r.get::<_, i64>(0))? == 0);
    ensure!(!db.prepare("SELECT 1 FROM trial_receipt")?.exists([])?);
    Ok(db)
}

fn no_change(
    lab: &Lab,
    rows: &[Value],
    call: &Value,
    start: u64,
    end: u64,
) -> Result<(Value, u64)> {
    let marker = rows.last().context("缺少隔离证据")?;
    let vault = lab.path.join("vault");
    let (operation, cid) = lab.ids();
    ensure!(
        marker["grant_spent"] == true
            && call["action"] == "delegate"
            && call["adapter"] == "delegate"
            && call["operation_id"] == operation
            && call["call_id"] == cid
            && call["exit"] == 1
            && call["group_closed"] == true
            && call["started_us"] == start
            && call["ended_us"] == end
            && call["reserved"] == 200000
            && call["stderr_ref"] == digest(b"rack_exit\n")
    );
    let permit = vault.join("permit.json");
    let raw = failure::bytes(&permit)?;
    let issued: Value = serde_json::from_slice(&raw)?;
    let step = &rows
        .iter()
        .find(|r| r.get("step").is_some())
        .context("缺少步骤")?["step"];
    ensure!(
        issued["mode"] == "B"
            && issued["files"] == json!(["units.py"])
            && issued["job_id"] == lab.job
            && issued["call_id"] == cid
            && issued["operation_id"] == operation
            && issued["epoch"] == lab.state.epoch
            && step["run"] == lab.job
            && step["mode"] == "B"
            && issued["step_id"]
                .as_str()
                .and_then(|v| v.parse::<u64>().ok())
                == Some(step["step"].as_u64().context("缺少步骤号")?)
            && issued["attempt_id"]
                .as_str()
                .and_then(|v| v.parse::<u64>().ok())
                == Some(step["attempt"].as_u64().context("缺少尝试号")?)
            && lab.contract["contract_ref"]
                == digest(&failure::bytes(&vault.join("contract.json"))?)
            && lab.contract["public_ref"]
                == digest(&failure::bytes(&lab.path.join("repo/check.py"))?)
    );
    for key in ["contract_ref", "public_ref", "baseline_ref"] {
        ensure!(issued[key] == lab.contract[key]);
    }
    let result = failure::inspect(lab, Some(digest(&raw)), true)?;
    let actual = result.actual().context("无可靠的作者终态")?;
    let info = json!(result);
    ensure!(
        info["stage"] == "worker_no_change"
            && info["meter_ref"] == call["result"]["meter_ref"]
            && info["leader_tokens"] == call["result"]["leader_tokens"]
            && actual <= 200000
    );
    Ok((info, actual))
}

pub(crate) fn reconcile(run: &str) -> Result<Value> {
    ensure!(
        !run.is_empty()
            && run.len() <= 128
            && run.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
        "无效组件编号"
    );
    let root = std::env::current_dir()?.canonicalize()?;
    let path = root.join("var/phase3-24c").join(run);
    let vault = path.join("vault");
    ensure!(
        vault.canonicalize()? == vault && path.join("repo").canonicalize()? == path.join("repo")
    );
    let db = closed_db(&vault)?;
    let evidence = failure::record(&path.join("evidence.json"))?;
    let rows: Vec<Value> = db
        .prepare("SELECT data FROM observations ORDER BY rowid")?
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|item| Ok(serde_json::from_str(&item?)?))
        .collect::<Result<_>>()?;
    let marker = rows.last().context("缺少隔离证据")?;
    ensure!(
        evidence["job"] == run
            && evidence["state"]["success"] == false
            && evidence["observations"] == json!(rows)
            && evidence["trial_receipts"] == json!([])
            && evidence["proofs"] == json!([])
            && marker["quarantined"] == true
            && marker["retry"] == false,
        "仅支持已隔离的失败组件"
    );
    let latest: String = db.query_row(
        "SELECT json_object('n',rowid,'op',operation,'cid',call,'role',role,'amount',reserved,
            'actual',actual,'exit',exit,'start',start,'end',end)
         FROM calls ORDER BY rowid DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let Invocation {
        n,
        op,
        cid,
        role,
        amount,
        actual,
        exit,
        start,
        end,
    } = serde_json::from_str(&latest)?;
    ensure!(
        n > 0
            && cid == format!("{run}-call-{n}")
            && op == format!("{run}-op-{n}")
            && !db
                .prepare("SELECT 1 FROM calls WHERE call!=?1 AND (actual IS NULL OR exit IS NULL)")?
                .exists([&cid])?
            && evidence["unsettled"]
                == if actual.is_none() {
                    json!([cid])
                } else {
                    json!([])
                }
    );
    let mut report = json!({"job":run,"call_id":cid,"operation_id":op,"reserved":amount,"raw_actual":actual,
        "held":amount,"supplemental":null,"stage":"unresolved","delivered":false});
    if role != "delegate" || amount != 200000 || exit != Some(1) || end.is_none() {
        ensure!(actual.is_none(), "不是待核准调用");
        return Ok(report);
    }
    let call = rows
        .iter()
        .find(|r| r["call_id"] == cid)
        .context("缺少委派记录")?;
    ensure!(call.get("actual") == Some(&json!(actual)));
    let mut tools = BTreeMap::new();
    let scoped = rows
        .iter()
        .any(|r| r["tool"] == B_DISPATCH || r["tool"] == B_BRIDGE || r["tool"] == B_ENQUEUE);
    let mut required = vec![
        "extensions/phase3-24c/buddy.py",
        "extensions/phase3-24c/grant.py",
        "extensions/pilot/author.py",
    ];
    if scoped || rows.iter().any(|r| r["tool"] == B_EDITOR) {
        required.push(B_EDITOR);
    }
    if scoped {
        required.extend([B_DISPATCH, B_ENQUEUE, B_BRIDGE]);
    }
    for tool in required {
        let item = rows.iter().find(|r| r["tool"] == tool);
        let sha = item.context("缺少工具登记")?["sha256"]
            .as_str()
            .context("无工具摘要")?;
        let file = root.join(tool);
        ensure!(file.canonicalize()? == file);
        tools.insert(file, sha.to_owned());
    }
    let lab = Lab {
        root,
        path,
        db,
        state: serde_json::from_value(evidence["state"].clone())?,
        job: run.into(),
        calls: n - 1,
        revision: 0,
        threads: rows
            .iter()
            .filter_map(|r| r["result"]["thread"].as_str().map(String::from))
            .collect(),
        tools,
        contract: evidence["contract"].clone(),
        step: None,
        lease: None,
    };
    if let Ok((info, total)) = no_change(&lab, &rows, call, start, end.context("缺少调用终态")?)
    {
        if let Some(recorded) = actual {
            ensure!(recorded == total && call["result"] == info, "记录冲突");
        } else {
            report["supplemental"] = json!(total);
        }
        report["held"] = json!(0);
        report
            .as_object_mut()
            .unwrap()
            .extend(info.as_object().unwrap().clone());
    } else {
        ensure!(actual.is_none(), "原结算无法重现");
    }
    Ok(report)
}
