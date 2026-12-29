use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command};
use superloop_core::{
    Command as Request, Decision, Effect, Fact, Input, Kind, Phase, State, decide,
};

const REQUEST: &str = "withdraw:1";
const LIMIT: u64 = 2;

const SERVICE: &str = r#"
import hashlib, json, os, sqlite3, sys

mode, op, *args = sys.argv[1:]
if mode == "lookup":
    db = sqlite3.connect("file:business.sqlite3?mode=ro", uri=True, timeout=0.05)
    try:
        if not db.execute("SELECT 1 FROM sqlite_schema WHERE type='view' AND name='lookup'").fetchone():
            print(json.dumps("Unsupported"))
        else:
            row = db.execute("SELECT call,digest,receipt FROM lookup WHERE op=?", (op,)).fetchone()
            if row:
                print(json.dumps({"Committed": row}))
            else:
                safe = db.execute("SELECT 1 FROM pragma_index_list('ledger') WHERE name='once_per_op' AND [unique]=1").fetchone()
                print(json.dumps({"Absent": bool(safe)}))
    except sqlite3.OperationalError as error:
        if error.sqlite_errorcode != sqlite3.SQLITE_BUSY:
            raise
        print(json.dumps(error.sqlite_errorname))
    sys.exit()

call, request = args
if mode == "conflict":
    request = "withdraw:2"
digest = hashlib.sha256(request.encode()).hexdigest()
db = sqlite3.connect("file:business.sqlite3?mode=rw", uri=True)
db.execute("BEGIN IMMEDIATE")
receipt = os.urandom(12).hex()
db.execute("UPDATE stock SET units=units-?", (int(request.split(":")[1]),))
db.execute("INSERT INTO ledger VALUES(?,?,?,?)", (op, call, digest, receipt))
if mode == "before":
    os._exit(81)
db.commit()
if mode != "reply":
    os._exit(82)
print(receipt)
"#;

fn service(dir: &Path, mode: &str, op: &str) -> Command {
    let mut child = Command::new("/opt/homebrew/bin/python3.14");
    child
        .current_dir(dir)
        .env_clear()
        .args(["-IBS", "-c", SERVICE, mode, op]);
    child
}

fn digest() -> String {
    format!("{:x}", Sha256::digest(REQUEST))
}

fn dispatch(dir: &Path, calls: &Connection, state: &State, mode: &str) -> Result<()> {
    let op = state.operation.as_deref().context("缺少业务操作号")?;
    let call = state.call.as_deref().context("缺少业务调用号")?;
    ensure!(state.held <= LIMIT && state.reservations.get(call) == Some(&1));
    calls.execute(
        "INSERT INTO calls(call,op,digest,reserved) VALUES (?,?,?,1)",
        params![call, op, digest()],
    )?;
    let output = service(dir, mode, op).args([call, REQUEST]).output()?;
    let code = output.status.code();
    let receipt = match code {
        Some(81 | 82) if mode != "reply" && output.stdout.is_empty() => None,
        Some(0) if mode == "reply" => Some(String::from_utf8(output.stdout)?.trim().to_owned()),
        _ => bail!(
            "业务调用异常 {code:?} {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    };
    calls.execute(
        "UPDATE calls SET exit=?,receipt=? WHERE call=?",
        params![code, receipt, call],
    )?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
enum Lookup {
    Committed(String, String, String),
    Absent(bool),
    #[serde(rename = "SQLITE_BUSY")]
    Timeout,
    Unsupported,
}

fn recover(dir: &Path, lock: bool) -> Result<(Decision, Value)> {
    use Fact::*;
    let calls = Connection::open(dir.join("calls.sqlite3"))?;
    let (op, call, expected, exit): (String, String, String, i32) = calls.query_row(
        "SELECT op,call,digest,exit FROM calls WHERE call='c1'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    ensure!(matches!(exit, 81 | 82), "未确认原调用已退出且响应丢失");
    let mut state = State {
        phase: Phase::Recovering,
        operation: Some(op.clone()),
        call: Some(call),
        ..State::default()
    };
    for row in calls
        .prepare("SELECT call,reserved FROM calls")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)))?
    {
        let (call, cost) = row?;
        state.held += u64::from(cost);
        state.reservations.insert(call, u64::from(cost));
    }
    let blocker = Connection::open(dir.join("business.sqlite3"))?;
    if lock {
        blocker.execute_batch("BEGIN EXCLUSIVE")?;
    }
    let reply = service(dir, "lookup", &op).output()?;
    drop(blocker);
    ensure!(
        reply.status.success(),
        "业务查询异常 {}",
        String::from_utf8_lossy(&reply.stderr)
    );
    let lookup: Lookup = serde_json::from_slice(&reply.stdout)?;
    let facts = match &lookup {
        Lookup::Timeout => vec![LostResponse, LookupTimeout],
        Lookup::Unsupported => vec![LostResponse, LookupUnsupported],
        Lookup::Committed(_, actual, _) if actual != &expected => {
            vec![LostResponse, DigestConflict]
        }
        Lookup::Committed(..) => vec![LostResponse, Committed, DigestMatches],
        Lookup::Absent(false) => vec![LostResponse, AbsentNotIdempotent],
        Lookup::Absent(true) => {
            ensure!(exit == 81 && expected == digest() && state.held < LIMIT);
            vec![
                RollbackVerified,
                AbsenceConfirmed,
                SameRequest,
                NewCallAuthorized,
            ]
        }
    };
    let mut command = Request::new(Kind::Lookup);
    command.operation = Some(op);
    let input = Input {
        command,
        tick: facts.len() as u64,
        facts,
    };
    let decision = decide(state, &input);
    match (decision.effects.as_slice(), &lookup) {
        ([Effect::Reserve, Effect::ReissueBusiness], Lookup::Absent(true)) => {
            dispatch(dir, &calls, &decision.state, "reply")?;
        }
        ([Effect::ReuseBusiness], Lookup::Committed(call, digest, receipt)) => {
            ensure!(calls.execute(
                "UPDATE calls SET receipt=?1 WHERE call=?2 AND digest=?3 AND (receipt IS NULL OR receipt=?1)",
                params![receipt, call, digest],
            )? == 1);
        }
        ([Effect::Hold], _) => {}
        _ => bail!("对账动作与业务查询不符"),
    }
    Ok((decision, json!({"lookup":lookup, "facts":input.facts})))
}

fn snapshot(dir: &Path) -> Result<Value> {
    let db = Connection::open(dir.join("business.sqlite3"))?;
    let stock: i64 = db.query_row("SELECT units FROM stock", [], |r| r.get(0))?;
    let ledger = db
        .prepare("SELECT op,call,digest,receipt FROM ledger ORDER BY rowid")?
        .query_map([], |r| {
            Ok([r.get::<_, String>(0)?, r.get(1)?, r.get(2)?, r.get(3)?])
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let calls = Connection::open(dir.join("calls.sqlite3"))?
        .prepare("SELECT call,op,digest,reserved,exit,receipt FROM calls ORDER BY rowid")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, u32>(3)?,
                r.get::<_, i32>(4)?,
                r.get::<_, Option<String>>(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!({"stock":stock, "ledger":ledger, "calls":calls}))
}

pub(super) fn run(dir: &Path, id: &str) -> Result<Value> {
    let mode = match id {
        "R03.committed" | "R03.timeout" | "R03.unsupported" => "after",
        "R03.absent" | "R03.not_safe" => "before",
        "R03.conflict" => "conflict",
        _ => bail!("未登记业务故障"),
    };
    let business = Connection::open(dir.join("business.sqlite3"))?;
    business.execute_batch(
        "CREATE TABLE stock(units INTEGER NOT NULL);
         INSERT INTO stock VALUES (10);
         CREATE TABLE ledger(op TEXT,call TEXT,digest TEXT,receipt TEXT);",
    )?;
    if id != "R03.not_safe" {
        business.execute_batch("CREATE UNIQUE INDEX once_per_op ON ledger(op)")?;
    }
    if id != "R03.unsupported" {
        business.execute_batch("CREATE VIEW lookup AS SELECT * FROM ledger")?;
    }
    drop(business);
    let calls = Connection::open(dir.join("calls.sqlite3"))?;
    calls.execute_batch("CREATE TABLE calls(call TEXT PRIMARY KEY,op TEXT,digest TEXT,reserved INTEGER,exit INTEGER,receipt TEXT)")?;
    let initial = State {
        operation: Some("op1".into()),
        call: Some("c1".into()),
        reservations: [("c1".into(), 1)].into(),
        held: 1,
        ..State::default()
    };
    dispatch(dir, &calls, &initial, mode)?;
    drop(calls);
    let interrupted = snapshot(dir)?;
    let (decision, first) = recover(dir, id == "R03.timeout")?;
    let recovered = snapshot(dir)?;
    let (repeated, second) = recover(dir, id == "R03.timeout")?;
    let final_state = snapshot(dir)?;
    ensure!(recovered == final_state, "再次对账改变了账本");
    Ok(json!({"id":id, "decision":decision, "evidence":{
        "interrupted":interrupted, "first":first, "recovered":recovered,
        "second":second, "repeat_effects":repeated.effects, "final":final_state,
    }}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_responses_never_double_withdraw() -> Result<()> {
        for (branch, stock, calls, effects) in [
            ("committed", 9, 1, vec!["ReuseBusiness"]),
            ("absent", 9, 2, vec!["Reserve", "ReissueBusiness"]),
            ("timeout", 9, 1, vec!["Hold"]),
            ("unsupported", 9, 1, vec!["Hold"]),
            ("conflict", 8, 1, vec!["Hold"]),
            ("not_safe", 10, 1, vec!["Hold"]),
        ] {
            let dir = tempfile::tempdir()?;
            let row = run(dir.path(), &format!("R03.{branch}"))?;
            assert_eq!(row["decision"]["effects"], json!(effects), "{branch}");
            let end = &row["evidence"]["final"];
            assert_eq!(end["stock"], stock, "{branch}");
            assert_eq!(end["calls"].as_array().unwrap().len(), calls, "{branch}");
            assert_eq!(
                end["ledger"].as_array().unwrap().len(),
                usize::from(stock < 10)
            );
        }
        Ok(())
    }
}
