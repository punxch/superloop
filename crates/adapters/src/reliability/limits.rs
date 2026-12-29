use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::{fs::MetadataExt, process::ExitStatusExt},
    path::Path,
    process::{Command as Process, Stdio},
    time::{Duration, Instant},
};
use superloop_core::{Command, Decision, Effect, Fact, Input, Kind, Phase, State, decide};

fn child(dir: &Path, script: &str) -> Process {
    let mut cmd = Process::new("/opt/homebrew/bin/python3.14");
    cmd.env_clear()
        .current_dir(dir)
        .stdin(Stdio::null())
        .args(["-IBS", "-c", script]);
    cmd
}

fn digest(path: &Path) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(fs::read(path)?)))
}

fn reserve(call: &str, cost: u64, used: u64, limit: u64) -> Command {
    let mut cmd = Command::new(Kind::Reserve);
    cmd.call = Some(call.into());
    cmd.cost = Some(cost);
    cmd.used = Some(used);
    cmd.limit = Some(limit);
    cmd
}

fn load(db: &Path) -> Result<Decision> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let row: String = conn.query_row(
        "SELECT decision FROM events ORDER BY seq DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    Ok(serde_json::from_str(&row)?)
}

fn commit(db: &Path, state: State, cmd: Command, facts: Vec<Fact>, tick: u64) -> Result<Decision> {
    let input = Input {
        command: cmd,
        facts,
        tick,
    };
    let d = decide(state, &input);
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.execute(
        "INSERT INTO events(observation,decision) VALUES(?,?)",
        params![serde_json::to_string(&input)?, serde_json::to_string(&d)?],
    )?;
    Ok(d)
}

fn heartbeat(dir: &Path, db: &Path, before: &str) -> Result<(Decision, Value)> {
    let mut worker = child(
        dir,
        r#"
import time
for i in range(300):
    print("heartbeat", flush=True)
    time.sleep(.01)
"#,
    )
    .stdout(Stdio::piped())
    .spawn()?;
    let mut pulses = BufReader::new(worker.stdout.take().context("缺少心跳管道")?).lines();
    let result = (|| -> Result<(Decision, Value)> {
        let deadline = Duration::from_millis(80);
        let start = Instant::now();
        let mut count = 0;
        loop {
            ensure!(pulses.next().context("子进程提前退出")?? == "heartbeat");
            count += 1;
            let after = digest(&dir.join("artifact"))?;
            ensure!(after == before);
            let elapsed = start.elapsed();
            let mut facts = vec![Fact::Heartbeat, Fact::SameDigest];
            let timeout = count >= 2 && elapsed >= deadline;
            if timeout {
                facts.push(Fact::ProgressDeadlineReached);
            }
            let d = commit(
                db,
                load(db)?.state,
                Command::new(Kind::Observe),
                facts,
                count,
            )?;
            if timeout {
                ensure!(d.effects.contains(&Effect::Reap));
                return Ok((
                    d,
                    json!({"before":before,"after":after,"pulses":count,
                    "elapsed_ms":elapsed.as_millis(),"deadline_ms":deadline.as_millis()}),
                ));
            }
            ensure!(d.state.progress_tick == 0 && d.effects == [Effect::Acknowledge]);
        }
    })();
    let kill = worker.kill();
    let status = worker.wait()?;
    let (d, mut e) = result?;
    kill?;
    e["signal"] = json!(status.signal());
    ensure!(status.signal() == Some(9));
    Ok((d, e))
}

fn exhausted(dir: &Path, db: &Path) -> Result<(Decision, Value)> {
    let probe = child(
        dir,
        r#"
import errno, os, resource
held = [os.open("artifact", os.O_RDONLY) for _ in range(2)]
_, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (max(held) + 1, hard))
try:
    os.open("artifact", os.O_RDONLY)
except OSError as e:
    if e.errno == errno.EMFILE:
        print([e.errno, len(held)])
        raise SystemExit(24)
    raise
"#,
    )
    .output()?;
    ensure!(probe.status.code() == Some(24));
    let (errno, used): (i32, u64) = serde_json::from_slice(&probe.stdout)?;
    ensure!(errno == rustix::io::Errno::MFILE.raw_os_error());
    ensure!(used == 2);
    let state = load(db)?.state;
    let request = reserve("next-call", 1, used, 2);
    let budget = decide(
        state.clone(),
        &Input {
            command: request.clone(),
            facts: vec![],
            tick: 1,
        },
    );
    ensure!(budget.effects == [Effect::Stop]);
    let d = commit(db, state, request, vec![Fact::LimitReached], 1)?;
    Ok((
        d,
        json!({"errno":errno,"budget_only":budget.effects,"used":used,
                  "limit":2,"cost":1}),
    ))
}

fn usage(dir: &Path, db: &Path, late: bool) -> Result<(Decision, Value)> {
    let out = child(
        dir,
        r#"
import hashlib
with open("artifact", "rb") as f:
    print(hashlib.sha256(f.read()).hexdigest())
raise SystemExit(7)
"#,
    )
    .output()?;
    ensure!(out.status.code() == Some(7));
    let observed = std::str::from_utf8(&out.stdout)?.trim();
    ensure!(observed == digest(&dir.join("artifact"))?);
    let state = load(db)?.state;
    let mut cmd = Command::new(Kind::Settle);
    cmd.call = Some("c1".into());
    cmd.reserved = state.reservations.get("c1").copied();
    let lost = commit(
        db,
        state,
        cmd.clone(),
        vec![Fact::ReadonlyCallExited, Fact::UsageUnknown],
        2,
    )?;
    let mut e =
        json!({"exit":out.status.code(), "read":observed,"unsettled":lost.state.reservations});
    if !late {
        return Ok((lost, e));
    }
    let stop = commit(
        db,
        load(db)?.state,
        reserve("next-call", 1, 0, 5),
        vec![],
        3,
    )?;
    ensure!(stop.state.phase == Phase::Stopped);
    let delivery = dir.join("usage.json");
    fs::write(&delivery, br#"{"call":"c1","actual":3}"#)?;
    let deliver = |tick| -> Result<Decision> {
        let message: Value = serde_json::from_slice(&fs::read(&delivery)?)?;
        let mut request = cmd.clone();
        ensure!(message["call"].as_str() == request.call.as_deref());
        request.actual = message["actual"].as_u64();
        ensure!(
            request
                .actual
                .zip(request.reserved)
                .is_some_and(|(n, held)| n <= held)
        );
        commit(
            db,
            load(db)?.state,
            request,
            vec![Fact::LateUsageVerified],
            tick,
        )
    };
    let first = deliver(4)?;
    let again = deliver(5)?;
    ensure!(again.state == first.state && again.effects == [Effect::Acknowledge]);
    e["duplicate_effects"] = json!(again.effects);
    e["spent_after_duplicate"] = json!(load(db)?.state.spent);
    Ok((first, e))
}

fn storage(dir: &Path, db: &Path) -> Result<(Decision, Value)> {
    let identity = |p: &Path| -> Result<_> {
        let meta = fs::symlink_metadata(p)?;
        Ok((meta.dev(), meta.ino()))
    };
    let original = dir.join("original.sqlite");
    let before = identity(db)?;
    let snapshot = load(db)?;
    fs::rename(db, &original)?;
    fs::copy(&original, db)?;
    let after = identity(db)?;
    ensure!(before != after);
    let hash = digest(db)?;
    let d = decide(
        snapshot.state,
        &Input {
            command: Command::new(Kind::Recover),
            facts: vec![Fact::SamePath, Fact::StorageIdentityMismatch],
            tick: 2,
        },
    );
    ensure!(digest(db)? == hash && digest(&original)? == hash);
    Ok((d, json!({"before":before,"after":after,"sha256":hash})))
}

pub(super) fn run(dir: &Path, id: &str) -> Result<Value> {
    ensure!(dir.is_absolute() && fs::read_dir(dir)?.next().is_none());
    let db = dir.join("queue.sqlite");
    let artifact = dir.join("artifact");
    fs::write(&artifact, b"v1")?;
    let before = digest(&artifact)?;
    Connection::open(&db)?.execute_batch(
        "CREATE TABLE events(seq INTEGER PRIMARY KEY, observation TEXT NOT NULL, decision TEXT NOT NULL) STRICT;")?;
    let cost = if matches!(id, "R04.lost" | "R04.late") {
        5
    } else {
        1
    };
    let state = State {
        phase: Phase::Running,
        accepted: 1,
        contract: Some(before.clone()),
        ..State::default()
    };
    let limit = if id == "R04.exhausted" { 2 } else { 5 };
    let hold = commit(&db, state, reserve("c1", cost, 0, limit), vec![], 0)?;
    ensure!(hold.effects == [Effect::Reserve]);
    let (decision, evidence) = match id {
        "R04.heartbeat" => heartbeat(dir, &db, &before)?,
        "R04.exhausted" => exhausted(dir, &db)?,
        "R04.lost" | "R04.late" => usage(dir, &db, id == "R04.late")?,
        "R04.storage" => storage(dir, &db)?,
        "R04.new" | "R04.drift" => {
            fs::write(&artifact, b"v2")?;
            let after = digest(&artifact)?;
            ensure!(after != before);
            let (kind, fact) = if id == "R04.new" {
                (Kind::Observe, Fact::HostVerifiedNewDigest)
            } else {
                (Kind::Start, Fact::InputDigestMismatch)
            };
            (
                commit(&db, load(&db)?.state, Command::new(kind), vec![fact], 1)?,
                json!({"before":before,"after":after}),
            )
        }
        _ => bail!("不支持的资源场景"),
    };
    Ok(json!({"id":id,"decision":decision,"evidence":evidence}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_hold_survives_until_one_settlement() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let row = run(temp.path(), "R04.late")?;
        let db = temp.path().join("queue.sqlite");
        let decision = load(&db)?;
        assert_eq!(decision.effects, [Effect::Acknowledge]);
        assert_eq!(decision.state.phase, Phase::Stopped);
        assert_eq!(decision.state.held, 0);
        assert_eq!(decision.state.spent, 3);
        assert_eq!(decision.state.settled.get("c1"), Some(&3));
        assert_eq!(row["decision"]["state"], json!(decision.state));
        Ok(())
    }

    #[test]
    fn heartbeat_never_renews_progress() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let row = run(temp.path(), "R04.heartbeat")?;
        let decision = load(&temp.path().join("queue.sqlite"))?;
        assert_eq!(decision.effects, [Effect::Reap, Effect::Reconcile]);
        assert_eq!(decision.state.progress_tick, 0);
        assert_eq!(decision.state.phase, Phase::Recovering);
        assert_eq!(row["evidence"]["signal"], 9);
        Ok(())
    }
}
