use super::*;
use crate::{
    desk::{Store, finish_in, ready},
    trial::{restart, run_step},
};
use rusqlite::Connection;
use std::sync::mpsc;
use superloop_app::desk::{Book, Flight};
use superloop_core::{Command, Decision, Effect, Fact::*, Input, Kind, Phase, decide};

fn reopen(dir: &Path, window: &str) -> Result<Store> {
    let db = Connection::open_with_flags(
        dir.join("queue.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?;
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;
    let code: String = db.query_row("SELECT code FROM window", [], |r| r.get(0))?;
    let data: String = db.query_row(
        "SELECT snapshot FROM events ORDER BY seq DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let book: Book = serde_json::from_str(&data)?;
    ensure!(code == window && !book.frozen && ready(&book).corrupt.is_empty());
    let active: Option<String> = db.query_row(
        "SELECT max(run) FROM attempts WHERE finished IS NULL",
        [],
        |r| r.get(0),
    )?;
    ensure!(active.as_ref() == book.active.as_ref().map(|a| &a.run));
    ensure!(
        db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))?
            == i64::try_from(book.seq)?
    );
    Ok(Store {
        db,
        window: code,
        book,
    })
}

fn submit(s: &mut Store, id: &str, op: Value) -> Result<Vec<String>> {
    let r = serde_json::from_value(
        json!({"window":s.window,"protocol_version":1,"session":"local","request_id":id,"op":op}),
    )?;
    let reply = s.accept(id, r, &ready(&s.book))?;
    ensure!(!reply.jobs.is_empty(), "{}", reply.result);
    Ok(reply.jobs)
}

fn order(mode: &str, limit: u8, challenge: bool) -> Value {
    json!({"mode":mode,"name":format!("样本{limit}"),"steps":[{"limit":limit,"challenge":challenge}],"text":format!("按件限幅 {limit}")})
}

fn claim(s: &mut Store, job: &str) -> Result<Flight> {
    let mut b = s.book.clone();
    let f = b.claim(&s.window, &ready(&s.book)).context("无候选任务")?;
    ensure!(f.job == job, "意外的队列次序 {}", f.job);
    s.commit("claim", json!(f), b)?;
    Ok(f)
}

fn spec(s: &Store) -> Result<Value> {
    let f = s.book.active.as_ref().context("没有活动尝试")?;
    ensure!(
        f.run == format!("{}-{}-S{}-T{}", s.window, f.job, f.step, f.attempt)
            && superloop_contracts::desk::identifier(&f.run)
            && !s.book.jobs[&f.job].state.cancelled
    );
    Ok(
        json!({"job":f.job,"step":f.step,"attempt":f.attempt,"mode":f.mode,"run":f.run,
        "limit":f.spec.limit,"delay":f.spec.delay,"challenge":f.spec.challenge,"text":s.book.jobs[&f.job].order.text}),
    )
}

fn trial_path(s: &Store) -> Result<PathBuf> {
    let run = &s.book.active.as_ref().context("无活动尝试")?.run;
    ensure!(superloop_contracts::desk::identifier(run));
    Ok(std::env::current_dir()?
        .join(RUNS)
        .join(run)
        .join("vault/supervisor.sqlite3"))
}

fn progress(s: &mut Store, rx: mpsc::Receiver<Value>) -> Result<()> {
    for msg in rx.try_iter() {
        let mut b = s.book.clone();
        let refs = msg["contract"].as_str().zip(msg["candidate"].as_str());
        b.progress(
            msg["run"].as_str().context("无运行编号")?,
            serde_json::from_value(msg["phase"].clone())?,
            refs,
        )?;
        s.commit("progress", msg, b)?;
    }
    Ok(())
}

fn finish(s: &mut Store, result: Value) -> Result<()> {
    let mut b = s.book.clone();
    finish_in(&mut b, &result, Path::new(RUNS))?;
    b.parents(&ready(&b));
    s.commit("finish", result, b)
}

fn run_a(s: &mut Store, job: &str, attempt: u64, expected: &str) -> Result<()> {
    let f = claim(s, job)?;
    ensure!(f.attempt == attempt && f.mode == superloop_core::Mode::A);
    let (tx, rx) = mpsc::channel();
    let result = run_step(spec(s)?, tx)?;
    progress(s, rx)?;
    ensure!(result["status"] == expected, "意外执行结果 {result}");
    finish(s, result)
}

fn log(s: &mut Store, dir: &Path, id: &str, decision: Value, evidence: Value) -> Result<()> {
    let row = json!({"id":id,"decision":decision,"evidence":evidence});
    s.commit("recovery", row.clone(), s.book.clone())?;
    write(&dir.join(format!("{id}.json")), &row)
}

fn local_stop(s: &mut Store, dir: &Path, id: &str, job: &str) -> Result<()> {
    let f = claim(s, job)?;
    let sample = dir.join(id);
    fs::create_dir(&sample)?;
    let observed = limits::run(&sample, id)?;
    let mut next = s.book.clone();
    let j = next.jobs.get_mut(job).unwrap();
    let mut cmd = Command::new(Kind::Observe);
    let facts = if id == "R04.heartbeat" {
        ensure!(observed["decision"]["effects"] == json!(["Reap", "Reconcile"]));
        vec![Heartbeat, SameDigest, ProgressDeadlineReached]
    } else {
        cmd = Command::new(Kind::Reserve);
        cmd.used = observed["evidence"]["used"].as_u64();
        cmd.limit = observed["evidence"]["limit"].as_u64();
        cmd.cost = Some(1);
        cmd.call = Some(f.run.clone());
        vec![]
    };
    let d = decide(
        j.state.clone(),
        &Input {
            command: cmd,
            facts,
            tick: next.seq + 1,
        },
    );
    ensure!(d.effects == [Effect::Stop] || d.effects == [Effect::Reap, Effect::Reconcile]);
    j.state = d.state.clone();
    if j.state.phase == Phase::Recovering {
        j.state.phase = Phase::Blocked;
    }
    j.note = d.reason.clone();
    j.state.control += 1;
    next.active = None;
    s.commit(
        "resource",
        json!({"run":f.run,"sample":observed,"decision":d}),
        next,
    )
}

fn only_card(s: &mut Store, dir: &Path) -> Result<()> {
    let j = &s.book.jobs["J001"];
    let card = dir.join("committed.json");
    ensure!(
        !card.try_exists()? && j.state.success && j.proofs.len() == 1 && s.book.active.is_none()
    );
    let proof = &j.proofs[0];
    let row:(String,String)=s.db.query_row("SELECT p.proof,r.receipt FROM proofs p JOIN receipts r USING(job) WHERE p.job='J001' AND p.step=1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    ensure!(
        &serde_json::from_str::<superloop_app::desk::Proof>(&row.0)? == proof
            && j.receipt.as_ref() == Some(&row.1)
    );
    let d = decide(
        j.state.clone(),
        &Input {
            command: Command::new(Kind::Recover),
            facts: vec![SuccessCommittedBeforeRestart, CardMissing],
            tick: s.book.seq + 1,
        },
    );
    ensure!(d.effects == [Effect::RebuildCard] && d.state == j.state);
    let published =
        json!({"receipt":row.1,"proof":proof,"card":d.card,"job":"J001","revision":s.book.seq});
    write(&card, &published)?;
    log(s, dir, "R01.committed", json!(d), published)
}

pub(super) fn advance(dir: &Path, name: &str, epoch: u64, prev: &Value) -> Result<Value> {
    let mut s = if epoch == 0 {
        Store::open(&dir.join("queue.sqlite3"), name.into())?
    } else {
        reopen(dir, name)?
    };
    if !prev["trial"].is_null() {
        ensure!(prev["trial"] == stamp(&trial_path(&s)?)?, "步骤库漂移");
    }
    let (tx, rx) = mpsc::channel();
    let mut info = match epoch {
        0 => {
            submit(
                &mut s,
                "batch",
                json!({"type":"batch","items":[order("B",11,false),order("A",13,true)]}),
            )?;
            claim(&mut s, "J001")?;
            submit(
                &mut s,
                "append",
                json!({"type":"append","project":"units","parent":"J001","order":order("A",17,false)}),
            )?;
            ensure!(s.book.jobs["J003"].state.phase == Phase::Waiting);
            let sealed = restart::seal(&spec(&s)?, tx)?;
            progress(&mut s, rx)?;
            json!({"at":"sealed","sealed":sealed,"trial":stamp(&trial_path(&s)?)?})
        }
        1 => {
            let evidence = restart::review(&spec(&s)?, tx)?;
            log(
                &mut s,
                dir,
                "R01.sealed",
                evidence["decision"].clone(),
                prev["sealed"].clone(),
            )?;
            json!({"at":"uncommitted","report":evidence["report"],"op":evidence["op"],"generation":evidence["generation"],"trial":stamp(&trial_path(&s)?)?})
        }
        2 => {
            let (decision, result) = restart::verify(&spec(&s)?, tx, &prev["report"])?;
            log(
                &mut s,
                dir,
                "R01.uncommitted",
                decision.clone(),
                json!({"op":prev["op"],"report":prev["report"],"generation":prev["generation"]}),
            )?;
            progress(&mut s, rx)?;
            let mut b = s.book.clone();
            let j = b.jobs.get_mut("J001").unwrap();
            ensure!(j.state.verification == prev["generation"]);
            j.state.verification += 1;
            ensure!(j.state.verification == decision["state"]["verification"]);
            s.commit("reverify", decision, b)?;
            finish(&mut s, result)?;
            json!({"at":"committed","receipt":s.book.jobs["J001"].receipt})
        }
        3 => {
            only_card(&mut s, dir)?;
            run_a(&mut s, "J002", 1, "retry")?;
            run_a(&mut s, "J002", 2, "pass")?;
            let f = claim(&mut s, "J003")?;
            ensure!(s.book.jobs[&f.job].inherited == s.book.jobs["J001"].proofs);
            let exit = restart::interrupt(&spec(&s)?, tx)?;
            progress(&mut s, rx)?;
            json!({"at":"clean","exit":exit,"trial":stamp(&trial_path(&s)?)?})
        }
        4 => {
            let d = restart::clean(&spec(&s)?, tx, &prev["exit"])?;
            let mut b = s.book.clone();
            let f = b.active.take().context("无活动步骤")?;
            let j = b.jobs.get_mut(&f.job).context("未知任务")?;
            ensure!(j.proofs.is_empty() && d["state"]["attempt"] == f.attempt + 1);
            j.state.attempt += 1;
            j.state.phase = Phase::Queued;
            j.state.contract = Some(
                prev["exit"]["contract"]
                    .as_str()
                    .context("缺少原始合同")?
                    .into(),
            );
            j.state.control += 1;
            b.ready.push_front(f.job);
            s.commit("retry", d.clone(), b)?;
            log(&mut s, dir, "R01.clean", d, prev["exit"].clone())?;
            run_a(&mut s, "J003", 2, "pass")?;
            submit(
                &mut s,
                "stops",
                json!({"type":"batch","items":[order("A",21,false),order("A",22,false),order("A",23,false),order("B",24,false)]}),
            )?;
            local_stop(&mut s, dir, "R04.heartbeat", "J004")?;
            local_stop(&mut s, dir, "R04.exhausted", "J005")?;
            let f = claim(&mut s, "J006")?;
            let mut b = s.book.clone();
            let state = &mut b.jobs.get_mut(&f.job).unwrap().state;
            let mut cmd = Command::new(Kind::Reserve);
            cmd.call = Some(format!("{}/intent", f.run));
            cmd.cost = Some(1);
            cmd.used = Some(0);
            cmd.limit = Some(1);
            let d = decide(
                state.clone(),
                &Input {
                    command: cmd,
                    facts: vec![],
                    tick: b.seq + 1,
                },
            );
            ensure!(d.effects == [Effect::Reserve]);
            *state = d.state.clone();
            s.commit("launch_intent", json!({"run":f.run,"reservation":d}), b)?;
            json!({"at":"intent","run":f.run})
        }
        5 => {
            let mut b = s.book.clone();
            let run = &b.active.as_ref().context("无启动意图")?.run;
            ensure!(prev["run"] == *run);
            let mut state = b.jobs["J006"].state.clone();
            ensure!(state.held == 1 && b.ready.front().map(String::as_str) == Some("J007"));
            state.phase = Phase::Recovering;
            let d: Decision = decide(
                state,
                &Input {
                    command: Command::new(Kind::Recover),
                    facts: vec![LaunchIntentOnly, ProcessUnknown, WriteUnknown],
                    tick: b.seq + 1,
                },
            );
            ensure!(d.state.frozen && d.effects.contains(&Effect::FreezeSlot));
            b.isolate(&d.reason);
            ensure!(b.claim(name, &ready(&b)).is_none());
            s.commit("freeze", json!(d), b)?;
            log(
                &mut s,
                dir,
                "R01.intent",
                json!(d),
                json!({"held":1,"next":"J007","launched":false}),
            )?;
            json!({"at":"done","book":s.book})
        }
        _ => anyhow::bail!("不支持的代次"),
    };
    info["revision"] = json!(s.book.seq);
    Ok(info)
}
