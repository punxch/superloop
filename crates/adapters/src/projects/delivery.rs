use super::*;
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use superloop_app::trial::{complete_report, transition, verification};
use superloop_core::{Effect, Fact::*, Kind, Phase, State, Verdict};

fn digest(file: &Path) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(fs::read(file)?)))
}
fn field<'a>(o: &'a Value, k: &str) -> Result<&'a str> {
    o[k].as_str().with_context(|| format!("缺少 {k}"))
}

pub(super) fn confirm_components(
    batch: &str,
    name: &str,
    mode: Mode,
    profile: &Profile,
    manifest: &Value,
) -> Result<()> {
    let entries = manifest["components"].as_object().context("未登记组件")?;
    ensure!(entries.len() == profile.limits.len());
    for (i, file) in profile.limits.keys().enumerate() {
        let run = format!("{batch}-{name}-S{}-T1", i + 1);
        let folder = std::env::current_dir()?.join("var/phase3-24c").join(&run);
        let entry = entries.get(file).context("缺少组件")?;
        let dbfile = folder.join("vault/supervisor.sqlite3");
        ensure!(
            dbfile.canonicalize()? == dbfile && entry["run"] == run && entry["status"] == "pass"
        );
        let db = Connection::open_with_flags(dbfile, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let expected = match mode {
            Mode::A => "author",
            Mode::B => "delegate",
        };
        let (candidate, contract, tokens): (String, String, i64) = db.query_row(
            "SELECT candidate,contract,(SELECT SUM(actual) FROM calls)
             FROM proof JOIN trial_receipt USING(slot) WHERE job=?1 AND slot=1
             AND NOT EXISTS (SELECT 1 FROM calls WHERE exit IS NOT 0 OR actual IS NULL)
             AND (SELECT count(*) FROM calls WHERE role=?2)=1
             AND (SELECT count(*) FROM calls WHERE role='verify')=2",
            params![run, expected],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        ensure!(
            entry["candidate"] == candidate
                && entry["contract"] == contract
                && entry["tokens"] == tokens
                && candidate == digest(&folder.join("sealed/units.py"))?
                && contract == digest(&folder.join("vault/contract.json"))?
                && entry["diff"] == digest(&folder.join("diff.patch"))?,
            "组件与已提交的凭证不符"
        );
    }
    Ok(())
}

struct Journal {
    db: Connection,
    events: Vec<Value>,
}

impl Journal {
    fn new(dir: &Path) -> Result<Self> {
        let db = Connection::open(dir.join("project.sqlite3"))?;
        db.execute_batch("PRAGMA synchronous=FULL;
 CREATE TABLE events(seq INTEGER PRIMARY KEY,record TEXT NOT NULL);
 CREATE TABLE proof(id TEXT PRIMARY KEY,contract TEXT NOT NULL,candidate TEXT NOT NULL,patch TEXT NOT NULL,seq INTEGER REFERENCES events(seq));
 CREATE TABLE receipt(id TEXT PRIMARY KEY REFERENCES proof(id),code TEXT UNIQUE NOT NULL,seq INTEGER REFERENCES events(seq));")?;
        Ok(Self { db, events: vec![] })
    }
    fn record(&mut self, record: Value, success: Option<(&str, &Value)>) -> Result<()> {
        let tx = self.db.transaction()?;
        let n = i64::try_from(self.events.len() + 1)?;
        tx.execute(
            "INSERT INTO events VALUES(?1,?2)",
            params![n, record.to_string()],
        )?;
        if let Some((id, proof)) = success {
            tx.execute(
                "INSERT INTO proof VALUES(?1,?2,?3,?4,?5)",
                params![
                    id,
                    field(proof, "contract")?,
                    field(proof, "candidate")?,
                    field(proof, "patch")?,
                    n
                ],
            )?;
            tx.execute(
                "INSERT INTO receipt VALUES(?1,?2,?3)",
                params![id, format!("P325-{id}"), n],
            )?;
        }
        tx.commit()?;
        self.events.push(record);
        Ok(())
    }
}

fn step(
    s: &State,
    kind: Kind,
    facts: Vec<superloop_core::Fact>,
) -> Result<superloop_core::Decision> {
    transition(
        s,
        &superloop_core::Input {
            command: verification(s, kind),
            facts,
            tick: s.seq + 1,
        },
    )
}

pub(super) fn qualify(
    dir: &Path,
    name: &str,
    mode: Mode,
    p: &Profile,
    prepared: &Value,
    batch: &str,
    queue: Option<&pilot::Queue<'_>>,
) -> Result<Value> {
    let mut journal = Journal::new(dir)?;
    let contract = digest(&dir.join("contract.json"))?;
    ensure!(
        prepared["contract"] == contract
            && prepared["rejected"] == true
            && prepared["checks"] == json!(p.checks)
    );
    let manifest: Value = serde_json::from_slice(&fs::read(
        Path::new(RUNS).join(batch).join("components.json"),
    )?)?;
    ensure!(
        manifest["project"] == name
            && manifest["mode"] == json!(mode)
            && manifest["batch"] == batch
    );
    confirm_components(batch, name, mode, p, &manifest)?;
    journal.record(
        json!({"stage":"frozen","prepared":prepared,"batch":batch,"project":name,"mode":mode}),
        None,
    )?;
    if let Some(q) = queue {
        q.notify(Phase::Reviewing, prepared)?;
    }
    let result = call(dir, "assess", &[batch])?;
    let patch = digest(&dir.join("delivery.patch"))?;
    ensure!(
        result["contract"] == contract
            && result["proof"]["writer_closed"] == true
            && result["proof"]["lock_released"] == true
            && result["report"]["passed"] == true
            && result["patch"] == patch
            && result["checks"] == prepared["checks"]
    );
    let candidate = field(&result, "candidate")?;
    ensure!(candidate.len() == 64 && prepared["baseline"] != candidate);
    if let Some(q) = queue {
        q.notify(Phase::Verifying, &result)?;
    }
    let verifying = State {
        phase: Phase::Verifying,
        grant_used: true,
        last_step: true,
        mode: Some(mode),
        delegated: mode == Mode::B,
        contract: Some(contract.clone()),
        candidate: Some(candidate.into()),
        required_checks: p.checks.clone(),
        ..Default::default()
    };
    let checks = result["verdicts"].as_object().context("必检结果缺失")?;
    let facts = checks
        .iter()
        .map(|(k, v)| {
            Ok(Check(
                verifying.verification,
                k.clone(),
                serde_json::from_value::<Verdict>(v.clone())?,
            ))
        })
        .collect::<Result<_>>()?;
    let pending = complete_report(&verifying, facts)?;
    journal.record(
        json!({"stage":"verified","assessment":result,"decision":pending}),
        None,
    )?;
    let branches: &[&str] = if name == "pure" && mode == Mode::A {
        &["wrong", "cancel", "complete"]
    } else {
        &["complete"]
    };
    for &branch in branches {
        let applied = call(dir, "apply", &[branch])?;
        ensure!(
            applied["before"] == prepared["baseline"]
                && applied["after"] == candidate
                && applied["patch"] == patch
                && applied["report"]["passed"] == true
                && digest(&dir.join("contract.json"))? == contract
        );
        let wait = step(
            &pending.state,
            Kind::Deliver,
            vec![CleanBase, PatchApplied, CandidateDigestMatches, RetestPass],
        )?;
        ensure!(
            wait.state.phase == Phase::Delivering
                && wait.state.delivery_stage == 4
                && !wait.state.success
        );
        journal.record(
            json!({"stage":"applied","branch":branch,"details":applied,"decision":wait}),
            None,
        )?;
        let mut state = wait.state;
        if branch == "cancel" {
            let cancelled = step(
                &state,
                Kind::Cancel,
                vec![CancelCommitted, WriterReaped, EffectsKnown],
            )?;
            ensure!(cancelled.state.phase == Phase::Cancelled);
            journal.record(
                json!({"stage":"cancel","branch":branch,"decision":cancelled}),
                None,
            )?;
            state = cancelled.state;
        }
        let undo = call(dir, "reverse", &[branch])?;
        ensure!(
            undo["original"] == prepared["baseline"]
                && digest(&dir.join("contract.json"))? == contract
                && digest(&dir.join("delivery.patch"))? == patch
        );
        let same = undo["restored"] == prepared["baseline"];
        let facts = if same {
            vec![Reverted, BaselineDigestMatches, MaterialsReady]
        } else {
            vec![Reverted, BaselineDigestMismatch]
        };
        let done = step(&state, Kind::Deliver, facts)?;
        match branch {
            "wrong" => ensure!(
                !same
                    && done.state.phase == Phase::Blocked
                    && done.effects.contains(&Effect::Isolate)
            ),
            "cancel" => ensure!(
                same && done.state.phase == Phase::Cancelled
                    && done.effects.contains(&Effect::Archive)
            ),
            _ => ensure!(
                same && done.state.success
                    && done.state.accepted == 1
                    && done.effects.contains(&Effect::Finish)
            ),
        }
        ensure!(done.state.success == (branch == "complete"));
        journal.record(
            json!({"stage":"reversed","branch":branch,"details":undo,"decision":done}),
            done.state.success.then_some((batch, &result)),
        )?;
    }
    let code: String = journal.db.query_row(
        "SELECT code FROM receipt JOIN proof USING(id,seq)",
        [],
        |r| r.get(0),
    )?;
    Ok(json!({"events":journal.events,"receipt":code,"batch":batch,"project":name,"mode":mode}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_failure_rolls_back_event_and_proof() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut j = Journal::new(temp.path())?;
        j.db.execute_batch("CREATE TRIGGER abort_receipt BEFORE INSERT ON receipt BEGIN SELECT RAISE(ABORT, 'test failure'); END;")?;
        let p = json!({"contract":"k", "candidate":"c","patch":"d"});
        assert!(
            j.record(json!({"stage":"reversed"}), Some(("id", &p)))
                .is_err()
        );
        assert!(j.events.is_empty());
        for table in ["proof", "receipt", "events"] {
            let count: i64 =
                j.db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
            assert_eq!(count, 0);
        }
        Ok(())
    }
}
