use anyhow::{Result, ensure};
use rusqlite::{Connection, OpenFlags, params};
use superloop_app::{Action, Snapshot, StateStore};
use superloop_core::{Decision, Effect, Input, State};
use tempfile::TempDir;

pub struct Scratch {
    db: Connection,
    reader: Connection,
    dir: TempDir,
}
impl Scratch {
    pub fn new(initial: &State) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("superloop-offline-")
            .tempdir()?;
        let path = dir.path().join("simulation.sqlite3");
        let mut db = Connection::open(&path)?;
        db.execute_batch(include_str!("schema.sql"))?;
        let tx = db.transaction()?;
        tx.execute(
            "INSERT INTO job VALUES (1,0,?,NULL)",
            [serde_json::to_string(initial)?],
        )?;
        tx.execute("INSERT INTO events VALUES (0,'{}','{}')", [])?;
        for n in 1..=initial.accepted {
            tx.execute("INSERT INTO proofs VALUES (?,0)", [i64::try_from(n)?])?;
        }
        if initial.success {
            tx.execute(
                "INSERT INTO simulated_receipts VALUES (1,?,0)",
                [i64::try_from(initial.accepted)?],
            )?;
        }
        tx.commit()?;
        let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(Self { db, reader, dir })
    }

    pub fn reopen(self) -> Result<Self> {
        let Self { db, reader, dir } = self;
        drop(reader);
        drop(db);
        let path = dir.path().join("simulation.sqlite3");
        let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")?;
        let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(Self { db, reader, dir })
    }

    pub fn check(&self) -> Result<()> {
        let ok: String = self
            .reader
            .query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        let violations: i64 =
            self.reader
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
                    r.get(0)
                })?;
        ensure!(ok == "ok" && violations == 0, "离线数据库完整性错误");
        Ok(())
    }
}
impl StateStore for Scratch {
    fn load(&self) -> Result<Snapshot> {
        let (revision, body, view, proofs, receipts): (i64, String, Option<String>, i64, i64) =
            self.reader.query_row(
                "SELECT j.revision,j.state,j.view,
 (SELECT count(*) FROM proofs),(SELECT count(*) FROM simulated_receipts)
 FROM job j JOIN events e USING(revision) WHERE j.id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;
        let revision = u64::try_from(revision)?;
        let proofs = u64::try_from(proofs)?;
        let receipts = u64::try_from(receipts)?;
        let state: State = serde_json::from_str(&body)?;
        ensure!(
            state.accepted == proofs && u64::from(state.success) == receipts,
            "账目与状态不符"
        );
        Ok(Snapshot {
            revision,
            state,
            proofs,
            receipts,
            view,
        })
    }

    fn commit(
        &mut self,
        expected: u64,
        input: &Input,
        d: &Decision,
        actions: &[Action],
    ) -> Result<bool> {
        let expected = i64::try_from(expected)?;
        let rev = expected
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("版本号越界"))?;
        let view = d.committed_view();
        let tx = self.db.transaction()?;
        if tx.execute(
            "UPDATE job SET revision=?,state=?,view=coalesce(?,view) WHERE id=1 AND revision=?",
            params![rev, serde_json::to_string(&d.state)?, view, expected],
        )? == 0
        {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO events VALUES (?,?,?)",
            params![
                rev,
                serde_json::to_string(input)?,
                serde_json::to_string(d)?
            ],
        )?;
        if d.effects.contains(&Effect::AcceptStep) {
            tx.execute(
                "INSERT INTO proofs VALUES (?,?)",
                [i64::try_from(d.state.accepted)?, rev],
            )?;
        }
        if d.effects.contains(&Effect::Finish) {
            tx.execute(
                "INSERT INTO simulated_receipts VALUES (1,?,?)",
                [i64::try_from(d.state.accepted)?, rev],
            )?;
        }
        tx.execute(
            "UPDATE pending_actions SET status='obsolete' WHERE status='ready' AND revision<?",
            [rev],
        )?;
        for a in actions {
            ensure!(i64::try_from(a.revision)? == rev, "待办版本错误");
            tx.execute(
                "INSERT INTO pending_actions VALUES (?,?,?,?,'ready')",
                params![
                    rev,
                    i64::try_from(a.slot)?,
                    serde_json::to_string(a)?,
                    a.call
                ],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    fn pending(&self) -> Result<Vec<Action>> {
        let mut stmt = self.reader.prepare(
            "SELECT action FROM pending_actions WHERE status='ready' ORDER BY revision,slot",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
    }
    fn claim(&mut self, a: &Action) -> Result<bool> {
        let n = self.db.execute(
            "UPDATE pending_actions SET status='intent'
 WHERE status='ready' AND revision=(SELECT revision FROM job) AND revision=? AND slot=? AND action=?
 AND NOT EXISTS(SELECT 1 FROM pending_actions WHERE status='intent')",
            params![
                i64::try_from(a.revision)?,
                i64::try_from(a.slot)?,
                serde_json::to_string(a)?
            ],
        )?;
        Ok(n == 1)
    }
    fn finish(&mut self, a: &Action) -> Result<()> {
        let n=self.db.execute("UPDATE pending_actions SET status='observed' WHERE status='intent' AND revision=? AND slot=? AND call_id=?",params![i64::try_from(a.revision)?,i64::try_from(a.slot)?,a.call])?;
        ensure!(n == 1, "无对应的启动意图");
        Ok(())
    }
}
