//! One sealed attempt owns one completion and one review work item. The
//! supervisor checks the writer, permit and processes before registration.
use anyhow::{Result, ensure};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub run: String,
    pub project_run: Option<String>,
    pub epoch: u64,
    pub operation: String,
    pub call: String,
    pub permit_ref: String,
    pub contract_ref: String,
    pub invocation: String,
    pub candidate_ref: String,
    pub completion_ref: String,
}

pub(crate) fn completion_ref(request: &Value, writer: &Value) -> Result<String> {
    Ok(super::digest(&serde_json::to_vec(&(request, writer))?))
}

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Rejection {
    WrongRun,
    WrongProject,
    StaleEpoch,
    WrongCall,
    WrongInvocation,
    WrongPermit,
    WrongContract,
    CandidateChanged,
    EvidenceChanged,
    Expired,
    MissingExit,
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "投递拒收 {self:?}")
    }
}
impl std::error::Error for Rejection {}

impl Binding {
    fn operation_number(&self, op: &str) -> Result<u64> {
        let n = op
            .rsplit_once("-op-")
            .and_then(|(_, n)| n.parse::<u64>().ok())
            .unwrap_or(0);
        ensure!(
            n > 0 && op == format!("{}-op-{n}", self.run),
            "投递操作归属错误"
        );
        Ok(n)
    }

    fn validate(&self, failed: bool) -> Result<()> {
        let run = |s: &str| {
            !matches!(s, "" | "." | "..")
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        };
        ensure!(
            run(&self.run)
                && self.epoch > 0
                && self
                    .project_run
                    .as_deref()
                    .is_none_or(|p| run(p) && p != self.run),
            "无效投递归属"
        );
        let n = self.operation_number(&self.operation)?;
        ensure!(
            self.call == format!("{}-call-{n}", self.run),
            "作者调用与投递归属冲突"
        );
        let digest =
            |s: &str| s.len() == 64 && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'));
        ensure!(
            digest(&self.permit_ref)
                && digest(&self.contract_ref)
                && (digest(&self.candidate_ref) || failed && self.candidate_ref.is_empty())
                && (digest(&self.completion_ref) || failed && self.completion_ref.is_empty()),
            "投递摘要不完整"
        );
        ensure!(
            (failed && self.invocation.is_empty() || !self.invocation.trim().is_empty())
                && !self.invocation.chars().any(char::is_control),
            "缺少实际委派"
        );
        Ok(())
    }

    fn mismatch(&self, other: &Binding) -> Option<Rejection> {
        use Rejection::*;
        [
            (self.run != other.run, WrongRun),
            (self.project_run != other.project_run, WrongProject),
            (self.epoch != other.epoch, StaleEpoch),
            (
                self.operation != other.operation || self.call != other.call,
                WrongCall,
            ),
            (self.invocation != other.invocation, WrongInvocation),
            (self.permit_ref != other.permit_ref, WrongPermit),
            (self.contract_ref != other.contract_ref, WrongContract),
            (self.candidate_ref != other.candidate_ref, CandidateChanged),
            (self.completion_ref != other.completion_ref, EvidenceChanged),
        ]
        .into_iter()
        .find_map(|(wrong, reason)| wrong.then_some(reason))
    }
}

#[derive(Debug, Copy, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Pending,
    Claimed,
    Delivered,
    Acknowledged,
    Disposed,
    Uncertain,
}

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    AuthorFailed,
    NoChange,
    Cancelled,
    Invalidated,
    Uncertain,
}

impl Reason {
    fn state(self) -> State {
        if self == Self::Uncertain {
            State::Uncertain
        } else {
            State::Disposed
        }
    }
}

#[derive(Debug, Copy, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub state: State,
    pub review: Option<bool>,
    pub reason: Option<Reason>,
    pub version: u64,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Confirmation {
    /// The original review already confirmed this delivery.
    Original,
    /// Delivered, but no separate confirmation has been recorded yet.
    NeedsRereview,
    /// A separate read-only rereview passed; only acceptance remains.
    RereviewPassed,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Claim,
    Recover { new_owner: u64 },
    Intent,
    Delivered,
    Acknowledge { passed: bool },
    Stop { reason: Reason },
    Repair { kind: Repair, operation: String },
    Rereviewed { operation: String, passed: bool },
}

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Repair {
    Rereview,
    Reverify,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    owner: u64,
    action: Action,
}

pub(crate) struct Record {
    pub binding: Binding,
    failure: Option<Reason>,
    pub owner: u64,
    pub intent: bool,
    pub snapshot: Snapshot,
    pub rejections: BTreeSet<Rejection>,
    pub rereview: Option<String>,
    pub rereview_passed: Option<bool>,
    pub reverify: Option<String>,
}

impl Record {
    /// Recovery reads only committed confirmation facts. A crash after a
    /// separate rereview passed continues with acceptance; an issued or
    /// rejected rereview is never replayed or treated as confirmed.
    pub(crate) fn confirmation(&self) -> Result<Confirmation> {
        if self.snapshot.review == Some(true) {
            return Ok(Confirmation::Original);
        }
        ensure!(self.snapshot.state == State::Delivered, "未核实原复核答复");
        match (&self.rereview, self.rereview_passed) {
            (None, None) => Ok(Confirmation::NeedsRereview),
            (Some(_), None) => anyhow::bail!("补审已有操作，禁止重放"),
            (Some(_), Some(true)) => Ok(Confirmation::RereviewPassed),
            (Some(_), Some(false)) => anyhow::bail!("补审未通过"),
            (None, Some(_)) => anyhow::bail!("复核证据冲突"),
        }
    }

    fn advance(&mut self, event: &Event) -> Result<()> {
        ensure!(event.owner == self.owner, "投递代次冲突");
        let view = &mut self.snapshot;
        match (&event.action, view.state) {
            (Action::Claim, State::Pending) => view.state = State::Claimed,
            (Action::Recover { new_owner }, State::Pending | State::Claimed | State::Delivered)
                if *new_owner > self.owner =>
            {
                self.owner = *new_owner;
                if !self.intent {
                    view.state = State::Claimed;
                } else if view.state != State::Delivered {
                    view.state = State::Uncertain;
                    view.reason = Some(Reason::Uncertain);
                }
            }
            (Action::Intent, State::Claimed) if !self.intent => self.intent = true,
            (Action::Delivered, State::Claimed) if self.intent => view.state = State::Delivered,
            (Action::Acknowledge { passed }, State::Claimed | State::Delivered)
                if self.intent && self.rereview.is_none() =>
            {
                view.state = State::Acknowledged;
                view.review = Some(*passed);
            }
            (Action::Stop { reason }, State::Pending | State::Claimed | State::Delivered)
                if matches!(
                    reason,
                    Reason::Cancelled | Reason::Invalidated | Reason::Uncertain
                ) =>
            {
                view.state = reason.state();
                view.reason = Some(*reason);
            }
            (Action::Repair { kind, operation }, _) => {
                let previous = self
                    .reverify
                    .as_ref()
                    .or(self.rereview.as_ref())
                    .unwrap_or(&self.binding.operation);
                ensure!(
                    self.binding.operation_number(operation)?
                        > self.binding.operation_number(previous)?,
                    "补审或补验须另记操作"
                );
                match kind {
                    Repair::Rereview => {
                        ensure!(
                            view.state == State::Delivered && self.rereview.is_none(),
                            "不可补审"
                        );
                        self.rereview = Some(operation.clone());
                    }
                    Repair::Reverify => {
                        ensure!(
                            view.review == Some(true)
                                || (view.state == State::Delivered
                                    && self.rereview_passed == Some(true)),
                            "不可补验"
                        );
                        self.reverify = Some(operation.clone());
                    }
                }
            }
            (Action::Rereviewed { operation, passed }, State::Delivered)
                if self.rereview.as_ref() == Some(operation) && self.rereview_passed.is_none() =>
            {
                self.rereview_passed = Some(*passed);
            }
            _ => anyhow::bail!("无效投递状态转换"),
        }
        self.snapshot.version += 1;
        Ok(())
    }
}

pub(crate) fn setup(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE delivery (
            slot INTEGER PRIMARY KEY CHECK(slot=1),
            binding TEXT NOT NULL,
            failure TEXT NOT NULL,
            version INTEGER NOT NULL CHECK(version=json_array_length(events)+1),
            events TEXT NOT NULL,
            rejections TEXT NOT NULL
        ) STRICT;",
    )?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    schema: u8,
    binding: Binding,
    failure: Option<Reason>,
    events: Vec<Event>,
    rejections: BTreeSet<Rejection>,
    version: u64,
}

fn history(db: &Connection) -> Result<Option<History>> {
    if !db.table_exists(None, "delivery")? {
        return Ok(None);
    }
    let mut statement =
        db.prepare("SELECT binding,version,events,rejections,failure FROM delivery")?;
    let mut rows = statement.query([])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let history = History {
        schema: 1,
        binding: serde_json::from_str(&row.get::<_, String>(0)?)?,
        failure: serde_json::from_str(&row.get::<_, String>(4)?)?,
        events: serde_json::from_str(&row.get::<_, String>(2)?)?,
        rejections: serde_json::from_str(&row.get::<_, String>(3)?)?,
        version: u64::try_from(row.get::<_, i64>(1)?)?,
    };
    ensure!(rows.next()?.is_none(), "投递重复");
    Ok(Some(history))
}

/// The private archive retains the entire transition sequence. Only the
/// bounded Snapshot may leave the supervisor.
pub(crate) fn archive(db: &Connection) -> Result<Option<Value>> {
    history(db)?
        .map(|h| {
            let data = serde_json::to_value(&h)?;
            replay(h)?;
            Ok(data)
        })
        .transpose()
}

pub(crate) fn inspect(db: &Connection) -> Result<Option<Record>> {
    history(db)?.map(replay).transpose()
}

pub(crate) fn from_archive(value: &Value) -> Result<Record> {
    let h: History = serde_json::from_value(value.clone())?;
    ensure!(serde_json::to_value(&h)? == *value, "投递归档不完整");
    replay(h)
}

fn replay(h: History) -> Result<Record> {
    let History {
        schema,
        binding,
        failure,
        version,
        events,
        rejections,
    } = h;
    ensure!(schema == 1, "投递归档版本不符");
    binding.validate(failure.is_some())?;
    let mut record = Record {
        owner: binding.epoch,
        intent: false,
        binding,
        failure,
        rereview: None,
        rereview_passed: None,
        reverify: None,
        rejections,
        snapshot: Snapshot {
            state: failure.map_or(State::Pending, Reason::state),
            review: None,
            reason: failure,
            version: 1,
        },
    };
    for event in &events {
        record.advance(event)?;
    }
    ensure!(record.snapshot.version == version, "投递版本冲突");
    Ok(record)
}

pub(crate) fn snapshot(db: &Connection) -> Result<Option<Snapshot>> {
    Ok(inspect(db)?.map(|r| r.snapshot))
}

// Record only the distinct reason codes, never identifiers supplied by an
// unrelated callback. Rejecting a callback cannot advance the public version.
fn reject<T>(tx: Transaction<'_>, record: Record, reason: Rejection) -> Result<T> {
    persist_rejection(tx, record, reason)?;
    anyhow::bail!(reason)
}

pub(crate) fn note_rejection(db: &Connection, reason: Rejection) -> Result<()> {
    let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
    let record = inspect(&tx)?.ok_or_else(|| anyhow::anyhow!("缺失投递记录"))?;
    persist_rejection(tx, record, reason)
}

fn persist_rejection(tx: Transaction<'_>, mut record: Record, reason: Rejection) -> Result<()> {
    if record.rejections.insert(reason) {
        tx.execute(
            "UPDATE delivery SET rejections=?1 WHERE slot=1",
            [serde_json::to_string(&record.rejections)?],
        )?;
        tx.commit()?;
    }
    Ok(())
}

pub(crate) fn register(db: &Connection, key: &Binding) -> Result<()> {
    complete(db, key, None)
}

pub(crate) fn failed(db: &Connection, key: &Binding, reason: Reason) -> Result<()> {
    complete(db, key, Some(reason))
}

fn complete(db: &Connection, key: &Binding, failure: Option<Reason>) -> Result<()> {
    let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
    if let Some(record) = inspect(&tx)? {
        if let Some(reason) = record.binding.mismatch(key) {
            return reject(tx, record, reason);
        }
        ensure!(record.failure == failure, "作者终态冲突");
    } else {
        key.validate(failure.is_some())?;
        tx.execute(
            "INSERT INTO delivery VALUES(1,?1,?2,1,'[]','[]')",
            params![
                serde_json::to_string(key)?,
                serde_json::to_string(&failure)?
            ],
        )?;
    }
    Ok(tx.commit()?)
}

fn current<'a>(db: &'a Connection, key: &Binding) -> Result<(Transaction<'a>, Record)> {
    let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
    let record = inspect(&tx)?.ok_or_else(|| anyhow::anyhow!("缺少完成投递"))?;
    if let Some(reason) = record.binding.mismatch(key) {
        return reject(tx, record, reason);
    }
    Ok((tx, record))
}

fn commit(db: &Connection, key: &Binding, owner: u64, action: Action) -> Result<()> {
    let (tx, record) = current(db, key)?;
    if record.owner != owner {
        return reject(tx, record, Rejection::StaleEpoch);
    }
    match (&action, record.snapshot.state) {
        (Action::Acknowledge { passed }, State::Acknowledged)
            if record.snapshot.review == Some(*passed) =>
        {
            return Ok(());
        }
        (Action::Stop { .. }, State::Acknowledged | State::Disposed | State::Uncertain) => {
            return Ok(());
        }
        _ => {}
    }
    append(tx, record, action)
}

fn finished(db: &Connection) -> Result<bool> {
    for table in ["proof", "trial_receipt"] {
        if db.table_exists(None, table)?
            && db.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn append(tx: Transaction<'_>, mut record: Record, action: Action) -> Result<()> {
    ensure!(!finished(&tx)?, "已提交凭证或回执");
    let event = Event {
        owner: record.owner,
        action,
    };
    record.advance(&event)?;
    ensure!(
        tx.execute(
            "UPDATE delivery SET events=json_insert(events, '$[#]',json(?1)), version=version+1
         WHERE slot=1 AND version=?2",
            params![
                serde_json::to_string(&event)?,
                i64::try_from(record.snapshot.version - 1)?
            ],
        )? == 1,
        "投递已变化"
    );
    Ok(tx.commit()?)
}

/// Called only after the supervisor has checked the old processes, write lock,
/// grant, sealed files and meter. A new claim still requires a fresh intent.
pub(crate) fn recover(db: &Connection, key: &Binding, new_owner: u64) -> Result<bool> {
    let (tx, record) = current(db, key)?;
    if new_owner <= record.owner
        || finished(&tx)?
        || !matches!(
            record.snapshot.state,
            State::Pending | State::Claimed | State::Delivered
        )
    {
        return Ok(false);
    }
    let reclaim = !record.intent;
    append(tx, record, Action::Recover { new_owner })?;
    Ok(reclaim)
}

pub(crate) fn claim(db: &Connection, key: &Binding, owner: u64) -> Result<()> {
    commit(db, key, owner, Action::Claim)
}

pub(crate) fn intent(db: &Connection, key: &Binding, owner: u64) -> Result<()> {
    commit(db, key, owner, Action::Intent)
}

pub(crate) fn delivered(db: &Connection, key: &Binding, owner: u64) -> Result<()> {
    commit(db, key, owner, Action::Delivered)
}

/// With a verified terminal answer, receipt and acknowledgement share a
/// commit. Launch and progress are never evidence of receipt.
pub(crate) fn acknowledge(db: &Connection, key: &Binding, owner: u64, passed: bool) -> Result<()> {
    commit(db, key, owner, Action::Acknowledge { passed })
}

/// Use Uncertain whenever process termination or acceptance is unproven.
/// After acknowledgement, task cancellation belongs to the final receipt gate.
pub(crate) fn stop(db: &Connection, key: &Binding, owner: u64, reason: Reason) -> Result<()> {
    commit(db, key, owner, Action::Stop { reason })
}

/// The caller must independently recheck the sealed input, authority and budget.
pub(crate) fn authorize_repair(
    db: &Connection,
    key: &Binding,
    kind: Repair,
    operation: &str,
) -> Result<()> {
    let (tx, record) = current(db, key)?;
    append(
        tx,
        record,
        Action::Repair {
            kind,
            operation: operation.into(),
        },
    )
}

pub(crate) fn finish_rereview(
    db: &Connection,
    key: &Binding,
    operation: &str,
    passed: bool,
) -> Result<()> {
    let (tx, record) = current(db, key)?;
    append(
        tx,
        record,
        Action::Rereviewed {
            operation: operation.into(),
            passed,
        },
    )
}

#[cfg(test)]
mod tests;
