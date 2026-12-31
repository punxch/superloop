use super::*;
use rusqlite::{Connection, OpenFlags};

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Pilot {
    dev: u64,
    ino: u64,
}

impl Pilot {
    fn identity(path: &Path) -> Result<Self> {
        let m = path.symlink_metadata()?;
        ensure!(m.is_file() && m.nlink() == 1 && path.canonicalize()? == path);
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
        })
    }

    fn stamp(self) -> Value {
        json!({"dev": self.dev, "ino": self.ino})
    }

    pub(super) fn accepting(self, dir: &Path, window: &str) -> Result<bool> {
        crate::pilot::check_runtime(dir, window)?;
        ensure!(
            Self::identity(&dir.join("queue.sqlite3"))? == self,
            "队列身份改变"
        );
        Ok(!dir.join("STOP").try_exists()?)
    }
}

pub(super) fn archive(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)?;
    Ok(())
}

pub(crate) fn pilot_card(store: &Store, open: bool) -> Result<String> {
    let mut card = store.view(open)?.replacen("3.24d", "3.27", 1);
    if !open && !store.book.ready.is_empty() {
        card.push_str(&format!(
            "\n入口已关闭，队列中暂存的任务不会自动执行 {:?}\n",
            store.book.ready
        ));
    }
    Ok(card)
}

// The menu-bar app never needs the full book, order text, receipts or database.
// This disposable projection must not affect the supervisor or recovery protocol.
fn monitor(store: &Store, open: bool, activity: Option<&Recorder>) -> Value {
    let book = &store.book;
    let active = book.active.as_ref().map(|f| &f.job);
    let selected = active
        .or_else(|| {
            book.jobs
                .iter()
                .find(|(_, j)| j.state.phase == Phase::Blocked)
                .map(|(id, _)| id)
        })
        .or_else(|| book.ready.front())
        .or_else(|| book.jobs.keys().next_back());
    let task = selected.and_then(|id| {
        let j = book.jobs.get(id)?;
        let run = format!("{}-{id}-S1-T1", store.window);
        let trace = activity.and_then(|a| {
            // A sealed attempt may finish after restart without replaying
            // the role timeline. Its queue receipt remains authoritative.
            a.snapshot(
                &run,
                j.order.mode == superloop_core::Mode::B,
                active.is_some(),
            )
            .filter(|trace| !j.state.success || !trace.events.is_empty())
        });
        Some(json!({"id":id,"mode":j.order.mode,"phase":j.state.phase,
            "activity":trace, "settled_tokens":(active.is_none() && j.tokens>0).then_some(j.tokens),
            "pause_pending": j.state.pause && active.is_some() && !j.state.cancelled,
            "run":book.active.as_ref().map(|f| &f.run),
            "receipt":j.state.success && j.receipt.as_ref().is_some_and(|receipt|
                j.proofs.last().is_some_and(|p| receipt == &format!("OK-{}",p.run)))}))
    });
    json!({"schema":superloop_contracts::monitor::SCHEMA,"window":store.window,"pid":std::process::id(),"seq":book.seq,"open":open,
        "pending":book.ready.len(),"frozen":book.frozen,"task":task,
        "completed":book.jobs.values().filter(|j| j.state.success && j.receipt.is_some()).count()})
}

pub(super) fn publish_monitor(store: &Store, dir: &Path, open: bool, activity: Option<&Recorder>) {
    let _ = crate::pilot::save(&dir.join("monitor.json"), &monitor(store, open, activity));
}

pub(super) fn publish(
    store: &Store,
    dir: &Path,
    open: bool,
    activity: Option<&Recorder>,
) -> Result<()> {
    let open = open && !store.book.frozen && !dir.join("STOP").try_exists()?;
    let card = pilot_card(store, open)?;
    crate::pilot::save(
        &dir.join("status.json"),
        &json!({
                "window": store.window, "pid": std::process::id(), "open": open,
                "book": store.book, "card": card
        }),
    )?;
    let path = dir.join("cards").join(format!("{:04}.md", store.book.seq));
    if !path.try_exists()? {
        archive(&path, card.as_bytes())?;
    }
    publish_monitor(store, dir, open, activity);
    Ok(())
}

fn reopen(path: &Path, window: &str, pilot: Pilot) -> Result<Store> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
    ensure!(db.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))? == "ok");
    let dir = path.parent().context("缺少窗口目录")?;
    let book = crate::pilot::backup::audit_restarting(&db, window, dir)?;
    let stamp: String = db.query_row(
        "SELECT detail FROM events WHERE seq=1 AND kind='open'",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        serde_json::from_str::<Value>(&stamp)? == pilot.stamp(),
        "队列身份改变"
    );
    let mut unfinished = None;
    if let Some(f) = &book.active {
        let job = book.jobs.get(&f.job).context("未登记任务")?;
        ensure!(
            f.mode == superloop_core::Mode::B
                && job.state.mode == Some(f.mode)
                && matches!(
                    job.state.phase,
                    Phase::Running | Phase::Reviewing | Phase::Verifying
                )
                && !job.state.cancelled
                && job.receipt.is_none()
                && f.attempt == job.state.attempt
                && !job.order.text.starts_with("project/"),
            "当前尝试不能自动恢复"
        );
        unfinished = Some(f.run.as_str());
    }
    ensure!(
        !book.frozen
            && book.jobs.values().all(|j| !j.state.frozen)
            && db.query_row(
                "SELECT count(*)=?1 AND count(*)-count(finished)=?2 AND count(*)=count(CASE
                    WHEN run=?3 AND finished IS NULL AND result IS NULL THEN 1
                    WHEN finished IS NOT NULL AND json_extract(result,'$.run')=run
                    AND json_extract(result,'$.status') IN ('pass','retry','cancelled') THEN 1 END)
                 FROM attempts",
                rusqlite::params![
                    i64::try_from(book.launches)?,
                    unfinished.is_some(),
                    unfinished
                ],
                |row| row.get::<_, bool>(0)
            )?,
        "执行结果未决，拒绝重启"
    );
    ensure!(ready(&book).corrupt.is_empty(), "凭证摘要不符");
    Ok(Store {
        db,
        book,
        window: window.into(),
    })
}

fn recover_request_archive(path: &Path, window: &str, event: &Value) -> Result<()> {
    let request = Request {
        protocol_version: 1,
        window: window.into(),
        request_id: field(event, "id")?.into(),
        session: field(event, "session")?.into(),
        op: serde_json::from_value(event["op"].clone())?,
    };
    if path.try_exists()? {
        let saved: Request = serde_json::from_slice(&valid_file(path)?)?;
        ensure!(json!(request) == json!(saved), "原收件归档冲突");
        return Ok(());
    }
    archive(path, &serde_json::to_vec(&request)?)
}

pub(super) fn allowed(r: &Request) -> bool {
    use superloop_contracts::desk::{Action, Control};
    r.session == "pilot"
        && match &r.op {
            Action::Submit { order } => {
                let [step] = order.steps.as_slice() else {
                    return false;
                };
                order.valid()
                    && step.delay == 0
                    && !step.challenge
                    && !order.hold
                    && match order.text.strip_prefix("project/") {
                        Some(alias) => {
                            order.name == format!("project_{alias}")
                                && crate::projects::pilot::spec(alias, order.mode)
                                    .is_ok_and(|(limit, _)| step.limit == limit)
                                && crate::pilot::project_ready(alias)
                        }
                        None => {
                            order.name == format!("临时限幅{}", step.limit)
                                && order.text == format!("按件限幅 {}", step.limit)
                        }
                    }
            }
            Action::Control {
                action,
                job_id: Some(job),
                name: None,
                next: None,
                ..
            } => {
                identifier(job)
                    && matches!(action, Control::Pause | Control::Resume | Control::Cancel)
            }
            _ => false,
        }
}

fn restore_inbox(store: &Store, dir: &Path, pilot: Pilot) -> Result<Inbox> {
    let mut inbox = Inbox {
        pilot: Some(pilot),
        ..Inbox::default()
    };
    let mut q = store.db.prepare(
        "SELECT e.kind,e.detail,d.file FROM events e LEFT JOIN deliveries d ON d.seq=e.seq
         WHERE e.kind IN ('request','reject') ORDER BY e.seq",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let event: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
        let file = field(&event, "file")?;
        ensure!(
            file.strip_suffix(".txt").is_some_and(identifier) && inbox.seen.insert(file.into())
        );
        if row.get::<_, String>(0)? == "request" {
            ensure!(row.get::<_, String>(2)? == file, "投递记录不一致");
            recover_request_archive(&dir.join("requests").join(file), &store.window, &event)?;
        } else if event.get("sha256").is_some() {
            rejected_file(&dir.join("inbox"), &store.window, &event)?;
        }
    }
    Ok(inbox)
}

fn start(dir: &Path, window: &str, restart: bool) -> Result<(Store, Inbox)> {
    let path = dir.join("queue.sqlite3");
    if restart {
        ensure!(!dir.join("STOP").try_exists()?, "入口已关闭");
        let pilot = Pilot::identity(&path)?;
        let mut store = reopen(&path, window, pilot)?;
        let inbox = restore_inbox(&store, dir, pilot)?;
        store.commit(
            "restart",
            json!({"pid":std::process::id()}),
            store.book.clone(),
        )?;
        Ok((store, inbox))
    } else {
        File::create_new(&path)?;
        let mut store = Store::open(&path, window.into())?;
        let pilot = Pilot::identity(&path)?;
        store.commit("open", pilot.stamp(), store.book.clone())?;
        Ok((
            store,
            Inbox {
                pilot: Some(pilot),
                ..Inbox::default()
            },
        ))
    }
}

use crate::trial::restart::Recovery;

fn recovery(store: &Store, approval: Option<&str>) -> Result<Option<Recovery>> {
    let Some(f) = &store.book.active else {
        return Ok(None);
    };
    let state = &store.book.jobs[&f.job].state;
    let action = match state.phase {
        Phase::Running => Recovery::Running,
        Phase::Reviewing => {
            // Only an explicit approval from this guard can pay for a second
            // turn. Never derive approval from the order or a task file.
            let allow_rereview = store.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM requests WHERE id=?1
                AND EXISTS(SELECT 1 FROM deliveries WHERE request=?1 AND session='pilot')
                AND json_extract(payload,'$.type')='submit' AND json_extract(payload,'$.order.mode')='B'
                AND json_array_length(reply,'$.jobs')=1 AND json_extract(reply,'$.jobs[0]')=?2)",
                rusqlite::params![approval,f.job],|r|r.get(0))?;
            Recovery::Reviewing { allow_rereview }
        }
        Phase::Verifying => Recovery::Verifying {
            contract: state.contract.clone().context("缺少原合同")?,
            candidate: state.candidate.clone().context("缺少原候选")?,
            generation: state.verification,
        },
        _ => anyhow::bail!("不可恢复的阶段"),
    };
    Ok(Some(action))
}

pub(super) fn register_reverification(book: &mut Book, event: &Value) -> Result<()> {
    let f = book.active.as_ref().context("未占用执行位")?;
    let state = &mut book.jobs.get_mut(&f.job).context("未知任务")?.state;
    ensure!(
        event["run"] == f.run
            && f.mode == superloop_core::Mode::B
            && event["phase"] == json!(Phase::Verifying)
    );
    if state.cancelled {
        return Ok(());
    }
    let generation = state.verification.checked_add(1).context("验收代次耗尽")?;
    ensure!(
        state.phase == Phase::Verifying
            && event["generation"] == generation
            && state.candidate.as_deref() == Some(field(event, "candidate")?)
            && state.contract.as_deref() == Some(field(event, "contract")?),
        "补验登记不符"
    );
    state.verification = generation;
    Ok(())
}

pub(crate) fn serve_pilot(
    dir: &Path,
    window: &str,
    restart: bool,
    approval: Option<&str>,
) -> Result<()> {
    crate::pilot::check_runtime(dir, window)?;
    let (mut store, mut inbox) = start(dir, window, restart)?;
    if restart {
        inbox.recovery = recovery(&store, approval)?;
    }
    let outcome = drive(&mut store, dir, inbox);
    store.commit(
        "close",
        json!({"clean":outcome.is_ok() && !store.book.frozen, "held":store.book.ready}),
        store.book.clone(),
    )?;
    publish(&store, dir, false, None)?;
    outcome?;
    ensure!(!store.book.frozen, "执行位已隔离");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_card_is_scoped_to_one_flight_without_queue_side_effects() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().canonicalize()?;
        let window = "P0000000001";
        let mut store = Store::open(&dir.join("queue.sqlite3"), window.into())?;
        let ready = Ready {
            a: true,
            b: true,
            corrupt: vec![],
        };
        for name in ["private1", "private2"] {
            let req = serde_json::from_value(
                json!({"protocol_version":1,"window":window,"request_id":name,"session":"local",
                "op":{"type":"submit","order":{"name":name,"text":"never-expose","mode":"B","steps":[{"limit":9}]}}}),
            )?;
            store.accept(&format!("{name}.txt"), req, &ready)?;
        }
        let mut next = store.book.clone();
        let flight = next.claim(window, &ready).unwrap();
        assert!(next.claim(window, &ready).is_none());
        store.commit("claim", json!(flight), next)?;
        let before = (json!(store.book), store.db.total_changes());
        let recorder = Recorder::new(&flight.run);
        publish_monitor(&store, &dir, true, Some(&recorder));
        let mut card: Value = serde_json::from_slice(&fs::read(dir.join("monitor.json"))?)?;
        for secret in [
            "private",
            "never-expose",
            "J002",
            "receipt_ref",
            "window_path",
            "candidate",
        ] {
            assert!(!card.to_string().contains(secret));
        }
        let mut expected: Value =
            serde_json::from_str(include_str!("../../../../tests/pilot/monitor-v2.json"))?;
        expected["pid"] = json!(std::process::id());
        expected["schema"] = json!(3);
        expected["task"]["activity"]["revision"] = json!(1);
        expected["task"]["activity"]["held_tokens"] = json!(0);
        expected["task"]["activity"]["events"] = json!([]);
        card["task"]["activity"]["started_ms"] = json!(1000);
        assert_eq!(card, expected);
        let stale = Recorder::new("P0000000001-J002-S1-T1");
        assert!(monitor(&store, true, Some(&stale))["task"]["activity"].is_null());
        // A failed UI publication cannot add a queue event or release the slot.
        publish_monitor(&store, &dir.join("missing"), true, Some(&recorder));
        assert_eq!(before, (json!(store.book), store.db.total_changes()));
        assert_eq!(store.book.active.as_ref().unwrap().run, flight.run);
        Ok(())
    }

    #[test]
    fn rejection_proof_binds_original_bytes_and_cause() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let inbox = tmp.path().canonicalize()?;
        let name = "bad.txt";
        let path = inbox.join(name);
        let raw = b"}private_input";
        fs::write(&path, raw)?;
        let proof = rejection(name, FileRejection::Format, raw);
        assert!(!proof.to_string().contains("private_input"));
        assert_eq!(rejected_file(&inbox, "sample", &proof)?, raw);
        for invalid in [
            json!({"file":name}),
            json!({"file":name,"reason":"format"}),
            rejection(name, FileRejection::Window, raw),
            rejection("../bad.txt", FileRejection::Format, raw),
        ] {
            assert!(rejected_file(&inbox, "sample", &invalid).is_err());
        }
        fs::write(&path, b"}other")?;
        assert!(rejected_file(&inbox, "sample", &proof).is_err());
        fs::write(&path, raw)?;
        fs::hard_link(&path, inbox.join("alias"))?;
        assert!(rejected_file(&inbox, "sample", &proof).is_err());
        Ok(())
    }

    #[test]
    fn restart_refuses_incomplete_rejection_history_before_writing() -> Result<()> {
        for fault in ["unbound", "status", "old-card", "changed-card"] {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path().canonicalize()?;
            for name in ["inbox", "requests", "cards"] {
                fs::create_dir(dir.join(name))?;
            }
            let (mut store, _) = start(&dir, "sample", false)?;
            publish(&store, &dir, true, None)?;
            for file in ["first.txt", "second.txt"] {
                fs::write(dir.join("inbox").join(file), b"}")?;
                let mut event = rejection(file, FileRejection::Format, b"}");
                if fault == "unbound" && file == "first.txt" {
                    event.as_object_mut().unwrap().remove("sha256");
                }
                store.commit("reject", event, store.book.clone())?;
                publish(&store, &dir, true, None)?;
            }
            drop(store);
            let prior = dir.join("cards/0002.md");
            match fault {
                "status" => fs::remove_file(dir.join("status.json"))?,
                "old-card" => fs::remove_file(&prior)?,
                "changed-card" => fs::write(&prior, b"stale")?,
                _ => (),
            }
            let queue = dir.join("queue.sqlite3");
            let before = fs::read(&queue)?;
            assert!(start(&dir, "sample", true).is_err(), "{fault}");
            assert_eq!(before, fs::read(&queue)?);
            assert!(!dir.join("cards/0004.md").exists());
        }
        Ok(())
    }

    #[test]
    fn restart_does_not_rebind_a_replaced_rejection() -> Result<()> {
        let (_tmp, dir, mut store) = sample()?;
        let path = dir.join("inbox/bad.txt");
        fs::write(&path, b"}")?;
        store.commit(
            "reject",
            rejection("bad.txt", FileRejection::Format, b"}"),
            store.book.clone(),
        )?;
        drop(store);
        fs::write(&path, b"}}")?;
        assert!(start(&dir, "sample", true).is_err());
        Ok(())
    }

    fn sample() -> Result<(tempfile::TempDir, PathBuf, Store)> {
        sample_mode("A")
    }

    fn sample_mode(mode: &str) -> Result<(tempfile::TempDir, PathBuf, Store)> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().canonicalize()?;
        for name in ["inbox", "requests", "cards"] {
            fs::create_dir(dir.join(name))?;
        }
        let (mut store, _) = start(&dir, "sample", false)?;
        let request = json!({
            "protocol_version":1,"window":"sample","request_id":"r1","session":"pilot",
            "op":{"type":"submit","order":{"name":"甲","text":"逐项限幅","mode":mode,"steps":[{"limit":13}]}}
        });
        fs::write(dir.join("inbox/one.txt"), request.to_string())?;
        store.accept(
            "one.txt",
            serde_json::from_value(request)?,
            &Ready::default(),
        )?;
        Ok((tmp, dir, store))
    }

    #[test]
    fn recovered_receipt_omits_the_empty_activity_record() -> Result<()> {
        let (_tmp, _dir, mut store) = sample_mode("B")?;
        let f = store
            .book
            .claim(
                "sample",
                &Ready {
                    b: true,
                    ..Ready::default()
                },
            )
            .context("缺少委派")?;
        store.book.progress(&f.run, Phase::Reviewing, None)?;
        store
            .book
            .progress(&f.run, Phase::Verifying, Some(("contract", "candidate")))?;
        let empty = Recorder::new(&f.run);
        empty.finish();
        let proof = Proof {
            run: f.run,
            contract: "contract".into(),
            candidate: "candidate".into(),
            diff: "diff".into(),
            evidence: "evidence".into(),
        };
        let checks = ["public", "private", "repeat", "unchanged"]
            .into_iter()
            .map(|name| (name.to_owned(), Verdict::Pass))
            .collect();
        store.book.finish(proof, checks, 31, false)?;
        let expected: Value = serde_json::from_str(include_str!(
            "../../../../tests/pilot/monitor-recovered-task.json"
        ))?;
        assert_eq!(monitor(&store, true, Some(&empty))["task"], expected);
        Ok(())
    }

    #[test]
    fn only_the_approved_pilot_request_can_repair_its_sealed_candidate() -> Result<()> {
        let (_tmp, dir, mut store) = sample_mode("B")?;
        let mut next = store.book.clone();
        let f = next
            .claim(
                "sample",
                &Ready {
                    b: true,
                    ..Ready::default()
                },
            )
            .context("缺少委派")?;
        store.commit("claim", json!(f), next.clone())?;
        next.progress(&f.run, Phase::Reviewing, None)?;
        store.commit(
            "progress",
            json!({"run":f.run,"phase":Phase::Reviewing}),
            next,
        )?;
        drop(store);
        let (mut store, _) = start(&dir, "sample", true)?;
        for (approval, expected) in [(None, false), (Some("other"), false), (Some("r1"), true)] {
            let Some(Recovery::Reviewing { allow_rereview }) = recovery(&store, approval)? else {
                anyhow::bail!("没有恢复原委派")
            };
            assert_eq!(allow_rereview, expected);
        }
        let mut next = store.book.clone();
        next.progress(&f.run, Phase::Verifying, Some(("contract", "candidate")))?;
        store.commit(
            "progress",
            json!({"run":f.run,"phase":Phase::Verifying}),
            next,
        )?;
        drop(store);
        let (mut store, _) = start(&dir, "sample", true)?;
        let Some(Recovery::Verifying {
            contract,
            candidate,
            generation,
        }) = recovery(&store, Some("r1"))?
        else {
            anyhow::bail!("没有恢复验收")
        };
        let register = json!({"run":f.run,"phase":Phase::Verifying,"contract":contract,
            "candidate":candidate,"generation":generation+1});
        let mut changed = register.clone();
        changed["candidate"] = json!("stale");
        assert!(register_reverification(&mut store.book, &changed).is_err());
        register_reverification(&mut store.book, &register)?;
        assert!(register_reverification(&mut store.book, &register).is_err());
        assert_eq!(store.book.launches, 1);
        Ok(())
    }

    #[test]
    fn restarting_a_b_window_keeps_the_original_slot_and_intake() -> Result<()> {
        let (_tmp, dir, mut store) = sample_mode("B")?;
        let mut next = store.book.clone();
        let ready = Ready {
            b: true,
            ..Ready::default()
        };
        let flight = next.claim("sample", &ready).context("没有待办")?;
        store.commit("claim", json!(flight), next)?;
        assert!(crate::pilot::backup::audit_live(&store.db, "sample", None, &dir).is_err());
        drop(store);
        let (mut store, inbox) = start(&dir, "sample", true)?;
        assert_eq!(store.book.launches, 1);
        assert_eq!(store.book.active.as_ref().unwrap().run, flight.run);
        assert!(store.book.claim("sample", &ready).is_none());
        assert!(inbox.seen.contains("one.txt"));
        assert_eq!(
            store.db.query_row(
                "SELECT count(*) FROM attempts WHERE finished IS NULL",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            1
        );
        Ok(())
    }

    #[test]
    fn window_switch_cannot_reset_the_execution_budget() -> Result<()> {
        let (_tmp, dir, mut store) = sample_mode("B")?;
        let ready = Ready {
            b: true,
            ..Ready::default()
        };
        let mut next = store.book.clone();
        let flight = next.claim("sample", &ready).context("没有待办")?;
        store.commit("claim", json!(flight), next)?;
        assert_eq!(store.book.launches, 1);
        drop(store);
        // 换用另一个窗口标识重开同一队列被拒，不能借此清空本窗口已用的执行预算。
        assert!(start(&dir, "another", true).is_err());
        // 重启原窗口后预算计数、在途尝试与执行位均保持，不归零也不重新派发。
        let (mut store, _) = start(&dir, "sample", true)?;
        assert_eq!(store.book.launches, 1);
        assert!(store.book.claim("sample", &ready).is_none());
        assert_eq!(
            store.db.query_row(
                "SELECT count(*) FROM attempts",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            1
        );
        Ok(())
    }

    #[test]
    fn restart_recovers_delivery_and_rejection_before_archival() -> Result<()> {
        let (_tmp, dir, mut store) = sample()?;
        fs::write(dir.join("inbox/bad.txt"), "bad")?;
        store.commit("reject", json!({"file":"bad.txt"}), store.book.clone())?;
        for reason in ["format", "window", "protocol", "policy"] {
            let file = format!("{reason}.txt");
            fs::write(dir.join("inbox").join(&file), "private_input")?;
            store.commit(
                "reject",
                json!({"file":file,"reason":reason}),
                store.book.clone(),
            )?;
        }
        drop(store);
        let (mut store, mut inbox) = start(&dir, "sample", true)?;
        let request: Request = serde_json::from_slice(&fs::read(dir.join("requests/one.txt"))?)?;
        assert_eq!(request.request_id, "r1");
        inbox.scan(&mut store, &dir.join("inbox"), &dir, |_| panic!("replayed"))?;
        assert!(inbox.pending.is_empty());
        assert_eq!(store.book.jobs.len(), 1);
        publish(&store, &dir, true, None)?;
        File::create_new(dir.join("STOP"))?;
        publish(&store, &dir, true, None)?;
        let status: Value = serde_json::from_slice(&fs::read(dir.join("status.json"))?)?;
        assert_eq!(status["open"], false);
        assert_eq!(status["book"]["ready"], json!(["J001"]));
        assert!(field(&status, "card")?.contains("3.27"));
        assert!(field(&status, "card")?.contains("不会自动执行"));
        let card = field(&status, "card")?;
        assert!(!card.contains("private_input"));
        for (name, label) in [
            ("bad", "格式或窗口无效"),
            ("format", "格式错误"),
            ("window", "窗口无效"),
            ("protocol", "协议版本或标识无效"),
            ("policy", "试用入口不允许该请求"),
        ] {
            assert_eq!(
                card.matches(&format!("{name}.txt 文件拒绝，{label}，未登记请求"))
                    .count(),
                1
            );
        }
        store.commit(
            "close",
            json!({"clean":true,"held":store.book.ready}),
            store.book.clone(),
        )?;
        publish(&store, &dir, false, None)?;
        let closed: Value = serde_json::from_slice(&fs::read(dir.join("status.json"))?)?;
        let replayed = crate::pilot::backup::audit(&store.db, "sample", Some(&closed))?;
        assert_eq!(json!(replayed), closed["book"]);
        drop(store);
        assert!(start(&dir, "sample", true).is_err());
        Ok(())
    }

    #[test]
    fn restart_rejects_wrong_window_unresolved_attempt_and_incomplete_events() -> Result<()> {
        let (_tmp, dir, mut store) = sample()?;
        assert!(start(&dir, "another", true).is_err());
        let mut next = store.book.clone();
        let flight = next
            .claim(
                "sample",
                &Ready {
                    a: true,
                    ..Ready::default()
                },
            )
            .unwrap();
        store.commit("claim", json!(flight), next)?;
        drop(store);
        assert!(start(&dir, "sample", true).is_err());
        let (_tmp, dir, store) = sample()?;
        store
            .db
            .execute("UPDATE events SET seq=3 WHERE seq=2", [])?;
        drop(store);
        assert!(start(&dir, "sample", true).is_err());
        Ok(())
    }
}
