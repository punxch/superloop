use super::*;
use crate::trial::delivery::{self, Binding, State};
use tempfile::TempDir;

fn terminal(key: &Binding) -> (Value, Value) {
    let run = &key.run;
    let writer = json!({"job_id":run,"epoch":1,"operation_id":key.operation,"call_id":key.call,
        "candidate_ref":key.candidate_ref,"permit_ref":key.permit_ref,"writer_closed":true,
        "writer_verified":true,"exit":0,"pgid":2147483643});
    let request = json!({"permit_ref":key.permit_ref,
            "candidate_ref":key.candidate_ref,"invocation_id":key.invocation,"diff_ref":hash(b"patch")});
    (request, writer)
}

fn setup(path: &Path, run: &str) -> Result<(Connection, Binding)> {
    let vault = path.join("vault");
    let source = path.join("repo/units.py");
    write(&source, b"units")?;
    write(&path.join("repo/check.py"), b"check")?;
    let metadata = source.metadata()?;
    let contract = hash(b"{}");
    let op = format!("{run}-op-3");
    let call = format!("{run}-call-3");
    let permit = json!({"mode":"B","job_id":run,"step_id":"1","attempt_id":"1",
        "operation_id":op,"call_id":call,"epoch":1,"files":["units.py"],"dev":metadata.dev(),
        "ino":metadata.ino(),"contract_ref":contract,"baseline_ref":"base","public_ref":hash(b"check")});
    let bytes = serde_json::to_vec(&permit)?;
    let mut key = Binding {
        run: run.into(),
        project_run: None,
        epoch: 1,
        operation: op,
        call,
        permit_ref: hash(&bytes),
        contract_ref: contract,
        candidate_ref: hash(b"units"),
        invocation: "bridge".into(),
        completion_ref: String::new(),
    };
    write(&vault.join("permit.json"), &bytes)?;
    write(&vault.join("contract.json"), b"{}")?;
    write(
        &vault.join("step.json"),
        json!({"attempt":1,"limit":13,"delay":0,"challenge":false,"text":"逐项限幅"})
            .to_string()
            .as_bytes(),
    )?;
    write(&vault.join("used"), key.permit_ref.as_bytes())?;
    let db = Connection::open(vault.join("supervisor.sqlite3"))?;
    db.execute_batch(
        "CREATE TABLE calls(operation,call,role,reserved,start,actual,exit,end);
                      CREATE TABLE observations(data); CREATE TABLE events(data);
                      CREATE TABLE proof(slot,candidate,contract,verification);
                      CREATE TABLE trial_receipt(slot,job);",
    )?;
    delivery::setup(&db)?;
    let (request, writer) = terminal(&key);
    key.completion_ref = delivery::completion_ref(&request, &writer)?;
    delivery::register(&db, &key)?;
    Ok((db, key))
}

fn evidence(path: &Path, db: &Connection, key: &Binding, success: bool) -> Result<()> {
    write_evidence(path, db, key, success, false, |_| {})
}

fn write_evidence(
    path: &Path,
    db: &Connection,
    key: &Binding,
    success: bool,
    seal_only: bool,
    alter: fn(&mut [Value]),
) -> Result<()> {
    let run = &key.run;
    let (_, writer) = terminal(key);
    write(
        &path.join("vault/written.json"),
        &serde_json::to_vec(&writer)?,
    )?;
    let record = delivery::inspect(db)?.unwrap();
    let resumed = record.owner > key.epoch;
    let repair = record.rereview.is_some();
    let answered = success || repair || seal_only || record.snapshot.review == Some(false);
    let actual = if resumed {
        Some(8)
    } else if answered {
        Some(12)
    } else {
        None
    };
    let exit = if resumed {
        75
    } else if answered {
        0
    } else if record.snapshot.state == State::Uncertain {
        124
    } else {
        1
    };
    let mut observations = vec![];
    for n in 1..=2 {
        let op = format!("{run}-op-{n}");
        let call = format!("{run}-call-{n}");
        db.execute(
            "INSERT INTO calls VALUES(?1,?2,'scope',80000,1,1,0,1)",
            [&op, &call],
        )?;
        observations.push(json!({"operation_id":op,"call_id":call,"action":"scope",
            "reserved":80000,"actual":1,"started_us":1,"ended_us":1,"group_closed":true,"exit":0,
            "result":{"thread":format!("scope-{n}"),"files":["units.py"]}}));
    }
    let mut material = json!({"operation_id":key.operation,"call_id":key.call,
        "invocation_id":key.invocation,"candidate_ref":key.candidate_ref,
        "permit_ref":key.permit_ref,"contract_ref":key.contract_ref});
    let mut result = json!({"writer":writer,"bridge":{"invocation_id":key.invocation}});
    if resumed {
        result["interrupted"] = json!(true);
    } else if answered {
        result["ack"] = json!(success || repair || seal_only);
        result["review"] = json!({"accepted":result["ack"],"material":material});
    }
    observations.push(json!({"operation_id":key.operation,"call_id":key.call,
        "action":"delegate","adapter":"delegate","reserved":200000,"started_us":1,"ended_us":2,"pgid":2147483644,
        "group_closed":true,"actual":actual,"exit":exit,
        "result":result}));
    db.execute(
        "INSERT INTO calls VALUES(?1,?2,'delegate',200000,1,?3,?4,2)",
        rusqlite::params![key.operation, key.call, actual, exit],
    )?;
    if resumed || repair || seal_only {
        let seal = format!("{run}-op-4");
        let seal_call = format!("{run}-call-4");
        db.execute(
            "INSERT INTO calls VALUES(?1,?2,'seal',0,2,0,0,3)",
            [&seal, &seal_call],
        )?;
        observations.push(
            json!({"operation_id":seal,"call_id":seal_call,"action":"seal",
            "adapter":"grant","reserved":0,"actual":0,"started_us":2,"ended_us":3,
            "pgid":2147483645,"group_closed":true,"exit":0,
            "result":{"candidate_ref":key.candidate_ref,"permit_ref":key.permit_ref,
                "contract_ref":key.contract_ref,"revoked":true,"lock_released":true}}),
        );
    }
    if resumed || repair {
        let op = format!("{run}-op-5");
        let call = format!("{run}-call-5");
        material["operation_id"] = json!(op);
        material["call_id"] = json!(call);
        db.execute(
            "INSERT INTO calls VALUES(?1,?2,'rereview',80000,3,4,0,4)",
            [&op, &call],
        )?;
        observations.push(json!({"operation_id":op,"call_id":call,"action":"rereview",
            "adapter":"codex_actor","reserved":80000,"actual":4,"started_us":3,"ended_us":4,
            "pgid":2147483646,"exit":0,"group_closed":true,
            "result":{"accepted":success,"material":material,"usage":{"input_tokens":3,"output_tokens":1}}}));
    }
    let mut proof = vec![];
    let mut receipts = vec![];
    let mut unsettled = vec![];
    if success {
        observations.push(
            json!({"delivery":{"after":key.candidate_ref,"before":"base",
            "reverted":"base","diff_ref":hash(b"patch")}}),
        );
        db.execute(
            "INSERT INTO proof VALUES(1,?1,?2,2)",
            [&key.candidate_ref, &key.contract_ref],
        )?;
        db.execute("INSERT INTO trial_receipt VALUES(1,?1)", [run])?;
        proof.push(
            json!({"candidate":key.candidate_ref,"contract":key.contract_ref,"verification":2}),
        );
        receipts.push(run);
    } else {
        observations.push(json!({"quarantined":true,"grant_spent":true,"retry":false}));
        if actual.is_none() {
            unsettled.push(&key.call);
        }
    }
    alter(&mut observations);
    for row in &observations {
        db.execute("INSERT INTO observations VALUES(?1)", [row.to_string()])?;
    }
    let archive = json!({"schema":1,"job":run,"events":[],"unsettled":unsettled,"trial_receipts":receipts,
        "completion_delivery":delivery::archive(db)?,"state":{"mode":"B","success":success,"epoch":1},
        "contract":{"contract_ref":key.contract_ref,"public_ref":hash(b"check"),"baseline_ref":"base"},
        "proofs":proof,"observations":observations});
    write(&path.join("evidence.json"), &serde_json::to_vec(&archive)?)
}

#[test]
fn acknowledged_delivery_and_proof_agree_after_restoring_a_closed_window() -> Result<()> {
    accepted(false)
}

#[test]
fn resumed_delivery_accounts_for_the_interrupted_call_and_a_separate_review() -> Result<()> {
    accepted(true)
}

fn accepted(resume: bool) -> Result<()> {
    let (dir, mut store, f) = tests::claimed_with("B")?;
    let runs = dir.path().canonicalize()?.join("runs");
    let path = runs.join(&f.run);
    let (db, key) = setup(&path, &f.run)?;
    delivery::claim(&db, &key, 1)?;
    let owner = if resume {
        assert!(delivery::recover(&db, &key, 2)?);
        2
    } else {
        1
    };
    delivery::intent(&db, &key, owner)?;
    delivery::acknowledge(&db, &key, owner, true)?;
    evidence(&path, &db, &key, true)?;
    write(&path.join("sealed/units.py"), b"units")?;
    write(&path.join("sealed/check.py"), b"check")?;
    write(&path.join("diff.patch"), b"patch")?;
    write(&path.join("vault/revoked"), key.permit_ref.as_bytes())?;
    let checks =
        ["public", "private", "repeat", "unchanged"].map(|id| json!({"id":id,"status":"PASS"}));
    let result = json!({"run":f.run,"tokens":14,"status":"pass","candidate":key.candidate_ref,
        "contract":key.contract_ref,"diff":hash(b"patch"),"checks":checks});
    let mut next = store.book.clone();
    next.progress(&f.run, superloop_core::Phase::Reviewing, None)?;
    next.progress(
        &f.run,
        superloop_core::Phase::Verifying,
        Some((&key.contract_ref, &key.candidate_ref)),
    )?;
    store.commit("progress", json!({"run":f.run}), next.clone())?;
    crate::desk::finish_in(&mut next, &result, &runs)?;
    store.commit("finish", result, next)?;
    tests::close(&dir, store)?;
    drop(db);
    let backup = TempDir::new()?;
    let source = backup.path().canonicalize()?;
    let info = build(
        &dir.path().canonicalize()?,
        &runs,
        "pilot",
        &source,
        None,
        false,
    )?;
    dir.close()?;
    let dst = TempDir::new()?;
    let copy = dst.path().canonicalize()?;
    let pin = restore(&source, "pilot", info["sha256"].as_str().unwrap(), &copy)?;
    assert_eq!(pin["receipts"], 1);
    let manifest: Value = serde_json::from_slice(&read(&copy.join("manifest.json"))?)?;
    assert_eq!(manifest["schema"], 2);
    assert_eq!(manifest["deliveries"][&f.run]["owner"], owner);
    assert_eq!(
        manifest["operations"][&f.run].as_array().unwrap().len(),
        if resume { 5 } else { 3 }
    );
    assert_eq!(
        manifest["deliveries"][&f.run]["snapshot"]["state"],
        "acknowledged"
    );
    assert_eq!(manifest["deliveries"][&f.run]["snapshot"]["review"], true);
    assert_eq!(manifest["proofs"][&f.run]["candidate"], key.candidate_ref);
    Ok(())
}

#[test]
fn reclaimed_review_rejection_survives_isolated_window_restore() -> Result<()> {
    isolated_recovery(Recovery::Reclaim, None)
}

#[test]
fn separate_rejection_preserves_the_original_unconfirmed_delivery() -> Result<()> {
    isolated_recovery(Recovery::Repair, None)
}

#[test]
fn recovered_rejection_requires_bound_answers_meter_and_process_exit() -> Result<()> {
    isolated_recovery(
        Recovery::Repair,
        Some(|calls| calls[2]["result"]["review"]["material"]["candidate_ref"] = json!("foreign")),
    )?;
    isolated_recovery(
        Recovery::Repair,
        Some(|calls| calls[4]["result"]["usage"]["input_tokens"] = json!(7)),
    )?;
    isolated_recovery(
        Recovery::Reclaim,
        Some(|calls| calls[2]["result"]["interrupted"] = json!(false)),
    )?;
    isolated_recovery(Recovery::Reclaim, Some(|calls| calls[4]["pgid"] = json!(0)))?;
    isolated_recovery(Recovery::Reclaim, Some(|calls| calls[2]["pgid"] = json!(0)))?;
    isolated_recovery(
        Recovery::Reclaim,
        Some(|calls| calls[4]["result"]["material"]["call_id"] = json!("old")),
    )?;
    Ok(())
}

#[derive(PartialEq)]
enum Recovery {
    Reclaim,
    Repair,
    InterruptedRepair,
    NoPermission,
    MissingDelivery,
}

#[test]
fn an_interrupted_delegate_cannot_be_archived_as_a_separate_repair() -> Result<()> {
    isolated_recovery(Recovery::InterruptedRepair, None)
}

#[test]
fn sealed_delivery_without_permission_stays_unconfirmed_after_restore() -> Result<()> {
    isolated_recovery(Recovery::NoPermission, None)?;
    isolated_recovery(Recovery::MissingDelivery, None)?;
    isolated_recovery(
        Recovery::NoPermission,
        Some(|rows| rows[2]["result"]["ack"] = json!(false)),
    )?;
    isolated_recovery(
        Recovery::NoPermission,
        Some(|rows| rows[3]["result"]["revoked"] = json!(false)),
    )?;
    Ok(())
}

fn isolated_recovery(case: Recovery, alter: Option<fn(&mut [Value])>) -> Result<()> {
    let repair = matches!(case, Recovery::Repair | Recovery::InterruptedRepair);
    let reclaimed = case == Recovery::Reclaim;
    let seal_only = !repair && !reclaimed;
    let (dir, mut store, f) = tests::claimed_with("B")?;
    let runs = dir.path().canonicalize()?.join("runs");
    let path = runs.join(&f.run);
    let (db, key) = setup(&path, &f.run)?;
    delivery::claim(&db, &key, 1)?;
    if !reclaimed {
        let op = format!("{}-op-5", f.run);
        delivery::intent(&db, &key, 1)?;
        if case != Recovery::MissingDelivery {
            delivery::delivered(&db, &key, 1)?;
        }
        if case == Recovery::InterruptedRepair {
            assert!(!delivery::recover(&db, &key, 2)?);
        }
        if repair {
            delivery::authorize_repair(&db, &key, delivery::Repair::Rereview, &op)?;
            delivery::finish_rereview(&db, &key, &op, false)?;
        }
        let owner = if case == Recovery::InterruptedRepair {
            2
        } else {
            1
        };
        delivery::stop(&db, &key, owner, delivery::Reason::Uncertain)?;
    } else {
        assert!(delivery::recover(&db, &key, 2)?);
        delivery::intent(&db, &key, 2)?;
        delivery::acknowledge(&db, &key, 2, false)?;
    }
    write_evidence(&path, &db, &key, false, seal_only, alter.unwrap_or(|_| {}))?;
    let history = delivery::archive(&db)?.unwrap();
    drop(db);
    let (request, _) = terminal(&key);
    write(&path.join("vault/revoked"), key.permit_ref.as_bytes())?;
    write(&path.join("vault/review-units.py"), b"units")?;
    write(&path.join("vault/review.patch"), b"patch")?;
    for name in ["handoff.json", "review-allow.json"] {
        write(
            &path.join("vault").join(name),
            &serde_json::to_vec(&request)?,
        )?;
    }
    let mut next = store.book.clone();
    next.isolate(if seal_only {
        "未授权本次补审"
    } else {
        "复核未通过"
    });
    store.commit("finish", json!({"status":"error"}), next)?;
    tests::close(&dir, store)?;
    let archive = TempDir::new()?;
    let source = archive.path().canonicalize()?;
    let result = build(
        &dir.path().canonicalize()?,
        &runs,
        "pilot",
        &source,
        None,
        false,
    );
    if alter.is_some()
        || matches!(
            case,
            Recovery::MissingDelivery | Recovery::InterruptedRepair
        )
    {
        assert!(result.is_err(), "伪造的复核证据不得生成备份");
        return Ok(());
    }
    let pin = result?;
    dir.close()?;
    let out = TempDir::new()?;
    let copy = out.path().canonicalize()?;
    let restored = restore(&source, "pilot", pin["sha256"].as_str().unwrap(), &copy)?;
    assert_eq!(restored["receipts"], 0);
    assert_eq!(restored["unsettled"], json!({}));
    let manifest: Value = serde_json::from_slice(&read(&copy.join("manifest.json"))?)?;
    assert_eq!(
        manifest["operations"][&f.run].as_array().unwrap().len(),
        if seal_only { 4 } else { 5 }
    );
    assert_eq!(manifest["interrupted"][&f.run]["writer_closed"], true);
    let run = copy.join("runs").join(&f.run);
    let ledger = stopped_db(&run.join("vault/supervisor.sqlite3"))?;
    assert_eq!(delivery::archive(&ledger)?, Some(history));
    let record = delivery::inspect(&ledger)?.unwrap();
    assert_eq!(record.owner, if reclaimed { 2 } else { 1 });
    assert_eq!(record.snapshot.review, reclaimed.then_some(false));
    assert_eq!(record.rereview_passed, repair.then_some(false));
    let evidence: Value = serde_json::from_slice(&read(&run.join("evidence.json"))?)?;
    assert_eq!(evidence["proofs"], json!([]));
    let calls = &evidence["observations"];
    assert_eq!(calls[2]["exit"], if reclaimed { 75 } else { 0 });
    assert_eq!(calls[2]["actual"], if reclaimed { 8 } else { 12 });
    if seal_only {
        assert_eq!(record.snapshot.state, State::Uncertain);
        assert!(record.rereview.is_none());
        assert_eq!(calls[3]["action"], "seal");
        assert_eq!(calls[2]["result"]["review"]["accepted"], true);
        assert!(
            !calls
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["action"] == "rereview")
        );
    } else {
        assert_eq!(calls[4]["actual"], 4);
    }
    Ok(())
}

#[test]
fn quarantined_window_preserves_unsettled_amount_and_never_reissues_delivery() -> Result<()> {
    for state in [
        State::Pending,
        State::Claimed,
        State::Delivered,
        State::Acknowledged,
        State::Disposed,
        State::Uncertain,
    ] {
        let (dir, mut store, f) = tests::claimed_with("B")?;
        let runs = dir.path().canonicalize()?.join("runs");
        let path = runs.join(&f.run);
        let (db, key) = setup(&path, &f.run)?;
        if state != State::Pending {
            delivery::claim(&db, &key, 1)?;
        }
        if matches!(
            state,
            State::Delivered | State::Uncertain | State::Acknowledged
        ) {
            delivery::intent(&db, &key, 1)?;
        }
        match state {
            State::Disposed => delivery::stop(&db, &key, 1, delivery::Reason::Cancelled)?,
            State::Uncertain => delivery::stop(&db, &key, 1, delivery::Reason::Uncertain)?,
            State::Delivered => delivery::delivered(&db, &key, 1)?,
            State::Acknowledged => delivery::acknowledge(&db, &key, 1, false)?,
            _ => {}
        }
        evidence(&path, &db, &key, false)?;
        let history = delivery::archive(&db)?.unwrap();
        drop(db);
        write(&path.join("vault/cancel"), b"")?;
        write(&path.join("vault/review-units.py"), b"units")?;
        write(&path.join("vault/review.patch"), b"patch")?;
        write(&path.join("vault/handoff.json"),json!({"permit_ref":key.permit_ref,
            "candidate_ref":key.candidate_ref,"invocation_id":key.invocation,"diff_ref":hash(b"patch")}).to_string().as_bytes())?;
        let mut next = store.book.clone();
        next.isolate("隔离");
        let job = &mut next.jobs.get_mut("J001").unwrap().state;
        job.held = 1;
        job.reservations.insert("intent".into(), 1);
        store.commit("finish", json!({"status":"error"}), next)?;
        tests::close(&dir, store)?;
        let archive = TempDir::new()?;
        let source = archive.path().canonicalize()?;
        let pin = build(
            &dir.path().canonicalize()?,
            &runs,
            "pilot",
            &source,
            None,
            false,
        )?;
        dir.close()?;
        let out = TempDir::new()?;
        let copy = out.path().canonicalize()?;
        let restored = restore(&source, "pilot", pin["sha256"].as_str().unwrap(), &copy)?;
        assert_eq!(restored["receipts"], 0);
        assert_eq!(
            restored["unsettled"][&key.call],
            if state == State::Acknowledged {
                Value::Null
            } else {
                json!(200000)
            }
        );
        assert_eq!(restored["reservations"]["J001"]["held"], 1);
        let ledger = stopped_db(
            &copy
                .join("runs")
                .join(&f.run)
                .join("vault/supervisor.sqlite3"),
        )?;
        assert_eq!(delivery::archive(&ledger)?, Some(history));
        assert_eq!(delivery::snapshot(&ledger)?.unwrap().state, state);
        assert!(!delivery::recover(&ledger, &key, 2).unwrap_or(false));
        assert_eq!(delivery::snapshot(&ledger)?.unwrap().state, state);
    }
    Ok(())
}
