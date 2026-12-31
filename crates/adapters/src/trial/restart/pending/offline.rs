use super::*;

const OWNER_HOLDER: &str = "import fcntl,os,sys,time\n\
fd=os.open(sys.argv[1], os.O_RDONLY)\n\
fcntl.flock(fd, fcntl.LOCK_EX)\n\
open(sys.argv[2], 'x').close()\n\
time.sleep(30)\n";

fn prepared(root: &Path, pending: bool) -> Result<(Value, Lab, i64)> {
    let run = "P0000000001-J001-S1-T1";
    let path = root.join(run);
    let vault = path.join("vault");
    fs::create_dir(&path)?;
    let spec = json!({"run":run,"job":"J001","mode":"B","step":1,"limit":9,"attempt":1,
        "challenge":false,"delay":0,"text":"private"});
    let mut lab = Lab::setup(root.into(), path.clone(), None)?;
    let start = i64::try_from(now())?;
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let script = source.join("tests/pilot/offline_scoped.py");
    ensure!(
        Process::new(PY)
            .arg("-IBS")
            .arg(&script)
            .arg(&path)
            .arg(if pending {
                "pending"
            } else {
                "before-delegate"
            })
            .status()?
            .success()
    );
    for name in [
        B_DISPATCH,
        B_ENQUEUE,
        "extensions/phase3-24c/grant.py",
        "extensions/phase3-24d/verifier.py",
    ] {
        let adapter = root.join(name);
        fs::create_dir_all(adapter.parent().unwrap())?;
        fs::write(
            adapter,
            format!(
                "import runpy\nrunpy.run_path({:?}, run_name='__main__')\n",
                script
            ),
        )?;
        lab.register(name)?;
    }
    fs::create_dir_all(root.join("tests/phase3-24c/project"))?;
    let baseline = "tests/phase3-24c/project/units.py";
    fs::copy(source.join(baseline), root.join(baseline))?;
    let grant = json_file(&vault.join("permit.json"))?;
    let mut contract = json_file(&vault.join("contract.json"))?;
    contract["contract_ref"] = grant["contract_ref"].clone();
    lab.contract = contract.clone();
    lab.observe(json!({"step":{"run":run,"job":"J001","step":1,"mode":"B","attempt":1}}))?;
    let mut submit = Command::new(Kind::Submit);
    submit.request = Some(run.into());
    submit.mode = Some(Mode::B);
    lab.apply(submit, vec![Valid], Effect::Enqueue)?;
    let mut freeze = Command::new(Kind::Freeze);
    freeze.plan = vec![Mode::B];
    freeze.contract = Some(grant["contract_ref"].as_str().unwrap().into());
    freeze.required = serde_json::from_value(contract["required"].clone())?;
    lab.apply(freeze, vec![], Effect::PreserveEvidence)?;
    let mut begin = Command::new(Kind::Start);
    begin.mode = Some(Mode::B);
    lab.apply(
        begin,
        vec![BridgePresent, RoleBindingValid],
        Effect::PrepareAuthor,
    )?;
    let gone_pid = Process::new("/usr/bin/true").process_group(0).spawn()?;
    let pid = gone_pid.id();
    gone_pid.wait_with_output()?;
    for n in 1..=2 {
        let op = format!("{run}-op-{n}");
        let call = format!("{run}-call-{n}");
        lab.db.execute(
            "INSERT INTO calls VALUES(?1,?2,'scope',80000,?3,1,0,?3)",
            params![op, call, start],
        )?;
        lab.observe(
            json!({"operation_id":op,"call_id":call,"action":"scope","exit":0,"actual":1,
            "pgid":pid,"group_closed":true,"result":{"files":["units.py"],"thread":format!("scope-{n}")}}),
        )?;
    }
    lab.calls = 2;
    Ok((spec, lab, start))
}

fn interrupted(root: &Path) -> Result<(Value, Binding)> {
    let (spec, lab, start) = prepared(root, true)?;
    let vault = lab.path.join("vault");
    let grant = json_file(&vault.join("permit.json"))?;
    let run = lab.job.as_str();
    let writer = json_file(&vault.join("written.json"))?;
    let key = Binding {
        run: run.into(),
        project_run: None,
        epoch: 1,
        operation: format!("{run}-op-3"),
        call: format!("{run}-call-3"),
        permit_ref: hash(vault.join("permit.json"))?,
        contract_ref: grant["contract_ref"].as_str().unwrap().into(),
        invocation: "fixture".into(),
        completion_ref: delivery::completion_ref(
            &json_file(&vault.join("handoff.json"))?,
            &writer,
        )?,
        candidate_ref: writer["candidate_ref"].as_str().unwrap().into(),
    };
    lab.db.execute(
        "INSERT INTO calls VALUES(?1,?2,'delegate',200000,?3,NULL,NULL,NULL)",
        params![key.operation, key.call, start],
    )?;
    delivery::setup(&lab.db)?;
    delivery::register(&lab.db, &key)?;
    Ok((spec, key))
}

#[test]
fn pending_recovery_finishes_once_without_a_second_writer() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, key) = interrupted(root)?;
    let (tx, rx) = mpsc::channel();
    let db = Connection::open(root.join(&key.run).join("vault/supervisor.sqlite3"))?;
    delivery::claim(&db, &key, 1)?;
    let trace = activity::Recorder::new(&key.run);
    let result = resume_at(
        Recovery::Running,
        root.into(),
        root,
        spec.clone(),
        tx.clone(),
        Some(trace.clone()),
    )?;
    trace.finish();
    let snapshot = trace
        .snapshot(&key.run, true, false)
        .context("恢复快照无效")?;
    assert_eq!(snapshot.measured(), Some(31));
    assert_eq!(snapshot.delivery.unwrap().review, Some(true));
    assert_eq!(result["status"], "pass");
    assert_eq!(result["tokens"], 31);
    assert_eq!(rx.try_iter().count(), 2);
    assert!(resume_at(Recovery::Running, root.into(), root, spec, tx, None).is_err());
    let record = delivery::inspect(&db)?.unwrap();
    assert_eq!((record.owner, record.snapshot.review), (2, Some(true)));
    for role in ["delegate", "rereview"] {
        assert_eq!(
            db.query_row("SELECT count(*) FROM calls WHERE role=?1", [role], |r| r
                .get::<_, i64>(0))?,
            1
        );
    }
    assert_eq!(
        db.query_row("SELECT count(*) FROM trial_receipt", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    Ok(())
}

#[test]
fn changed_candidate_records_reason_without_reissuing() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, key) = interrupted(root)?;
    let path = root.join(&key.run);
    fs::write(path.join("repo/units.py"), b"drift")?;
    let (tx, _rx) = mpsc::channel();
    assert!(resume_at(Recovery::Running, root.into(), root, spec, tx, None).is_err());
    let db = Connection::open(path.join("vault/supervisor.sqlite3"))?;
    assert!(
        delivery::inspect(&db)?
            .unwrap()
            .rejections
            .contains(&delivery::Rejection::CandidateChanged)
    );
    assert_eq!(
        db.query_row(
            "SELECT sum(reserved) FROM calls WHERE actual IS NULL",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        200000
    );
    assert!(!path.join("vault/rereview-intent.json").exists());
    Ok(())
}

#[test]
fn changed_sender_usage_cannot_settle_a_pending_attempt() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, key) = interrupted(root)?;
    let path = root.join(&key.run).join("vault");
    let file = path.join("handoff.json");
    let mut edited = json_file(&file)?;
    edited["dispatch"]["usage"]["input_tokens"] = json!(12);
    fs::write(file, serde_json::to_vec(&edited)?)?;
    let (tx, _rx) = mpsc::channel();
    assert!(resume_at(Recovery::Running, root.into(), root, spec, tx, None).is_err());
    let db = Connection::open(path.join("supervisor.sqlite3"))?;
    assert_eq!(
        db.query_row(
            "SELECT sum(reserved) FROM calls WHERE actual IS NULL",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        200000
    );
    assert!(!path.join("rereview-intent.json").exists());
    assert!(
        delivery::inspect(&db)?
            .unwrap()
            .rejections
            .contains(&delivery::Rejection::EvidenceChanged)
    );
    Ok(())
}

#[test]
fn interrupted_intent_holds_reservation_without_replaying() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, key) = interrupted(root)?;
    let (tx, _rx) = mpsc::channel();
    let db = Connection::open(root.join(&key.run).join("vault/supervisor.sqlite3"))?;
    delivery::claim(&db, &key, 1)?;
    delivery::intent(&db, &key, 1)?;
    let err = resume_at(Recovery::Running, root.into(), root, spec, tx, None).unwrap_err();
    ensure!(err.to_string().contains("禁止重放"), "{err:#}");
    assert_eq!(
        delivery::inspect(&db)?.unwrap().snapshot.state,
        delivery::State::Uncertain
    );
    assert_eq!(
        db.query_row(
            "SELECT sum(reserved) FROM calls WHERE actual IS NULL",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        200000
    );
    Ok(())
}

#[test]
fn delivered_repair_and_report_reverification_do_not_repeat_the_writer() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, key) = interrupted(root)?;
    let path = root.join(&key.run);
    let (tx, _rx) = mpsc::channel();
    let mut lab = load_lab(
        root.into(),
        path.clone(),
        step::Step::from_value(spec, tx)?,
        true,
    )?;
    let (handoff, writer) = reclaim(&mut lab)?;
    let owner = delivery::inspect(&lab.db)?.unwrap().owner;
    delivery::intent(&lab.db, &key, owner)?;
    delivery::delivered(&lab.db, &key, owner)?;
    let permit = json_file(&path.join("vault/permit.json"))?;
    let candidate = lab.seal(&permit, &writer)?;
    let record = sealed_record(&lab)?;
    let mut answer = review_once(&mut lab, &record, true)?;
    assert!(review_once(&mut lab, &record, true).is_err());
    let repaired = delivery::inspect(&lab.db)?.unwrap();
    assert_eq!(repaired.snapshot.review, None);
    assert_eq!(repaired.rereview_passed, Some(true));
    answer["bridge"] = handoff["bridge"].clone();
    answer["writer"] = writer;
    let mut cmd = Command::new(Kind::Inspect);
    cmd.mode = Some(Mode::B);
    lab.apply(
        cmd,
        delegation::inspect(&answer, &candidate)?,
        Effect::PreserveEvidence,
    )?;
    verified_review(&mut lab, &candidate)?;
    lab.check_report(&path, false)?.context("缺少报告")?;
    let row: String = lab.db.query_row(
        "SELECT data FROM observations ORDER BY rowid DESC LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let report = serde_json::from_str::<Value>(&row)?["result"].clone();
    let pending = path.join("report.pending");
    create(&pending, &report)?;
    let next_generation = lab.state.verification + 1;
    let (decision, result) = verify_pending(lab, &json!(hash(&pending)?))?;
    assert_eq!(decision["state"]["verification"], next_generation);
    assert_eq!(result["tokens"], 31);
    let db = Connection::open(path.join("vault/supervisor.sqlite3"))?;
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM calls WHERE role IN ('delegate','rereview')",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        2
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM proof WHERE verification=?1",
            [i64::try_from(next_generation)?],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM trial_receipt", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    assert_eq!(json_file(&path.join("vault/report.isolated"))?, report);
    assert!(!pending.exists());
    Ok(())
}

fn sealed(root: &Path) -> Result<(Value, Lab, Value)> {
    let (spec, mut lab, _) = prepared(root, false)?;
    let (tx, _rx) = mpsc::channel();
    lab.step = Some(step::Step::from_value(spec.clone(), tx)?);
    let permit = json_file(&lab.path.join("vault/permit.json"))?;
    let result = lab.call("delegate", "delegate", Value::Null)?;
    lab.seal(&permit, &result["writer"])?;
    ensure!(sealed_record(&lab)?.snapshot.state == delivery::State::Delivered);
    Ok((spec, lab, result))
}

#[test]
fn sealed_pilot_records_drift_of_the_sealed_copy_before_repair() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, lab, _) = sealed(root)?;
    let file = lab.path.join("sealed/units.py");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    fs::write(file, b"drift")?;
    let (tx, _rx) = mpsc::channel();
    assert!(
        resume_at(
            Recovery::Reviewing {
                allow_rereview: true
            },
            root.into(),
            root,
            spec,
            tx,
            None
        )
        .is_err()
    );
    let record = delivery::inspect(&lab.db)?.unwrap();
    assert!(
        record
            .rejections
            .contains(&delivery::Rejection::CandidateChanged)
    );
    assert!(record.rereview.is_none());
    Ok(())
}

#[test]
fn sealed_pilot_cannot_replay_an_unapproved_review() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, lab, _) = sealed(root)?;
    let (tx, _rx) = mpsc::channel();
    let err = resume_at(
        Recovery::Reviewing {
            allow_rereview: false,
        },
        root.into(),
        root,
        spec,
        tx,
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("未授权"), "{err:#}");
    assert_eq!(
        lab.db.query_row(
            "SELECT count(*) FROM calls WHERE role='rereview'",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        0
    );
    Ok(())
}

#[test]
fn resume_refuses_a_live_owner_and_reclaims_the_lease_after_crash() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, key) = interrupted(root)?;
    let path = root.join(&key.run);
    let vault = path.join("vault");
    let ready = vault.join("holder-ready");
    let mut holder = Process::new(PY)
        .args(["-IBS", "-c", OWNER_HOLDER])
        .arg(vault.join("owner.lock"))
        .arg(&ready)
        .spawn()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ready.exists() {
        ensure!(std::time::Instant::now() < deadline, "持有进程未就绪");
        std::thread::sleep(Duration::from_millis(20));
    }
    let (tx, _rx) = mpsc::channel();
    let held = resume_at(
        Recovery::Running,
        root.into(),
        root,
        spec.clone(),
        tx.clone(),
        None,
    )
    .unwrap_err();
    ensure!(held.to_string().contains("旧监督器仍在运行"), "{held:#}");
    let db = Connection::open(vault.join("supervisor.sqlite3"))?;
    assert_eq!(
        db.query_row("SELECT count(*), sum(actual IS NULL) FROM calls", [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })?,
        (3, 1)
    );
    holder.kill()?;
    holder.wait()?;
    let lease = File::open(vault.join("owner.lock"))?;
    lease.try_lock().context("崩溃后应释放归属锁")?;
    Ok(())
}

#[test]
fn sealed_pilot_resumes_after_a_passed_rereview_without_paying_again() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, mut lab, _) = sealed(root)?;
    let record = sealed_record(&lab)?;
    let answer = review_once(&mut lab, &record, true)?;
    assert_eq!(answer["accepted"], true);
    let repaired = delivery::inspect(&lab.db)?.unwrap();
    assert_eq!(repaired.snapshot.state, delivery::State::Delivered);
    assert_eq!(repaired.rereview_passed, Some(true));
    drop(lab);
    // A restart without another approval continues from the recorded pass.
    let (tx, rx) = mpsc::channel();
    let result = resume_at(
        Recovery::Reviewing {
            allow_rereview: false,
        },
        root.into(),
        root,
        spec,
        tx,
        None,
    )?;
    assert_eq!(result["status"], "pass");
    assert_eq!(result["tokens"], 41);
    assert_eq!(rx.try_iter().count(), 1);
    let db = Connection::open(
        root.join(&record.binding.run)
            .join("vault/supervisor.sqlite3"),
    )?;
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM calls WHERE role='rereview'",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM trial_receipt", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    Ok(())
}

#[test]
fn sealed_pilot_repairs_only_the_missing_confirmation() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, lab, _) = sealed(root)?;
    let (tx, rx) = mpsc::channel();
    let result = resume_at(
        Recovery::Reviewing {
            allow_rereview: true,
        },
        root.into(),
        root,
        spec,
        tx,
        None,
    )?;
    let record = delivery::inspect(&lab.db)?.unwrap();
    assert_eq!(
        (record.snapshot.review, record.rereview_passed),
        (None, Some(true))
    );
    assert_eq!(result["tokens"], 41);
    assert_eq!(result["status"], "pass");
    assert_eq!(rx.try_iter().count(), 1);
    assert_eq!(
        lab.db.query_row(
            "SELECT count(*) FROM calls WHERE role='delegate'",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    Ok(())
}

#[test]
fn sealed_pilot_reverification_is_bound_to_the_original_observation() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, mut lab, result) = sealed(root)?;
    host::acknowledge_sealed(&lab.db, &lab.path, &result, None)?;
    confirm_review(&mut lab, false)?;
    let path = lab.path.clone();
    lab.check_report(&path, false)?.context("没有原始报告")?;
    let recovery = Recovery::Verifying {
        contract: lab.state.contract.clone().unwrap(),
        candidate: lab.state.candidate.clone().unwrap(),
        generation: lab.state.verification,
    };
    let generation = lab.state.verification;
    // 模拟监督器退出：释放测试夹具持有的归属锁，由恢复的新监督器接管。
    drop(lab);
    let (tx, rx) = mpsc::channel();
    let result = resume_at(recovery, root.into(), root, spec, tx, None)?;
    assert_eq!(result["tokens"], 31);
    assert_eq!(result["status"], "pass");
    assert_eq!(rx.recv()?["generation"], generation + 1);
    let db = Connection::open(path.join("vault/supervisor.sqlite3"))?;
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM calls WHERE role='rereview'",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        0
    );
    assert!(path.join("vault/report.isolated").is_file());
    assert_eq!(
        db.query_row("SELECT count(*) FROM trial_receipt", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    Ok(())
}
