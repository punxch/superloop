use super::*;

fn interrupted(root: &Path) -> Result<(Value, Binding)> {
    let run = "R1-J001-S1-T1";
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
            .arg("pending")
            .status()?
            .success()
    );
    for name in [
        B_DISPATCH,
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
    let writer = json_file(&vault.join("written.json"))?;
    let contract = json_file(&vault.join("contract.json"))?;
    let key = Binding {
        run: run.into(),
        project_run: None,
        epoch: 1,
        operation: format!("{run}-op-3"),
        call: format!("{run}-call-3"),
        permit_ref: hash(vault.join("permit.json"))?,
        contract_ref: grant["contract_ref"].as_str().unwrap().into(),
        invocation: "fixture".into(),
        candidate_ref: writer["candidate_ref"].as_str().unwrap().into(),
    };
    lab.observe(json!({"step":{"run":run,"job":"J001","step":1,"mode":"B","attempt":1}}))?;
    let mut submit = Command::new(Kind::Submit);
    submit.request = Some(run.into());
    submit.mode = Some(Mode::B);
    lab.apply(submit, vec![Valid], Effect::Enqueue)?;
    let mut freeze = Command::new(Kind::Freeze);
    freeze.plan = vec![Mode::B];
    freeze.contract = Some(key.contract_ref.clone());
    freeze.required = serde_json::from_value(contract["required"].clone())?;
    lab.apply(freeze, vec![], Effect::PreserveEvidence)?;
    let mut begin = Command::new(Kind::Start);
    begin.mode = Some(Mode::B);
    lab.apply(
        begin,
        vec![BridgePresent, RoleBindingValid],
        Effect::PrepareAuthor,
    )?;
    for n in 1..=2 {
        let op = format!("{run}-op-{n}");
        let call = format!("{run}-call-{n}");
        lab.db.execute(
            "INSERT INTO calls VALUES(?1,?2,'scope',80000,?3,1,0,?3)",
            params![op, call, start],
        )?;
        lab.observe(
            json!({"operation_id":op,"call_id":call,"action":"scope","exit":0,"actual":1,
            "pgid":writer["pgid"],"group_closed":true,"result":{"files":["units.py"],"thread":format!("scope-{n}")}}),
        )?;
    }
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
    assert!(resume_at(root.into(), root, spec, tx, None).is_err());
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
fn interrupted_intent_holds_reservation_without_replaying() -> Result<()> {
    let dir = host::offline::workspace()?;
    let root = dir.path();
    let (spec, key) = interrupted(root)?;
    let (tx, _rx) = mpsc::channel();
    let db = Connection::open(root.join(&key.run).join("vault/supervisor.sqlite3"))?;
    delivery::claim(&db, &key, 1)?;
    delivery::intent(&db, &key, 1)?;
    let err = resume_at(root.into(), root, spec, tx, None).unwrap_err();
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
