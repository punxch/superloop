use super::*;
use delivery::{Binding, Rejection};

pub(crate) struct Controller<'a> {
    db: &'a Connection,
    path: &'a Path,
    key: Binding,
    _lease: File,
    decided: bool,
    denial: Option<Rejection>,
    approval: Option<Value>,
    activity: Option<&'a activity::Recorder>,
}

fn field(row: &Value, key: &str) -> Result<String> {
    Ok(row[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .context("委派身份不完整")?
        .into())
}

pub(in crate::trial) struct WriterHandoff {
    pub request: Value,
    pub writer: Value,
    bytes: Vec<u8>,
    pub usage: u64,
}

pub(in crate::trial) enum GrantStatus {
    Used,
    Sealed,
}

// Live admission and crash recovery must use the same writer and meter evidence.
pub(in crate::trial) fn writer_handoff(
    path: &Path,
    key: &Binding,
    status: GrantStatus,
) -> Result<WriterHandoff> {
    use Rejection::*;
    let vault = path.join("vault");
    failure::delegation_closed(path).context(MissingExit)?;
    for role in ["sender", "editor", "worker"] {
        ensure!(
            vault.join(format!("{role}-closed.json")).is_file(),
            MissingExit
        );
    }
    let request = failure::record(&vault.join("handoff.json"))?;
    let writer = failure::record(&vault.join("written.json"))?;
    let permit = failure::record(&vault.join("permit.json"))?;
    ensure!(
        permit["job_id"] == key.run && writer["job_id"] == key.run,
        WrongRun
    );
    ensure!(
        permit["project"]["run"].as_str() == key.project_run.as_deref(),
        WrongProject
    );
    ensure!(
        permit["epoch"] == key.epoch && writer["epoch"] == key.epoch,
        StaleEpoch
    );
    ensure!(
        permit["operation_id"] == key.operation
            && permit["call_id"] == key.call
            && ["step_id", "attempt_id", "operation_id", "call_id"]
                .iter()
                .all(|k| writer[k] == permit[k]),
        WrongCall
    );
    ensure!(
        digest(&failure::bytes(&vault.join("permit.json"))?) == key.permit_ref
            && writer["permit_ref"] == key.permit_ref
            && request["permit_ref"] == key.permit_ref
            && failure::bytes(&vault.join("used"))? == key.permit_ref.as_bytes()
            && match status {
                GrantStatus::Used => !vault.join("revoked").try_exists()?,
                GrantStatus::Sealed =>
                    failure::bytes(&vault.join("revoked")).context(WrongPermit)?
                        == key.permit_ref.as_bytes(),
            },
        WrongPermit
    );
    review_seconds(path).context(Expired)?;
    ensure!(
        digest(&failure::bytes(&vault.join("contract.json"))?) == key.contract_ref
            && digest(&failure::bytes(&path.join("repo/check.py"))?) == permit["public_ref"]
            && ["contract_ref", "baseline_ref", "public_ref"]
                .iter()
                .all(|k| writer[k] == permit[k]),
        WrongContract
    );
    let pgid = writer["pgid"]
        .as_i64()
        .and_then(|v| i32::try_from(v).ok())
        .filter(|v| *v > 1)
        .and_then(Pid::from_raw)
        .context(MissingExit)?;
    ensure!(
        test_kill_process_group(pgid) == Err(rustix::io::Errno::SRCH)
            && writer["writer_closed"] == true
            && writer["writer_verified"] == true
            && writer["exit"] == 0
            && failure::record(&vault.join("worker-closed.json"))?["pgid"] == writer["pgid"],
        MissingExit
    );
    let source = path.join("repo/units.py");
    let lock = File::open(&source)?;
    lock.try_lock().context(MissingExit)?;
    let bytes = failure::bytes(&source)?;
    let candidate = digest(&bytes);
    let diff = failure::bytes(&vault.join("review.patch"))?;
    ensure!(
        writer["candidate_ref"] == candidate
            && request["candidate_ref"] == candidate
            && (key.candidate_ref.is_empty() || key.candidate_ref == candidate)
            && permit["baseline_ref"] != candidate
            && bytes.len() <= 8192
            && request["diff_ref"] == digest(&diff)
            && !diff.is_empty(),
        CandidateChanged
    );
    ensure!(
        request["invocation_id"] == request["bridge"]["invocation_id"]
            && (key.invocation.is_empty() || request["invocation_id"] == key.invocation),
        WrongInvocation
    );
    let usage = delegation::handoff_usage(&key.run, &request, &writer).context(EvidenceChanged)?;
    ensure!(
        key.completion_ref.is_empty()
            || key.completion_ref == delivery::completion_ref(&request, &writer)?,
        EvidenceChanged
    );
    Ok(WriterHandoff {
        request,
        writer,
        bytes,
        usage,
    })
}

impl<'a> Controller<'a> {
    pub(super) fn new(
        db: &'a Connection,
        path: &'a Path,
        permit_ref: String,
        activity: Option<&'a activity::Recorder>,
    ) -> Result<Self> {
        let vault = path.join("vault");
        let bytes = failure::bytes(&vault.join("permit.json"))?;
        ensure!(digest(&bytes) == permit_ref);
        let permit: Value = serde_json::from_slice(&bytes)?;
        ensure!(
            permit["mode"] == "B"
                && permit["supervisor"] == std::process::id()
                && permit["job_id"].as_str() == path.file_name().and_then(|s| s.to_str())
        );
        let key = Binding {
            run: field(&permit, "job_id")?,
            project_run: permit.get("project").map(|p| field(p, "run")).transpose()?,
            epoch: permit["epoch"].as_u64().context("委派缺少代次")?,
            operation: field(&permit, "operation_id")?,
            call: field(&permit, "call_id")?,
            permit_ref,
            contract_ref: field(&permit, "contract_ref")?,
            invocation: String::new(),
            completion_ref: String::new(),
            candidate_ref: String::new(),
        };
        // The exclusive descriptor dies with the supervisor even on SIGKILL.
        let mut lease = File::create_new(vault.join("owner.lock"))?;
        lease.try_lock()?;
        lease.write_all(key.permit_ref.as_bytes())?;
        lease.sync_all()?;
        delivery::setup(db)?;
        Ok(Self {
            db,
            path,
            key,
            _lease: lease,
            decided: false,
            denial: None,
            approval: None,
            activity,
        })
    }

    pub(super) fn started(&mut self, pgid: u32) {
        let vault = self.path.join("vault");
        if create(
            &vault.join("delegate-started.json"),
            &json!({
                "pgid":pgid, "permit_ref":self.key.permit_ref,
            }),
        )
        .is_err()
        {
            self.decided = true;
            let _ = File::create_new(vault.join("handoff-denied"));
        }
    }

    fn cancelled(&self) -> Result<bool> {
        cancelled_at(self.path, self.key.project_run.as_deref())
    }

    fn authorize(&mut self) -> Result<()> {
        let vault = self.path.join("vault");
        let handoff = writer_handoff(self.path, &self.key, GrantStatus::Used)?;
        let key = &mut self.key;
        let request = handoff.request;
        let bytes = handoff.bytes;
        key.invocation = field(&request, "invocation_id")?;
        key.candidate_ref = digest(&bytes);
        key.completion_ref = delivery::completion_ref(&request, &handoff.writer)?;
        let mut copy = File::create_new(vault.join("review-units.py"))?;
        copy.write_all(&bytes)?;
        copy.sync_all()?;
        readonly(&vault.join("review-units.py"))?;
        delivery::register(self.db, key)?;
        self.publish()?;
        let gate = File::open(self.path.parent().context("运行区")?)?;
        gate.lock()?;
        ensure!(!self.cancelled()?, "投递已撤销");
        let key = &self.key;
        delivery::claim(self.db, key, key.epoch)?;
        self.publish()?;
        delivery::intent(self.db, key, key.epoch)?;
        let approval = json!({"candidate_ref":key.candidate_ref,"permit_ref":key.permit_ref,
                              "invocation_id":key.invocation,"diff_ref":request["diff_ref"]});
        let mut file = tempfile::NamedTempFile::new_in(&vault)?;
        serde_json::to_writer(file.as_file_mut(), &approval)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(vault.join("review-allow.json"))?;
        self.approval = Some(approval);
        Ok(())
    }

    fn publish(&self) -> Result<()> {
        if let Some(activity) = self.activity {
            activity.delivery(delivery::snapshot(self.db)?.context("缺少投递记录")?);
        }
        Ok(())
    }

    pub(super) fn check_reply(&self, body: &Value) -> Result<()> {
        let approved = self.approval.as_ref().context("未获复核许可")?;
        let vault = self.path.join("vault");
        let material = &body["review"]["material"];
        for field in ["invocation_id", "permit_ref", "candidate_ref", "diff_ref"] {
            ensure!(material[field] == approved[field], "复核材料归属不符");
        }
        let request = failure::record(&vault.join("handoff.json"))?;
        ensure!(
            request["dispatch"] == body["dispatch"]
                && delivery::completion_ref(&request, &body["writer"])? == self.key.completion_ref
                && request["claimed_ns"] == body["claimed_ns"]
                && request["bridge"] == body["bridge"]
                && body["bridge"]["invocation_id"] == self.key.invocation
                && body["writer"] == failure::record(&vault.join("written.json"))?
                && body["writer"]["candidate_ref"] == self.key.candidate_ref
                && digest(&failure::bytes(&vault.join("review-units.py"))?)
                    == self.key.candidate_ref
                && digest(&failure::bytes(&vault.join("review.patch"))?) == approved["diff_ref"]
                && digest(&failure::bytes(&self.path.join("repo/units.py"))?)
                    == self.key.candidate_ref,
            "候选或复核材料变化"
        );
        let passed = body["review"]["accepted"]
            .as_bool()
            .context("缺少复核结论")?;
        ensure!(body["ack"] == passed);
        Ok(())
    }

    pub(super) fn receive(&mut self, body: &Value) -> Result<()> {
        self.check_reply(body)?;
        let passed = body["ack"] == true;
        let gate = File::open(self.path.parent().context("缺少运行目录")?)?;
        gate.lock()?;
        ensure!(!self.cancelled()?, "取消后复核不得推进");
        // Rejection is final. A positive response becomes authoritative only
        // once the supervisor independently seals that exact candidate.
        delivery::delivered(self.db, &self.key, self.key.epoch)?;
        if !passed {
            delivery::acknowledge(self.db, &self.key, self.key.epoch, false)?;
        }
        self.publish()?;
        ensure!(passed, "复核未通过");
        Ok(())
    }

    pub(super) fn failed(&self, failure: Option<&failure::Failure>) -> Result<()> {
        use delivery::Reason;
        let reason = if self.cancelled()? && failure.is_some() {
            Reason::Cancelled
        } else if self.denial.is_some_and(|r| r != Rejection::MissingExit) {
            Reason::Invalidated
        } else {
            failure.map_or(Reason::Uncertain, failure::Failure::reason)
        };
        if let Some(record) = delivery::inspect(self.db)? {
            delivery::stop(self.db, &record.binding, record.owner, reason)?;
        } else {
            delivery::failed(self.db, &self.key, reason)?;
        }
        if let Some(reason) = self.denial {
            delivery::note_rejection(self.db, reason)?;
        }
        self.publish()
    }

    // Never abandon a live process on an invalid handoff. Denial unblocks
    // the waiting controller, and the normal host path reaps the group.
    pub(super) fn poll(&mut self) {
        let vault = self.path.join("vault");
        if !self.decided && vault.join("handoff-ready").exists() {
            self.decided = true;
            if let Err(error) = self.authorize() {
                self.denial = Some(
                    error
                        .downcast_ref::<Rejection>()
                        .copied()
                        .unwrap_or(Rejection::EvidenceChanged),
                );
                let _ = File::create_new(vault.join("handoff-denied"));
            }
        }
    }
}

pub(in crate::trial) fn acknowledge_sealed(
    db: &Connection,
    path: &Path,
    leader: &Value,
    activity: Option<&activity::Recorder>,
) -> Result<()> {
    let record = delivery::inspect(db)?.context("缺少委派结果")?;
    let key = &record.binding;
    let guard = File::open(path.parent().context("运行目录")?)?;
    guard.lock()?;
    ensure!(
        !cancelled_at(path, key.project_run.as_deref())?
            && record.owner == key.epoch
            && record.snapshot.state == delivery::State::Delivered
            && leader["ack"] == true
            && leader["review"]["accepted"] == true
            && leader["review"]["material"]["candidate_ref"] == key.candidate_ref
            && leader["review"]["material"]["invocation_id"] == key.invocation
            && hash(path.join("sealed/units.py"))? == key.candidate_ref
            && hash(path.join("diff.patch"))? == leader["review"]["material"]["diff_ref"]
            && hash(path.join("vault/contract.json"))? == key.contract_ref
            && fs::read_to_string(path.join("vault/revoked"))? == key.permit_ref,
        "确认时委派已失效"
    );
    delivery::acknowledge(db, key, record.owner, true)?;
    if let Some(a) = activity {
        a.delivery(delivery::snapshot(db)?.context("丢失复核结果")?);
        a.begin("seal");
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) mod offline {
    use super::*;

    fn root() -> Result<PathBuf> {
        Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()?)
    }

    pub(crate) fn workspace() -> Result<tempfile::TempDir> {
        Ok(tempfile::Builder::new()
            .prefix("offline-scoped-")
            .tempdir_in(root()?.join("target"))?)
    }

    fn fixture(path: &Path, action: &str, request: &Value) -> Result<Value> {
        let script = root()?.join("tests/pilot/offline_scoped.py");
        let (_, exit, out, err) = run(path, &script, action, request, 30, None, None, None)?;
        ensure!(
            exit == 0,
            "offline {action} failed: {}",
            String::from_utf8_lossy(&err)
        );
        Ok(serde_json::from_slice(&out)?)
    }

    pub(crate) fn transport(path: &Path, trace: &activity::Recorder) -> Result<Value> {
        let script = root()?.join("tests/pilot/offline_scoped.py");
        trace.begin("scope");
        ensure!(
            Process::new(PY)
                .arg("-IBS")
                .arg(&script)
                .arg(path)
                .arg("prepare")
                .status()?
                .success()
        );
        let db = Connection::open(path.join("vault/offline.sqlite3"))?;
        let mut controller = Controller::new(
            &db,
            path,
            hash(path.join("vault/permit.json"))?,
            Some(trace),
        )?;
        trace.begin("delegate");
        let started = now();
        let (_, exit, out, err) = run(
            path,
            &script,
            "delegate",
            &Value::Null,
            30,
            Some(trace),
            None,
            Some(&mut controller),
        )?;
        if exit != 0 {
            controller.failed(None)?;
        }
        ensure!(
            exit == 0,
            "offline Rack failed: {} {:?}",
            String::from_utf8_lossy(&err),
            fs::read_to_string(path.join("error.log"))
        );
        let mut body: Value = serde_json::from_slice(&out)?;
        if let Err(error) = review_thread(&body) {
            controller.failed(None)?;
            return Err(error);
        }
        let tokens = [&body["usage"], &body["writer"]["usage"]]
            .into_iter()
            .map(|usage| {
                usage["input_tokens"].as_u64().unwrap() + usage["output_tokens"].as_u64().unwrap()
            })
            .sum::<u64>();
        ensure!(tokens == 29);
        trace.settled("delegate", &body, tokens, started, now());
        let confirmed = controller.receive(&body);
        if confirmed.is_ok() {
            ensure!(delivery::snapshot(&db)?.unwrap().state == delivery::State::Delivered);
            body["seal"] = fixture(path, "seal", &Value::Null)?;
            acknowledge_sealed(&db, path, &body, Some(trace))?;
        }
        let record = delivery::inspect(&db)?.context("missing delivery")?;
        ensure!(body["bridge"]["invocation_id"] == record.binding.invocation);
        ensure!(body["writer"]["candidate_ref"] == record.binding.candidate_ref);
        ensure!(record.intent);
        ensure!(
            record.snapshot.state == delivery::State::Acknowledged
                && record.snapshot.review == Some(confirmed.is_ok())
        );
        confirmed?;
        Ok(body)
    }

    pub(crate) fn acceptance(
        path: &Path,
        trace: &activity::Recorder,
        body: &Value,
    ) -> Result<Value> {
        let seal = body["seal"].clone();
        ensure!(
            seal["candidate_ref"] == body["review"]["material"]["candidate_ref"]
                && seal["diff_ref"] == body["review"]["material"]["diff_ref"]
                && seal["revoked"] == true
                && seal["lock_released"] == true
        );
        let job = field(&seal, "job_id")?;
        let binding = BindingForCheck {
            job_id: job.clone(),
            step_id: field(&seal, "step_id")?,
            attempt_id: field(&seal, "attempt_id")?,
            epoch: seal["epoch"].as_u64().unwrap(),
            operation_id: format!("{job}-op-2"),
            call_id: format!("{job}-call-2"),
            candidate_ref: field(&seal, "candidate_ref")?,
            contract_ref: field(&seal, "contract_ref")?,
        };
        trace.begin("verify");
        let contract = json_file(&path.join("vault/contract.json"))?;
        let result = fixture(path, "verify", &json!(binding))?;
        let report: Report = serde_json::from_value(result.clone())?;
        ensure!(
            report
                .facts(&binding, &field(&contract, "environment_ref")?, 1)?
                .len()
                == 4
        );
        create(
            &path.join("evidence.json"),
            &json!({"review":body,"report":result}),
        )?;
        Ok(
            json!({"run":job,"contract":binding.contract_ref,"candidate":binding.candidate_ref,
                  "diff":seal["diff_ref"],"checks":result["checks"],"tokens":trace.snapshot(&binding.job_id, true, true)
                  .context("invalid activity")?.measured(),"status":"pass"}),
        )
    }

    use superloop_contracts::trial::Binding as BindingForCheck;

    #[test]
    fn scoped_transport_only_reviews_a_supervisor_claimed_candidate() -> Result<()> {
        let dir = workspace()?;
        let trace = activity::Recorder::new(dir.path().file_name().unwrap().to_str().unwrap());
        let body = transport(dir.path(), &trace)?;
        for (path, forged) in [
            ("/review/material/candidate_ref", json!(digest(b"other"))),
            ("/review/material/diff_ref", json!(digest(b"old patch"))),
            ("/review/material/thread", json!("other")),
            ("/review/started_ns", body["wake_ns"].clone()),
            ("/evidence/0/owner", json!("review")),
            ("/evidence/1/output_sha256", json!(digest(b"forged"))),
            ("/leader_stages/1/stage", json!("diff+public+final")),
            ("/leader_stages/0/output_tokens", json!(99)),
        ] {
            let mut copy = body.clone();
            *copy.pointer_mut(path).unwrap() = forged;
            assert!(review_thread(&copy).is_err(), "{path}");
        }
        Ok(())
    }
}
