use super::*;
use crate::projects::{
    REGISTRY,
    pilot::{BUDDY_FILES, PROJECT_FILES, RUN_FILES, spec},
};
use serde::Deserialize;
use superloop_app::desk::Job;
use superloop_core::Mode;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    schema: u8,
    job: String,
    project: String,
    work: String,
    report: Value,
    components: Value,
    files: BTreeMap<String, String>,
}

pub(super) fn id(value: &str, prefix: char) -> bool {
    value.len() == 11
        && value.starts_with(prefix)
        && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn journal(db: &Connection, sql: &str, expected: &Value) -> Result<()> {
    let mut stmt = db.prepare(sql)?;
    let mut rows = stmt.query([])?;
    for item in expected.as_array().context("缺少记录")? {
        let text: String = rows.next()?.context("缺少数据库记录")?.get(0)?;
        ensure!(
            serde_json::from_str::<Value>(&text)? == *item,
            "数据库与证据不符"
        );
    }
    ensure!(rows.next()?.is_none(), "多余的数据库记录");
    Ok(())
}

pub(super) fn verify_journal(db: &Connection, evidence: &Value) -> Result<()> {
    deliveries::compare(db, evidence)?;
    let records = observed_calls(evidence)?;
    journal(
        db,
        "SELECT data FROM events ORDER BY rowid",
        &evidence["events"],
    )?;
    journal(
        db,
        "SELECT data FROM observations ORDER BY rowid",
        &evidence["observations"],
    )?;
    journal(
        db,
        "SELECT json_object('candidate',candidate,'contract',contract,'verification',verification) FROM proof WHERE slot=1",
        &evidence["proofs"],
    )?;
    journal(
        db,
        "SELECT json_quote(job) FROM trial_receipt WHERE slot=1",
        &evidence["trial_receipts"],
    )?;
    ensure!(calls(db)? == json!(records), "组件调用账与证据不符");
    Ok(())
}

pub(super) fn component_calls(
    live: Option<&Path>,
    run: &str,
    evidence: &Value,
    mode: Mode,
    ids: &mut Vec<String>,
) -> Result<u64> {
    let records = observed_calls(evidence)?;
    if let Some(root) = live {
        let db = stopped_db(&root.join(run).join("vault/supervisor.sqlite3"))?;
        verify_journal(&db, evidence)?;
    }
    let writer = if mode == Mode::A {
        "author"
    } else {
        "delegate"
    };
    let count = |role: &str| records.iter().filter(|r| r["role"] == role).count();
    ensure!(count(writer) == 1 && count("verify") == 2);
    let mut tokens = 0u64;
    for (i, row) in records.iter().enumerate() {
        let call = format!("{run}-call-{}", i + 1);
        let actual = row["actual"].as_u64().context("组件调用未结算")?;
        ensure!(
            row["call"] == call
                && row["operation"] == format!("{run}-op-{}", i + 1)
                && row["exit"] == 0
                && actual <= row["reserved"].as_u64().context("缺少预留量")?
        );
        tokens = tokens.checked_add(actual).context("计量溢出")?;
        ids.push(call);
    }
    Ok(tokens)
}

impl Evidence {
    fn file(&self, key: &str) -> Result<&[u8]> {
        self.files
            .get(key)
            .map(String::as_bytes)
            .with_context(|| format!("缺少工程材料 {key}"))
    }

    fn delivery(
        &self,
        project: Option<&Path>,
        result: &Value,
        checks: &[String],
        before: &Value,
        after: &Value,
    ) -> Result<()> {
        let report = &self.report;
        let batch = &result["batch"];
        ensure!(
            result["project_receipt"]
                == format!("P325-{}", batch.as_str().context("缺少工程批号")?)
                && report["receipt"] == result["project_receipt"]
                && report["project"] == self.project
                && report["batch"] == *batch
                && report["mode"] == self.components["mode"]
                && self.parse("project/report.json")? == *report,
            "工程回执不符"
        );
        if let Some(root) = project {
            let db = stopped_db(&root.join(&self.work).join("project.sqlite3"))?;
            journal(
                &db,
                "SELECT record FROM events ORDER BY seq",
                &report["events"],
            )?;
            journal(
                &db,
                "SELECT json_array(id,contract,candidate,patch,code,seq) FROM proof JOIN receipt USING(id,seq)",
                &json!([[
                    batch,
                    result["contract"],
                    result["candidate"],
                    result["diff"],
                    report["receipt"],
                    report["events"].as_array().context("缺少工程事件")?.len()
                ]]),
            )?;
        }
        let events = report["events"].as_array().context("缺少工程事件")?;
        let [frozen, verified, .., applied, reversed] = events.as_slice() else {
            anyhow::bail!("工程事件不完整")
        };
        let assessment = &verified["assessment"];
        let proof = &assessment["proof"];
        ensure!(
            proof["before"] == *before && proof["after"] == *after,
            "工程与组件摘要不符"
        );
        let baseline = hash(&serde_json::to_vec(&proof["before"])?);
        ensure!(
            frozen["prepared"]["contract"] == result["contract"]
                && frozen["prepared"]["baseline"] == baseline
                && assessment["contract"] == result["contract"]
                && assessment["candidate"] == result["candidate"]
                && assessment["patch"] == result["diff"]
                && assessment["report"]["passed"] == true
                && assessment["checks"] == json!(checks)
                && checks.iter().all(|k| assessment["verdicts"][k] == "Pass")
                && self.parse("project/permit/sealed.json")? == *proof
                && proof["sealed"] == true
                && proof["job"] == self.work
                && proof["permit_ref"] == hash(self.file("project/permit/permit.json")?)
                && proof["writer_closed"] == true
                && proof["lock_released"] == true,
            "工程验收不符"
        );
        ensure!(
            applied["stage"] == "applied"
                && applied["branch"] == "complete"
                && applied["details"]["before"] == baseline
                && applied["details"]["after"] == result["candidate"]
                && applied["details"]["patch"] == result["diff"]
                && applied["details"]["report"]["passed"] == true
                && reversed["stage"] == "reversed"
                && reversed["branch"] == "complete"
                && reversed["details"]["original"] == baseline
                && reversed["details"]["restored"] == baseline
                && reversed["decision"]["state"]["success"] == true,
            "工程交付不符"
        );

        Ok(())
    }

    fn parse(&self, key: &str) -> Result<Value> {
        Ok(serde_json::from_slice(self.file(key)?)?)
    }

    fn verify(
        &self,
        live: Option<&Path>,
        f: &Flight,
        result: &Value,
        checks: &[String],
        index: &mut Value,
    ) -> Result<Vec<String>> {
        let alias = &self.project;
        let batch = self.components["batch"].as_str().context("缺少工程批号")?;
        ensure!(
            id(batch, 'C')
                && id(&self.work, 'P')
                && result["batch"] == batch
                && result["work"] == self.work
                && result["project"] == *alias
                && self.components["project"] == *alias
                && self.components["mode"] == json!(f.mode)
        );
        let project = live.and_then(Path::parent).map(|p| p.join("phase3-25"));
        if let Some(root) = &project {
            let manifest = read(&root.join(batch).join("components.json"))?;
            ensure!(serde_json::from_slice::<Value>(&manifest)? == self.components);
        }
        let cancelled = result["status"] == "cancelled";
        let names: &[&str] = if cancelled {
            ensure!(self.report.is_null() && result.get("project_receipt").is_none());
            &["contract.json", "negative.json"]
        } else {
            &PROJECT_FILES
        };
        for name in names {
            let bytes = self.file(&format!("project/{name}"))?;
            if let Some(root) = &project {
                ensure!(
                    read(&root.join(&self.work).join(name))? == bytes,
                    "工程材料不符 {name}"
                );
            }
        }
        let contract = self.parse("project/contract.json")?;
        let registry: Value = serde_json::from_str(REGISTRY)?;
        ensure!(
            contract["alias"] == *alias
                && contract["profile"] == registry[alias]
                && self.parse("project/negative.json")?["passed"] == false
        );
        let limits = contract["profile"]["limits"]
            .as_object()
            .context("缺少组件登记")?;
        let entries = self.components["components"]
            .as_object()
            .context("缺少组件")?;
        let buddy = if f.mode == Mode::B {
            &BUDDY_FILES[..]
        } else {
            &[]
        };
        ensure!(
            !entries.is_empty()
                && entries.len() <= limits.len()
                && (cancelled || entries.len() == limits.len())
                && self.files.len()
                    == names.len() + entries.len() * (RUN_FILES.len() + buddy.len())
        );
        let sources: Value = serde_json::from_str(include_str!(
            "../../../../extensions/phase3-25/sources.json"
        ))?;
        let before = &sources[alias];
        ensure!(
            before
                .as_object()
                .context("缺少工程基线")?
                .iter()
                .all(|(name, sha)| contract["original"][name]["sha256"] == *sha)
        );
        let mut after = before.clone();
        let mut total = 0u64;
        let mut ids = Vec::new();
        for (i, (name, limit)) in limits.iter().take(entries.len()).enumerate() {
            let entry = entries.get(name).context("缺少登记的组件")?;
            let run = format!("{batch}-{alias}-S{}-T1", i + 1);
            let file = |path: &str| self.file(&format!("runs/{run}/{path}"));
            for path in RUN_FILES.iter().chain(buddy) {
                let bytes = file(path)?;
                if let Some(root) = live {
                    ensure!(
                        read(&root.join(&run).join(path))? == bytes,
                        "组件材料不符 {run}/{path}"
                    );
                }
            }
            let step: Value = serde_json::from_slice(file("vault/step.json")?)?;
            let evidence: Value = serde_json::from_slice(file("evidence.json")?)?;
            ensure!(
                step == json!({"attempt":1,"challenge":false,"delay":0,"limit":limit,"text":format!("{alias}/{name}")})
                    && entry["run"] == run
                    && entry["status"] == "pass"
                    && entry["contract"] == hash(file("vault/contract.json")?)
                    && entry["candidate"] == hash(file("sealed/units.py")?)
                    && entry["diff"] == hash(file("diff.patch")?)
                    && evidence["job"] == run
                    && evidence["schema"] == 1
                    && evidence["unsettled"] == json!([])
                    && evidence["state"]["mode"] == json!(f.mode)
                    && evidence["state"]["success"] == true
                    && evidence["contract"]["contract_ref"] == entry["contract"]
                    && evidence["contract"]["public_ref"] == hash(file("sealed/check.py")?)
                    && evidence["contract"]["baseline_ref"] == before[name]
                    && evidence["trial_receipts"] == json!([run])
                    && evidence["proofs"]
                        == json!([{"candidate":entry["candidate"],"contract":entry["contract"],"verification":2}]),
                "组件凭证冲突 {run}"
            );
            let tokens = component_calls(live, &run, &evidence, f.mode, &mut ids)?;
            deliveries::record(
                index,
                &run,
                Some(&f.run),
                &evidence,
                file("vault/permit.json")?,
            )?;
            ensure!(entry["tokens"] == tokens);
            total = total.checked_add(tokens).context("计量溢出")?;
            after[name] = entry["candidate"].clone();
        }
        ensure!(result["tokens"] == total, "工程计量不符");
        if !cancelled {
            self.delivery(project.as_deref(), result, checks, before, &after)?;
        }
        Ok(ids)
    }
}

pub(super) fn export(
    root: &Path,
    dest: &Path,
    offline: bool,
    f: &Flight,
    result: &Value,
    job: &Job,
    index: &mut Value,
) -> Result<()> {
    let alias = job
        .order
        .text
        .strip_prefix("project/")
        .context("缺少工程名")?;
    let (limit, checks) = spec(alias, f.mode)?;
    let run = &f.run;
    let src = root.join(run);
    let proof = job.proofs.iter().find(|p| p.run == *run);
    ensure!(
        result["run"] == *run
            && f.spec.limit == limit
            && !f.spec.challenge
            && f.spec.delay == 0
            && f.step == 1
            && f.attempt == 1
    );
    let mut copy = |name: &str| -> Result<Vec<u8>> {
        let bytes = read(&src.join(name))?;
        write(&dest.join(name), &bytes)?;
        index["files"][format!("runs/{run}/{name}")] = json!(hash(&bytes));
        Ok(bytes)
    };
    let cancelled = result["status"] == "cancelled";
    if cancelled {
        ensure!(job.state.cancelled && proof.is_none() && copy("vault/cancel")?.is_empty());
        if result.get("batch").is_none() {
            ensure!(result["tokens"] == 0);
            index["operations"][run] = json!([]);
            return Ok(());
        }
    }
    let bytes = copy("evidence.json")?;
    let evidence: Evidence = serde_json::from_slice(&bytes)?;
    ensure!(evidence.schema == 1 && evidence.job == *run && evidence.project == alias);
    if cancelled {
        let ids = evidence.verify((!offline).then_some(root), f, result, &checks, index)?;
        index["operations"][run] = json!(ids);
        return Ok(());
    }
    let passed = checks
        .iter()
        .map(|id| json!({"id":id,"status":"PASS"}))
        .collect::<Vec<_>>();
    ensure!(result["status"] == "pass" && result["checks"] == json!(passed));
    let contract = copy("vault/contract.json")?;
    let patch = copy("diff.patch")?;
    let tree = copy("sealed/tree.json")?;
    ensure!(
        contract == evidence.file("project/contract.json")?
            && patch == evidence.file("project/delivery.patch")?
            && tree
                == serde_json::to_vec(
                    &evidence.report["events"][1]["assessment"]["proof"]["after"]
                )?
            && result["contract"] == hash(&contract)
            && result["diff"] == hash(&patch)
            && result["candidate"] == hash(&tree),
        "工程交付材料不一致"
    );
    if let Some(p) = proof {
        ensure!(
            result["contract"] == p.contract
                && result["candidate"] == p.candidate
                && result["diff"] == p.diff
                && hash(&bytes) == p.evidence,
            "工程验收凭证冲突"
        );
        index["proofs"][run] = json!(p);
    } else {
        ensure!(job.state.cancelled, "工程缺少验收凭证");
    }
    let ids = evidence.verify((!offline).then_some(root), f, result, &checks, index)?;
    index["operations"][run] = json!(ids);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projects::pilot::archive_fixture;
    use superloop_app::desk::Ready;
    use superloop_core::Phase;
    use tempfile::TempDir;

    fn rebuild_databases_from_archive(
        work: &Path,
        runs: &Path,
        report: &Value,
        components: &Value,
    ) -> Result<()> {
        let db = Connection::open(work.join("project.sqlite3"))?;
        db.execute("CREATE TABLE events AS SELECT key+1 AS seq,value AS record FROM json_each(?1,'$.events')",[report.to_string()])?;
        db.execute(
            "CREATE TABLE proof AS SELECT json_extract(?1,'$.batch') id,
           json_extract(?1,'$.events[1].assessment.contract') contract,
           json_extract(?1,'$.events[1].assessment.candidate') candidate,
           json_extract(?1,'$.events[1].assessment.patch') patch,
           json_array_length(?1,'$.events') seq",
            [report.to_string()],
        )?;
        db.execute(
            "CREATE TABLE receipt AS SELECT id,json_extract(?1,'$.receipt') code,seq FROM proof",
            [report.to_string()],
        )?;
        for entry in components["components"].as_object().unwrap().values() {
            let dir = runs.join(entry["run"].as_str().unwrap());
            let db = Connection::open(dir.join("vault/supervisor.sqlite3"))?;
            let evidence = fs::read_to_string(dir.join("evidence.json"))?;
            for table in ["events", "observations"] {
                db.execute(
                    &format!(
                        "CREATE TABLE {table} AS SELECT value data FROM json_each(?1,'$.{table}')"
                    ),
                    [&evidence],
                )?;
            }
            db.execute_batch("CREATE TABLE calls AS SELECT data->>'operation_id' operation,data->>'call_id' call,
                data->>'action' role,data->>'reserved' reserved,data->>'started_us' start,data->>'actual' actual,
                data->>'exit' exit,data->>'ended_us' end FROM observations WHERE data->>'operation_id' IS NOT NULL;")?;
            db.execute("CREATE TABLE proof AS SELECT 1 slot, value->>'candidate' candidate,value->>'contract' contract,
                value->>'verification' verification FROM json_each(?1,'$.proofs')",[&evidence])?;
            db.execute("CREATE TABLE trial_receipt AS SELECT 1 slot,value job FROM json_each(?1,'$.trial_receipts')",[&evidence])?;
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires local phase3-25-bridge and phase3-25-closure archive"]
    fn restored_project_keeps_all_component_calls_and_proof() -> Result<()> {
        for (series, slot, cancelled) in [
            ("closure", "PT0uLs2OMFw", false),
            ("closure", "PT0uLs2OMFw", true),
            ("bridge", "PkSHNTAQKoA", false),
            ("closure", "P08zNCT1xUt", false),
        ] {
            let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../archive/phase3-25-{series}/series"))
                .canonicalize()?;
            let temp = TempDir::new()?;
            let dir = temp.path().canonicalize()?;
            let runs = dir.join("phase3-24c");
            let projects = dir.join("phase3-25");
            let work = projects.join(slot);
            let report: Value =
                serde_json::from_slice(&read(&archive.join(slot).join("report.json"))?)?;
            let alias = report["project"].as_str().unwrap();
            let mode: Mode = serde_json::from_value(report["mode"].clone())?;
            let batch = report["batch"].as_str().unwrap();
            for name in PROJECT_FILES {
                write(&work.join(name), &read(&archive.join(slot).join(name))?)?;
            }
            let path = Path::new(batch).join("components.json");
            let raw = read(&archive.join(&path))?;
            let mut components: Value = serde_json::from_slice(&raw)?;
            if cancelled {
                components["components"]
                    .as_object_mut()
                    .unwrap()
                    .remove("units.py");
            }
            write(&projects.join(path), &serde_json::to_vec(&components)?)?;
            for entry in components["components"].as_object().unwrap().values() {
                let id = entry["run"].as_str().unwrap();
                let buddy = if mode == Mode::B {
                    &BUDDY_FILES[..]
                } else {
                    &[]
                };
                for name in RUN_FILES.iter().chain(buddy) {
                    let path = Path::new(id).join(name);
                    write(&runs.join(&path), &read(&archive.join("runs").join(&path))?)?;
                }
            }
            rebuild_databases_from_archive(&work, &runs, &report, &components)?;
            let mut store = Store::open(&dir.join("queue.sqlite3"), "pilot".into())?;
            store.commit("open", json!({}), Book::default())?;
            let (limit, checks) = spec(alias, mode)?;
            let req = json!({"protocol_version":1,"session":"pilot","window":"pilot","request_id":"one",
                "op":{"type":"submit","order":{"name":format!("project_{alias}"),"text":format!("project/{alias}"),"mode":mode,"steps":[{"limit":limit}]}}});
            let ready = Ready {
                a: true,
                b: true,
                ..Default::default()
            };
            store.accept("one.txt", serde_json::from_value(req)?, &ready)?;
            let mut next = store.book.clone();
            let f = next.claim("pilot", &ready).unwrap();
            store.commit("claim", json!(f), next.clone())?;
            let root = runs.join(&f.run);
            fs::create_dir(&root)?;
            let result = if cancelled {
                let cancel = json!({"protocol_version":1,"session":"pilot","window":"pilot","request_id":"cancel",
                    "op":{"type":"control","action":"cancel","job_id":f.job,"expected_control_version":next.jobs[&f.job].state.control}});
                store.accept("cancel.txt", serde_json::from_value(cancel)?, &ready)?;
                next = store.book.clone();
                write(&root.join("vault/cancel"), b"")?;
                archive_fixture(root, &work, &json!({"batch":batch}))?
            } else {
                let result = archive_fixture(root, &work, &report)?;
                next.progress(&f.run, Phase::Reviewing, None)?;
                next.progress(
                    &f.run,
                    Phase::Verifying,
                    Some((
                        result["contract"].as_str().unwrap(),
                        result["candidate"].as_str().unwrap(),
                    )),
                )?;
                next.jobs.get_mut(&f.job).unwrap().state.required_checks = checks;
                store.commit("progress", json!({"run":f.run}), next.clone())?;
                result
            };
            crate::desk::finish_in(&mut next, &result, &runs)?;
            store.commit("finish", result, next)?;
            super::super::tests::close(&temp, store)?;
            let backup = TempDir::new()?;
            let out = backup.path().canonicalize()?;
            let info = build(&dir, &runs, "pilot", &out, None, false)?;
            let database = runs.join(format!("{batch}-{alias}-S1-T1/vault/supervisor.sqlite3"));
            Connection::open(database)?
                .execute("UPDATE calls SET actual=actual+1 WHERE rowid=1", [])?;
            let other = TempDir::new()?;
            assert!(
                build(
                    &dir,
                    &runs,
                    "pilot",
                    &other.path().canonicalize()?,
                    None,
                    false
                )
                .is_err()
            );
            temp.close()?;
            let restored = TempDir::new()?;
            let dst = restored.path().canonicalize()?;
            assert_eq!(
                restore(&out, "pilot", info["sha256"].as_str().unwrap(), &dst)?,
                info
            );
            let index: Value = serde_json::from_slice(&read(&dst.join("manifest.json"))?)?;
            assert_eq!(
                index["operations"][&f.run].as_array().unwrap().len(),
                if alias == "multi" && !cancelled {
                    20
                } else {
                    10
                }
            );
            if cancelled {
                assert_eq!(info["receipts"], 0);
                assert!(index["proofs"][&f.run].is_null());
                let status: Value = serde_json::from_slice(&read(&dst.join("status.json"))?)?;
                assert_eq!(status["book"]["jobs"][&f.job]["tokens"], 102830);
            } else {
                assert_eq!(index["proofs"][&f.run]["run"], f.run);
                assert_eq!(info["receipts"], 1);
            }
        }
        Ok(())
    }
}
