//! An interrupted writer has no delivery bundle. Rebuild its read-only
//! evidence from the failed attempt, never from a directory search.
use super::*;
use crate::pilot::read as json_file;
use crate::projects::{
    REGISTRY,
    pilot::{BUDDY_FILES, RUN_FILES, spec},
};
use rustix::process::{Pid, test_kill_process_group};
use superloop_app::desk::Job;
use superloop_core::Mode;

fn exited(value: &Value) -> Result<()> {
    let n: i32 = serde_json::from_value(value.clone())?;
    ensure!(
        n > 1 && test_kill_process_group(Pid::from_raw(n).unwrap()) == Err(rustix::io::Errno::SRCH),
        "无法确认进程组已退出"
    );
    Ok(())
}

// Keep the inode locked while copying the partial bytes. A detached
// writer is not covered by the adapter's process group.
fn lock_target(src: &Path) -> Result<File> {
    let permit = json_file(&src.join("vault/permit.json"))?;
    let file = File::options()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(src.join("repo/units.py"))?;
    let info = file.metadata()?;
    ensure!(
        info.is_file()
            && info.nlink() == 1
            && permit["dev"] == info.dev()
            && permit["ino"] == info.ino()
    );
    file.try_lock().context("作者写入锁未释放")?;
    Ok(file)
}

const DIRECT: [&str; 2] = ["vault/direct-started.json", "vault/direct-ended.json"];

fn direct_exit(
    src: &Path,
    call: &Value,
    permit: &Value,
    start: &Value,
    end: &Value,
    author: &Value,
) -> Result<()> {
    // The supervisor pinned these exact records when the grant returned.
    // The grant itself is a local operation, not another author invocation.
    ensure!(
        call["result"]["start_ref"] == hash(&read(&src.join(DIRECT[0]))?)
            && call["result"]["end_ref"] == hash(&read(&src.join(DIRECT[1]))?)
            && end["parent_pgid"] == call["pgid"]
            && end["pgid"].as_i64().is_some_and(|n| n > 1)
            && end["pgid"] != call["pgid"]
            && end["lock_released"] == true
            && end["target_ref"] == hash(&read(&src.join("repo/units.py"))?)
            && matches!(
                end["error"].as_str(),
                Some("interrupted" | "writer_timeout")
            )
            && matches!(end["exit"].as_i64(), Some(-127..=-1 | 1..=255)),
        "A 作者退出、锁或原件不符"
    );
    for event in [start, end] {
        ensure!(
            event["mode"] == "A"
                && event["parent_pgid"] == call["pgid"]
                && event["policy_ref"] == start["policy_ref"]
                && event["policy_ref"].as_str().is_some_and(|s| s.len() == 64)
                && event["content_ref"] == author["result"]["content_ref"]
                && event["content_ref"].as_str().is_some_and(|s| s.len() == 64)
                && [
                    "step_id",
                    "attempt_id",
                    "contract_ref",
                    "public_ref",
                    "baseline_ref"
                ]
                .iter()
                .all(|&k| event[k] == permit[k]),
            "A 作者与写入许可不符"
        );
    }
    Ok(())
}

fn writer(
    src: &Path,
    live: bool,
    run: &str,
    evidence: &Value,
    call: &Value,
    author: Option<&Value>,
) -> Result<()> {
    let mode = &evidence["state"]["mode"];
    let vault = src.join("vault");
    let raw = read(&vault.join("permit.json"))?;
    let permit: Value = serde_json::from_slice(&raw)?;
    let observations = evidence["observations"]
        .as_array()
        .context("缺少许可记录")?;
    let issued: Vec<_> = observations
        .iter()
        .filter(|v| v.get("issued").is_some())
        .collect();
    let steps: Vec<_> = observations.iter().filter_map(|v| v.get("step")).collect();
    ensure!(
        issued.len() == 1
            && issued[0]
                == &json!({"issued":call["operation_id"],
        "call":call["call_id"],"scope":["units.py"],"mode":mode})
            && steps.len() == 1
            && steps[0]["run"] == run
            && steps[0]["mode"] == *mode
            && permit["step_id"]
                .as_str()
                .context("缺少许可步骤")?
                .parse::<u64>()?
                == steps[0]["step"]
            && permit["attempt_id"]
                .as_str()
                .context("缺少许可尝试")?
                .parse::<u64>()?
                == steps[0]["attempt"],
        "许可未绑定原始步骤"
    );
    let digest = hash(&raw);
    let files = if author.is_some() {
        &DIRECT[..]
    } else {
        &BUDDY_FILES[..2]
    };
    let start = json_file(&src.join(files[0]))?;
    let end = json_file(&src.join(files[1]))?;
    ensure!(
        permit["mode"] == *mode
            && permit["files"] == json!(["units.py"])
            && permit["job_id"] == run
            && permit["call_id"] == call["call_id"]
            && permit["operation_id"] == call["operation_id"]
            && permit["epoch"] == evidence["state"]["epoch"]
            && permit["contract_ref"] == hash(&read(&vault.join("contract.json"))?)
            && permit["contract_ref"] == evidence["contract"]["contract_ref"]
            && permit["public_ref"] == hash(&read(&src.join("repo/check.py"))?)
            && permit["public_ref"] == evidence["contract"]["public_ref"]
            && permit["baseline_ref"] == evidence["contract"]["baseline_ref"]
            && read(&vault.join("used"))? == digest.as_bytes()
            && read(&vault.join("cancel"))?.is_empty(),
        "许可未消耗、未取消或与中断记录冲突"
    );
    for event in [&start, &end] {
        ensure!(
            event["permit_ref"] == digest
                && event["writer_verified"] == false
                && ["job_id", "call_id", "operation_id", "epoch"]
                    .iter()
                    .all(|&k| event[k] == permit[k])
        );
    }
    let began = start["started_ns"].as_u64().context("缺少作者启动时间")?;
    let ended = end["ended_ns"].as_u64().context("缺少作者退出时间")?;
    ensure!(
        start["writer_closed"] == false
            && end["writer_closed"] == true
            && start["pgid"] == end["pgid"]
            && start["started_ns"] == end["started_ns"]
            && began < ended
            && call["started_us"]
                .as_u64()
                .is_some_and(|n| n <= began / 1000)
            && call["ended_us"].as_u64().is_some_and(|n| n >= ended / 1000),
        "作者退出证明不完整"
    );
    if let Some(author) = author {
        direct_exit(src, call, &permit, &start, &end, author)?;
    } else {
        ensure!(
            matches!(end["exit"].as_i64(), Some(-9 | 0))
                && matches!(
                    end["error"].as_str(),
                    Some("interrupted" | "worker_timeout" | "revoked" | "candidate_mismatch")
                ),
            "委派作者退出证明不完整"
        );
    }
    if live {
        exited(&end["pgid"])?;
        exited(&call["pgid"])?;
    }
    Ok(())
}

// The writer has exited, but the supervisor stopped during review. Preserve
// that distinction rather than treating a sealed candidate as a partial write.
fn handoff(src: &Path, live: bool, call: &Value, evidence: &Value) -> Result<()> {
    let vault = src.join("vault");
    let record = crate::trial::delivery::from_archive(&evidence["completion_delivery"])?;
    let key = &record.binding;
    let writer = json_file(&vault.join("written.json"))?;
    let request = json_file(&vault.join("handoff.json"))?;
    let revoked = vault.join("revoked");
    if available(&revoked)? {
        ensure!(read(&revoked)? == key.permit_ref.as_bytes());
    } else {
        ensure!(read(&vault.join("cancel"))?.is_empty(), "写入授权未关闭");
    }
    ensure!(
        read(&vault.join("used"))? == key.permit_ref.as_bytes()
            && crate::trial::delivery::completion_ref(&request, &writer)? == key.completion_ref
            && hash(&read(&vault.join("contract.json"))?) == key.contract_ref
            && hash(&read(&src.join("repo/check.py"))?) == evidence["contract"]["public_ref"]
            && hash(&read(&src.join("repo/units.py"))?) == key.candidate_ref
            && hash(&read(&vault.join("review-units.py"))?) == key.candidate_ref
            && request["diff_ref"] == hash(&read(&vault.join("review.patch"))?)
            && request["candidate_ref"] == key.candidate_ref
            && request["permit_ref"] == key.permit_ref
            && request["invocation_id"] == key.invocation
            && writer["writer_verified"] == true
            && writer["writer_closed"] == true
            && writer["exit"] == 0
            && writer["job_id"] == key.run
            && writer["call_id"] == key.call
            && writer["operation_id"] == key.operation
            && writer["epoch"] == key.epoch
            && writer["permit_ref"] == key.permit_ref
            && writer["candidate_ref"] == key.candidate_ref,
        "交接材料与委派不符"
    );
    if available(&vault.join("review-allow.json"))? {
        let approval = json_file(&vault.join("review-allow.json"))?;
        ensure!(
            record.intent
                && ["candidate_ref", "invocation_id", "permit_ref", "diff_ref"]
                    .iter()
                    .all(|field| approval[field] == request[field]),
            "复核启动凭据冲突"
        );
    }
    if live {
        exited(&writer["pgid"])?;
        exited(&call["pgid"])?;
    }
    Ok(())
}

// A sealed attempt can stop before a repair is authorized or after a
// separate review rejects the candidate. Neither creates a task receipt.
fn sealed_attempt<'a>(
    src: &Path,
    live: bool,
    calls: &[&'a Value],
    evidence: &Value,
) -> Result<&'a Value> {
    use crate::trial::delivery::{self, State};
    let history = &evidence["completion_delivery"];
    let record = delivery::from_archive(history)?;
    let key = &record.binding;
    let (delegate, seal) = match calls {
        [.., delegate, seal, review] if review["action"] == "rereview" => {
            // deliveries::record already binds this one review to its original
            // delegate, operation and call. Here the answer must be a rejection.
            ensure!(
                record.snapshot.review.or(record.rereview_passed) == Some(false)
                    && review["reserved"] == 80000
                    && review["result"]["accepted"] == false
                    && review["actual"] == usage(review)?,
                "独立复核拒绝记录不符"
            );
            if live {
                exited(&review["pgid"])?;
            }
            (delegate, seal)
        }
        [.., delegate, seal] if seal["action"] == "seal" => {
            // An intent alone is not delivery. The validated history must show
            // receipt before the supervisor stopped the original work item.
            let events = history["events"].as_array().context("缺少投递记录")?;
            ensure!(
                record.owner == key.epoch
                    && key.project_run.is_none()
                    && record.snapshot.state == State::Uncertain
                    && record.snapshot.review.is_none()
                    && record.rereview.is_none()
                    && matches!(events.as_slice(),[..,previous,_] if previous["action"]=="delivered")
                    && calls.iter().all(|c| c["action"] != "rereview")
                    && deliveries::original_answer(key, delegate),
                "封存后隔离缺少未确认的原投递"
            );
            (delegate, seal)
        }
        _ => anyhow::bail!("缺少委派或封存调用"),
    };
    ensure!(
        seal["adapter"] == "grant"
            && seal["action"] == "seal"
            && seal["exit"] == 0
            && seal["reserved"] == 0
            && seal["actual"] == 0
            && seal["result"]["revoked"] == true
            && seal["result"]["lock_released"] == true
            && seal["result"]["candidate_ref"] == key.candidate_ref
            && seal["result"]["contract_ref"] == key.contract_ref
            && seal["result"]["permit_ref"] == key.permit_ref
            && read(&src.join("vault/revoked"))? == key.permit_ref.as_bytes()
            && available(&src.join("vault/review-allow.json"))?
            && delegate["result"]["writer"] == json_file(&src.join("vault/written.json"))?,
        "复核缺少原候选封存证据"
    );
    if live {
        exited(&seal["pgid"])?;
    }
    Ok(delegate)
}

fn usage(call: &Value) -> Result<u64> {
    let usage = &call["result"]["usage"];
    usage["input_tokens"]
        .as_u64()
        .context("缺少输入计量")?
        .checked_add(usage["output_tokens"].as_u64().context("缺少输出计量")?)
        .context("计量溢出")
}

fn failed(
    src: &Path,
    live: bool,
    run: &str,
    evidence: &Value,
    ids: &mut Vec<String>,
    index: &mut Value,
) -> Result<()> {
    let observations = evidence["observations"]
        .as_array()
        .context("缺少观察记录")?;
    let marker = observations.last().context("缺少隔离记录")?;
    let calls: Vec<_> = observations
        .iter()
        .filter(|v| v.get("operation_id").is_some())
        .collect();
    let last = calls.last().context("缺少写入操作")?;
    let direct = evidence["state"]["mode"] == "A";
    let sealed = !direct && matches!(last["action"].as_str(), Some("rereview" | "seal"));
    let writer_call = if sealed {
        sealed_attempt(src, live, &calls, evidence)?
    } else {
        *last
    };
    let scopes: Vec<_> = calls
        .iter()
        .copied()
        .filter(|v| v["action"] == "scope" || (direct && v["action"] == "author"))
        .collect();
    ensure!(
        scopes.len() == 2
            && scopes[0]["result"]["thread"] != scopes[1]["result"]["thread"]
            && scopes
                .iter()
                .all(|v| v["result"]["files"] == json!(["units.py"])
                    && v["result"]["thread"]
                        .as_str()
                        .is_some_and(|s| !s.is_empty())),
        "缺少两份独立定界提案"
    );
    let author = if direct {
        ensure!(
            scopes[0]["action"] == "scope"
                && scopes[1]["action"] == "author"
                && last["adapter"] == "grant"
                && last["action"] == "write"
                && last["reserved"] == 0
                && last["actual"] == 0
                && calls.iter().filter(|c| c["action"] == "write").count() == 1
                && calls.iter().filter(|c| c["reserved"] != 0).count() == 2,
            "A 定界、作者或本地写入次数不符"
        );
        for c in &scopes {
            let total = usage(c)?;
            ensure!(
                c["adapter"] == "codex_actor"
                    && c["result"]["role"] == c["action"]
                    && c["reserved"] == 80000
                    && c["actual"] == total
                    && total > 0,
                "A 原始用量不符"
            );
        }
        Some(scopes[1])
    } else {
        ensure!(
            writer_call["adapter"] == "delegate"
                && writer_call["action"] == "delegate"
                && writer_call["reserved"] == 200000
                && calls.iter().filter(|c| c["action"] == "delegate").count() == 1,
            "委派记录不一致"
        );
        None
    };
    let closed = if sealed {
        true
    } else if !direct && let Some(history) = evidence.get("completion_delivery") {
        let record = crate::trial::delivery::from_archive(history)?;
        match last["exit"].as_i64() {
            Some(0) => {
                record.snapshot.review == Some(false)
                    && last["result"]["review"]["accepted"] == false
                    && last["actual"].is_u64()
            }
            Some(124 | 75 | -1) => record.snapshot.review.is_none(),
            Some(1) => true,
            _ => false,
        }
    } else {
        last["exit"] == 1
    };
    ensure!(
        marker["quarantined"] == true
            && marker["retry"] == false
            && marker["grant_spent"] == true
            && evidence["proofs"] == json!([])
            && evidence["trial_receipts"] == json!([])
            && evidence["state"]["success"] == false
            && closed,
        "中断与调用记录不一致"
    );
    if !direct && available(&src.join("vault/written.json"))? {
        handoff(src, live, writer_call, evidence)?;
    } else {
        writer(src, live, run, evidence, last, author)?;
    }
    let mut pending = vec![];
    for (i, c) in calls.iter().enumerate() {
        let id = format!("{run}-call-{}", i + 1);
        let reserved = c["reserved"].as_u64().context("缺少预留量")?;
        ensure!(
            c["call_id"] == id
                && c["operation_id"] == format!("{run}-op-{}", i + 1)
                && c["group_closed"] == true
                && c["ended_us"].is_u64()
                && (i + 1 == calls.len()
                    || c["exit"] == 0
                    || (sealed
                        && last["action"] == "rereview"
                        && c["call_id"] == writer_call["call_id"]
                        && c["exit"] == 75)),
            "调用未退出或标识冲突"
        );
        if c["actual"].is_null() {
            ensure!(i + 1 == calls.len());
            index["unsettled"][&id] = json!(reserved);
            pending.push(id.clone());
        } else {
            ensure!(
                c["actual"]
                    .as_u64()
                    .is_some_and(|n| n <= reserved && (reserved == 0 || n > 0))
            );
        }
        ids.push(id);
    }
    ensure!(evidence["unsettled"] == json!(pending), "未决预留不一致");
    Ok(())
}

// A successful predecessor has already been sealed. Bind it to the original
// finish event and its own ledger, without issuing another receipt.
fn completed(
    copy: &Path,
    run: &str,
    evidence: &Value,
    entry: &Value,
    mode: Mode,
    ids: &mut Vec<String>,
) -> Result<()> {
    let permit = hash(&read(&copy.join("vault/permit.json"))?);
    let candidate = hash(&read(&copy.join("sealed/units.py"))?);
    let contract = hash(&read(&copy.join("vault/contract.json"))?);
    let written = json_file(&copy.join("vault/written.json"))?;
    let records = evidence["observations"]
        .as_array()
        .context("缺少组件记录")?;
    let result = |action: &str| -> Result<&Value> {
        let mut calls = records.iter().filter(|r| r["action"] == action);
        let call = calls.next().context("缺少组件调用")?;
        ensure!(calls.next().is_none(), "组件调用重复");
        Ok(&call["result"])
    };
    let seal = result("seal")?;
    let writer = match mode {
        Mode::A => {
            // Pre-supervision successes have a written grant and seal only.
            // A supervised writer must also have both original exit records.
            let supervised = records
                .iter()
                .any(|r| r["tool"] == "extensions/pilot/direct_writer.py");
            ensure!(
                available(&copy.join(DIRECT[0]))? == supervised
                    && available(&copy.join(DIRECT[1]))? == supervised,
                "首组件退出记录不符"
            );
            if supervised {
                let start = json_file(&copy.join(DIRECT[0]))?;
                let end = json_file(&copy.join(DIRECT[1]))?;
                ensure!(
                    start["pgid"] == written["pgid"]
                        && end["pgid"] == written["pgid"]
                        && start["call_id"] == written["call_id"]
                        && end["call_id"] == written["call_id"]
                        && end["writer_closed"] == true
                        && end["writer_verified"] == true
                        && end["lock_released"] == true
                        && end["exit"] == 0
                        && end["target_ref"] == candidate
                        && end["content_ref"] == candidate
                );
            }
            result("write")?
        }
        Mode::B => &result("delegate")?["writer"],
    };
    ensure!(
        entry["run"] == run
            && entry["status"] == "pass"
            && entry["candidate"] == candidate
            && entry["contract"] == contract
            && entry["diff"] == hash(&read(&copy.join("diff.patch"))?)
            && evidence["contract"]["contract_ref"] == contract
            && evidence["contract"]["public_ref"] == hash(&read(&copy.join("sealed/check.py"))?)
            && evidence["trial_receipts"] == json!([run])
            && evidence["state"]["success"] == true
            && evidence["unsettled"] == json!([])
            && evidence["proofs"]
                == json!([{"candidate":candidate,"contract":contract,"verification":2}])
            && *writer == written
            && written["job_id"] == run
            && written["writer_closed"] == true
            && written["candidate_ref"] == candidate
            && written["permit_ref"] == permit
            && seal["diff_ref"] == entry["diff"]
            && seal["candidate_ref"] == candidate
            && seal["permit_ref"] == permit
            && seal["revoked"] == true
            && seal["writer_closed"] == true
            && seal["lock_released"] == true
            && read(&copy.join("vault/used"))? == permit.as_bytes()
            && read(&copy.join("vault/revoked"))? == permit.as_bytes(),
        "此前完成的组件凭证不符"
    );
    ensure!(
        entry["tokens"] == project::component_calls(None, run, evidence, mode, ids)?,
        "此前完成的组件计量不符"
    );
    Ok(())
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
    ensure!(f.mode == job.order.mode, "尝试模式与原始任务不符");
    let mut parts = vec![];
    if let Some(alias) = job.order.text.strip_prefix("project/") {
        let component = &result["component"];
        let batch = component["batch"].as_str().context("缺少失败批号")?;
        let step: usize = serde_json::from_value(component["step"].clone())?;
        let prior = component.get("completed");
        ensure!(
            if step == 1 {
                prior.is_none()
            } else {
                prior
                    .and_then(Value::as_object)
                    .is_some_and(|m| m.len() + 1 == step)
            },
            "已完成组件数不符"
        );
        let registry: Value = serde_json::from_str(REGISTRY)?;
        let files = registry[alias]["limits"]
            .as_object()
            .context("未登记工程")?;
        ensure!(
            project::id(batch, 'C')
                && job.order.name == format!("project_{alias}")
                && spec(alias, f.mode)?.0 == f.spec.limit
                && f.step == 1
                && f.attempt == 1
                && (1..=files.len()).contains(&step)
        );
        for (i, (name, limit)) in files.iter().take(step).enumerate() {
            let run = format!("{batch}-{alias}-S{}-T1", i + 1);
            parts.push((
                run,
                format!("{alias}/{name}"),
                limit.clone(),
                component["completed"][name].clone(),
            ));
        }
    } else {
        ensure!(result.get("component").is_none());
        parts.push((
            f.run.clone(),
            job.order.text.clone(),
            json!(f.spec.limit),
            Value::Null,
        ));
    }
    let mut ids = vec![];
    for (i, (run, text, limit, entry)) in parts.iter().enumerate() {
        let terminal = i + 1 == parts.len();
        let base = if run == &f.run {
            String::new()
        } else {
            format!("components/{run}/")
        };
        let src = if offline {
            root.join(&f.run).join(&base)
        } else {
            root.join(run)
        };
        let _lock = (terminal && !offline)
            .then(|| lock_target(&src))
            .transpose()?;
        let after_write =
            terminal && f.mode == Mode::B && available(&src.join("vault/written.json"))?;
        let mut names = if after_write {
            vec![
                "evidence.json",
                "repo/units.py",
                "repo/check.py",
                "vault/contract.json",
                "vault/step.json",
                "vault/permit.json",
                "vault/used",
                "vault/written.json",
                "vault/review-units.py",
                "vault/review.patch",
                "vault/handoff.json",
            ]
        } else if terminal {
            ensure!(
                !available(&src.join("vault/revoked"))?
                    && !available(&src.join("vault/written.json"))?,
                "写入中断与已完成记录冲突"
            );
            vec![
                "evidence.json",
                "repo/units.py",
                "repo/check.py",
                "vault/contract.json",
                "vault/step.json",
                "vault/permit.json",
                "vault/used",
                "vault/cancel",
            ]
        } else {
            RUN_FILES.to_vec()
        };
        names.extend_from_slice(match f.mode {
            Mode::A
                if !terminal
                    && !available(&src.join(DIRECT[0]))?
                    && !available(&src.join(DIRECT[1]))? =>
            {
                &[]
            }
            Mode::A => &DIRECT[..],
            Mode::B if after_write => &[],
            Mode::B if terminal => &BUDDY_FILES[..2],
            Mode::B => &BUDDY_FILES[..],
        });
        for name in [
            "vault/buddy-started.json",
            "vault/buddy-ended.json",
            "vault/cancel",
            "vault/revoked",
            "vault/review-allow.json",
            "vault/buddy-meter.json",
            "vault/usage.json",
            "vault/activity.jsonl",
            "vault/bridge.jsonl",
            "vault/leader-error.json",
        ] {
            if !names.contains(&name) && available(&src.join(name))? {
                names.push(name);
            }
        }
        let ledger = "vault/supervisor.sqlite3";
        let _db = stopped_db(&src.join(ledger))?;
        names.push(ledger);
        for name in names {
            let bytes = read(&src.join(name))?;
            write(&dest.join(&base).join(name), &bytes)?;
            index["files"][format!("runs/{}/{base}{name}", f.run)] = json!(hash(&bytes));
        }
        let copy = dest.join(&base);
        let evidence = json_file(&copy.join("evidence.json"))?;
        let settings = json_file(&copy.join("vault/step.json"))?;
        ensure!(
            evidence["job"] == *run
                && evidence["schema"] == 1
                && evidence["state"]["mode"] == json!(f.mode)
                && settings
                    == json!({"attempt":f.attempt,"challenge":f.spec.challenge,"delay":f.spec.delay,"limit":limit,"text":text})
        );
        project::verify_journal(&stopped_db(&copy.join(ledger))?, &evidence)?;
        if f.mode == Mode::B {
            deliveries::record(
                index,
                run,
                (run != &f.run).then_some(f.run.as_str()),
                &evidence,
                &read(&copy.join("vault/permit.json"))?,
            )?;
        }
        if terminal {
            failed(&copy, !offline, run, &evidence, &mut ids, index)?;
            index["interrupted"][&f.run] = json!({"run":run,"writer_closed":true});
        } else {
            completed(&copy, run, &evidence, entry, f.mode, &mut ids)?;
        }
    }
    index["operations"][&f.run] = json!(ids);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completed_prefix_requires_the_original_grant_seal_charge_and_writer() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let copy = tmp.path().canonicalize()?;
        let permit = hash(b"permit");
        let candidate = hash(b"candidate");
        let contract = hash(b"contract");
        for (path, data) in [
            ("vault/permit.json", "permit"),
            ("vault/used", &permit),
            ("vault/revoked", &permit),
            ("vault/contract.json", "contract"),
            ("sealed/check.py", "check"),
            ("sealed/units.py", "candidate"),
            ("diff.patch", "diff"),
        ] {
            write(&copy.join(path), data.as_bytes())?;
        }
        let written = json!({"job_id":"first","pgid":12,"call_id":"first-call-2",
            "candidate_ref":candidate,"permit_ref":permit,"writer_closed":true});
        write(
            &copy.join("vault/written.json"),
            &serde_json::to_vec(&written)?,
        )?;
        let seal = json!({"diff_ref":hash(b"diff"),"candidate_ref":candidate,
            "permit_ref":permit,"revoked":true,"writer_closed":true,"lock_released":true});
        let entry = json!({"run":"first","status":"pass","candidate":candidate,
            "contract":contract,"diff":hash(b"diff"),"tokens":7});
        // Only validate in-memory claims. No supervisor, queue or receipt writer runs.
        let mut evidence = json!({
            "contract":{"contract_ref":contract,"public_ref":hash(b"check")},
            "state":{"success":true},"unsettled":[],"trial_receipts":["first"],
            "proofs":[{"candidate":candidate,"contract":contract,"verification":2}],
            "observations":[]
        });
        for (i, (role, value, actual)) in [
            ("author", Value::Null, 7),
            ("write", written.clone(), 0),
            ("seal", seal, 0),
            ("verify", Value::Null, 0),
            ("verify", Value::Null, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let n = i + 1;
            evidence["observations"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "operation_id":format!("first-op-{n}"),"call_id":format!("first-call-{n}"),
                    "action":role,"actual":actual,"reserved":actual,"exit":0,"result":value
                }));
        }
        let check = |data: &Value, row: &Value| -> Result<()> {
            let mut ids = vec![];
            completed(&copy, "first", data, row, Mode::A, &mut ids)?;
            ensure!(ids.len() == 5);
            Ok(())
        };
        check(&evidence, &entry)?;
        for (key, wrong) in [
            ("run", json!("second")),
            ("tokens", json!(14)),
            ("candidate", json!(hash(b"changed"))),
            ("diff", json!(hash(b"other"))),
        ] {
            let mut other = entry.clone();
            other[key] = wrong;
            assert!(check(&evidence, &other).is_err(), "{key}");
        }
        let mut broken = evidence.clone();
        broken["observations"][2]["result"]["revoked"] = json!(false);
        assert!(check(&broken, &entry).is_err());
        let mut duplicate = evidence.clone();
        duplicate["trial_receipts"] = json!(["first", "first"]);
        assert!(check(&duplicate, &entry).is_err());

        // The legacy success path must never absorb an incomplete supervised write.
        evidence["observations"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tool":"extensions/pilot/direct_writer.py"}));
        assert!(check(&evidence, &entry).is_err());
        let start = json!({"pgid":12,"call_id":"first-call-2"});
        write(&copy.join(DIRECT[0]), &serde_json::to_vec(&start)?)?;
        assert!(check(&evidence, &entry).is_err());
        let end = json!({"pgid":12,"call_id":"first-call-2","writer_closed":true,
            "writer_verified":true,"lock_released":true,"exit":0,
            "target_ref":candidate,"content_ref":candidate});
        write(&copy.join(DIRECT[1]), &serde_json::to_vec(&end)?)?;
        check(&evidence, &entry)?;
        evidence["observations"].as_array_mut().unwrap().pop();
        assert!(check(&evidence, &entry).is_err());
        Ok(())
    }

    #[test]
    fn direct_exit_requires_the_original_child_permit_call_and_partial_file() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().canonicalize()?;
        let vault = src.join("vault");
        write(&src.join("repo/units.py"), b"part")?;
        write(&src.join("repo/check.py"), b"check")?;
        write(&vault.join("contract.json"), b"contract")?;
        let permit = json!({
            "mode":"A","job_id":"job","step_id":"1","attempt_id":"1","files":["units.py"],
            "epoch":1,"call_id":"write","operation_id":"op","baseline_ref":hash(b"original"),
            "public_ref":hash(b"check"),"contract_ref":hash(b"contract")
        });
        let bytes = serde_json::to_vec(&permit)?;
        write(&vault.join("permit.json"), &bytes)?;
        write(&vault.join("used"), hash(&bytes).as_bytes())?;
        write(&vault.join("cancel"), b"")?;
        let evidence = json!({"contract":permit,"state":{"mode":"A","epoch":1},"observations":[
            {"step":{"run":"job","step":1,"attempt":1,"mode":"A"}},
            {"issued":"op","call":"write","scope":["units.py"],"mode":"A"}
        ]});
        let author = json!({"result":{"content_ref":hash(b"complete")}});
        let mut start = permit.clone();
        start.as_object_mut().unwrap().extend(
            json!({
                "pgid":101,"parent_pgid":100,"started_ns":2000,"writer_closed":false,
                "writer_verified":false,"permit_ref":hash(&bytes),"policy_ref":hash(b"policy"),
                "content_ref":hash(b"complete")
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let mut end = start.clone();
        end.as_object_mut().unwrap().extend(
            json!({
                "writer_closed":true,"lock_released":true,"exit":-9,"error":"interrupted",
                "target_ref":hash(b"part"),"ended_ns":3000
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let check = |record: &Value, pinned: &Value| -> Result<()> {
            let first = serde_json::to_vec(&start)?;
            fs::write(src.join(DIRECT[0]), &first)?;
            fs::write(src.join(DIRECT[1]), serde_json::to_vec(record)?)?;
            let call = json!({"pgid":100,"call_id":"write","operation_id":"op",
                "started_us":1,"ended_us":4,"result":{"start_ref":hash(&first),
                "end_ref":hash(&serde_json::to_vec(pinned)?)}});
            writer(&src, false, "job", &evidence, &call, Some(&author))
        };
        check(&end, &end)?;
        for (field, bad) in [
            ("pgid", json!(100)),
            ("parent_pgid", json!(999)),
            ("writer_closed", json!(false)),
            ("lock_released", json!(false)),
            ("writer_verified", json!(true)),
            ("exit", json!(0)),
            ("ended_ns", json!(5000)),
            ("call_id", json!("other")),
            ("epoch", json!(3)),
            ("operation_id", json!("other")),
            ("permit_ref", json!(hash(b"other"))),
            ("content_ref", json!(hash(b"other"))),
            ("target_ref", json!(hash(b"complete"))),
        ] {
            let mut changed = end.clone();
            changed[field] = bad;
            assert!(check(&changed, &changed).is_err(), "{field}");
        }
        let mut unpinned = end.clone();
        unpinned["extra"] = json!(1);
        assert!(check(&unpinned, &end).is_err());
        fs::write(src.join("repo/units.py"), b"changed")?;
        assert!(check(&end, &end).is_err());
        Ok(())
    }
}
