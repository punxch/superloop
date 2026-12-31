//! Reconcile the private delivery history before pinning a window. Legacy
//! evidence has no such history and is never promoted to an acknowledgement.
use super::*;
use crate::trial::delivery;

pub(super) fn compare(db: &Connection, evidence: &Value) -> Result<()> {
    ensure!(
        delivery::archive(db)?.as_ref() == evidence.get("completion_delivery"),
        "投递账与归档不符"
    );
    Ok(())
}

pub(super) fn record(
    index: &mut Value,
    run: &str,
    parent: Option<&str>,
    evidence: &Value,
    raw: &[u8],
) -> Result<()> {
    let Some(history) = evidence.get("completion_delivery") else {
        return Ok(());
    };
    let record = delivery::from_archive(history)?;
    let key = &record.binding;
    let permit: Value = serde_json::from_slice(raw)?;
    ensure!(
        key.run == run
            && key.project_run.as_deref() == parent
            && evidence["job"] == run
            && evidence["state"]["mode"] == "B"
            && key.permit_ref == hash(raw)
            && permit["mode"] == "B"
            && permit["job_id"] == run
            && permit["files"] == json!(["units.py"])
            && permit["project"]["run"].as_str() == parent
            && permit["operation_id"] == key.operation
            && permit["call_id"] == key.call
            && permit["epoch"] == key.epoch
            && permit["contract_ref"] == key.contract_ref
            && evidence["contract"]["contract_ref"] == key.contract_ref,
        "投递与原委派不符"
    );
    let rows = evidence["observations"]
        .as_array()
        .context("缺少原委派记录")?;
    let mut delegates = rows.iter().filter(|row| row["action"] == "delegate");
    let call = delegates.next().context("缺少原始调用")?;
    ensure!(
        delegates.next().is_none()
            && call["operation_id"] == key.operation
            && call["call_id"] == key.call
            && call["adapter"] == "delegate",
        "投递调用冲突"
    );
    verify_answers(&record, call, rows)?;
    if evidence["state"]["success"] == true
        || evidence["proofs"] != json!([])
        || evidence["trial_receipts"] != json!([])
    {
        ensure!(
            (record.snapshot.review == Some(true) || record.rereview_passed == Some(true))
                && evidence["proofs"][0]["candidate"] == key.candidate_ref
                && evidence["proofs"][0]["contract"] == key.contract_ref
                && evidence["trial_receipts"] == json!([run]),
            "投递与凭证不符"
        );
    }
    ensure!(index["deliveries"][run].is_null(), "重复投递");
    index["schema"] = json!(2);
    index["deliveries"][run] = json!({"owner":record.owner,"intent":record.intent,
        "snapshot":record.snapshot,"candidate":key.candidate_ref,"contract":key.contract_ref,
        "history":hash(&serde_json::to_vec(history)?)});
    Ok(())
}

// A separate repair follows a completed delegate whose answer was delivered
// but not confirmed. Reclaiming a work item instead requires a proven interruption.
pub(super) fn original_answer(key: &delivery::Binding, call: &Value) -> bool {
    let result = &call["result"];
    call["exit"] == 0
        && result.get("interrupted").is_none()
        && result["ack"] == true
        && result["review"]["accepted"] == true
        && result["bridge"]["invocation_id"] == key.invocation
        && matches_material(key, &result["review"]["material"], call)
}

fn verify_answers(record: &delivery::Record, call: &Value, rows: &[Value]) -> Result<()> {
    let key = &record.binding;
    let result = &call["result"];
    let Some(passed) = record.snapshot.review.or(record.rereview_passed) else {
        return Ok(());
    };
    ensure!(
        result["bridge"]["invocation_id"] == key.invocation
            && result["writer"]["candidate_ref"] == key.candidate_ref
            && result["writer"]["permit_ref"] == key.permit_ref
            && call["actual"].is_u64()
            && call["group_closed"] == true,
        "投递与作者不符"
    );
    let mut repairs = rows.iter().filter(|r| r["action"] == "rereview");
    let (answer, review_call) = if result["interrupted"] == true || record.rereview.is_some() {
        let new = repairs.next().context("缺少新复核调用")?;
        ensure!(
            new["adapter"] == "codex_actor"
                && new["exit"] == 0
                && new["actual"].as_u64().is_some_and(|v| v > 0)
                && new["group_closed"] == true
                && new["started_us"].as_u64().context("缺少复核时间")?
                    >= call["ended_us"].as_u64().context("缺少原调用退出时间")?
                && match &record.rereview {
                    Some(op) => original_answer(key, call) && new["operation_id"] == *op,
                    None =>
                        record.owner > key.epoch
                            && call["exit"] == 75
                            && result["interrupted"] == true
                            && result.get("review").is_none(),
                },
            "恢复与复核调用冲突"
        );
        (&new["result"], new)
    } else {
        ensure!(call["exit"] == 0);
        (&result["review"], call)
    };
    ensure!(
        repairs.next().is_none()
            && answer["accepted"] == passed
            && matches_material(key, &answer["material"], review_call),
        "投递与答复不符"
    );
    if let Some(op) = &record.reverify {
        ensure!(
            rows.iter().any(|r| r["operation_id"] == *op
                && r["action"] == "verify"
                && r["adapter"] == "verifier"
                && r["reserved"] == 0
                && r["actual"] == 0
                && r["result"]["candidate_ref"] == key.candidate_ref
                && r["result"]["contract_ref"] == key.contract_ref),
            "补验记录不符"
        );
    }
    Ok(())
}

fn matches_material(key: &delivery::Binding, material: &Value, call: &Value) -> bool {
    material["invocation_id"] == key.invocation
        && material["permit_ref"] == key.permit_ref
        && material["candidate_ref"] == key.candidate_ref
        && material["contract_ref"] == key.contract_ref
        && material["operation_id"] == call["operation_id"]
        && material["call_id"] == call["call_id"]
}
