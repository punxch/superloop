use super::*;

fn ns(value: &Value) -> Result<u64> {
    value.as_u64().context("缺少复核时间证据")
}

fn hash_field(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

// Older controllers executed both commands themselves. An absent transcript
// cannot serve as evidence of host isolation.
fn commands(rows: &Value, host: bool) -> Result<u64> {
    let diff = &rows[0];
    let public = &rows[1];
    let command = if host {
        "git diff --no-ext-diff --no-textconv --no-color HEAD -- units.py"
    } else {
        "git diff -- units.py"
    };
    ensure!(
        rows.as_array().is_some_and(|r| r.len() == 2)
            && diff["kind"] == "diff"
            && diff["command"] == command
            && hash_field(&diff["output_sha256"])
            && public["kind"] == "public"
            && public["command"] == format!("{PY} -IB check.py")
            && (public["output_sha256"] == digest(b"SL324_PUBLIC_OK\n")
                || (!host && public["output_sha256"] == digest(b"SL324_PUBLIC_OK"))),
        "复核检查与登记不符"
    );
    for row in [diff, public] {
        ensure!(
            row["exit"] == 0
                && ns(&row["started_ns"])? <= ns(&row["ended_ns"])?
                && if host {
                    row["owner"] == "host"
                } else {
                    row.get("owner").is_none()
                },
            "复核证据归属不符"
        );
    }
    ensure!(ns(&diff["ended_ns"])? <= ns(&public["started_ns"])?);
    ns(&public["ended_ns"])
}

pub(super) fn legacy(body: &Value) -> Result<()> {
    ensure!(body["review"].get("accepted").is_none());
    ensure!(commands(&body["evidence"], false)? <= ns(&body["ended_ns"])?);
    Ok(())
}

pub(in crate::trial) fn host_review(review: &Value, evidence: &Value) -> Result<()> {
    let material = &review["material"];
    ensure!(
        material["version"] == 1
            && review["accepted"].is_boolean()
            && material["thread"] == review["thread"]
            && commands(evidence, true)? <= ns(&review["started_ns"])?
            && ns(&review["started_ns"])? <= ns(&review["ended_ns"])?
            && material["diff_ref"] == evidence[0]["output_sha256"],
        "复核材料缺失或越序"
    );
    for key in [
        "candidate_ref",
        "baseline_ref",
        "public_ref",
        "contract_ref",
        "permit_ref",
        "prompt_ref",
    ] {
        ensure!(hash_field(&material[key]), "复核摘要无效");
    }
    for key in ["thread", "invocation_id", "call_id", "operation_id"] {
        ensure!(
            material[key].as_str().is_some_and(|s| !s.is_empty()),
            "复核归属缺失"
        );
    }
    Ok(())
}

pub(super) fn check_turns(body: &Value) -> Result<()> {
    let review = &body["review"];
    let material = &review["material"];
    for key in [
        "candidate_ref",
        "baseline_ref",
        "public_ref",
        "contract_ref",
        "permit_ref",
        "call_id",
        "operation_id",
    ] {
        ensure!(material[key] == body["writer"][key], "复核材料与作者不符");
    }
    ensure!(
        material["invocation_id"] == body["bridge"]["invocation_id"]
            && body["ack"] == review["accepted"]
            && ns(&review["ended_ns"])? <= ns(&body["ended_ns"])?,
        "复核会话与投递不符"
    );
    // Token snapshots use millisecond precision. Each side of the boundary
    // must balance independently. Host checks consume no model tokens.
    let rows = body["leader_stages"]
        .as_array()
        .context("缺少主控分项计量")?;
    let split = usize::try_from(ns(&body["dispatch_stage_count"])?)?;
    ensure!(split > 0 && split < rows.len());
    let (sender, receiver) = rows.split_at(split);
    for (stages, turn, start, end, sent) in [
        (
            sender,
            &body["dispatch"],
            &body["started_ns"],
            &body["claimed_ns"],
            true,
        ),
        (
            receiver,
            review,
            &review["started_ns"],
            &review["ended_ns"],
            false,
        ),
    ] {
        let mut at = ns(start)? / 1_000_000;
        let mut actions = Vec::new();
        for row in stages {
            let next = ns(&row["at_ns"])? / 1_000_000;
            ensure!(at <= next && next <= ns(end)? / 1_000_000);
            at = next;
            ensure!(ns(&row["cached_input_tokens"])? <= ns(&row["input_tokens"])?);
            for action in row["stage"].as_str().context("分项缺失")?.split('+') {
                if action != "other" && !(sent && action == "discovery") {
                    actions.push(action);
                }
            }
        }
        ensure!(if sent {
            actions == ["delegate"] || actions == ["delegate", "final"]
        } else {
            actions == ["final"]
        });
        for key in ["input_tokens", "output_tokens", "cached_input_tokens"] {
            let total = stages
                .iter()
                .try_fold(0u64, |n, row| n.checked_add(row[key].as_u64()?));
            ensure!(
                total.is_some() && total == turn["usage"][key].as_u64(),
                "分项计量不符"
            );
        }
    }
    Ok(())
}
