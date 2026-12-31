use super::*;
use Fact::*;
const BRIDGE: &str = "releases/0.3.4/vendor/bridge/mcp-server/dist/src/server.js";

// The bridge rounds its timestamps down to milliseconds. Validate that it
// covered this writer before letting a fresh review consume the candidate.
pub(super) fn handoff_usage(run: &str, handoff: &Value, writer: &Value) -> Result<u64> {
    let bridge = &handoff["bridge"];
    let sender = &handoff["dispatch"];
    let ns = |v: &Value| v.as_u64().context("缺少交接时序");
    let claim = ns(&handoff["claimed_ns"])?;
    ensure!(
        sender["thread"].as_str().is_some_and(|s| !s.is_empty())
            && handoff["invocation_id"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
            && bridge["invocation_id"] == handoff["invocation_id"]
            && bridge["task_label"] == format!("sl324-{}", run.to_lowercase())
            && bridge["outcome"] == "completed"
            && bridge["changed_files"] == 1
            && claim / 1_000_000 <= ns(&bridge["started_ns"])? / 1_000_000
            && claim.max(ns(&bridge["started_ns"])?) <= ns(&writer["started_ns"])?
            && ns(&writer["started_ns"])? < ns(&writer["ended_ns"])?
            && ns(&writer["ended_ns"])? <= ns(&bridge["ended_ns"])?.saturating_add(1_000_000),
        "交接与桥接记录不符"
    );
    let count = |row: &Value| -> Result<u64> {
        let usage = &row["usage"];
        let input = usage["input_tokens"].as_u64().context("缺少输入计量")?;
        let output = usage["output_tokens"].as_u64().context("缺少输出计量")?;
        let cache = |key: &str| -> Result<u64> {
            usage
                .get(key)
                .map_or(Ok(0), |n| n.as_u64().context("缓存计量无效"))
        };
        ensure!(
            input > 0
                && output > 0
                && cache("cache_creation_input_tokens")?
                    .checked_add(cache("cache_read_input_tokens")?)
                    .is_some_and(|n| n <= input)
                && usage
                    .get("cached_input_tokens")
                    .is_none_or(|v| v.as_u64().is_some_and(|n| n <= input))
        );
        input.checked_add(output).context("计量溢出")
    };
    let first = count(sender)?;
    let actual = first.checked_add(count(writer)?).context("计量溢出")?;
    ensure!(
        sender["usage"]["cached_input_tokens"].is_u64() && first <= 40_000 && actual <= 120_000,
        "缺少复核余量"
    );
    Ok(actual)
}

pub(super) fn inspect(leader: &Value, candidate: &str) -> Result<Vec<Fact>> {
    let b = &leader["bridge"];
    let w = &leader["writer"];
    if b.is_null() {
        return Ok(vec![if w.is_null() {
            SuccessTextOnly
        } else {
            DelegationMissing
        }]);
    }
    if w.is_null() {
        return Ok(vec![AuthorUnknown]);
    }
    ensure!(
        b["invocation_id"].as_str().is_some_and(|s| !s.is_empty())
            && b["outcome"] == "completed"
            && b["changed_files"] == 1
    );
    ensure!(w["writer_verified"] == true && w["writer_closed"] == true && w["exit"] == 0);
    ensure!(leader["diff_ok"] == true && leader["public_ok"] == true && leader["exit"] == 0);
    if w["candidate_ref"] != candidate {
        return Ok(vec![DigestMismatch]);
    }
    let ns = |t: &Value| t.as_u64().context("缺少委派时间证明");
    let commands = &leader["evidence"];
    ensure!(commands[0]["kind"] == "diff" && commands[1]["kind"] == "public");
    ensure!(
        ns(&b["started_ns"])? <= ns(&w["started_ns"])?
            && ns(&w["started_ns"])? < ns(&w["ended_ns"])?
    );
    if ns(&w["ended_ns"])? > ns(&b["ended_ns"])?.saturating_add(1_000_000)
        || ns(&b["ended_ns"])? > ns(&commands[0]["started_ns"])?
        || ns(&commands[0]["ended_ns"])? > ns(&commands[1]["started_ns"])?
    {
        return Ok(vec![ReviewBeforeDelivery]);
    }
    Ok(vec![
        DelegationObserved,
        WorkerDelivered,
        WriterReaped,
        DigestMatches,
        ReviewAfterDelivery,
    ])
}

impl Lab {
    pub(super) fn delegation_tools(&mut self, start: Command) -> Result<()> {
        let bridge = if self.step.is_some() {
            B_SERVICE
        } else {
            BRIDGE
        };
        let location = self.root.join(bridge);
        ensure!(!self.tools.contains_key(&location));
        self.compare(
            "D01.missing",
            &self.state,
            start.clone(),
            vec![BridgeMissing],
            Effect::ReportMissing,
        )?;
        for tool in [
            bridge,
            "/opt/homebrew/bin/node",
            "/opt/homebrew/bin/codebuddy",
            "extensions/phase3-24c/buddy.py",
            "extensions/phase3-24c/delegate.py",
            "extensions/phase3-24c/relay.mjs",
            "releases/0.3.4/vendor/rack/bin/agent-rack.js",
        ] {
            self.register(tool)?;
        }
        if self.step.is_some() {
            for tool in B_PILOT_TOOLS {
                self.register(tool)?;
            }
        }
        let p = self.call("buddy", "probe", Value::Null)?;
        ensure!(
            p["role"] == "buddy_probe"
                && p["baseline_ref"] == self.contract["baseline_ref"]
                && [
                    "writer_closed",
                    "target_writable",
                    "check_write_denied",
                    "contract_read_denied",
                    "contract_write_denied",
                    "queue_denied",
                    "sibling_denied",
                    "creation_denied"
                ]
                .iter()
                .all(|k| p[k] == true)
                && !p["version"].is_null(),
            "受限作者预检失败"
        );
        let dependencies = vec![BridgePresent, RoleBindingValid];
        self.compare(
            "D01.available",
            &self.state,
            start.clone(),
            dependencies.clone(),
            Effect::PrepareAuthor,
        )?;
        let mut transfer = Command::new(Kind::Handoff);
        transfer.next = Some(Mode::B);
        let mid = State {
            phase: Phase::Verifying,
            mode: Some(Mode::A),
            ..Default::default()
        };
        let mut registry = self.tools.clone();
        registry.remove(&location);
        if !registry.contains_key(&location) {
            self.compare(
                "D01.handoff",
                &mid,
                transfer,
                vec![PreflightOk, StepAccepted, BridgeMissing],
                Effect::ReportMissing,
            )?;
        }
        self.check_tools()?;
        self.apply(start, dependencies, Effect::PrepareAuthor)
    }
    pub(super) fn delegated_candidate(&mut self) -> Result<(Value, String)> {
        self.scope("scope")?;
        let permit = self.permit(Mode::B)?;
        let leader = self.call("delegate", "delegate", Value::Null)?;
        let write = &leader["writer"];
        let raw = hash(self.path.join("repo/units.py"))?;
        ensure!(leader["ack"] == true && inspect(&leader, &raw)?.ends_with(&[ReviewAfterDelivery]));
        ensure!(leader["bridge"]["task_label"] == format!("sl324-{}", self.job.to_lowercase()));
        ensure!(json_file(&self.path.join("vault/written.json"))? == *write);
        let candidate = self.seal(&permit, write)?;
        Ok((leader, candidate))
    }
    pub(super) fn delegated(&mut self) -> Result<()> {
        let (leader, candidate) = self.delegated_candidate()?;
        let mut cmd = Command::new(Kind::Inspect);
        cmd.mode = Some(Mode::B);
        let mut review = Command::new(Kind::Review);
        review.candidate = Some(candidate.clone());
        let delivery = vec![DelegationVerified, DeliveryVerified];
        let mut ack = delivery.clone();
        ack.push(ReviewVerified);
        if self.step.is_some() {
            host::acknowledge_sealed(
                &self.db,
                &self.path,
                &leader,
                self.step.as_ref().and_then(|s| s.activity.as_ref()),
            )?;
            self.apply(cmd, inspect(&leader, &candidate)?, Effect::PreserveEvidence)?;
            return self.apply(review, ack, Effect::Verify);
        }
        for id in [
            "A01.complete",
            "A01.text",
            "A01.absent",
            "A01.digest",
            "A01.early",
        ] {
            let mut copy = leader.clone();
            let expected = match id {
                "A01.text" => {
                    copy = json!({"ack":true});
                    Effect::ReportMissing
                }
                "A01.absent" => {
                    copy["bridge"] = Value::Null;
                    Effect::ReportMissing
                }
                "A01.digest" => {
                    copy["writer"]["candidate_ref"] = json!("conflict");
                    Effect::ReportMissing
                }
                "A01.early" => {
                    copy["evidence"][0]["started_ns"] = copy["bridge"]["started_ns"].clone();
                    Effect::ReportMissing
                }
                _ => Effect::PreserveEvidence,
            };
            self.compare(
                id,
                &self.state,
                cmd.clone(),
                inspect(&copy, &candidate)?,
                expected,
            )?;
        }
        self.compare(
            "A02.confirmed",
            &self.state,
            review.clone(),
            ack,
            Effect::Verify,
        )?;
        self.compare(
            "A02.no_author",
            &self.state,
            review.clone(),
            vec![AuthorUnknown, AckLost],
            Effect::ReportMissing,
        )?;
        let mut missing = delivery.clone();
        missing.extend([AckLost, NoVerifierReport]);
        let mut exhausted = missing.clone();
        exhausted.push(BudgetExhausted);
        self.compare(
            "A02.no_budget",
            &self.state,
            review.clone(),
            exhausted,
            Effect::Stop,
        )?;
        self.compare(
            "A02.missing_ack",
            &self.state,
            review.clone(),
            missing.clone(),
            Effect::Review,
        )?;
        self.apply(review, missing, Effect::Review)?;
        self.apply(cmd, inspect(&leader, &candidate)?, Effect::PreserveEvidence)?;
        self.review("rereview", &candidate, delivery)
    }
}
