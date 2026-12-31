//! One temporary queue and the real private Rack transport. No service or model.
use super::*;
use crate::trial::offline;

const WINDOW: &str = "P0000000001";

fn publish(store: &Store, dir: &Path, trace: &Recorder) -> Result<Value> {
    let before = (store.db.total_changes(), json!(store.book));
    pilot::publish(store, dir, true, Some(trace))?;
    let status: Value = serde_json::from_slice(&fs::read(dir.join("status.json"))?)?;
    let tray: Value = serde_json::from_slice(&fs::read(dir.join("monitor.json"))?)?;
    assert_eq!(status["card"], pilot_card(store, true)?);
    assert_eq!(tray["seq"], status["book"]["seq"]);
    assert_eq!(
        tray["task"]["receipt"],
        store.book.jobs["J001"].receipt.is_some()
    );
    assert_eq!(
        tray["task"]["phase"],
        json!(store.book.jobs["J001"].state.phase)
    );
    for secret in [
        "private",
        "units.py",
        "workbuddy",
        "candidate_ref",
        "invocation",
        "SL324",
        "permit",
    ] {
        assert!(!tray.to_string().contains(secret));
    }
    assert_eq!(before, (store.db.total_changes(), json!(store.book)));
    Ok(tray["task"].clone())
}

#[test]
fn scoped_supervisor_publishes_a_receipt_only_after_independent_checks() -> Result<()> {
    for scenario in [
        "pass",
        "inject",
        "missing-meter",
        "public-fail",
        "private-fail",
    ] {
        run_scenario(scenario).with_context(|| format!("offline scenario {scenario}"))?;
    }
    Ok(())
}

fn run_scenario(scenario: &str) -> Result<()> {
    let work = offline::workspace()?;
    let dir = work.path();
    fs::create_dir(dir.join("cards"))?;
    let mut store = Store::open(&dir.join("queue.sqlite3"), WINDOW.into())?;
    let ready = Ready {
        a: true,
        b: true,
        corrupt: vec![],
    };
    let request: Request = serde_json::from_value(json!({
        "protocol_version":1, "window":WINDOW, "request_id":"first", "session":"pilot",
        "op":{"type":"submit","order":{"name":"private","text":"private","mode":"B","steps":[{"limit":9}]}}
    }))?;
    let accepted = store.accept("first.txt", request.clone(), &ready)?;
    assert_eq!(accepted.jobs, ["J001"]);
    assert_eq!(store.accept("duplicate.txt", request, &ready)?, accepted);
    let mut next = store.book.clone();
    let flight = next.claim(WINDOW, &ready).context("not claimed")?;
    assert!(next.claim(WINDOW, &ready).is_none());
    store.commit("claim", json!(flight), next)?;
    let path = dir.join(&flight.run);
    fs::create_dir(&path)?;
    if scenario != "pass" {
        File::create_new(path.join(scenario))?;
    }
    let trace = Recorder::new(&flight.run);
    let dispatch = offline::transport(&path, &trace);
    if matches!(scenario, "inject" | "missing-meter" | "public-fail") {
        assert!(dispatch.is_err(), "{scenario} allowed a review to advance");
        let mut next = store.book.clone();
        next.isolate("待核对");
        trace.finish();
        store.commit("finish", json!({"status":"error"}), next)?;
        let task = publish(&store, dir, &trace)?;
        let activity = &task["activity"];
        assert_eq!(task["receipt"], false);
        assert!(store.book.frozen && store.book.jobs["J001"].proofs.is_empty());
        assert!(!path.join("sealed").exists());
        assert_eq!(
            path.join("vault/review-intent.json").exists(),
            scenario != "public-fail"
        );
        if scenario == "inject" {
            assert_eq!(activity["delivery"]["review"], false);
            assert_eq!(activity["held_tokens"], 0);
            assert_eq!(
                activity["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|e| e["tokens"].as_u64())
                    .sum::<u64>(),
                29
            );
        } else {
            assert_eq!(activity["delivery"]["state"], "uncertain");
            assert_eq!(activity["held_tokens"], 200_000);
        }
        return Ok(());
    }
    let body = dispatch?;
    let mut next = store.book.clone();
    next.progress(&flight.run, Phase::Reviewing, None)?;
    store.commit(
        "progress",
        json!({"run":flight.run,"phase":Phase::Reviewing}),
        next,
    )?;
    let task = publish(&store, dir, &trace)?;
    assert_eq!(task["activity"]["delivery"]["review"], true);
    assert_eq!(task["receipt"], false);
    let mut next = store.book.clone();
    let proof = &body["review"]["material"];
    next.progress(
        &flight.run,
        Phase::Verifying,
        Some((
            field(proof, "contract_ref")?,
            field(proof, "candidate_ref")?,
        )),
    )?;
    store.commit(
        "progress",
        json!({"run":flight.run,"phase":Phase::Verifying}),
        next,
    )?;
    let result = offline::acceptance(&path, &trace, &body)?;
    let mut next = store.book.clone();
    if scenario == "private-fail" {
        assert_eq!(result["checks"][1], json!({"id":"private","status":"FAIL"}));
        assert!(finish_in(&mut next, &result, dir).is_err());
        let mut next = store.book.clone();
        next.isolate("独立验收失败");
        trace.finish();
        store.commit("finish", json!({"status":"error"}), next)?;
        let task = publish(&store, dir, &trace)?;
        assert_eq!(task["activity"]["delivery"]["review"], true);
        assert_eq!(task["receipt"], false);
        assert_eq!(
            store
                .db
                .query_row("SELECT count(*) FROM receipts", [], |r| r.get::<_, i64>(0))?,
            0
        );
        return Ok(());
    }
    finish_in(&mut next, &result, dir)?;
    trace.finish();
    store.commit("finish", result.clone(), next)?;
    assert!(finish_in(&mut store.book, &result, dir).is_err());
    let task = publish(&store, dir, &trace)?;
    assert_eq!(task["receipt"], true);
    assert_eq!(task["settled_tokens"], 29);
    assert_eq!(
        task["activity"]["events"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["stage"],
        "verify"
    );
    assert_eq!(
        store.book.jobs["J001"].proofs[0].candidate,
        proof["candidate_ref"]
    );
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM receipts", [], |r| r.get::<_, i64>(0))?,
        1
    );
    Ok(())
}
