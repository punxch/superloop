use anyhow::Result;
use serde_json::Value;
use std::{fs, path::Path};
use superloop_app::{
    desk::Book,
    trial::{transition, verification},
};
use superloop_contracts::trial::{Binding, Report};
use superloop_core::{Command, Effect, Input, Kind, State};

fn read(path: &str) -> Result<Value> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../archive/phase3-26/window");
    Ok(serde_json::from_slice(&fs::read(root.join(path))?)?)
}

#[test]
#[ignore = "requires local phase3-26 archive"]
fn old_report_cannot_replace_the_new_operation() -> Result<()> {
    let queue = read("queue.json")?;
    let run = queue["proofs"][0]["run"].as_str().unwrap();
    let original: Report =
        serde_json::from_value(read(&format!("runs/{run}/vault/report.isolated"))?)?;
    let step = read(&format!("runs/{run}/evidence.json"))?;
    let registrations: Vec<_> = step["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e.get("registration").is_some())
        .collect();
    let previous: Binding = serde_json::from_value(registrations[0]["registration"].clone())?;
    let current: Binding = serde_json::from_value(registrations[1]["registration"].clone())?;
    let generation = registrations[0]["verification"].as_u64().unwrap();
    let state: State =
        serde_json::from_value(read("R01.uncommitted.json")?["decision"]["state"].clone())?;
    assert_eq!(state.verification, generation + 1);
    assert_eq!(previous.candidate_ref, current.candidate_ref);
    assert_eq!(previous.contract_ref, current.contract_ref);
    assert_ne!(previous.operation_id, current.operation_id);
    assert_ne!(previous.call_id, current.call_id);
    let env = registrations[1]["environment_ref"].as_str().unwrap();
    assert!(original.facts(&current, env, state.verification).is_err());
    let report = Input {
        command: verification(&state, Kind::Verify),
        facts: original.facts(&previous, env, generation)?,
        tick: 11,
    };
    for _ in 0..2 {
        let d = transition(&state, &report)?;
        assert_eq!(d.state, state);
        assert_eq!(d.effects, [Effect::Archive]);
    }
    Ok(())
}

#[test]
#[ignore = "requires local phase3-26 archive"]
fn repeated_recovery_only_rebuilds_view_and_frozen_queue_stays_closed() -> Result<()> {
    use superloop_core::Fact::*;
    let queue = read("queue.json")?;
    let mut book: Book = serde_json::from_value(
        queue["events"].as_array().unwrap().last().unwrap()["snapshot"].clone(),
    )?;
    let before = serde_json::to_value(&book)?;
    let input = Input {
        command: Command::new(Kind::Recover),
        facts: vec![SuccessCommittedBeforeRestart, CardMissing],
        tick: book.seq + 1,
    };
    for _ in 0..2 {
        let s = &book.jobs["J001"].state;
        let d = transition(s, &input)?;
        assert_eq!(&d.state, s);
        assert_eq!(d.effects, [Effect::RebuildCard]);
        let tools = superloop_app::desk::Ready {
            a: true,
            b: true,
            corrupt: Vec::new(),
        };
        assert!(book.claim("new", &tools).is_none());
        assert_eq!(serde_json::to_value(&book)?, before);
    }
    Ok(())
}

#[test]
#[ignore = "requires local phase3-26 archive"]
fn stale_author_and_finish_after_recovery_do_not_mutate_the_commit() -> Result<()> {
    let queue = read("queue.json")?;
    let state: State = serde_json::from_value(queue["jobs"][0]["state"]["state"].clone())?;
    assert!(state.success && state.accepted == 1);
    for kind in [Kind::Write, Kind::Finish, Kind::Verify, Kind::Deliver] {
        let mut cmd = Command::new(kind);
        cmd.epoch = Some(state.epoch.saturating_sub(1));
        cmd.candidate = state.candidate.clone();
        cmd.contract = state.contract.clone();
        let d = transition(
            &state,
            &Input {
                command: cmd,
                facts: vec![],
                tick: 101,
            },
        )?;
        assert_eq!(d.effects, [Effect::Archive]);
        assert_eq!(d.state, state);
    }
    Ok(())
}
