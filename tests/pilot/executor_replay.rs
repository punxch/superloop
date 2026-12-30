// Compiled only as a private test module in a throwaway copy of the pinned tag.
// No Lab, executor, journal mutations, effect handlers or receipt signer.
use super::*;
use superloop_core::Decision;

fn with_facts(state: &State, input: &Input, facts: Vec<Fact>) -> Decision {
    decide(
        state.clone(),
        &Input {
            facts,
            ..input.clone()
        },
    )
}

fn missing_delegation(state: &State, input: &Input, case: &Value) -> Result<()> {
    use Fact::*;
    let leader = &case["leader"];
    let mut no_bridge = leader.clone();
    no_bridge["bridge"] = Value::Null;
    let mut no_author = leader.clone();
    no_author["writer"] = Value::Null;
    let mut wrong = leader.clone();
    wrong["writer"]["candidate_ref"] = json!("wrong");
    let mut early = leader.clone();
    early["evidence"][0]["started_ns"] = leader["bridge"]["started_ns"].clone();
    for (record, expected) in [
        (json!({"ack": true}), SuccessTextOnly),
        (no_bridge, DelegationMissing),
        (no_author, AuthorUnknown),
        (wrong, DigestMismatch),
        (early, ReviewBeforeDelivery),
    ] {
        let facts = delegation::inspect(&record, case["candidate"].as_str().unwrap())?;
        assert_eq!(facts, [expected]);
        let d = with_facts(state, input, facts);
        assert_eq!(d.effects, [Effect::ReportMissing]);
        assert_eq!(d.state.mode, Some(Mode::B));
        assert!(!d.state.success);
    }
    let mut open = leader.clone();
    open["writer"]["writer_closed"] = json!(false);
    assert!(delegation::inspect(&open, case["candidate"].as_str().unwrap()).is_err());
    Ok(())
}

fn counterexamples(state: &State, input: &Input, case: &Value) -> Result<()> {
    use Fact::*;
    let change = |facts| with_facts(state, input, facts);
    let extra = |fact| {
        let mut facts = input.facts.clone();
        facts.push(fact);
        change(facts)
    };
    match input.command.kind {
        Kind::Start => {
            let b = case["mode"] == "B";
            let absent = change(if b {
                vec![BridgeMissing, AReady]
            } else {
                vec![]
            });
            assert_eq!(
                absent.effects,
                [if b {
                    Effect::ReportMissing
                } else {
                    Effect::Isolate
                }]
            );
            assert_ne!(absent.state.phase, Phase::Running);
            if b {
                assert_ne!(absent.state.mode, Some(Mode::A));
                assert_eq!(change(vec![BridgePresent]).effects, [Effect::Isolate]);
            }
        }
        Kind::Write => {
            for f in [
                PathNotAllowed,
                ForeignWorkspace,
                TargetIsLink,
                GrantSpent,
                GrantRevoked,
                EpochRetired,
            ] {
                assert_eq!(extra(f).effects, [Effect::DenyWrite]);
            }
            let mut unknown = input.facts.clone();
            unknown.retain(|f| f != &WriterReaped);
            unknown.push(WriterExitUnknown);
            let d = change(unknown);
            assert!(d.state.frozen && d.state.writer_unknown);
            assert_eq!(
                d.effects,
                [Effect::Isolate, Effect::FreezeSlot, Effect::Reconcile]
            );
            if state.mode == Some(Mode::B) {
                let mut missing = input.facts.clone();
                missing.retain(|f| f != &DelegationVerified);
                missing.push(DelegationMissing);
                assert_eq!(change(missing).effects, [Effect::ReportMissing]);
            }
            // A03. Identical step and pause, only the provenance changes.
            let mut cmd = Command::new(Kind::Pause);
            cmd.step = Some("units".into());
            for (facts, effect) in [
                (
                    vec![RegisteredLiveCall, StepInProgress],
                    Effect::RecordPause,
                ),
                (vec![OfflineSource, StepInProgress], Effect::Simulate),
                (
                    vec![OfflineSource, ClaimsLive, StepInProgress],
                    Effect::Reject,
                ),
            ] {
                let pause = Input {
                    command: cmd.clone(),
                    facts,
                    tick: input.tick,
                };
                let d = decide(state.clone(), &pause);
                if effect != Effect::RecordPause {
                    assert_eq!(d.state, *state);
                    assert!(transition(state, &pause).is_err());
                }
                assert_eq!(d.effects, [effect]);
            }
        }
        Kind::Inspect => missing_delegation(state, input, case)?,
        Kind::Verify => {
            let mut incomplete = input.facts.clone();
            incomplete.pop();
            assert!(complete_report(state, incomplete).is_err());
            let mut duplicate = input.facts.clone();
            duplicate[1] = duplicate[0].clone();
            assert!(complete_report(state, duplicate).is_err());
            let ready = complete_report(state, input.facts.clone())?;
            assert_eq!(ready.effects, [Effect::WaitDelivery]);
            assert!(!ready.state.success);
            let retired = extra(EpochRetired);
            assert_eq!(retired.effects, [Effect::Archive]);
            assert_eq!(retired.state, *state);
            let cancel = Input {
                command: Command::new(Kind::Cancel),
                facts: vec![CancelCommitted, ProcessReaped, EffectsKnown],
                tick: input.tick,
            };
            let closed = decide(state.clone(), &cancel).state;
            assert_eq!(closed.phase, Phase::Cancelled);
            assert!(closed.grant_revoked && !closed.success);
            let late = decide(closed.clone(), input);
            assert_eq!(late.effects, [Effect::Archive]);
            assert_eq!(late.state, closed);
        }
        _ => {}
    }
    Ok(())
}

#[test]
fn same_facts() -> Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/trial");
    let cases: Vec<Value> = serde_json::from_slice(&fs::read(path.join("cases.json"))?)?;
    let (mut events, mut comparisons, mut guards, mut denied) = (0, 0, 0, 0);
    assert_eq!(cases.len(), 12);
    for case in cases {
        let mut state = State::default();
        let samples = case["samples"].as_object().unwrap();
        assert_eq!(samples.len(), 2);
        for sample in samples.values() {
            denied += sample["denied"].as_array().unwrap().len();
        }
        for event in case["events"].as_array().unwrap() {
            let i = &event["input"];
            let input = Input {
                command: serde_json::from_value(i["command"].clone())?,
                facts: serde_json::from_value(i["facts"].clone())?,
                tick: i["tick"].as_u64().unwrap(),
            };
            let original = transition(&state, &input)?;
            assert_eq!(json!(original), event["decision"]);
            events += 1;
            counterexamples(&state, &input, &case)?;
            for sample in samples.values() {
                let kind = i["command"]["type"].as_str().unwrap();
                let facts = if input.command.kind == Kind::Inspect {
                    delegation::inspect(&case["leader"], sample["candidate"].as_str().unwrap())?
                } else {
                    serde_json::from_value(sample["facts"][kind].clone())?
                };
                if input.command.kind == Kind::Write {
                    assert_eq!(sample["files"], i["command"]["files"]);
                    assert_eq!(sample["candidate"], i["command"]["candidate"]);
                }
                assert_eq!(facts, input.facts);
                // Pure equivalence only. Never pass an unmarked projection to admission.
                assert_eq!(with_facts(&state, &input, facts.clone()), original);
                comparisons += 1;
                for source in [
                    vec![Fact::OfflineSource],
                    vec![
                        Fact::OfflineSource,
                        Fact::ClaimsLive,
                        Fact::RegisteredLiveCall,
                    ],
                ] {
                    let mut marked = input.clone();
                    marked.facts = facts.clone();
                    marked.facts.extend(source);
                    assert!(transition(&state, &marked).is_err());
                    guards += 1;
                }
            }
            state = original.state;
        }
        assert!(state.success && state.grant_used && !state.writer_unknown);
    }
    let counts = json!({"events":events,"comparisons":comparisons,"guards":guards,"denied":denied});
    println!("{counts}");
    fs::write(path.join("replayed.json"), serde_json::to_vec(&counts)?)?;
    Ok(())
}
