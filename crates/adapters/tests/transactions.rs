use anyhow::Result;
use superloop_adapters::{Scratch, Simulation};
use superloop_app::{Action, StateStore, apply, dispatch};
use superloop_core::{Command, Effect, Fact, Input, Kind, Mode, Phase, State, decide};

fn start() -> Input {
    let mut c = Command::new(Kind::Start);
    c.mode = Some(Mode::A);
    Input {
        command: c,
        tick: 1,
        facts: vec![Fact::AReady],
    }
}

#[test]
fn only_committed_intents_can_be_dispatched_once() -> Result<()> {
    let state = State {
        phase: Phase::Preparing,
        ..State::default()
    };
    let mut db = Scratch::new(&state)?;
    let d = decide(state, &start());
    let actions = Action::scheduled(&d, 1);
    let mut sim = Simulation::default();
    assert!(!db.claim(&actions[0])?);
    assert!(db.commit(0, &start(), &d, &actions)?);
    let mut db = db.reopen()?;
    assert!(!db.commit(0, &start(), &d, &actions)?);
    assert_eq!(dispatch(&mut db, &mut sim)?, actions);
    assert_eq!(sim.authors.len(), 1);
    let mut db = db.reopen()?;
    assert!(dispatch(&mut db, &mut sim)?.is_empty());
    assert_eq!(sim.authors.len(), 1);
    db.check()
}

#[test]
fn committed_cancel_invalidates_unclaimed_author() -> Result<()> {
    let state = State {
        phase: Phase::Preparing,
        ..State::default()
    };
    let mut db = Scratch::new(&state)?;
    let d = decide(state, &start());
    let pending = Action::scheduled(&d, 1);
    db.commit(0, &start(), &d, &pending)?;
    let mut sim = Simulation::default();
    let cancel = Input {
        command: Command::new(Kind::Cancel),
        facts: vec![Fact::CancelCommitted, Fact::ProcessAlive],
        tick: 2,
    };
    let card = apply(&mut db, &mut sim, &cancel)?;
    assert_eq!(card.snapshot.state.phase, Phase::Cancelling);
    assert!(!db.claim(&pending[0])?);
    assert_eq!(card.dispatched[0].effect, Effect::Reap);
    assert!(sim.authors.is_empty());
    Ok(())
}

#[test]
fn unknown_start_is_never_blindly_retried() -> Result<()> {
    let state = State {
        phase: Phase::Preparing,
        ..State::default()
    };
    let mut db = Scratch::new(&state)?;
    let d = decide(state, &start());
    let actions = Action::scheduled(&d, 1);
    db.commit(0, &start(), &d, &actions)?;
    assert!(db.claim(&actions[0])?);
    let mut db = db.reopen()?;
    assert!(!db.claim(&actions[0])?);
    assert!(dispatch(&mut db, &mut Simulation::default())?.is_empty());
    db.check()
}

#[test]
fn duplicate_receipt_rolls_back_entire_commit() -> Result<()> {
    let initial = State {
        accepted: 1,
        phase: Phase::Succeeded,
        success: true,
        ..State::default()
    };
    let mut db = Scratch::new(&initial)?;
    let original = db.load()?;
    let mut invalid = initial;
    invalid.accepted += 1;
    let d = invalid.result(
        "duplicate",
        &[Effect::AcceptStep, Effect::Finish],
        "fault injection",
    );
    let err = db.commit(0, &start(), &d, &[]).unwrap_err();
    assert!(err.to_string().contains("simulated_receipts.job_id"));
    let db = db.reopen()?;
    assert_eq!(db.load()?, original);
    db.check()
}

#[test]
fn concurrent_replays_have_separate_databases_and_read_only_cards() -> Result<()> {
    let s = State {
        phase: Phase::Preparing,
        ..State::default()
    };
    let mut a = Scratch::new(&s)?;
    let b = Scratch::new(&s)?;
    let original = b.load()?;
    let mut sim = Simulation::default();
    let first = apply(&mut a, &mut sim, &start())?;
    let query = Input {
        command: Command::new(Kind::Query),
        facts: vec![],
        tick: 2,
    };
    let view = apply(&mut a, &mut sim, &query)?;
    assert_eq!(first.snapshot, view.snapshot);
    assert_eq!(first.card, view.card);
    assert!(view.dispatched.is_empty());
    assert_eq!(sim.authors.len(), 1);
    assert_eq!(b.load()?, original);
    Ok(())
}
#[test]
fn recorded_completion_does_not_launch_a_second_review_or_reverification() -> Result<()> {
    use Fact::*;
    let state = State {
        phase: Phase::Reviewing,
        candidate: Some("sealed".into()),
        contract: Some("fixed".into()),
        mode: Some(Mode::B),
        ..State::default()
    };
    let mut review = Command::new(Kind::Review);
    review.candidate = state.candidate.clone();
    let mut db = Scratch::new(&state)?;
    let mut sim = Simulation::default();
    let observed = Input {
        command: review,
        facts: vec![
            DelegationVerified,
            DeliveryVerified,
            AckLost,
            NoVerifierReport,
            ReadonlyReviewOk,
        ],
        tick: 5,
    };
    let card = apply(&mut db, &mut sim, &observed)?;
    assert_eq!(
        card.effects,
        [Effect::ReadOnly, Effect::Review, Effect::Verify]
    );
    assert!(sim.reviews.is_empty());
    assert_eq!(sim.verifications.len(), 1);
    let mut reverify = Command::new(Kind::Reverify);
    reverify.candidate = state.candidate;
    reverify.contract = state.contract;
    reverify.epoch = Some(state.epoch);
    let completed = Input {
        command: reverify,
        facts: vec![
            VerifierExited,
            EnvironmentMatches,
            NewOperationRegistered,
            NewReportPass,
        ],
        tick: 9,
    };
    let mut db = db.reopen()?;
    let done = apply(&mut db, &mut sim, &completed)?;
    assert_eq!(done.effects, [Effect::Reverify, Effect::AcceptStep]);
    assert!(done.dispatched.is_empty());
    assert_eq!(sim.verifications.len(), 1);
    assert!(sim.authors.is_empty());
    assert_eq!((done.snapshot.proofs, done.snapshot.receipts), (1, 0));
    Ok(())
}
