use super::*;
use serde_json::json;

fn binding() -> Binding {
    Binding {
        run: "R1-component".into(),
        project_run: Some("R1".into()),
        epoch: 1,
        operation: "R1-component-op-7".into(),
        call: "R1-component-call-7".into(),
        permit_ref: "a".repeat(64),
        contract_ref: "b".repeat(64),
        invocation: "bridge-id".into(),
        candidate_ref: "c".repeat(64),
        completion_ref: "d".repeat(64),
    }
}

#[test]
fn duplicate_exit_preserves_the_only_claim_and_public_view() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("supervisor.sqlite3");
    let owner = Connection::open(&file)?;
    let other = Connection::open(&file)?;
    let key = binding();
    setup(&owner)?;
    register(&owner, &key)?;
    assert_eq!(snapshot(&other)?.unwrap().state, State::Pending);
    claim(&owner, &key, 1)?;
    register(&other, &key)?;
    assert!(claim(&other, &key, 1).is_err());
    assert_eq!(
        serde_json::to_value(snapshot(&other)?)?,
        json!({"state":"claimed","review":null,"reason":null,"version":2})
    );
    Ok(())
}

fn pending() -> Result<(Connection, Binding)> {
    let db = Connection::open_in_memory()?;
    let key = binding();
    setup(&db)?;
    register(&db, &key)?;
    Ok((db, key))
}

#[test]
fn only_a_claimed_delivery_can_start_once_and_progress_is_not_receipt() -> Result<()> {
    let (db, key) = pending()?;
    assert!(intent(&db, &key, 1).is_err());
    claim(&db, &key, 1)?;
    assert!(delivered(&db, &key, 1).is_err());
    intent(&db, &key, 1)?;
    assert!(intent(&db, &key, 1).is_err());
    assert_eq!(snapshot(&db)?.unwrap().state, State::Claimed);
    delivered(&db, &key, 1)?;
    assert_eq!(snapshot(&db)?.unwrap().state, State::Delivered);
    assert_eq!(snapshot(&db)?.unwrap().review, None);
    Ok(())
}

#[test]
fn terminal_evidence_can_acknowledge_a_rejection_without_passing_review() -> Result<()> {
    for passed in [false, true] {
        let (db, key) = pending()?;
        claim(&db, &key, 1)?;
        assert!(acknowledge(&db, &key, 1, passed).is_err());
        intent(&db, &key, 1)?;
        if passed {
            delivered(&db, &key, 1)?;
        }
        acknowledge(&db, &key, 1, passed)?;
        let confirmed = snapshot(&db)?.unwrap();
        assert_eq!(confirmed.state, State::Acknowledged);
        assert_eq!(confirmed.review, Some(passed));
        acknowledge(&db, &key, 1, passed)?;
        assert!(acknowledge(&db, &key, 1, !passed).is_err());
        assert!(claim(&db, &key, 1).is_err());
        assert_eq!(snapshot(&db)?, Some(confirmed));
    }
    Ok(())
}

#[test]
fn a_foreign_completion_or_late_confirmation_cannot_move_the_current_review() -> Result<()> {
    let (db, key) = pending()?;
    claim(&db, &key, 1)?;
    intent(&db, &key, 1)?;
    let before = snapshot(&db)?;
    for (wrong, reason) in [
        (
            Binding {
                project_run: Some("R2".into()),
                ..key.clone()
            },
            Rejection::WrongProject,
        ),
        (
            Binding {
                run: "R1-other".into(),
                ..key.clone()
            },
            Rejection::WrongRun,
        ),
        (
            Binding {
                epoch: 2,
                ..key.clone()
            },
            Rejection::StaleEpoch,
        ),
        (
            Binding {
                operation: "R1-component-op-6".into(),
                ..key.clone()
            },
            Rejection::WrongCall,
        ),
        (
            Binding {
                call: "R1-component-call-6".into(),
                ..key.clone()
            },
            Rejection::WrongCall,
        ),
        (
            Binding {
                invocation: "other-bridge".into(),
                ..key.clone()
            },
            Rejection::WrongInvocation,
        ),
        (
            Binding {
                permit_ref: "0".repeat(64),
                ..key.clone()
            },
            Rejection::WrongPermit,
        ),
        (
            Binding {
                contract_ref: "0".repeat(64),
                ..key.clone()
            },
            Rejection::WrongContract,
        ),
        (
            Binding {
                candidate_ref: "0".repeat(64),
                ..key.clone()
            },
            Rejection::CandidateChanged,
        ),
    ] {
        assert!(register(&db, &wrong).is_err());
        assert!(acknowledge(&db, &wrong, 1, true).is_err());
        assert_eq!(snapshot(&db)?, before);
        assert!(inspect(&db)?.unwrap().rejections.contains(&reason));
    }
    assert!(acknowledge(&db, &key, 2, true).is_err());
    assert_eq!(snapshot(&db)?, before);
    Ok(())
}

#[test]
fn incomplete_or_misbound_evidence_never_creates_a_pending_review() -> Result<()> {
    let db = Connection::open_in_memory()?;
    setup(&db)?;
    let base = binding();
    for bad in [
        Binding {
            run: "other".into(),
            ..base.clone()
        },
        Binding {
            project_run: Some(base.run.clone()),
            ..base.clone()
        },
        Binding {
            epoch: 0,
            ..base.clone()
        },
        Binding {
            call: "R1-component-call-3".into(),
            ..base.clone()
        },
        Binding {
            invocation: String::new(),
            ..base.clone()
        },
        Binding {
            permit_ref: String::new(),
            ..base.clone()
        },
        Binding {
            candidate_ref: String::new(),
            ..base.clone()
        },
        Binding {
            contract_ref: "x".repeat(64),
            ..base.clone()
        },
    ] {
        assert!(register(&db, &bad).is_err());
        assert!(snapshot(&db)?.is_none());
    }
    Ok(())
}

#[test]
fn failure_and_no_change_are_feedback_without_review_eligibility() -> Result<()> {
    for (cause, state) in [
        (Reason::NoChange, State::Disposed),
        (Reason::AuthorFailed, State::Disposed),
        (Reason::Uncertain, State::Uncertain),
    ] {
        let db = Connection::open_in_memory()?;
        setup(&db)?;
        let key = Binding {
            candidate_ref: String::new(),
            invocation: String::new(),
            ..binding()
        };
        failed(&db, &key, cause)?;
        failed(&db, &key, cause)?;
        assert!(claim(&db, &key, 1).is_err());
        assert!(register(&db, &key).is_err());
        assert!(register(&db, &binding()).is_err());
        let view = snapshot(&db)?.unwrap();
        assert_eq!(view.state, state);
        assert_eq!(view.reason, Some(cause));
        assert_eq!(view.review, None);
        assert_eq!(view.version, 1);
    }
    Ok(())
}

#[test]
fn cancellation_or_invalidation_prevents_receipt_but_does_not_rewrite_an_ack() -> Result<()> {
    for reason in [Reason::Cancelled, Reason::Invalidated, Reason::Uncertain] {
        let (db, key) = pending()?;
        claim(&db, &key, 1)?;
        if reason != Reason::Invalidated {
            intent(&db, &key, 1)?;
        }
        stop(&db, &key, 1, reason)?;
        assert!(acknowledge(&db, &key, 1, true).is_err());
        assert!(intent(&db, &key, 1).is_err());
        assert!(claim(&db, &key, 1).is_err());
        let view = snapshot(&db)?.unwrap();
        assert_eq!(
            view.state,
            if reason == Reason::Uncertain {
                State::Uncertain
            } else {
                State::Disposed
            }
        );
        assert_eq!(view.reason, Some(reason));
    }
    let (db, key) = pending()?;
    claim(&db, &key, 1)?;
    intent(&db, &key, 1)?;
    acknowledge(&db, &key, 1, true)?;
    let before = snapshot(&db)?;
    stop(&db, &key, 1, Reason::Cancelled)?;
    assert_eq!(snapshot(&db)?, before);
    Ok(())
}

#[test]
fn restart_reclaims_only_unstarted_work_and_invalidates_the_old_owner() -> Result<()> {
    for was_claimed in [false, true] {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("supervisor.sqlite3");
        let old = Connection::open(&file)?;
        let key = binding();
        setup(&old)?;
        register(&old, &key)?;
        if was_claimed {
            claim(&old, &key, 1)?;
        }
        let current = Connection::open(&file)?;
        assert!(recover(&current, &key, 2)?);
        assert!(!recover(&current, &key, 2)?);
        assert!(intent(&old, &key, 1).is_err());
        assert!(claim(&old, &key, 1).is_err());
        let view = inspect(&current)?.unwrap();
        assert_eq!(view.owner, 2);
        assert_eq!(view.binding, key);
        assert!(!view.intent);
        intent(&current, &key, 2)?;
        assert!(acknowledge(&old, &key, 1, true).is_err());
        acknowledge(&current, &key, 2, true)?;
    }
    Ok(())
}

#[test]
fn interrupted_receipt_never_triggers_another_model_or_accepts_a_late_answer() -> Result<()> {
    for expected in [
        State::Uncertain,
        State::Delivered,
        State::Acknowledged,
        State::Disposed,
    ] {
        let (db, key) = pending()?;
        claim(&db, &key, 1)?;
        intent(&db, &key, 1)?;
        match expected {
            State::Delivered => delivered(&db, &key, 1)?,
            State::Acknowledged => acknowledge(&db, &key, 1, false)?,
            State::Disposed => stop(&db, &key, 1, Reason::Cancelled)?,
            _ => {}
        }
        assert!(!recover(&db, &key, 2)?);
        assert_eq!(snapshot(&db)?.unwrap().state, expected);
        assert!(acknowledge(&db, &key, 1, true).is_err());
        assert!(intent(&db, &key, 2).is_err());
        assert!(!recover(&db, &key, 3)?);
        assert_eq!(snapshot(&db)?.unwrap().state, expected);
    }
    Ok(())
}

#[test]
fn a_step_proof_or_trial_receipt_blocks_a_stale_pending_delivery() -> Result<()> {
    for terminal in ["proof", "trial_receipt"] {
        let (db, key) = pending()?;
        db.execute_batch(&format!(
            "CREATE TABLE {terminal}(slot INTEGER); INSERT INTO {terminal} VALUES(1);"
        ))?;
        assert!(!recover(&db, &key, 2)?);
        assert!(claim(&db, &key, 1).is_err());
        assert_eq!(snapshot(&db)?.unwrap().state, State::Pending);
    }
    Ok(())
}

#[test]
fn a_rereview_is_separate_from_the_original_delivery_and_can_precede_reverification() -> Result<()>
{
    let (db, key) = pending()?;
    let review = "R1-component-op-8";
    let verify = "R1-component-op-9";
    claim(&db, &key, 1)?;
    intent(&db, &key, 1)?;
    assert!(authorize_repair(&db, &key, Repair::Rereview, review).is_err());
    delivered(&db, &key, 1)?;
    assert!(authorize_repair(&db, &key, Repair::Reverify, verify).is_err());
    assert!(authorize_repair(&db, &key, Repair::Rereview, &key.operation).is_err());
    authorize_repair(&db, &key, Repair::Rereview, review)?;
    assert!(authorize_repair(&db, &key, Repair::Rereview, review).is_err());
    assert!(acknowledge(&db, &key, 1, true).is_err());
    assert!(finish_rereview(&db, &key, verify, true).is_err());
    finish_rereview(&db, &key, review, true)?;
    authorize_repair(&db, &key, Repair::Reverify, verify)?;
    assert!(authorize_repair(&db, &key, Repair::Reverify, verify).is_err());
    let original = snapshot(&db)?.unwrap();
    assert_eq!(original.state, State::Delivered);
    assert_eq!(original.review, None);
    Ok(())
}

#[test]
fn confirmation_resumes_a_recorded_passed_rereview_without_replaying() -> Result<()> {
    let (db, key) = pending()?;
    let review = "R1-component-op-8";
    claim(&db, &key, 1)?;
    intent(&db, &key, 1)?;
    delivered(&db, &key, 1)?;
    assert_eq!(
        inspect(&db)?.unwrap().confirmation()?,
        Confirmation::NeedsRereview
    );
    authorize_repair(&db, &key, Repair::Rereview, review)?;
    assert!(inspect(&db)?.unwrap().confirmation().is_err());
    finish_rereview(&db, &key, review, true)?;
    let passed = inspect(&db)?.unwrap();
    assert_eq!(passed.confirmation()?, Confirmation::RereviewPassed);
    assert_eq!(passed.snapshot.state, State::Delivered);
    assert_eq!(passed.snapshot.review, None);
    assert_eq!(passed.rereview_passed, Some(true));
    assert!(authorize_repair(&db, &key, Repair::Rereview, "R1-component-op-9").is_err());
    Ok(())
}

#[test]
fn a_rejected_rereview_or_confirmed_review_cannot_enter_repair() -> Result<()> {
    let (db, key) = pending()?;
    claim(&db, &key, 1)?;
    intent(&db, &key, 1)?;
    delivered(&db, &key, 1)?;
    authorize_repair(&db, &key, Repair::Rereview, "R1-component-op-8")?;
    finish_rereview(&db, &key, "R1-component-op-8", false)?;
    assert!(inspect(&db)?.unwrap().confirmation().is_err());

    let (db, key) = pending()?;
    claim(&db, &key, 1)?;
    intent(&db, &key, 1)?;
    acknowledge(&db, &key, 1, true)?;
    assert_eq!(
        inspect(&db)?.unwrap().confirmation()?,
        Confirmation::Original
    );
    Ok(())
}

#[test]
fn offline_replay_preserves_reclaimed_delivery_and_rejects_an_incomplete_history() -> Result<()> {
    let db = Connection::open_in_memory()?;
    assert!(archive(&db)?.is_none());
    let (db, key) = pending()?;
    assert!(recover(&db, &key, 2)?);
    intent(&db, &key, 2)?;
    let mut evidence = archive(&db)?.unwrap();
    let restored = from_archive(&evidence)?;
    assert_eq!(restored.snapshot, snapshot(&db)?.unwrap());
    assert_eq!(restored.owner, 2);
    assert!(restored.intent);
    evidence["events"].as_array_mut().unwrap().remove(0);
    assert!(from_archive(&evidence).is_err());
    evidence["version"] = json!(2);
    assert!(from_archive(&evidence).is_err());
    Ok(())
}

#[test]
fn supervisor_archive_retains_private_completion_history() -> Result<()> {
    let root = tempfile::tempdir()?;
    let run = root.path().join("R1-component");
    std::fs::create_dir(&run)?;
    let lab = crate::trial::Lab::setup(root.path().into(), run.clone(), None)?;
    setup(&lab.db)?;
    register(&lab.db, &binding())?;
    lab.archive()?;
    let evidence = crate::trial::json_file(&run.join("evidence.json"))?;
    assert_eq!(evidence["completion_delivery"], archive(&lab.db)?.unwrap());
    Ok(())
}

#[test]
fn reverification_retires_previous_reports_without_reopening_a_completed_review() -> Result<()> {
    let (db, key) = pending()?;
    claim(&db, &key, 1)?;
    intent(&db, &key, 1)?;
    acknowledge(&db, &key, 1, true)?;
    assert!(authorize_repair(&db, &key, Repair::Rereview, "R1-component-op-8").is_err());
    for operation in ["R1-component-op-8", "R1-component-op-10"] {
        authorize_repair(&db, &key, Repair::Reverify, operation)?;
        assert!(authorize_repair(&db, &key, Repair::Reverify, operation).is_err());
    }
    assert!(authorize_repair(&db, &key, Repair::Reverify, "R1-component-op-9").is_err());
    let current = inspect(&db)?.unwrap();
    assert_eq!(current.reverify.as_deref(), Some("R1-component-op-10"));
    assert_eq!(current.snapshot.review, Some(true));
    Ok(())
}
