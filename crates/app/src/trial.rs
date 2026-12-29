use super::{Snapshot, validate_changes};
use anyhow::{Result, ensure};
use superloop_core::{Command, Decision, Effect, Fact, Input, Kind, Phase, State, decide};

pub fn transition(state: &State, input: &Input) -> Result<Decision> {
    ensure!(
        !input.has(Fact::OfflineSource) && !input.has(Fact::ClaimsLive),
        "真实运行不接受来源声明"
    );
    let d = decide(state.clone(), input);
    let previous = Snapshot {
        revision: input.tick,
        state: state.clone(),
        proofs: state.accepted,
        receipts: u64::from(state.success),
        view: None,
    };
    validate_changes(&previous, &d)?;
    Ok(d)
}

pub fn verification(s: &State, kind: Kind) -> Command {
    let mut c = Command::new(kind);
    c.epoch = Some(s.epoch);
    c.contract = s.contract.clone();
    c.candidate = s.candidate.clone();
    c
}

pub fn complete_report(s: &State, facts: Vec<Fact>) -> Result<Decision> {
    ensure!(
        s.phase == Phase::Verifying
            && !s.required_checks.is_empty()
            && s.grant_used
            && !s.writer_unknown
    );
    let input = Input {
        command: verification(s, Kind::Verify),
        facts,
        tick: 0,
    };
    let d = transition(s, &input)?;
    ensure!(
        d.effects == [Effect::WaitDelivery],
        "独立报告未通过 {}",
        d.reason
    );
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use superloop_core::Verdict;

    #[test]
    fn an_offline_claim_cannot_reach_live_submission() {
        let mut cmd = Command::new(Kind::Submit);
        cmd.request = Some("example".into());
        for source in [Fact::OfflineSource, Fact::ClaimsLive] {
            let i = Input {
                command: cmd.clone(),
                facts: vec![Fact::Valid, source, Fact::RegisteredLiveCall],
                tick: 1,
            };
            assert!(transition(&State::default(), &i).is_err());
        }
    }

    #[test]
    fn only_an_intact_current_report_can_start_delivery() {
        let state = State {
            phase: Phase::Verifying,
            grant_used: true,
            last_step: true,
            candidate: Some("c1".into()),
            contract: Some("v1".into()),
            verification: 2,
            required_checks: vec!["x".into(), "y".into()],
            ..State::default()
        };
        let x = Fact::Check(2, "x".into(), Verdict::Pass);
        let y = Fact::Check(2, "y".into(), Verdict::Pass);
        let good = vec![x.clone(), y.clone()];
        for changed in [
            vec![x.clone()],
            vec![x.clone(), x.clone()],
            vec![x, Fact::Check(1, "y".into(), Verdict::Pass)],
        ] {
            assert!(complete_report(&state, changed).is_err());
        }
        let ready = complete_report(&state, good.clone()).unwrap();
        assert_eq!(ready.state.phase, Phase::Delivering);
        assert!(!ready.state.success);
        assert!(
            complete_report(
                &State {
                    writer_unknown: true,
                    ..state
                },
                good
            )
            .is_err()
        );
    }
}
