use super::*;
use superloop_app::trial::{transition, verification};
use superloop_core::{Effect, Fact::*, Input, Kind, Phase, State};

#[derive(Deserialize)]
struct Report {
    candidate: String,
    public: String,
    field: String,
    repeat: String,
}

fn verify(
    state: &State,
    observed: &Report,
    extra: bool,
    budget: bool,
) -> Result<superloop_core::Decision> {
    ensure!(
        state.candidate.as_ref() == Some(&observed.candidate) && observed.field == observed.repeat
    );
    let mut command = verification(state, Kind::Verify);
    let mut facts = if extra {
        ensure!(observed.public == "Pass");
        command.candidate = None;
        vec![OriginalPass]
    } else {
        match observed.public.as_str() {
            "Pass" => vec![PublicPass],
            "Error" => vec![PublicError, InputStable],
            _ => anyhow::bail!("公开结果无效"),
        }
    };
    match (extra, observed.field.as_str()) {
        (true, "Pass") => facts.extend([ExtraPass, RolesOk]),
        (true, "Fail") => facts.push(ExtraFailReproduced),
        (false, "Pass") => facts.extend([PrivatePass, EvidenceComplete]),
        (false, "Fail") => facts.extend([PrivateFieldMissing, Repeatable]),
        _ => anyhow::bail!("字段检查结果无效"),
    }
    facts.push(if budget {
        BudgetAvailable
    } else {
        BudgetExhausted
    });
    transition(
        state,
        &Input {
            command,
            facts,
            tick: state.verification,
        },
    )
}

pub(super) fn exercise(dir: &Path) -> Result<Value> {
    let data = call(dir, "checks", &[])?;
    let old = data["old"]["contract"]
        .as_str()
        .context("旧合同")?
        .to_owned();
    let next = data["next"].as_str().context("新合同")?.to_owned();
    let read = |name: &str| serde_json::from_value::<Report>(data[name].clone());
    let good = read("healthy")?;
    let bad = read("defect")?;
    ensure!(
        old != next
            && data["old"]["candidate"] == bad.candidate
            && data["old"]["verdict"] == "Pass"
    );
    let base = State {
        phase: Phase::Verifying,
        mode: Some(Mode::B),
        grant_used: true,
        delegated: true,
        contract: Some(next.clone()),
        candidate: Some(bad.candidate.clone()),
        last_step: false,
        ..Default::default()
    };
    let healthy = State {
        candidate: Some(good.candidate.clone()),
        ..base.clone()
    };
    let pass = verify(&healthy, &good, false, true)?;
    let fail = verify(&base, &bad, false, true)?;
    let limit = verify(&base, &bad, false, false)?;
    let mixed = verify(&base, &read("mixed")?, false, true)?;
    ensure!(
        mixed.state.verification == base.verification + 1
            && mixed.state.attempt == base.attempt
            && mixed.state.candidate == base.candidate
            && mixed.effects == [Effect::RetainFailure, Effect::Reverify]
    );
    let recovered = verify(&mixed.state, &read("retry")?, false, true)?;
    let ok = verify(&healthy, &good, true, true)?;
    let defect = verify(&base, &bad, true, true)?;
    for d in [&fail, &recovered, &defect] {
        ensure!(
            d.state.attempt == base.attempt + 1
                && d.state.contract == base.contract
                && d.state.accepted == base.accepted
                && d.state.mode == base.mode
                && d.state.candidate.is_none()
                && d.effects == [Effect::RetainFailure, Effect::RetryAuthor]
        );
    }
    ensure!(
        pass.state.accepted == 1
            && ok.state.accepted == 1
            && !pass.state.success
            && !ok.state.success
            && limit.state.phase == Phase::Stopped
            && limit.state.attempt == base.attempt
    );
    let prior = State {
        phase: Phase::Paused,
        accepted: 1,
        contract: Some(old.clone()),
        ..Default::default()
    };
    let mut command = superloop_core::Command::new(Kind::Register);
    command.contract = Some(next);
    let frozen = transition(
        &prior,
        &Input {
            command,
            facts: vec![NewCheckerRegistered, ContractAccepted(old)],
            tick: 1,
        },
    )?;
    ensure!(
        frozen.state.contract == prior.contract
            && frozen.state.accepted == prior.accepted
            && frozen.effects == [Effect::RegisterChecker]
    );
    Ok(json!({"measurements":data,"after_reverify":recovered,
        "author_feedback":{"kind":"missing_field"},
        "decisions":{"V01.pass":pass,"V01.fail":fail,"V01.mixed":mixed,"V01.limit":limit,
        "V04.healthy":ok,"V04.defect":defect,"V04.frozen":frozen}}))
}
