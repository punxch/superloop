use crate::*;
use Effect::*;
use Fact::*;
use std::collections::BTreeSet;

fn distinct(ids: &[String]) -> bool {
    !ids.is_empty()
        && ids.iter().all(|id| !id.trim().is_empty())
        && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
}

fn missing(mut s: State, why: &str) -> Decision {
    s.phase = Phase::Blocked;
    s.result("待复核", &[ReportMissing], why)
}

pub(super) fn decide(mut s: State, i: &Input) -> Decision {
    let c = &i.command;
    if i.has(OfflineSource) || (i.has(ClaimsLive) && !i.has(RegisteredLiveCall)) {
        if c.kind == Kind::Pause
            && i.before(OfflineSource, StepInProgress)
            && !i.has(ClaimsLive)
            && !i.has(RegisteredLiveCall)
        {
            return s.result("模拟待暂停", &[Simulate], "离线来源只记录对照决策");
        }
        return s.result("来源不符", &[Reject], "离线来源没有真实调用资格");
    }
    match c.kind {
        Kind::Pause
            if s.phase == Phase::Running
                && !s.pause
                && s.control < u64::MAX
                && i.before(RegisteredLiveCall, StepInProgress) =>
        {
            s.pause = true;
            s.control += 1;
            s.result("待暂停", &[RecordPause], "已登记调用仍在执行，等本步结束")
        }
        Kind::Pause | Kind::Accept => s.result("来源不符", &[Reject], "缺少经核实的调用及验收证据"),
        Kind::Write | Kind::Seal => seal(s, i),
        Kind::Inspect | Kind::Review => roles(s, i),
        Kind::Freeze => {
            if !matches!(s.phase, Phase::Planning | Phase::Queued) || !s.required_checks.is_empty()
            {
                return s.result("合同待复核", &[Reject], "当前步骤不能覆盖冻结合同");
            }
            if !distinct(&c.required) || i.has(NoRequiredChecks) {
                s.phase = Phase::Blocked;
                return s.result("合同待复核", &[Reject], "必检编号不能为空或重复");
            }
            if !c.plan.is_empty() {
                if s.accepted != 0
                    || c.contract.is_none()
                    || s.mode.is_some_and(|m| c.plan.first() != Some(&m))
                {
                    return s.blocked("计划与起始分工或合同不一致");
                }
                s.plan.clone_from(&c.plan);
                s.mode = c.plan.first().copied();
                s.last_step = s.plan.len() == 1;
                if s.phase == Phase::Queued && !s.queue.is_empty() {
                    s.queue.remove(0);
                }
            } else if s.phase == Phase::Queued {
                return s.blocked("排队任务尚无交付步骤");
            }
            s.required_checks.clone_from(&c.required);
            if c.contract.is_some() {
                s.contract.clone_from(&c.contract);
            }
            s.phase = Phase::Preparing;
            s.result("合同已冻结", &[PreserveEvidence], "保存本版唯一的必检清单")
        }
        Kind::Register => {
            if s.accepted > 0
                && i.has(NewCheckerRegistered)
                && i.facts.iter().any(|f| {
                    matches!(f, ContractAccepted(old)
                    if c.contract.as_ref().is_some_and(|next| next != old && !next.is_empty()))
                })
            {
                s.result(
                    "原步骤已通过",
                    &[RegisterChecker],
                    "只更新下一版检查器绑定，保留既有凭证",
                )
            } else {
                s.result("合同待复核", &[Reject], "缺少新旧合同的独立绑定")
            }
        }
        Kind::Verify | Kind::Reverify => {
            if s.phase != Phase::Verifying
                || c.epoch.is_some_and(|e| e != s.epoch)
                || c.operation.is_some() && s.operation != c.operation
                || c.call.is_some() && s.call != c.call
                || i.has(CancelCommitted)
                || i.has(EpochRetired)
            {
                return s.result("报告已归档", &[Archive], "当前步骤或代次已失效");
            }
            if s.candidate.is_none()
                || s.contract.is_none()
                || c.candidate.is_some() && c.candidate != s.candidate
                || c.contract.is_some() && c.contract != s.contract
                || i.facts
                    .iter()
                    .any(|f| matches!(f, Candidate(id) if Some(id) != s.candidate.as_ref()))
            {
                return s.blocked("候选或合同与冻结记录不符");
            }
            if s.writer_unknown
                || i.facts.iter().any(|f| {
                    matches!(
                        f,
                        ProtectedWrite
                            | DigestMismatch
                            | InputDigestMismatch
                            | AuthorUnknown
                            | DelegationMissing
                            | GrantRevoked
                            | MaterialMismatch
                            | ReviewBeforeDelivery
                            | NoRoleConfirmation
                            | DigestConflict
                            | ForeignWorkspace
                            | WriterLost
                            | WriterExitUnknown
                            | BaselineDigestMismatch
                            | ProofDigestMismatch
                    )
                })
            {
                return s.blocked("角色、保护或输入证据冲突");
            }
            if i.has(EnvironmentUnproven) {
                return missing(s, "无法证明原验收环境一致");
            }
            if i.has(NoRequiredChecks)
                || i.has(NoVerifierReport)
                || i.facts.iter().any(|f| matches!(f, Gap(_)))
            {
                return s.result("未通过", &[Reject], "必检集合为空或验收报告不完整");
            }
            if c.kind == Kind::Reverify {
                reverify(s, i)
            } else {
                verify(s, i)
            }
        }
        _ => unreachable!(),
    }
}

fn seal(mut s: State, i: &Input) -> Decision {
    s.grant_used |= i.has(GrantSpent);
    s.grant_revoked |= i.has(GrantRevoked) || i.has(CancelCommitted);
    let denied = if i.has(TargetIsLink) {
        Some("目标为链接")
    } else if i.has(PathNotAllowed) {
        Some("目标不在批准范围内")
    } else if i.has(ForeignWorkspace) {
        Some("目标属于其他任务")
    } else if s.grant_revoked {
        Some("写入许可已撤销")
    } else if s.grant_used {
        Some("写入许可已消费")
    } else if s.phase != Phase::Running || i.has(EpochRetired) || i.has(LeaseExpired) {
        Some("当前阶段或代次无写入权")
    } else if !distinct(&i.command.files) || !i.before(GrantValid, IdentityMatches) {
        Some("缺少有效许可或文件身份证明")
    } else {
        None
    };
    if s.writer_unknown
        || i.has(WriterLost)
        || i.has(WriterExitUnknown)
        || (!i.has(WriterReaped)
            && (i.has(FirstWritten) || i.has(WriteCompleted) || i.has(ProtectedWrite)))
    {
        s.phase = Phase::Blocked;
        s.frozen = true;
        s.writer_unknown = true;
        return s.result(
            "待复核",
            &[Isolate, FreezeSlot, Reconcile],
            "未排除旧写入者，隔离副本并核对写入",
        );
    }
    if i.has(ProtectedWrite) || i.has(SecondMissing) || i.has(DigestMismatch) {
        return s.blocked("发现保护文件事件、写入不全或摘要冲突");
    }
    if let Some(why) = denied {
        return s.result("拒绝写入", &[DenyWrite], why);
    }
    if !i.before(IdentityMatches, WriteCompleted)
        || !i.before(WriteCompleted, WriterReaped)
        || !i.before(WriterReaped, GrantClosed)
        || !i.before(GrantClosed, DiffMatches)
    {
        return s.blocked("写入、回收、许可关闭与差异核对证据不完整");
    }
    if s.mode == Some(Mode::B) {
        if !i.has(DelegationVerified) || i.has(DelegationMissing) {
            return missing(s, "B 未提供本轮委派证据");
        }
        s.delegated = true;
    }
    if i.command.candidate.is_some() {
        s.candidate.clone_from(&i.command.candidate);
    }
    s.grant_used = true;
    s.phase = Phase::Reviewing;
    s.result(
        "候选已封存",
        &[ConsumeGrant, Seal, Review],
        "一次授权已消费，封存核对后的差异并交复核",
    )
}

fn roles(mut s: State, i: &Input) -> Decision {
    if i.has(AuthorUnknown) {
        return missing(s, "原始作者不可证");
    }
    if i.has(DelegationMissing) || i.has(SuccessTextOnly) {
        return missing(s, "缺少真实委派记录");
    }
    if i.has(DigestMismatch) {
        return missing(s, "交付文件与候选摘要冲突");
    }
    if i.has(ReviewBeforeDelivery) {
        return missing(s, "复核早于作者交付");
    }
    if s.writer_unknown || i.has(WriterLost) || i.has(WriterExitUnknown) || i.has(ProtectedWrite) {
        return s.blocked("写入者或文件保护证据异常");
    }
    if s.phase != Phase::Reviewing || i.has(CancelCommitted) {
        return s.result("复核已归档", &[Archive], "当前步骤不再等待复核");
    }
    if i.command.kind == Kind::Inspect {
        if i.command.mode != Some(Mode::B)
            || !i.before(DelegationObserved, WorkerDelivered)
            || !i.before(WorkerDelivered, WriterReaped)
            || !i.before(WriterReaped, DigestMatches)
            || !i.before(DigestMatches, ReviewAfterDelivery)
        {
            return missing(s, "缺少有序的委派、交付、回收、摘要与复核证据");
        }
        return s.result(
            "可独立验收",
            &[PreserveEvidence],
            "已记录真实委派和交付后复核",
        );
    }
    if i.command.candidate.is_none()
        || s.candidate.is_some() && i.command.candidate != s.candidate
        || i.facts
            .iter()
            .any(|f| matches!(f, Candidate(id) if Some(id) != i.command.candidate.as_ref()))
        || !i.has(DeliveryVerified)
        || (s.mode != Some(Mode::A) && !i.before(DelegationVerified, DeliveryVerified))
    {
        return missing(s, "缺少原候选的委派或作者交付证明");
    }
    if i.has(BudgetExhausted) || s.verification > u64::MAX - 2 {
        s.phase = Phase::Stopped;
        return s.result("已停止", &[Stop], "额度不足，停止新调用");
    }
    s.candidate.clone_from(&i.command.candidate);
    if i.before(DeliveryVerified, ReviewVerified) && !i.has(AckLost) {
        s.phase = Phase::Verifying;
        s.verification += 1;
        return s.result("可独立验收", &[Verify], "复核证据齐全，按冻结合同独立验收");
    }
    if !i.before(DeliveryVerified, AckLost) || i.has(ReviewVerified) {
        return missing(s, "缺少交付后的复核证据");
    }
    s.verification += 1;
    if !i.before(AckLost, ReadonlyReviewOk) {
        return s.result(
            "补审中",
            &[ReadOnly, Review],
            "只读复审原候选，等待复审结果",
        );
    }
    s.verification += 1;
    s.phase = Phase::Verifying;
    s.result(
        "补审通过，待独立验收",
        &[ReadOnly, Review, Verify],
        "只读复审通过，另开独立验收操作",
    )
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum CheckId<'a> {
    Named(&'a str),
    Public,
    Private,
    Original,
    Extra,
}

#[derive(Default)]
struct Findings {
    fault: bool,
    failed: bool,
}

fn report(s: &State, i: &Input) -> Result<Findings, &'static str> {
    use CheckId::*;
    let c = &i.command;
    let required = if s.required_checks.is_empty() {
        &c.required
    } else {
        &s.required_checks
    };
    let named = !required.is_empty();
    let extension = c.contract.is_some() && c.candidate.is_none();
    let mut pending: BTreeSet<_> = if named && distinct(required) {
        let ids: BTreeSet<_> = required.iter().map(|name| Named(name)).collect();
        if !s.required_checks.is_empty()
            && !c.required.is_empty()
            && (c.required.len() != ids.len()
                || !distinct(&c.required)
                || c.required.iter().any(|name| !ids.contains(&Named(name))))
        {
            return Err("必检编号与冻结合同不符");
        }
        ids
    } else if named {
        return Err("必检编号为空或重复");
    } else if extension {
        [Original, Extra].into()
    } else {
        [Public, Private].into()
    };
    let mut findings = Findings::default();
    for fact in &i.facts {
        let (id, verdict) = match fact {
            Check(op, name, v) if *op == s.verification => (Named(name), *v),
            Check(..) => return Err("不能拼接其他操作的报告"),
            PublicPass => (Public, Verdict::Pass),
            PublicError => (Public, Verdict::Error),
            PrivatePass => (Private, Verdict::Pass),
            PrivateFieldMissing => (Private, Verdict::Fail),
            OriginalPass => (Original, Verdict::Pass),
            ExtraPass => (Extra, Verdict::Pass),
            ExtraFailReproduced => (Extra, Verdict::Fail),
            _ => continue,
        };
        if !pending.remove(&id) {
            return Err("编号重复或未登记");
        }
        match verdict {
            Verdict::Pass => (),
            Verdict::Skipped => return Err("必检项被跳过"),
            Verdict::Error | Verdict::Inconclusive => findings.fault = true,
            Verdict::Fail => findings.failed = true,
        }
    }
    if !pending.is_empty() {
        return Err("缺少必检项");
    }
    if !named && !findings.failed && !findings.fault {
        let confirmed = if extension {
            i.before(OriginalPass, RolesOk) && i.before(ExtraPass, RolesOk)
        } else {
            i.before(PublicPass, EvidenceComplete) && i.before(PrivatePass, EvidenceComplete)
        };
        if !confirmed {
            return Err("缺少完整证据或角色确认");
        }
    }
    Ok(findings)
}

fn verify(mut s: State, i: &Input) -> Decision {
    let mut operations = i
        .facts
        .iter()
        .filter_map(|f| match f {
            Check(op, _, _) => Some(*op),
            _ => None,
        })
        .peekable();
    if operations.peek().is_some() && operations.all(|op| op != s.verification) {
        return s.result("验收中", &[Archive], "只归档非当前操作报告");
    }
    let Findings { fault, failed } = match report(&s, i) {
        Ok(results) => results,
        Err(why) => return s.result("未通过", &[Reject], why),
    };
    if !fault && !failed {
        return accept(s, "本步已通过", vec![]);
    }
    if i.has(BudgetExhausted)
        || (fault && s.verification == u64::MAX)
        || (!fault && s.attempt == u64::MAX)
    {
        s.phase = Phase::Stopped;
        return s.result(
            "已停止，额度不足",
            &[RetainFailure, Stop],
            "保留失败证据，不再派发新调用",
        );
    }
    if !i.has(BudgetAvailable) {
        return missing(s, "未确认剩余额度");
    }
    if fault {
        if !i.has(InputStable) {
            return missing(s, "故障后未证明原输入稳定");
        }
        s.verification += 1;
        let effects: &[Effect] = if failed {
            &[RetainFailure, Reverify]
        } else {
            &[Reverify]
        };
        return s.result(
            "待补验",
            effects,
            "设施故障或证据不足，恢复后对原候选完整补验",
        );
    }
    if i.has(PrivateFieldMissing) && !i.before(PrivateFieldMissing, Repeatable)
        || !i.has(ExtraFailReproduced) && !i.has(Repeatable) && !i.has(RequiredFailReproduced)
    {
        return missing(s, "反例尚未复现");
    }
    s.phase = Phase::Running;
    s.grant_used = false;
    s.delegated = false;
    s.grant_revoked = false;
    s.attempt += 1;
    s.candidate = None;
    let card = match s.mode {
        Some(Mode::B) if i.has(PrivateFieldMissing) => "B 返工",
        Some(Mode::A) if i.has(PrivateFieldMissing) => "A 返工",
        _ => "返工",
    };
    s.result(
        card,
        &[RetainFailure, RetryAuthor],
        "按原合同由原作者另开尝试，仅披露获准的反例",
    )
}

fn reverify(mut s: State, i: &Input) -> Decision {
    if i.command.epoch.is_none() || i.command.candidate.is_none() || i.command.contract.is_none() {
        return missing(s, "补验缺少原代次、候选或合同");
    }
    if i.has(BudgetExhausted) || s.verification == u64::MAX {
        s.phase = Phase::Stopped;
        return s.result("已停止，额度不足", &[Stop], "没有补验额度");
    }
    if i.facts.iter().any(|f| {
        matches!(
            f,
            Check(..)
                | PublicPass
                | PublicError
                | PrivatePass
                | PrivateFieldMissing
                | ExtraPass
                | ExtraFailReproduced
                | OriginalPass
                | RequiredFailReproduced
        )
    }) {
        return s.result("未通过", &[Reject], "不能将零散检查结果与完整补验报告拼接");
    }
    let mut effects = vec![];
    let mut interrupted = false;
    let mut registered = false;
    let mut passed = false;
    for fact in &i.facts {
        match fact {
            Interrupted(op) if *op < s.verification => (),
            Interrupted(op) if *op == s.verification => {
                interrupted = true;
                passed = false;
            }
            Registered(op) if *op == s.verification && !interrupted => (),
            Registered(op) if interrupted && *op > s.verification => {
                s.verification = *op;
                interrupted = false;
                registered = true;
            }
            NewOperationRegistered
                if i.before(VerifierExited, EnvironmentMatches)
                    && i.before(EnvironmentMatches, NewOperationRegistered)
                    && !registered =>
            {
                s.verification += 1;
                effects.push(Reverify);
                registered = true;
            }
            ReportPass(op) if *op != s.verification || interrupted => effects.push(Archive),
            ReportPass(_) if !passed => passed = true,
            NewReportPass if registered && !interrupted && !passed => passed = true,
            ReportPass(_)
            | NewReportPass
            | Registered(_)
            | Interrupted(_)
            | NewOperationRegistered => {
                return missing(s, "补验操作或报告顺序不符");
            }
            _ => (),
        }
    }
    if passed {
        accept(s, "步骤通过", effects)
    } else if registered || !effects.is_empty() {
        s.result("验收中", &effects, "等待当前操作的完整报告，旧报告只归档")
    } else {
        missing(s, "缺少退出、环境或新操作登记证据")
    }
}

fn accept(mut s: State, card: &str, mut effects: Vec<Effect>) -> Decision {
    if s.last_step {
        s.phase = Phase::Delivering;
        effects.push(WaitDelivery);
        return s.result("待交付", &effects, "末步通过，等待交付证明");
    }
    if s.accepted == u64::MAX {
        return s.blocked("步骤计数越界");
    }
    s.accepted += 1;
    s.phase = Phase::Preparing;
    if !s.plan.is_empty() {
        s.last_step = s.accepted + 1 == s.plan.len() as u64;
        if s.next.is_none() {
            s.next = s.plan.get(s.accepted as usize).copied();
        }
        s.candidate = None;
        s.attempt = 1;
        s.grant_used = false;
        s.delegated = false;
        s.grant_revoked = false;
    }
    effects.push(AcceptStep);
    if s.pause {
        s.phase = Phase::Paused;
        s.pause = false;
        s.mode = None;
        effects.extend([Pause, ReleaseSlot]);
        return s.result("已暂停", &effects, "步骤已通过，在下一步前暂停");
    }
    if let Some(next) = s.next.take() {
        s.mode = Some(next);
        effects.push(SelectNext);
    }
    s.result(card, &effects, "本次报告完整且必检全部通过")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decide;

    fn verification() -> (State, Input) {
        let state = State {
            phase: Phase::Verifying,
            candidate: Some("sealed".into()),
            contract: Some("frozen".into()),
            verification: 17,
            ..State::default()
        };
        let mut command = Command::new(Kind::Verify);
        command.candidate.clone_from(&state.candidate);
        command.contract.clone_from(&state.contract);
        (
            state,
            Input {
                command,
                facts: vec![],
                tick: 10,
            },
        )
    }

    #[test]
    fn frozen_requirements_and_faults_take_priority_over_rework() {
        let (mut s, mut i) = verification();
        s.required_checks = vec!["format".into(), "schema".into()];
        i.command.required = vec!["format".into()];
        i.facts = vec![
            Check(17, "format".into(), Verdict::Fail),
            Repeatable,
            InputStable,
            BudgetAvailable,
        ];
        assert_eq!(decide(s.clone(), &i).effects, [Reject]);
        i.command.required.clear();
        let missing = decide(s.clone(), &i);
        assert_eq!(missing.effects, [Reject]);
        i.facts.push(Check(17, "schema".into(), Verdict::Error));
        let retry = decide(s.clone(), &i);
        assert_eq!(retry.effects, [RetainFailure, Reverify]);
        assert_eq!(retry.state.attempt, s.attempt);
        assert_eq!(retry.state.candidate, s.candidate);
        assert_eq!(retry.state.verification, 18);
        assert_eq!(decide(retry.state, &i).effects, [Archive]);
        i.facts[4] = Check(17, "schema".into(), Verdict::Pass);
        let rework = decide(s.clone(), &i);
        assert_eq!(rework.effects, [RetainFailure, RetryAuthor]);
        assert_eq!(rework.state.attempt, s.attempt + 1);
        assert_eq!(rework.state.contract, s.contract);
    }

    #[test]
    fn only_current_operation_can_commit_once_across_turns() {
        let (s, mut i) = verification();
        i.command.kind = Kind::Reverify;
        i.command.epoch = Some(s.epoch);
        i.facts = vec![Interrupted(17), Registered(29), ReportPass(17)];
        let late = decide(s, &i);
        assert_eq!(late.effects, [Archive]);
        assert_eq!(late.state.verification, 29);
        assert_eq!(late.state.accepted, 0);
        i.facts = vec![ReportPass(29)];
        let current = decide(late.state, &i);
        assert_eq!(current.effects, [AcceptStep]);
        assert_eq!(current.state.accepted, 1);
        let duplicate = decide(current.state, &i);
        assert_eq!(duplicate.effects, [Archive]);
        assert_eq!(duplicate.state.accepted, 1);
    }

    #[test]
    fn review_requires_author_then_delivery_then_confirmation() {
        let (mut s, mut i) = verification();
        s.phase = Phase::Reviewing;
        i.command.kind = Kind::Review;
        i.facts = vec![DeliveryVerified, DelegationVerified, ReviewVerified];
        assert_eq!(decide(s.clone(), &i).effects, [ReportMissing]);
        i.facts = vec![DelegationVerified, DeliveryVerified, AckLost];
        let pending = decide(s.clone(), &i);
        assert_eq!(pending.effects, [ReadOnly, Review]);
        i.facts.push(ReadonlyReviewOk);
        let confirmed = decide(s, &i);
        assert_eq!(confirmed.effects, [ReadOnly, Review, Verify]);
        assert_eq!(confirmed.state.verification, pending.state.verification + 1);
    }

    #[test]
    fn grant_cannot_be_reused_or_sealed_before_reaping() {
        let s = State {
            phase: Phase::Running,
            ..State::default()
        };
        let mut command = Command::new(Kind::Write);
        command.files.push("source".into());
        let mut i = Input {
            command,
            facts: vec![
                GrantValid,
                IdentityMatches,
                WriteCompleted,
                WriterReaped,
                GrantClosed,
                DiffMatches,
            ],
            tick: 6,
        };
        let sealed = decide(s.clone(), &i);
        assert_eq!(sealed.effects, [ConsumeGrant, Seal, Review]);
        assert!(sealed.state.grant_used);
        assert_eq!(decide(sealed.state, &i).effects, [DenyWrite]);
        i.facts.swap(3, 4);
        assert_eq!(decide(s, &i).effects, [Isolate]);
    }

    #[test]
    fn compact_pass_needs_evidence_and_last_step_waits_for_delivery() {
        let (mut s, mut i) = verification();
        s.last_step = true;
        i.facts = vec![PublicPass, PrivatePass];
        assert_eq!(decide(s.clone(), &i).effects, [Reject]);
        i.facts.push(EvidenceComplete);
        let last = decide(s, &i);
        assert_eq!(last.effects, [WaitDelivery]);
        assert_eq!(last.state.accepted, 0);
        assert!(!last.state.success);
    }
}
