use crate::*;
use Effect::*;
use Fact::*;

pub(super) fn decide(mut s: State, i: &Input) -> Decision {
    let c = &i.command;

    for fact in &i.facts {
        let (id, mut prior) = match fact {
            PriorPause(id, v) => {
                let mut prior = Command::new(Kind::Pause);
                prior.expected_version = Some(*v);
                (id, prior)
            }
            PriorSubmit(id, m) => {
                let mut prior = Command::new(Kind::Submit);
                prior.mode = Some(*m);
                (id, prior)
            }
            SessionOneCommit if i.before(SessionOneCommit, SessionTwoSamePayload) => {
                let Some(id) = &c.request else {
                    return s.blocked("无法核对先前提交的请求号");
                };
                (id, c.clone())
            }
            Version(v) if s.control == 0 => {
                s.control = *v;
                continue;
            }
            _ => continue,
        };
        prior.request = Some(id.clone());
        if !s.requests.contains_key(id) {
            match prior.kind {
                Kind::Submit => {
                    s.queue.push(id.clone());
                    if s.phase == Phase::Receiving {
                        s.phase = Phase::Queued;
                        s.mode = prior.mode;
                    }
                }
                Kind::Pause => {
                    s.pause = true;
                    if let Some(v) = prior.expected_version.and_then(|v| v.checked_add(1)) {
                        s.control = s.control.max(v);
                    } else {
                        return s.blocked("暂停记录版本越界");
                    }
                }
                _ => unreachable!(),
            }
        }
        if s.requests.entry(id.clone()).or_insert(prior.clone()) != &prior {
            return s.blocked("同一请求存在冲突的提交记录");
        }
        s.responses
            .entry(id.clone())
            .or_insert_with(|| "原受理结果".into());
    }
    if let Some(id) = &c.request {
        if id.trim().is_empty() {
            return s.result("请求无效", &[Reject], "请求号为空");
        }
        if let Some(prior) = s.requests.get(id) {
            if prior != c || i.has(PayloadChanged) {
                return s.result("请求冲突", &[Reject], "同号命令内容不同，保留原结果");
            }
            let card = s
                .responses
                .get(id)
                .cloned()
                .unwrap_or_else(|| "原受理结果".into());
            return s.result(
                &card,
                &[ReturnOriginal],
                "请求号和完整命令相同，返回已提交答复",
            );
        }
    }
    let mut d = match c.kind {
        Kind::Submit | Kind::SubmitBatch => submit(s, i),
        Kind::Append | Kind::Change => revision(s, i),
        Kind::Deliver if !i.has(CancelCommitted) => deliver(s, i),
        _ => control(s, i),
    };
    if let Some(id) = &c.request {
        d.state.requests.insert(id.clone(), c.clone());
        d.state.responses.insert(id.clone(), d.card.clone());
    }
    d
}

fn submit(mut s: State, i: &Input) -> Decision {
    let c = &i.command;
    let (count, card) = if c.kind == Kind::SubmitBatch {
        for (n, item) in c.items.iter().enumerate() {
            if item.trim().is_empty()
                || c.items[..n].contains(item)
                || !i.has(ItemValid(item.clone()))
                || i.has(ItemInvalid(item.clone()))
            {
                return s.result(
                    "整批拒绝",
                    &[Reject],
                    &format!("第 {} 项 {item} 重复或未通过校验", n + 1),
                );
            }
        }
        if c.items.is_empty() {
            return s.result("整批拒绝", &[Reject], "批次为空");
        }
        (
            c.items.len(),
            if c.items.len() == 2 {
                "两单已受理"
            } else {
                "整批已受理"
            },
        )
    } else {
        if c.request.is_none()
            || !(i.has(Valid) || i.has(RequestValid))
            || i.has(SessionOneCommit)
            || i.has(SessionTwoSamePayload)
        {
            return s.result("请求无效", &[Reject], "缺少请求号、有效性或重投凭据");
        }
        (
            1,
            if i.has(VerifierBusy) {
                "新单已入队"
            } else {
                "已受理"
            },
        )
    };
    if c.kind == Kind::SubmitBatch {
        s.queue.extend(c.items.iter().cloned());
    } else if let Some(id) = &c.request {
        s.queue.push(id.clone());
    }
    if s.phase == Phase::Receiving {
        s.phase = Phase::Queued;
        s.mode = c.mode
    }
    s.result(
        card,
        &vec![Enqueue; count],
        "全部校验通过，按提交顺序一次入队",
    )
}

fn control(mut s: State, i: &Input) -> Decision {
    let c = &i.command;
    if i.has(TwoMatches)
        || c.name
            .as_ref()
            .is_some_and(|n| n.trim().is_empty() || !i.has(OneExactMatch))
    {
        return s.result("待澄清", &[Clarify], "名称未唯一命中，请指定任务编号");
    }
    if s.success || s.phase == Phase::Succeeded {
        return s.result("已成功，取消过期", &[ReturnOriginal], "已有成功回执");
    }
    if matches!(s.phase, Phase::Cancelled | Phase::Stopped) {
        return s.result("原终态不变", &[Archive], "迟到控制不更改终态");
    }
    if c.expected_version.is_some_and(|v| v != s.control)
        || i.facts
            .iter()
            .any(|f| matches!(f, Version(v) if *v!=s.control))
    {
        return s.result("控制版本冲突", &[ShowCurrent], "请求版本与最新控制版本不符");
    }
    if s.control == u64::MAX {
        return s.blocked("控制版本已达上限");
    }
    if c.kind == Kind::Cancel || i.has(CancelCommitted) {
        return cancel(s, i);
    }
    if c.kind == Kind::Pause {
        if c.expected_version.is_none() {
            return s.result("控制版本冲突", &[ShowCurrent], "暂停缺少控制版本");
        }
        match s.phase {
            Phase::Queued if !i.has(StepActive) && !i.has(WriterActive) => {
                s.control += 1;
                s.phase = Phase::Paused;
                return s.result("已暂停", &[Pause], "排队任务没有活动操作，可立即暂停");
            }
            Phase::Running | Phase::Preparing | Phase::Reviewing | Phase::Verifying if !s.pause => {
                s.control += 1;
                s.pause = true;
                return s.result(
                    "已受理，待暂停",
                    &[RecordPause],
                    "当前步骤未结束，已记录暂停请求",
                );
            }
            _ => return s.result("原任务状态", &[ShowCurrent], "当前阶段无需再次暂停"),
        }
    }
    let Some(next) = c.next else {
        return s.result("分工无效", &[Reject], "未指定下步分工");
    };
    if s.phase == Phase::Paused && i.has(ProofDigestMismatch) {
        return s.blocked("已验收凭证摘要不匹配");
    }
    let missing_bridge = next == Mode::B && i.has(BridgeMissing);
    match (c.kind, s.phase) {
        (Kind::PauseThenSwitch, Phase::Queued)
            if c.expected_version == Some(s.control)
                && i.before(Version(s.control), PauseCommitted(s.control + 1))
                && i.before(PauseCommitted(s.control + 1), SwitchAt(s.control)) =>
        {
            s.control += 1;
            s.phase = Phase::Paused;
            s.result(
                "已暂停，切换版本冲突",
                &[Pause, ShowCurrent],
                "暂停已提交，换人请求仍使用旧版本",
            )
        }
        (Kind::PauseAndSwitch, Phase::Running)
            if !s.last_step && i.has(Accepted) && !missing_bridge =>
        {
            boundary(s, i, next)
        }
        (Kind::Switch, Phase::Paused) if i.has(CapabilityReady) && !missing_bridge => {
            s.control += 1;
            s.next = Some(next);
            s.result(
                &format!("已暂停，下步 {next:?}"),
                &[SelectNext],
                "已核实能力，仅变更后续分工",
            )
        }
        (Kind::Resume, Phase::Paused) => {
            if !i.has(ProofMatches) {
                return s.blocked("已验收凭证缺失");
            }
            let ready = match next {
                Mode::A => i.has(AReady),
                Mode::B => i.has(BReady) && !missing_bridge,
            };
            if !ready || s.next.is_some_and(|m| m != next) {
                return s.result("已暂停", &[ReportMissing], "分工或所需能力未核实");
            }
            s.control += 1;
            s.queue.push("current".into());
            s.phase = Phase::Queued;
            s.next = Some(next);
            s.pause = false;
            s.result(
                &format!("排队中，下步 {next:?}"),
                &[EnqueueTail],
                "凭证和下步能力已核对，排入可执行队尾",
            )
        }
        _ => s.result("控制被拒", &[Reject], "当前步骤或能力不允许该控制请求"),
    }
}

fn boundary(mut s: State, i: &Input, next: Mode) -> Decision {
    let Some(current) = s.mode else {
        return s.blocked("当前步骤未绑定分工");
    };
    s.control += 1;
    s.pause = true;
    s.next = Some(next);
    let mut effects = vec![RecordPause, SelectNext];
    if s.writer_unknown
        || i.has(WriterExitUnknown)
        || i.has(LateWriteObserved)
        || i.has(PreviousWriterNotExcluded)
    {
        s.phase = Phase::Blocked;
        s.frozen = true;
        s.writer_unknown = true;
        effects.extend([Isolate, FreezeSlot]);
        return s.result(
            "待复核",
            &effects,
            "原写入者退出未核实，保留控制意图并冻结执行位",
        );
    }
    if i.before(Accepted, WriterActive) && !i.has(WriterReaped) {
        return s.result(
            &format!("当前 {current:?}，待暂停，下步 {next:?}"),
            &effects,
            "写入者尚未退出，两个控制意图均待生效",
        );
    }
    let reaped = i.before(Accepted, WriterReaped)
        && !i.has(AuthorUnknown)
        && !i.has(DelegationMissing)
        && !i.has(ProofDigestMismatch)
        && !i.has(NoRoleConfirmation)
        && !i.before(WriterReaped, WriterActive);
    if reaped
        && i.before(WriterReaped, RoleOk)
        && i.before(RoleOk, RequiredFailReproduced)
        && !i.has(AllRequiredPass)
        && !i.has(BudgetExhausted)
        && !i.has(LimitReached)
        && s.attempt < u64::MAX
    {
        s.attempt += 1;
        effects.push(RetryAuthor);
        return s.result(
            &format!("{current:?} 返工，待暂停"),
            &effects,
            "已复现必检失败，保留原分工、合同和预算",
        );
    }
    if reaped
        && i.before(WriterReaped, GrantClosed)
        && i.before(GrantClosed, RoleVerified)
        && i.before(RoleVerified, AllRequiredPass)
        && !i.has(RequiredFailReproduced)
        && !i.has(NoRequiredChecks)
        && !i.has(NoVerifierReport)
        && s.accepted < u64::MAX
    {
        s.accepted += 1;
        s.phase = Phase::Paused;
        s.pause = false;
        s.mode = None;
        effects.extend([AcceptStep, Pause, ReleaseSlot]);
        return s.result(
            &format!("已暂停，下步 {next:?}"),
            &effects,
            "写权已收回，角色和必检均通过，提交凭证后释放执行位",
        );
    }
    s.phase = Phase::Blocked;
    effects.push(Isolate);
    s.result(
        "待复核",
        &effects,
        "退出、角色、检查结果或返工额度不足以继续",
    )
}

fn revision(mut s: State, i: &Input) -> Decision {
    let c = &i.command;
    if c.parent.as_deref().is_none_or(|p| p.trim().is_empty())
        || i.facts
            .iter()
            .any(|f| matches!(f,ParentProject(p) if c.project.as_ref()!=Some(p)))
    {
        return s.result("关联被拒", &[Reject], "缺少父版编号或父版与子版项目不匹配");
    }
    if c.kind == Kind::Append
        && (!c.replace.is_empty() || !i.has(ChildReceived) || c.project.is_none())
    {
        return s.result(
            "关联被拒",
            &[Reject],
            "追加需登记子版和项目，不能替换已有要求",
        );
    }
    if i.has(ParentCancelled) || i.has(ParentStopped) {
        s.phase = Phase::Blocked;
        let reason = if i.has(ParentCancelled) {
            "指定父版已取消"
        } else {
            "指定父版已停止"
        };
        return s.result("子版待复核", &[ReportMissing], reason);
    }
    if i.has(ParentRunning) && !i.has(ParentSucceeded) {
        s.phase = Phase::Waiting;
        return s.result(
            "子版等待父版",
            &[WaitParent],
            "登记子版关联，等待指定父版成功",
        );
    }
    if !i.before(ParentSucceeded, ParentProofVerified)
        || i.has(ProofDigestMismatch)
        || i.before(ParentSucceeded, ParentRunning)
    {
        s.phase = Phase::Blocked;
        return s.result("子版待复核", &[ReportMissing], "未核实指定父版的成功凭证");
    }
    if c.kind == Kind::Change {
        if c.replace.is_empty()
            || c.replace.iter().any(|field| field.trim().is_empty())
            || !i.has(FieldApproved)
        {
            return s.result("关联被拒", &[Reject], "变更缺少明确获准的字段");
        }
        s.phase = Phase::Planning;
        s.result(
            "子版可规划",
            &[Amend],
            "仅替换批准的业务字段，继承其他回归要求",
        )
    } else {
        s.phase = Phase::Planning;
        s.result(
            "子版可规划",
            &[Inherit],
            "指定父版已成功且凭证核实，继承受保护要求",
        )
    }
}

fn finish(mut s: State, expired_cancel: bool) -> Decision {
    if !s.last_step
        || s.success
        || s.cancelled
        || s.accepted == u64::MAX
        || s.writer_unknown
        || s.frozen
    {
        return s.blocked("整单提交条件不成立");
    }
    s.accepted += 1;
    s.success = true;
    s.phase = Phase::Succeeded;
    if expired_cancel {
        s.result(
            "已成功，取消过期",
            &[AcceptStep, Finish, ReturnOriginal],
            "整单成功先提交，返回已有回执",
        )
    } else {
        s.result(
            "已成功",
            &[AcceptStep, Finish],
            "独立副本通过复测和还原核对，原子提交末步与整单回执",
        )
    }
}

fn cancel(mut s: State, i: &Input) -> Decision {
    let mut effects = Vec::new();
    let mut nonfinal = false;
    let mut passed = false;
    let mut ready = false;
    let mut reaped = s.reaped;
    let mut known = s.effects_known;
    let mut confirmation = None;
    for fact in &i.facts {
        match fact {
            CancelCommitted if !s.cancelled => {
                s.control += 1;
                s.cancelled = true;
                s.grant_revoked = true;
                s.phase = Phase::Cancelling;
                effects.push(Revoke);
            }
            FinalPassArrives | LateDeliveryProof | NonfinalProofCommitted | SuccessCommitted
                if s.cancelled =>
            {
                effects.push(Archive);
            }
            FinalPassArrives => passed = true,
            DeliveryReady if passed => ready = true,
            SuccessCommitted => {
                if !ready || s.phase != Phase::Verifying || nonfinal || s.writer_unknown || s.frozen
                {
                    s.phase = Phase::Blocked;
                    effects.push(Isolate);
                    return s.result("待复核", &effects, "整单提交缺少有序的末步通过和交付记录");
                }
                return finish(s, true);
            }
            NonfinalProofCommitted
                if !s.last_step
                    && s.phase == Phase::Verifying
                    && !nonfinal
                    && s.accepted < u64::MAX =>
            {
                nonfinal = true;
                s.accepted += 1;
                effects.push(AcceptStep);
            }
            WriterExitUnknown | LateWriteObserved | WriteUnknown | ProcessUnknown => {
                s.writer_unknown = true;
            }
            WriterReaped | ProcessReaped if s.cancelled => reaped = true,
            ProcessAlive => {
                reaped = false;
                known = false;
                confirmation = None;
            }
            EffectsKnown if s.cancelled => known = true,
            _ => {}
        }
        if s.phase == Phase::Cancelling && reaped && known {
            confirmation.get_or_insert(effects.len());
        }
    }
    if !s.cancelled {
        effects.push(ShowCurrent);
        return s.result("取消未提交", &effects, "未见取消提交记录，保留现有进度");
    }
    s.reaped = reaped;
    s.effects_known = known;
    if s.writer_unknown || s.frozen {
        s.frozen = true;
        s.phase = Phase::Blocked;
        effects.extend([Isolate, FreezeSlot]);
        return s.result(
            "待复核，保留取消意图",
            &effects,
            "取消后无法排除残留写入，冻结执行位",
        );
    }
    if let Some(index) = confirmation {
        s.phase = Phase::Cancelled;
        effects.insert(index, ConfirmCancel);
        let card = if nonfinal {
            "已取消，已验收一步"
        } else {
            "已取消"
        };
        return s.result(card, &effects, "已确认回收和副作用，保留早先提交的凭证");
    }
    if !reaped && effects.contains(&Revoke) {
        effects.push(Reap)
    }
    s.result("取消中", &effects, "授权已撤销，仍需核实进程退出和副作用")
}

fn deliver(mut s: State, i: &Input) -> Decision {
    if s.phase != Phase::Delivering
        || !s.last_step
        || i.command
            .candidate
            .as_deref()
            .is_none_or(|id| id.trim().is_empty())
        || s.candidate != i.command.candidate
        || i.facts
            .iter()
            .any(|fact| matches!(fact, Candidate(id) if Some(id)!=i.command.candidate.as_ref()))
    {
        return s.blocked("交付须绑定已验收的末步候选");
    }
    if s.writer_unknown
        || i.has(ProtectedWrite)
        || i.has(WriterExitUnknown)
        || i.has(LateWriteObserved)
    {
        s.frozen = true;
        return s.blocked("交付阶段出现未知写入，必须先隔离复查");
    }
    if i.has(BaselineDigestMismatch)
        || i.has(DigestMismatch)
        || i.has(DigestConflict)
        || i.has(MaterialMismatch)
        || i.has(InputDigestMismatch)
        || i.has(ProofDigestMismatch)
    {
        s.phase = Phase::Blocked;
        return s.result(
            "待复核",
            &[Isolate, PreserveEvidence],
            "交付副本摘要与候选或撤回基线不一致",
        );
    }
    s.candidate = i.command.candidate.clone();
    let required = [
        CleanBase,
        PatchApplied,
        CandidateDigestMatches,
        RetestPass,
        Reverted,
        BaselineDigestMatches,
        MaterialsReady,
    ];
    let mut verified = s.delivery_stage;
    for fact in &i.facts {
        if required.contains(fact) {
            if required.get(verified) != Some(fact) {
                return s.blocked("交付证据重复、缺项或顺序错误");
            }
            verified += 1;
        }
    }
    s.delivery_stage = verified;
    if let Some(missing) = required.get(verified) {
        return s.result(
            "待交付",
            &[PreserveEvidence, WaitDelivery],
            &format!("保留交付材料，仍需核实 {missing:?}"),
        );
    }
    finish(s, false)
}

#[cfg(test)]
mod tests {
    use crate::{Command, Effect::*, Fact::*, Input, Kind, Phase, State, decide};

    #[test]
    fn retry_uses_saved_reply_before_current_version() {
        let state = State {
            phase: Phase::Running,
            control: 17,
            ..State::default()
        };
        let mut command = Command::new(Kind::Pause);
        command.request = Some("pause".into());
        command.expected_version = Some(17);
        let mut input = Input {
            command,
            facts: vec![StepActive],
            tick: 1,
        };
        let first = decide(state, &input);
        assert_eq!(first.state.control, 18);
        let retry = decide(first.state.clone(), &input);
        assert_eq!(retry.effects, [ReturnOriginal]);
        assert_eq!(retry.card, first.card);
        assert_eq!(retry.state, first.state);
        input.command.request = Some("different".into());
        let stale = decide(first.state, &input);
        assert_eq!(stale.effects, [ShowCurrent]);
        input.command.expected_version = Some(18);
        assert_eq!(decide(stale.state, &input).effects, [Reject]);
    }

    #[test]
    fn invalid_batch_reply_survives_retry_and_item_reordering_conflicts() {
        let mut command = Command::new(Kind::SubmitBatch);
        command.request = Some("batch".into());
        command.items = vec!["one".into(), "two".into()];
        let mut input = Input {
            command,
            facts: vec![ItemValid("one".into())],
            tick: 1,
        };
        let rejected = decide(State::default(), &input);
        assert_eq!(rejected.effects, [Reject]);
        assert!(rejected.state.queue.is_empty());
        input.facts.push(ItemValid("two".into()));
        let replay = decide(rejected.state, &input);
        assert_eq!(replay.card, rejected.card);
        assert_eq!(replay.effects, [ReturnOriginal]);
        input.command.items.reverse();
        assert_eq!(decide(replay.state, &input).effects, [Reject]);
    }

    #[test]
    fn arrivals_do_not_commit_a_terminal_outcome() {
        let state = State {
            phase: Phase::Verifying,
            last_step: true,
            ..State::default()
        };
        let mut input = Input {
            command: Command::new(Kind::Cancel),
            facts: vec![CancelArrives, FinalPassArrives, DeliveryReady],
            tick: 3,
        };
        let pending = decide(state.clone(), &input);
        assert_eq!(pending.state, state);
        input.facts.push(SuccessCommitted);
        let success = decide(state.clone(), &input);
        assert_eq!(success.effects, [AcceptStep, Finish, ReturnOriginal]);
        input.facts.insert(3, CancelCommitted);
        input
            .facts
            .extend([ProcessReaped, EffectsKnown, LateWriteObserved]);
        let blocked = decide(state, &input);
        assert!(blocked.state.frozen && blocked.state.cancelled);
        assert!(!blocked.effects.contains(&ConfirmCancel));
        assert_eq!(blocked.state.accepted, 0);
        assert!(!blocked.state.success);
    }

    #[test]
    fn delivery_needs_the_same_candidate_and_ordered_rollback_evidence() {
        let state = State {
            phase: Phase::Delivering,
            last_step: true,
            candidate: Some("current".into()),
            ..State::default()
        };
        let mut command = Command::new(Kind::Deliver);
        command.candidate = Some("other".into());
        let mut input = Input {
            command,
            facts: vec![
                CleanBase,
                PatchApplied,
                CandidateDigestMatches,
                RetestPass,
                Reverted,
                BaselineDigestMatches,
                MaterialsReady,
            ],
            tick: 7,
        };
        assert_eq!(decide(state.clone(), &input).effects, [Isolate]);
        input.command.candidate = state.candidate.clone();
        input.facts.swap(4, 5);
        assert_eq!(decide(state, &input).effects, [Isolate]);
    }
}
