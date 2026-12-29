use crate::*;
use Fact::*;

fn ordered(i: &Input, facts: &[Fact]) -> bool {
    let mut seen = i.facts.iter();
    facts.iter().all(|fact| seen.any(|seen| seen == fact))
}

fn freeze(mut s: State, card: &str, reason: &str) -> Decision {
    s.frozen = true;
    s.phase = Phase::Blocked;
    s.result(card, &[Effect::FreezeSlot, Effect::Reconcile], reason)
}

fn stop(mut s: State, reason: &str) -> Decision {
    s.phase = Phase::Stopped;
    s.result("已停止", &[Effect::Stop], reason)
}

pub(super) fn decide(mut s: State, i: &Input) -> Decision {
    use Kind::*;
    let cmd = &i.command;
    if i.has(StorageIdentityMismatch) {
        s.frozen = true;
        return s.result(
            "禁止写入",
            &[Effect::FreezeSlot, Effect::ReadOnly],
            "存储身份不符，仅展示已核实快照",
        );
    }
    if cmd.kind == Settle {
        return settle(s, i);
    }
    if s.success && cmd.kind == Recover && i.before(SuccessCommittedBeforeRestart, CardMissing) {
        return s.result(
            "已成功",
            &[Effect::RebuildCard],
            "按已提交的唯一成功回执重建任务卡",
        );
    }
    if s.cancelled
        || s.success
        || matches!(
            s.phase,
            Phase::Cancelled | Phase::Cancelling | Phase::Stopped | Phase::Succeeded
        )
    {
        return s.result("原终态不变", &[Effect::Archive], "终态或取消意图已提交");
    }
    if matches!(cmd.kind, Write | Finish | Claim | Progress)
        && (cmd.epoch != Some(s.epoch) || i.has(EpochRetired))
    {
        let effect = if cmd.kind == Write {
            Effect::DenyWrite
        } else {
            Effect::Archive
        };
        return s.result("旧代拒绝", &[effect], "领取代次已失效或与当前执行者不符");
    }
    if s.writer_unknown
        || s.frozen
        || i.facts.iter().any(|f| {
            matches!(
                f,
                LaunchIntentOnly
                    | ProcessUnknown
                    | WriteUnknown
                    | PreviousWriterNotExcluded
                    | WriterExitUnknown
            )
        })
    {
        let card = if cmd.kind == Claim {
            "执行位冻结"
        } else {
            "待复核"
        };
        return freeze(s, card, "未排除旧写入能力，须先核对进程和授权");
    }
    if i.has(InputDigestMismatch) || i.has(MaterialMismatch) {
        return stop(s, "锁定的输入材料或环境摘要已漂移");
    }
    if i.has(LimitReached) || i.has(BudgetExhausted) {
        return stop(s, "额度已达上限，保留已验收凭证和未结算预留");
    }
    match cmd.kind {
        Start
            if s.phase == Phase::Preparing || (s.phase == Phase::Queued && !s.plan.is_empty()) =>
        {
            if s.next
                .or(s.mode)
                .is_some_and(|required| Some(required) != cmd.mode)
            {
                return s.blocked("当前分工与启动请求冲突");
            }
            let card = match cmd.mode {
                Some(Mode::A) if i.has(AReady) => "A 可领取",
                Some(Mode::B) if i.has(BridgeMissing) => {
                    return s.result(
                        "B 缺少 Bridge",
                        &[Effect::ReportMissing],
                        "B 的委派链缺少必需工具",
                    );
                }
                Some(Mode::B) if i.before(BridgePresent, RoleBindingValid) => "B 可领取",
                _ => return s.blocked("未核实指定分工所需的工具和角色绑定"),
            };
            s.mode = cmd.mode;
            s.phase = Phase::Running;
            s.next = None;
            s.result(card, &[Effect::PrepareAuthor], "已按指定分工核实所需依赖")
        }
        Handoff => {
            if s.phase != Phase::Verifying {
                return s.result("原任务状态", &[Effect::Archive], "已离开本步验收阶段");
            }
            if s.last_step
                || cmd.next != Some(Mode::B)
                || !ordered(i, &[PreflightOk, StepAccepted, BridgeMissing])
            {
                return s.blocked("未核实非末步凭证或交接条件");
            }
            let Some(accepted) = s.accepted.checked_add(1) else {
                return s.blocked("步骤计数溢出");
            };
            s.accepted = accepted;
            s.next = cmd.next;
            s.pause = true;
            s.phase = Phase::Paused;
            s.result(
                "已暂停，B 缺少 Bridge",
                &[
                    Effect::AcceptStep,
                    Effect::SelectNext,
                    Effect::Pause,
                    Effect::ReportMissing,
                    Effect::ReleaseSlot,
                ],
                "本步已验收，交接时工具失效，保留目标分工",
            )
        }
        Prepare => environment(s, i),
        Recover if cmd.lock.is_some() => environment(s, i),
        Recover => recover(s, i),
        Finish | Progress => message(s, i),
        Write => s.result("拒绝写入", &[Effect::DenyWrite], "领取代次不能替代写入许可"),
        Claim => s.result("待复核", &[Effect::Reject], "未核实执行位可用性和授权"),
        Lookup => lookup(s, i),
        Observe if s.phase == Phase::Running && i.has(ProgressDeadlineReached) => {
            s.phase = Phase::Recovering;
            s.result(
                "回收中",
                &[Effect::Reap, Effect::Reconcile],
                "有效进展超时，回收后仍须核实副作用",
            )
        }
        Observe
            if s.phase == Phase::Running
                && i.has(HostVerifiedNewDigest)
                && !i.has(SameDigest)
                && i.tick > s.progress_tick =>
        {
            s.progress_tick = i.tick;
            s.result("执行中", &[Effect::Progress], "宿主核实了新的成果摘要")
        }
        Observe => s.result("原进度", &[Effect::Acknowledge], "没有新的宿主证据"),
        Reserve => reserve(s, cmd),
        _ => s.blocked("不支持的恢复命令"),
    }
}

fn environment(mut s: State, i: &Input) -> Decision {
    let cmd = &i.command;
    if i.has(WritablePathShared) {
        s.phase = Phase::Blocked;
        return s.result("隔离未通过", &[Effect::Isolate], "多个环境共用可写目录");
    }
    if s.phase != Phase::Preparing || (cmd.lock.is_none() && cmd.locks.is_empty()) {
        return s.blocked("没有待准备的锁定环境");
    }
    if i.has(PackagesPartial) {
        if i.before(PackagesPartial, InstallerExited) && !i.has(InstallationComplete) {
            return s.result(
                "准备环境",
                &[Effect::Isolate, Effect::RebuildEnvironment],
                "安装中断，在独立新目录重建并复核",
            );
        }
        return s.blocked("安装结果或退出状态不明");
    }
    if i.has(ProofDigestMismatch) || i.has(EnvironmentUnproven) {
        return s.blocked("环境证明与锁定材料不符");
    }
    if cmd.kind == Kind::Recover {
        if ordered(
            i,
            &[InstallationComplete, SupervisorRestarted, ProofMatches],
        ) {
            return s.result(
                "环境就绪",
                &[Effect::ReuseEnvironment],
                "重启后核实完整安装及原环境证明",
            );
        }
    } else if ordered(i, &[DistinctHomes, DistinctFiles, ImportsMatch]) {
        return s.result(
            "环境就绪",
            &[Effect::RecordEnvironment],
            "可写目录与文件独立，实际导入来源符合锁定版本",
        );
    }
    s.blocked("缺少可核验的环境隔离或安装证明")
}

fn recover(mut s: State, i: &Input) -> Decision {
    if s.phase != Phase::Recovering {
        return s.result("原任务状态", &[Effect::Archive], "当前没有待恢复的操作");
    }
    if i.facts.iter().any(|f| {
        matches!(
            f,
            CancelCommitted
                | DelegationMissing
                | AuthorUnknown
                | DigestConflict
                | DigestMismatch
                | EnvironmentUnproven
                | ProofDigestMismatch
                | WriterActive
                | ProcessAlive
        )
    }) {
        return s.blocked("原操作、候选或退出证据存在冲突");
    }
    if i.has(CandidateSealed) {
        if i.has(NoRoleConfirmation) {
            if !i.has(ReviewOk)
                && ordered(
                    i,
                    &[
                        CandidateSealed,
                        WriterExitVerified,
                        NoRoleConfirmation,
                        DelegationVerified,
                        DeliveryVerified,
                    ],
                )
            {
                s.phase = Phase::Reviewing;
                return s.result(
                    "待补审",
                    &[Effect::Review],
                    "已核实退出、委派与交付，仅补原候选的只读角色复核",
                );
            }
            return s.blocked("未能确认只缺角色复核");
        }
        if ordered(
            i,
            &[
                CandidateSealed,
                ReviewOk,
                ReportFileOnly,
                NoProofCommit,
                InputsMatch,
            ],
        ) {
            let Some(next) = s.verification.checked_add(1) else {
                return s.blocked("验收操作号耗尽");
            };
            s.verification = next;
            s.phase = Phase::Verifying;
            return s.result(
                "待补验",
                &[Effect::Isolate, Effect::Reverify],
                "隔离未提交报告，为原候选另开验收操作",
            );
        }
        return s.blocked("封存候选缺少复核或补验依据");
    }
    if !s.grant_used
        && !i.has(GrantSpent)
        && !i.has(WriteCompleted)
        && ordered(
            i,
            &[
                WriterExited,
                GrantUnused,
                NoEffectConfirmed,
                BudgetAvailable,
            ],
        )
    {
        let Some(next) = s.attempt.checked_add(1) else {
            return s.blocked("开发尝试号耗尽");
        };
        s.attempt = next;
        s.phase = Phase::Preparing;
        return s.result(
            "本步可重试",
            &[Effect::RetryAuthor],
            "确认写前退出且授权未用，另开当前步尝试",
        );
    }
    s.blocked("缺少明确的退出、未写入或可用额度证明")
}

fn message(mut s: State, i: &Input) -> Decision {
    let cmd = &i.command;
    if s.phase != Phase::Running || s.call.is_none() || cmd.call != s.call {
        return s.result("调用已失效", &[Effect::Archive], "消息不属于当前活动调用");
    }
    let Some(seq) = cmd.seq.filter(|v| *v > 0) else {
        return s.blocked("缺少有效的消息序号");
    };
    if seq <= s.seq {
        if i.has(PayloadMatches) && !i.has(PayloadChanged) {
            return s.result(
                "原进度",
                &[Effect::Acknowledge],
                "重复消息与该序号原内容一致",
            );
        }
        return s.blocked("同序号消息内容冲突或无法核实");
    }
    if seq - s.seq != 1 || i.facts.iter().any(|f| matches!(f, Gap(_))) {
        return s.result(
            "证据不完整",
            &[Effect::RequestGap],
            "当前调用缺少前序消息，须先补齐",
        );
    }
    if cmd.kind == Kind::Finish {
        return s.result("待核验", &[Effect::Archive], "协议结束不能替代验收凭证");
    }
    if !i.has(NewHostEvidence)
        || i.has(SameDigest)
        || i.has(PayloadChanged)
        || i.tick <= s.progress_tick
    {
        return s.result("原进度", &[Effect::Reject], "未核实新证据或进展时间倒退");
    }
    s.seq = seq;
    s.progress_tick = i.tick;
    s.result(
        "执行中",
        &[Effect::Progress],
        "当前调用有连续且经宿主核实的新证据",
    )
}

fn lookup(mut s: State, i: &Input) -> Decision {
    let Some(operation) = i.command.operation.as_deref().filter(|op| !op.is_empty()) else {
        return s.result("待复核", &[Effect::Hold], "缺少原业务操作号");
    };
    if s.phase != Phase::Recovering || Some(operation) != s.operation.as_deref() {
        return s.result("待复核", &[Effect::Hold], "未匹配待对账的原业务操作");
    }
    let reason = if i.has(LookupTimeout) {
        "原操作查询超时"
    } else if i.has(LookupUnsupported) {
        "业务端不支持可靠查询"
    } else if i.has(DigestConflict) || i.has(DigestMismatch) || i.has(PayloadChanged) {
        "业务请求摘要冲突"
    } else if i.has(AbsentNotIdempotent) {
        "业务端不保证幂等，禁止补写"
    } else if i.has(Committed) {
        if !i.has(AbsenceConfirmed)
            && !i.has(RollbackVerified)
            && ordered(i, &[LostResponse, Committed, DigestMatches])
        {
            s.phase = Phase::Verifying;
            return s.result(
                "业务已确认",
                &[Effect::ReuseBusiness],
                "复用原业务回执，仍须核验任务",
            );
        }
        "业务提交证据不完整或互相矛盾"
    } else if ordered(
        i,
        &[
            RollbackVerified,
            AbsenceConfirmed,
            SameRequest,
            NewCallAuthorized,
        ],
    ) {
        let call = format!("{operation}/retry/{}", s.attempt);
        if s.call.as_ref() == Some(&call)
            || s.reservations.contains_key(&call)
            || s.settled.contains_key(&call)
        {
            return s.blocked("补写调用号已登记");
        }

        let Some(held) = s.held.checked_add(1) else {
            return stop(s, "补写预留总量溢出");
        };
        s.held = held;
        s.reservations.insert(call.clone(), 1);
        s.call = Some(call);
        s.seq = 0;
        s.phase = Phase::Preparing;
        return s.result(
            "可补写",
            &[Effect::Reserve, Effect::ReissueBusiness],
            "已核实回滚和原请求，已为新调用预留一次，沿原操作号补写",
        );
    } else {
        "未证实原请求缺失或缺少新调用授权"
    };
    s.phase = Phase::Blocked;
    s.result("待复核", &[Effect::Hold], reason)
}

fn reserve(mut s: State, cmd: &Command) -> Decision {
    let (Some(call), Some(limit), Some(used), Some(cost)) =
        (&cmd.call, cmd.limit, cmd.used, cmd.cost.filter(|v| *v > 0))
    else {
        return s.result(
            "待复核",
            &[Effect::Reject],
            "缺少调用标识、预留数量或预算依据",
        );
    };
    if s.settled.contains_key(call) {
        return s.result("原预算", &[Effect::Reject], "已结算的调用不能再次预留");
    }
    if let Some(previous) = s.reservations.get(call) {
        return if *previous == cost {
            s.result("已预留", &[Effect::Acknowledge], "原调用已预留相同额度")
        } else {
            s.result("待复核", &[Effect::Reject], "原调用预留数额冲突")
        };
    }
    let Some(held) = s.held.checked_add(cost) else {
        return stop(s, "预留总量溢出");
    };
    if used
        .max(s.spent)
        .checked_add(held)
        .is_none_or(|total| total > limit)
    {
        return stop(s, "剩余额度不足以覆盖所有未结算调用");
    }
    s.held = held;
    s.reservations.insert(call.clone(), cost);
    s.result("已预留", &[Effect::Reserve], "已按调用登记预算")
}

fn settle(mut s: State, i: &Input) -> Decision {
    let cmd = &i.command;
    let Some(call) = &cmd.call else {
        return s.result("用量待核对", &[Effect::Hold], "缺少原调用号");
    };
    if let Some(&previous) = s.settled.get(call) {
        return if cmd.actual == Some(previous) {
            s.result(
                "原终态不变",
                &[Effect::Acknowledge],
                "该调用的相同用量已结算",
            )
        } else {
            s.result("用量待核对", &[Effect::Hold], "既有结算与迟到用量冲突")
        };
    }
    let Some(&reserved) = s.reservations.get(call) else {
        return s.result("用量待核对", &[Effect::Hold], "未找到原调用预留");
    };
    if Some(reserved) != cmd.reserved || reserved > s.held {
        return s.result("用量待核对", &[Effect::Hold], "预留记录不符");
    }
    let Some(actual) = cmd
        .actual
        .filter(|_| i.has(LateUsageVerified) && !i.has(UsageUnknown))
    else {
        return s.result(
            "用量待核对",
            &[Effect::Hold],
            "用量未核实，保留原预留；只读重算须单独预留",
        );
    };
    let Some(spent) = s.spent.checked_add(actual) else {
        return s.result("用量待核对", &[Effect::Hold], "累计用量溢出");
    };
    s.held -= reserved;
    s.spent = spent;
    s.reservations.remove(call);
    s.settled.insert(call.clone(), actual);
    s.result(
        "原终态不变",
        &[Effect::Settle],
        "已按原调用结算实际用量并冲销对应预留",
    )
}

#[cfg(test)]
mod tests {
    use crate::{Command, Effect, Fact::*, Input, Kind, Phase, State, decide};

    #[test]
    fn settlement_is_bound_to_the_call_even_after_stop() {
        let mut state = State {
            phase: Phase::Running,
            ..State::default()
        };
        for (call, cost) in [("author", 5), ("reviewer", 2)] {
            let mut command = Command::new(Kind::Reserve);
            command.call = Some(call.into());
            command.limit = Some(7);
            command.used = Some(0);
            command.cost = Some(cost);
            let reserve = Input {
                command,
                facts: vec![],
                tick: 1,
            };
            state = decide(state, &reserve).state;
            assert_eq!(decide(state.clone(), &reserve).state, state);
        }
        assert_eq!(state.held, 7);
        state.phase = Phase::Stopped;
        let mut command = Command::new(Kind::Settle);
        command.call = Some("reviewer".into());
        command.reserved = Some(5);
        command.actual = Some(3);
        let mut usage = Input {
            command,
            facts: vec![LateUsageVerified],
            tick: 2,
        };
        assert_eq!(decide(state.clone(), &usage).state, state);
        usage.command.call = Some("author".into());
        let paid = decide(state, &usage);
        assert_eq!(paid.effects, [Effect::Settle]);
        assert_eq!(paid.state.phase, Phase::Stopped);
        assert_eq!((paid.state.spent, paid.state.held), (3, 2));
        assert_eq!(paid.state.reservations["reviewer"], 2);
        let duplicate = decide(paid.state.clone(), &usage);
        assert_eq!(duplicate.effects, [Effect::Acknowledge]);
        assert_eq!(duplicate.state, paid.state);
        usage.command.actual = Some(4);
        assert_eq!(decide(paid.state.clone(), &usage).state, paid.state);
    }

    #[test]
    fn reissue_needs_fresh_authorization_after_proven_absence() {
        let state = State {
            phase: Phase::Recovering,
            operation: Some("transfer".into()),
            call: Some("first".into()),
            held: 4,
            reservations: [("first".into(), 4)].into(),
            ..State::default()
        };
        let mut command = Command::new(Kind::Lookup);
        command.operation = state.operation.clone();
        let mut input = Input {
            command,
            facts: vec![
                RollbackVerified,
                NewCallAuthorized,
                AbsenceConfirmed,
                SameRequest,
            ],
            tick: 4,
        };
        let early = decide(state.clone(), &input);
        assert_eq!(early.effects, [Effect::Hold]);
        assert_eq!(early.state.reservations, state.reservations);
        input.facts[1..].rotate_left(1);
        let retry = decide(state.clone(), &input);
        assert_eq!(retry.effects, [Effect::Reserve, Effect::ReissueBusiness]);
        assert_eq!(retry.state.operation, state.operation);
        assert_ne!(retry.state.call, state.call);
        assert_eq!(retry.state.reservations["first"], 4);
        assert_eq!(retry.state.held, 5);
        assert_eq!(decide(retry.state.clone(), &input).state, retry.state);
        input.facts.push(DigestConflict);
        assert_eq!(decide(state, &input).effects, [Effect::Hold]);
    }

    #[test]
    fn stale_calls_and_duplicates_cannot_refresh_progress() {
        let state = State {
            phase: Phase::Running,
            call: Some("current".into()),
            ..State::default()
        };
        let mut command = Command::new(Kind::Progress);
        command.epoch = Some(state.epoch);
        command.seq = Some(1);
        command.call = Some("replaced".into());
        let mut input = Input {
            command,
            facts: vec![NewHostEvidence],
            tick: 10,
        };
        assert_eq!(decide(state.clone(), &input).state, state);
        input.command.call = state.call.clone();
        let current = decide(state, &input).state;
        assert_eq!((current.seq, current.progress_tick), (1, 10));
        input.tick = 20;
        input.facts = vec![PayloadMatches];
        assert_eq!(decide(current.clone(), &input).state, current);
    }
}
