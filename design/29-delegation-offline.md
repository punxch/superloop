# 单执行位委派离线复核

[设计目录](README.md) · [委派规格](28-delegation-spec.md) · [验收口径 #17](https://github.com/punxch/superloop/issues/17) · [跨层验证 #29](https://github.com/punxch/superloop/issues/29)

审查基线为 `b4898de`，范围包括本轮全部提交。工作区离线回归共 306 项通过。[#17](https://github.com/punxch/superloop/issues/17) 要求的各工单首次准备时间、完整重试次数和累计活动秒数没有逐项留存，正式验收判定为**证据不足**。本次没有使用真实模型运行 Superloop 任务，没有启动后台、打开托盘窗口、安装、切换版本或写回工程。[#30](https://github.com/punxch/superloop/issues/30) 保持未执行。上述结论属于 2026-12-31 审查轮次；2027-01-01 的逐单限时离线验收与补强见下节。

## 2027-01-01 逐单限时离线验收

- 按 [Spec #17](https://github.com/punxch/superloop/issues/17) 对 #18–#29 逐单从认领/首次准备起连续计时，含等待普通终端复测、失败定位、补测与结果汇总；各单累计 41–581 秒，均低于 1,800 秒。新增开发模型调用、实际 token 与未决预留均为 0。逐单证据、首试与未覆盖项见各工单评论（[#24](https://github.com/punxch/superloop/issues/24#issuecomment-8261850572)、[#25](https://github.com/punxch/superloop/issues/25#issuecomment-8261892330)、[#26](https://github.com/punxch/superloop/issues/26#issuecomment-8261915578)、[#27](https://github.com/punxch/superloop/issues/27#issuecomment-8261938289)、[#28](https://github.com/punxch/superloop/issues/28#issuecomment-8261967290)、[#29](https://github.com/punxch/superloop/issues/29#issuecomment-8261994433) 及其余各单评论）。
- **补强（#23，提交 `f392bca`）**：`tests/pilot/test_scoped_runtime.py` 新增 `test_cleanup_time_keeps_counting_against_the_shared_deadline`（安全收尾继续扣减同一时限并停派）与 `test_rereview_cannot_reset_the_original_deadline`（补审新窗口沿用 `min(原时限, 当前+205 秒)`）；`crates/adapters/src/desk/pilot.rs` 新增 `window_switch_cannot_reset_the_execution_budget`（换窗被拒、重启后 `launches` 预算与执行位保持）。用例规模更新为 Rust 146 项、Python 139 项。
- **测试夹具修正（#24，提交 `71a0d8f`）**：`trial::restart::pending::offline::sealed_pilot_reverification_is_bound_to_the_original_observation` 首次在普通终端失败（`旧监督器仍在运行 / lock acquisition failed`）。原因是用例内 `confirm_review` 使夹具持有 `vault/owner.lock` 独占租约，随后直接 `resume_at` 模拟重启被该租约拒绝；产品行为正确（旧监督器存活应拒绝接管）。修正为取出 `generation` 后先 `drop(lab)` 释放归属锁再 `resume_at`，后续计数从重新打开的 `vault/supervisor.sqlite3` 查询；复测 1 passed / 4.09 秒，首试失败记录保留。
- **宿主沙箱限制的 scoped 用例复测**：宿主禁止嵌套 `sandbox-exec`（退出 71）的 9 项全部在普通终端复测通过：`desk::scoped_tests::scoped_supervisor_publishes_a_receipt_only_after_independent_checks`（1 passed / 16.81 秒）、`trial::host::handoff::offline::scoped_transport_only_reviews_a_supervisor_claimed_candidate`（1 passed / 3.22 秒）、`trial::restart::pending::offline` 11 项（首跑 10 passed / 1 failed，修正测试夹具后该 1 项复测通过）。
- **归档回放**：本机 `archive/` 存在时，默认忽略的归档用例以 `-- --ignored` 跑通：适配器库 12 项（phase3-24d 3、phase3-25 7、phase3-25-bridge/closure 2）、`reliability` 3 项（phase3-26）。
- **首试与失败记录**：#18 首次在宿主沙箱内因 `sandbox-exec` 退出 71（环境限制，普通终端通过）；#23 新增的 `test_rereview_cannot_reset_the_original_deadline` 首试因夹具重复写 `review-allow.json` 报 `FileExistsError`，改单次写入后通过；#24 上述夹具租约失败；其余检查首试通过。
- **未覆盖项不变**：真实模型运行、实际进程守护下的整窗故障切换、真实安装包回退、界面绘制效果与真实模型工具限制不在离线范围；#30 未授权、未执行。全部验收仅在临时目录、离线替身与本地进程内进行，保留单执行位，未启动后台服务、未打开托盘窗口、未切换版本、未写回工程。

## 覆盖与证据

| 工单 | 离线观察 | 可复查入口 |
|---|---|---|
| #18–20 | 临时队列重送只有一次领取。角色启动前拦截孤立记录。工程撤销约束当前组件，回收静默进程和后代。无法证明退出时不释放执行位。 | [收件到回执](../crates/adapters/src/desk/scoped_tests.rs) · [派发](../tests/pilot/test_scoped_dispatch.py) · [进程回收](../tests/pilot/test_scoped_runtime.py) |
| #21–23 | 分开记录领取、启动意图、送达、确认和通过。拒绝可确认且无回执。计量截断、归属冲突、调用状态未知时保留预留。 | [投递事务](../crates/adapters/src/trial/delivery/tests.rs) · [用量与时限](../crates/adapters/src/trial/host/tests.rs) |
| #24–26 | 同窗重启保留原尝试。已领取且无意图的待办只续一次。原摘要、用量、写锁或进程证据不符时停派。在同窗试用队列按阶段恢复，经授权才在已封存候选上补审。原投递仍未确认。补验只生成新验收操作，隔离原报告，最终仅一份凭证和回执。 | [窗口恢复](../crates/adapters/src/desk/pilot.rs) · [中断与补验](../crates/adapters/src/trial/restart/pending/offline.rs) · [最小复核权限](../tests/pilot/offline_scoped.py) |
| #27 | 分别构造已完成窗口与隔离窗口，在独立目录恢复备份，逐项比较投递历史、用量、预留和回执。重领后拒绝、另行补审拒绝、封存后未授权补审均按原操作恢复。旧记录缺失证据时不推算确认。 | [备份测试](../crates/adapters/src/pilot/delivery_backup_tests.rs) · [只读交接](../crates/adapters/src/pilot/switch.rs) |
| #28–29 | 核对同一临时队列的任务状态、公开快照和回执。演示包括成功、取消、超时、失联、缺证与 B 模式重领。旧快照与迟到读取无法触发执行。 | [托盘](../ui/tray/README.md) · [跨层故障](../crates/adapters/src/desk/scoped_tests.rs) |

单组件 B 联调使用真实 Rack、MCP 和 Bridge 传输及本地模型替身。定界输入和许可由测试夹具提供。正常、明确拒绝、计量缺证、公开检查失败、私有验收失败五种场景中，只有正常路径签发成功回执。多组件串行、A 模式、故障窗口、备份和旧版交接分别通过独立用例核对。自动重领仅开放给仍然有效的单组件 B 待办，未能确认当前组件的工程任务保持停派。

## 同一窗口内的授权

启动参数 `--allow-rereview-for <请求号>` 只在当前守护进程的一次试用窗口中有效。默认关闭。仅当该请求原先受理为单项 B 模式提交、对应当前尝试、已封存并且只缺原复核确认时，允许一次独立只读补审。控制消息、任务文本、托盘和旧窗口不能授权。此处仅说明参数，本轮未启动试用窗口。

原委派有启动意图但结果不明时停止并保留预留。经核对已确认通过的复核无需补审。原验收已退出且完整报告可核实时，补验隔离旧报告、增加验收代次，不再使用模型。真实守护进程的崩溃切换未做演练。封存后恢复的卡片沿用队列阶段与回执，不从旧会话重建逐角色时序。

## 首试和复测

- 实施前的故障样例复现了残留记录先派发、整单取消后仍可复核、宿主失联后仍可推进。修复后均在启动或交付前停止。
- 传输联调首试受嵌套沙箱和 Python 解释器路径影响。固定解释器，并在允许 macOS 创建隔离子进程的环境复测。Python 全量首次运行发现旧调用参数断言遗漏，补测启动许可的原样传递。
- 第一轮完整 Rust 回归通过 109 项，另跑 15 项历史归档用例。审查后新增测试复现孤立角色记录、计量漂移、拒绝及超时的隔离备份失败。修复中发现预留登记过晚，恢复登记顺序。补验用例初次把代次写成固定值，现核对相对原代次递增一次。进程组查询曾返回权限错误，新增短暂拒绝与持续拒绝两种测试，后者不能生成退出凭据。
- 二次审查的重启样例先复现候选漂移未分类、已封存的试用任务按未结算委派处理、恢复后拒绝无法备份。修复后分别覆盖错请求号、未授权、仅授权一次、原候选补验和两类拒绝的整窗恢复。六条备份反例核对候选、计量、中断标记、进程退出和调用归属。
- 末次交叉审查发现仅封存副本变化时拒收分类丢失、未授权补审的隔离备份被拒、恢复成功后空活动记录影响回执读取，均已用故障样本复现并修复。监督器与托盘读取同一份[恢复任务快照](../tests/pilot/monitor-recovered-task.json)。另加一条反例，防止把中断的原委派记成另行补审。两次按源码文件名过滤备份测试均选中零项，改用模块名重新运行，零项不计入通过数。
- 真实 Superloop 开发模型调用、核准用量和新增未决调用均为零。替身普通委派合计 29 个模拟 token，重领样本连同两份定界为 31 个，原委派后再单独补审为 41 个。调用不明样本保留 200,000 个模拟 token 的预留。缓存和委派分项没有二次叠加。

## 末轮可复查结果

以下为 2026-12-31 的 UTC 命令时间，包含部分重叠的检查。计时只覆盖表中片段，不能据此认定任一工单满足 1,800 秒上限。未扣除等待或失败处理。

| 检查 | 记录区间或命令耗时 | 结果 |
|---|---|---|
| Rust 工作区，含归档回放，串行 | 16:27:40 至 16:28:46，65.52 秒 | 139 通过，0 跳过 |
| Rust 备份定向复测 | 3.728 秒 | 15 通过，新增 1 个反例。另 14 项与全量重复，跳过的历史归档已在全量中通过 |
| Python 试用套件，含二进制对账 | 16:28:24 至 16:28:28，4.043 秒 | 136 通过 |
| 独立传输脚本 | 16:28:28 至 16:28:35，6.884 秒 | 正常链路及嵌入指令拒绝均通过 |
| 托盘独立工作区 | 1.874 秒 | 14 通过 |
| 隐私钩子及 Node 桥接 | 10.653 秒及 0.793 秒 | 各 8 项通过 |

表中 Rust 全量结果早于 `a0c9519` 新增的一条备份反例，该反例只经定向复测。`a0c9519` 时 Rust 用例合计 140 项（15 项默认忽略）、Python 136 项、托盘 14 项、隐私钩子 8 项、Node 8 项（`bridge.test.mjs` 1 项与 `scoped_bridge.test.mjs` 7 项）；后续补强新增 Rust 5 项、Python 1 项后分别为 145 项和 137 项。设置 `SUPERLOOP_TEST_BIN` 后 Python 的 2 项二进制对账不跳过。复跑托盘需按 [托盘说明](../ui/tray/README.md)使用 Rust 1.100.0，并在允许创建嵌套 `sandbox-exec` 子进程的普通终端执行；否则相关 scoped 传输与恢复用例以 71 退出。

仍未覆盖实际进程守护下的整窗故障切换、真实安装包的回退、界面绘制效果和真实模型对工具限制的执行。原始账本、路径和运行日志留在本地。

## 后续补强

`a0c9519` 之后的补强仍只做离线验证：保持单执行位，不启动后台、不调用真实模型、不写回工程。

- 补审通过后、进入独立验收前崩溃时，恢复按已提交的补审结论继续验收，不再申请第二次补审或重放原委派。状态机入口 `delivery::Confirmation` 与 `confirm_review` 同步收窄；用例为 `confirmation_resumes_a_recorded_passed_rereview_without_replaying` 和 `sealed_pilot_resumes_after_a_passed_rereview_without_paying_again`。
- 补审启动沿用监督器归属核对：`SealedReview` 以当前父进程作为 supervisor，`owner.lock` 必须由当前监督器持有且内容为原许可摘要；`restart::review` 与恢复路径在发起补审前先取得同一租约。用例为 `test_rereview_binds_the_restarted_supervisor_and_its_owner_lock`、`resume_refuses_a_live_owner_and_reclaims_the_lease_after_crash`。
- 暂停和下步换人只记录后续分工：B 模式当前步骤继续完成并通过验收，之后才在暂停点换人；用例为 `paused_scoped_b_keeps_the_active_attempt_and_only_changes_the_next_step`。
- 新增真实子进程故障样例：存活持有者存在时恢复被拒且不新增调用，持有者被 SIGKILL 后归属锁由系统释放并可重新取得租约。

当前会话复测（未改变用例定义）：核心 12、应用 2、适配器集成 6、Python 137、Node 8、托盘 14（Rust 1.100.0）、隐私钩子 8 通过。Rust 适配器库 101 通过、12 忽略；9 项（原 8 项及新增的整链路补审恢复用例）因当前宿主禁止嵌套 `sandbox-exec`（退出 71）无法在本会话执行，须在普通终端与其余 Rust 用例一并复测（当前工作区合计 145 项 Rust 用例）。开发模型调用仍为零。上述 9 项与默认忽略的归档回放已在 2027-01-01 验收中分别经普通终端与 `-- --ignored` 复测通过，见上节。
