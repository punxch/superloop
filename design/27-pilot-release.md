# 3.27　+4.3 默认安装与历史对账

[设计目录](README.md) · [前版记录](15-pilot-release.md) · [Spec #17](https://github.com/punxch/superloop/issues/17) · [工单 #9](https://github.com/punxch/superloop/issues/9)

**2026-12-31，本机默认安装已选用 `v0.3.27+4.3`，状态为 `ready`。** 没有活动窗口，未启动收件。仍须手动启动，仅限五类登记临时工程和已有内置样本。真实工程和 WorkBuddy 桌面直连保持关闭。#9 保持开启，桌面实际显示待验证。

## 本机发行物

在 [#9 修复提交](https://github.com/punxch/superloop/commit/d3418fd468630520e9ca4d92c2330faf36cf43bd)上更新版本并补齐 +4.2 交接校验。[候选验收记录](https://github.com/punxch/superloop/issues/9#issuecomment-8231620722)保留首次构建的隐私拦截、隔离反例和旧版回退受阻情况。沿用验收通过的包，未改写包内[指南](../packaging/GUIDE.md)。其中“尚未发布或选为默认版本”描述的是候选验收时的状态。

| 本机文件 | SHA-256 |
|---|---|
| `superloop-0.3.27+4.3-macos-arm64.tar.gz` | `4532917ae1023725574e3b70a95b8ed288130ececef8c4133d4b5de18b3fc5c0` |
| 清单 | `0b7e286ace7a92958bf7c4b6297063d8f55e3c39419ba5117a7e6f8896e876f4` |
| 程序 | `518cbb70af56ada7a0ae3afee6d32013b8504c16d14ef2c11bf41c081a3f34ee` |

按[构建说明](../README.md#从源码构建)映射编译路径，使用锁定依赖离线重建。程序、清单和压缩包与两次独立候选构建逐字节一致。53 个包成员全部核验，其中 50 个共用文件与 +4.2 相同。只新增新版程序、清单、指南、压缩包及其校验文件。Git 仅保存源码、文档和版本引用。发行物、原始验收记录、账本和隔离现场只留本机。

## 停机交接

1. +4.2 处于就绪状态，未开过本版窗口。核对旧包、原控制状态、完整交接清单和 20 个停机窗口。逐窗读取任务卡和恢复件，重复选择当前版本未改变状态。
2. 用 +4.2 执行 `pilot switch 0.3.27`，保存 +4.2 的交接记录。首版进入 `rolled_back`，只读查询全部 20 个窗口成功。+4.3 再次校验首版时未改动选择。
3. 用 +4.3 执行 `pilot switch 0.3.27+4.3`。两次实际切换均首试成功，前后历史清单相同。再次选择 +4.3 未改变状态。复核程序与清单、执行位、逐窗状态、备份、恢复件、关闭证据和全部计量。A、B 与五类工程的本机依赖检查通过，未验证实际登录或模型调用。

[交接校验](../crates/adapters/src/pilot/switch.rs)要求 +4.2 的记录与旧安装及所有既有窗口匹配。缺证、存在在途任务或隔离状态时不接管。当前回退目标为 0.3.27 只读查询，未验证降级到可写的 +4.2。已创建 +4.3 窗口时须由 +4.3 核对并执行回退。历史缺证不能由新版追认。

## 核对结果

| 检查 | 切换前后 |
|---|---|
| 停机窗口和事件 | 20 窗、1,068 条事件、194 条收件记录一致 |
| 交付与回执 | 166 项任务、166 次历史尝试、166 份唯一业务回执一致 |
| 组件和操作 | 独立核对 198 份组件监督库，1,980 个不同调用号与操作号逐笔一致 |
| 历史用量 | 原库、备份、恢复件、任务卡、交付报告与逐笔用量相符，共 15,793,903 token |
| 源码检查 | Rust 87 项、Python 56 项、格式及 Clippy 通过 |

第一次离线核对脚本传入相对路径，读取保护拒绝。保留该记录，改用规范绝对路径后全量通过。两次均在私有副本上用[只读迁移工具](17-pilot-migration.md)交叉核对，原库沿用格式 1。未重派、重复计量或补签。新增开发模型调用、核准 token、在途调用、真实未决预留和业务回执均为 0。[#2 的四笔历史预留](https://github.com/punxch/superloop/issues/2)共 680,000 token，继续待核。

切换未新开业务窗口。[候选包验证](https://github.com/punxch/superloop/issues/9#issuecomment-8231620722)中，+4.3 有 25 窗完成同窗恢复和实际回退，3 个保护反例维持隔离。+4.2 四窗均恢复，三窗完成回退，另一窗因缺少拒绝文件绑定而受阻。原 [#1 双侧未通过](13-pilot-paired.md)、[#9 整合失败](20-workbuddy-prompts.md)和 [#12 累计 2,599 秒超时](23-login-simulation.md)结论保留。实际登录自启未启用，继续暂停上下文压缩。

按 Spec #17 从候选准备起连续计时，授权间隔也计入。至默认安装和历史核对完成，北京时间 02:53:20 至 03:14:09 共 1,249 秒。含后续隐私检查和提交推送的完整用时见 [#9 的脱敏汇总](https://github.com/punxch/superloop/issues/9)。

## 两版离线验收入口

在已登记卷上，以普通用户运行原有的 #10 至 #15 脚本。先按 Spec #17 登记起止时间，把同一个绝对截止时间（Unix 秒）传给所有步骤的 `--deadline`，包括首试、复验和收尾。两版分别指定 `SUPERLOOP_OFFLINE_BASELINE=0.3.27+4.3` 或 `SUPERLOOP_OFFLINE_BASELINE=0.3.27+4.2`。只在各自的新副本中安装，默认安装保持 +4.3 手动就绪。[预检](../tests/pilot/offline_baseline.py)分别校验默认安装和选定版本的标签提交、发行包、清单及文件内容。

- [#10](../tests/pilot/offline_isolation.py) 用选定标签构建离线检查程序。同版的 `build` 结果供 `controls`、`pairs`、`faults` 使用。[#15](../tests/pilot/offline_executors.py) 的 `--pairs` 也要来自同版，另有[权限模拟](../tests/pilot/offline_executor_permissions.py)。
- [#11](../tests/pilot/offline_notices.py) 沿用原 +4.2 故障样本。[#12](../tests/pilot/offline_login.py) 用 `--part checks`、`lifecycle`、`stop-in-delay` 和 `exhausted` 分开核对发行包。只读复核原两窗时沿用 `--candidate --part retained --prior` 加本机原验收目录名。缺失的关闭证明不得补签。
- [#13](../tests/pilot/offline_writeback.py) 只在临时副本应用并撤销历史交付。[#14](../tests/pilot/offline_inbound.py) 分别核对 `native`、`transactions`、`permissions`，不启动入站服务。

## 已有拒绝事件时的故障隔离

[#9](https://github.com/punxch/superloop/issues/9) 与 [#12](https://github.com/punxch/superloop/issues/12) 共用[非空窗口演练](../tests/pilot/offline_rejected_fault.py)。明确选择 +4.3，运行 `python3.14 -IBS tests/pilot/offline_rejected_fault.py --deadline "$END_AT"`。脚本只中断本次创建、身份和锁已核对且无业务的子进程。正式包的预期结果是复现受阻，脚本正常退出只表示符合预期。验收须逐窗检查恢复证据和实际选中的版本。

四类文件拒绝后正常停机、拒绝后重启再正常停机及两个空窗故障均可恢复并切换至 0.3.27 只读。已有拒绝事件时，首次退避停止、跨重启继续拒绝再停止、重启耗尽这三种异常退出均保持隔离，**+4.3 故障窗自身恢复和实际回退为 0/3**。历史隔离窗口仍缺少当时的关闭证明。

独立源码实验仅在拒绝原件、任务卡和退出证据齐全时完成 3/3，未合入发行版。`--expect-recovery` 仅用于这样的独立构建。曾实测状态已更新、任务卡尚未归档即中断，该窗继续隔离。待处理收件、原件变化或缺失、请求归档异常、混入控制请求、缺少任务卡这六类反例均须拒绝。保留原失败及超时结论，不用新窗替代旧窗。

### 2026-12-31 源码复验

保留[原包和实验记录](https://github.com/punxch/superloop/issues/9#issuecomment-8232764978)与 [#12 原超时结论](https://github.com/punxch/superloop/issues/12#issuecomment-8227296287)。本轮修改仅在源码中验证，默认安装和原发行包仍为 +4.3。

一次文件拒绝就会增加事件序号并保留收件原件。旧守护进程按空窗检查，要求事件数等于监督器退出次数，还要求收件目录为空。[关闭校验](../crates/adapters/src/pilot/guard/empty.rs)现按打开与重启事件的顺序绑定每次退出。仅接受空窗或原件与拒绝事件逐一对应、无已受理请求、任务和执行记录的窗口。只有亲自回收子进程的守护进程可以生成故障关闭证明。关闭、备份和版本交接都要保留隔离。

[本地事件回放](../crates/adapters/src/pilot/backup.rs)按每个序号当时的状态核实任务卡。仅含拒绝事件时，[重启](../crates/adapters/src/desk/pilot.rs)也要先核对原件绑定、末次状态和归档。缺少原件摘要、缺卡或内容不符时停止，不能用后来生成的任务卡或恢复副本补证。历史只读回放仍沿用原有格式。

先在登记卷上设置 `SUPERLOOP_OFFLINE_BASELINE=0.3.27+4.3`，沿用事先登记的绝对截止时间。对照原包时沿用上面的命令。验证源码时使用以下命令。

```sh
python3.14 -IBS tests/pilot/offline_rejected_fault.py --deadline "$END_AT" --source
```

- 单文件最小复现和三个多事件场景，原包均受阻。修复源码四窗均在各自原窗核对两次备份、恢复和回退登记，随后实际切至 0.3.27 只读，核对窗口、任务和原始队列，拒绝重启和重新激活。
- 原六类反例加上早期任务卡丢失和被改写，八类均拒绝恢复和交接。
- [归档中断模拟](../tests/pilot/offline_card_archive.py)仅在临时源码副本中插入暂停点。第 5 条状态已写出，临时卡已同步但还未发布。中断后分别停止和允许守护进程尝试重启。修复前第二种情况写出了第 6 条重启事件，等待 15 秒超时后安全收尾。修复后两窗都保持隔离，原队列未变，未补卡、重派、重复计量或签发回执。
