# Superloop 设计目录

[项目首页](../README.md) · [路线图](../ROADMAP.md) · [术语表](../GLOSSARY.md) · [试用指南](../packaging/GUIDE.md)

## 文档与工单

按 Matt Pocock 工作流维护。[GitHub Issues](https://github.com/punxch/superloop/issues) 记录规格、验收清单和进展，[路线图](../ROADMAP.md) 说明当前范围并索引工单。设计说明、架构图和脱敏复测报告保留在本目录。已确认的术语写入[术语表](../GLOSSARY.md)，重要架构取舍按[领域文档约定](../docs/agents/domain.md)单独记录。

日常验收的计时、用量和停止条件见[共用验收 Spec #17](https://github.com/punxch/superloop/issues/17)。[工单 #1](https://github.com/punxch/superloop/issues/1) 使用两个时段共 20 项的清单。下方历次五轮报告保留原样本数和统计口径。

- [ADR-0001　核心只做可重放的决策](../docs/adr/0001-replayable-core.md)
- [ADR-0002　两种开发模式共用独立验收](../docs/adr/0002-independent-acceptance.md)
- [ADR-0003　失败用量与成功交付分别判定](../docs/adr/0003-failure-accounting.md)

### 跨 Agent 委派提案

[第 6–10 阶段委派规格](28-delegation-spec.md)汇总计划复核、角色边界、离线验收和真实单任务的授权条件。下列决策均为提案，未改变当前试用范围。

[单执行位委派离线复核](29-delegation-offline.md)记录 #18–#29 的回归结果、恢复授权范围、正式验收缺项与后续补强，以及 2027-01-01 逐单限时离线验收、补测与测试夹具修正。

- [ADR-0004　由监督器串行决定委派启动与取消](../docs/adr/0004-scoped-delegation.md)
- [ADR-0005　单独记录委派完成结果的投递](../docs/adr/0005-completion-delivery.md)
- [ADR-0006　依据启动证据恢复委派，保留未结算预留](../docs/adr/0006-delegation-recovery.md)
- [ADR-0007　由宿主生成复核材料，复核会话不执行命令](../docs/adr/0007-review-evidence.md)
- [ADR-0008　托盘只展示监督器可证明的投递状态](../docs/adr/0008-delegation-observation.md)

## 当前设计

| 文档 | 适合查阅的内容 |
|---|---|
| [06　统一核心与模块解耦](06-unified-core.md) | 工作流、调度、执行器、第三方依赖与验收器的分工 |
| [07　接口、权限与消息契约](07-contracts.md) | 命令、调用号、写入授权、计量、冻结与恢复 |
| [08　能力迁移与联合验收](08-migration.md) | 各版结论、验收反例、发布回退与 3.27 五轮测试 |
| [09　主控输入与工具校验复测](09-pilot-performance.md) | 两版 A、B 配对实测、分段用量和回退结论 |
| [10　CodeBuddy 作者输入复测](10-pilot-author.md) | 固定说明、逐消息对账、五类工程配对结果和时间偏差 |
| [11　B 模式两次定界交错复测](11-pilot-scope.md) | +3 与 +4 的五轮对照、补测和失败成本、暂停采用的原因 |
| [12　作者写入修复与五轮复测](12-pilot-writer-recovery.md) | 失败计量、历史对账、+3 与 +4.1 全部尝试和采用建议 |
| [13　+3 与 +4.1 两时段配对验收](13-pilot-paired.md) | 工单 #1 的 20 项首试、Web B 无改动计量、四个窗口的恢复回退和原判定 |
| [14　+4.1 试用基线与隔离恢复](14-pilot-quarantine.md) | 试用依据、原包隔离、五类工程 A 与 B 写入中断、多文件组件凭证与同窗只读回退 |
| [15　+4.2 发行包与默认安装验收](15-pilot-release.md) | 安装包摘要、旧版兼容条件、14 个离线窗口、只读回退和默认版本切换 |
| [16　+4.2 并发收件与单执行位隔离](16-pilot-concurrency.md) | 工单 #5 的双客户端收件、事务提交顺序、写入授权、退出与唯一回执 |
| [17　+4.2 历史数据跨格式迁移](17-pilot-migration.md) | 工单 #6 的只读试验格式、20 个停机窗口、逐笔对账、异常停止及原格式恢复 |
| [18　WorkBuddy 权限隔离离线复核](18-workbuddy-isolation.md) | 工单 #7 的[当前状态与交接](18-workbuddy-isolation.md#当前状态与交接)、历史越权、独立收件、节点回退与隔离证据 |
| [19　WorkBuddy 派单与查单离线回放](19-workbuddy-orders.md) | 工单 #8 的受理与交付、异常隔离、桌面缺项，以及[对照 T3Code 的异步派发、完成唤醒和单任务回读](19-workbuddy-orders.md#对照-t3code-的委派与反馈) |
| [20　WorkBuddy 拒绝原因与作者提示](20-workbuddy-prompts.md) | 工单 #9 的原始记录、拒绝分类、批次错误定位、旧答复兼容性与桌面缺项 |
| [21　登记临时工程的隔离模拟](21-project-isolation.md) | 工单 #10 的授权范围模拟、五类 A、B 回放、越权拒绝、凭证核对与补丁回退 |
| [22　主动通知离线模拟](22-notification-simulation.md) | 工单 #11 的事件归属、去重、静默、停止提醒和按需查询，实际送达未验证 |
| [23　登录自启离线模拟](23-login-simulation.md) | 工单 #12 的退避停止、异常关闭证据、原窗恢复回退、初验隔离记录与复验范围 |
| [24　写回授权与补丁撤回演练](24-writeback-simulation.md) | 工单 #13 的独立动作授权、漂移和冲突拒绝、补丁证据核对、复测与安全撤回 |
| [25　入站 MCP 离线预检](25-inbound-preflight.md) | 工单 #14 的受限命令、模拟客户端身份、监督器事务与原包 CLI 收件回退，实际服务未启用 |
| [26　可选执行器离线预检](26-executor-preflight.md) | 工单 #15 的历史决策对照、A 与 B 的模拟进程权限、独立复验与回退，实际执行器未启用 |
| [27　+4.4 默认安装与历史对账](27-pilot-release.md) | +4.4 停机切换、+4.3 回退条件、只读菜单栏安装与历次交接 |

图中包含目标能力。当前试用入口、已验证范围和暂缓事项以[路线图](../ROADMAP.md)为准。历史验收记录中的版本号指向当时的本机试验。原始账本、执行日志、旧包和回放数据保留在本地。

## 软件模块架构

![核心、契约、调度与可替换适配器](figures/software.svg)

[交互版](figures/software.html) · [图源](figures/software.architecture.json)

## 运行时架构

![监督器、执行器、隔离副本和独立验收过程](figures/runtime.svg)

[交互版](figures/runtime.html) · [图源](figures/runtime.architecture.json)

## 早期方案

下列文档保留当时的设计背景。手机入口、自动通知和常驻部署等设想不代表试用版已开放这些功能。

- [00　初版设计总览](00-overview.md)
- [01　部署决策与结构](01-architecture.md)
- [02　手机派活与切换](02-phone.md)
- [03　持续监督、告警与验收](03-supervision.md)
- [04　本机变更与回退](04-mac.md)
- [05　分批上线与验收计划](05-acceptance.md)
