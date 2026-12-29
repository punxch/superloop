# 01　部署决策与结构

[返回总览](README.md)　·　[手机交互](02-phone.md)　·　[本机变更](04-mac.md)

## 1. 入口选择

沿用手机已经验证过的「连接电脑 → WorkBuddy 桌面端 → 本地工具」。将工作空间固定到 `S/desk`。用户在这个空间里说中文，WorkBuddy 负责追问、解释方案和复述结果。选择指定的业务项目时使用白名单别名，例如「票务」。WorkBuddy 没有直接编辑业务项目的职责。

**首选项目级规则和技能 + 本地文件队列。** 规则识别意图，Skill 按固定字段生成请求并调用工作空间内的轻量客户端。客户端只允许创建、查询、补充、暂停、恢复、切换、取消、确认、取报告等动作。现有全局 MCP 可以继续独立使用。

依据 [WorkBuddy 项目配置](https://www.workbuddy.cn/docs/workbuddy/From-Beginner-to-Expert-Guide/Function-Description/Project)，项目可带 `.codebuddy/rules/` 和 `.codebuddy/skills/`。本机仍需验证客户端 5.13.2 在手机新任务、普通本地工作空间和不同项目入口是否都自动加载。如果只对项目生效，先用专用的私有本地项目做验证。若需要共享、上传组织项目或扩大权限，停止这条集成路径。可在同一空间内手动选技能或显式引用操作说明继续试验，不能把手动试验算作自然语言自动路由通过。

**备选入口** 为一项自定义的 [WorkBuddy stdio 连接器](https://open.workbuddy.cn/docs/connector)。只暴露业务动作，沿用相同队列。需要另行授权后才能向现有配置增加一个服务。连接器断开不影响队列。不要把通用终端、任意工作目录、任意模型参数、原始 Agent Rack 或 Bridge 写工具暴露给手机。

## 2. 谁做决定

```mermaid
flowchart TD
  P["手机 App · 连接此 Mac"] <--> W["WorkBuddy 专用工作空间<br/>理解中文、澄清、展示进度"]
  W <--> F["收件箱与状态快照<br/>固定动作、请求编号"]
  F <--> S["Superloop 本机监督进程<br/>队列、策略、检查点、验收、通知记录"]
  S <--> R["Agent Rack · 每个作业独立 stdio"]
  R --> A["A · Codex CLI 开发"]
  R --> B["B · Codex CLI 只读监督"]
  B --> M["受限 Bridge · 检查任务范围"]
  M --> C["CodeBuddy CLI 分项开发"]
  A --> D["本任务唯一的工作副本"]
  C --> D
  D --> V["独立测试和差异核验"]
  V --> S
  S --> N["最小化状态与待处理事项"]
  N --> W
```

| 角色 | 职责 | 权限上限 |
|---|---|---|
| WorkBuddy | 识别需求、整理验收条件、展示事实、转发控制指令 | 只操作专用收发区，不能自行把失败改成完成 |
| 监督进程 | 校验请求、分配任务 ID、持久化、独占写锁、监督进程组、安排验收和返工 | 本机用户权限，不使用 root，不接收任意命令行 |
| Agent Rack | 创建 Codex 会话、读取事件、同模式续聊、请求取消 | 作业专属配置，只注册 codex，单会话，关闭 SSE 旁路 |
| Codex A | 分析、编辑、运行测试、提交验收结果 | `workspace-write`，只写隔离副本的获准范围，不加载开发委派工具 |
| Codex B | 规划、审查、下发单项任务、逐项测试、决定返工 | `read-only`。仅获准的 Bridge 业务写动作例外 |
| Bridge 与 CodeBuddy | 受理一个范围受限的子任务、交回文件变化和执行证据 | 单个工作副本，默认仅 Read/Write/Edit，禁止 Shell 和递归 MCP |
| 独立验收器 | 读取真实差异，按固定测试配置复测 | 无模型凭据、无网络、测试源码只读，临时输出独立 |

## 3. 两条执行路径

**A · 直做。** 监督进程创建工作副本并保存基线，Agent Rack 启动 Codex。Codex 在授权范围编辑并自测。监督进程审查差异和测试输出，再决定完成、返工或待确认。返工仅在上一轮结束后发送。保持同一工作副本与相同权限时使用保存的 Codex 线程号，禁止用 `--last`。本机已验证 `--profile`、`--sandbox` 应放在 `resume` 前。即使进程成功退出，也必须验收交付物。

**B · 分工。** Codex 先交任务图，列出每项的依赖、范围、验收标准和预期文件。第一版只执行串行图。监督进程将已同意的范围与预算传给 Bridge。Bridge 在运行前验证项目、基线、任务键、相对路径与额度。CodeBuddy 只处理当前子任务。Codex 审查实际 diff 并跑对应测试，未通过不得放行依赖项。全部通过后再跑集成测试和独立复测。CodeBuddy 不需要 Shell。B 失败时不能静默改为 A 补代码。

**实施前必须补的边界。** Codex 的只读沙箱不能替独立 MCP 子进程限制写入。Bridge 的 `scope` 变化核对在执行后发生，不能独自防止越界写入。要在调用前验证真实路径、限制符号链接和硬链接逃逸，运行时使用独立的工具/文件系统限制和无外部挂载的可丢弃副本，结束后对照完整变化。约束验证不通过时禁用写入。上次 macOS 固定两文件限制是测试实现，不能原样扩展成整盘权限。

## 4. 复用边界与需要新开发的部分

| 部分 | 复用 | 需要补齐 |
|---|---|---|
| [Agent Rack](https://github.com/lakpriya1s/agent-rack/tree/686ed7b098937b47856ea8cc1a066b62ce03fd64) | JSONL 适配、session、日志、退出码补丁 | 生命周期交给外层进程，持久导出线程 ID、工具事件摘要、取消及后代进程确认。重启后原内存会话不能直接使用 |
| [Bridge](https://github.com/ywu73/codex-workbuddy-subagent/tree/c595e88756db9e745027167bd29a3b8062028857) | stdio、前台委派、执行前后对照、任务记录 | 每作业独立 DB、必填范围、外部写屏障、传回心跳和确定的取消结果。同一工作副本只有一个写者 |
| [监督 Skill](https://github.com/boway033-cell/codex-workbuddy-development/tree/13fc410b22e0b4a0f4a1257da4f4d0aaa0ec8849) | 规划、交接、复核、返工 | 去除样例文件名和默认 Git 交付行为。常驻检查由进程完成 |
| 6832 与 7429 | 请求、状态、测试、回执的实测流程 | 替换硬编码票号、临时计时器和文件名。支持多订单的持久化、版本校验与事件追踪 |

Codex 的 [非交互模式](https://developers.openai.com/codex/noninteractive/) 和 [MCP 工具配置](https://developers.openai.com/codex/mcp/) 是集成依据。[Agent Rack 的内存 session](https://github.com/lakpriya1s/agent-rack/blob/686ed7b098937b47856ea8cc1a066b62ce03fd64/src/engine/session.ts) 与 [Bridge 启动时处理遗留任务的逻辑](https://github.com/ywu73/codex-workbuddy-subagent/blob/c595e88756db9e745027167bd29a3b8062028857/mcp-server/src/background-plan-manager.ts#L56-L68) 决定了不能用工具进程内状态替代外层台账。

## 5. 初版刻意保留的限制

本机单用户、单台 Mac、单卷、同一时刻一个写任务。不加公网监听、外部中转、消息机器人或新增模型提供商。暂不接入 GitHub 交付、并行写入、自动合并和自动发布。登录和任何登录异常均由用户处理，系统只把原工具的失败状态列入任务记录。
