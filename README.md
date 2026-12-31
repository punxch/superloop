# Superloop

Superloop 在本机调度 AI 开发任务。监督器把请求写入 SQLite 队列，限制可写文件和用量，独立验收候选副本，交付补丁和报告。

**默认安装为 [`v0.3.27+4.4`](design/27-pilot-release.md)，已就绪，未启动派单。** 仅限五类登记临时工程和已有内置样本。0.3.27 保留作只读回退，`v0.3.27+3` 保留作历史对照。原 +4 不采用。手动启动，一次执行一个步骤。继续暂停上下文压缩，跳过 WorkBuddy 桌面直连，不开放真实工程。

[macOS 菜单栏](ui/tray/)使用长桥 GPUI Kit。手动打开 `releases/0.3.27+4.4/Superloop.app`，点击菜单栏图标可查看执行位、任务队列和 Agent 流程。无任务时展示 A、B 流程预览。应用只读状态，不启动服务或派单。旧版 +4.3 保留，回退条件见[停机切换记录](design/27-pilot-release.md)。

[两时段配对验收](design/13-pilot-paired.md)中，+4.1 首试交付 10/10，两个正常窗口均可恢复回退。+3 的 Web B 无改动，原双侧验收未通过。[离线复核](design/14-pilot-quarantine.md)保留了 +4.1 原包隔离后无法恢复的记录。+4.2 可在核对异常关闭证据后恢复同一窗口并退至首版只读查询，隔离继续有效。试用限独立安装和可丢弃的工程副本，隔离后停止派发并保留现场。

[工单 #5 的单执行位验证](design/16-pilot-concurrency.md)覆盖两个客户端并发收件、重复请求和取消交错。多任务并行写入仍关闭。[工单 #2](https://github.com/punxch/superloop/issues/2) 保留四笔历史预留，等待可信终态。

[工单 #6 的离线迁移验证](design/17-pilot-migration.md)覆盖 20 个停机窗口。试验格式 2 只供历史查询，发行版继续使用格式 1。回退从原备份恢复。

[工单 #7 的隔离验证](design/18-workbuddy-isolation.md#当前状态与交接)沿用当前 macOS 用户，WorkBuddy 保持日常登录。已离线模拟独立后台身份和进度节点，保留同账户越权结论。实际进程与控制接口仍缺证据，桌面直连保持关闭。#8、#9 的桌面实测均须先通过 #7 并分别获准。

[工单 #8 的 A、B 派单与查单回放](design/19-workbuddy-orders.md)核对了受理、交付和隔离待复核三种结果。实际桌面新派与换会话查单仍待验证。

[工单 #9 的源码修复](design/20-workbuddy-prompts.md)区分格式错误与窗口无效，整批拒绝时标明出错项、步骤和字段。试用窗口单独归档拒绝文件，已离线验证整窗恢复和实际只读回退。+4.3 已包含修复。工单保持开启，实际桌面显示待验证。

[工单 #10 的工程隔离模拟](design/21-project-isolation.md)用五类登记临时工程复验 A、B 的 10 组历史交付。补丁均在独立副本复测并撤回。真实工程仍未授权。

[工单 #11 的主动通知模拟](design/22-notification-simulation.md)验证了空队列静默、重复提醒抑制和送达不明时停止提醒。仅使用历史记录和模拟时钟。实际主动通知和后台巡检保持关闭。

[工单 #12 的登录自启模拟](design/23-login-simulation.md)中，本地修复版在退避期间停止或重启次数耗尽后，均能恢复故障窗口并在隔离下只读回退。原包两份旧现场仍缺关闭证据，累计验收超时。+4.3 已包含修复，仍须手动启动。

[工单 #13 的写回边界演练](design/24-writeback-simulation.md)在独立 Git 副本中复测并撤回 10 份已验收补丁。正式仓库写回仍未获准。写回、提交、推送、合并与部署分别授权。

[工单 #14 的入站 MCP 离线预检](design/25-inbound-preflight.md)覆盖模拟身份与命令限制、原包 CLI 收件去重和只读回退。入站服务保持关闭，真实客户端身份与服务权限尚未验证。

[工单 #15 的可选执行器离线预检](design/26-executor-preflight.md)用两种模拟格式回放同一批执行记录，核对核心决策、授权和独立验收。Claude Code 等实际执行器未接入，A、B 的可用范围不变。

[工单 #18–#29 的单执行位委派离线复核](design/29-delegation-offline.md)记录了串行启动与取消、持久化完成投递、按证据恢复和托盘只读快照的实现与回归结果。2027-01-01 #18–#29 已逐单完成限时离线验收并关闭（计时、补强与首试记录见各工单评论及设计文档）。[工单 #30](https://github.com/punxch/superloop/issues/30)保持未授权，默认安装、试用范围与后台状态不变。

[路线图](ROADMAP.md) · [设计目录](design/README.md) · [术语表](GLOSSARY.md) · [试用指南](packaging/GUIDE.md)

## 从源码构建

使用支持 Rust 2024 的工具链。以下命令在仓库根目录执行，不调用模型。第一次构建需要 Cargo 能取得锁定的依赖。

```sh
cargo test --workspace --locked
RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=cargo --remap-path-prefix=$PWD=superloop" \
  cargo build --release --locked --bin superloop
./target/release/superloop --version
./target/release/superloop --help
```

默认测试覆盖独立于本机历史数据的行为。需要原始存档的回放保留了 `#[ignore]` 标记和来源说明。有配套本地资料时，可用 `cargo test --workspace --locked -- --include-ignored` 运行完整套件。

## 提交与推送前的隐私检查

新克隆的仓库需要单独启用 [Git 钩子](.githooks/)。在仓库根目录执行以下命令，需有 Python 3。若已有自定义钩子，先合并现有配置。

```sh
git config --local core.hooksPath .githooks
git hook run pre-commit
```

提交时检查暂存文件、文件名、提交说明、作者和提交者。推送时复查待推分支和标签能访问的全部历史，包括后来已删除的内容和附注标签的创建者。检查只在本机运行。

- 身份邮箱使用 GitHub 的 `noreply` 地址。在 [GitHub 邮箱设置](https://github.com/settings/emails) 复制自己的地址，用 `git config --local user.email '你的隐私邮箱'` 设置。检查作者和提交者时还要留意环境变量或 `--author` 覆盖。
- 文件和说明中避免写入个人目录、卷名、主机名或真实邮箱。用相对路径、运行时配置和示例邮箱代替。钩子会放行 GitHub 隐私邮箱和 `example.com` 等示例域名。
- 提交被拦截时，按提示修改并重新暂存。推送被拦截时，先修正含隐私信息的历史提交或标签，追加删除内容的提交仍会保留原记录。

用 `python3 -IBS tests/test_privacy_hooks.py` 在临时仓库运行测试。钩子依靠模式匹配，无法识别任意编码或压缩包内的内容。未启用钩子的克隆及跳过校验的操作不受保护。

## 打包与诊断

[本机切换记录与包摘要](design/27-pilot-release.md)说明了当前安装状态。包内指南保留候选验收时的说明，以便逐字节复核。GitHub 仅保存源码、文档和标签。

在登记的 Apple 芯片 Mac 上使用 Python 3.14。以下命令只在 `var/` 下新建独立试用目录并诊断，不激活、不派单。保留原安装和队列。

将下方的 `示例卷` 换成已登记的外置卷名。每个运行试用程序的终端都要设置 `SUPERLOOP_VOLUME`，只填卷名。未设置或挂载位置不符时，卷检查失败。

```sh
export SUPERLOOP_VOLUME='示例卷'
pilot_root=$(python3.14 -IBS packaging/package.py)
(cd "$pilot_root" && ./releases/0.3.27+4.4/superloop pilot doctor)
```

试用程序核对安装路径、文件摘要、指定外置卷的挂载位置和本机工具路径。A 依赖 Codex CLI。B 还需要支持 `--system-prompt` 的 CodeBuddy CLI、Node、Bridge 和 Agent Rack。登录凭据、第三方工具和旧版安装均由本机提供。新解包目录缺少 B 的桥接依赖时，诊断会列出缺项。**实际派单会消耗模型额度。** 激活、派单、取件和回退见[操作指南](packaging/GUIDE.md)。

## 两种分工

| 模式 | 开发与复核 |
|---|---|
| A | 只读 Codex 生成内容，独立写入程序凭一次授权落盘，另一个只读会话复核差异和公开测试。 |
| B | Codex 异步派发一次性票号。CodeBuddy 受限编辑后，经宿主核对唤醒全新 Codex 会话，只读复核差异和公开测试。 |

监督器确认写入者退出并封存候选。只有独立验收通过且交付证据齐全，队列才签发成功回执。

[B 作者五轮复测](design/10-pilot-author.md)以 [0.3.27+2](design/09-pilot-performance.md) 为基线。固定单文件编辑说明后，CodeBuddy 作者输入减少 39.90%，B 总用量减少 10.71%。25 项 B 都省了 token，24 项更快。A 同期也提速，耗时变化不能全部归因于作者优化。

## 仓库结构

| 路径 | 用途 |
|---|---|
| [crates](crates/) | Rust 工作区。包含决策核心、契约、应用调度、适配器和命令行入口。 |
| [extensions](extensions/) | 执行器、写入授权、工程准备和独立验收所需的适配文件。 |
| [tests](tests/) | 试用版固定样本、依赖锁和[分段用量与配对复核](tests/pilot/)。 |
| [packaging](packaging/) | [资源清单](packaging/assets.txt)、打包程序和试用指南。 |
| [design](design/README.md) | 当前设计、两张架构图、接口契约、迁移记录与早期方案。 |
| [docs/adr](docs/adr/) | 已确认的架构决策及其取舍。 |
| [docs/agents](docs/agents/) | [GitHub Issues](https://github.com/punxch/superloop/issues) 的使用约定、分诊标签和领域文档规则。 |

本机的 `archive/`、`desk/`、`releases/`、`var/`、`target/` 和分阶段试验工具不随 Git 分发。保留本机历史证据和运行区，避免用清理命令删除它们。
