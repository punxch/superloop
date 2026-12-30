<!-- CODEGRAPH_START -->
## CodeGraph

仓库根目录有 `.codegraph/` 时，检索、定位或理解代码必须先用 CodeGraph，再按需使用 `grep`、`find` 或直接读取源码。

- 优先调用 MCP 工具 `codegraph_explore`。将 `projectPath` 设为当前仓库根目录的绝对路径，按符号名、文件名或具体问题查询源码和调用关系。
- MCP 不可用时，在仓库根目录运行 `codegraph explore "符号名或问题"`。例如，`codegraph explore "volume_identity volume_root"` 可查看外置卷校验逻辑。
- 索引提示过期时，直接核对相关文件的最新内容，必要时运行 `codegraph sync`。索引未覆盖的内容可用常规工具补查。

没有 `.codegraph/` 时使用常规检索。仅在用户要求时运行 `codegraph init`，索引保留在本地。
<!-- CODEGRAPH_END -->

## Agent skills

本项目的文档、资料和工单统一按 Matt Pocock 工作流维护，停用 PSTACK。先查已有工单和[设计目录](design/README.md)，补充原记录，避免维护两份待办。原始账本、运行日志和本机配置留在本地，只发布脱敏结论。

### Issue tracker

Superloop 的工单和规格使用 GitHub Issues，见 `docs/agents/issue-tracker.md`。

### Triage labels

采用五个默认分诊标签，见 `docs/agents/triage-labels.md`。

### Domain docs

使用单一领域（single-context），各 crate 共用术语表和架构决策记录，见 `docs/agents/domain.md`。
