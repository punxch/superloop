# GitHub Issues

工单和规格统一发布到 [punxch/superloop 的 GitHub Issues](https://github.com/punxch/superloop/issues)。
在仓库内使用 `gh`，在仓库外显式指定 `-R punxch/superloop`。
仓库公开，发布前检查正文和附件，移除本机路径、私人邮箱和凭据。

## 常用操作

- 创建 `gh issue create --title "标题" --body-file -`，从标准输入读取正文。
- 读取 `gh issue view <编号> --json number,title,body,labels,comments`。
- 列出 `gh issue list --state open --json number,title,body,labels,comments`，按需加 `--label`。
- 添加子工单用 `gh issue create --parent <父编号>`，已有工单用 `gh issue edit <父编号> --add-sub-issue <子编号>`。
- 评论 `gh issue comment <编号> --body-file -`。
- 更新分诊状态用 `gh issue edit <编号> --remove-label <旧标签> --add-label <新标签>`。
- 关闭 `gh issue close <编号> --comment "处理结果"`。

**PRs as a request surface: no.**

## Wayfinder

用带 `wayfinder:map` 标签的工单记录笔记、已有决策和未决问题。
子工单按类型使用 `wayfinder:research`、`wayfinder:prototype`、`wayfinder:grilling` 或 `wayfinder:task`。
无法关联子工单时，在父工单维护任务清单，子工单首行写 `Part of #<父编号>`。

优先使用 GitHub 原生依赖。用 `gh api repos/punxch/superloop/issues/<阻塞方编号> --jq .id`
取得数据库 ID，再用 `gh api --method POST repos/punxch/superloop/issues/<被阻塞方编号>/dependencies/blocked_by -F issue_id=<数据库ID>` 建立关系。
无法使用原生依赖时，在正文注明 `Blocked by: #<编号>`。

按父工单顺序选择首个未关闭、无人认领且没有未解决依赖的子工单。
用 `gh issue edit <编号> --add-assignee @me` 认领。完成后评论、关闭，并把结论和链接写回父工单。
