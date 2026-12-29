# Superloop 设计目录

[项目首页](../README.md) · [路线图](../ROADMAP.md) · [试用指南](../packaging/GUIDE.md)

## 当前设计

| 文档 | 适合查阅的内容 |
|---|---|
| [06　统一核心与模块解耦](06-unified-core.md) | 工作流、调度、执行器、第三方依赖与验收器的分工 |
| [07　接口、权限与消息契约](07-contracts.md) | 命令、调用号、写入授权、计量、冻结与恢复 |
| [08　能力迁移与联合验收](08-migration.md) | 各版结论、验收反例、发布回退与 3.27 五轮测试 |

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
