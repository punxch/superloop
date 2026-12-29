# Superloop 0.3.27+1 本机试用指南

本版适用于登记的 Apple 芯片 Mac 和正常挂载的指定外置卷。只运行内置样本。模型写入范围限临时副本中的 `units.py` 和多文件样本的 `returns.py`。交付物是补丁和报告。不要把真实仓库、凭据或用户数据放进试用目录。

## 安装和诊断

在每个运行试用程序的终端设置 `SUPERLOOP_VOLUME`。把下方的 `示例卷` 换成已登记的外置卷名，只填卷名，不含目录分隔符。若 `pilot doctor` 返回 `volume: false`，先核对卷名、挂载位置和当前目录所在的设备。

已有首版运行区时，先按下方的“版本切换与回退”升级。新安装按下列步骤激活。独立安装时，在同一台机器的指定卷上新建空目录，从包所在目录用 `shasum -a 256 -c superloop-0.3.27+1-macos-arm64.tar.gz.sha256` 检查文件，再用 `tar -xzf superloop-0.3.27+1-macos-arm64.tar.gz -C 新建的空目录` 解包。切换到解包根目录。请保留原版本及数据，禁止解包覆盖原安装。

```sh
export SUPERLOOP_VOLUME='示例卷'
SL=./releases/0.3.27+1/superloop
"$SL" --version
"$SL" pilot doctor
"$SL" pilot activate 0.3.27+1
"$SL" pilot start
```

确认 `verified` 和 `A` 为 true 后再激活。A 要求 Git、系统沙箱、Homebrew Python 3.14、Codex 和本机已配置的登录。B 还依赖本机 Node、CodeBuddy、原有 Bridge、Agent Rack 和独立登录环境。发行包不含第三方执行器、登录文件或历史数据。独立解包默认只配有 A 的适配材料。诊断只查本地文件，登录有效性由实际调用确认。用户自行管理登录。

保持首个终端运行。记录输出中的窗口号。出现 `OPEN` 后，在同一根目录另开终端，把下方的示例窗口号换成实际值。试用程序不注册系统服务，不操作 WorkBuddy。

## 五类工程

用 `pilot doctor` 查看 `projects` 中各样本的额外工具是否就绪。只接受下表中的登记名。限幅、可改文件和必检项均由登记表确定。

| 工程 | 验收范围 | 额外工具 |
|---|---|---|
| `pure` | 单文件计算、边界值和输出字段 | 无 |
| `multi` | 两个组件合并成一份补丁后复测 | 无 |
| `database` | SQLite 升级、数据与回退 | 无 |
| `web` | 临时 HTTP 服务和浏览器交互 | 本机 Codex 运行时的 Node、Playwright 和 Chromium |
| `modules` | Python 与 Node 的模块交接 | 本机 Codex 运行时的 Node |

## 派单与取件

**派单会消耗模型额度。** A 由 Codex 直接开发。B 由 Codex 主控、CodeBuddy 开发。多文件工程每项调用两次组件流程，完成整体验收后只出一份队列回执。原 `pilot submit 窗口 请求号 A|B 限幅值` 仍只运行 units，限幅值为 3 至 99 的整数。每次试用只开一个窗口，任一时刻只执行一个步骤。不要并行使用其他安装目录。

```sh
SL=./releases/0.3.27+1/superloop
W=P0123456789
"$SL" pilot status "$W"
"$SL" pilot project "$W" req01 pure A
"$SL" pilot card "$W"
```

`已投递` 表示文件送达。读取 `card` 查看是否受理、任务号、控制版本、执行者和回执。相同窗口、请求号与内容重送只返回原结果。修改内容时换请求号。窗口切换后不能重新投递已完成的业务。

如需在安全点暂停、恢复或取消，运行 `"$SL" pilot control "$W" ctl01 J001 1 pause`。把 `1` 换成任务卡上的当前控制版本。后续操作分别用新请求号和 `resume` 或 `cancel`。取消后核对回收结果。

看到唯一成功回执后，运行 `"$SL" pilot export "$W" J001`。返回的 `delivery` 目录包含 `diff.patch` 与 `report.json`。重复导出只核对既有文件。应用范围限同一个临时样本。若 `doctor` 确认 B 可用，可另用 `"$SL" pilot project "$W" req02 multi B`，成功后按任务卡的实际任务号取件。

## 停机、备份和恢复

确认期望的任务均已验收。停止命令立刻关闭收件，等待当前步骤退出。未启动任务保留原状态，下一窗口不会自动领取。等待首个终端正常返回，再执行备份。

```sh
"$SL" pilot stop "$W"
"$SL" pilot status "$W"
"$SL" pilot backup "$W"
"$SL" pilot restore "$W"
"$SL" pilot restored "$W"
```

核对原任务卡和还原卡的最后事件、任务号、回执和计量。备份在 `var/phase3-27/backups/窗口号`。单独保管 `pins/窗口号.json` 中的摘要。还原只写入 `restored/窗口号`，不会覆盖原库或重新投递。保留整个运行区及版本清单。历史预留继续在原账本核对。

## 版本切换与回退

从 0.3.27 升级时，先在原目录用旧程序停机，备份并恢复每个历史窗口。把新版解包到旁侧空目录，核对两份清单中共用文件的摘要一致。仅将新增文件按清单放入原目录，不覆盖共用脚本、旧版程序或运行区。以下命令均在两版共存的根目录执行。

```sh
SL=./releases/0.3.27+1/superloop
OLD=./releases/0.3.27/superloop
"$SL" pilot doctor
"$SL" pilot switch 0.3.27+1
"$SL" pilot start
```

等待新版窗口完成，按上节停机、备份并恢复。用下列命令关闭本版入口。

```sh
"$SL" pilot rollback "$W"
"$SL" pilot doctor
"$SL" pilot status "$W"
```

确认 `rolled_back`、`open=false` 和原回执。此时禁止启动与派单。需要重新试用时，先核对已处理请求和残留预留，再选择 `pilot activate 0.3.27+1`，手动 `pilot start` 创建不同窗口。两版共存时，可继续回到首版。

```sh
"$SL" pilot switch 0.3.27
"$OLD" pilot status "$W"
```

首版可查询新版只读任务卡。工程补丁的导出和备份恢复需切回新版。首版要重新接单，需显式运行 `"$OLD" pilot activate 0.3.27` 和 `"$OLD" pilot start`，它只接受原 units 样本。每次启动创建新窗口。交接会对照各窗口的库、备份、已接收请求、调用、预留和回执。发现未决状态、缺件、清单变化或执行位占用时停止。保留原记录，不删除锁文件或覆盖数据库。旧实验版本不能接管。

## 故障排查

| 现象 | 处置 |
|---|---|
| 清单异常或卷身份变化 | 停止写入，核对挂载位置和安装包摘要。保留原目录，用新的空目录验证安装 |
| B 缺项 | 查 `additional_B_missing`，核对本机登记工具与登录。不会自动改派 A |
| 执行位占用 | 用 `pilot status` 查现有窗口。不要删除锁文件 |
| 已投递但任务未出现 | 等待任务卡更新。核对窗口号和拒绝原因。同一请求重送时保持内容不变 |
| 监督器异常退出 | 守护最多尝试重启两次。核对窗口、事件与原回执。活动调用不明、超限或身份不符时停止派发 |
| 守护异常、隔离或用量未知 | 先核对相关进程退出、授权撤销、步骤库、调用和原业务回执。保留现场与预留，禁止清锁、重发或把未知用量计零 |
| 备份不一致 | 停止恢复，保留原库和出错副本。按原始清单逐个检查摘要，不可用新摘要覆盖原记录 |
