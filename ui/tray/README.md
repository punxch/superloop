# Superloop 菜单栏

将 `Superloop.app` 保留在 `releases/0.3.27+4.4/` 下。双击应用后，点击 macOS 菜单栏的 Superloop 图标查看流程。按 Esc 或 ⌘W 关闭面板，图标留在菜单栏。「退出托盘」或 ⌘Q 只退出监视器。需要快捷入口时可使用 Finder 替身，移动应用会令它无法定位同一份运行区。

## 离线演示

面板右上角选择「离线演示」。托盘未运行时，也可在仓库根目录直接打开演示页。

```sh
open releases/0.3.27+4.4/Superloop.app --args --demo
```

默认循环展示 B 委派成功的 35 秒流程，终点停留 5 秒。一个任务只占一个模拟执行位。所有动作、模型名、时间、Token 和回执均为内存中的示例。演示不创建真实任务，不调用模型，不修改队列、许可或账本。离线时菜单栏显示圆形播放图标，暂停读取真实状态。直接用 `--demo` 启动不访问运行区。

- **对照路径**　B 展示一次性票号受理、派发回合退出、CodeBuddy 编辑、宿主核验、主动唤醒只读 Codex 和独立验收。A 展示 Codex 生成候选、写入器消费一次性许可、独立复核与验收。
- **切换场景**　「成功」走到签发回执。「取消」先撤销许可、等待退出，忽略迟到结果。「异常」在候选摘要不符时隔离任务。后两条路径都不会进入只读复核或签发回执。
- **检查节点**　点击卡片固定节点详情，再点一次或选择「恢复跟随」。右侧时间线按最新事件在前排列，可滚动查看。点击已发生的模拟事件会跳转并暂停。
- **播放控制**　底部从左到右依次为重播、上一事件、播放或暂停、下一事件、循环和倍速。单步会暂停播放。右上角日月图标可切换深浅色。切回实时页或关闭面板会清空演示进度。同一托盘进程重开面板时保留所选的实时或离线模式。

## 实时监控

- 当前没有任务时可切换 A、B 流程预览。接到任务后自动跟随任务模式。多文件任务显示当前组件序号。绿色勾表示已通过该阶段。只有队列确认最终回执才会显示已交付。
- 在工作线程每 800 毫秒只读检查本机选版信息、监督器身份、`monitor.json` 和当前尝试的 `flow.json`。首次读取也在工作线程完成。等待外置卷时可切换到演示，跨模式返回的旧结果会被丢弃。窗口和进程不匹配时不保留旧进度。时间线仅记录本次面板观察到的变化，最多 32 条，时间从开始观察当前任务算起。短暂阶段可能在两次读取之间完成。界面不参与派单、重试或验收决策。
- 权限和上下文是角色设计说明。实时快照未提供的模型、耗时和用量显示「未上报」。应用不读取工作副本、会话、许可或队列数据库，不提供写入、派单、启停、外部推送和自启功能。

## 构建和离线检查

独立 Rust 工作区使用 [长桥 GPUI Kit](https://github.com/longbridge/gpui-kit) 1.2.0 和 AppKit 的 NSStatusItem。需要 Apple 芯片 Mac、Xcode、Metal 工具链、CMake、Python 3.14、rustup 和 Rust 1.100.0。命令行发行版使用原工具链。安装同版本 CLI 后，在仓库根目录执行以下命令。

```sh
rustup toolchain install 1.100.0 --profile minimal --no-self-update
RUSTC="$(rustup which --toolchain 1.100.0 rustc)" rustup run 1.100.0 cargo test --release --locked --manifest-path ui/tray/Cargo.toml
RUSTC="$(rustup which --toolchain 1.100.0 rustc)" rustup run 1.100.0 cargo run --release --locked --manifest-path ui/tray/Cargo.toml --features visual-tests -- --gallery
python3.14 -IBS ui/tray/package.py
```

`--gallery` 仅在启用 `visual-tests` 时可用。它在隐藏的 GPUI 窗口内点击控件，使用合成快照检查模式隔离，并将六张面板渲染图写入 `ui/tray/target/previews/`。常规发行包不含此测试入口。

构建脚本在发行目录旁生成独立的 r2 ZIP 和 SHA-256 文件，并把本机签名的应用安装到对应版本子目录。已存在的同名应用和存档不会被覆盖。脚本不会启动服务或应用。版本切换和回退参见[本机安装记录](../../design/27-pilot-release.md)。
