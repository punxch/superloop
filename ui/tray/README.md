# Superloop 菜单栏

本机安装时，将 `Superloop.app` 保留在 `releases/0.3.27+4.4/` 下。双击应用后，点击 macOS 菜单栏的环形箭头查看流程。关闭窗口保留菜单栏图标，选择「退出托盘」只退出监视器。需要快捷入口时可使用 Finder 替身，移动应用会令它无法定位同一份运行区。

- 当前没有任务时可切换 A、B 流程预览。接到任务后自动跟随它的模式。多文件任务显示当前组件序号。
- 卡片中的箭头表示角色交接，绿色勾表示该阶段已通过，当前卡片显示进度。编辑完成和交付成功分别标注。只有队列确认最终回执才会显示已交付。
- 每 800 毫秒从后台读取本机选版信息、监督器身份、`monitor.json` 和当前尝试的 `flow.json`。窗口和进程不匹配时不保留旧进度。角色阶段仅供显示，不能用来判断是否可以派单、重试或验收。短暂阶段可能在两次读取之间完成。
- 不读取工作副本、会话、许可或队列数据库。应用不提供写入、派单、启停、外部推送和自启功能。

## 构建

独立 Rust 工作区使用 [长桥 GPUI Kit](https://github.com/longbridge/gpui-kit) 1.2.0 和 AppKit 的 NSStatusItem。需要 Apple 芯片 Mac、Xcode、Metal 工具链、CMake、Python 3.14、rustup 和 Rust 1.100.0。命令行发行版使用原工具链。安装同版本 CLI 后，在仓库根目录执行以下命令。

```sh
rustup toolchain install 1.100.0 --profile minimal --no-self-update
python3.14 -IBS ui/tray/package.py
```

构建脚本在发行目录旁生成独立 ZIP 和 SHA-256 文件，并把本机签名的应用安装到对应版本子目录。已存在的同版应用和存档不会被覆盖。脚本不会启动服务或应用。版本切换和回退参见[本机安装记录](../../design/27-pilot-release.md)。
