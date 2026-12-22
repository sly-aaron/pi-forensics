# 项目打包 / Portable EXE

日期：2026-11-26

## 1. 目标

产出一个 Windows onedir 便携目录：

```text
dist/pi-forensics/
  pi-forensics.exe          # GUI / controller 双入口
  _internal/
    gui/index.html
    ctl/forensics_ctl.py
    tools/...
    config/...
    .agents/...
  tasks/                    # 运行时创建
```

不追求单文件，便于：

- 保留 GUI 静态资源
- 替换/更新 controller
- 用户查看日志与任务目录
- 避免单文件每次解压慢

## 2. 构建

前置：

- Python 3.13 + PyInstaller 6.x
- 项目依赖：`requests`、`pycryptodome`、`pyyaml`（平台适配/配置）
- 取证工具链（LovelyCarve、Sleuthkit、dissect、tshark 等）**不打包**，由用户按环境安装

推荐命令（构建 + 复制演示任务 + 清理日志 + 打 zip）：

```bash
cd <PROJECT_ROOT>
python -I -X utf8 scripts\build_portable.py
```

只重建目录、不跑 PyInstaller：

```bash
python -I -X utf8 scripts\build_portable.py --skip-build
```

直接构建：

```bash
pyinstaller --noconfirm --clean packaging\pi_forensics.spec
```

输出：

```text
dist\pi-forensics\pi-forensics.exe
dist\pi-forensics\tasks\sandbox
dist\pi-forensics\tasks\sandbox-agent
exports\pi-forensics-portable-<日期>.zip
```

启动：

```bash
dist\pi-forensics\pi-forensics.exe
# 默认 GUI，浏览器/窗口打开 127.0.0.1:8765
```

controller 模式（GUI 内部也会用）：

```bash
dist\pi-forensics\pi-forensics.exe --ctl status --task tasks\xxx
```

## 3. 入口设计

`packaging/pi_forensics_launcher.py`：

- 无参数：启动 `gui.server`
- `--ctl ...`：导入 `ctl/forensics_ctl.py` 并执行
- `-X utf8 -I <path>/forensics_ctl.py ...`：兼容 GUI 旧式 subprocess 调用（frozen 时自动剥离解释器参数）
- 设置 `PI_FORENSICS_ROOT` 为 exe 所在目录，`tasks/` 放在 exe 旁边

`gui/server.py` 在 frozen 模式：

- `RESOURCE_ROOT = sys._MEIPASS`（代码/静态资源）
- `APP_ROOT = exe 所在目录`（tasks、inbox、用户数据）
- controller 子进程调用 `sys.executable --ctl ...`

## 4. 已验证 / 未验证

已验证：

- Python `compileall`
- GUI 源码启动（非 frozen）
- 平台接口导入 GUI action
- PyInstaller onedir 构建
- 冻结模式 `--ctl --help` / `--ctl status`
- 冻结模式 GUI 启动（`/` 返回 200）
- `tools.exam_platform` 在冻结模式可导入（连接失败路径已验证）
- frozen GUI 通过 `-X utf8 -I .../forensics_ctl.py` 调用 controller；中文路径 stdout 为 UTF-8，不再显示 `?`
- 离线假平台全流程：`scripts/test_platform_flow.py`
- GUI 无头回归：`scripts/test_gui_smoke.py`（页面资源/按钮/action/文档导入）

未验证：

- 平台 fetch/submit 在真实授权账号上端到端
- Windows 代码签名、杀软误报、图标/版本信息
- 没有 Pi CLI 的便携机上完整 solve 流程

## 5. 已知边界

- Pi CLI 不打包，需用户自行安装并配置 provider。
- LovelyCarve/Sleuthkit/tshark/Volatility 等不打包，按 `tools/tool_matrix.md` 安装。
- 模型凭据不打包；不要提交 `~/.pi`、`.env`、token。
- 正式赛禁止外部 AI；打包版仅用于授权环境。

## 6. 后续

1. 构建后运行 `pi-forensics.exe`，确认 GUI 可打开。
2. 在 GUI 中新建任务，确认 `tasks/` 写在 exe 旁边。
3. 触发一次 `platform-status`，确认 frozen controller 调用正常。
4. 如需单文件，再评估 `--onefile` 的启动时间与临时目录问题。
5. Tauri 壳见 `docs/RUST-GUI-EVALUATION.md`。
