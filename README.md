# bugku-cli — Bugku 比赛真题 AI 自主刷题 CLI & 实时控制台

> 面向**通用 AI Agent**（Codex / Claude Code / Gemini CLI / Cursor / Windsurf / OpenCode / WorkBuddy / Antigravity 等）设计的 **Bugku 比赛真题 (`gid=2`)** 纯 JSON 命令行工具、多代理原子防撞题调度器与 **Nova Liquid Glass** 本地实时进度面板。

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-d7ff65.svg)](./LICENSE)
[![FastAPI](https://img.shields.io/badge/Dashboard-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

---

## 极简开箱用法（Windows 便携 `.exe` 版）

前往 [GitHub Releases](https://github.com/Ser1oux/bugku-cli/releases/latest) 下载 `bugku-cli-v0.2.1-windows-x64.zip` 解压（或运行 `.\build_exe.ps1` 本地构建后打开 `release/` 目录）：
1. 双击 **`BugkuPanel.exe`** 自动打开 `http://127.0.0.1:8765/`；
2. 点击顶部 **「🔐 登录 Bugku」**，直接用 **账号 + 密码 + 图形验证码** 登录（也支持粘贴 Cookie）；
3. 点击 **「⚡ 快速同步」** 或 **「全量同步」** 拉取比赛真题与已解记录；
4. 点击 **「✨ Agent 提示词」** 一键复制（自动填入你本机路径），丢给任意 AI Agent 即可全自动并行刷题并实时监控！

---

## 核心特性（v0.2.1）

- **纯 JSON CLI 驱动 (`bugku.exe`)**：所有命令默认输出干净的结构化 JSON（加 `--human` / `-H` 切换终端表格），大幅节省 Token，省去 AI 解析网页 GUI 的负担。
- **多子代理并发零撞题 & 智能调度**：
  - 本地 SQLite WAL + `BEGIN IMMEDIATE` 原子领题锁（`--worker auto` 自动生成唯一代理 ID），单机多开窗口绝不撞题、绝不重复做已解题；
  - 支持 `--strategy solves`（默认按解出人数降序，稳健刷题）、`--strategy roi`（优先低解数/高分比）与 `--strategy first-blood`（从 0 解冲刺）；
  - 支持逗号多选 `--category` / `--exclude-category` 及中英别名（如 `Web`、`Crypto`/`密码`、`Misc`/`杂项`、`Reverse`/`逆向`、`PWN`/`二进制`、`Forensics`/`取证`）。
- **内置零依赖 CTF 秒杀工具箱 (`bugku kit ...`，裸机开箱即用)**：
  - 即使电脑**未安装 Python、WSL、Kali 或任何第三方库**，`bugku.exe` 单文件本身已内置纯 Python 零依赖求解器：
    - `bugku kit decode <文本/文件>`：自动多层编码剥洋葱（Base64/32/16/85/58、Hex+zlib、URL、Morse、ROT13/Caesar、倒序等）；
    - `bugku kit rsa -n ... -e ... -c ...`：内置 10 合 1 RSA 自动攻击器（小指数、Wiener、Fermat、Pollard p-1、Pollard Rho、共模、共因子、可选 `--factordb`）；
    - `bugku kit strings <文件> --carve`：跨平台 `strings`（ASCII + UTF-16LE）+ AES/SM4/TEA/MD5 算法常量指纹识别 + 尾藏 ZIP 自动提取；
    - `bugku kit setup-env --python --crypto-attacks`：一键安装精选 CTF Python 库、克隆 `jvdsn/crypto-attacks`，并输出 WSL Linux 工具链与反编译 MCP 接入指引。
- **2 秒零 Token 自动侦察 (`RECON.md`) + 方向 Playbook + 脏编码清洗闸门 + 跨模型接力记忆包 (`handoff`)**：
  - `start` / `next --start` 自动在 2 秒内完成文件 Magic Bytes 真实类型/伪后缀检测、图片尾藏 ZIP/PNG 异常检测、ELF 架构与保护机制、PCAP 流量速扫、小源码预览，同时按题型附带速查清单 (`playbook`) 并自动清洗孤立 Unicode 代理字符防止畸形文件名引发终端崩溃；
  - 自动探测本机 **WSL Linux 工具链（Ubuntu/Kali）**：当本机装有 WSL 时自动在 `RECON.md` 与 `doctor` 中注入 `/mnt/...` 路径及可用原生工具清单（`gdb` / `readelf` / `binwalk` / `exiftool` / `tshark` / `steghide` 等）；
  - 接管 `paused` / `deferred` 题目时自动内联历史尝试记录、已有半成品脚本与暂缓原因，方便多模型无缝接力。
- **多模型并发赛马 (`bugku race-solve`)**：针对高难度卡壳题，支持为不同模型在独立子目录 `race_<worker>/` 下并发赛马攻坚，谁先出 Flag 谁赢。
- **完整护栏与暂缓分区**：
  - **提交前 Flag 清洗护栏**：自动剥离反引号/引号，本地拦截 Traceback / HTML 报错文本，避免白白消耗 5 次尝试机会；单题错满 5 次自动跳过并停靶机；
  - **「暂缓攻坚」分区 (`deferred`)**：区分“能做但繁杂耗时”与“客观靶机/网盘不可解”，支持 `--deferred` 集中复仇；
  - **全局单靶机护栏 + 面板一键延时/停止 + 手动提交 Flag + 一键导出 Write-up (`bugku export-writeup`)**；
  - **有效活跃计时 + 闲置自动挂起**：默认闲置超 1 小时自动挂起释放，历史已解耗时记为 `N/A`，不污染 CLI 真实均耗时。
- **Nova Liquid Glass 实时监控面板 (`BugkuPanel.exe`)**：
  - 采用自托管离线 `Manrope` + `DM Mono` 字体与低饱和北境湖泊壁纸（零外部 CDN 请求），顶部显示实时版本号 (`v0.2.0`)，支持明/暗双主题、甜甜圈进度环、多代理并行作业台、活跃靶机实时控制与按赛事/题型拆解。

---

## 开发模式运行

```powershell
cd bugku-cli
uv sync --extra dev
uv run pytest -v

# 1. 查看环境自检（认证状态、数据库、Python CTF 库、WSL Linux 工具链）
uv run bugku doctor --human

# 2. 启动 Nova Liquid Glass 本地监控面板（默认 http://127.0.0.1:8765）
uv run bugku dashboard
```

### 自行打包 Windows 便携 `.exe`

```powershell
.\build_exe.ps1
```

---

## 常用 CLI 命令速查

| 命令 | 说明 |
| --- | --- |
| `bugku version` | 查看当前 `bugku-cli` 版本号 |
| `bugku doctor --human` | 1 秒体检：登录态、本地题库、Python CTF 库、WSL Linux 工具链 |
| `bugku auth set-cookie <cookie>` | 保存并验证 Bugku Cookie（支持 `--file` / `--stdin`） |
| `bugku auth status` | 检查登录态是否有效 |
| `bugku auth reset-progress` | 备份旧号数据并按当前登录账号官网真实已解校准本地进度（切小号零污染） |
| `bugku sync [--pages N] [--category WEB] [--tag ID]` | 同步比赛真题与账号已解状态 |
| `bugku contests` | 查看各赛事完成度与耗时 |
| `bugku list [--contest ...] [--category ...] [--status ...]` | 筛选题目列表 |
| `bugku next --start --worker auto [--offline-only] [--category ...] [--exclude-category ...] [--strategy solves\|roi\|first-blood] [--deferred]` | 原子认领下一题、下载附件、2 秒侦察并开始计时 |
| `bugku race-solve <id> --worker <model-name>` | 多模型赛马模式：创建独立 `race_<worker>/` 沙箱并发攻坚 |
| `bugku show <id> [--refresh]` | 查看题面、附件、靶机与提交历史 |
| `bugku env status / start <id> / stop [id] / extend <id>` | 管理动态靶机 |
| `bugku submit <id> <flag>` | 提交 Flag（含本地清洗与报错拦截；正确自动结题停靶机） |
| `bugku defer <id> --reason "..."` / `bugku giveup <id> --reason "..."` | 暂缓攻坚（可复仇） / 客观不可解放弃 |
| `bugku pause <id>` / `bugku resume <id>` / `bugku reset <id>` | 暂停 / 恢复 / 重置题目状态 |
| `bugku kit decode <文本或文件>` | 内置零依赖多层编码自动剥洋葱 |
| `bugku kit rsa -n <N> -e <E> -c <C> [--factordb]` | 内置零依赖 10 合 1 RSA 自动攻击 |
| `bugku kit strings <文件> [--carve]` | 跨平台 strings + 算法常量指纹 + 尾藏 ZIP 提取 |
| `bugku kit setup-env [--python] [--crypto-attacks]` | 新电脑一键配齐 CTF Python 生态与 WSL/反编译指引 |
| `bugku export-writeup` | 一键汇总所有已解题与脚本生成 Markdown Write-up 初稿 |
| `bugku stats` | 查看全局统计 |
| `bugku dashboard [--port 8765]` | 启动本地 Web 监控面板 |

更多面向 AI Agent 的操作规范见 [AGENTS.md](./AGENTS.md)。

---

## 环境变量配置

- `BUGKU_MAX_WRONG_ATTEMPTS`：单题最大错误次数（默认 `5`）
- `BUGKU_IDLE_TIMEOUT_SEC`：单题闲置自动挂起阈值秒数（默认 `3600`，即 1 小时）
- `BUGKU_MIN_REQUEST_INTERVAL`：HTTP 请求最小间隔秒数（默认 `1.0`）
- `BUGKU_CLI_HOME`：自定义数据与工作区根目录（默认项目根目录）
- `BUGKU_NO_BROWSER`：设为 `1` 时启动 `BugkuPanel.exe` 不自动弹出浏览器
