# bugku-cli

面向**通用 AI Agent**（Codex / Claude Code / Gemini CLI / Cursor / Windsurf / OpenCode / Antigravity 等）设计的 **Bugku 比赛真题 (`gid=2`)** 纯命令行工具与本地实时进度监控面板。

## 极简开箱用法（便携 `.exe` 版）

运行 `.\build_exe.ps1` 后，直接打开 `release/` 目录：
1. 双击 **`BugkuPanel.exe`** 自动弹出本地监控面板；
2. 点击网页右上角 **「登录 Bugku」**，直接用 **账号 + 密码 + 图形验证码** 登录（也支持粘贴 Cookie）；
3. 点击 **「快速同步」** 或 **「全量同步题库」**；
4. 点击 **「复制 Agent 提示词」** 发给任意 AI Agent，即可调用 `bugku.exe` 全自动刷题并实时监控。

## 核心特性

- **纯 CLI 驱动、默认结构化 JSON**：所有命令默认输出干净的 JSON（加 `--human` / `-H` 切换人类可读表格），省去 AI 解析网页 GUI 的负担。
- **显式做题状态机与独立工作区**：`start` 领题自动在 `workspaces/<赛事>/<题目ID-题名>/` 生成 `CHALLENGE.md`、`challenge.json`，自动下载附件、按需启动靶机并开始计时。
- **内置护栏**：
  - **单题错满 5 次自动跳过**（`skipped`），停止计时并销毁靶机（重复提交同一错误 Flag 会本地拦截不计次）。
  - **全局严格单靶机**：开启新题靶机前自动销毁旧靶机；解题成功/放弃/跳过时自动回收靶机。
  - **有效活跃计时 + 闲置自动挂起**：累计每次 `start/resume` 到 `pause/submit/giveup/skip` 的有效耗时；默认闲置超 2 小时自动挂起，避免过夜污染单题耗时。
  - **区分历史已解与 CLI 解出**：同步 Bugku 账号已解状态计入总完成度，但历史已解耗时记为 `N/A`，不拉偏 CLI 平均耗时。
- **本地 Web 进度面板**：`bugku dashboard` 启动 `http://127.0.0.1:8765`，实时查看总题量、已完成（CLI/历史）、正在做的题、实时计时器、唯一活跃靶机状态、按赛事与题型拆解、操作流水，并支持一键同步/重置跳过题目/关闭靶机。

## 快速开始

```bash
cd bugku-cli
uv sync --extra dev

# 1. 配置 Bugku Cookie（从浏览器 DevTools 复制请求头中的 Cookie）
uv run bugku auth set-cookie "PHPSESSID=...; ..." --human

# 2. 同步比赛真题（可先用 --pages 5 快速试用，不加 --pages 则同步全量）
uv run bugku sync --pages 5 --human

# 3. 查看进度摘要
uv run bugku stats --human

# 4. 启动本地 Web 监控面板（默认 http://127.0.0.1:8765）
uv run bugku dashboard
```

## 常用 CLI 命令

| 命令 | 说明 |
| --- | --- |
| `bugku auth set-cookie <cookie>` | 保存并验证 Bugku Cookie（支持 `--file` / `--stdin`） |
| `bugku auth status` | 检查登录态是否有效 |
| `bugku sync [--pages N] [--category WEB] [--tag ID]` | 同步比赛真题与账号已解状态 |
| `bugku contests` | 查看各赛事完成度与耗时 |
| `bugku list [--contest ...] [--category ...] [--status ...]` | 筛选题目列表 |
| `bugku next [--category WEB] [--start]` | 选下一道待做真题（加 `--start` 立即开做） |
| `bugku show <id> [--refresh]` | 查看题面、附件、靶机与提交历史 |
| `bugku start <id> [--no-download] [--no-env]` | 认领题目、建目录、下附件、开靶机并计时 |
| `bugku env status / start <id> / stop [id] / extend <id>` | 管理动态靶机 |
| `bugku download <id>` | 下载附件到工作区 |
| `bugku submit <id> <flag>` | 提交 Flag（正确自动结题停靶机；错满 5 次自动跳过） |
| `bugku pause <id>` / `bugku resume <id>` | 暂停 / 恢复计时 |
| `bugku giveup <id> --reason "..."` | 主动放弃题目并回收靶机 |
| `bugku reset <id>` | 重置被跳过/放弃的题目为 `todo` |
| `bugku stats` | 查看全局统计 |
| `bugku dashboard [--port 8765]` | 启动本地 Web 监控面板 |

## 环境变量配置

- `BUGKU_MAX_WRONG_ATTEMPTS`：单题最大错误次数（默认 `5`）
- `BUGKU_IDLE_TIMEOUT_SEC`：单题闲置自动挂起阈值秒数（默认 `7200`，即 2 小时）
- `BUGKU_MIN_REQUEST_INTERVAL`：HTTP 请求最小间隔秒数（默认 `1.0`）
- `BUGKU_CLI_HOME`：自定义数据与工作区根目录（默认项目根目录）
