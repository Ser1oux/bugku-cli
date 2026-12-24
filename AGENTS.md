# 通用 AI Agent 多线程并行刷 Bugku 比赛真题操作手册

本目录提供独立命令行工具 `.\bugku.exe`（默认输出结构化 JSON，零 Python/环境依赖），原生支持 **单代理** 与 **多线程并行子代理（Multi-Subagent）** 同时刷 Bugku 比赛真题 (`gid=2`)。适用于任意支持终端和子代理的 AI Agent（Codex / Claude Code / Gemini CLI / Cursor / Windsurf / OpenCode / Antigravity 等）。所有子代理的进度、计时与靶机占用都会实时同步到 `BugkuPanel.exe` 面板。

---

## 多线程并行子代理模式（推荐）

Bugku 平台限制**全局同时最多开启 1 个动态靶机**，但**离线/附件题（Crypto / MISC / Reverse / Forensics 等）可以无限并发**！
`bugku.exe` 内置了 SQLite 原子领题锁（`BEGIN IMMEDIATE`）与单靶机保护锁，确保多子代理同时调用绝不撞题、绝不互相打断计时、绝不误杀其他子代理正在用的靶机。

### 推荐分工（例如 4 并发）

- **1 个动态靶机子代理（`--worker sub-scene`）**：专攻需要开靶机的 `WEB` / `PWN` 题：
  ```powershell
  .\bugku.exe next --start --worker sub-scene --category WEB
  ```
- **N 个离线题并行子代理（`--worker sub-1`, `sub-2`, `sub-3`, ...）**：加上 `--offline-only`，专攻 Crypto / MISC / Reverse / Forensics，零靶机冲突满速并行：
  ```powershell
  .\bugku.exe next --start --worker sub-1 --offline-only
  .\bugku.exe next --start --worker sub-2 --offline-only
  .\bugku.exe next --start --worker sub-3 --offline-only
  ```

或者由主代理一次性批量原子认领多道题再分发给子代理：
```powershell
.\bugku.exe claim --count 4 --prefix sub --offline-only
```

查看当前所有并行子代理状态：
```powershell
.\bugku.exe workers
```

---

## 每个子代理的标准解题循环

每个子代理务必携带自己专属的 `--worker <唯一名称>`（例如 `sub-1`）：

1. **检查登录态（主代理启动前执行一次即可）**：
   ```powershell
   .\bugku.exe auth status
   ```
   若 `authenticated` 为 `false`，立即停止并提示用户在 `BugkuPanel.exe` 顶部登录栏输入账号密码登录。

2. **原子领题并开始计时**：
   ```powershell
   .\bugku.exe next --start --worker <你的worker名> --offline-only   # 离线子代理
   .\bugku.exe next --start --worker sub-scene --category WEB        # 靶机子代理
   ```
   返回 JSON 包含：
   - `challenge`（题目 ID、标题、描述、提示、分类、赛事）
   - `workspace_path`（本题独立目录，内含 `CHALLENGE.md`、`challenge.json` 与 `attachments/`）
   - `downloaded_files`（已下载附件路径）
   - `scene`（若有动态靶机，包含 `target_url` / `raw_info`）
   - `scene_busy`（如果为 `true`，说明唯一靶机正被其他子代理占用；可等待 `.\bugku.exe env start <id> --worker <w> --wait 120`，或切离线题）

3. **在专属 `workspace_path` 内独立分析与解题**：
   - 所有脚本和临时文件只写在自己的 `workspace_path` 内，严禁修改其他子代理的题目目录。
   - 靶机常用指令：
     - 查看当前靶机：`.\bugku.exe env status`
     - 启动靶机（保护模式，可等待）：`.\bugku.exe env start <id> --worker <你的worker名> --wait 120`
     - 续时：`.\bugku.exe env extend <id>`
     - 关闭靶机：`.\bugku.exe env stop`

4. **提交 Flag 或放弃**：
   ```powershell
   .\bugku.exe submit <题目ID> "flag{...}"
   ```
   - `data.correct == true`：计时已自动停止、靶机已自动释放，立刻领取下一题。
   - `data.auto_skipped == true`（单题错满 5 次）：已自动标记跳过并释放靶机，立刻领取下一题。
   - 确认解不出时，主动放弃释放计时与靶机：
     ```powershell
     .\bugku.exe giveup <题目ID> --reason "简述原因"
     ```

## 护栏与纪律

- 每个并行子代理**必须使用不同的 `--worker` 名称**（同 `--worker` 再次 `start` 会自动暂停该 worker 上一道题，不同 `--worker` 互不干扰）。
- 严禁猜 Flag 刷接口；重复提交同一错误 Flag 会被本地拦截不计次。
- 严禁将 `data/auth.json` 中的凭据输出到终端、日志或任何文件。
