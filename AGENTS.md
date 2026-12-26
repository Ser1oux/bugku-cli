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

1. **检查登录态并同步最新已解题目（主代理启动前必须执行一次）**：
   ```powershell
   .\bugku.exe auth status
   .\bugku.exe sync --solved-only
   ```
   - 若 `authenticated` 为 `false`，立即停止并提示用户在 `BugkuPanel.exe` 顶部登录栏输入账号密码登录。
   - `sync --solved-only` 只需 1~2 秒，用于把官网上已经做过的题全部同步到本地，确保所有子代理绝不重复做已解决的题目。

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
   - `recon`（2 秒零 Token 自动预侦察：真实文件头/伪后缀/尾藏ZIP/小源码预览/Web首屏指纹，并同步落盘 `RECON.md`）
   - `playbook`（按题型自动注入的高命中速查单 + 3 次失败换假设铁律）
   - `handoff`（若该题此前被暂缓/暂停，自动附带已有脚本与历史原因）
   - `scene_busy`（如果为 `true`，说明唯一靶机正被其他子代理占用；可等待 `.\bugku.exe env start <id> --worker <w> --wait 120`，或切离线题）

3. **在专属 `workspace_path` 内独立分析与解题（内置零依赖工具箱 + WSL 自动探测）**：
   - 内置零依赖工具箱（即使裸机 Windows 也可直接调用）：
     - `.\bugku.exe kit decode "<文本或文件路径>"`（自动多层编码剥洋葱）
     - `.\bugku.exe kit rsa -n <N> -e <E> -c <C> [--factordb]`（10 合 1 纯 Python RSA 攻击器）
     - `.\bugku.exe kit strings <文件路径> [--carve]`（跨平台 `strings` + 密码常量识别 + 尾藏 ZIP 提取）
     - `.\bugku.exe doctor --human`（1 秒检查登录态、本机 Python CTF 库与 WSL Linux 工具链）
     - `.\bugku.exe race-solve <ID> --worker <模型名>-race`（多模型赛马并发攻克同一高难题）
     - `.\bugku.exe export-writeup`（一键汇总已解题干、Flag 与脚本生成 Write-up 初稿）
   - 若 `recon.wsl` 显示已就绪，可直接用 `wsl <命令>`（配合 `recon.wsl.workspace_path`）调用原生 Linux 二进制/取证工具。
   - **3 次验证换假设铁律**：同一思路连续验证失败 3 次严禁死磕，立刻换全新假设或 `defer`。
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
   - 需要暂时放下当前题时，务必按原因区分两个分区：
     - **题目能做但过于繁杂 / 耗时较长 / 需大字典或专用工具** → 归入「暂缓攻坚」分区（后续可用 `next --start --deferred` 集中复仇）：
       ```powershell
       .\bugku.exe defer <题目ID> --reason "简述繁杂/耗时点"
       ```
       （等价于 `.\bugku.exe giveup <题目ID> --complex --reason "..."`）
     - **因靶机不可用 / 网盘 / 附件损坏 / 缺参数等客观环境问题无法解** → 归入「不可解放弃」：
       ```powershell
       .\bugku.exe giveup <题目ID> --reason "简述环境/附件原因"
       ```

## 护栏与纪律

- **绝对不要重复做已经做过的题目**：
  - 主代理每次开始前先运行 `.\bugku.exe sync --solved-only` 同步官网已解记录；
  - 所有子代理**只能**通过 `.\bugku.exe next --start --worker <name>` 或 `.\bugku.exe claim` 领题（数据库与题面双层校验，自动排除 `status = 'solved'` 及 `remote_solved = true`）；
  - 严禁自行扫描 `workspaces/` 去重做已解题目，严禁对已解题手动调用 `start`；若返回 `already_solved: true` 必须立刻跳过换下一题。
- **优先做有人解过的题**：`next` / `claim` 默认 `--min-solves 1` 且按平台解出人数降序挑选（最多人做过的最先做，自动避开 0 解题）。
- **网盘题 / 不可用靶机自动跳过**：如果题面/下载指向外部网盘（百度/夸克/蓝奏/阿里/123 等）或靶机启动失败（如“靶机当前不可用”），`next --start` 会自动标记 `skipped` 并无缝切到下一道可用题，子代理无需手动处理。
- **严禁死磕超时题**：单题默认限时 **1 小时（3600 秒）**（超时后 `bugku.exe` 自动标记 `skipped` 并回收靶机；可通过 `BUGKU_MAX_SOLVE_TIME_SEC` 调整）。若题目本身完整可解但过于繁杂/耗时，请执行 `.\bugku.exe defer <id> --reason "原因"` 归入「暂缓攻坚」分区；若属外部环境/缺参/附件损坏等客观不可解原因，执行 `.\bugku.exe giveup <id> --reason "原因"` 切下一题。
- **集中复仇「暂缓攻坚」分区**：随时可执行 `.\bugku.exe next --start --deferred --worker <name>` 或 `.\bugku.exe claim --deferred --count 4` 专门领取暂缓攻坚分区里的题目。
- 每个并行子代理**必须使用不同的 `--worker` 名称**（同 `--worker` 再次 `start` 会自动暂停该 worker 上一道题，不同 `--worker` 互不干扰）。
- 严禁猜 Flag 刷接口；重复提交同一错误 Flag 会被本地拦截不计次；若遇 `Error Token` 等平台临时错误，CLI 会自动刷新 Token 重试且绝不计入错次。
- 严禁将 `data/auth.json` 中的凭据输出到终端、日志或任何文件。
