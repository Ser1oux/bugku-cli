$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

uv sync --extra dev

$releaseDir = Join-Path $PSScriptRoot "release"
New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null

# 1. Build bugku.exe (AI CLI)
uv run pyinstaller --noconfirm --clean --onefile --console `
  --name bugku `
  --distpath $releaseDir `
  --paths src `
  --collect-submodules bugku_cli `
  --hidden-import lxml.etree `
  --hidden-import lxml._elementpath `
  src/bugku_cli/cli_main.py

# 2. Build BugkuPanel.exe (Double-click real-time Web Dashboard)
uv run pyinstaller --noconfirm --clean --onefile --console `
  --name BugkuPanel `
  --distpath $releaseDir `
  --paths src `
  --add-data "src/bugku_cli/dashboard/static;bugku_cli/dashboard/static" `
  --collect-submodules bugku_cli `
  --hidden-import uvicorn.logging `
  --hidden-import uvicorn.loops `
  --hidden-import uvicorn.loops.auto `
  --hidden-import uvicorn.protocols `
  --hidden-import uvicorn.protocols.http `
  --hidden-import uvicorn.protocols.http.auto `
  --hidden-import uvicorn.protocols.websockets `
  --hidden-import uvicorn.protocols.websockets.auto `
  --hidden-import uvicorn.lifespan `
  --hidden-import uvicorn.lifespan.on `
  --hidden-import lxml.etree `
  --hidden-import lxml._elementpath `
  src/bugku_cli/panel_main.py

# 3. Copy AGENTS.md and create universal AI Agent prompt file
Copy-Item -Force "AGENTS.md" (Join-Path $releaseDir "AGENTS.md")
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $releaseDir "丢给Codex的提示词.txt")

@"
请进入目录 $releaseDir ，先阅读其中的 AGENTS.md，然后作为主协调器启动【4 个并行子代理】同时刷 Bugku 比赛真题（使用目录里的 .\bugku.exe）。
（适用于任意支持终端与子代理的 AI Agent：Codex / Claude Code / Gemini CLI / Cursor / Windsurf / OpenCode / Antigravity 等）

并行分工（原子锁防撞题 + 单靶机防冲突）：
- 子代理 sub-scene（1 个）：负责动态靶机题，循环执行 .\bugku.exe next --start --worker sub-scene --category WEB（或 PWN）
- 子代理 sub-1 / sub-2 / sub-3（3 个并行）：负责离线无靶机题，各自独立循环执行 .\bugku.exe next --start --worker <自己的名字> --offline-only（覆盖 Crypto / MISC / Reverse / Forensics，满速并行零冲突！）

每个子代理独立循环：
1. 调用 .\bugku.exe next --start --worker <worker名>（离线子代理加 --offline-only）原子领取一道不重复的题（自动建目录、下附件、计时）；
2. 仅在返回的 workspace_path 内分析并解出 Flag，不干扰其他子代理；
3. 运行 .\bugku.exe submit <题目ID> "<flag>" 提交 Flag；
   - 如果正确，继续领取下一题；
   - 如果错误达到 5 次被自动跳过，或确认无法解出（先运行 .\bugku.exe giveup <题目ID> --reason "原因"），则立即领取下一题继续！
"@ | Set-Content -Encoding UTF8 (Join-Path $releaseDir "丢给Agent的提示词.txt")

Write-Host "`nBuild finished! Portable kit is ready in: $releaseDir" -ForegroundColor Green
