"""Standalone launcher entrypoint for BugkuPanel.exe."""

from __future__ import annotations

import os
import sys
import threading
import time
import urllib.request
import webbrowser

import uvicorn

from bugku_cli import __version__
from bugku_cli.config import AppConfig
from bugku_cli.dashboard.app import create_app


HOST = os.environ.get("BUGKU_PANEL_HOST", "127.0.0.1")
PORT = int(os.environ.get("BUGKU_PANEL_PORT", "8765"))
URL = f"http://{HOST}:{PORT}"


def _is_already_running() -> bool:
    try:
        with urllib.request.urlopen(f"{URL}/api/overview", timeout=1.2) as resp:
            return resp.status == 200
    except Exception:
        return False


def _open_browser_when_ready() -> None:
    if os.environ.get("BUGKU_NO_BROWSER"):
        return
    for _ in range(40):
        if _is_already_running():
            webbrowser.open(URL)
            return
        time.sleep(0.15)
    webbrowser.open(URL)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
            sys.stderr.reconfigure(encoding="utf-8")
        except Exception:
            pass

    if _is_already_running():
        print(f"Bugku 进度面板已在运行，正在为你打开浏览器: {URL}")
        webbrowser.open(URL)
        time.sleep(1.0)
        return

    cfg = AppConfig.load()
    print("=" * 56)
    print(f"  Bugku 比赛真题自动刷题 · 本地实时进度面板 v{__version__}")
    print("=" * 56)
    print(f"  面板地址 : {URL}")
    print(f"  数据目录 : {cfg.data_dir}")
    print(f"  解题目录 : {cfg.workspaces_dir}")
    print("  提示     : 浏览器会自动打开；关闭此窗口即停止面板。")
    print("=" * 56)

    threading.Thread(target=_open_browser_when_ready, daemon=True).start()

    fastapi_app = create_app(cfg)
    uvicorn.run(fastapi_app, host=HOST, port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
