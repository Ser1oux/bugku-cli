"""Configuration and path helpers for bugku-cli."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


BASE_URL = "https://ctf.bugku.com"
CONTEST_GID = 2  # 比赛真题

CATEGORY_TID_MAP: dict[int, str] = {
    1: "WEB",
    4: "MISC",
    6: "Crypto",
    7: "Reverse",
    8: "PWN",
    9: "IOT",
    10: "Forensics",
}

CATEGORY_NAME_TO_TID: dict[str, int] = {v.lower(): k for k, v in CATEGORY_TID_MAP.items()}


def default_root_dir() -> Path:
    env_home = os.environ.get("BUGKU_CLI_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()
    # When packaged as a PyInstaller exe, store data/ & workspaces/ right next to the exe
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    # Default to the bugku-cli project root (parent of src/bugku_cli/config.py -> ../../..)
    pkg_root = Path(__file__).resolve().parents[2]
    if (pkg_root / "pyproject.toml").exists():
        return pkg_root
    return Path.cwd().resolve()


@dataclass(frozen=True)
class AppConfig:
    root_dir: Path
    data_dir: Path
    db_path: Path
    auth_path: Path
    workspaces_dir: Path
    base_url: str = BASE_URL
    gid: int = CONTEST_GID
    max_wrong_attempts: int = 5
    max_solve_time_sec: int = 900  # 15 minutes per-challenge time budget
    idle_timeout_sec: int = 7200  # 2 hours default idle cap
    min_solves_default: int = 1  # prioritize challenges with >= 1 solver
    min_request_interval_sec: float = 1.0
    http_timeout_sec: float = 25.0

    @classmethod
    def load(cls, root_dir: Path | None = None) -> "AppConfig":
        root = (root_dir or default_root_dir()).resolve()
        data_dir = root / "data"
        workspaces_dir = root / "workspaces"
        data_dir.mkdir(parents=True, exist_ok=True)
        workspaces_dir.mkdir(parents=True, exist_ok=True)
        return cls(
            root_dir=root,
            data_dir=data_dir,
            db_path=data_dir / "bugku.db",
            auth_path=data_dir / "auth.json",
            workspaces_dir=workspaces_dir,
            max_wrong_attempts=int(os.environ.get("BUGKU_MAX_WRONG_ATTEMPTS", "5")),
            max_solve_time_sec=int(os.environ.get("BUGKU_MAX_SOLVE_TIME_SEC", "900")),
            idle_timeout_sec=int(os.environ.get("BUGKU_IDLE_TIMEOUT_SEC", "7200")),
            min_solves_default=int(os.environ.get("BUGKU_MIN_SOLVES", "1")),
            min_request_interval_sec=float(
                os.environ.get("BUGKU_MIN_REQUEST_INTERVAL", "1.0")
            ),
        )


def load_auth_data(auth_path: Path) -> dict[str, Any]:
    if not auth_path.exists():
        return {}
    try:
        return json.loads(auth_path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_auth_data(auth_path: Path, data: dict[str, Any]) -> None:
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(data, ensure_ascii=False, indent=2)
    tmp_path = auth_path.with_suffix(f".tmp.{os.getpid()}")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, auth_path)
    try:
        os.chmod(auth_path, 0o600)
    except OSError:
        pass
