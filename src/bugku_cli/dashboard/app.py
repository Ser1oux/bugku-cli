"""FastAPI backend for the local Bugku progress dashboard."""

from __future__ import annotations

import base64
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

from .. import __version__
from ..bugku_client import BugkuError
from ..config import AppConfig
from ..service import BugkuService


def _resolve_static_dir() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidate = Path(meipass) / "bugku_cli" / "dashboard" / "static"
        if candidate.exists():
            return candidate
    return Path(__file__).resolve().parent / "static"


STATIC_DIR = _resolve_static_dir()


class SyncRequest(BaseModel):
    pages: int | None = None
    category: str | None = None
    tag_id: int | None = None
    sync_solved: bool = True


class CookieRequest(BaseModel):
    cookie: str


class PasswordLoginRequest(BaseModel):
    username: str
    password: str
    vcode: str
    captcha_id: str
    autologin: bool = True


class DeferRequest(BaseModel):
    reason: str = ""


class SubmitFlagRequest(BaseModel):
    flag: str


def create_app(config: AppConfig | None = None) -> FastAPI:
    cfg = config or AppConfig.load()
    app = FastAPI(title="Bugku 比赛真题自动刷题进度面板", version=__version__)

    sync_lock = threading.Lock()
    captcha_store: dict[str, dict[str, Any]] = {}
    sync_state: dict[str, Any] = {
        "running": False,
        "current_page": 0,
        "total_pages": 0,
        "challenges_synced": 0,
        "last_error": None,
        "last_result": None,
        "started_at": None,
        "finished_at": None,
    }

    def get_svc() -> BugkuService:
        return BugkuService(cfg)

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html_path = STATIC_DIR / "index.html"
        return HTMLResponse(
            html_path.read_text(encoding="utf-8"),
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )

    @app.get("/static/{asset_path:path}")
    def serve_static(asset_path: str) -> FileResponse:
        root = STATIC_DIR.resolve()
        target = (root / asset_path).resolve()
        try:
            target.relative_to(root)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="Not found") from exc
        if not target.is_file() or target.name == "index.html":
            raise HTTPException(status_code=404, detail="Not found")
        suffix = target.suffix.lower()
        media_types = {
            ".woff2": "font/woff2",
            ".webp": "image/webp",
            ".css": "text/css; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".jpg": "image/jpeg",
        }
        headers = (
            {"Cache-Control": "public, max-age=31536000, immutable"}
            if suffix in (".woff2", ".webp")
            else {"Cache-Control": "public, max-age=3600"}
        )
        return FileResponse(target, media_type=media_types.get(suffix), headers=headers)

    @app.get("/api/overview")
    def api_overview() -> dict[str, Any]:
        svc = get_svc()
        try:
            meta = svc.db.get_all_meta()
            if meta.get("auth_verified") is None and cfg.auth_path.exists():
                try:
                    svc.auth_status()
                    meta = svc.db.get_all_meta()
                except Exception:
                    pass
            stats = svc.get_stats()
            stats["version"] = __version__
            stats["sync_state"] = dict(sync_state)
            stats["root_dir"] = str(cfg.root_dir)
            stats["is_logged_in"] = meta.get("auth_verified") == "1"
            return stats
        finally:
            svc.close()

    @app.get("/api/auth/status")
    def api_auth_status() -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.auth_status()
        finally:
            svc.close()

    @app.get("/api/auth/captcha")
    def api_auth_captcha() -> dict[str, Any]:
        # Prune expired captcha sessions (>10 min)
        now = time.time()
        for cid in [k for k, v in captcha_store.items() if now - v["created_at"] > 600]:
            captcha_store.pop(cid, None)
        svc = get_svc()
        try:
            png_bytes, ctype, cookies = svc.fetch_login_captcha()
            captcha_id = uuid.uuid4().hex
            captcha_store[captcha_id] = {"cookies": cookies, "created_at": now}
            b64 = base64.b64encode(png_bytes).decode("ascii")
            return {
                "captcha_id": captcha_id,
                "image_data_url": f"data:{ctype};base64,{b64}",
            }
        except BugkuError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.post("/api/auth/login")
    def api_auth_login(req: PasswordLoginRequest) -> dict[str, Any]:
        entry = captcha_store.pop(req.captcha_id, None)
        if not entry:
            raise HTTPException(status_code=400, detail="验证码会话已过期，请点击验证码图片刷新后重试。")
        svc = get_svc()
        try:
            return svc.login_with_password(
                username=req.username,
                password=req.password,
                vcode=req.vcode,
                session_cookies=entry["cookies"],
                autologin=req.autologin,
            )
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.post("/api/auth/logout")
    def api_auth_logout() -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.logout_local()
        finally:
            svc.close()

    @app.post("/api/actions/reset-account-progress")
    def api_reset_account_progress() -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.reset_account_progress(preserve_current_remote_solved=True)
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.post("/api/auth/cookie")
    def api_set_cookie(req: CookieRequest) -> dict[str, Any]:
        svc = get_svc()
        try:
            res = svc.set_cookie(req.cookie)
            return res
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.get("/api/challenges")
    def api_challenges(
        contest: str | None = Query(None),
        category: str | None = Query(None),
        status: str | None = Query(None),
        solve_source: str | None = Query(None),
        search: str | None = Query(None),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.list_challenges(
                contest=contest,
                category=category,
                status=status,
                solve_source=solve_source,
                search=search,
                limit=limit,
                offset=offset,
            )
        finally:
            svc.close()

    @app.get("/api/challenges/{challenge_id}")
    def api_challenge_detail(challenge_id: int) -> dict[str, Any]:
        svc = get_svc()
        try:
            ch = svc.db.get_challenge(challenge_id)
            if not ch:
                raise HTTPException(status_code=404, detail="题目不存在")
            data = svc._serialize_challenge(ch)
            data["attempts"] = svc.db.list_attempts(challenge_id=challenge_id, limit=20)
            data["events"] = svc.db.list_events(challenge_id=challenge_id, limit=30)
            return data
        finally:
            svc.close()

    @app.get("/api/events")
    def api_events(limit: int = Query(60, ge=1, le=200)) -> dict[str, Any]:
        svc = get_svc()
        try:
            return {
                "events": svc.db.list_events(limit=limit),
                "attempts": svc.db.list_attempts(limit=min(limit, 50)),
            }
        finally:
            svc.close()

    @app.post("/api/actions/reset/{challenge_id}")
    def api_reset_challenge(challenge_id: int) -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.reset_challenge(challenge_id)
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.post("/api/actions/pause/{challenge_id}")
    def api_pause_challenge(challenge_id: int) -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.pause_challenge(challenge_id)
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.post("/api/actions/defer/{challenge_id}")
    def api_defer_challenge(challenge_id: int, req: DeferRequest | None = None) -> dict[str, Any]:
        svc = get_svc()
        try:
            reason = req.reason if req else ""
            return svc.defer_challenge(challenge_id, reason=reason)
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.post("/api/actions/env/stop")
    def api_stop_env() -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.env_stop()
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.post("/api/actions/env/extend")
    def api_extend_env() -> dict[str, Any]:
        svc = get_svc()
        try:
            sc = svc.db.get_active_scene()
            if not sc:
                raise HTTPException(status_code=400, detail="当前没有运行中的靶机")
            return svc.env_extend(int(sc["challenge_id"]))
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.post("/api/actions/submit/{challenge_id}")
    def api_submit_flag(challenge_id: int, req: SubmitFlagRequest) -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.submit_flag(challenge_id, req.flag)
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.post("/api/actions/export-writeup")
    def api_export_writeup() -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.export_writeup()
        except BugkuError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            svc.close()

    @app.get("/api/doctor")
    def api_doctor() -> dict[str, Any]:
        svc = get_svc()
        try:
            return svc.doctor()
        finally:
            svc.close()

    @app.post("/api/actions/sync")
    def api_sync(req: SyncRequest) -> dict[str, Any]:
        if sync_state["running"]:
            return {"started": False, "message": "同步任务已在运行中", "sync_state": dict(sync_state)}

        def _worker() -> None:
            with sync_lock:
                sync_state.update(
                    {
                        "running": True,
                        "current_page": 0,
                        "total_pages": 0,
                        "challenges_synced": 0,
                        "last_error": None,
                        "started_at": time.time(),
                        "finished_at": None,
                    }
                )
            svc = get_svc()
            try:
                def _cb(p: int, total: int, cnt: int) -> None:
                    sync_state["current_page"] = p
                    sync_state["total_pages"] = total
                    sync_state["challenges_synced"] = cnt

                res = svc.sync_challenges(
                    max_pages=req.pages,
                    category=req.category,
                    tag_id=req.tag_id,
                    sync_solved=req.sync_solved,
                    progress_cb=_cb,
                )
                sync_state["last_result"] = res
            except Exception as exc:
                sync_state["last_error"] = str(exc)
            finally:
                sync_state["running"] = False
                sync_state["finished_at"] = time.time()
                svc.close()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        return {"started": True, "message": "已启动后台题库同步", "sync_state": dict(sync_state)}

    @app.get("/api/sync-status")
    def api_sync_status() -> dict[str, Any]:
        return dict(sync_state)

    return app
