"""Core service layer: challenge lifecycle state machine, timer engine, guardrails, and analytics."""

from __future__ import annotations

import json
import os
import re
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any

try:
    import msvcrt  # type: ignore[import-not-found]
except ImportError:
    msvcrt = None  # type: ignore[assignment]

try:
    import fcntl  # type: ignore[import-not-found]
except ImportError:
    fcntl = None  # type: ignore[assignment]

from .bugku_client import (
    AuthRequiredError,
    BugkuClient,
    BugkuError,
    ChallengeDetail,
    CloudDriveRequiredError,
    detect_cloud_drive,
)
from .config import AppConfig, CATEGORY_NAME_TO_TID
from .db import Database
from .recon import detect_wsl_tools, get_category_playbook, is_junk_path, run_auto_recon, sanitize_text


def slugify(text: str, max_len: int = 48) -> str:
    # Strip Windows invalid path chars AND shell-hostile / unusual punctuation (&, ?, !, $, `, quotes, etc.)
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f&!$`\'";()\[\]{}%#,？¿！，。；：、]+', "_", text.strip())
    cleaned = re.sub(r"[\s_]+", "_", cleaned).strip("._")
    if not cleaned:
        return "untitled"
    return cleaned[:max_len].rstrip("._") or "untitled"


def format_duration(seconds: float | None) -> str:
    if seconds is None:
        return "N/A"
    total = max(0, int(round(seconds)))
    h, rem = divmod(total, 3600)
    m, s = divmod(rem, 60)
    if h > 0:
        return f"{h}h {m:02d}m {s:02d}s"
    if m > 0:
        return f"{m}m {s:02d}s"
    return f"{s}s"


class SceneBusyError(BugkuError):
    """Raised when Bugku's single dynamic container is currently held by another running worker."""

    def __init__(self, message: str, *, held_by_challenge_id: int, held_by_worker: str | None) -> None:
        super().__init__(message)
        self.held_by_challenge_id = held_by_challenge_id
        self.held_by_worker = held_by_worker


class BugkuService:
    """Orchestrates BugkuClient, SQLite Database, timers, workspaces, and guardrails."""

    def __init__(
        self,
        config: AppConfig,
        db: Database | None = None,
        client: BugkuClient | None = None,
    ) -> None:
        self.config = config
        self.db = db or Database(config.db_path)
        self._client = client

    @property
    def client(self) -> BugkuClient:
        if self._client is None:
            self._client = BugkuClient(self.config, db=self.db)
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()

    # ---- Timer & Idle Cap Engine ----

    def reconcile_idle(self, now: float | None = None) -> list[int]:
        """Auto-pause idle in_progress challenges AND auto-skip challenges exceeding max_solve_time_sec."""
        ts = now or time.time()
        idle_limit = self.config.idle_timeout_sec
        solve_limit = self.config.max_solve_time_sec
        affected_ids: list[int] = []
        for ch in self.db.get_in_progress_challenges():
            start_ts = ch["active_session_start"]
            last_act = ch["last_activity_at"] or start_ts or ts
            # 1. Idle timeout check (user/AI disappeared without pausing)
            if start_ts is not None and (ts - last_act) > idle_limit:
                delta = max(0.0, last_act - start_ts)
                new_acc = float(ch["accumulated_sec"] or 0.0) + delta
                self.db.update_challenge_fields(
                    ch["id"],
                    status="paused",
                    accumulated_sec=new_acc,
                    active_session_start=None,
                    updated_at=ts,
                )
                self.db.log_event(
                    "idle_pause",
                    f"题目 #{ch['id']} ({ch['title']}) 闲置超过 {format_duration(idle_limit)}，已自动挂起计时。",
                    challenge_id=ch["id"],
                    details={"credited_sec": round(delta, 2), "idle_sec": round(ts - last_act, 2)},
                    now=ts,
                )
                affected_ids.append(ch["id"])
                continue

            # 2. Per-challenge max solve time check (avoid getting stuck on hard/unsolvable tasks)
            if solve_limit > 0 and start_ts is not None:
                elapsed = float(ch["accumulated_sec"] or 0.0) + max(0.0, ts - float(start_ts))
                if elapsed >= solve_limit:
                    reason = f"单题耗时超过上限（{format_duration(solve_limit)}），自动跳过"
                    self.db.update_challenge_fields(
                        ch["id"],
                        status="skipped",
                        skip_reason=reason,
                        accumulated_sec=elapsed,
                        active_session_start=None,
                        updated_at=ts,
                    )
                    cur_scene = self.db.get_active_scene()
                    if cur_scene and cur_scene["challenge_id"] == ch["id"]:
                        self._stop_scene_for(ch["id"], reason="单题超时自动回收靶机")
                    self.db.log_event(
                        "auto_skip",
                        f"题目 #{ch['id']} ({ch['title']}) {reason}",
                        challenge_id=ch["id"],
                        details={"elapsed_sec": round(elapsed, 1), "limit_sec": solve_limit},
                        now=ts,
                    )
                    affected_ids.append(ch["id"])
        return affected_ids

    def _auto_skip_challenge(
        self,
        challenge_id: int,
        reason: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any]:
        ts = now or time.time()
        ch = self.db.get_challenge(challenge_id)
        new_acc = self._close_active_timer(ch, ts) if ch else 0.0
        self.db.update_challenge_fields(
            challenge_id,
            status="skipped",
            skip_reason=reason,
            accumulated_sec=new_acc,
            active_session_start=None,
            updated_at=ts,
        )
        cur_scene = self.db.get_active_scene()
        stopped_scene = None
        if cur_scene and cur_scene["challenge_id"] == challenge_id:
            stopped_scene = self._stop_scene_for(challenge_id, reason=reason)
        title = ch["title"] if ch else str(challenge_id)
        self.db.log_event(
            "auto_skip",
            f"题目 #{challenge_id} ({title}) {reason}",
            challenge_id=challenge_id,
            details={"reason": reason, "elapsed_sec": round(new_acc, 1)},
            now=ts,
        )
        fresh = self.db.get_challenge(challenge_id)
        assert fresh is not None
        return {
            "auto_skipped": True,
            "skip_reason": reason,
            "stopped_scene": stopped_scene,
            "challenge": self._serialize_challenge(fresh, now=ts),
        }

    def compute_elapsed_sec(self, ch: dict[str, Any], now: float | None = None) -> float | None:
        """Compute live elapsed seconds; returns None for historical Bugku solves without CLI time."""
        acc = float(ch.get("accumulated_sec") or 0.0)
        if ch.get("solve_source") == "history" and acc == 0.0 and ch.get("active_session_start") is None:
            return None
        if ch.get("status") == "in_progress" and ch.get("active_session_start") is not None:
            ts = now or time.time()
            start_ts = float(ch["active_session_start"])
            last_act = float(ch.get("last_activity_at") or start_ts)
            effective_end = min(ts, last_act + self.config.idle_timeout_sec)
            return acc + max(0.0, effective_end - start_ts)
        return acc

    def _close_active_timer(self, ch: dict[str, Any], now: float) -> float:
        acc = float(ch.get("accumulated_sec") or 0.0)
        start_ts = ch.get("active_session_start")
        if start_ts is not None:
            last_act = float(ch.get("last_activity_at") or start_ts)
            if (now - last_act) > self.config.idle_timeout_sec:
                delta = max(0.0, last_act - float(start_ts))
            else:
                delta = max(0.0, now - float(start_ts))
            acc += delta
        return acc

    def _touch_activity(self, challenge_id: int, now: float | None = None) -> None:
        ts = now or time.time()
        ch = self.db.get_challenge(challenge_id)
        if ch and ch["status"] == "in_progress":
            self.db.update_challenge_fields(challenge_id, last_activity_at=ts, updated_at=ts)

    def _serialize_challenge(self, ch: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        ts = now or time.time()
        elapsed = self.compute_elapsed_sec(ch, now=ts)
        extra_links: list[str] = []
        if ch.get("extra_links_json"):
            try:
                extra_links = json.loads(ch["extra_links_json"])
            except Exception:
                extra_links = []
        return {
            "id": ch["id"],
            "title": ch["title"],
            "contest_name": ch["contest_name"],
            "contest_tag_id": ch["contest_tag_id"],
            "category": ch["category"],
            "score": ch["score"],
            "coin": ch["coin"],
            "solves_count": ch["solves_count"],
            "url": ch["url"],
            "status": ch["status"],
            "worker_id": ch.get("worker_id"),
            "remote_solved": bool(ch["remote_solved"]),
            "solve_source": ch["solve_source"],
            "wrong_attempts": ch["wrong_attempts"],
            "max_wrong_attempts": self.config.max_wrong_attempts,
            "skip_reason": ch["skip_reason"],
            "has_scene": bool(ch["has_scene"]),
            "attachment_url": ch["attachment_url"],
            "extra_links": extra_links,
            "description": ch["description"],
            "hint": ch["hint"],
            "author": ch["author"],
            "workspace_path": ch["workspace_path"],
            "elapsed_sec": round(elapsed, 1) if elapsed is not None else None,
            "elapsed_human": format_duration(elapsed),
            "max_solve_time_sec": self.config.max_solve_time_sec,
            "time_remaining_sec": (
                round(max(0.0, self.config.max_solve_time_sec - elapsed), 1)
                if (elapsed is not None and self.config.max_solve_time_sec > 0 and ch["status"] == "in_progress")
                else None
            ),
            "started_at": ch["started_at"],
            "solved_at": ch["solved_at"],
            "updated_at": ch["updated_at"],
        }

    # ---- Auth ----

    def fetch_login_captcha(self) -> tuple[bytes, str, dict[str, str]]:
        return self.client.fetch_login_captcha()

    def _profile_db_path(self, username: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9_.\-\u4e00-\u9fff]+", "_", (username or "unknown").strip()).strip("_") or "unknown"
        return self.config.data_dir / "profiles" / f"{safe[:64]}.db"

    def _switch_account_profile_if_needed(self, new_username: str | None) -> dict[str, Any]:
        """Isolate per-account progress automatically when switching between Bugku accounts.

        - Backs up the previous account's DB to `data/profiles/<prev_user>.db` (zero data loss).
        - Restores `data/profiles/<new_user>.db` if previously seen, otherwise resets per-account
          solve progress while preserving the synced challenge catalog.
        """
        new_u = (new_username or "").strip()
        if not new_u:
            return {"switched": False}
        prev_u = (self.db.get_meta("db_owner_username") or self.db.get_meta("account_username") or "").strip()
        if not prev_u:
            self.db.set_meta("db_owner_username", new_u)
            self.db.set_meta("account_username", new_u)
            return {"switched": False, "owner": new_u}
        if prev_u.lower() == new_u.lower():
            self.db.set_meta("db_owner_username", new_u)
            self.db.set_meta("account_username", new_u)
            return {"switched": False, "owner": new_u}

        # Account changed! Snapshot old account DB safely first.
        prev_backup = self._profile_db_path(prev_u)
        self.db.backup_to(prev_backup)

        new_profile = self._profile_db_path(new_u)
        restored = False
        if new_profile.is_file():
            self.db.restore_from(new_profile)
            self.db.set_meta("db_owner_username", new_u)
            self.db.set_meta("account_username", new_u)
            restored = True
        else:
            self.db.reset_account_progress(new_owner=new_u, now=time.time())

        self.db.log_event(
            "auth",
            f"检测到切换账号 ({prev_u} -> {new_u})：旧号数据已备份至 {prev_backup.name}，"
            + ("已自动恢复新号历史档案" if restored else "已保留题库目录并初始化新号干净进度"),
            details={"previous_account": prev_u, "new_account": new_u, "backup": str(prev_backup), "restored": restored},
        )
        return {
            "switched": True,
            "previous_account": prev_u,
            "new_account": new_u,
            "backup_path": str(prev_backup),
            "restored_existing_profile": restored,
        }

    def reset_account_progress(self, *, preserve_current_remote_solved: bool = True) -> dict[str, Any]:
        """Backup current DB and reconcile/reset local progress strictly to the currently logged-in account."""
        auth = self.client.check_auth()
        if not auth.get("authenticated"):
            raise BugkuError("当前未登录 Bugku，请先登录目标账号后再校准进度。")
        username = (auth.get("username") or "").strip() or "current_account"
        prev_owner = (self.db.get_meta("db_owner_username") or self.db.get_meta("account_username") or "previous").strip()
        ts_tag = time.strftime("%Y%m%d_%H%M%S", time.localtime())
        backup_path = self.config.data_dir / "profiles" / f"backup_{re.sub(r'[^A-Za-z0-9_.-]+', '_', prev_owner)[:32]}_{ts_tag}.db"
        self.db.backup_to(backup_path)

        solved_ids = self.client.fetch_solved_challenge_ids(gid=self.config.gid)
        keep_ids = solved_ids if preserve_current_remote_solved else set()
        reset_info = self.db.reset_account_progress(new_owner=username, keep_solved_ids=keep_ids, now=time.time())
        marked = self.db.mark_remote_solved_ids(solved_ids, now=time.time())
        self.db.set_meta("last_solved_sync_at", str(time.time()))
        self.db.set_meta("auth_verified", "1")
        self.db.log_event(
            "auth",
            f"已按当前账号 ({username}) 校准本地进度：旧数据已备份至 {backup_path.name}，"
            f"官网真实已解 {len(solved_ids)} 题（重置 {reset_info['reset_rows']} 题）",
            details={"username": username, "backup_path": str(backup_path), "remote_solved_total": len(solved_ids), **reset_info},
        )
        return sanitize_text(
            {
                "username": username,
                "backup_path": str(backup_path),
                "remote_solved_total": len(solved_ids),
                "remote_solved_marked": marked,
                **reset_info,
            }
        )

    def login_with_password(
        self,
        *,
        username: str,
        password: str,
        vcode: str,
        session_cookies: dict[str, str],
        autologin: bool = True,
    ) -> dict[str, Any]:
        res = self.client.login_with_password(
            username=username,
            password=password,
            vcode=vcode,
            session_cookies=session_cookies,
            autologin=autologin,
        )
        if res.get("authenticated"):
            switch_info = self._switch_account_profile_if_needed(res.get("username"))
            res["account_switch"] = switch_info
        self.db.log_event(
            "auth",
            f"账号登录：{'成功' if res.get('authenticated') else '失败'} — {res.get('message')}",
            details={"authenticated": res.get("authenticated"), "username": res.get("username")},
        )
        if res.get("authenticated"):
            try:
                solved_ids = self.client.fetch_solved_challenge_ids(gid=self.config.gid)
                marked = self.db.mark_remote_solved_ids(solved_ids, now=time.time())
                res["remote_solved_marked"] = marked
                self.db.log_event(
                    "sync",
                    f"登录后自动同步账号已解比赛真题：标记 {marked} 题（远端共 {len(solved_ids)} 题已解）",
                    details={"remote_solved_total": len(solved_ids), "marked": marked},
                )
            except Exception as exc:
                res["solved_sync_warning"] = str(exc)
        return res

    def logout_local(self) -> dict[str, Any]:
        with self.client._http_lock():
            if self.config.auth_path.exists():
                self.config.auth_path.unlink(missing_ok=True)
        self.db.set_meta("auth_verified", "0")
        self.db.log_event("auth", "已清除本地登录凭据（当前档案记录已保留，切换新账号登录时会自动隔离）")
        return {"logged_out": True}

    def set_cookie(self, cookie_str: str) -> dict[str, Any]:
        res = self.client.set_cookie_header(cookie_str)
        if res.get("authenticated"):
            switch_info = self._switch_account_profile_if_needed(res.get("username"))
            res["account_switch"] = switch_info
            try:
                solved_ids = self.client.fetch_solved_challenge_ids(gid=self.config.gid)
                marked = self.db.mark_remote_solved_ids(solved_ids, now=time.time())
                res["remote_solved_marked"] = marked
            except Exception as exc:
                res["solved_sync_warning"] = str(exc)
        self.db.log_event(
            "auth",
            f"更新 Cookie：{res.get('message')}（用户：{res.get('username') or '未知'}）",
            details=res,
        )
        return res

    def auth_status(self) -> dict[str, Any]:
        return self.client.check_auth()

    def sync_solved_only(self, *, force: bool = True, max_age_sec: int = 600) -> dict[str, Any]:
        """Fast sync of Bugku's solved list (/status/1.html) so agents never redo solved challenges.

        When `force=False` (automatic background refresh during `next --start`), uses a non-blocking
        single-flight lock file so 6 parallel workers starting simultaneously never queue behind it.
        """
        now = time.time()
        if not force:
            raw_last = self.db.get_meta("last_solved_sync_at")
            if raw_last:
                try:
                    if (now - float(raw_last)) < max_age_sec:
                        return {"skipped_recent": True, "remote_solved_marked": 0}
                except ValueError:
                    pass

        lock_fp = None
        locked = False
        if not force:
            lock_path = self.config.data_dir / "solved_sync.lock"
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            lock_fp = open(lock_path, "a+b")
            lock_fp.seek(0, os.SEEK_END)
            if lock_fp.tell() == 0:
                lock_fp.write(b"\0")
                lock_fp.flush()
            try:
                lock_fp.seek(0)
                if msvcrt is not None:
                    msvcrt.locking(lock_fp.fileno(), msvcrt.LK_NBLCK, 1)
                elif fcntl is not None:
                    fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError:
                lock_fp.close()
                return {"skipped_in_progress": True, "remote_solved_marked": 0}

        try:
            # Stamp timestamp optimistically before slow multi-page fetch so sibling workers don't stampede
            if not force:
                self.db.set_meta("last_solved_sync_at", str(time.time()))
            auth = self.client.check_auth()
            if not auth.get("authenticated"):
                return {
                    "authenticated": False,
                    "remote_solved_total": 0,
                    "remote_solved_marked": 0,
                    "message": "未登录，跳过同步已解状态",
                }
            solved_ids = self.client.fetch_solved_challenge_ids(gid=self.config.gid)
            marked = self.db.mark_remote_solved_ids(solved_ids, now=time.time())
            self.db.set_meta("last_solved_sync_at", str(time.time()))
            self.db.log_event(
                "sync",
                f"快速同步已解状态：官网已解 {len(solved_ids)} 题，新标记 {marked} 题",
                details={"remote_solved_total": len(solved_ids), "marked": marked},
            )
            return {
                "authenticated": True,
                "remote_solved_total": len(solved_ids),
                "remote_solved_marked": marked,
            }
        finally:
            if lock_fp is not None:
                if locked:
                    try:
                        lock_fp.seek(0)
                        if msvcrt is not None:
                            msvcrt.locking(lock_fp.fileno(), msvcrt.LK_UNLCK, 1)
                        elif fcntl is not None:
                            fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
                lock_fp.close()

    # ---- Sync ----

    def sync_challenges(
        self,
        *,
        max_pages: int | None = None,
        category: str | None = None,
        tag_id: int | None = None,
        sync_solved: bool = True,
        progress_cb: Any | None = None,
    ) -> dict[str, Any]:
        """Sync Bugku 比赛真题 (gid=2) list and optionally account solved status."""
        self.reconcile_idle()
        tid: int | None = None
        if category:
            tid = CATEGORY_NAME_TO_TID.get(category.lower())
            if tid is None:
                raise BugkuError(
                    f"未知分类 '{category}'，可选: {', '.join(sorted(CATEGORY_NAME_TO_TID.keys()))}"
                )

        first = self.client.fetch_list_page(page=1, gid=self.config.gid, tid=tid, tag_id=tag_id)
        if first.contest_tags:
            self.db.upsert_contest_tags(first.contest_tags)

        total_pages = first.max_page
        target_pages = min(total_pages, max_pages) if max_pages else total_pages

        synced_count = 0
        now = time.time()

        def ingest_cards(cards: list[Any]) -> None:
            nonlocal synced_count
            for card in cards:
                self.db.upsert_challenge_summary(
                    challenge_id=card.id,
                    title=card.title,
                    gid=self.config.gid,
                    contest_name=card.contest_name,
                    contest_tag_id=tag_id or card.contest_tag_id,
                    category=card.category,
                    tid=tid or card.tid,
                    score=card.score,
                    coin=card.coin,
                    solves_count=card.solves_count,
                    url=card.url,
                    remote_solved=card.remote_solved,
                    now=now,
                )
                synced_count += 1

        ingest_cards(first.cards)
        if progress_cb:
            progress_cb(1, target_pages, synced_count)

        for p in range(2, target_pages + 1):
            page_res = self.client.fetch_list_page(
                page=p, gid=self.config.gid, tid=tid, tag_id=tag_id
            )
            ingest_cards(page_res.cards)
            if progress_cb:
                progress_cb(p, target_pages, synced_count)

        # Sync remote solved IDs if authenticated
        remote_solved_synced = 0
        auth_checked = False
        if sync_solved:
            auth = self.client.check_auth()
            if auth.get("authenticated"):
                auth_checked = True
                solved_ids = self.client.fetch_solved_challenge_ids(
                    gid=self.config.gid, tid=tid, tag_id=tag_id
                )
                remote_solved_synced = self.db.mark_remote_solved_ids(solved_ids, now=time.time())
                self.db.set_meta("last_solved_sync_at", str(time.time()))

        self.db.set_meta("last_sync_at", str(time.time()))
        self.db.set_meta("remote_total_pages", str(total_pages))

        summary = {
            "pages_synced": target_pages,
            "remote_total_pages": total_pages,
            "challenges_synced": synced_count,
            "contest_tags_found": len(first.contest_tags),
            "authenticated_solved_sync": auth_checked,
            "remote_solved_marked": remote_solved_synced,
        }
        self.db.log_event(
            "sync",
            f"同步比赛真题完成：{target_pages}/{total_pages} 页，共 {synced_count} 题"
            + (f"，同步已解 {remote_solved_synced} 题" if auth_checked else "（未登录，跳过账号已解状态同步）"),
            details=summary,
        )
        return summary

    # ---- Query & Pick ----

    def list_challenges(
        self,
        *,
        contest: str | None = None,
        category: str | None = None,
        status: str | None = None,
        search: str | None = None,
        solve_source: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        self.reconcile_idle()
        now = time.time()
        rows, total = self.db.list_challenges(
            contest=contest,
            category=category,
            status=status,
            search=search,
            solve_source=solve_source,
            limit=limit,
            offset=offset,
        )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [self._serialize_challenge(r, now=now) for r in rows],
        }

    def pick_next(
        self,
        *,
        contest: str | None = None,
        category: str | None = None,
        include_paused: bool = True,
        only_deferred: bool = False,
        offline_only: bool = False,
        min_solves: int | None = None,
        worker_id: str | None = None,
    ) -> dict[str, Any] | None:
        self.reconcile_idle()
        # Keep local DB fresh with Bugku's solved list (at most once every 10 min)
        try:
            if hasattr(self.client, "fetch_solved_challenge_ids"):
                self.sync_solved_only(force=False, max_age_sec=600)
        except Exception:
            pass
        eff_min_solves = self.config.min_solves_default if min_solves is None else min_solves
        # If worker_id already has an in_progress challenge, return it first
        if worker_id:
            mine = self.db.get_in_progress_challenges(worker_id=worker_id)
            if mine:
                return self._serialize_challenge(mine[0])
        if only_deferred:
            statuses = ["deferred"]
        else:
            statuses = ["paused", "todo"] if include_paused else ["todo"]
        for st in statuses:
            rows, _ = self.db.list_challenges(
                contest=contest, category=category, status=st, limit=100, offset=0
            )
            for r in rows:
                if r.get("remote_solved") or r.get("status") == "solved":
                    continue
                if eff_min_solves > 0 and int(r.get("solves_count") or 0) < eff_min_solves:
                    continue
                if offline_only and (
                    r.get("has_scene") or (r.get("category") or "").lower() in ("web", "pwn")
                ):
                    continue
                return self._serialize_challenge(r)
        return None

    def claim_next_and_start(
        self,
        *,
        worker_id: str = "default",
        contest: str | None = None,
        category: str | None = None,
        exclude_category: str | None = None,
        offline_only: bool = False,
        include_paused: bool = False,
        only_deferred: bool = False,
        strategy: str = "solves",
        min_solves: int | None = None,
        download: bool = True,
        start_env: bool = True,
        max_auto_skips: int = 25,
    ) -> dict[str, Any]:
        """Atomically claim the next available challenge for `worker_id` and start it.

        Automatically skips cloud-drive challenges and unstartable scenes, advancing to the
        next solvable challenge in a single call. Prioritizes highest `solves_count` first.
        """
        self.reconcile_idle()
        # Keep local DB fresh with Bugku's solved list (at most once every 10 min)
        try:
            if hasattr(self.client, "fetch_solved_challenge_ids"):
                self.sync_solved_only(force=False, max_age_sec=600)
        except Exception:
            pass
        eff_min_solves = self.config.min_solves_default if min_solves is None else min_solves
        auto_skipped_list: list[dict[str, Any]] = []

        for _ in range(max_auto_skips):
            claimed = self.db.atomic_claim_next(
                worker_id=worker_id,
                contest=contest,
                category=category,
                exclude_category=exclude_category,
                offline_only=offline_only,
                include_paused=include_paused,
                only_deferred=only_deferred,
                strategy=strategy,
                min_solves=eff_min_solves,
            )
            if claimed is None:
                return {
                    "picked": None,
                    "worker_id": worker_id,
                    "auto_skipped_challenges": auto_skipped_list,
                    "message": "当前筛选条件下没有可认领的待做题目（可尝试放宽筛选、传 --min-solves 0 或先同步题库）。",
                }
            res = self.start_challenge(
                int(claimed["id"]),
                worker_id=worker_id,
                offline_only=offline_only,
                download=download,
                start_env=start_env,
                already_claimed=True,
            )
            if res.get("deferred_online"):
                # Discovered dynamic scene under --offline-only; cached has_scene=1 and left todo for scene workers
                continue
            if res.get("auto_skipped") or res.get("already_solved"):
                auto_skipped_list.append(
                    {
                        "id": int(claimed["id"]),
                        "title": claimed["title"],
                        "reason": res.get("skip_reason") or res.get("message") or "自动跳过",
                    }
                )
                continue
            res["auto_skipped_challenges"] = auto_skipped_list
            return res

        return {
            "picked": None,
            "worker_id": worker_id,
            "auto_skipped_challenges": auto_skipped_list,
            "message": f"连续自动跳过 {max_auto_skips} 道不可用题目（网盘或靶机无法启动），请检查平台状态或更换题型。",
        }

    def claim_batch(
        self,
        *,
        count: int,
        prefix: str = "sub",
        contest: str | None = None,
        category: str | None = None,
        exclude_category: str | None = None,
        offline_only: bool = False,
        include_paused: bool = False,
        only_deferred: bool = False,
        strategy: str = "solves",
        min_solves: int | None = None,
        download: bool = True,
        start_env: bool = False,
    ) -> dict[str, Any]:
        """Atomically claim up to `count` distinct solvable challenges for a coordinator to dispatch."""
        self.reconcile_idle()
        # Keep local DB fresh with Bugku's solved list (at most once every 10 min)
        try:
            if hasattr(self.client, "fetch_solved_challenge_ids"):
                self.sync_solved_only(force=False, max_age_sec=600)
        except Exception:
            pass
        eff_min_solves = self.config.min_solves_default if min_solves is None else min_solves
        claimed_items: list[dict[str, Any]] = []
        skipped_items: list[dict[str, Any]] = []
        active_workers = {
            c.get("worker_id") for c in self.db.get_in_progress_challenges() if c.get("worker_id")
        }
        seq = 1
        attempts_left = max(1, count) * 6
        while len(claimed_items) < max(1, count) and attempts_left > 0:
            attempts_left -= 1
            while f"{prefix}-{seq}" in active_workers:
                seq += 1
            wid = f"{prefix}-{seq}"
            row = self.db.atomic_claim_next(
                worker_id=wid,
                contest=contest,
                category=category,
                exclude_category=exclude_category,
                offline_only=offline_only,
                include_paused=include_paused,
                only_deferred=only_deferred,
                strategy=strategy,
                min_solves=eff_min_solves,
            )
            if row is None:
                break
            started = self.start_challenge(
                int(row["id"]),
                worker_id=wid,
                offline_only=offline_only,
                download=download,
                start_env=start_env and (len(claimed_items) == 0),
                already_claimed=True,
            )
            if started.get("deferred_online"):
                continue
            if started.get("auto_skipped") or started.get("already_solved"):
                skipped_items.append(
                    {
                        "id": int(row["id"]),
                        "title": row["title"],
                        "reason": started.get("skip_reason") or started.get("message"),
                    }
                )
                continue
            active_workers.add(wid)
            seq += 1
            claimed_items.append({"worker_id": wid, **started})
        return {
            "requested": count,
            "claimed_count": len(claimed_items),
            "auto_skipped_challenges": skipped_items,
            "assignments": claimed_items,
        }

    def list_workers(self) -> dict[str, Any]:
        self.reconcile_idle()
        now = time.time()
        running = self.db.get_in_progress_challenges()
        scene = self.env_status()
        workers = [
            {
                "worker_id": ch.get("worker_id") or "default",
                "challenge_id": ch["id"],
                "title": ch["title"],
                "contest_name": ch["contest_name"],
                "category": ch["category"],
                "wrong_attempts": ch["wrong_attempts"],
                "elapsed_sec": round(self.compute_elapsed_sec(ch, now=now) or 0.0, 1),
                "elapsed_human": format_duration(self.compute_elapsed_sec(ch, now=now)),
                "workspace_path": ch["workspace_path"],
                "holds_scene": bool(
                    scene["active"] and scene["scene"]["challenge_id"] == ch["id"]
                ),
            }
            for ch in running
        ]
        return {
            "active_workers_count": len(workers),
            "workers": workers,
            "active_scene": scene["scene"] if scene["active"] else None,
        }

    # ---- Detail & Workspace ----

    def refresh_detail(self, challenge_id: int) -> tuple[dict[str, Any], ChallengeDetail]:
        detail = self.client.fetch_challenge_detail(challenge_id)
        now = time.time()
        self.db.update_challenge_detail(
            challenge_id=challenge_id,
            title=detail.title,
            contest_name=detail.contest_name,
            contest_tag_id=detail.contest_tag_id,
            category=detail.category,
            description=detail.description,
            hint=detail.hint,
            author=detail.author,
            has_scene=detail.has_scene,
            attachment_url=detail.attachment_url,
            extra_links=detail.extra_links,
            score=detail.score,
            coin=detail.coin,
            solves_count=detail.solves_count,
            remote_solved=detail.remote_solved,
            now=now,
        )
        if detail.scene and detail.scene.active:
            self.db.set_active_scene(
                challenge_id=challenge_id,
                target_url=detail.scene.target_url,
                raw_info=detail.scene.raw_info,
                started_at=detail.scene.started_at,
                expires_at=detail.scene.expires_at,
                now=now,
            )
        else:
            # If DB thought this challenge had an active scene, clear it
            cur_scene = self.db.get_active_scene()
            if cur_scene and cur_scene["challenge_id"] == challenge_id:
                self.db.clear_active_scene(challenge_id)
        ch = self.db.get_challenge(challenge_id)
        assert ch is not None
        return ch, detail

    def show_challenge(
        self, challenge_id: int, *, refresh: bool = False, local_only: bool = False
    ) -> dict[str, Any]:
        self.reconcile_idle()
        ch = self.db.get_challenge(challenge_id)
        if ch is None:
            if local_only:
                raise BugkuError(f"本地数据库中未找到题目 #{challenge_id}。")
            ch, _ = self.refresh_detail(challenge_id)
        elif not local_only and (refresh or ch["detail_fetched_at"] is None):
            ch, _ = self.refresh_detail(challenge_id)
        self._touch_activity(challenge_id)
        data = self._serialize_challenge(ch)
        scene = self.db.get_active_scene()
        related, sibling_atts = self._collect_siblings_info(ch)
        data["active_scene"] = scene if (scene and scene["challenge_id"] == challenge_id) else None
        data["related_challenges"] = related
        data["sibling_attachments"] = sibling_atts
        data["attempts"] = self.db.list_attempts(challenge_id=challenge_id, limit=10)
        return data

    def _inspect_downloaded_files(self, paths: list[str]) -> list[dict[str, Any]]:
        info: list[dict[str, Any]] = []
        for p_str in paths:
            p = Path(p_str)
            entry: dict[str, Any] = {
                "path": str(p),
                "name": p.name,
                "size_bytes": p.stat().st_size if p.exists() else 0,
            }
            if p.exists() and p.suffix.lower() == ".zip":
                try:
                    with zipfile.ZipFile(p, "r") as zf:
                        names = zf.namelist()
                        entry["zip_members"] = names[:30]
                        entry["zip_total_entries"] = len(names)
                except Exception:
                    pass
            elif p.exists() and (
                p.name.lower().endswith((".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz"))
            ):
                try:
                    with tarfile.open(p, "r:*") as tf:
                        names = tf.getnames()
                        entry["tar_members"] = names[:30]
                        entry["tar_total_entries"] = len(names)
                except Exception:
                    pass
            info.append(entry)
        return info

    def _collect_siblings_info(self, ch: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
        siblings = self.db.find_sibling_challenges(
            int(ch["id"]), ch.get("contest_name") or "", ch.get("title") or ""
        )
        sibling_files: list[str] = []
        enriched: list[dict[str, Any]] = []
        for s in siblings:
            local_files: list[str] = []
            ws = s.get("workspace_path")
            if ws:
                att_dir = Path(ws) / "attachments"
                if att_dir.exists():
                    local_files = [str(f) for f in sorted(att_dir.iterdir()) if f.is_file() and not f.name.endswith(".part")]
                    sibling_files.extend(local_files)
            enriched.append({**s, "local_attachments": local_files})
        return enriched, sibling_files

    def _ensure_workspace(
        self,
        ch: dict[str, Any],
        *,
        downloaded_files: list[str] | None = None,
        related_challenges: list[dict[str, Any]] | None = None,
    ) -> Path:
        contest_dir = slugify(ch.get("contest_name") or "uncategorized", max_len=40)
        chal_dir = f"{ch['id']}-{slugify(ch.get('title') or str(ch['id']), max_len=48)}"
        ws = self.config.workspaces_dir / contest_dir / chal_dir
        ws.mkdir(parents=True, exist_ok=True)
        (ws / "attachments").mkdir(exist_ok=True)
        self.db.update_challenge_fields(ch["id"], workspace_path=str(ws))

        payload = self._serialize_challenge({**ch, "workspace_path": str(ws)})
        if related_challenges:
            payload["related_challenges"] = related_challenges
        (ws / "challenge.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n"
        )
        desc_clean = (ch.get("description") or "(无描述)").replace("\r\n", "\n").replace("\r", "\n").strip()
        hint_clean = (ch.get("hint") or "无").replace("\r\n", "\n").replace("\r", "\n").strip()
        md_lines = [
            f"# [{ch['id']}] {ch['title']}",
            "",
            f"- **赛事**: {ch.get('contest_name') or '未知'}",
            f"- **分类**: {ch.get('category') or 'Unknown'}",
            f"- **链接**: {ch.get('url')}",
            f"- **动态靶机**: {'有' if ch.get('has_scene') else '无'}",
            f"- **远端附件**: {ch.get('attachment_url') or '无'}",
            f"- **提示**: {hint_clean}",
            "",
            "## 题目描述",
            "",
            desc_clean,
            "",
        ]
        if downloaded_files:
            md_lines.append("## 本地已下载附件")
            for f in downloaded_files:
                fp = Path(f)
                sz = fp.stat().st_size if fp.exists() else 0
                md_lines.append(f"- `{fp.name}` ({sz} bytes) -> `{fp}`")
            md_lines.append("")
        if payload.get("extra_links"):
            md_lines.append("## 附加链接")
            md_lines.extend(f"- {u}" for u in payload["extra_links"])
            md_lines.append("")
        if related_challenges:
            md_lines.append("## 同赛事系列关联题")
            for rel in related_challenges:
                att_note = f" | 本地附件: {', '.join(rel['local_attachments'])}" if rel.get("local_attachments") else ""
                md_lines.append(
                    f"- `#{rel['id']}` {rel['title']} ({rel['status']}){att_note}"
                )
            md_lines.append("")
        (ws / "CHALLENGE.md").write_text("\n".join(md_lines), encoding="utf-8", newline="\n")
        return ws

    # ---- Guardrail: Strictly Single Active Scene ----

    def _stop_scene_for(self, challenge_id: int, reason: str = "cleanup") -> dict[str, Any]:
        now = time.time()
        try:
            res = self.client.delete_scene(challenge_id)
            msg = res.get("msg") or "已发送销毁靶机请求"
            ok = res.get("code") == 1
        except Exception as exc:
            res = {"code": 0, "msg": str(exc)}
            msg = str(exc)
            ok = False
        self.db.clear_active_scene(challenge_id)
        self.db.log_event(
            "env_stop",
            f"销毁题目 #{challenge_id} 靶机（{reason}）：{msg}",
            challenge_id=challenge_id,
            details={"ok": ok, "reason": reason, "response": res},
            now=now,
        )
        return {"challenge_id": challenge_id, "stopped": ok, "message": msg, "response": res}

    def env_status(self) -> dict[str, Any]:
        self.reconcile_idle()
        scene = self.db.get_active_scene()
        if not scene:
            return {"active": False, "scene": None}
        now = time.time()
        rem = None
        if scene.get("expires_at"):
            rem = max(0.0, float(scene["expires_at"]) - now)
            if rem <= 0:
                self.db.clear_active_scene(scene["challenge_id"])
                return {"active": False, "scene": None, "note": "原靶机已到期"}
        return {
            "active": True,
            "scene": {
                **scene,
                "remaining_sec": round(rem, 1) if rem is not None else None,
                "remaining_human": format_duration(rem),
            },
        }

    def env_start(
        self,
        challenge_id: int,
        *,
        worker_id: str | None = None,
        recreate: bool = False,
        force: bool = False,
        wait_sec: int = 0,
    ) -> dict[str, Any]:
        self.reconcile_idle()
        self._touch_activity(challenge_id)
        ch = self.db.get_challenge(challenge_id)
        if ch is None or ch["detail_fetched_at"] is None:
            ch, _ = self.refresh_detail(challenge_id)
        eff_worker = worker_id or (ch.get("worker_id") if ch else None) or "default"

        # Enforce strict single active scene globally, while protecting other running parallel workers
        deadline = time.time() + max(0, wait_sec)
        previous_stopped = None
        while True:
            cur = self.db.get_active_scene()
            if not cur:
                break
            if cur["challenge_id"] == challenge_id and not recreate:
                _, detail = self.refresh_detail(challenge_id)
                if detail.scene and detail.scene.active:
                    return {
                        "started": True,
                        "reused": True,
                        "scene": self.db.get_active_scene(),
                        "message": "该题目靶机已在运行中，直接复用。",
                    }
                break

            # Check if another actively running parallel worker owns this scene
            owner_status = cur.get("challenge_status")
            owner_worker = cur.get("worker_id") or cur.get("challenge_worker_id")
            expires_at = cur.get("expires_at")
            expired = bool(expires_at and float(expires_at) <= time.time())
            is_other_active_worker = (
                not expired
                and owner_status == "in_progress"
                and owner_worker is not None
                and owner_worker != eff_worker
            )
            if is_other_active_worker and not force:
                if time.time() < deadline:
                    time.sleep(3.0)
                    self.reconcile_idle()
                    continue
                raise SceneBusyError(
                    f"全局单靶机正被子代理 [{owner_worker}] 的题目 #{cur['challenge_id']} ({cur['challenge_title']}) 占用。"
                    f"请等待释放（--wait 120）、改做无靶机题（--offline-only），或加 --force 强制抢占。",
                    held_by_challenge_id=int(cur["challenge_id"]),
                    held_by_worker=str(owner_worker),
                )

            previous_stopped = self._stop_scene_for(
                cur["challenge_id"],
                reason=f"切换至题目 #{challenge_id} 靶机（单靶机限制）",
            )
            break

        res = self.client.create_scene(challenge_id)
        if res.get("code") != 1:
            msg = res.get("msg") or "启动场景失败"
            self.db.log_event(
                "error",
                f"题目 #{challenge_id} 启动靶机失败：{msg}",
                challenge_id=challenge_id,
                details={"response": res},
            )
            raise BugkuError(f"启动靶机失败：{msg}")

        # Re-fetch detail page to extract the live target URL & countdown
        _, detail = self.refresh_detail(challenge_id)
        now = time.time()
        if detail.scene and detail.scene.active:
            self.db.set_active_scene(
                challenge_id=challenge_id,
                worker_id=eff_worker,
                target_url=detail.scene.target_url,
                raw_info=detail.scene.raw_info,
                started_at=detail.scene.started_at,
                expires_at=detail.scene.expires_at,
                now=now,
            )
        else:
            self.db.set_active_scene(
                challenge_id=challenge_id,
                worker_id=eff_worker,
                target_url=None,
                raw_info=res.get("msg"),
                started_at=now,
                expires_at=None,
                now=now,
            )

        scene = self.db.get_active_scene()
        self.db.log_event(
            "env_start",
            f"[{eff_worker}] 题目 #{challenge_id} 启动靶机成功：{scene.get('target_url') if scene else '已启动'}",
            challenge_id=challenge_id,
            details={"worker_id": eff_worker, "scene": scene, "previous_stopped": previous_stopped},
            now=now,
        )
        return {
            "started": True,
            "reused": False,
            "worker_id": eff_worker,
            "previous_stopped": previous_stopped,
            "scene": scene,
            "message": res.get("msg") or "靶机启动成功",
        }

    def env_stop(self, challenge_id: int | None = None) -> dict[str, Any]:
        self.reconcile_idle()
        cur = self.db.get_active_scene()
        target_id = challenge_id or (cur["challenge_id"] if cur else None)
        if target_id is None:
            return {"stopped": False, "message": "当前没有运行中的靶机。"}
        return self._stop_scene_for(target_id, reason="手动关闭")

    def env_extend(self, challenge_id: int, seconds: int = 3600) -> dict[str, Any]:
        self.reconcile_idle()
        self._touch_activity(challenge_id)
        res = self.client.delay_scene(challenge_id, seconds=seconds)
        if res.get("code") != 1:
            raise BugkuError(f"靶机续时失败：{res.get('msg') or res}")
        end_time = None
        if isinstance(res.get("data"), dict) and res["data"].get("end_time"):
            end_time = float(res["data"]["end_time"])
            cur = self.db.get_active_scene()
            if cur and cur["challenge_id"] == challenge_id:
                self.db.set_active_scene(
                    challenge_id=challenge_id,
                    target_url=cur["target_url"],
                    raw_info=cur["raw_info"],
                    started_at=cur["started_at"],
                    expires_at=end_time,
                )
        self.db.log_event(
            "env_extend",
            f"题目 #{challenge_id} 靶机续时成功：{res.get('msg') or ''}",
            challenge_id=challenge_id,
            details={"end_time": end_time, "response": res},
        )
        return {"extended": True, "end_time": end_time, "message": res.get("msg") or "续时成功"}

    # ---- Challenge Lifecycle ----

    def download_attachments(self, challenge_id: int) -> list[str]:
        self.reconcile_idle()
        self._touch_activity(challenge_id)
        ch = self.db.get_challenge(challenge_id)
        if ch is None or ch["detail_fetched_at"] is None:
            ch, _ = self.refresh_detail(challenge_id)
        ws = self._ensure_workspace(ch)
        downloaded: list[str] = []
        if ch.get("attachment_url"):
            path = self.client.download_attachment(ch["attachment_url"], ws / "attachments")
            downloaded.append(str(path))
            self.db.log_event(
                "download",
                f"下载题目 #{challenge_id} 附件：{path.name}",
                challenge_id=challenge_id,
                details={"path": str(path)},
            )
        return downloaded

    def start_challenge(
        self,
        challenge_id: int,
        *,
        worker_id: str = "default",
        offline_only: bool = False,
        download: bool = True,
        start_env: bool = True,
        already_claimed: bool = False,
    ) -> dict[str, Any]:
        """Claim a challenge for `worker_id`: refresh detail, prep workspace, download, start scene & timer.

        - In parallel subagent mode, only auto-pauses other in_progress challenges owned by the SAME `worker_id`.
        - Under `offline_only=True`, if live detail reveals `has_scene=True`, defers it back to `todo` (with
          `has_scene=1` cached) without attempting `createScene` or falsely skipping it.
        - Solve timer starts AFTER detail fetch, download, and scene setup complete so network latency never
          consumes the per-challenge time budget.
        """
        self.reconcile_idle()
        now = time.time()

        # Check current status before fetching
        existing = self.db.get_challenge(challenge_id)
        if existing and (existing["status"] == "solved" or existing.get("remote_solved")):
            return {
                "already_solved": True,
                "auto_skipped": False,
                "worker_id": worker_id,
                "challenge": self._serialize_challenge(existing, now=now),
                "message": f"题目 #{challenge_id} 已经做过了（solved），请跳过不要重复做。",
            }
        if existing and existing["status"] == "skipped":
            raise BugkuError(
                f"题目 #{challenge_id} 已因错误次数超限或规则限制被跳过（{existing['skip_reason'] or existing['wrong_attempts']}）。"
                f"如需重做，请先执行 `bugku reset {challenge_id}`。"
            )
        if (
            not already_claimed
            and existing
            and existing["status"] == "in_progress"
            and existing.get("worker_id")
            and existing.get("worker_id") != worker_id
        ):
            raise BugkuError(
                f"题目 #{challenge_id} 正在被其他子代理 [{existing['worker_id']}] 处理中，请使用 `next --start --worker {worker_id}` 领取其他题目。"
            )

        # Only auto-pause previous in_progress challenges belonging to the SAME worker_id
        auto_paused: list[int] = []
        for active in self.db.get_in_progress_challenges(worker_id=worker_id):
            if active["id"] != challenge_id:
                new_acc = self._close_active_timer(active, now)
                self.db.update_challenge_fields(
                    active["id"],
                    status="paused",
                    accumulated_sec=new_acc,
                    active_session_start=None,
                    updated_at=now,
                )
                self.db.log_event(
                    "pause",
                    f"[{worker_id}] 因切换至题目 #{challenge_id}，自动暂停题目 #{active['id']} ({active['title']})",
                    challenge_id=active["id"],
                    now=now,
                )
                auto_paused.append(active["id"])

        ch, detail = self.refresh_detail(challenge_id)
        if ch["status"] == "solved":
            return {
                "already_solved": True,
                "auto_skipped": False,
                "worker_id": worker_id,
                "challenge": self._serialize_challenge(ch, now=time.time()),
                "message": f"题目 #{challenge_id} 已是已解决状态。",
            }

        # Defer newly-discovered dynamic-scene challenges when running with --offline-only
        if offline_only and detail.has_scene:
            self.db.update_challenge_fields(
                challenge_id,
                status="todo",
                worker_id=None,
                active_session_start=None,
                updated_at=time.time(),
            )
            return {
                "already_solved": False,
                "auto_skipped": False,
                "deferred_online": True,
                "worker_id": worker_id,
                "message": f"题目 #{challenge_id} ({detail.title}) 包含动态靶机，已标记 has_scene=1 并留给靶机子代理。",
            }

        # Rule 1: Auto-skip challenges that rely on external cloud drives (网盘)
        pan_reason = detect_cloud_drive(
            description=detail.description,
            hint=detail.hint,
            attachment_url=detail.attachment_url,
            extra_links=detail.extra_links,
        )
        if pan_reason:
            skipped = self._auto_skip_challenge(challenge_id, pan_reason, now=time.time())
            return {
                "already_solved": False,
                "worker_id": worker_id,
                **skipped,
            }

        # Sibling series detection (e.g. SnakeBackdoor-2 -> SnakeBackdoor-1, IOS.2 -> IOS.1)
        related_challenges, sibling_attachments = self._collect_siblings_info(ch)
        desc_text = detail.description or ""
        refs_sibling = any(
            k in desc_text for k in ("附件同", "同.1", "同1", "同上一题", "见第一题", "与第一题", "参考第一题", "同前")
        )
        if not detail.attachment_url and not detail.has_scene and refs_sibling and related_challenges:
            for sib in related_challenges:
                if sib.get("status") == "skipped" and ("网盘" in (sib.get("skip_reason") or "")):
                    reason = f"依赖前序题 #{sib['id']} ({sib['title']}) 的网盘附件，自动跳过"
                    skipped = self._auto_skip_challenge(challenge_id, reason, now=time.time())
                    return {
                        "already_solved": False,
                        "worker_id": worker_id,
                        **skipped,
                    }

        ws = self._ensure_workspace(ch, related_challenges=related_challenges)

        downloaded_files: list[str] = []
        download_warning: str | None = None
        if download and ch.get("attachment_url"):
            try:
                downloaded_files = self.download_attachments(challenge_id)
            except CloudDriveRequiredError as exc:
                skipped = self._auto_skip_challenge(challenge_id, str(exc), now=time.time())
                return {
                    "already_solved": False,
                    "worker_id": worker_id,
                    **skipped,
                }
            except AuthRequiredError:
                raise
            except Exception as exc:
                download_warning = str(exc)
        elif not ch.get("attachment_url") and not ch.get("has_scene") and not detail.extra_links:
            if sibling_attachments:
                download_warning = (
                    f"本题无独立附件，已自动关联同系列兄弟题本地附件: {', '.join(sibling_attachments)}"
                )
            elif related_challenges:
                sib_ids = ", ".join(f"#{r['id']}({r['title']})" for r in related_challenges[:3])
                download_warning = f"本题无独立附件，可能共用同系列前序题附件：{sib_ids}"

        scene_result: dict[str, Any] | None = None
        scene_warning: str | None = None
        scene_busy = False
        if start_env and ch.get("has_scene"):
            try:
                scene_result = self.env_start(challenge_id, worker_id=worker_id)
            except SceneBusyError as exc:
                scene_busy = True
                scene_warning = str(exc)
            except AuthRequiredError:
                raise
            except BugkuError as exc:
                # Rule 2: Auto-skip dynamic scene challenges whose container cannot be started
                reason = f"靶机无法开启（自动跳过）：{exc}"
                skipped = self._auto_skip_challenge(challenge_id, reason, now=time.time())
                return {
                    "already_solved": False,
                    "worker_id": worker_id,
                    **skipped,
                }
            except Exception as exc:
                scene_warning = str(exc)

        # Stamp solve timer AFTER detail fetch, attachment download, and scene start finish!
        ready_ts = time.time()
        fresh_before = self.db.get_challenge(challenge_id)
        assert fresh_before is not None
        acc_existing = float(fresh_before.get("accumulated_sec") or 0.0)
        update_fields: dict[str, Any] = {
            "status": "in_progress",
            "worker_id": worker_id,
            "active_session_start": ready_ts,
            "last_activity_at": ready_ts,
            "updated_at": ready_ts,
        }
        if acc_existing == 0.0:
            update_fields["started_at"] = ready_ts
        self.db.update_challenge_fields(challenge_id, **update_fields)

        fresh = self.db.get_challenge(challenge_id)
        assert fresh is not None
        # Refresh CHALLENGE.md / challenge.json with final downloaded file list & related challenges
        ws = self._ensure_workspace(
            fresh,
            downloaded_files=downloaded_files,
            related_challenges=related_challenges,
        )
        self.db.log_event(
            "start",
            f"[{worker_id}] 开始做题 #{challenge_id} ({fresh['title']}) [{fresh['contest_name']} / {fresh['category']}]",
            challenge_id=challenge_id,
            details={"worker_id": worker_id, "workspace": str(ws), "downloaded": downloaded_files},
            now=ready_ts,
        )
        cur_scene = self.db.get_active_scene()
        active_sc = cur_scene if (cur_scene and cur_scene["challenge_id"] == challenge_id) else None
        recon_report = run_auto_recon(ws, target_url=(active_sc or {}).get("target_url"))
        existing_scripts: list[dict[str, Any]] = []
        script_exts = {".py", ".sh", ".js", ".ts", ".c", ".cpp", ".go", ".rb", ".sage", ".ps1"}
        if ws.is_dir():
            for sp in sorted(ws.rglob("*")):
                rel_sp = str(sp.relative_to(ws)).replace("\\", "/")
                if sp.is_file() and sp.suffix.lower() in script_exts and not rel_sp.startswith("attachments") and not is_junk_path(rel_sp):
                    try:
                        existing_scripts.append({"file": rel_sp, "size": sp.stat().st_size})
                    except OSError:
                        pass
        prior_events = [
            {"event_type": e["event_type"], "message": e["message"]}
            for e in self.db.list_events(challenge_id=challenge_id, limit=10)
            if e["event_type"] in ("defer", "pause", "submit_wrong", "giveup")
        ]
        handoff: dict[str, Any] | None = None
        if prior_events or existing_scripts or fresh.get("skip_reason"):
            handoff = {
                "previous_skip_reason": fresh.get("skip_reason"),
                "previous_events": prior_events,
                "existing_scripts": existing_scripts,
            }
        return sanitize_text(
            {
                "already_solved": False,
                "auto_skipped": False,
                "worker_id": worker_id,
                "challenge": self._serialize_challenge(fresh, now=ready_ts),
                "workspace_path": str(ws),
                "downloaded_files": downloaded_files,
                "downloaded_files_info": self._inspect_downloaded_files(downloaded_files),
                "related_challenges": related_challenges,
                "sibling_attachments": sibling_attachments,
                "download_warning": download_warning,
                "scene": active_sc,
                "scene_result": scene_result,
                "scene_busy": scene_busy,
                "scene_warning": scene_warning,
                "recon": recon_report,
                "playbook": get_category_playbook(fresh.get("category") or "Unknown"),
                "handoff": handoff,
                "auto_paused_challenges": auto_paused,
            }
        )

    def race_solve(
        self,
        challenge_id: int,
        *,
        worker_id: str = "racer",
        download: bool = True,
    ) -> dict[str, Any]:
        """Multi-model racing mode: allows multiple models to attack the SAME hard Bugku challenge in parallel
        inside isolated `race_<worker>/` directories without overwriting each other's files."""
        self.reconcile_idle()
        now = time.time()
        ch, _ = self.refresh_detail(challenge_id)
        if ch["status"] == "solved" or ch.get("remote_solved"):
            return sanitize_text(
                {
                    "already_solved": True,
                    "worker_id": worker_id,
                    "challenge": self._serialize_challenge(ch, now=now),
                    "message": f"题目 #{challenge_id} 已解出，无需赛马。",
                }
            )
        related_challenges, sibling_attachments = self._collect_siblings_info(ch)
        ws = self._ensure_workspace(ch, related_challenges=related_challenges)
        downloaded_files: list[str] = []
        if download and ch.get("attachment_url"):
            try:
                downloaded_files = self.download_attachments(challenge_id)
            except Exception:
                pass
        racer_dir = ws / f"race_{slugify(worker_id, max_len=24)}"
        racer_dir.mkdir(parents=True, exist_ok=True)
        cur_scene = self.db.get_active_scene()
        active_sc = cur_scene if (cur_scene and cur_scene["challenge_id"] == challenge_id) else None
        recon_report = run_auto_recon(ws, target_url=(active_sc or {}).get("target_url"))
        if ch["status"] in ("todo", "paused", "deferred"):
            self.db.update_challenge_fields(
                challenge_id,
                status="in_progress",
                worker_id=worker_id,
                active_session_start=now,
                last_activity_at=now,
                started_at=ch["started_at"] or now,
                updated_at=now,
            )
        fresh = self.db.get_challenge(challenge_id) or ch
        self.db.log_event("start", f"[赛马 {worker_id}] 加入并发攻坚 #{challenge_id} ({fresh['title']})", challenge_id=challenge_id, now=now)
        return sanitize_text(
            {
                "race_mode": True,
                "already_solved": False,
                "worker_id": worker_id,
                "challenge": self._serialize_challenge(fresh, now=now),
                "shared_workspace_path": str(ws),
                "racer_dir": str(racer_dir),
                "downloaded_files": downloaded_files,
                "related_challenges": related_challenges,
                "sibling_attachments": sibling_attachments,
                "scene": active_sc,
                "recon": recon_report,
                "playbook": get_category_playbook(fresh.get("category") or "Unknown"),
            }
        )

    def pause_challenge(self, challenge_id: int) -> dict[str, Any]:
        self.reconcile_idle()
        now = time.time()
        ch = self.db.get_challenge(challenge_id)
        if not ch:
            raise BugkuError(f"题目 #{challenge_id} 不存在。")
        if ch["status"] != "in_progress":
            return {
                "paused": False,
                "message": f"题目 #{challenge_id} 当前状态为 {ch['status']}，无需暂停。",
                "challenge": self._serialize_challenge(ch, now=now),
            }
        new_acc = self._close_active_timer(ch, now)
        self.db.update_challenge_fields(
            challenge_id,
            status="paused",
            accumulated_sec=new_acc,
            active_session_start=None,
            updated_at=now,
        )
        self.db.log_event(
            "pause",
            f"暂停题目 #{challenge_id} ({ch['title']})，累计耗时 {format_duration(new_acc)}",
            challenge_id=challenge_id,
            now=now,
        )
        fresh = self.db.get_challenge(challenge_id)
        assert fresh is not None
        return {"paused": True, "challenge": self._serialize_challenge(fresh, now=now)}

    def resume_challenge(self, challenge_id: int, *, worker_id: str | None = None) -> dict[str, Any]:
        self.reconcile_idle()
        now = time.time()
        ch = self.db.get_challenge(challenge_id)
        if not ch:
            raise BugkuError(f"题目 #{challenge_id} 不存在。")
        if ch["status"] == "solved":
            raise BugkuError(f"题目 #{challenge_id} 已解决，无法恢复。")
        if ch["status"] == "skipped":
            raise BugkuError(f"题目 #{challenge_id} 已被跳过，请先执行 `bugku reset {challenge_id}`。")

        eff_worker = worker_id or ch.get("worker_id") or "default"
        # Only pause other running challenges owned by the SAME worker_id
        for active in self.db.get_in_progress_challenges(worker_id=eff_worker):
            if active["id"] != challenge_id:
                new_acc = self._close_active_timer(active, now)
                self.db.update_challenge_fields(
                    active["id"],
                    status="paused",
                    accumulated_sec=new_acc,
                    active_session_start=None,
                    updated_at=now,
                )

        self.db.update_challenge_fields(
            challenge_id,
            status="in_progress",
            worker_id=eff_worker,
            active_session_start=ch["active_session_start"] or now,
            last_activity_at=now,
            started_at=ch["started_at"] or now,
            updated_at=now,
        )
        self.db.log_event(
            "resume",
            f"[{eff_worker}] 恢复题目 #{challenge_id} ({ch['title']}) 计时",
            challenge_id=challenge_id,
            now=now,
        )
        fresh = self.db.get_challenge(challenge_id)
        assert fresh is not None
        return {"resumed": True, "worker_id": eff_worker, "challenge": self._serialize_challenge(fresh, now=now)}

    def defer_challenge(self, challenge_id: int, reason: str = "") -> dict[str, Any]:
        """Mark a solvable-but-complex/time-consuming challenge as `deferred` (暂缓攻坚)."""
        self.reconcile_idle()
        now = time.time()
        ch = self.db.get_challenge(challenge_id)
        if not ch:
            raise BugkuError(f"题目 #{challenge_id} 不存在。")
        if ch["status"] == "solved":
            raise BugkuError(f"题目 #{challenge_id} 已解出，无需移入暂缓攻坚分区。")
        new_acc = self._close_active_timer(ch, now)
        eff_reason = reason.strip() or "题目可解但过于繁杂/耗时较长，暂缓攻坚"
        self.db.update_challenge_fields(
            challenge_id,
            status="deferred",
            skip_reason=eff_reason,
            accumulated_sec=new_acc,
            active_session_start=None,
            updated_at=now,
        )
        cur_scene = self.db.get_active_scene()
        stopped_scene = None
        if cur_scene and cur_scene["challenge_id"] == challenge_id:
            stopped_scene = self._stop_scene_for(challenge_id, reason="暂缓攻坚自动清理靶机")
        self.db.log_event(
            "defer",
            f"移入暂缓攻坚 #{challenge_id} ({ch['title']})：{eff_reason}",
            challenge_id=challenge_id,
            details={"reason": eff_reason, "elapsed_sec": round(new_acc, 1)},
            now=now,
        )
        fresh = self.db.get_challenge(challenge_id)
        assert fresh is not None
        return {
            "deferred": True,
            "stopped_scene": stopped_scene,
            "challenge": self._serialize_challenge(fresh, now=now),
        }

    def giveup_challenge(
        self,
        challenge_id: int,
        reason: str = "",
        *,
        complex_defer: bool = False,
    ) -> dict[str, Any]:
        if complex_defer:
            res = self.defer_challenge(challenge_id, reason=reason)
            res["given_up"] = False
            return res
        self.reconcile_idle()
        now = time.time()
        ch = self.db.get_challenge(challenge_id)
        if not ch:
            raise BugkuError(f"题目 #{challenge_id} 不存在。")
        new_acc = self._close_active_timer(ch, now)
        self.db.update_challenge_fields(
            challenge_id,
            status="given_up",
            skip_reason=reason or "AI/用户主动放弃",
            accumulated_sec=new_acc,
            active_session_start=None,
            updated_at=now,
        )
        # Clean up active scene if owned by this challenge
        cur_scene = self.db.get_active_scene()
        stopped_scene = None
        if cur_scene and cur_scene["challenge_id"] == challenge_id:
            stopped_scene = self._stop_scene_for(challenge_id, reason="放弃题目自动清理")
        self.db.log_event(
            "giveup",
            f"放弃题目 #{challenge_id} ({ch['title']})：{reason or '无原因说明'}",
            challenge_id=challenge_id,
            details={"reason": reason, "elapsed_sec": round(new_acc, 1)},
            now=now,
        )
        fresh = self.db.get_challenge(challenge_id)
        assert fresh is not None
        return {
            "given_up": True,
            "stopped_scene": stopped_scene,
            "challenge": self._serialize_challenge(fresh, now=now),
        }

    def reset_challenge(self, challenge_id: int) -> dict[str, Any]:
        self.reconcile_idle()
        now = time.time()
        ch = self.db.get_challenge(challenge_id)
        if not ch:
            raise BugkuError(f"题目 #{challenge_id} 不存在。")
        if ch["status"] == "solved":
            raise BugkuError(f"题目 #{challenge_id} 已解出，不支持重置为待做。")
        self.db.update_challenge_fields(
            challenge_id,
            status="todo",
            worker_id=None,
            wrong_attempts=0,
            skip_reason=None,
            active_session_start=None,
            updated_at=now,
        )
        self.db.log_event(
            "reset",
            f"重置题目 #{challenge_id} ({ch['title']}) 状态为 todo（错误次数清零）",
            challenge_id=challenge_id,
            now=now,
        )
        fresh = self.db.get_challenge(challenge_id)
        assert fresh is not None
        return {"reset": True, "challenge": self._serialize_challenge(fresh, now=now)}

    # ---- Flag Submission + 5-Wrong Auto-Skip Guardrail ----

    def submit_flag(self, challenge_id: int, flag: str) -> dict[str, Any]:
        self.reconcile_idle()
        now = time.time()
        clean_flag = flag.strip()
        if len(clean_flag) >= 2 and clean_flag[0] == clean_flag[-1] and clean_flag[0] in ("`", '"', "'"):
            clean_flag = clean_flag[1:-1].strip()
        if not clean_flag:
            raise BugkuError("Flag 不能为空。")

        ch = self.db.get_challenge(challenge_id)
        if ch is None:
            ch, _ = self.refresh_detail(challenge_id)

        bad_markers = ("Traceback (most recent call last)", "<!DOCTYPE", "<html", "SyntaxError:", "FileNotFoundError:")
        if "\n" in clean_flag or "\r" in clean_flag or len(clean_flag) > 200 or any(m in clean_flag for m in bad_markers):
            return {
                "correct": False,
                "sanity_blocked": True,
                "auto_skipped": False,
                "wrong_attempts": ch["wrong_attempts"],
                "max_wrong_attempts": self.config.max_wrong_attempts,
                "remaining_attempts": max(0, self.config.max_wrong_attempts - ch["wrong_attempts"]),
                "message": "提交内容包含换行、超长字符或疑似程序报错/HTML，已本地拦截，未消耗提交次数！请提取纯净 Flag 后重试。",
                "challenge": self._serialize_challenge(ch, now=now),
            }

        if ch["status"] == "solved":
            return {
                "correct": True,
                "already_solved": True,
                "message": "该题目已标记为已解决。",
                "challenge": self._serialize_challenge(ch, now=now),
            }

        if ch["status"] == "skipped":
            return {
                "correct": False,
                "auto_skipped": True,
                "blocked": True,
                "wrong_attempts": ch["wrong_attempts"],
                "max_wrong_attempts": self.config.max_wrong_attempts,
                "message": f"题目 #{challenge_id} 已达最大错误上限并被跳过，请更换下一题或先 reset。",
                "challenge": self._serialize_challenge(ch, now=now),
            }

        # Guard against accidentally resubmitting an identical wrong flag
        if self.db.has_wrong_attempt(challenge_id, clean_flag):
            self._touch_activity(challenge_id, now)
            return {
                "correct": False,
                "duplicate_flag": True,
                "auto_skipped": False,
                "wrong_attempts": ch["wrong_attempts"],
                "remaining_attempts": max(0, self.config.max_wrong_attempts - ch["wrong_attempts"]),
                "message": "该 Flag 此前已提交且判定错误，本次已本地拦截，未消耗提交次数。",
                "challenge": self._serialize_challenge(ch, now=now),
            }

        res = self.client.submit_flag(challenge_id, clean_flag)
        code = res.get("code")
        msg = str(res.get("msg") or "")
        msg_lower = msg.lower()
        is_correct = code == 1 or ("恭喜" in msg and "错误" not in msg) or ("已解决" in msg)

        # Guard: never count transient platform/CSRF/rate-limit/auth errors as a wrong flag attempt!
        if not is_correct and (
            "token" in msg_lower
            or "csrf" in msg_lower
            or "频繁" in msg
            or "太快" in msg
            or "请先登录" in msg
            or "请登录" in msg
            or "系统繁忙" in msg
        ):
            self._touch_activity(challenge_id, now)
            self.db.log_event(
                "error",
                f"题目 #{challenge_id} ({ch['title']}) 提交遇到平台临时错误（未计入错次）：{msg}",
                challenge_id=challenge_id,
                details={"message": msg, "response": res},
                now=now,
            )
            raise BugkuError(f"Bugku 平台返回临时错误（未计入错误次数，请直接重试）：{msg}")

        self.db.record_attempt(
            challenge_id=challenge_id,
            flag_submitted=clean_flag,
            is_correct=is_correct,
            message=msg,
            now=now,
        )

        if is_correct:
            new_acc = self._close_active_timer(ch, now)
            self.db.update_challenge_fields(
                challenge_id,
                status="solved",
                remote_solved=1,
                solve_source="cli",
                accumulated_sec=new_acc,
                active_session_start=None,
                last_activity_at=now,
                solved_at=now,
                updated_at=now,
            )
            cur_scene = self.db.get_active_scene()
            stopped_scene = None
            if cur_scene and cur_scene["challenge_id"] == challenge_id:
                stopped_scene = self._stop_scene_for(challenge_id, reason="解题成功自动回收靶机")
            self.db.log_event(
                "submit_ok",
                f"题目 #{challenge_id} ({ch['title']}) Flag 正确！耗时 {format_duration(new_acc)}",
                challenge_id=challenge_id,
                details={"message": msg, "elapsed_sec": round(new_acc, 1)},
                now=now,
            )
            fresh = self.db.get_challenge(challenge_id)
            assert fresh is not None
            return {
                "correct": True,
                "auto_skipped": False,
                "message": msg or "Flag 正确！",
                "stopped_scene": stopped_scene,
                "challenge": self._serialize_challenge(fresh, now=now),
            }

        # Wrong submission
        new_wrong = int(ch["wrong_attempts"] or 0) + 1
        auto_skipped = new_wrong > self.config.max_wrong_attempts or new_wrong >= self.config.max_wrong_attempts
        # Wait: let's honor "一道题如果错误超过5次那就跳过" -> max_wrong_attempts defaults to 5:
        # When wrong_attempts reaches 5 (5 failed tries), auto-skip immediately so AI moves on instead of trying a 6th!
        stopped_scene = None
        if auto_skipped:
            new_acc = self._close_active_timer(ch, now)
            reason = f"错误提交达到上限（{new_wrong}/{self.config.max_wrong_attempts}），自动跳过"
            self.db.update_challenge_fields(
                challenge_id,
                status="skipped",
                wrong_attempts=new_wrong,
                skip_reason=reason,
                accumulated_sec=new_acc,
                active_session_start=None,
                last_activity_at=now,
                updated_at=now,
            )
            cur_scene = self.db.get_active_scene()
            if cur_scene and cur_scene["challenge_id"] == challenge_id:
                stopped_scene = self._stop_scene_for(challenge_id, reason="错误超限自动跳过")
            self.db.log_event(
                "auto_skip",
                f"题目 #{challenge_id} ({ch['title']}) {reason}",
                challenge_id=challenge_id,
                details={"wrong_attempts": new_wrong, "last_msg": msg},
                now=now,
            )
        else:
            self.db.update_challenge_fields(
                challenge_id,
                wrong_attempts=new_wrong,
                last_activity_at=now,
                updated_at=now,
            )
            self.db.log_event(
                "submit_wrong",
                f"题目 #{challenge_id} ({ch['title']}) Flag 错误（{new_wrong}/{self.config.max_wrong_attempts}）：{msg}",
                challenge_id=challenge_id,
                details={"wrong_attempts": new_wrong, "message": msg},
                now=now,
            )

        fresh = self.db.get_challenge(challenge_id)
        assert fresh is not None
        return {
            "correct": False,
            "auto_skipped": auto_skipped,
            "wrong_attempts": new_wrong,
            "max_wrong_attempts": self.config.max_wrong_attempts,
            "remaining_attempts": max(0, self.config.max_wrong_attempts - new_wrong),
            "message": msg or "Flag 错误",
            "stopped_scene": stopped_scene,
            "next_action": "已自动跳过该题，请调用 `bugku next --start` 切换下一题。" if auto_skipped else None,
            "challenge": self._serialize_challenge(fresh, now=now),
        }

    # ---- Analytics & Dashboard Data ----

    def get_stats(self) -> dict[str, Any]:
        self.reconcile_idle()
        now = time.time()
        all_rows = self.db.fetch_all_challenges()

        total = len(all_rows)
        counts = {
            "todo": 0,
            "in_progress": 0,
            "paused": 0,
            "solved": 0,
            "deferred": 0,
            "skipped": 0,
            "given_up": 0,
        }
        solved_cli = 0
        solved_history = 0
        total_time_sec = 0.0
        cli_solved_times: list[float] = []
        in_progress_list: list[dict[str, Any]] = []

        by_category: dict[str, dict[str, Any]] = {}
        by_contest: dict[str, dict[str, Any]] = {}

        for ch in all_rows:
            st = ch["status"]
            if st in counts:
                counts[st] += 1
            elapsed = self.compute_elapsed_sec(ch, now=now)
            if elapsed is not None:
                total_time_sec += elapsed

            is_solved = st == "solved"
            is_cli_solved = is_solved and ch["solve_source"] == "cli"
            is_hist_solved = is_solved and ch["solve_source"] != "cli"
            if is_cli_solved:
                solved_cli += 1
                if elapsed is not None:
                    cli_solved_times.append(elapsed)
            elif is_hist_solved:
                solved_history += 1

            if st == "in_progress":
                in_progress_list.append(self._serialize_challenge(ch, now=now))

            # Category bucket
            cat = ch["category"] or "Unknown"
            cb = by_category.setdefault(
                cat,
                {
                    "category": cat,
                    "total": 0,
                    "solved": 0,
                    "solved_cli": 0,
                    "solved_history": 0,
                    "in_progress": 0,
                    "deferred": 0,
                    "skipped": 0,
                    "given_up": 0,
                    "total_time_sec": 0.0,
                    "_cli_times": [],
                },
            )
            cb["total"] += 1
            if is_solved:
                cb["solved"] += 1
            if is_cli_solved:
                cb["solved_cli"] += 1
                if elapsed is not None:
                    cb["_cli_times"].append(elapsed)
            if is_hist_solved:
                cb["solved_history"] += 1
            if st == "in_progress":
                cb["in_progress"] += 1
            if st == "deferred":
                cb["deferred"] += 1
            if st == "skipped":
                cb["skipped"] += 1
            if st == "given_up":
                cb["given_up"] += 1
            if elapsed is not None:
                cb["total_time_sec"] += elapsed

            # Contest bucket
            cname = ch["contest_name"] or "未分组赛事"
            eb = by_contest.setdefault(
                cname,
                {
                    "contest_name": cname,
                    "total": 0,
                    "solved": 0,
                    "solved_cli": 0,
                    "solved_history": 0,
                    "in_progress": 0,
                    "deferred": 0,
                    "skipped": 0,
                    "given_up": 0,
                    "total_time_sec": 0.0,
                    "_cli_times": [],
                },
            )
            eb["total"] += 1
            if is_solved:
                eb["solved"] += 1
            if is_cli_solved:
                eb["solved_cli"] += 1
                if elapsed is not None:
                    eb["_cli_times"].append(elapsed)
            if is_hist_solved:
                eb["solved_history"] += 1
            if st == "in_progress":
                eb["in_progress"] += 1
            if st == "deferred":
                eb["deferred"] += 1
            if st == "skipped":
                eb["skipped"] += 1
            if st == "given_up":
                eb["given_up"] += 1
            if elapsed is not None:
                eb["total_time_sec"] += elapsed

        def finalize_buckets(buckets: dict[str, dict[str, Any]], key: str) -> list[dict[str, Any]]:
            out = []
            for b in buckets.values():
                times = b.pop("_cli_times")
                avg = (sum(times) / len(times)) if times else None
                b["completion_rate"] = round((b["solved"] / b["total"] * 100.0), 1) if b["total"] else 0.0
                b["total_time_sec"] = round(b["total_time_sec"], 1)
                b["total_time_human"] = format_duration(b["total_time_sec"])
                b["avg_cli_solve_sec"] = round(avg, 1) if avg is not None else None
                b["avg_cli_solve_human"] = format_duration(avg)
                out.append(b)
            out.sort(key=lambda x: (-x["total"], x[key].lower()))
            return out

        avg_cli = (sum(cli_solved_times) / len(cli_solved_times)) if cli_solved_times else None
        meta = self.db.get_all_meta()
        scene_state = self.env_status()

        return {
            "generated_at": now,
            "account_username": meta.get("account_username"),
            "last_sync_at": float(meta["last_sync_at"]) if meta.get("last_sync_at") else None,
            "remote_total_pages": int(meta["remote_total_pages"]) if meta.get("remote_total_pages") else None,
            "config": {
                "max_wrong_attempts": self.config.max_wrong_attempts,
                "max_solve_time_sec": self.config.max_solve_time_sec,
                "idle_timeout_sec": self.config.idle_timeout_sec,
                "min_solves_default": self.config.min_solves_default,
            },
            "summary": {
                "total": total,
                "solved": counts["solved"],
                "solved_cli": solved_cli,
                "solved_history": solved_history,
                "in_progress": counts["in_progress"],
                "paused": counts["paused"],
                "todo": counts["todo"],
                "deferred": counts["deferred"],
                "skipped": counts["skipped"],
                "given_up": counts["given_up"],
                "completion_rate": round((counts["solved"] / total * 100.0), 1) if total else 0.0,
                "total_time_sec": round(total_time_sec, 1),
                "total_time_human": format_duration(total_time_sec),
                "avg_cli_solve_sec": round(avg_cli, 1) if avg_cli is not None else None,
                "avg_cli_solve_human": format_duration(avg_cli),
            },
            "current_challenges": in_progress_list,
            "active_scene": scene_state["scene"] if scene_state["active"] else None,
            "by_category": finalize_buckets(by_category, "category"),
            "by_contest": finalize_buckets(by_contest, "contest_name"),
        }

    def export_writeup(self, *, only_cli: bool = True) -> dict[str, Any]:
        """Generate a clean Markdown Write-up draft compiling solved Bugku challenges, flags, and solver scripts."""
        from datetime import datetime

        all_rows = self.db.fetch_all_challenges()
        solved = [
            c for c in all_rows
            if c["status"] == "solved" and (not only_cli or c.get("solve_source") == "cli")
        ]
        solved.sort(key=lambda c: (str(c.get("category") or "").lower(), -(int(c.get("solves_count") or 0)), int(c["id"])))

        attempts = self.db.list_attempts(limit=10000)
        flag_by_cid: dict[int, str] = {}
        for a in attempts:
            if a.get("is_correct") and a.get("challenge_id") is not None:
                flag_by_cid[int(a["challenge_id"])] = str(a.get("flag_submitted") or "")

        exports_dir = self.config.root_dir / "exports"
        exports_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        wu_path = exports_dir / f"bugku_writeup_{stamp}.md"

        script_exts = {".py", ".sh", ".js", ".ts", ".c", ".cpp", ".go", ".rb", ".sage", ".ps1"}
        lang_map = {".py": "python", ".sh": "bash", ".js": "javascript", ".ts": "typescript", ".c": "c", ".cpp": "cpp", ".go": "go", ".rb": "ruby", ".sage": "python", ".ps1": "powershell"}

        lines = [
            "# Bugku 比赛真题 Write-up 汇总",
            "",
            f"- **生成时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"- **收录题目数**: {len(solved)} 题（{'仅 AI/CLI 解出' if only_cli else '全部已解'}）",
            "",
            "| ID | 方向 | 赛事 | 题目 | 耗时 | Flag |",
            "| ---: | --- | --- | --- | ---: | --- |",
        ]
        for c in solved:
            cid = int(c["id"])
            fl = flag_by_cid.get(cid) or "-"
            el = format_duration(self.compute_elapsed_sec(c))
            lines.append(f"| #{cid} | {c.get('category') or '-'} | {c.get('contest_name') or '-'} | {c['title']} | {el} | `{fl}` |")

        lines.extend(["", "---", ""])
        embedded_scripts = 0
        for idx, c in enumerate(solved, start=1):
            cid = int(c["id"])
            fl = flag_by_cid.get(cid) or ""
            lines.append(f"## {idx}. [#{cid}] [{c.get('category')}] {c['title']}")
            lines.append("")
            if fl:
                lines.append(f"- **Flag**: `{fl}`")
            lines.append(f"- **赛事**: {c.get('contest_name') or '-'} | **耗时**: {format_duration(self.compute_elapsed_sec(c))}")
            lines.append("")
            if c.get("description"):
                lines.extend(["### 题目描述", "", str(c["description"]).strip(), ""])
            ws = Path(c["workspace_path"]) if c.get("workspace_path") else None
            if ws and ws.is_dir():
                scripts: list[Path] = []
                for p in sorted(ws.rglob("*")):
                    if not p.is_file() or p.suffix.lower() not in script_exts:
                        continue
                    if str(p.relative_to(ws)).startswith("attachments"):
                        continue
                    try:
                        if 0 < p.stat().st_size <= 16384:
                            scripts.append(p)
                    except OSError:
                        continue
                    if len(scripts) >= 3:
                        break
                if scripts:
                    lines.extend(["### 解题脚本", ""])
                    for sp in scripts:
                        rel = str(sp.relative_to(ws)).replace("\\", "/")
                        lang = lang_map.get(sp.suffix.lower(), "")
                        code = sp.read_text(encoding="utf-8", errors="replace").rstrip()
                        lines.append(f"#### `{rel}`\n\n```{lang}\n{code}\n```\n")
                        embedded_scripts += 1
            lines.extend(["---", ""])

        wu_path.write_text("\n".join(lines), encoding="utf-8")
        self.db.log_event("export", f"已导出 Bugku Write-up（{len(solved)} 题 / {embedded_scripts} 份脚本）：{wu_path.name}")
        return sanitize_text(
            {
                "solved_count": len(solved),
                "embedded_scripts": embedded_scripts,
                "writeup_path": str(wu_path),
            }
        )

    def doctor(self) -> dict[str, Any]:
        """1-second readiness check: Bugku auth, local Python CTF libs, and WSL Linux toolchain."""
        import shutil
        import subprocess

        try:
            auth = self.auth_status()
        except Exception as exc:
            auth = {"authenticated": False, "reason": str(exc)}
        py_exe = shutil.which("python") or shutil.which("python3")
        py_mods_wanted = [
            "Crypto", "gmpy2", "sympy", "z3", "PIL", "scapy", "requests",
            "bs4", "openpyxl", "docx", "capstone", "pwn", "elftools",
            "exifread", "oletools", "numpy", "scipy", "pypdf", "py7zr", "rarfile",
        ]
        py_mods: dict[str, bool] = {}
        py_version = None
        if py_exe:
            probe_code = (
                "import json, sys; mods=" + json.dumps(py_mods_wanted) + "; out={}\n"
                "for m in mods:\n"
                "  try: __import__(m); out[m]=True\n"
                "  except Exception: out[m]=False\n"
                "print(json.dumps({'version': sys.version.split()[0], 'mods': out}))"
            )
            try:
                proc = subprocess.run([py_exe, "-c", probe_code], capture_output=True, text=True, timeout=15)
                if proc.returncode == 0 and proc.stdout.strip():
                    parsed = json.loads(proc.stdout.strip().splitlines()[-1])
                    py_version = parsed.get("version")
                    py_mods = parsed.get("mods") or {}
            except Exception:
                pass

        wsl_info = detect_wsl_tools(force_refresh=True)
        missing_mods = [m for m, ok in py_mods.items() if not ok]
        recs: list[str] = []
        if not auth.get("authenticated"):
            recs.append("当前未登录 Bugku：请在 BugkuPanel.exe 顶部登录栏登录或运行 `bugku auth set-cookie`。")
        if missing_mods:
            recs.append(f"建议补充安装 Python 解题库：{', '.join(missing_mods)}（或运行 `bugku kit setup-env --python`）")
        if not recs:
            recs.append("全部体检项通过，随时可开刷！")

        from bugku_cli import __version__

        return sanitize_text(
            {
                "version": __version__,
                "ready": bool(auth.get("authenticated")),
                "auth": auth,
                "local_python": {
                    "executable": py_exe,
                    "version": py_version,
                    "installed_count": sum(1 for v in py_mods.values() if v),
                    "total_checked": len(py_mods_wanted),
                    "missing": missing_mods,
                    "modules": py_mods,
                },
                "wsl": wsl_info,
                "recommendations": recs,
            }
        )
