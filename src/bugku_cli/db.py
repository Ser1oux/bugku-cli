"""SQLite persistence layer for bugku-cli."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


CATEGORY_ALIASES: dict[str, tuple[str, ...]] = {
    "crypto": ("crypto", "密码"),
    "密码": ("crypto", "密码"),
    "web": ("web",),
    "pwn": ("pwn", "二进制"),
    "二进制": ("pwn", "二进制"),
    "misc": ("misc", "杂项"),
    "杂项": ("misc", "杂项"),
    "reverse": ("reverse", "rev", "逆向"),
    "rev": ("reverse", "rev", "逆向"),
    "逆向": ("reverse", "rev", "逆向"),
    "forensics": ("forensics", "取证", "应急"),
    "取证": ("forensics", "取证", "应急"),
    "iot": ("iot",),
}


def _expand_category_tokens(raw: str | None) -> list[str]:
    if not raw:
        return []
    tokens: list[str] = []
    for part in re.split(r"[,;/，、]+", raw):
        p = part.strip().lower()
        if not p:
            continue
        aliases = CATEGORY_ALIASES.get(p, (p,))
        for a in aliases:
            if a not in tokens:
                tokens.append(a)
    return tokens


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contest_tags (
    tag_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS challenges (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    gid INTEGER NOT NULL DEFAULT 2,
    contest_name TEXT NOT NULL DEFAULT '',
    contest_tag_id INTEGER,
    category TEXT NOT NULL DEFAULT 'Unknown',
    tid INTEGER,
    score INTEGER NOT NULL DEFAULT 0,
    coin INTEGER NOT NULL DEFAULT 0,
    solves_count INTEGER NOT NULL DEFAULT 0,
    url TEXT NOT NULL,
    description TEXT,
    hint TEXT,
    author TEXT,
    has_scene INTEGER NOT NULL DEFAULT 0,
    attachment_url TEXT,
    extra_links_json TEXT,
    detail_fetched_at REAL,
    remote_solved INTEGER NOT NULL DEFAULT 0,
    solve_source TEXT,
    status TEXT NOT NULL DEFAULT 'todo',
    wrong_attempts INTEGER NOT NULL DEFAULT 0,
    skip_reason TEXT,
    worker_id TEXT,
    workspace_path TEXT,
    accumulated_sec REAL NOT NULL DEFAULT 0.0,
    active_session_start REAL,
    last_activity_at REAL,
    started_at REAL,
    solved_at REAL,
    updated_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_challenges_status ON challenges(status);
CREATE INDEX IF NOT EXISTS idx_challenges_category ON challenges(category);
CREATE INDEX IF NOT EXISTS idx_challenges_contest ON challenges(contest_name);
CREATE INDEX IF NOT EXISTS idx_challenges_remote_solved ON challenges(remote_solved);

CREATE TABLE IF NOT EXISTS active_scene (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    challenge_id INTEGER NOT NULL,
    worker_id TEXT,
    target_url TEXT,
    raw_info TEXT,
    started_at REAL,
    expires_at REAL,
    updated_at REAL NOT NULL,
    FOREIGN KEY (challenge_id) REFERENCES challenges(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER NOT NULL,
    flag_submitted TEXT NOT NULL,
    is_correct INTEGER NOT NULL,
    message TEXT,
    created_at REAL NOT NULL,
    FOREIGN KEY (challenge_id) REFERENCES challenges(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_attempts_challenge ON attempts(challenge_id, created_at DESC);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_id INTEGER,
    event_type TEXT NOT NULL,
    message TEXT NOT NULL,
    details_json TEXT,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
"""


class Database:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
            # Backward-compatible migrations for existing databases
            chal_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(challenges)").fetchall()
            }
            if "worker_id" not in chal_cols:
                conn.execute("ALTER TABLE challenges ADD COLUMN worker_id TEXT")
            scene_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(active_scene)").fetchall()
            }
            if "worker_id" not in scene_cols:
                conn.execute("ALTER TABLE active_scene ADD COLUMN worker_id TEXT")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_challenges_worker ON challenges(worker_id)"
            )

    # ---- meta ----

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )

    def get_all_meta(self) -> dict[str, str]:
        with self.connect() as conn:
            rows = conn.execute("SELECT key, value FROM meta").fetchall()
            return {r["key"]: r["value"] for r in rows}

    # ---- multi-account profile isolation ----

    def backup_to(self, dest_path: Path) -> Path:
        """WAL-safe online SQLite backup to `dest_path`."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest_path.with_suffix(f".tmp.{time.time_ns()}")
        with self.connect() as src:
            dst = sqlite3.connect(tmp)
            try:
                src.backup(dst)
            finally:
                dst.close()
        os.replace(tmp, dest_path)
        return dest_path

    def restore_from(self, src_path: Path) -> None:
        """WAL-safe online restore from a saved account profile DB."""
        if not src_path.is_file():
            raise FileNotFoundError(f"Profile DB not found: {src_path}")
        src = sqlite3.connect(src_path)
        try:
            with self.connect() as dst:
                src.backup(dst)
        finally:
            src.close()
        self._init_schema()

    def reset_account_progress(
        self,
        *,
        new_owner: str,
        keep_solved_ids: set[int] | None = None,
        now: float | None = None,
    ) -> dict[str, int]:
        """Reset per-account solve progress while preserving the synced Bugku challenge catalog.

        When `keep_solved_ids` is provided (reconciling an already-logged-in alt account),
        challenges in `keep_solved_ids` keep their local `cli` solve records & timings,
        while all other rows are cleanly reset to `todo`.
        """
        ts = now or time.time()
        keep = {int(x) for x in (keep_solved_ids or set())}
        with self.connect() as conn:
            total_before_solved = conn.execute(
                "SELECT COUNT(*) FROM challenges WHERE status = 'solved' OR remote_solved = 1"
            ).fetchone()[0]
            if keep:
                placeholders = ",".join("?" for _ in keep)
                params = list(keep)
                cur = conn.execute(
                    f"""
                    UPDATE challenges SET
                        status = 'todo',
                        remote_solved = 0,
                        solve_source = NULL,
                        wrong_attempts = 0,
                        skip_reason = NULL,
                        worker_id = NULL,
                        active_session_start = NULL,
                        last_activity_at = NULL,
                        accumulated_sec = 0.0,
                        started_at = NULL,
                        solved_at = NULL,
                        updated_at = ?
                    WHERE id NOT IN ({placeholders})
                    """,
                    [ts, *params],
                )
                reset_count = cur.rowcount
                conn.execute(f"DELETE FROM attempts WHERE challenge_id NOT IN ({placeholders})", params)
                conn.execute(
                    f"DELETE FROM events WHERE challenge_id IS NOT NULL AND challenge_id NOT IN ({placeholders})",
                    params,
                )
            else:
                cur = conn.execute(
                    """
                    UPDATE challenges SET
                        status = 'todo',
                        remote_solved = 0,
                        solve_source = NULL,
                        wrong_attempts = 0,
                        skip_reason = NULL,
                        worker_id = NULL,
                        active_session_start = NULL,
                        last_activity_at = NULL,
                        accumulated_sec = 0.0,
                        started_at = NULL,
                        solved_at = NULL,
                        updated_at = ?
                    """,
                    (ts,),
                )
                reset_count = cur.rowcount
                conn.execute("DELETE FROM attempts")
                conn.execute("DELETE FROM events")
            conn.execute("DELETE FROM active_scene")
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('db_owner_username', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (new_owner,),
            )
            conn.execute(
                "INSERT INTO meta(key, value) VALUES('account_username', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (new_owner,),
            )
        return {"previous_solved": int(total_before_solved), "reset_rows": int(reset_count), "kept_ids": len(keep)}

    # ---- contest tags ----

    def upsert_contest_tags(self, tags: list[tuple[int, str]], now: float | None = None) -> None:
        ts = now or time.time()
        with self.connect() as conn:
            conn.executemany(
                "INSERT INTO contest_tags(tag_id, name, updated_at) VALUES(?, ?, ?) "
                "ON CONFLICT(tag_id) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at",
                [(tid, name, ts) for tid, name in tags],
            )

    def list_contest_tags(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT tag_id, name, updated_at FROM contest_tags ORDER BY name COLLATE NOCASE"
            ).fetchall()
            return [dict(r) for r in rows]

    # ---- challenges ----

    def upsert_challenge_summary(
        self,
        *,
        challenge_id: int,
        title: str,
        gid: int,
        contest_name: str,
        contest_tag_id: int | None,
        category: str,
        tid: int | None,
        score: int,
        coin: int,
        solves_count: int,
        url: str,
        remote_solved: bool | None = None,
        now: float | None = None,
    ) -> None:
        ts = now or time.time()
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT id, status, solve_source, remote_solved FROM challenges WHERE id = ?",
                (challenge_id,),
            ).fetchone()
            if existing is None:
                is_solved = 1 if remote_solved else 0
                status = "solved" if is_solved else "todo"
                solve_source = "history" if is_solved else None
                conn.execute(
                    """
                    INSERT INTO challenges(
                        id, title, gid, contest_name, contest_tag_id, category, tid,
                        score, coin, solves_count, url, remote_solved, solve_source,
                        status, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        challenge_id,
                        title,
                        gid,
                        contest_name,
                        contest_tag_id,
                        category,
                        tid,
                        score,
                        coin,
                        solves_count,
                        url,
                        is_solved,
                        solve_source,
                        status,
                        ts,
                    ),
                )
            else:
                new_remote_solved = (
                    1
                    if remote_solved is True
                    else (0 if remote_solved is False else existing["remote_solved"])
                )
                new_status = existing["status"]
                new_source = existing["solve_source"]
                if new_remote_solved == 1 and new_status != "solved":
                    new_status = "solved"
                    if not new_source:
                        new_source = "history"
                conn.execute(
                    """
                    UPDATE challenges SET
                        title = ?,
                        gid = ?,
                        contest_name = CASE WHEN ? != '' THEN ? ELSE contest_name END,
                        contest_tag_id = COALESCE(?, contest_tag_id),
                        category = CASE WHEN ? != '' AND ? != 'Unknown' THEN ? ELSE category END,
                        tid = COALESCE(?, tid),
                        score = ?,
                        coin = ?,
                        solves_count = ?,
                        url = ?,
                        remote_solved = ?,
                        solve_source = ?,
                        status = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        title,
                        gid,
                        contest_name,
                        contest_name,
                        contest_tag_id,
                        category,
                        category,
                        category,
                        tid,
                        score,
                        coin,
                        solves_count,
                        url,
                        new_remote_solved,
                        new_source,
                        new_status,
                        ts,
                        challenge_id,
                    ),
                )

    def mark_remote_solved_ids(self, solved_ids: set[int], now: float | None = None) -> int:
        if not solved_ids:
            return 0
        ts = now or time.time()
        updated = 0
        with self.connect() as conn:
            for cid in solved_ids:
                row = conn.execute(
                    "SELECT status, solve_source, active_session_start, accumulated_sec, last_activity_at "
                    "FROM challenges WHERE id = ?",
                    (cid,),
                ).fetchone()
                if not row:
                    continue
                new_source = row["solve_source"] or "history"
                if row["status"] != "solved" or row["solve_source"] is None:
                    # Close active session if it was somehow solved externally while running
                    acc = row["accumulated_sec"]
                    if row["active_session_start"] is not None:
                        acc += max(0.0, ts - row["active_session_start"])
                    conn.execute(
                        """
                        UPDATE challenges SET
                            remote_solved = 1,
                            status = 'solved',
                            solve_source = ?,
                            accumulated_sec = ?,
                            active_session_start = NULL,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (new_source, acc, ts, cid),
                    )
                    updated += 1
                else:
                    conn.execute(
                        "UPDATE challenges SET remote_solved = 1, updated_at = ? WHERE id = ?",
                        (ts, cid),
                    )
        return updated

    def update_challenge_detail(
        self,
        *,
        challenge_id: int,
        title: str | None = None,
        contest_name: str | None = None,
        contest_tag_id: int | None = None,
        category: str | None = None,
        description: str | None = None,
        hint: str | None = None,
        author: str | None = None,
        has_scene: bool = False,
        attachment_url: str | None = None,
        extra_links: list[str] | None = None,
        score: int | None = None,
        coin: int | None = None,
        solves_count: int | None = None,
        remote_solved: bool | None = None,
        now: float | None = None,
    ) -> None:
        ts = now or time.time()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM challenges WHERE id = ?", (challenge_id,)).fetchone()
            if row is None:
                # Insert minimal row if user started a challenge ID before full sync
                status = "solved" if remote_solved else "todo"
                solve_source = "history" if remote_solved else None
                conn.execute(
                    """
                    INSERT INTO challenges(
                        id, title, gid, contest_name, contest_tag_id, category,
                        score, coin, solves_count, url, description, hint, author,
                        has_scene, attachment_url, extra_links_json, detail_fetched_at,
                        remote_solved, solve_source, status, updated_at
                    ) VALUES (?, ?, 2, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        challenge_id,
                        title or f"Challenge #{challenge_id}",
                        contest_name or "",
                        contest_tag_id,
                        category or "Unknown",
                        score or 0,
                        coin or 0,
                        solves_count or 0,
                        f"https://ctf.bugku.com/challenges/detail/id/{challenge_id}.html",
                        description or "",
                        hint or "",
                        author or "",
                        1 if has_scene else 0,
                        attachment_url,
                        json.dumps(extra_links or [], ensure_ascii=False),
                        ts,
                        1 if remote_solved else 0,
                        solve_source,
                        status,
                        ts,
                    ),
                )
            else:
                new_remote = 1 if remote_solved else row["remote_solved"]
                new_status = row["status"]
                new_source = row["solve_source"]
                if remote_solved and new_status != "solved":
                    new_status = "solved"
                    new_source = new_source or "history"
                conn.execute(
                    """
                    UPDATE challenges SET
                        title = COALESCE(NULLIF(?, ''), title),
                        contest_name = COALESCE(NULLIF(?, ''), contest_name),
                        contest_tag_id = COALESCE(?, contest_tag_id),
                        category = COALESCE(NULLIF(?, ''), category),
                        description = ?,
                        hint = ?,
                        author = COALESCE(NULLIF(?, ''), author),
                        has_scene = ?,
                        attachment_url = ?,
                        extra_links_json = ?,
                        score = COALESCE(?, score),
                        coin = COALESCE(?, coin),
                        solves_count = COALESCE(?, solves_count),
                        detail_fetched_at = ?,
                        remote_solved = ?,
                        solve_source = ?,
                        status = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        title or "",
                        contest_name or "",
                        contest_tag_id,
                        category or "",
                        description if description is not None else row["description"],
                        hint if hint is not None else row["hint"],
                        author or "",
                        1 if has_scene else 0,
                        attachment_url,
                        json.dumps(extra_links or [], ensure_ascii=False),
                        score,
                        coin,
                        solves_count,
                        ts,
                        new_remote,
                        new_source,
                        new_status,
                        ts,
                        challenge_id,
                    ),
                )

    def get_challenge(self, challenge_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM challenges WHERE id = ?", (challenge_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_challenge_fields(self, challenge_id: int, **fields: Any) -> None:
        if not fields:
            return
        fields.setdefault("updated_at", time.time())
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = list(fields.values()) + [challenge_id]
        with self.connect() as conn:
            conn.execute(f"UPDATE challenges SET {cols} WHERE id = ?", vals)

    def list_challenges(
        self,
        *,
        contest: str | None = None,
        category: str | None = None,
        status: str | None = None,
        search: str | None = None,
        solve_source: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if contest:
            where.append("LOWER(contest_name) LIKE ?")
            params.append(f"%{contest.lower()}%")
        if category:
            where.append("LOWER(category) = ?")
            params.append(category.lower())
        if status:
            where.append("status = ?")
            params.append(status)
        if solve_source:
            where.append("solve_source = ?")
            params.append(solve_source)
        if search:
            where.append(
                "(LOWER(title) LIKE ? OR LOWER(contest_name) LIKE ? OR CAST(id AS TEXT) = ?)"
            )
            like = f"%{search.lower()}%"
            params.extend([like, like, search.strip()])

        where_sql = f"WHERE {' AND '.join(where)}" if where else ""
        with self.connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS c FROM challenges {where_sql}", params
            ).fetchone()["c"]
            rows = conn.execute(
                f"""
                SELECT * FROM challenges
                {where_sql}
                ORDER BY
                    CASE status
                        WHEN 'in_progress' THEN 0
                        WHEN 'paused' THEN 1
                        WHEN 'deferred' THEN 2
                        WHEN 'todo' THEN 3
                        WHEN 'skipped' THEN 4
                        WHEN 'given_up' THEN 5
                        WHEN 'solved' THEN 6
                        ELSE 7
                    END,
                    solves_count DESC,
                    id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [dict(r) for r in rows], int(total)

    def get_in_progress_challenges(self, worker_id: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if worker_id is not None:
                rows = conn.execute(
                    "SELECT * FROM challenges WHERE status = 'in_progress' AND worker_id = ? "
                    "ORDER BY active_session_start DESC",
                    (worker_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM challenges WHERE status = 'in_progress' "
                    "ORDER BY active_session_start ASC"
                ).fetchall()
            return [dict(r) for r in rows]

    def atomic_claim_next(
        self,
        *,
        worker_id: str,
        contest: str | None = None,
        category: str | None = None,
        exclude_category: str | None = None,
        offline_only: bool = False,
        include_paused: bool = False,
        only_deferred: bool = False,
        strategy: str = "solves",
        min_solves: int = 1,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Atomically reserve one available challenge for `worker_id` under BEGIN IMMEDIATE lock.

        Supports comma-separated `--category` / `--exclude-category` with CN/EN aliases and
        `--strategy solves|roi|first-blood`.
        """
        ts = now or time.time()
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            conn.execute("BEGIN IMMEDIATE")
            if only_deferred:
                statuses: tuple[str, ...] = ("deferred",)
            else:
                statuses = ("paused", "todo") if include_paused else ("todo",)
            where: list[str] = [
                f"status IN ({','.join('?' for _ in statuses)})",
                "remote_solved = 0",
            ]
            params: list[Any] = list(statuses)
            eff_strategy = (strategy or "solves").strip().lower().replace("-", "_")
            if min_solves > 0 and eff_strategy == "solves":
                where.append("solves_count >= ?")
                params.append(min_solves)
            if contest:
                where.append("LOWER(contest_name) LIKE ?")
                params.append(f"%{contest.lower()}%")
            inc_tokens = _expand_category_tokens(category)
            if inc_tokens:
                sub = " OR ".join("LOWER(category) LIKE ?" for _ in inc_tokens)
                where.append(f"({sub})")
                params.extend(f"%{t}%" for t in inc_tokens)
            exc_tokens = _expand_category_tokens(exclude_category)
            if exc_tokens:
                for t in exc_tokens:
                    where.append("LOWER(category) NOT LIKE ?")
                    params.append(f"%{t}%")
            if offline_only:
                where.append("has_scene = 0")
                where.append("LOWER(category) NOT IN ('web', 'pwn')")
            where_sql = " AND ".join(where)
            if eff_strategy == "roi":
                order_sql = (
                    "CASE WHEN solves_count IN (1, 2) THEN 0 WHEN solves_count = 0 THEN 1 ELSE 2 END, "
                    "CASE WHEN solves_count IN (1, 2) THEN solves_count ELSE 0 END ASC, "
                    "CASE WHEN solves_count = 0 THEN COALESCE(score, 100) ELSE -(COALESCE(score, 100) * 1.0 / (1.0 + solves_count * 0.08)) END ASC, "
                    "solves_count DESC, id ASC"
                )
            elif eff_strategy == "first_blood":
                order_sql = "CASE WHEN solves_count = 0 THEN 0 ELSE 1 END, solves_count ASC, COALESCE(score, 100) ASC, id ASC"
            else:
                order_sql = "CASE status WHEN 'paused' THEN 0 ELSE 1 END, solves_count DESC, id ASC"
            row = conn.execute(
                f"""
                SELECT * FROM challenges
                WHERE {where_sql}
                ORDER BY {order_sql}
                LIMIT 1
                """,
                params,
            ).fetchone()
            if row is None:
                conn.execute("COMMIT")
                return None

            cid = int(row["id"])
            started_at = row["started_at"] or ts
            conn.execute(
                """
                UPDATE challenges SET
                    status = 'in_progress',
                    worker_id = ?,
                    active_session_start = COALESCE(active_session_start, ?),
                    last_activity_at = ?,
                    started_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (worker_id, ts, ts, started_at, ts, cid),
            )
            claimed = conn.execute("SELECT * FROM challenges WHERE id = ?", (cid,)).fetchone()
            conn.execute("COMMIT")
            return dict(claimed) if claimed else None
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    # ---- active scene (strictly max 1 globally) ----

    def get_active_scene(self) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT s.*, c.title AS challenge_title, c.contest_name, c.category,
                       c.status AS challenge_status, c.worker_id AS challenge_worker_id
                FROM active_scene s
                JOIN challenges c ON c.id = s.challenge_id
                WHERE s.singleton_id = 1
                """
            ).fetchone()
            return dict(row) if row else None

    def set_active_scene(
        self,
        *,
        challenge_id: int,
        target_url: str | None,
        raw_info: str | None,
        started_at: float | None,
        expires_at: float | None,
        worker_id: str | None = None,
        now: float | None = None,
    ) -> None:
        ts = now or time.time()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO active_scene(
                    singleton_id, challenge_id, worker_id, target_url, raw_info, started_at, expires_at, updated_at
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(singleton_id) DO UPDATE SET
                    challenge_id = excluded.challenge_id,
                    worker_id = COALESCE(excluded.worker_id, active_scene.worker_id),
                    target_url = excluded.target_url,
                    raw_info = excluded.raw_info,
                    started_at = excluded.started_at,
                    expires_at = excluded.expires_at,
                    updated_at = excluded.updated_at
                """,
                (challenge_id, worker_id, target_url, raw_info, started_at, expires_at, ts),
            )

    def clear_active_scene(self, challenge_id: int | None = None) -> None:
        with self.connect() as conn:
            if challenge_id is None:
                conn.execute("DELETE FROM active_scene WHERE singleton_id = 1")
            else:
                conn.execute(
                    "DELETE FROM active_scene WHERE singleton_id = 1 AND challenge_id = ?",
                    (challenge_id,),
                )

    # ---- attempts & events ----

    def record_attempt(
        self,
        *,
        challenge_id: int,
        flag_submitted: str,
        is_correct: bool,
        message: str,
        now: float | None = None,
    ) -> int:
        ts = now or time.time()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO attempts(challenge_id, flag_submitted, is_correct, message, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (challenge_id, flag_submitted, 1 if is_correct else 0, message, ts),
            )
            return int(cur.lastrowid)

    def has_wrong_attempt(self, challenge_id: int, flag_submitted: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM attempts
                WHERE challenge_id = ?
                  AND flag_submitted = ?
                  AND is_correct = 0
                  AND LOWER(COALESCE(message, '')) NOT LIKE '%token%'
                  AND LOWER(COALESCE(message, '')) NOT LIKE '%csrf%'
                LIMIT 1
                """,
                (challenge_id, flag_submitted),
            ).fetchone()
            return row is not None

    def list_attempts(self, challenge_id: int | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if challenge_id is not None:
                rows = conn.execute(
                    "SELECT * FROM attempts WHERE challenge_id = ? ORDER BY created_at DESC LIMIT ?",
                    (challenge_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT a.*, c.title AS challenge_title, c.contest_name, c.category
                    FROM attempts a
                    LEFT JOIN challenges c ON c.id = a.challenge_id
                    ORDER BY a.created_at DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def log_event(
        self,
        event_type: str,
        message: str,
        *,
        challenge_id: int | None = None,
        details: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> int:
        ts = now or time.time()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO events(challenge_id, event_type, message, details_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    challenge_id,
                    event_type,
                    message,
                    json.dumps(details, ensure_ascii=False) if details else None,
                    ts,
                ),
            )
            return int(cur.lastrowid)

    def list_events(self, limit: int = 80, challenge_id: int | None = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if challenge_id is not None:
                rows = conn.execute(
                    """
                    SELECT e.*, c.title AS challenge_title
                    FROM events e
                    LEFT JOIN challenges c ON c.id = e.challenge_id
                    WHERE e.challenge_id = ?
                    ORDER BY e.created_at DESC
                    LIMIT ?
                    """,
                    (challenge_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT e.*, c.title AS challenge_title
                    FROM events e
                    LEFT JOIN challenges c ON c.id = e.challenge_id
                    ORDER BY e.created_at DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d.get("details_json"):
                    try:
                        d["details"] = json.loads(d["details_json"])
                    except Exception:
                        d["details"] = None
                else:
                    d["details"] = None
                result.append(d)
            return result

    def fetch_all_challenges(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM challenges").fetchall()
            return [dict(r) for r in rows]

    def find_sibling_challenges(
        self, challenge_id: int, contest_name: str, title: str
    ) -> list[dict[str, Any]]:
        """Find sibling series challenges in the same contest (e.g. IOS.1/IOS.2, SnakeBackdoor-1/2)."""
        import re

        if not contest_name or not title:
            return []
        m = re.match(r"^(.+?)(?:[-_.\s]+)(\d+)$", title.strip())
        if not m:
            return []
        prefix = m.group(1).strip()
        if len(prefix) < 2:
            return []
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, title, status, skip_reason, attachment_url, workspace_path, solves_count
                FROM challenges
                WHERE contest_name = ? AND id != ?
                ORDER BY id ASC
                """,
                (contest_name, challenge_id),
            ).fetchall()
        out: list[dict[str, Any]] = []
        pref_low = prefix.lower()
        for r in rows:
            t = (r["title"] or "").strip()
            m2 = re.match(r"^(.+?)(?:[-_.\s]+)(\d+)$", t)
            if m2 and m2.group(1).strip().lower() == pref_low:
                out.append(dict(r))
            elif t.lower() == pref_low:
                out.append(dict(r))
        return out
