"""AI-friendly Typer CLI for Bugku competition challenges."""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path
from typing import Any, Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .bugku_client import AuthRequiredError, BugkuError
from .config import AppConfig
from .recon import sanitize_text
from .service import BugkuService, SceneBusyError, format_duration


# Ensure UTF-8 output on Windows terminals
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

app = typer.Typer(
    name="bugku",
    help="AI-friendly CLI for Bugku competition challenges (比赛真题) + local progress dashboard.",
    no_args_is_help=True,
)
auth_app = typer.Typer(help="管理 Bugku 登录 Cookie 与登录状态校验")
env_app = typer.Typer(help="管理动态靶机（严格单靶机限制）")
kit_app = typer.Typer(help="内置零依赖 CTF 秒杀工具箱（多层编码剥洋葱 / 10合1 RSA / strings+密码常量+尾藏ZIP提取 / 一键配环境）")
app.add_typer(auth_app, name="auth")
app.add_typer(env_app, name="env")
app.add_typer(kit_app, name="kit")

console = Console()


def _get_service() -> BugkuService:
    return BugkuService(AppConfig.load())


def _resolve_worker(worker: str) -> str:
    w = (worker or "").strip()
    if not w or w.lower() == "auto":
        return f"agent-{uuid.uuid4().hex[:6]}"
    return w


def _emit(
    command: str,
    data: Any = None,
    *,
    ok: bool = True,
    error: str | None = None,
    human: bool = False,
    human_render: Any | None = None,
    exit_code: int = 0,
) -> None:
    clean_data = sanitize_text(data)
    clean_err = sanitize_text(error) if error is not None else None
    if human and human_render is not None and ok:
        human_render(clean_data)
    else:
        payload: dict[str, Any] = {"ok": ok, "command": command}
        if ok:
            payload["data"] = clean_data
        else:
            payload["error"] = clean_err
            if clean_data is not None:
                payload["data"] = clean_data
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


def _handle_error(command: str, exc: Exception, human: bool = False) -> None:
    if human:
        console.print(f"[bold red]错误 ({command}):[/bold red] {exc}")
        raise typer.Exit(code=1)
    _emit(command, ok=False, error=str(exc), exit_code=1)


# ---- auth ----


@auth_app.command("set-cookie")
def auth_set_cookie(
    cookie: Optional[str] = typer.Argument(
        None,
        help="从浏览器复制的 Cookie 字符串（如 'PHPSESSID=...; ...'），也可用 --file 或 --stdin",
    ),
    from_file: Optional[Path] = typer.Option(
        None, "--file", "-f", help="从本地文本文件读取 Cookie 字符串"
    ),
    from_stdin: bool = typer.Option(
        False, "--stdin", help="从标准输入读取 Cookie 字符串（避免命令历史记录泄露）"
    ),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """配置 Bugku Cookie 并立即校验登录状态。"""
    svc = _get_service()
    try:
        raw = cookie
        if from_file is not None:
            raw = from_file.read_text(encoding="utf-8").strip()
        elif from_stdin:
            raw = sys.stdin.read().strip()
        if not raw:
            raise BugkuError("请提供 Cookie 字符串，或使用 --file / --stdin 传入。")
        res = svc.set_cookie(raw)
        _emit(
            "auth set-cookie",
            res,
            ok=bool(res.get("authenticated")),
            error=None if res.get("authenticated") else res.get("message"),
            human=human,
            human_render=lambda d: console.print(
                f"[green]登录有效[/green] 用户: {d.get('username')} ({d.get('message')})"
            ),
            exit_code=0 if res.get("authenticated") else 1,
        )
    except Exception as exc:
        _handle_error("auth set-cookie", exc, human)
    finally:
        svc.close()


@auth_app.command("status")
def auth_status(
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """检查当前保存的 Bugku 登录态是否有效。"""
    svc = _get_service()
    try:
        res = svc.auth_status()
        _emit(
            "auth status",
            res,
            ok=True,
            human=human,
            human_render=lambda d: console.print(
                f"登录状态: {'[green]已登录[/green]' if d['authenticated'] else '[red]未登录[/red]'} "
                f"| 用户: {d.get('username') or '-'} | {d.get('message')}"
            ),
        )
    except Exception as exc:
        _handle_error("auth status", exc, human)
    finally:
        svc.close()


@auth_app.command("reset-progress")
def auth_reset_progress(
    clean_all: bool = typer.Option(False, "--clean-all", help="彻底清空全部本地做题记录后再按官网同步（默认会保留当前账号已解的 CLI 耗时记录）"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """备份当前本地数据库，并按当前登录账号的官网真实已解状态校准/重置做题进度（保留题库目录）。"""
    svc = _get_service()
    try:
        res = svc.reset_account_progress(preserve_current_remote_solved=not clean_all)
        _emit(
            "auth reset-progress",
            res,
            human=human,
            human_render=lambda d: console.print(
                f"[green]已按账号 {d['username']} 校准进度[/green] · 官网真实已解 {d['remote_solved_total']} 题 "
                f"· 重置 {d['reset_rows']} 题\n旧数据已备份至: {d['backup_path']}"
            ),
        )
    except Exception as exc:
        _handle_error("auth reset-progress", exc, human)
    finally:
        svc.close()


# ---- sync ----


@app.command("sync")
def sync_cmd(
    pages: Optional[int] = typer.Option(
        None, "--pages", "-p", help="最多同步的页数（不填默认同步全部比赛真题页）"
    ),
    category: Optional[str] = typer.Option(
        None, "--category", "-c", help="按分类同步（WEB/MISC/Crypto/Reverse/PWN/IOT/Forensics）"
    ),
    tag_id: Optional[int] = typer.Option(
        None, "--tag", "-t", help="按赛事 tag_id 同步单个赛事"
    ),
    no_solved: bool = typer.Option(
        False, "--no-solved", help="跳过同步账号历史已解决列表"
    ),
    solved_only: bool = typer.Option(
        False, "--solved-only", help="仅快速同步账号在官网已解决的题目状态（约1-2秒，不重拉全部130页）"
    ),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """从 ctf.bugku.com 同步比赛真题题库及账号已解决状态到本地 SQLite。"""
    svc = _get_service()
    try:
        if solved_only:
            res = svc.sync_solved_only(force=True)
            _emit(
                "sync",
                res,
                human=human,
                human_render=lambda d: console.print(
                    f"[green]已解状态同步完成[/green] 官网已解 {d.get('remote_solved_total', 0)} 题 | "
                    f"新标记 {d.get('remote_solved_marked', 0)} 题"
                ),
            )
            return

        def _progress(page: int, total: int, count: int) -> None:
            if human:
                console.print(f"[dim]同步中: 第 {page}/{total} 页，已处理 {count} 题...[/dim]")

        res = svc.sync_challenges(
            max_pages=pages,
            category=category,
            tag_id=tag_id,
            sync_solved=not no_solved,
            progress_cb=_progress if human else None,
        )
        _emit(
            "sync",
            res,
            human=human,
            human_render=lambda d: console.print(
                f"[green]同步完成[/green] 页数 {d['pages_synced']}/{d['remote_total_pages']} | "
                f"题目 {d['challenges_synced']} | 赛事标签 {d['contest_tags_found']} | "
                f"同步已解 {d['remote_solved_marked']}"
            ),
        )
    except Exception as exc:
        _handle_error("sync", exc, human)
    finally:
        svc.close()


# ---- contests & list & next ----


@app.command("contests")
def contests_cmd(
    search: Optional[str] = typer.Option(None, "--search", "-s", help="按赛事名称关键字过滤"),
    limit: int = typer.Option(50, "--limit", "-n", help="最多返回条数"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """查看已同步的赛事列表与完成进度。"""
    svc = _get_service()
    try:
        stats = svc.get_stats()
        items = stats["by_contest"]
        if search:
            q = search.lower()
            items = [x for x in items if q in x["contest_name"].lower()]
        items = items[:limit]
        tags = svc.db.list_contest_tags()

        def _render(d: dict[str, Any]) -> None:
            tbl = Table(title="Bugku 比赛真题赛事统计")
            tbl.add_column("赛事")
            tbl.add_column("总数", justify="right")
            tbl.add_column("已解(总)", justify="right")
            tbl.add_column("CLI解出", justify="right")
            tbl.add_column("完成率", justify="right")
            tbl.add_column("耗时", justify="right")
            for row in d["contests"]:
                tbl.add_row(
                    row["contest_name"],
                    str(row["total"]),
                    str(row["solved"]),
                    str(row["solved_cli"]),
                    f"{row['completion_rate']}%",
                    row["total_time_human"],
                )
            console.print(tbl)

        _emit(
            "contests",
            {"contests": items, "remote_tags_count": len(tags)},
            human=human,
            human_render=_render,
        )
    except Exception as exc:
        _handle_error("contests", exc, human)
    finally:
        svc.close()


@app.command("list")
def list_cmd(
    contest: Optional[str] = typer.Option(None, "--contest", help="按赛事名模糊过滤"),
    category: Optional[str] = typer.Option(None, "--category", "-c", help="按分类过滤"),
    status: Optional[str] = typer.Option(
        None,
        "--status",
        "-s",
        help="按状态过滤: todo / in_progress / paused / solved / skipped / given_up",
    ),
    search: Optional[str] = typer.Option(None, "--search", "-q", help="按题名或 ID 搜索"),
    limit: int = typer.Option(30, "--limit", "-n", help="返回条数"),
    offset: int = typer.Option(0, "--offset", help="分页偏移"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """列出本地已同步的比赛真题。"""
    svc = _get_service()
    try:
        res = svc.list_challenges(
            contest=contest,
            category=category,
            status=status,
            search=search,
            limit=limit,
            offset=offset,
        )

        def _render(d: dict[str, Any]) -> None:
            tbl = Table(title=f"题目列表（共 {d['total']} 题，当前显示 {len(d['items'])} 题）")
            tbl.add_column("ID", justify="right")
            tbl.add_column("状态")
            tbl.add_column("分类")
            tbl.add_column("赛事")
            tbl.add_column("题名")
            tbl.add_column("错次", justify="right")
            tbl.add_column("耗时", justify="right")
            tbl.add_column("解出数", justify="right")
            for it in d["items"]:
                tbl.add_row(
                    str(it["id"]),
                    it["status"] + (f"({it['solve_source']})" if it["solve_source"] else ""),
                    it["category"],
                    it["contest_name"] or "-",
                    it["title"],
                    f"{it['wrong_attempts']}/{it['max_wrong_attempts']}",
                    it["elapsed_human"],
                    str(it["solves_count"]),
                )
            console.print(tbl)

        _emit("list", res, human=human, human_render=_render)
    except Exception as exc:
        _handle_error("list", exc, human)
    finally:
        svc.close()


@app.command("next")
def next_cmd(
    contest: Optional[str] = typer.Option(None, "--contest", help="限定赛事"),
    category: Optional[str] = typer.Option(None, "--category", "-c", help="限定分类，支持逗号多选与中英别名（如 Web,Crypto,Reverse）"),
    exclude_category: Optional[str] = typer.Option(None, "--exclude-category", "-x", help="排除分类，支持逗号多选与中英别名（如 Crypto,WEB,PWN）"),
    worker: str = typer.Option(
        "auto", "--worker", "-w", help="子代理标识（传 auto 或省略时自动生成唯一 ID 防撞）"
    ),
    offline_only: bool = typer.Option(
        False, "--offline-only", help="仅挑选无动态靶机的离线题（跳过 WEB/PWN，适合多线程无冲突并行）"
    ),
    include_paused: bool = typer.Option(
        False, "--include-paused", help="允许重新认领 paused 状态的题目"
    ),
    deferred: bool = typer.Option(
        False, "--deferred", help="仅从「暂缓攻坚」(deferred) 分区认领题目进行复仇/攻坚"
    ),
    strategy: str = typer.Option(
        "solves", "--strategy", help="选题策略：solves（默认高解出优先）/ roi（1-2解优先）/ first-blood（0解优先）"
    ),
    min_solves: int = typer.Option(
        1, "--min-solves", min=0, help="最低平台解出人数（默认 1，优先做有人解过的题；传 0 允许 0 解题）"
    ),
    start: bool = typer.Option(
        False, "--start", help="原子认领并立即开始（建目录/下附件/2秒自动预侦察/开靶机/开始计时）"
    ),
    no_download: bool = typer.Option(False, "--no-download", help="配合 --start 使用：不下载附件"),
    no_env: bool = typer.Option(False, "--no-env", help="配合 --start 使用：不自动启动靶机"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """挑选/原子认领下一道待做比赛真题（按解出人数从高到低优先，并发安全，自动跳过网盘与不可用靶机）。"""
    svc = _get_service()
    eff_worker = _resolve_worker(worker)
    try:
        if start:
            started = svc.claim_next_and_start(
                worker_id=eff_worker,
                contest=contest,
                category=category,
                exclude_category=exclude_category,
                offline_only=offline_only,
                include_paused=include_paused,
                only_deferred=deferred,
                strategy=strategy,
                min_solves=min_solves,
                download=not no_download,
                start_env=not no_env,
            )
            if started.get("picked") is None and "challenge" not in started:
                _emit(
                    "next",
                    started,
                    human=human,
                    human_render=lambda d: console.print(f"[yellow]{d['message']}[/yellow]"),
                )
                return
            _emit(
                "next",
                started,
                human=human,
                human_render=lambda d: console.print(
                    f"[green][{d.get('worker_id')}] 已认领并开始题目 #{d['challenge']['id']}[/green] {d['challenge']['title']}\n"
                    f"工作目录: {d.get('workspace_path')}\n"
                    f"靶机: {d.get('scene', {}).get('target_url') if d.get('scene') else (d.get('scene_warning') or '无')}"
                ),
            )
        else:
            picked = svc.pick_next(
                contest=contest,
                category=category,
                include_paused=include_paused,
                only_deferred=deferred,
                offline_only=offline_only,
                min_solves=min_solves,
                worker_id=worker if worker != "default" else None,
            )
            if not picked:
                _emit(
                    "next",
                    {"picked": None, "message": "当前筛选条件下没有可做的题目（请先执行 bugku sync 或放宽筛选）。"},
                    human=human,
                    human_render=lambda d: console.print(f"[yellow]{d['message']}[/yellow]"),
                )
                return
            _emit(
                "next",
                {"picked": picked, "hint": f"执行 `bugku start {picked['id']} --worker {worker}` 开始做题"},
                human=human,
                human_render=lambda d: console.print(
                    f"推荐下一题: [bold]#{d['picked']['id']}[/bold] {d['picked']['title']} "
                    f"[{d['picked']['contest_name']} / {d['picked']['category']}] "
                    f"(平台已解 {d['picked']['solves_count']})"
                ),
            )
    except Exception as exc:
        _handle_error("next", exc, human)
    finally:
        svc.close()


@app.command("claim")
def claim_cmd(
    count: int = typer.Option(3, "--count", "-n", min=1, max=20, help="一次原子认领的题目数量（供主代理分发给子代理）"),
    prefix: str = typer.Option("sub", "--prefix", help="自动分配的 worker 名称前缀（如 sub-1, sub-2）"),
    contest: Optional[str] = typer.Option(None, "--contest", help="限定赛事"),
    category: Optional[str] = typer.Option(None, "--category", "-c", help="限定分类（支持逗号多选）"),
    exclude_category: Optional[str] = typer.Option(None, "--exclude-category", "-x", help="排除分类（支持逗号多选）"),
    offline_only: bool = typer.Option(
        False, "--offline-only", help="仅认领无靶机离线题（Crypto/MISC/Reverse/Forensics）"
    ),
    include_paused: bool = typer.Option(False, "--include-paused", help="允许包含 paused 题目"),
    deferred: bool = typer.Option(False, "--deferred", help="仅从「暂缓攻坚」(deferred) 分区批量认领题目"),
    strategy: str = typer.Option("solves", "--strategy", help="选题策略（solves / roi / first-blood）"),
    min_solves: int = typer.Option(
        1, "--min-solves", min=0, help="最低平台解出人数（默认 1，优先有人解过的题）"
    ),
    no_download: bool = typer.Option(False, "--no-download", help="不自动下载附件"),
    start_env: bool = typer.Option(False, "--start-env", help="为第 1 个任务自动启动靶机"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """主代理批量原子认领多道不重复题目，用于一键分发给多个并行子代理。"""
    svc = _get_service()
    try:
        res = svc.claim_batch(
            count=count,
            prefix=prefix,
            contest=contest,
            category=category,
            exclude_category=exclude_category,
            offline_only=offline_only,
            include_paused=include_paused,
            only_deferred=deferred,
            strategy=strategy,
            min_solves=min_solves,
            download=not no_download,
            start_env=start_env,
        )

        def _render(d: dict[str, Any]) -> None:
            tbl = Table(title=f"已批量认领 {d['claimed_count']}/{d['requested']} 题")
            tbl.add_column("Worker")
            tbl.add_column("ID", justify="right")
            tbl.add_column("分类")
            tbl.add_column("题名")
            tbl.add_column("工作目录")
            for a in d["assignments"]:
                ch = a["challenge"]
                tbl.add_row(a["worker_id"], str(ch["id"]), ch["category"], ch["title"], a.get("workspace_path") or "-")
            console.print(tbl)

        _emit("claim", res, human=human, human_render=_render)
    except Exception as exc:
        _handle_error("claim", exc, human)
    finally:
        svc.close()


@app.command("workers")
def workers_cmd(
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """查看当前所有正在并行做题的子代理及其负责的题目和靶机占用情况。"""
    svc = _get_service()
    try:
        res = svc.list_workers()

        def _render(d: dict[str, Any]) -> None:
            if not d["workers"]:
                console.print("当前没有运行中的子代理任务。")
                return
            tbl = Table(title=f"并行运行中的子代理（共 {d['active_workers_count']} 个）")
            tbl.add_column("Worker")
            tbl.add_column("题目 ID", justify="right")
            tbl.add_column("分类")
            tbl.add_column("题名")
            tbl.add_column("耗时", justify="right")
            tbl.add_column("错次", justify="right")
            tbl.add_column("占用靶机")
            for w in d["workers"]:
                tbl.add_row(
                    w["worker_id"],
                    str(w["challenge_id"]),
                    w["category"],
                    w["title"],
                    w["elapsed_human"],
                    str(w["wrong_attempts"]),
                    "是" if w["holds_scene"] else "-",
                )
            console.print(tbl)

        _emit("workers", res, human=human, human_render=_render)
    except Exception as exc:
        _handle_error("workers", exc, human)
    finally:
        svc.close()


# ---- show / start / download / pause / resume / giveup / reset / submit ----


@app.command("show")
def show_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    refresh: bool = typer.Option(False, "--refresh", "-r", help="强制从 Bugku 重新拉取题面"),
    local: bool = typer.Option(False, "--local", "-l", help="仅读取本地数据库，不发网络请求（极速查看）"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """查看题目详情、描述、附件、关联兄弟题、靶机状态和历史提交。"""
    svc = _get_service()
    try:
        data = svc.show_challenge(challenge_id, refresh=refresh, local_only=local)
        _emit(
            "show",
            data,
            human=human,
            human_render=lambda d: console.print(
                f"[bold]#{d['id']} {d['title']}[/bold] [{d['contest_name']} / {d['category']}]\n"
                f"状态: {d['status']} | 耗时: {d['elapsed_human']} | 错误: {d['wrong_attempts']}/{d['max_wrong_attempts']}\n"
                f"动态靶机: {'有' if d['has_scene'] else '无'} | 附件: {d['attachment_url'] or '无'}\n"
                f"提示: {d['hint'] or '无'}\n"
                f"描述:\n{d['description'] or '(无)'}"
            ),
        )
    except Exception as exc:
        _handle_error("show", exc, human)
    finally:
        svc.close()


@app.command("start")
def start_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    worker: str = typer.Option("default", "--worker", "-w", help="子代理标识（如 sub-1）"),
    no_download: bool = typer.Option(False, "--no-download", help="不自动下载附件"),
    no_env: bool = typer.Option(False, "--no-env", help="不自动启动靶机"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """认领题目：拉取题面、建独立解题目录、下载附件、启动靶机（若有）并开始计时。"""
    svc = _get_service()
    try:
        data = svc.start_challenge(
            challenge_id, worker_id=worker, download=not no_download, start_env=not no_env
        )
        _emit(
            "start",
            data,
            human=human,
            human_render=lambda d: console.print(
                f"[green][{d.get('worker_id')}] 开始做题 #{d['challenge']['id']}[/green] {d['challenge']['title']}\n"
                f"工作目录: {d.get('workspace_path')}\n"
                f"已下载附件: {', '.join(d.get('downloaded_files') or []) or '无'}\n"
                f"靶机地址: {(d.get('scene') or {}).get('target_url') or (d.get('scene_warning') or '无')}"
            ),
        )
    except Exception as exc:
        _handle_error("start", exc, human)
    finally:
        svc.close()


@app.command("download")
def download_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """下载题目附件到本地工作区。"""
    svc = _get_service()
    try:
        files = svc.download_attachments(challenge_id)
        _emit(
            "download",
            {"challenge_id": challenge_id, "downloaded_files": files},
            human=human,
            human_render=lambda d: console.print(
                f"下载完成: {', '.join(d['downloaded_files']) or '该题无附件'}"
            ),
        )
    except Exception as exc:
        _handle_error("download", exc, human)
    finally:
        svc.close()


@app.command("submit")
def submit_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    flag: str = typer.Argument(..., help="待提交的 Flag"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """提交 Flag（正确时自动停止计时并回收靶机；错误达到 5 次自动跳过并回收靶机）。"""
    svc = _get_service()
    try:
        data = svc.submit_flag(challenge_id, flag)
        _emit(
            "submit",
            data,
            ok=True,
            human=human,
            human_render=lambda d: console.print(
                f"[bold green]CORRECT![/bold green] {d['message']} (耗时 {d['challenge']['elapsed_human']})"
                if d.get("correct")
                else f"[bold yellow]WRONG[/bold yellow] {d['message']} "
                f"({d.get('wrong_attempts')}/{d.get('max_wrong_attempts')})"
                + (" -> [red]已自动跳过该题[/red]" if d.get("auto_skipped") else "")
            ),
        )
    except Exception as exc:
        _handle_error("submit", exc, human)
    finally:
        svc.close()


@app.command("pause")
def pause_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """暂停某道题的计时。"""
    svc = _get_service()
    try:
        data = svc.pause_challenge(challenge_id)
        _emit(
            "pause",
            data,
            human=human,
            human_render=lambda d: console.print(
                f"题目 #{challenge_id} 已暂停，累计耗时 {d['challenge']['elapsed_human']}"
            ),
        )
    except Exception as exc:
        _handle_error("pause", exc, human)
    finally:
        svc.close()


@app.command("resume")
def resume_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    worker: Optional[str] = typer.Option(None, "--worker", "-w", help="子代理标识"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """恢复某道题的计时。"""
    svc = _get_service()
    try:
        data = svc.resume_challenge(challenge_id, worker_id=worker)
        _emit(
            "resume",
            data,
            human=human,
            human_render=lambda d: console.print(f"[{d.get('worker_id')}] 题目 #{challenge_id} 已恢复计时。"),
        )
    except Exception as exc:
        _handle_error("resume", exc, human)
    finally:
        svc.close()


@app.command("defer")
def defer_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    reason: str = typer.Option("", "--reason", "-r", help="暂缓原因说明（如：题目繁杂/耗时较长/需专用工具）"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """暂缓攻坚：题目本身可解但过于繁杂/耗时，归入「暂缓攻坚」(deferred) 分区待后续复仇，停止计时并清理靶机。"""
    svc = _get_service()
    try:
        data = svc.defer_challenge(challenge_id, reason=reason)
        _emit(
            "defer",
            data,
            human=human,
            human_render=lambda d: console.print(
                f"题目 #{challenge_id} 已归入「暂缓攻坚」分区，累计耗时 {d['challenge']['elapsed_human']}"
            ),
        )
    except Exception as exc:
        _handle_error("defer", exc, human)
    finally:
        svc.close()


@app.command("giveup")
def giveup_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    reason: str = typer.Option("", "--reason", "-r", help="放弃原因说明"),
    complex_defer: bool = typer.Option(
        False,
        "--complex",
        "-c",
        help="若题目本身能做但因过于繁杂/耗时暂缓，传此项归入「暂缓攻坚」(deferred) 分区（等价于 defer）",
    ),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """主动放弃某道题，停止计时并自动清理靶机（客观不可解用 giveup；能做但繁杂建议用 defer 或 --complex）。"""
    svc = _get_service()
    try:
        data = svc.giveup_challenge(challenge_id, reason=reason, complex_defer=complex_defer)
        _emit(
            "giveup",
            data,
            human=human,
            human_render=lambda d: console.print(
                f"题目 #{challenge_id} 已归入「暂缓攻坚」分区，耗时 {d['challenge']['elapsed_human']}"
                if d.get("deferred")
                else f"题目 #{challenge_id} 已标记为放弃，耗时 {d['challenge']['elapsed_human']}"
            ),
        )
    except Exception as exc:
        _handle_error("giveup", exc, human)
    finally:
        svc.close()


@app.command("reset")
def reset_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """重置被跳过、已放弃或暂缓攻坚的题目为 todo（清零错误次数）。"""
    svc = _get_service()
    try:
        data = svc.reset_challenge(challenge_id)
        _emit(
            "reset",
            data,
            human=human,
            human_render=lambda d: console.print(f"题目 #{challenge_id} 已重置为 todo。"),
        )
    except Exception as exc:
        _handle_error("reset", exc, human)
    finally:
        svc.close()


# ---- env ----


@env_app.command("status")
def env_status_cmd(
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """查看当前唯一活跃靶机的状态。"""
    svc = _get_service()
    try:
        data = svc.env_status()
        _emit(
            "env status",
            data,
            human=human,
            human_render=lambda d: console.print(
                f"活跃靶机: #{d['scene']['challenge_id']} {d['scene']['challenge_title']} | "
                f"目标: {d['scene'].get('target_url') or d['scene'].get('raw_info') or '未知'} | "
                f"剩余: {d['scene'].get('remaining_human')}"
                if d["active"]
                else "当前无活跃靶机。"
            ),
        )
    except Exception as exc:
        _handle_error("env status", exc, human)
    finally:
        svc.close()


@env_app.command("start")
def env_start_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    worker: Optional[str] = typer.Option(None, "--worker", "-w", help="子代理标识"),
    recreate: bool = typer.Option(False, "--recreate", help="即使已有靶机也强制重建"),
    force: bool = typer.Option(False, "--force", help="强行抢占其他并行子代理正在使用的靶机"),
    wait: int = typer.Option(0, "--wait", help="若靶机被其他子代理占用，最多等待多少秒后重试"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """启动题目靶机（并发安全：默认保护其他正在运行子代理的靶机，可用 --wait 等待或 --force 抢占）。"""
    svc = _get_service()
    try:
        data = svc.env_start(
            challenge_id,
            worker_id=worker,
            recreate=recreate,
            force=force,
            wait_sec=wait,
        )
        _emit(
            "env start",
            data,
            human=human,
            human_render=lambda d: console.print(
                f"[green]靶机就绪[/green] #{challenge_id} -> "
                f"{(d.get('scene') or {}).get('target_url') or (d.get('scene') or {}).get('raw_info') or d.get('message')}"
            ),
        )
    except SceneBusyError as exc:
        _emit(
            "env start",
            data={
                "scene_busy": True,
                "held_by_challenge_id": exc.held_by_challenge_id,
                "held_by_worker": exc.held_by_worker,
            },
            ok=False,
            error=str(exc),
            human=human,
            exit_code=2,
        )
    except Exception as exc:
        _handle_error("env start", exc, human)
    finally:
        svc.close()


@env_app.command("stop")
def env_stop_cmd(
    challenge_id: Optional[int] = typer.Argument(
        None, help="题目 ID（省略时自动关闭当前唯一活跃靶机）"
    ),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """关闭动态靶机。"""
    svc = _get_service()
    try:
        data = svc.env_stop(challenge_id)
        _emit(
            "env stop",
            data,
            human=human,
            human_render=lambda d: console.print(f"靶机关闭结果: {d.get('message')}"),
        )
    except Exception as exc:
        _handle_error("env stop", exc, human)
    finally:
        svc.close()


@env_app.command("extend")
def env_extend_cmd(
    challenge_id: int = typer.Argument(..., help="Bugku 题目 ID"),
    seconds: int = typer.Option(3600, "--time", "-t", help="续时时长（秒）"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """延长题目靶机到期时间。"""
    svc = _get_service()
    try:
        data = svc.env_extend(challenge_id, seconds=seconds)
        _emit(
            "env extend",
            data,
            human=human,
            human_render=lambda d: console.print(f"续时结果: {d.get('message')}"),
        )
    except Exception as exc:
        _handle_error("env extend", exc, human)
    finally:
        svc.close()


@app.command("race-solve")
def race_solve_cmd(
    challenge_id: int = typer.Argument(..., help="高难 Bugku 题目 ID"),
    worker: str = typer.Option("auto", "--worker", "-w", help="赛马模型标识（如 codex-race / zcode-race）"),
    no_download: bool = typer.Option(False, "--no-download", help="不自动下载附件"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """多模型赛马攻坚模式：允许多个不同模型在独立子目录 race_<worker>/ 并发攻克同一道难题，谁先出 Flag 谁赢。"""
    svc = _get_service()
    try:
        res = svc.race_solve(challenge_id, worker_id=_resolve_worker(worker), download=not no_download)
        _emit("race-solve", res, human=human)
    except Exception as exc:
        _handle_error("race-solve", exc, human)
    finally:
        svc.close()


@app.command("doctor")
def doctor_cmd(human: bool = typer.Option(False, "--human", "-H", help="人类可读输出")) -> None:
    """1 秒一键体检：检验 Bugku 登录态、本机常用 CTF Python 库与 WSL Linux 工具链。"""
    svc = _get_service()
    try:
        res = svc.doctor()

        def _render(d: dict[str, Any]) -> None:
            auth = d["auth"]
            py = d["local_python"]
            wsl = d.get("wsl") or {}
            console.print(f"[bold]Bugku 登录:[/bold] {'[green]有效[/green]' if auth.get('authenticated') else '[red]未登录[/red]'} ({auth.get('username') or '-'})")
            console.print(f"[bold]本机 Python:[/bold] {py.get('version') or '未检测到'} ({py.get('installed_count')}/{py.get('total_checked')} 常用 CTF 库已就绪)" + (f" · 缺失: {', '.join(py.get('missing') or [])}" if py.get('missing') else ""))
            if wsl.get("available"):
                console.print(f"[bold]WSL Linux:[/bold] [green]已就绪[/green] ({', '.join(wsl.get('distros') or [])}) · 可用工具: {', '.join(wsl.get('tools') or []) or '待安装'}")
            else:
                console.print("[bold]WSL Linux:[/bold] [dim]未安装发行版（可选；装有 WSL/Kali 的机器会自动启用 Linux 工具）[/dim]")
            for r in d.get("recommendations") or []:
                console.print(f"  -> {r}")

        _emit("doctor", res, human=human, human_render=_render)
    except Exception as exc:
        _handle_error("doctor", exc, human)
    finally:
        svc.close()


@app.command("export-writeup")
def export_writeup_cmd(
    all_solved: bool = typer.Option(False, "--all", help="包含账号历史已解题目（默认仅导出 AI/CLI 解出）"),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """一键汇总已解题目的题干、Flag 与解题脚本，生成 Markdown Write-up 初稿。"""
    svc = _get_service()
    try:
        res = svc.export_writeup(only_cli=not all_solved)
        _emit(
            "export-writeup",
            res,
            human=human,
            human_render=lambda d: console.print(
                f"[green]Write-up 已生成[/green]（{d['solved_count']} 题 · 内嵌 {d['embedded_scripts']} 份脚本）:\n  {d['writeup_path']}"
            ),
        )
    except Exception as exc:
        _handle_error("export-writeup", exc, human)
    finally:
        svc.close()


@app.command("version")
def version_cmd(human: bool = typer.Option(False, "--human", "-H", help="人类可读输出")) -> None:
    """显示当前 bugku-cli 版本号。"""
    _emit("version", {"version": __version__}, human=human, human_render=lambda d: console.print(f"bugku-cli v{d['version']}"))


# ---- kit (Built-in Zero-Dependency CTF Solver Toolkit) ----


@kit_app.command("decode")
def kit_decode_cmd(
    target: str = typer.Argument(..., help="待解码文本或文件路径（自动多层剥洋葱）"),
    max_depth: int = typer.Option(12, "--max-depth", min=1, max=20),
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """内置零依赖多层编码自动剥洋葱（无需安装 Ciphey / Ares）。"""
    from .toolkit import decode_onion

    try:
        p = Path(target)
        raw = p.read_text(encoding="utf-8", errors="ignore") if (len(target) < 260 and p.is_file()) else target
        res = decode_onion(raw, max_depth=max_depth)

        def _render(d: dict[str, Any]) -> None:
            if d["found_flag"]:
                for h in d["flag_hits"]:
                    console.print(f"[bold green]HIT ({' -> '.join(h['steps']) or 'direct'})[/bold green]: {h['value']}")
            else:
                for it in d["deepest_decodings"][:5]:
                    console.print(f"[cyan]{' -> '.join(it['steps'])}[/cyan]: {it['preview']}")

        _emit("kit decode", res, human=human, human_render=_render)
    except Exception as exc:
        _handle_error("kit decode", exc, human)


@kit_app.command("rsa")
def kit_rsa_cmd(
    n: Optional[str] = typer.Option(None, "-n"),
    e: Optional[str] = typer.Option(None, "-e"),
    c: Optional[str] = typer.Option(None, "-c"),
    p: Optional[str] = typer.Option(None, "-p"),
    q: Optional[str] = typer.Option(None, "-q"),
    n2: Optional[str] = typer.Option(None, "--n2"),
    e2: Optional[str] = typer.Option(None, "--e2"),
    c2: Optional[str] = typer.Option(None, "--c2"),
    pem: Optional[Path] = typer.Option(None, "--pem", help="从 RSA PEM 公钥/私钥文件自动读取 n 和 e"),
    factordb: bool = typer.Option(False, "--factordb"),
    human: bool = typer.Option(False, "--human", "-H"),
) -> None:
    """内置零依赖 10 合 1 RSA 自动攻击器（支持 --pem 与自动剥离 PKCS#1 v1.5 填充）。"""
    from .toolkit import _parse_int, attack_rsa

    try:
        res = attack_rsa(
            n=_parse_int(n), e=_parse_int(e), c=_parse_int(c),
            p=_parse_int(p), q=_parse_int(q), n2=_parse_int(n2),
            e2=_parse_int(e2), c2=_parse_int(c2), pem_path=pem, use_factordb=factordb,
        )
        _emit("kit rsa", res, human=human)
    except Exception as exc:
        _handle_error("kit rsa", exc, human)


@kit_app.command("strings")
def kit_strings_cmd(
    file_path: str = typer.Argument(..., help="目标文件路径"),
    min_len: int = typer.Option(5, "--min-len", min=4, max=64),
    carve: bool = typer.Option(False, "--carve", help="自动提取并解压尾藏 ZIP"),
    human: bool = typer.Option(False, "--human", "-H"),
) -> None:
    """跨平台零依赖 strings + 密码学常量识别 + 尾藏 ZIP 自动提取。"""
    from .toolkit import inspect_binary_strings

    try:
        _emit("kit strings", inspect_binary_strings(Path(file_path), min_len=min_len, carve=carve), human=human)
    except Exception as exc:
        _handle_error("kit strings", exc, human)


@kit_app.command("setup-env")
def kit_setup_env_cmd(
    python_libs: bool = typer.Option(False, "--python", help="一键安装 20 个常用 CTF Python 库"),
    crypto_attacks: bool = typer.Option(False, "--crypto-attacks", help="一键克隆 jvdsn/crypto-attacks 到 tools/"),
    human: bool = typer.Option(False, "--human", "-H"),
) -> None:
    """新电脑一键配齐 CTF Python 库、克隆 crypto-attacks 并输出 WSL/逆向 MCP 指引。"""
    from .toolkit import bootstrap_environment

    try:
        cfg = AppConfig.load()
        res = bootstrap_environment(cfg.root_dir, install_python=python_libs, clone_crypto_attacks=crypto_attacks)
        _emit("kit setup-env", res, human=human)
    except Exception as exc:
        _handle_error("kit setup-env", exc, human)


# ---- stats & dashboard ----


@app.command("stats")
def stats_cmd(
    human: bool = typer.Option(False, "--human", "-H", help="人类可读输出"),
) -> None:
    """查看全局做题进度、各分类与赛事完成率、耗时及当前状态。"""
    svc = _get_service()
    try:
        data = svc.get_stats()

        def _render(d: dict[str, Any]) -> None:
            s = d["summary"]
            console.print(
                f"[bold]Bugku 比赛真题进度总览[/bold] "
                f"(账号: {d.get('account_username') or '未同步'})\n"
                f"总题量: [bold]{s['total']}[/bold] | "
                f"已完成: [green]{s['solved']}[/green] (CLI解出 {s['solved_cli']} / 历史已解 {s['solved_history']}) | "
                f"完成率: [cyan]{s['completion_rate']}%[/cyan]\n"
                f"正在做: [yellow]{s['in_progress']}[/yellow] | "
                f"挂起: {s['paused']} | 待做: {s['todo']} | "
                f"跳过: [red]{s['skipped']}[/red] | 放弃: {s['given_up']}\n"
                f"总投入耗时: [bold]{s['total_time_human']}[/bold] | "
                f"CLI 单题平均耗时: [bold]{s['avg_cli_solve_human']}[/bold]"
            )
            if d["current_challenges"]:
                cur = d["current_challenges"][0]
                console.print(
                    f"[yellow]当前正在做:[/yellow] #{cur['id']} {cur['title']} "
                    f"[{cur['contest_name']} / {cur['category']}] 已耗时 {cur['elapsed_human']}"
                )
            if d["active_scene"]:
                sc = d["active_scene"]
                console.print(
                    f"[cyan]当前活跃靶机:[/cyan] #{sc['challenge_id']} -> "
                    f"{sc.get('target_url') or sc.get('raw_info') or '运行中'} "
                    f"(剩余 {sc.get('remaining_human')})"
                )
            if d["by_category"]:
                tbl = Table(title="按题型统计")
                tbl.add_column("分类")
                tbl.add_column("总数", justify="right")
                tbl.add_column("已解", justify="right")
                tbl.add_column("CLI解出", justify="right")
                tbl.add_column("完成率", justify="right")
                tbl.add_column("总耗时", justify="right")
                tbl.add_column("均耗时(CLI)", justify="right")
                for row in d["by_category"]:
                    tbl.add_row(
                        row["category"],
                        str(row["total"]),
                        str(row["solved"]),
                        str(row["solved_cli"]),
                        f"{row['completion_rate']}%",
                        row["total_time_human"],
                        row["avg_cli_solve_human"],
                    )
                console.print(tbl)

        _emit("stats", data, human=human, human_render=_render)
    except Exception as exc:
        _handle_error("stats", exc, human)
    finally:
        svc.close()


@app.command("dashboard")
def dashboard_cmd(
    host: str = typer.Option("127.0.0.1", "--host", help="监听主机"),
    port: int = typer.Option(8765, "--port", "-p", help="监听端口"),
) -> None:
    """启动本地 Web 进度监控面板。"""
    import uvicorn

    from .dashboard.app import create_app

    config = AppConfig.load()
    fastapi_app = create_app(config)
    console.print(
        f"[bold green]Bugku 进度面板已启动:[/bold green] http://{host}:{port}"
    )
    uvicorn.run(fastapi_app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    app()
