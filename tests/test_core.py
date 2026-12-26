"""Unit and integration tests for bugku-cli."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from bugku_cli.bugku_client import (
    ChallengeDetail,
    SceneInfo,
    parse_challenge_detail_html,
    parse_challenge_list_html,
    parse_cookie_header,
)
from bugku_cli.config import AppConfig
from bugku_cli.dashboard.app import create_app
from bugku_cli.service import BugkuService, SceneBusyError


SAMPLE_LIST_HTML = """
<html><body>
<ul class="nav">
  <li><a class="nav-link" href="/challenges/index/gid/2/tag/102.html">SusCTF</a></li>
  <li><a class="nav-link" href="/challenges/index/gid/2/tag/98.html">HackINI</a></li>
</ul>
<div class="row challenge-hover gallery-container">
  <div class="col-sm-3">
    <a href="/challenges/detail/id/205.html">
      <div class="card overflow-hidden">
        <div class="card-body">
          <h6 class="card-title" title="Caesar cipher">Caesar cipher</h6>
          <div class="row text-center">
            <div class="col-4 text-info"><h4>0</h4><small>金币</small></div>
            <div class="col-4 text-success"><h4>10</h4><small>分数</small></div>
            <div class="col-4 text-warning"><h4>6503</h4><small>解决</small></div>
          </div>
          <footer><small>[SusCTF-2017] [Crypto]</small></footer>
        </div>
      </div>
    </a>
  </div>
  <div class="col-sm-3">
    <a href="/challenges/detail/id/403.html">
      <div class="card overflow-hidden">
        <div class="ribbon">已解决</div>
        <div class="card-body">
          <h6 class="card-title" title="Inspect Me">Inspect Me</h6>
          <div class="row text-center">
            <div class="col-4 text-info"><h4>0</h4><small>金币</small></div>
            <div class="col-4 text-success"><h4>50</h4><small>分数</small></div>
            <div class="col-4 text-warning"><h4>9693</h4><small>解决</small></div>
          </div>
          <footer><small>[HackINI-2021] [WEB]</small></footer>
        </div>
      </div>
    </a>
  </div>
</div>
<ul class="pagination">
  <li class="page-item active"><span class="page-link">1</span></li>
  <li class="page-item"><a class="page-link" href="/challenges/index/gid/2.html?page=130">130</a></li>
</ul>
</body></html>
"""

SAMPLE_DETAIL_HTML = """
<html>
<head><title>Inspect Me - Bugku CTF平台</title></head>
<body>
<div class="card-body">
  <span class="text-success">分数: <span class="font-size-20">50</span></span>
  <span class="text-warning">金币: <span class="font-size-20">0</span></span>
  <div class="m-b-20">
    <span class="text-muted m-r-5">所属赛事:</span>
    <a href="/challenges/index/gid/2/tag/98.html">HackINI</a>
    <a href="/challenges/index/gid/2/tag/99.html">2021</a>
  </div>
  <div class="m-b-20"><span class="text-muted m-r-5">题目作者:</span><span>Alice</span></div>
  <div class="m-b-20"><span class="text-muted m-r-5">解　　决:</span><span>9693</span></div>
  <div class="m-b-20"><span class="text-muted m-r-5">提　　示:</span><span>View source</span></div>
  <div class="m-b-20"><span class="text-muted m-r-5">描　　述:</span><div><p>Inspect me plz</p></div></div>
  <div class="m-b-20">
    <span class="text-muted m-r-5">其　　他:</span>
    <a href="/attachment/download/file/403.html">下载</a>
  </div>
  <div class="scene-box">
    <p>靶机地址: <a href="http://114.67.175.224:12345">http://114.67.175.224:12345</a></p>
    <span id="countDown">00:59:00</span>
    <button id="delScene">销毁场景</button>
  </div>
  <form id="flagForm"><input name="flag" id="flag" /><input type="hidden" name="id" value="403" /></form>
</div>
<script>
let create_time = 1700000000;
let end_time = 1700003600;
</script>
</body></html>
"""


class FakeBugkuClient:
    """In-memory mock client for deterministic service & guardrail testing."""

    def __init__(self) -> None:
        self.active_scenes: dict[int, SceneInfo] = {}
        self.deleted_scenes: list[int] = []
        self.submit_calls: list[tuple[int, str]] = []
        self.correct_flags: dict[int, str] = {101: "flag{correct_101}", 102: "flag{correct_102}"}
        self.details: dict[int, ChallengeDetail] = {
            101: ChallengeDetail(
                id=101,
                title="Web Warmup",
                contest_name="CISCN-2024",
                contest_tag_id=131,
                category="WEB",
                author="tester",
                score=100,
                coin=0,
                solves_count=500,
                hint="check robots.txt",
                description="Find the flag on the web server.",
                has_scene=True,
                attachment_url="https://ctf.bugku.com/attachment/download/file/101.html",
                extra_links=[],
                remote_solved=False,
                scene=None,
            ),
            102: ChallengeDetail(
                id=102,
                title="Pwn Easy",
                contest_name="CISCN-2024",
                contest_tag_id=131,
                category="PWN",
                author="tester",
                score=200,
                coin=0,
                solves_count=200,
                hint="",
                description="Overflow me.",
                has_scene=True,
                attachment_url=None,
                extra_links=[],
                remote_solved=False,
                scene=None,
            ),
        }

    def close(self) -> None:
        pass

    def fetch_challenge_detail(self, challenge_id: int) -> ChallengeDetail:
        base = self.details[challenge_id]
        scene = self.active_scenes.get(challenge_id)
        return ChallengeDetail(
            **{**base.__dict__, "scene": scene}
        )

    def create_scene(self, challenge_id: int) -> dict[str, Any]:
        now = time.time()
        self.active_scenes[challenge_id] = SceneInfo(
            active=True,
            challenge_id=challenge_id,
            target_url=f"http://10.0.0.1:{10000 + challenge_id}",
            raw_info=f"http://10.0.0.1:{10000 + challenge_id}",
            started_at=now,
            expires_at=now + 3600,
        )
        return {"code": 1, "msg": "场景启动成功"}

    def delete_scene(self, challenge_id: int) -> dict[str, Any]:
        self.deleted_scenes.append(challenge_id)
        self.active_scenes.pop(challenge_id, None)
        return {"code": 1, "msg": "场景已删除"}

    def delay_scene(self, challenge_id: int, seconds: int = 3600) -> dict[str, Any]:
        new_end = time.time() + seconds
        if challenge_id in self.active_scenes:
            self.active_scenes[challenge_id].expires_at = new_end
        return {"code": 1, "msg": "续时成功", "data": {"end_time": new_end}}

    def submit_flag(self, challenge_id: int, flag: str) -> dict[str, Any]:
        self.submit_calls.append((challenge_id, flag))
        if self.correct_flags.get(challenge_id) == flag:
            return {"code": 1, "msg": "恭喜您，回答正确！", "url": "/challenges/index/gid/2.html"}
        return {"code": 0, "msg": "flag错误"}

    def check_auth(self) -> dict[str, Any]:
        return {"authenticated": True, "username": "tester"}

    def download_attachment(self, url: str, dest_dir: Path) -> Path:
        dest_dir.mkdir(parents=True, exist_ok=True)
        out = dest_dir / "challenge.zip"
        out.write_bytes(b"PK\x03\x04dummy")
        return out


def test_parsers() -> None:
    cookies = parse_cookie_header("Cookie: PHPSESSID=abc123; X-CSRF-TOKEN=tok999")
    assert cookies == {"PHPSESSID": "abc123", "X-CSRF-TOKEN": "tok999"}

    list_res = parse_challenge_list_html(SAMPLE_LIST_HTML)
    assert list_res.max_page == 130
    assert len(list_res.contest_tags) == 2
    assert len(list_res.cards) == 2
    assert list_res.cards[0].id == 205
    assert list_res.cards[0].contest_name == "SusCTF-2017"
    assert list_res.cards[0].category == "Crypto"
    assert list_res.cards[0].solves_count == 6503
    assert list_res.cards[1].remote_solved is True

    detail = parse_challenge_detail_html(SAMPLE_DETAIL_HTML, 403)
    assert detail.title == "Inspect Me"
    assert detail.contest_name == "HackINI-2021"
    assert detail.has_scene is True
    assert detail.attachment_url == "https://ctf.bugku.com/attachment/download/file/403.html"
    assert detail.scene is not None
    assert detail.scene.active is True
    assert detail.scene.target_url == "http://114.67.175.224:12345"
    assert detail.scene.expires_at == 1700003600.0


def test_guardrails_single_scene_and_5_wrong_skip(tmp_path: Path) -> None:
    cfg = AppConfig.load(root_dir=tmp_path)
    fake = FakeBugkuClient()
    svc = BugkuService(cfg, client=fake)  # type: ignore[arg-type]

    # Seed a historical solved challenge (should have elapsed = None and not skew CLI average)
    svc.db.upsert_challenge_summary(
        challenge_id=99,
        title="Old Solved",
        gid=2,
        contest_name="CISCN-2024",
        contest_tag_id=131,
        category="WEB",
        score=50,
        coin=0,
        solves_count=999,
        url="https://ctf.bugku.com/challenges/detail/id/99.html",
        remote_solved=True,
        tid=1,
    )

    # Start 101 -> creates workspace, downloads attachment, starts scene
    s1 = svc.start_challenge(101)
    assert s1["challenge"]["status"] == "in_progress"
    assert Path(s1["workspace_path"], "CHALLENGE.md").exists()
    assert len(s1["downloaded_files"]) == 1
    assert s1["scene"]["challenge_id"] == 101

    # Start 102 -> auto-pauses 101 AND auto-stops 101's scene before starting 102's scene
    s2 = svc.start_challenge(102)
    assert 101 in s2["auto_paused_challenges"]
    assert 101 in fake.deleted_scenes
    assert svc.db.get_active_scene()["challenge_id"] == 102  # type: ignore[index]

    # Submit wrong flags on 102: duplicate should be intercepted locally
    r1 = svc.submit_flag(102, "flag{wrong1}")
    assert r1["correct"] is False and r1["wrong_attempts"] == 1 and r1["auto_skipped"] is False
    r_dup = svc.submit_flag(102, "flag{wrong1}")
    assert r_dup["duplicate_flag"] is True and r_dup["wrong_attempts"] == 1
    assert len(fake.submit_calls) == 1

    for i in range(2, 5):
        r = svc.submit_flag(102, f"flag{{wrong{i}}}")
        assert r["auto_skipped"] is False and r["wrong_attempts"] == i

    # 5th wrong attempt triggers auto-skip and destroys active scene!
    r5 = svc.submit_flag(102, "flag{wrong5}")
    assert r5["auto_skipped"] is True
    assert r5["challenge"]["status"] == "skipped"
    assert svc.db.get_active_scene() is None
    assert 102 in fake.deleted_scenes

    # Reset 102 puts it back to todo with wrong_attempts = 0
    reset_res = svc.reset_challenge(102)
    assert reset_res["challenge"]["status"] == "todo"
    assert reset_res["challenge"]["wrong_attempts"] == 0

    # Resume and solve 101
    svc.resume_challenge(101)
    svc.env_start(101)
    ok = svc.submit_flag(101, "flag{correct_101}")
    assert ok["correct"] is True
    assert ok["challenge"]["solve_source"] == "cli"
    assert svc.db.get_active_scene() is None

    # Check stats: historical solved vs cli solved separation
    stats = svc.get_stats()
    assert stats["summary"]["total"] == 3
    assert stats["summary"]["solved"] == 2
    assert stats["summary"]["solved_cli"] == 1
    assert stats["summary"]["solved_history"] == 1
    assert stats["summary"]["avg_cli_solve_sec"] is not None

    # Historical solved elapsed must be None (N/A)
    hist_ch = svc._serialize_challenge(svc.db.get_challenge(99))  # type: ignore[arg-type]
    assert hist_ch["elapsed_sec"] is None
    assert hist_ch["elapsed_human"] == "N/A"


def test_idle_timeout_caps_duration(tmp_path: Path) -> None:
    cfg = AppConfig.load(root_dir=tmp_path)
    fake = FakeBugkuClient()
    svc = BugkuService(cfg, client=fake)  # type: ignore[arg-type]

    svc.start_challenge(101, download=False, start_env=False)
    # Simulate started 10 hours ago, last activity 9.5 hours ago (30 min active work, 9.5h idle)
    now = time.time()
    svc.db.update_challenge_fields(
        101,
        active_session_start=now - 36000,
        last_activity_at=now - 34200,
        accumulated_sec=0.0,
    )
    paused = svc.reconcile_idle(now=now)
    assert paused == [101]
    ch = svc.db.get_challenge(101)
    assert ch is not None
    assert ch["status"] == "paused"
    # Credited ~1800s (30m), NOT 36000s (10h)
    assert 1790 <= ch["accumulated_sec"] <= 1810


def test_dashboard_api(tmp_path: Path) -> None:
    cfg = AppConfig.load(root_dir=tmp_path)
    svc = BugkuService(cfg)
    svc.db.upsert_challenge_summary(
        challenge_id=205,
        title="Caesar cipher",
        gid=2,
        contest_name="SusCTF-2017",
        contest_tag_id=102,
        category="Crypto",
        score=10,
        coin=0,
        solves_count=6503,
        url="https://ctf.bugku.com/challenges/detail/id/205.html",
        remote_solved=False,
        tid=6,
    )
    svc.close()

    app = create_app(cfg)
    tc = TestClient(app)

    r_home = tc.get("/")
    assert r_home.status_code == 200
    assert "Bugku AI 刷题控制台" in r_home.text

    r_ov = tc.get("/api/overview")
    assert r_ov.status_code == 200
    assert r_ov.json()["summary"]["total"] == 1

    r_ch = tc.get("/api/challenges?category=Crypto")
    assert r_ch.status_code == 200
    assert r_ch.json()["total"] == 1

    r_det = tc.get("/api/challenges/205")
    assert r_det.status_code == 200
    assert r_det.json()["title"] == "Caesar cipher"


def test_parallel_workers_atomic_claim_and_scene_lock(tmp_path: Path) -> None:
    import concurrent.futures

    cfg = AppConfig.load(root_dir=tmp_path)
    fake = FakeBugkuClient()
    svc = BugkuService(cfg, client=fake)  # type: ignore[arg-type]

    # Seed 8 offline Crypto challenges + 2 scene challenges (101 WEB, 102 PWN)
    for cid in range(300, 308):
        svc.db.upsert_challenge_summary(
            challenge_id=cid,
            title=f"Crypto #{cid}",
            gid=2,
            contest_name="TestCTF",
            contest_tag_id=1,
            category="Crypto",
            score=100,
            coin=0,
            solves_count=500 - cid,
            url=f"https://ctf.bugku.com/challenges/detail/id/{cid}.html",
            remote_solved=False,
            tid=6,
        )
    svc.db.upsert_challenge_summary(
        challenge_id=101,
        title="Web Warmup",
        gid=2,
        contest_name="CISCN-2024",
        contest_tag_id=131,
        category="WEB",
        score=100,
        coin=0,
        solves_count=500,
        url="https://ctf.bugku.com/challenges/detail/id/101.html",
        remote_solved=False,
        tid=1,
    )
    svc.db.upsert_challenge_summary(
        challenge_id=102,
        title="Pwn Easy",
        gid=2,
        contest_name="CISCN-2024",
        contest_tag_id=131,
        category="PWN",
        score=200,
        coin=0,
        solves_count=200,
        url="https://ctf.bugku.com/challenges/detail/id/102.html",
        remote_solved=False,
        tid=8,
    )

    # 8 threads simultaneously claim offline challenges -> must receive 8 DISTINCT IDs (zero collisions!)
    def _claim(i: int) -> int | None:
        row = svc.db.atomic_claim_next(worker_id=f"sub-{i}", offline_only=True)
        return int(row["id"]) if row else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        claimed_ids = list(ex.map(_claim, range(1, 9)))

    assert len(set(claimed_ids)) == 8
    assert None not in claimed_ids
    assert set(claimed_ids) == set(range(300, 308))
    # All 8 remain in_progress concurrently!
    assert len(svc.db.get_in_progress_challenges()) == 8

    # Parallel scene lock: sub-web starts 101 (acquires scene); sub-pwn starts 102 -> must NOT kill sub-web's scene!
    s_web = svc.start_challenge(101, worker_id="sub-web")
    assert s_web["scene"]["challenge_id"] == 101
    assert s_web["scene"]["worker_id"] == "sub-web"
    # Previous 8 offline workers MUST still be in_progress (not auto-paused!)
    assert len(svc.db.get_in_progress_challenges()) == 9

    s_pwn = svc.start_challenge(102, worker_id="sub-pwn")
    assert s_pwn["scene_busy"] is True
    assert s_pwn["scene"] is None
    assert svc.db.get_active_scene()["challenge_id"] == 101  # type: ignore[index]
    assert 101 not in fake.deleted_scenes

    # Explicit env_start without force raises SceneBusyError
    with pytest.raises(SceneBusyError) as exc_info:
        svc.env_start(102, worker_id="sub-pwn")
    assert exc_info.value.held_by_challenge_id == 101
    assert exc_info.value.held_by_worker == "sub-web"

    # Once sub-web solves 101, scene is released -> sub-pwn can start 102's scene cleanly!
    svc.submit_flag(101, "flag{correct_101}")
    assert svc.db.get_active_scene() is None
    env_pwn = svc.env_start(102, worker_id="sub-pwn")
    assert env_pwn["started"] is True
    assert svc.db.get_active_scene()["challenge_id"] == 102  # type: ignore[index]

    # Workers summary reports active parallel workers cleanly
    w_info = svc.list_workers()
    assert w_info["active_workers_count"] == 9
    assert w_info["active_scene"]["challenge_id"] == 102


def test_error_token_auto_retry_and_not_counted_as_wrong(tmp_path: Path) -> None:
    import httpx
    from bugku_cli.bugku_client import BugkuClient, BugkuError

    # 1. Test BugkuClient._ajax auto-refreshes CSRF token and retries on "Error Token"
    cfg = AppConfig.load(root_dir=tmp_path)
    cfg_fast = AppConfig(
        **{**cfg.__dict__, "min_request_interval_sec": 0.0}
    )
    calls: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        tok = request.headers.get("X-CSRF-TOKEN", "")
        calls.append((request.method, request.url.path, tok))
        if request.method == "GET":
            return httpx.Response(
                200,
                text="<html>ok</html>",
                headers={"Set-Cookie": "X-CSRF-TOKEN=fresh_token_2; Path=/"},
            )
        # POST /challenges/checkFlag.html
        if tok != "fresh_token_2":
            return httpx.Response(200, json={"code": 0, "msg": "Error Token"})
        return httpx.Response(200, json={"code": 1, "msg": "恭喜您，回答正确！"})

    from bugku_cli.config import save_auth_data

    save_auth_data(
        cfg_fast.auth_path,
        {"cookies": {"PHPSESSID": "sess1", "X-CSRF-TOKEN": "stale_token_1"}, "auth_version": 1},
    )
    client = BugkuClient(cfg_fast)
    client._client = httpx.Client(
        base_url="https://ctf.bugku.com",
        transport=httpx.MockTransport(handler),
    )

    res = client.submit_flag(500, "flag{real}")
    assert res["code"] == 1
    assert ("POST", "/challenges/checkFlag.html", "stale_token_1") in calls
    assert ("GET", "/challenges/detail/id/500.html", "") in calls
    assert ("POST", "/challenges/checkFlag.html", "fresh_token_2") in calls
    client.close()

    # 2. Test service.submit_flag NEVER counts persistent Error Token as a wrong attempt
    class TokenFailClient(FakeBugkuClient):
        def submit_flag(self, challenge_id: int, flag: str) -> dict[str, Any]:
            return {"code": 0, "msg": "Error Token"}

    svc = BugkuService(cfg_fast, client=TokenFailClient())  # type: ignore[arg-type]
    svc.start_challenge(101, download=False, start_env=False)
    with pytest.raises(BugkuError, match="临时错误"):
        svc.submit_flag(101, "flag{maybe_right}")
    ch = svc.db.get_challenge(101)
    assert ch is not None
    assert ch["wrong_attempts"] == 0
    assert ch["status"] == "in_progress"
    assert svc.db.has_wrong_attempt(101, "flag{maybe_right}") is False


def test_auto_skip_cloud_drive_broken_scene_timeout_and_min_solves(tmp_path: Path) -> None:
    from bugku_cli.bugku_client import CloudDriveRequiredError, detect_cloud_drive

    assert detect_cloud_drive(description="链接：https://pan.baidu.com/s/1abc 提取码：1234") is not None
    assert detect_cloud_drive(description="附件请去夸克网盘下载，提取码 abcd") is not None
    assert detect_cloud_drive(
        description="normal challenge",
        attachment_url="https://ctf.bugku.com/attachment/download/file/999.html",
    ) is None

    cfg = AppConfig.load(root_dir=tmp_path)
    cfg = AppConfig(**{**cfg.__dict__, "max_solve_time_sec": 600, "idle_timeout_sec": 7200})

    class EdgeCaseClient(FakeBugkuClient):
        def __init__(self) -> None:
            super().__init__()
            # 201: cloud drive in description (highest solves = 900)
            self.details[201] = ChallengeDetail(
                id=201, title="Pan Chal", contest_name="C1", contest_tag_id=1, category="MISC",
                author="a", score=100, coin=0, solves_count=900, hint="",
                description="下载：https://pan.baidu.com/s/1xyz 提取码 8888",
                has_scene=False, attachment_url=None, extra_links=[], remote_solved=False, scene=None,
            )
            # 202: broken dynamic scene (solves = 800)
            self.details[202] = ChallengeDetail(
                id=202, title="Broken Scene", contest_name="C1", contest_tag_id=1, category="WEB",
                author="a", score=100, coin=0, solves_count=800, hint="",
                description="web", has_scene=True, attachment_url=None, extra_links=[], remote_solved=False, scene=None,
            )
            # 203: attachment redirects to cloud drive (solves = 700)
            self.details[203] = ChallengeDetail(
                id=203, title="Redirect Pan", contest_name="C1", contest_tag_id=1, category="Crypto",
                author="a", score=100, coin=0, solves_count=700, hint="",
                description="crypto", has_scene=False,
                attachment_url="https://ctf.bugku.com/attachment/download/file/203.html",
                extra_links=[], remote_solved=False, scene=None,
            )
            # 204: solvable challenge with solves = 600
            self.details[204] = ChallengeDetail(
                id=204, title="Good Chal", contest_name="C1", contest_tag_id=1, category="Crypto",
                author="a", score=100, coin=0, solves_count=600, hint="",
                description="normal rsa", has_scene=False, attachment_url=None,
                extra_links=[], remote_solved=False, scene=None,
            )
            # 205: 0-solve challenge (should be excluded by default min_solves=1)
            self.details[205] = ChallengeDetail(
                id=205, title="Zero Solves", contest_name="C1", contest_tag_id=1, category="Crypto",
                author="a", score=100, coin=0, solves_count=0, hint="",
                description="nobody solved", has_scene=False, attachment_url=None,
                extra_links=[], remote_solved=False, scene=None,
            )

        def create_scene(self, challenge_id: int) -> dict[str, Any]:
            if challenge_id == 202:
                return {"code": 0, "msg": "靶机当前不可用请联系管理员！"}
            return super().create_scene(challenge_id)

        def download_attachment(self, url: str, dest_dir: Path) -> Path:
            if "203" in url:
                raise CloudDriveRequiredError("附件重定向到外部网盘（pan.quark.cn），自动跳过")
            return super().download_attachment(url, dest_dir)

    fake = EdgeCaseClient()
    svc = BugkuService(cfg, client=fake)  # type: ignore[arg-type]
    for cid, d in fake.details.items():
        if cid >= 201:
            svc.db.upsert_challenge_summary(
                challenge_id=cid, title=d.title, gid=2, contest_name=d.contest_name,
                contest_tag_id=1, category=d.category, tid=6, score=100, coin=0,
                solves_count=d.solves_count or 0,
                url=f"https://ctf.bugku.com/challenges/detail/id/{cid}.html",
                remote_solved=False,
            )

    # One single claim_next_and_start call auto-skips 201 (pan), 202 (broken scene), 203 (redirect pan)
    # and seamlessly lands on 204 (Good Chal)!
    res = svc.claim_next_and_start(worker_id="sub-1")
    assert res["challenge"]["id"] == 204
    assert [x["id"] for x in res["auto_skipped_challenges"]] == [201, 202, 203]
    assert "recon" in res and "playbook" in res
    for sid in (201, 202, 203):
        c = svc.db.get_challenge(sid)
        assert c is not None and c["status"] == "skipped"

    # Next claim with default min_solves=1 MUST skip 205 (0 solves)
    res_none = svc.claim_next_and_start(worker_id="sub-2")
    assert res_none.get("picked") is None
    # Passing min_solves=0 allows claiming 205 if explicitly requested
    res_zero = svc.claim_next_and_start(worker_id="sub-2", min_solves=0)
    assert res_zero["challenge"]["id"] == 205

    # Solve-time timeout: simulate 204 running for 700s (> 600s limit) while active (last_activity 30s ago)
    now = time.time()
    svc.db.update_challenge_fields(
        204,
        active_session_start=now - 700,
        last_activity_at=now - 30,
        accumulated_sec=0.0,
    )
    svc.reconcile_idle(now=now)
    c204 = svc.db.get_challenge(204)
    assert c204 is not None
    assert c204["status"] == "skipped"
    assert "超过上限" in (c204["skip_reason"] or "")

    # Verify live Bugku solved badge HTML detection
    solved_html = """
    <html><head><title>SolvedOne - Bugku</title></head><body>
    <div class="card-body">
      <h4>SolvedOne <span class="badge bg-success-bright text-success ml-2">已解决</span></h4>
      <form id="flagForm"><input name="flag" id="flag" /><input type="hidden" name="id" value="221" /></form>
    </div></body></html>
    """
    d_solved = parse_challenge_detail_html(solved_html, 221)
    assert d_solved.remote_solved is True

    # Already-solved challenge must immediately return already_solved=True without starting
    svc.db.upsert_challenge_summary(
        challenge_id=221, title="SolvedOne", gid=2, contest_name="C1",
        contest_tag_id=1, category="MISC", tid=4, score=100, coin=0,
        solves_count=9999, url="https://ctf.bugku.com/challenges/detail/id/221.html",
        remote_solved=True,
    )
    res_dup = svc.start_challenge(221, worker_id="sub-1")
    assert res_dup["already_solved"] is True
    assert svc.db.atomic_claim_next(worker_id="sub-3", min_solves=1) is None
    svc.close()


def test_v020_nova_static_version_toolkit_race_and_writeup(tmp_path: Path) -> None:
    import base64
    import codecs
    from bugku_cli.recon import sanitize_text, win_to_wsl_path
    from bugku_cli.toolkit import attack_rsa, decode_onion

    cfg = AppConfig.load(root_dir=tmp_path)
    tc = TestClient(create_app(cfg))
    assert tc.get("/").status_code == 200
    assert tc.get("/static/fonts.css").status_code == 200
    assert tc.get("/static/BG.webp").status_code == 200
    assert tc.get("/static/fonts/manrope-latin.woff2").status_code == 200
    assert tc.get("/static/../app.py").status_code == 404
    ov = tc.get("/api/overview").json()
    assert ov.get("version") == "0.2.1"

    # Toolkit smoke + v0.2.1 dogfood upgrades (JS packer, PKCS#1 v1.5 unpad, multi-file ZIP no-FP, PNG IEND carve, __MACOSX skip)
    import zipfile
    from bugku_cli.recon import run_auto_recon
    from bugku_cli.toolkit import inspect_binary_strings

    enc = base64.b64encode(codecs.encode("flag{bugku_kit_ok}", "rot_13").encode()).decode()
    assert decode_onion(enc)["found_flag"] is True
    packed_js = "eval(function(p,a,c,k,e,d){return p}('0{1}',2,2,'flag|js_unpacked_ok'.split('|'),0,{}))"
    assert decode_onion(packed_js)["found_flag"] is True

    n_f = 1000000007 * 1000000009
    m_f = int.from_bytes(b"flag{bk}", "big")
    assert attack_rsa(n=n_f, e=65537, c=pow(m_f, 65537, n_f))["solved"] is True
    # PKCS#1 v1.5 unpadding check
    n_pad = (1 << 1024) + 123
    pkcs_raw = b"\x00\x02" + (b"\x11" * 16) + b"\x00" + b"flag{pkcs1_clean}"
    r_pad = attack_rsa(n=n_pad, e=3, c=pow(int.from_bytes(pkcs_raw, "big"), 3, n_pad))
    assert r_pad["solved"] is True and r_pad["plaintext"]["text"] == "flag{pkcs1_clean}"

    # Multi-file ZIP should NOT false-positive as embedded_zip_offsets; __MACOSX ignored in recon; small ZIP peeked
    ws_test = tmp_path / "ws_recon"
    (ws_test / "__MACOSX").mkdir(parents=True)
    (ws_test / "__MACOSX" / "._evil.py").write_bytes(b"\x00\x05\x16\x07binary_junk")
    (ws_test / "CHALLENGE.md").write_text("# dummy", encoding="utf-8")
    mz = ws_test / "bundle.zip"
    with zipfile.ZipFile(mz, "w") as zf:
        zf.comment = b"zip_cmt_clue"
        zf.writestr("Box.java", "public class Box { /* flag{peeked_in_zip} */ }")
        zf.writestr("second.txt", "hello")
    st_zip = inspect_binary_strings(mz)
    assert st_zip["embedded_zip_offsets"] == []
    rc = run_auto_recon(ws_test)
    assert all("__MACOSX" not in cp["file"] and "CHALLENGE.md" not in cp["file"] for cp in rc["code_previews"])
    assert any("Box.java" in cp["file"] for cp in rc["code_previews"])
    assert any("flag{peeked_in_zip}" in h for h in rc["instant_hits"])

    # PNG post-IEND carving
    png_tail = ws_test / "stego.png"
    png_tail.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00IEND\xaeB`\x82hint:flag{tail_ok}")
    st_png = inspect_binary_strings(png_tail, carve=True)
    assert st_png["png_trailing_offset"] is not None and len(st_png["carved_files"]) >= 1

    assert win_to_wsl_path(r"C:\Temp\a") == "/mnt/c/Temp/a"
    assert "\ud800" not in sanitize_text("x\ud800y\x00")

    # Race-solve + flag sanity guardrail + writeup export + multi-account profile isolation
    fake = FakeBugkuClient()
    svc = BugkuService(cfg, client=fake)  # type: ignore[arg-type]
    svc.db.upsert_challenge_summary(
        challenge_id=101,
        title="Web Warmup",
        gid=2,
        contest_name="CISCN-2024",
        contest_tag_id=131,
        category="WEB",
        tid=1,
        score=100,
        coin=0,
        solves_count=50,
        url="https://ctf.bugku.com/challenges/detail/id/101.html",
        remote_solved=False,
    )
    svc.db.set_meta("db_owner_username", "main_acc")
    r1 = svc.race_solve(101, worker_id="codex-race", download=False)
    r2 = svc.race_solve(101, worker_id="zcode-race", download=False)
    assert r1["race_mode"] is True and r1["racer_dir"] != r2["racer_dir"]
    bad = svc.submit_flag(101, "Traceback (most recent call last):\nKeyError")
    assert bad["sanity_blocked"] is True and bad["wrong_attempts"] == 0
    ok = svc.submit_flag(101, "`flag{correct_101}`")
    assert ok["correct"] is True
    wu = svc.export_writeup(only_cli=True)
    assert wu["solved_count"] == 1 and Path(wu["writeup_path"]).exists()
    doc = svc.doctor()
    assert doc["version"] == "0.2.1"

    # Switch to alt account -> main_acc backed up, catalog kept, progress reset cleanly!
    sw = svc._switch_account_profile_if_needed("alt_acc")
    assert sw["switched"] is True and Path(sw["backup_path"]).is_file()
    c101_alt = svc.db.get_challenge(101)
    assert c101_alt is not None and c101_alt["status"] == "todo" and c101_alt["remote_solved"] == 0
    # Switch back to main_acc -> solved progress restored!
    sw_back = svc._switch_account_profile_if_needed("main_acc")
    assert sw_back["switched"] is True and sw_back["restored_existing_profile"] is True
    c101_main = svc.db.get_challenge(101)
    assert c101_main is not None and c101_main["status"] == "solved"
    svc.close()


def test_offline_deferral_sibling_linking_and_post_download_timer(tmp_path: Path) -> None:
    cfg = AppConfig.load(root_dir=tmp_path)

    class DogfoodOptClient(FakeBugkuClient):
        def __init__(self) -> None:
            super().__init__()
            self.scene_create_calls: list[int] = []
            # 443: MISC challenge whose detail unexpectedly has has_scene=True
            self.details[443] = ChallengeDetail(
                id=443, title="HiddenScene", contest_name="HackINI-2023", contest_tag_id=1,
                category="MISC", author="a", score=100, coin=0, solves_count=900, hint="",
                description="actually online", has_scene=True, attachment_url=None,
                extra_links=[], remote_solved=False, scene=None,
            )
            # 1771 & 1772: IOS.1 (Baidu pan) and IOS.2 ("附件同.1题")
            self.details[1771] = ChallengeDetail(
                id=1771, title="IOS.1", contest_name="陇剑杯-2021", contest_tag_id=2,
                category="MISC", author="a", score=100, coin=0, solves_count=850, hint="",
                description="链接 https://pan.baidu.com/s/1abc 提取码 bugk",
                has_scene=False, attachment_url=None,
                extra_links=["https://pan.baidu.com/s/1abc"], remote_solved=False, scene=None,
            )
            self.details[1772] = ChallengeDetail(
                id=1772, title="IOS.2", contest_name="陇剑杯-2021", contest_tag_id=2,
                category="MISC", author="a", score=100, coin=0, solves_count=840, hint="",
                description="附件同.1题\r\n找flag", has_scene=False, attachment_url=None,
                extra_links=[], remote_solved=False, scene=None,
            )
            # 3005 & 3006: SnakeBackdoor-1 (has attachment) and SnakeBackdoor-2 (shares attachment)
            self.details[3005] = ChallengeDetail(
                id=3005, title="SnakeBackdoor-1", contest_name="CISCN-2025", contest_tag_id=3,
                category="MISC", author="a", score=100, coin=0, solves_count=800, hint="",
                description="part 1\r\nline 2", has_scene=False,
                attachment_url="https://ctf.bugku.com/attachment/download/file/3005.html",
                extra_links=[], remote_solved=False, scene=None,
            )
            self.details[3006] = ChallengeDetail(
                id=3006, title="SnakeBackdoor-2", contest_name="CISCN-2025", contest_tag_id=3,
                category="MISC", author="a", score=100, coin=0, solves_count=790, hint="",
                description="part 2 no direct attachment", has_scene=False,
                attachment_url=None, extra_links=[], remote_solved=False, scene=None,
            )

        def create_scene(self, challenge_id: int) -> dict[str, Any]:
            self.scene_create_calls.append(challenge_id)
            return super().create_scene(challenge_id)

        def download_attachment(self, url: str, dest_dir: Path) -> Path:
            import zipfile

            dest_dir.mkdir(parents=True, exist_ok=True)
            out = dest_dir / "pack.zip"
            with zipfile.ZipFile(out, "w") as zf:
                zf.writestr("attack.pcap", b"dummy")
            time.sleep(0.15)
            return out

    fake = DogfoodOptClient()
    svc = BugkuService(cfg, client=fake)  # type: ignore[arg-type]
    for cid in (443, 1771, 1772, 3005, 3006):
        d = fake.details[cid]
        svc.db.upsert_challenge_summary(
            challenge_id=cid, title=d.title, gid=2, contest_name=d.contest_name,
            contest_tag_id=d.contest_tag_id, category=d.category, tid=4, score=100, coin=0,
            solves_count=d.solves_count or 0,
            url=f"https://ctf.bugku.com/challenges/detail/id/{cid}.html",
            remote_solved=False,
        )

    # claim_next_and_start with offline_only=True must:
    # 1. Defer #443 back to todo (with has_scene=1 cached) WITHOUT calling create_scene
    # 2. Auto-skip #1771 (Baidu pan) AND cascade auto-skip #1772 ("附件同.1题")
    # 3. Land cleanly on #3005 with zip_members preview, LF CHALLENGE.md, and fresh 0s timer!
    r1 = svc.claim_next_and_start(worker_id="sub-1", offline_only=True)
    assert r1["challenge"]["id"] == 3005
    assert fake.scene_create_calls == []
    c443 = svc.db.get_challenge(443)
    assert c443 is not None and c443["status"] == "todo" and c443["has_scene"] == 1
    assert svc.db.get_challenge(1771)["status"] == "skipped"  # type: ignore[index]
    assert svc.db.get_challenge(1772)["status"] == "skipped"  # type: ignore[index]
    assert r1["challenge"]["elapsed_sec"] == 0.0
    assert r1["downloaded_files_info"][0]["zip_members"] == ["attack.pcap"]
    md_raw = (Path(r1["workspace_path"]) / "CHALLENGE.md").read_bytes()
    assert b"\r\r\n" not in md_raw and b"pack.zip" in md_raw

    # Next offline claim lands on #3006 and automatically surfaces sibling #3005's local attachment!
    r2 = svc.claim_next_and_start(worker_id="sub-2", offline_only=True)
    assert r2["challenge"]["id"] == 3006
    assert len(r2["sibling_attachments"]) == 1
    assert r2["sibling_attachments"][0].endswith("pack.zip")
    assert r2["related_challenges"][0]["id"] == 3005


def test_auth_version_prevents_stale_worker_clobbering_fresh_login(tmp_path: Path) -> None:
    from bugku_cli.bugku_client import BugkuClient
    from bugku_cli.config import load_auth_data, save_auth_data
    from bugku_cli.db import Database

    cfg = AppConfig.load(root_dir=tmp_path)
    db = Database(cfg.db_path)

    # Initial login session (auth_version=1)
    save_auth_data(
        cfg.auth_path,
        {"cookies": {"PHPSESSID": "old_sess", "X-CSRF-TOKEN": "old_tok"}, "auth_version": 1},
    )
    stale_worker = BugkuClient(cfg, db=db)
    assert stale_worker._auth_version == 1

    # Another process performs a fresh login (auth_version=2, new PHPSESSID)
    save_auth_data(
        cfg.auth_path,
        {"cookies": {"PHPSESSID": "new_sess_v2", "autoLogin": "fresh_auto", "X-CSRF-TOKEN": "new_tok"}, "auth_version": 2},
    )

    # Stale worker calls _persist_cookies() with its old in-memory jar -> MUST NOT clobber new_sess_v2!
    stale_worker._persist_cookies()
    on_disk = load_auth_data(cfg.auth_path)
    assert on_disk["auth_version"] == 2
    assert on_disk["cookies"]["PHPSESSID"] == "new_sess_v2"
    assert on_disk["cookies"]["autoLogin"] == "fresh_auto"
    assert stale_worker._cookies["PHPSESSID"] == "new_sess_v2"

    # Logged-in HTML with only <img alt="avatar"> must still set auth_verified="1" and NOT store "avatar"
    logged_in_html = '<div class="header-body-right"><ul class="navbar-nav"><a href="/user/info/id/9.html"><img alt="avatar"/></a></ul></div>'
    res = stale_worker._parse_auth_from_html(logged_in_html, fallback_username="tester01")
    assert res["authenticated"] is True
    assert res["username"] == "tester01"
    assert db.get_meta("auth_verified") == "1"

    # Logged-out HTML must set auth_verified="0" and clear account_username
    logged_out_html = '<div class="header-body-right"><a href="/login.html">登录</a></div>'
    res2 = stale_worker._parse_auth_from_html(logged_out_html)
    assert res2["authenticated"] is False
    assert db.get_meta("auth_verified") == "0"
    assert db.get_meta("account_username") == ""
    stale_worker.close()


def test_slugify_and_tar_gz_preview(tmp_path: Path) -> None:
    import io
    import tarfile
    from bugku_cli.service import slugify

    assert slugify("修复&分离") == "修复_分离"
    assert slugify("base64？¿") == "base64"
    assert "&" not in slugify("a&b(c)$d")

    tgz = tmp_path / "easyre.tar.gz"
    with tarfile.open(tgz, "w:gz") as tf:
        data = b"ELF..."
        ti = tarfile.TarInfo("easyre")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

    cfg = AppConfig.load(root_dir=tmp_path)
    svc = BugkuService(cfg)
    info = svc._inspect_downloaded_files([str(tgz)])
    assert info[0]["tar_members"] == ["easyre"]
    assert info[0]["tar_total_entries"] == 1
    svc.close()


def test_deferred_complex_partition(tmp_path: Path) -> None:
    cfg = AppConfig.load(root_dir=tmp_path)
    fake = FakeBugkuClient()
    svc = BugkuService(cfg, client=fake)  # type: ignore[arg-type]

    for cid, title, solves in [(101, "Web Hard", 100), (102, "Pwn Complex", 50)]:
        svc.db.upsert_challenge_summary(
            challenge_id=cid,
            title=title,
            gid=2,
            contest_name="CISCN-2024",
            contest_tag_id=131,
            category="Crypto",
            score=100,
            coin=0,
            solves_count=solves,
            url=f"https://ctf.bugku.com/challenges/detail/id/{cid}.html",
            remote_solved=False,
            tid=6,
        )

    # Start 101 and defer it via defer_challenge
    svc.start_challenge(101, worker_id="w1", download=False, start_env=False)
    d1 = svc.defer_challenge(101, reason="题目繁杂，需专门格规约脚本")
    assert d1["deferred"] is True
    assert d1["challenge"]["status"] == "deferred"
    assert "繁杂" in (d1["challenge"]["skip_reason"] or "")

    # Give up 102 with complex_defer=True -> also routes to deferred
    svc.start_challenge(102, worker_id="w2", download=False, start_env=False)
    d2 = svc.giveup_challenge(102, reason="字典爆破耗时太长", complex_defer=True)
    assert d2["deferred"] is True
    assert d2["given_up"] is False
    assert d2["challenge"]["status"] == "deferred"

    # Stats count deferred separately from skipped / given_up
    stats = svc.get_stats()
    assert stats["summary"]["deferred"] == 2
    assert stats["summary"]["given_up"] == 0
    assert sum(c["deferred"] for c in stats["by_category"]) == 2

    # Normal atomic_claim_next must NOT pick deferred challenges
    assert svc.db.atomic_claim_next(worker_id="w3") is None

    # only_deferred=True claims highest-solves deferred challenge (#101)
    claimed = svc.db.atomic_claim_next(worker_id="w3", only_deferred=True)
    assert claimed is not None and claimed["id"] == 101

    # Dashboard API /api/actions/defer/{id} works
    svc.close()
    tc = TestClient(create_app(cfg))
    r_def = tc.post("/api/actions/defer/101", json={"reason": "面板手动移入暂缓攻坚"})
    assert r_def.status_code == 200
    assert r_def.json()["challenge"]["status"] == "deferred"
    r_list = tc.get("/api/challenges?status=deferred")
    assert r_list.status_code == 200
    assert r_list.json()["total"] == 2








