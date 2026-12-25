"""Pure HTTP client and HTML/API parser for ctf.bugku.com (competition challenges)."""

from __future__ import annotations

import os
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote, urljoin

import httpx
from bs4 import BeautifulSoup

from .config import AppConfig, CATEGORY_NAME_TO_TID, CATEGORY_TID_MAP, load_auth_data, save_auth_data

try:
    import msvcrt  # type: ignore[import-not-found]
except ImportError:
    msvcrt = None  # type: ignore[assignment]

try:
    import fcntl  # type: ignore[import-not-found]
except ImportError:
    fcntl = None  # type: ignore[assignment]


USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


class BugkuError(RuntimeError):
    """Base error for Bugku client failures."""


class AuthRequiredError(BugkuError):
    """Raised when Bugku session cookie is missing or expired."""


class CloudDriveRequiredError(BugkuError):
    """Raised when a challenge attachment is hosted on an external cloud drive (网盘)."""


CLOUD_DRIVE_DOMAINS = (
    "pan.baidu.com",
    "yun.baidu.com",
    "pan.quark.cn",
    "aliyundrive.com",
    "alipan.com",
    "lanzoui.com",
    "lanzoux.com",
    "lanzouw.com",
    "lanzoub.com",
    "lanzoup.com",
    "lanzouy.com",
    "lanzouq.com",
    "lanzouo.com",
    "lanzn.com",
    "woozooo.com",
    "123pan.com",
    "123684.com",
    "123865.com",
    "123912.com",
    "cloud.189.cn",
    "share.weiyun.com",
    "weiyun.com",
    "ctfile.com",
    "ctfile.net",
    "mega.nz",
    "drive.google.com",
    "1drv.ms",
    "onedrive.live.com",
    "pan.xunlei.com",
    "caiyun.139.com",
    "cowtransfer.com",
    "wenshushu.cn",
    "share.feijipan.com",
    "mediafire.com",
)

CLOUD_DRIVE_KEYWORDS = (
    "百度网盘",
    "百度云",
    "夸克网盘",
    "蓝奏云",
    "阿里云盘",
    "123云盘",
    "天翼云盘",
    "腾讯微云",
    "微云",
    "城通网盘",
    "网盘链接",
    "网盘下载",
    "提取码",
)


def detect_cloud_drive(
    *,
    description: str | None = None,
    hint: str | None = None,
    attachment_url: str | None = None,
    extra_links: list[str] | None = None,
) -> str | None:
    """Return a human-readable reason if the challenge relies on a cloud drive (网盘), else None."""
    urls_to_check: list[str] = []
    if attachment_url:
        urls_to_check.append(attachment_url)
    if extra_links:
        urls_to_check.extend(extra_links)
    combined_text = "\n".join(x for x in (description, hint) if x)
    urls_to_check.extend(re.findall(r"https?://[^\s<>'\"）\)]+", combined_text))

    for u in urls_to_check:
        ul = u.lower()
        for dom in CLOUD_DRIVE_DOMAINS:
            if dom in ul:
                return f"附件位于外部网盘（{dom}），自动跳过"

    # If no direct Bugku attachment exists, check Chinese cloud-drive keywords in text
    has_direct_bugku_att = bool(attachment_url and "/attachment/download/" in attachment_url)
    if not has_direct_bugku_att and combined_text:
        for kw in CLOUD_DRIVE_KEYWORDS:
            if kw in combined_text:
                return f"题面提示需要网盘下载（命中“{kw}”），自动跳过"
    return None


@dataclass
class ChallengeCard:
    id: int
    title: str
    contest_name: str
    category: str
    score: int
    coin: int
    solves_count: int
    url: str
    remote_solved: bool | None = None
    tid: int | None = None
    contest_tag_id: int | None = None


@dataclass
class SceneInfo:
    active: bool
    challenge_id: int
    target_url: str | None = None
    raw_info: str | None = None
    started_at: float | None = None
    expires_at: float | None = None


@dataclass
class ChallengeDetail:
    id: int
    title: str
    contest_name: str
    contest_tag_id: int | None
    category: str
    author: str
    score: int | None
    coin: int | None
    solves_count: int | None
    hint: str
    description: str
    has_scene: bool
    attachment_url: str | None
    extra_links: list[str] = field(default_factory=list)
    remote_solved: bool = False
    scene: SceneInfo | None = None


@dataclass
class ListPageResult:
    cards: list[ChallengeCard]
    contest_tags: list[tuple[int, str]]
    current_page: int
    max_page: int


def parse_cookie_header(cookie_str: str) -> dict[str, str]:
    """Parse a raw Cookie header string (e.g. copied from browser DevTools) into a dict."""
    cleaned = cookie_str.strip()
    if cleaned.lower().startswith("cookie:"):
        cleaned = cleaned.split(":", 1)[1].strip()
    if cleaned.startswith(("'", '"')) and cleaned.endswith(("'", '"')) and len(cleaned) >= 2:
        cleaned = cleaned[1:-1].strip()
    result: dict[str, str] = {}
    simple = SimpleCookie()
    try:
        simple.load(cleaned)
        for k, morsel in simple.items():
            result[k] = morsel.value
    except Exception:
        pass
    if not result:
        for part in cleaned.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                result[k.strip()] = v.strip()
    return result


def parse_challenge_list_html(html: str, base_url: str = "https://ctf.bugku.com") -> ListPageResult:
    """Parse /challenges/index/gid/2... HTML into challenge cards, contest tags, and pagination."""
    soup = BeautifulSoup(html, "lxml")

    # 1. Extract contest tags
    contest_tags: list[tuple[int, str]] = []
    seen_tags: set[int] = set()
    for a in soup.select("a[href*='/challenges/index/gid/2/tag/']"):
        href = a.get("href") or ""
        m = re.search(r"/tag/(\d+)\.html", href)
        if m:
            tag_id = int(m.group(1))
            name = a.get_text(" ", strip=True)
            if tag_id not in seen_tags and name:
                seen_tags.add(tag_id)
                contest_tags.append((tag_id, name))

    # 2. Extract pagination
    max_page = 1
    current_page = 1
    active_li = soup.select_one("ul.pagination li.page-item.active")
    if active_li:
        txt = active_li.get_text(strip=True)
        if txt.isdigit():
            current_page = int(txt)
            max_page = max(max_page, current_page)
    for a in soup.select("ul.pagination a.page-link"):
        href = a.get("href") or ""
        m = re.search(r"[?&]page=(\d+)", href)
        if m:
            max_page = max(max_page, int(m.group(1)))
        txt = a.get_text(strip=True)
        if txt.isdigit():
            max_page = max(max_page, int(txt))

    # 3. Extract challenge cards
    cards: list[ChallengeCard] = []
    seen_ids: set[int] = set()
    for a in soup.select("a[href*='/challenges/detail/id/']"):
        href = a.get("href") or ""
        m = re.search(r"/challenges/detail/id/(\d+)\.html", href)
        if not m:
            continue
        cid = int(m.group(1))
        if cid in seen_ids:
            continue
        card_div = a.select_one(".card")
        if card_div is None:
            continue
        seen_ids.add(cid)

        title_el = card_div.select_one(".card-title")
        title = ""
        if title_el:
            title = (title_el.get("title") or title_el.get_text(" ", strip=True)).strip()
        if not title:
            title = f"Challenge #{cid}"

        # Metrics: 金币 / 分数 / 解决
        coin = score = solves = 0
        for col in card_div.select(".row .col-4"):
            val_el = col.select_one("h4")
            lbl_el = col.select_one("small")
            if not val_el or not lbl_el:
                continue
            raw_val = re.sub(r"[^\d]", "", val_el.get_text(strip=True))
            num = int(raw_val) if raw_val else 0
            lbl = lbl_el.get_text(strip=True)
            if "金币" in lbl:
                coin = num
            elif "分数" in lbl:
                score = num
            elif "解决" in lbl:
                solves = num

        # Footer: e.g. "[SusCTF-2017] [Crypto]" or "[WEB]"
        contest_name = ""
        category = "Unknown"
        footer = card_div.select_one("footer")
        if footer:
            ftxt = footer.get_text(" ", strip=True)
            brackets = [b.strip() for b in re.findall(r"\[([^\]]+)\]", ftxt) if b.strip()]
            if len(brackets) >= 2:
                contest_name = brackets[0]
                category = brackets[-1]
            elif len(brackets) == 1:
                if brackets[0].lower() in CATEGORY_NAME_TO_TID:
                    category = brackets[0]
                else:
                    contest_name = brackets[0]

        tid = CATEGORY_NAME_TO_TID.get(category.lower())

        # Solved ribbon / badge detection on card (when logged in)
        card_html_lower = str(card_div).lower()
        card_text = card_div.get_text(" ", strip=True)
        remote_solved: bool | None = None
        if (
            "已解决" in card_text
            or "solved" in card_html_lower
            or "ribbon" in card_html_lower
            or "ti-check" in card_html_lower
            or "fa-check" in card_html_lower
        ):
            remote_solved = True

        cards.append(
            ChallengeCard(
                id=cid,
                title=title,
                contest_name=contest_name,
                category=category,
                score=score,
                coin=coin,
                solves_count=solves,
                url=urljoin(base_url, href),
                remote_solved=remote_solved,
                tid=tid,
            )
        )

    return ListPageResult(
        cards=cards,
        contest_tags=contest_tags,
        current_page=current_page,
        max_page=max_page,
    )


def parse_challenge_detail_html(
    html: str,
    challenge_id: int,
    base_url: str = "https://ctf.bugku.com",
) -> ChallengeDetail:
    """Parse /challenges/detail/id/{id}.html including description, attachments, and active scene."""
    soup = BeautifulSoup(html, "lxml")

    # Title
    title = ""
    page_title = soup.select_one("title")
    if page_title:
        t = page_title.get_text(strip=True)
        title = re.sub(r"\s*-\s*Bugku.*$", "", t, flags=re.I).strip()
    h4 = soup.select_one(".card-body h4, .page-header h3, .card-title")
    if h4 and not title:
        title = h4.get_text(" ", strip=True)
    if not title:
        title = f"Challenge #{challenge_id}"

    contest_parts: list[str] = []
    contest_tag_id: int | None = None
    category = ""
    author = ""
    hint = ""
    description = ""
    solves_count: int | None = None
    score: int | None = None
    coin: int | None = None
    attachment_url: str | None = None
    extra_links: list[str] = []

    # Score & Coin badges near top of card
    for span in soup.select("span.text-success, span.text-warning, span.text-info"):
        txt = span.get_text(" ", strip=True)
        m_score = re.search(r"分数\s*[:：]\s*(\d+)", txt)
        if m_score:
            score = int(m_score.group(1))
        m_coin = re.search(r"金币\s*[:：]\s*(\d+)", txt)
        if m_coin:
            coin = int(m_coin.group(1))

    # Category breadcrumb or badge
    for a in soup.select("a[href*='/tid/']"):
        m_tid = re.search(r"/tid/(\d+)\.html", a.get("href") or "")
        if m_tid:
            cat = CATEGORY_TID_MAP.get(int(m_tid.group(1)))
            if cat:
                category = cat
                break

    # Metadata rows (<div class="m-b-20">)
    for row in soup.select("div.m-b-20"):
        label_el = row.find("span", class_="text-muted")
        if not label_el:
            continue
        label = re.sub(r"[\s\u3000:：]+", "", label_el.get_text())
        if label == "所属赛事":
            for a in row.select("a[href*='/tag/']"):
                txt = a.get_text(" ", strip=True)
                if txt:
                    contest_parts.append(txt)
                if contest_tag_id is None:
                    m_tag = re.search(r"/tag/(\d+)\.html", a.get("href") or "")
                    if m_tag:
                        contest_tag_id = int(m_tag.group(1))
        elif label == "题目作者":
            author = row.get_text(" ", strip=True).replace(label_el.get_text(strip=True), "", 1).strip(" :：")
        elif label == "解决":
            m_num = re.search(r"(\d+)", row.get_text(" ", strip=True))
            if m_num:
                solves_count = int(m_num.group(1))
        elif label == "提示":
            hint = row.get_text(" ", strip=True).replace(label_el.get_text(strip=True), "", 1).strip(" :：")
        elif label == "描述":
            desc_div = row.find("div")
            if desc_div:
                # Preserve links inside description (both <a> tags and plain-text URLs)
                for a in desc_div.select("a[href]"):
                    href = a.get("href") or ""
                    if href.startswith(("http://", "https://")) and href not in extra_links:
                        extra_links.append(href)
                description = desc_div.get_text("\n", strip=True)
            else:
                description = row.get_text("\n", strip=True).replace(label_el.get_text(strip=True), "", 1).strip(" :：")
            description = description.replace("\r\n", "\n").replace("\r", "\n")
            for u in re.findall(r"https?://[^\s<>'\"）\)]+", description):
                if u not in extra_links:
                    extra_links.append(u)
        elif label == "其他":
            for a in row.select("a[href]"):
                href = (a.get("href") or "").strip()
                if not href or href == "#":
                    continue
                full = urljoin(base_url, href)
                if "/attachment/download/" in href:
                    attachment_url = full
                elif full not in extra_links:
                    extra_links.append(full)

    # Fallback scan for attachment link anywhere in card
    if not attachment_url:
        att_a = soup.select_one("a[href*='/attachment/download/']")
        if att_a and att_a.get("href"):
            attachment_url = urljoin(base_url, att_a["href"])

    contest_name = "-".join(contest_parts) if contest_parts else ""

    # Scene presence & running scene extraction
    create_btn = soup.select_one("#createScene")
    del_btn = soup.select_one("#delScene")
    countdown_el = soup.select_one("#countDown")
    has_scene = bool(create_btn or del_btn or countdown_el)

    scene_info: SceneInfo | None = None
    if del_btn or countdown_el:
        # Scene is currently active on Bugku!
        create_time: float | None = None
        end_time: float | None = None
        m_ct = re.search(r"\bcreate_time\s*=\s*(\d+(?:\.\d+)?)", html)
        if m_ct:
            create_time = float(m_ct.group(1))
        m_et = re.search(r"\bend_time\s*=\s*(\d+(?:\.\d+)?)", html)
        if m_et:
            end_time = float(m_et.group(1))

        # Look for target URL or host:port / nc command near delScene / countDown
        container = None
        anchor = del_btn or countdown_el
        if anchor:
            container = anchor.find_parent("div", class_="card-body") or anchor.parent
        raw_text = ""
        target_url: str | None = None
        if container:
            # Prefer explicit links inside scene area (excluding bugku internal routes)
            for a in container.select("a[href]"):
                href = (a.get("href") or "").strip()
                if href.startswith(("http://", "https://")) and "ctf.bugku.com" not in href:
                    target_url = href
                    break
            # Inspect text for http(s)://..., nc host port, or host:port
            container_text = container.get_text("\n", strip=True)
            lines = [ln.strip() for ln in container_text.splitlines() if ln.strip()]
            scene_lines = [
                ln
                for ln in lines
                if any(
                    k in ln.lower()
                    for k in ["http://", "https://", "nc ", "ssh ", "114.", "123.", "ctf.", ":", "场景", "靶机", "地址", "端口"]
                )
                and "ctf.bugku.com" not in ln.lower()
            ]
            raw_text = "\n".join(scene_lines[:10])
            if not target_url:
                m_url = re.search(r"(https?://[^\s<>'\"]+)", raw_text)
                if m_url:
                    target_url = m_url.group(1)
                else:
                    m_nc = re.search(r"\b(nc\s+[a-zA-Z0-9\.\-]+\s+\d+)\b", raw_text)
                    if m_nc:
                        target_url = m_nc.group(1)
                    else:
                        m_hp = re.search(
                            r"\b((?:\d{1,3}\.){3}\d{1,3}:\d{2,5}|[a-zA-Z0-9\-]+\.[a-zA-Z0-9\.\-]+:\d{2,5})\b",
                            raw_text,
                        )
                        if m_hp:
                            target_url = m_hp.group(1)

        scene_info = SceneInfo(
            active=True,
            challenge_id=challenge_id,
            target_url=target_url,
            raw_info=raw_text or None,
            started_at=create_time,
            expires_at=end_time,
        )

    # Solved detection on detail page
    # Bugku renders `<span class="badge bg-success-bright text-success ml-2">已解决</span>` inside title <h4>
    flag_form = soup.select_one("#flagForm")
    flag_input = soup.select_one("#flag")
    remote_solved = False
    for badge in soup.select("h4 .badge, .card-body .badge, span.badge"):
        btxt = badge.get_text(" ", strip=True)
        if btxt in ("已解决", "已完成", "已通过", "Solved"):
            remote_solved = True
            break
    if not remote_solved and flag_input is not None:
        if flag_input.has_attr("disabled") or flag_input.has_attr("readonly"):
            remote_solved = True
        placeholder = (flag_input.get("placeholder") or "").strip()
        if "已解决" in placeholder or "已完成" in placeholder or "恭喜" in placeholder:
            remote_solved = True
    elif not remote_solved and flag_form is None:
        main_txt = soup.get_text(" ", strip=True)
        if "您已解决该题" in main_txt or "已解决该题" in main_txt:
            remote_solved = True

    return ChallengeDetail(
        id=challenge_id,
        title=title,
        contest_name=contest_name,
        contest_tag_id=contest_tag_id,
        category=category,
        author=author,
        score=score,
        coin=coin,
        solves_count=solves_count,
        hint=hint,
        description=description,
        has_scene=has_scene,
        attachment_url=attachment_url,
        extra_links=extra_links,
        remote_solved=remote_solved,
        scene=scene_info,
    )


class BugkuClient:
    """Synchronous HTTP client for ctf.bugku.com with polite rate limiting and CSRF handling."""

    def __init__(self, config: AppConfig, db: Any | None = None) -> None:
        self.config = config
        self.db = db
        self._last_request_ts = 0.0
        self._cookies: dict[str, str] = {}
        self._auth_version: int = 0
        self._load_cookies()
        jar = httpx.Cookies()
        for k, v in self._cookies.items():
            jar.set(k, v, domain="ctf.bugku.com", path="/")
        self._client = httpx.Client(
            base_url=config.base_url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            },
            cookies=jar,
            follow_redirects=True,
            timeout=config.http_timeout_sec,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "BugkuClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _load_cookies(self) -> None:
        auth = load_auth_data(self.config.auth_path)
        self._auth_version = int(auth.get("auth_version") or 0)
        cookies = auth.get("cookies")
        if isinstance(cookies, dict):
            self._cookies = {
                str(k): str(v)
                for k, v in cookies.items()
                if v is not None and str(v) != "deleted"
            }
        elif isinstance(auth.get("cookie_header"), str):
            self._cookies = parse_cookie_header(auth["cookie_header"])
        else:
            self._cookies = {}

    def _reload_cookies_into_client(self) -> None:
        """Reload the latest cookies from disk (picks up fresh logins & CSRF tokens from sibling workers)."""
        self._load_cookies()
        self._client.cookies.clear()
        for k, v in self._cookies.items():
            self._client.cookies.set(k, v, domain="ctf.bugku.com", path="/")

    @contextmanager
    def _http_lock(self, timeout_sec: float = 45.0) -> Iterator[None]:
        """Cross-process lock so parallel subagents don't rotate X-CSRF-TOKEN or clobber auth.json."""
        lock_path = self.config.data_dir / "bugku_http.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fp = open(lock_path, "a+b")
        locked = False
        deadline = time.time() + timeout_sec
        try:
            fp.seek(0, os.SEEK_END)
            if fp.tell() == 0:
                fp.write(b"\0")
                fp.flush()
            while True:
                try:
                    fp.seek(0)
                    if msvcrt is not None:
                        msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
                    elif fcntl is not None:
                        fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError:
                    if time.time() >= deadline:
                        break
                    time.sleep(0.05)
            yield
        finally:
            if locked:
                try:
                    fp.seek(0)
                    if msvcrt is not None:
                        msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
                    elif fcntl is not None:
                        fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            fp.close()

    def _persist_cookies(self) -> None:
        """Persist only non-stale cookie updates (never overwrite a newer login's session cookies)."""
        disk = load_auth_data(self.config.auth_path)
        disk_ver = int(disk.get("auth_version") or 0)
        if disk_ver > self._auth_version:
            # Another process logged in more recently — adopt its cookies instead of overwriting!
            self._reload_cookies_into_client()
            return
        merged: dict[str, str] = {}
        if isinstance(disk.get("cookies"), dict):
            merged.update(
                {
                    str(k): str(v)
                    for k, v in disk["cookies"].items()
                    if v is not None and str(v) != "deleted"
                }
            )
        # Only update CSRF/session tokens that are actively present in the live cookie jar
        for cookie in self._client.cookies.jar:
            if cookie.value is not None and cookie.value != "deleted":
                merged[cookie.name] = cookie.value
        self._cookies = merged
        if disk or merged:
            disk["cookies"] = merged
            disk["auth_version"] = disk_ver
            disk["updated_at"] = time.time()
            save_auth_data(self.config.auth_path, disk)

    def _throttle(self) -> None:
        interval = self.config.min_request_interval_sec
        if interval <= 0:
            return
        now = time.time()
        last = self._last_request_ts
        if self.db is not None:
            raw = self.db.get_meta("last_request_ts")
            if raw:
                try:
                    last = max(last, float(raw))
                except ValueError:
                    pass
        wait = interval - (now - last)
        if wait > 0:
            time.sleep(wait)
        ts = time.time()
        self._last_request_ts = ts
        if self.db is not None:
            self.db.set_meta("last_request_ts", str(ts))

    def _get_cookie_value(self, name: str) -> str | None:
        val: str | None = None
        for cookie in self._client.cookies.jar:
            if cookie.name == name and cookie.value is not None:
                val = cookie.value
        return val or self._cookies.get(name)

    def _apply_response_csrf(self, resp: httpx.Response) -> str | None:
        """If response explicitly sets a fresh X-CSRF-TOKEN cookie, make it the sole canonical value."""
        new_tok = resp.cookies.get("X-CSRF-TOKEN")
        if new_tok:
            # Remove any stale duplicate X-CSRF-TOKEN entries across domains before setting the canonical one
            for c in list(self._client.cookies.jar):
                if c.name == "X-CSRF-TOKEN":
                    self._client.cookies.jar.clear(c.domain, c.path, c.name)
            self._client.cookies.set("X-CSRF-TOKEN", new_tok, domain="ctf.bugku.com", path="/")
            self._cookies["X-CSRF-TOKEN"] = new_tok
        return new_tok

    def _refresh_csrf_unlocked(self, referer: str | None = None) -> str:
        """Fetch a Bugku page (while holding _http_lock) to obtain a guaranteed-fresh X-CSRF-TOKEN."""
        target = referer or f"/challenges/index/gid/{self.config.gid}.html"
        self._throttle()
        resp = self._client.get(target, follow_redirects=True)
        new_tok = self._apply_response_csrf(resp)
        self._persist_cookies()
        token = new_tok or self._get_cookie_value("X-CSRF-TOKEN") or ""
        if not token and target != f"/challenges/index/gid/{self.config.gid}.html":
            self._throttle()
            resp2 = self._client.get(f"/challenges/index/gid/{self.config.gid}.html", follow_redirects=True)
            new_tok2 = self._apply_response_csrf(resp2)
            self._persist_cookies()
            token = new_tok2 or self._get_cookie_value("X-CSRF-TOKEN") or ""
        return token

    def _csrf_token_unlocked(self, referer: str | None = None) -> str:
        token = self._get_cookie_value("X-CSRF-TOKEN")
        if not token:
            token = self._refresh_csrf_unlocked(referer=referer)
        return token

    def _get(self, path: str, *, params: dict[str, Any] | None = None, follow_redirects: bool = True) -> httpx.Response:
        with self._http_lock():
            self._reload_cookies_into_client()
            resp: httpx.Response | None = None
            for attempt in range(3):
                self._throttle()
                resp = self._client.get(path, params=params, follow_redirects=follow_redirects)
                if resp.status_code in (502, 503, 504, 520, 521, 522, 523, 524, 525, 526) and attempt < 2:
                    time.sleep(1.2 * (attempt + 1))
                    continue
                break
            assert resp is not None
            self._apply_response_csrf(resp)
            self._persist_cookies()
            return resp

    @staticmethod
    def _is_token_error(payload: dict[str, Any]) -> bool:
        if payload.get("code") == 1:
            return False
        msg = str(payload.get("msg") or "").lower()
        return "token" in msg or "csrf" in msg

    def _ajax(
        self,
        method: str,
        path: str,
        *,
        data: dict[str, Any] | None = None,
        referer: str | None = None,
        max_token_retries: int = 3,
    ) -> dict[str, Any]:
        """Execute an AJAX request under cross-process lock with automatic X-CSRF-TOKEN refresh & retry."""
        ref_path = referer or f"/challenges/index/gid/{self.config.gid}.html"
        with self._http_lock():
            self._reload_cookies_into_client()
            token = self._csrf_token_unlocked(referer=ref_path)
            last_payload: dict[str, Any] = {}
            for attempt in range(max_token_retries):
                headers = {
                    "X-CSRF-TOKEN": token,
                    "X-Requested-With": "XMLHttpRequest",
                    "Origin": self.config.base_url,
                    "Accept": "application/json, text/javascript, */*; q=0.01",
                    "Referer": urljoin(self.config.base_url, ref_path),
                }
                self._throttle()
                resp = self._client.request(method, path, data=data, headers=headers)
                if resp.status_code in (502, 503, 504, 520, 521, 522, 523, 524, 525, 526) and attempt + 1 < max_token_retries:
                    time.sleep(1.2 * (attempt + 1))
                    continue
                self._apply_response_csrf(resp)
                self._persist_cookies()
                if "/login" in str(resp.url):
                    raise AuthRequiredError("Bugku 登录态无效或已过期，请在面板重新登录。")
                try:
                    payload = resp.json()
                except Exception as exc:
                    text_preview = resp.text[:300].strip()
                    if "登录" in text_preview or "login" in text_preview.lower():
                        raise AuthRequiredError("Bugku 返回登录页，请先登录 Bugku。") from exc
                    raise BugkuError(
                        f"Bugku 接口 {path} 返回非 JSON（HTTP {resp.status_code}）: {text_preview}"
                    ) from exc
                if not isinstance(payload, dict):
                    raise BugkuError(f"Bugku 接口 {path} 返回异常结构: {payload!r}")
                last_payload = payload
                if self._is_token_error(payload) and attempt + 1 < max_token_retries:
                    # Token rotated/expired on server -> fetch fresh X-CSRF-TOKEN from referer and retry immediately
                    token = self._refresh_csrf_unlocked(referer=ref_path)
                    continue
                return payload
            return last_payload

    # ---- Auth ----

    def fetch_login_captcha(self) -> tuple[bytes, str, dict[str, str]]:
        """Start a fresh Bugku login session, acquire X-CSRF-TOKEN + PHPSESSID + captcha PNG."""
        with httpx.Client(
            base_url=self.config.base_url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            },
            follow_redirects=True,
            timeout=self.config.http_timeout_sec,
        ) as tmp:
            # 1. Hit challenge list first to get a valid X-CSRF-TOKEN cookie
            tmp.get(f"/challenges/index/gid/{self.config.gid}.html")
            # 2. Hit /login.html to initialize login session
            tmp.get("/login.html")
            # 3. Fetch captcha PNG bound to this exact PHPSESSID
            cap = tmp.get(
                f"/captcha.html?r={time.time()}",
                headers={"Referer": urljoin(self.config.base_url, "/login.html")},
            )
            if cap.status_code != 200:
                raise BugkuError(f"获取 Bugku 验证码失败（HTTP {cap.status_code}）")
            cookies: dict[str, str] = {}
            for c in tmp.cookies.jar:
                if c.value is not None:
                    cookies[c.name] = c.value
            ctype = cap.headers.get("content-type", "image/png").split(";")[0].strip() or "image/png"
            return cap.content, ctype, cookies

    def login_with_password(
        self,
        *,
        username: str,
        password: str,
        vcode: str,
        session_cookies: dict[str, str],
        autologin: bool = True,
    ) -> dict[str, Any]:
        """Submit username/password/vcode to /login/check.html using the captcha's session cookies.
        Password is never stored on disk; only resulting session cookies are persisted.
        """
        jar = httpx.Cookies()
        for k, v in session_cookies.items():
            jar.set(k, v, domain="ctf.bugku.com", path="/")
        csrf = session_cookies.get("X-CSRF-TOKEN", "")
        with httpx.Client(
            base_url=self.config.base_url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            },
            cookies=jar,
            follow_redirects=True,
            timeout=self.config.http_timeout_sec,
        ) as tmp:
            form_data = {
                "username": username.strip(),
                "password": password,
                "vcode": vcode.strip(),
            }
            if autologin:
                form_data["autologin"] = "1"

            ajax_headers = {
                "Accept": "application/json, text/javascript, */*; q=0.01",
                "X-Requested-With": "XMLHttpRequest",
                "X-CSRF-TOKEN": csrf,
                "Origin": self.config.base_url,
                "Referer": urljoin(self.config.base_url, "/login.html"),
                "Sec-Fetch-Site": "same-origin",
                "Sec-Fetch-Mode": "cors",
                "Sec-Fetch-Dest": "empty",
            }
            resp: httpx.Response | None = None
            for attempt in range(3):
                resp = tmp.post(
                    "/login/check.html?from=null",
                    data=form_data,
                    headers=ajax_headers,
                )
                # EdgeOne / CDN transient origin errors (502/503/504/520-526) -> retry cleanly
                if resp.status_code in (502, 503, 504, 520, 521, 522, 523, 524, 525, 526) and attempt < 2:
                    time.sleep(1.2 * (attempt + 1))
                    continue
                break
            assert resp is not None
            if resp.status_code in (502, 503, 504, 520, 521, 522, 523, 524, 525, 526):
                raise BugkuError(
                    f"Bugku 节点/CDN 临时异常（HTTP {resp.status_code}），请 2 秒后重试，或切到「粘贴 Cookie」登录。"
                )
            try:
                payload = resp.json()
            except Exception as exc:
                raise BugkuError(
                    f"登录接口返回非 JSON（HTTP {resp.status_code}）: {resp.text[:200]}"
                ) from exc

            if payload.get("code") != 1:
                return {
                    "authenticated": False,
                    "username": None,
                    "message": str(payload.get("msg") or "登录失败，请检查账号、密码或验证码"),
                }

            # Follow Bugku's post-login redirect URL inside the same session so cookies finalize cleanly
            redir_url = str(payload.get("url") or "").strip()
            if redir_url and redir_url.startswith("/"):
                try:
                    tmp.get(redir_url)
                except Exception:
                    pass
            # Also visit challenges page inside the same login client to verify immediately & get fresh CSRF
            verify_resp = tmp.get(f"/challenges/index/gid/{self.config.gid}.html")

            merged: dict[str, str] = {}
            for c in tmp.cookies.jar:
                if c.value is not None and c.value != "deleted":
                    merged[c.name] = c.value
            for k, v in session_cookies.items():
                if k not in merged and v and v != "deleted":
                    merged[k] = v

        # Atomically replace auth.json under _http_lock and bump auth_version so no sibling worker can clobber it
        with self._http_lock():
            disk = load_auth_data(self.config.auth_path)
            new_ver = int(disk.get("auth_version") or 0) + 1
            self._auth_version = new_ver
            self._cookies = merged
            self._client.cookies.clear()
            for k, v in merged.items():
                self._client.cookies.set(k, v, domain="ctf.bugku.com", path="/")
            save_auth_data(
                self.config.auth_path,
                {"cookies": merged, "auth_version": new_ver, "updated_at": time.time()},
            )

        # Verify login status directly from verify_resp (and sync meta ONLY if actually authenticated!)
        check = self._parse_auth_from_html(verify_resp.text, fallback_username=username.strip())
        check["login_msg"] = str(payload.get("msg") or "登录成功")
        return check

    def set_cookie_header(self, cookie_str: str) -> dict[str, Any]:
        parsed = parse_cookie_header(cookie_str)
        if not parsed:
            raise BugkuError("未能从输入中解析出任何 Cookie 键值对。")
        with self._http_lock():
            disk = load_auth_data(self.config.auth_path)
            new_ver = int(disk.get("auth_version") or 0) + 1
            self._auth_version = new_ver
            self._cookies = parsed
            self._client.cookies.clear()
            for k, v in parsed.items():
                self._client.cookies.set(k, v, domain="ctf.bugku.com", path="/")
            save_auth_data(
                self.config.auth_path,
                {"cookies": parsed, "auth_version": new_ver, "updated_at": time.time()},
            )
        return self.check_auth()

    def _parse_auth_from_html(
        self, html: str, *, fallback_username: str | None = None
    ) -> dict[str, Any]:
        soup = BeautifulSoup(html, "lxml")
        header_right = soup.select_one(".header-body-right")
        if header_right is not None:
            has_login_btn = header_right.select_one("a[href*='/login.html']") is not None
            has_reg_btn = header_right.select_one("a[href*='/reg.html']") is not None
            if has_login_btn or has_reg_btn:
                if self.db is not None:
                    self.db.set_meta("auth_verified", "0")
                    self.db.set_meta("account_username", "")
                return {
                    "authenticated": False,
                    "username": None,
                    "message": "当前未登录（登录态已过期或 Cookie 无效）",
                }
            # Logged in! Extract real display name (ignoring generic avatar/logo alt text)
            username = None
            for sel in [
                "a[data-sidebar-target='#user-menu'] span",
                "a[href*='/user/info']",
                ".dropdown-menu .dropdown-header",
                ".dropdown-menu h6",
                ".dropdown-menu .text-center",
                "figure.avatar[title]",
            ]:
                el = header_right.select_one(sel)
                if el:
                    txt = (el.get_text(" ", strip=True) or el.get("title") or "").strip()
                    if (
                        txt
                        and txt.lower() not in ("avatar", "logo", "user")
                        and txt not in ("夜间模式", "日间模式", "退出", "退出登录", "登录", "注册", "个人中心")
                        and len(txt) <= 64
                    ):
                        username = txt
                        break
            cached_name = self.db.get_meta("account_username") if self.db else None
            if cached_name and cached_name.lower() in ("avatar", "logo", "user"):
                cached_name = None
            resolved_name = username or fallback_username or cached_name or "(已登录)"
            if self.db is not None:
                self.db.set_meta("auth_verified", "1")
                self.db.set_meta("account_username", resolved_name)
            return {
                "authenticated": True,
                "username": resolved_name,
                "message": "登录态有效",
            }

        if soup.select_one("a[href*='logout']") is not None:
            cached_name = self.db.get_meta("account_username") if self.db else None
            resolved_name = fallback_username or (
                cached_name if cached_name and cached_name.lower() not in ("avatar", "logo", "user") else None
            ) or "(已登录)"
            if self.db is not None:
                self.db.set_meta("auth_verified", "1")
                self.db.set_meta("account_username", resolved_name)
            return {
                "authenticated": True,
                "username": resolved_name,
                "message": "登录态有效",
            }
        if self.db is not None:
            self.db.set_meta("auth_verified", "0")
        return {
            "authenticated": False,
            "username": None,
            "message": "未能确认登录状态，请重新登录",
        }

    def check_auth(self) -> dict[str, Any]:
        self._load_cookies()
        if not self._cookies:
            if self.db is not None:
                self.db.set_meta("auth_verified", "0")
                self.db.set_meta("account_username", "")
            return {"authenticated": False, "username": None, "message": "未登录（未配置凭据）"}
        resp = self._get(f"/challenges/index/gid/{self.config.gid}.html", follow_redirects=True)
        if resp.status_code != 200 or "/login" in str(resp.url):
            if self.db is not None:
                self.db.set_meta("auth_verified", "0")
            return {
                "authenticated": False,
                "username": None,
                "message": f"登录态无效或已过期（HTTP {resp.status_code}）",
            }
        return self._parse_auth_from_html(resp.text)

    # ---- Challenge List & Sync ----

    def fetch_list_page(
        self,
        *,
        page: int = 1,
        gid: int | None = None,
        tid: int | None = None,
        tag_id: int | None = None,
        status: int | None = None,
    ) -> ListPageResult:
        g = gid or self.config.gid
        parts = [f"/challenges/index/gid/{g}"]
        if tid is not None:
            parts.append(f"tid/{tid}")
        if tag_id is not None:
            parts.append(f"tag/{tag_id}")
        if status is not None:
            parts.append(f"status/{status}")
        path = "/".join(parts) + ".html"
        resp = self._get(path, params={"page": page} if page > 1 else None)
        return parse_challenge_list_html(resp.text, base_url=self.config.base_url)

    def fetch_solved_challenge_ids(
        self,
        *,
        gid: int | None = None,
        tid: int | None = None,
        tag_id: int | None = None,
    ) -> set[int]:
        """Fetch all challenge IDs solved by the authenticated account using status/1."""
        solved: set[int] = set()
        first = self.fetch_list_page(page=1, gid=gid, tid=tid, tag_id=tag_id, status=1)
        for c in first.cards:
            solved.add(c.id)
        for p in range(2, first.max_page + 1):
            res = self.fetch_list_page(page=p, gid=gid, tid=tid, tag_id=tag_id, status=1)
            for c in res.cards:
                solved.add(c.id)
        return solved

    # ---- Challenge Detail ----

    def fetch_challenge_detail(self, challenge_id: int) -> ChallengeDetail:
        resp = self._get(f"/challenges/detail/id/{challenge_id}.html")
        if resp.status_code == 404:
            raise BugkuError(f"题目 #{challenge_id} 不存在（HTTP 404）。")
        return parse_challenge_detail_html(resp.text, challenge_id, base_url=self.config.base_url)

    # ---- Dynamic Scene ----

    def create_scene(self, challenge_id: int) -> dict[str, Any]:
        return self._ajax(
            "GET",
            f"/challenges/createScene/id/{challenge_id}.html",
            referer=f"/challenges/detail/id/{challenge_id}.html",
        )

    def delete_scene(self, challenge_id: int) -> dict[str, Any]:
        return self._ajax(
            "GET",
            f"/challenges/delScene/id/{challenge_id}.html",
            referer=f"/challenges/detail/id/{challenge_id}.html",
        )

    def delay_scene(self, challenge_id: int, seconds: int = 3600) -> dict[str, Any]:
        return self._ajax(
            "POST",
            f"/challenges/delayScene/id/{challenge_id}.html",
            data={"time": str(seconds)},
            referer=f"/challenges/detail/id/{challenge_id}.html",
        )

    # ---- Flag Submission ----

    def submit_flag(self, challenge_id: int, flag: str) -> dict[str, Any]:
        return self._ajax(
            "POST",
            "/challenges/checkFlag.html",
            data={"id": str(challenge_id), "flag": flag},
            referer=f"/challenges/detail/id/{challenge_id}.html",
        )

    # ---- Attachment Download (Lock-free streaming + .part atomic staging + Range resume) ----

    def download_attachment(
        self,
        url: str,
        dest_dir: Path,
        *,
        max_retries: int = 3,
        read_timeout_sec: float = 20.0,
    ) -> Path:
        """Download attachment WITHOUT holding _http_lock during body streaming.

        Uses atomic `.part` staging, `Content-Length` verification, and HTTP `Range` resume on
        mid-stream disconnects so slow/large files never block parallel subagents or leave truncated files.
        """
        dest_dir.mkdir(parents=True, exist_ok=True)
        # Snapshot latest cookies briefly (do NOT hold _http_lock during multi-second file transfer!)
        with self._http_lock(timeout_sec=5.0):
            self._reload_cookies_into_client()
            cookie_snapshot = dict(self._cookies)

        jar = httpx.Cookies()
        for k, v in cookie_snapshot.items():
            jar.set(k, v, domain="ctf.bugku.com", path="/")

        timeout = httpx.Timeout(connect=15.0, read=read_timeout_sec, write=15.0, pool=15.0)
        part_path: Path | None = None
        target_path: Path | None = None
        expected_total: int | None = None
        last_err: Exception | None = None

        with httpx.Client(
            base_url=self.config.base_url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
                "Referer": urljoin(self.config.base_url, "/challenges/index/gid/2.html"),
            },
            cookies=jar,
            follow_redirects=True,
            timeout=timeout,
        ) as dl_client:
            for attempt in range(max_retries):
                req_headers: dict[str, str] = {}
                existing_bytes = part_path.stat().st_size if (part_path and part_path.exists()) else 0
                if existing_bytes > 0:
                    req_headers["Range"] = f"bytes={existing_bytes}-"
                try:
                    with dl_client.stream("GET", url, headers=req_headers) as resp:
                        if resp.status_code == 416 and part_path and target_path and part_path.exists():
                            # Range already complete
                            os.replace(part_path, target_path)
                            return target_path
                        if resp.status_code >= 400:
                            raise BugkuError(f"下载附件失败（HTTP {resp.status_code}）: {url}")

                        final_url = str(resp.url)
                        final_lower = final_url.lower()
                        for dom in CLOUD_DRIVE_DOMAINS:
                            if dom in final_lower:
                                raise CloudDriveRequiredError(f"附件重定向到外部网盘（{dom}），自动跳过")
                        ctype = resp.headers.get("content-type", "").lower()
                        if "text/html" in ctype:
                            if "/login" in final_lower:
                                raise AuthRequiredError("下载附件需要登录，请先登录 Bugku。")
                            preview_bytes = b""
                            for chunk in resp.iter_bytes():
                                preview_bytes += chunk
                                if len(preview_bytes) >= 16384:
                                    break
                            preview_text = preview_bytes.decode("utf-8", "ignore")
                            pan_reason = detect_cloud_drive(description=preview_text)
                            if pan_reason:
                                raise CloudDriveRequiredError(pan_reason)
                            raise BugkuError(
                                f"附件下载返回 HTML 页面而非文件（可能已失效或需手动下载）: {final_url}"
                            )

                        # Determine canonical filename on first response
                        if target_path is None:
                            filename = None
                            cd = resp.headers.get("content-disposition", "")
                            m_star = re.search(r"filename\*\s*=\s*UTF-8''([^;\r\n]+)", cd, re.I)
                            if m_star:
                                filename = unquote(m_star.group(1)).strip().strip('"')
                            else:
                                m_fn = re.search(r'filename\s*=\s*"?([^";\r\n]+)"?', cd, re.I)
                                if m_fn:
                                    filename = unquote(m_fn.group(1)).strip().strip('"')
                            if not filename:
                                tail = Path(unquote(resp.url.path)).name
                                filename = tail or "attachment.bin"
                            filename = (
                                re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", filename).strip(" .")
                                or "attachment.bin"
                            )
                            target_path = dest_dir / filename
                            part_path = dest_dir / f"{filename}.part"

                        # Compute expected total length & open mode (append on 206, truncate on 200)
                        is_partial = resp.status_code == 206 and existing_bytes > 0
                        if is_partial:
                            cr = resp.headers.get("content-range", "")
                            m_tot = re.search(r"/(\d+)$", cr)
                            if m_tot:
                                expected_total = int(m_tot.group(1))
                        else:
                            cl = resp.headers.get("content-length")
                            if cl and cl.isdigit():
                                expected_total = int(cl)

                        assert part_path is not None
                        mode = "ab" if is_partial else "wb"
                        with part_path.open(mode) as fp:
                            for chunk in resp.iter_bytes(chunk_size=65536):
                                if chunk:
                                    fp.write(chunk)

                    # Verify completeness before atomic rename
                    actual_size = part_path.stat().st_size if part_path.exists() else 0
                    if expected_total is not None and actual_size < expected_total:
                        raise httpx.RemoteProtocolError(
                            f"附件未下载完整（已收到 {actual_size}/{expected_total} 字节）"
                        )
                    os.replace(part_path, target_path)
                    return target_path
                except (CloudDriveRequiredError, AuthRequiredError):
                    if part_path and part_path.exists():
                        part_path.unlink(missing_ok=True)
                    raise
                except (httpx.RemoteProtocolError, httpx.ReadTimeout, httpx.TransportError, OSError) as exc:
                    last_err = exc
                    if attempt + 1 < max_retries:
                        time.sleep(1.0 * (attempt + 1))
                        continue
                    # Do NOT leave truncated file as target_path; clean up .part on final failure
                    if part_path and part_path.exists():
                        part_path.unlink(missing_ok=True)
                    raise BugkuError(f"下载附件中断（已重试 {max_retries} 次）：{exc}") from exc

        raise BugkuError(f"下载附件失败：{last_err}")
