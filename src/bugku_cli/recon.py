"""Fast 2-second zero-token static & single-GET auto-recon for CTF challenges.

Runs automatically inside `bugku start` / `bugku next --start` after attachment extraction
and scene startup, writing a compact `RECON.md` inside the workspace and returning
a structured summary directly in the CLI JSON payload so AI agents skip 3-5 turns
of boilerplate reconnaissance.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import struct
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any

import httpx


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_WSL_CACHE: dict[str, Any] | None = None
_WSL_PROBE_TOOLS = (
    "file", "strings", "readelf", "objdump", "gdb", "r2", "radare2",
    "exiftool", "binwalk", "tshark", "7z", "steghide", "zsteg", "checksec", "python3",
)


def is_junk_path(path_or_name: Path | str) -> bool:
    """Return True for macOS AppleDouble / VCS / temporary junk paths that pollute recon."""
    s = str(path_or_name).replace("\\", "/")
    parts = [seg for seg in s.split("/") if seg]
    for seg in parts:
        low = seg.lower()
        if low in {"__macosx", ".git", ".ds_store", "thumbs.db"}:
            return True
    name = parts[-1] if parts else s
    if name.startswith("._") or name.endswith(".part"):
        return True
    return False


def _looks_like_text(raw: bytes) -> bool:
    """Return True if raw bytes are clean text without NUL or excessive binary control bytes."""
    if not raw:
        return False
    sample = raw[:2048]
    if b"\x00" in sample:
        return False
    # Reject AppleDouble magic (00 05 16 07) or binary headers
    if sample.startswith((b"\x00\x05\x16\x07", b"\x05\x16\x07\x02", b"\x89PNG", b"\xff\xd8\xff", b"PK\x03\x04", b"\x7fELF", b"MZ")):
        return False
    bad = sum(1 for b in sample if b < 32 and b not in (9, 10, 13))
    return (bad / len(sample)) < 0.05


def win_to_wsl_path(path: Path | str) -> str | None:
    """Convert a Windows drive path like `C:\\foo\\bar` to `/mnt/c/foo/bar` for WSL commands."""
    s = str(path).replace("\\", "/")
    m = re.match(r"^([A-Za-z]):/(.*)$", s)
    if not m:
        return None
    return f"/mnt/{m.group(1).lower()}/{m.group(2)}"


def detect_wsl_tools(*, force_refresh: bool = False) -> dict[str, Any]:
    """Safely detect installed WSL Linux distros & available native CTF tools (cached, <3s, safe when WSL is absent)."""
    global _WSL_CACHE
    if _WSL_CACHE is not None and not force_refresh:
        return _WSL_CACHE

    empty: dict[str, Any] = {
        "available": False,
        "distros": [],
        "tools": [],
        "missing": list(_WSL_PROBE_TOOLS),
        "hint": "本机未安装 WSL 发行版（可选）；请直接使用本机 Python 工具链（pyelftools/capstone/pwntools/scapy/exifread/oletools 等）。",
    }
    if os.name != "nt" or not shutil.which("wsl"):
        _WSL_CACHE = empty
        return empty

    try:
        p_list = subprocess.run(["wsl", "-l", "-q"], capture_output=True, timeout=2.5)
        if p_list.returncode != 0:
            _WSL_CACHE = empty
            return empty
        raw_out = p_list.stdout
        text = raw_out.decode("utf-16-le", errors="ignore") if b"\x00" in raw_out else raw_out.decode("utf-8", errors="ignore")
        distros = [
            ln.strip().lstrip("\ufeff")
            for ln in text.splitlines()
            if ln.strip() and not ln.strip().lower().startswith("docker-desktop")
        ]
        if not distros:
            _WSL_CACHE = empty
            return empty
    except Exception:
        _WSL_CACHE = empty
        return empty

    found: list[str] = []
    try:
        probe_cmd = "for t in " + " ".join(_WSL_PROBE_TOOLS) + '; do command -v "$t" >/dev/null 2>&1 && echo "$t"; done'
        p_tools = subprocess.run(["wsl", "-e", "bash", "-lc", probe_cmd], capture_output=True, text=True, timeout=4.0)
        if p_tools.returncode == 0:
            found = [ln.strip() for ln in p_tools.stdout.splitlines() if ln.strip() in _WSL_PROBE_TOOLS]
    except Exception:
        pass

    missing = [t for t in _WSL_PROBE_TOOLS if t not in found]
    res: dict[str, Any] = {
        "available": True,
        "distros": distros,
        "tools": found,
        "missing": missing,
        "hint": (
            f"检测到 WSL Linux 发行版 ({', '.join(distros)})！可直接用 `wsl <命令>` 调用原生 Linux 工具"
            + (f"（已就绪: {', '.join(found)}）" if found else "（建议在 WSL 内安装 binutils/gdb/exiftool/binwalk/tshark/p7zip-full）")
        ),
    }
    _WSL_CACHE = res
    return res


def sanitize_text(value: Any) -> Any:
    """Strip lone UTF-16 surrogates & NUL bytes recursively so malformed CTF filenames never crash JSON/LLM APIs."""
    if isinstance(value, str):
        return _SURROGATE_RE.sub("\ufffd", value).replace("\x00", "")
    if isinstance(value, list):
        return [sanitize_text(v) for v in value]
    if isinstance(value, dict):
        return {sanitize_text(k): sanitize_text(v) for k, v in value.items()}
    return value


def get_category_playbook(category: str) -> list[str]:
    """Concise, high-leverage per-category CTF checklist (inspired by Excalibur skills & BoxPwnr)."""
    c = (category or "").lower()
    base_rule = "【3次验证换假设铁律】同一思路连续失败3次，禁止死磕，立刻记录笔记换全新假设或 defer。"
    if any(k in c for k in ("crypto", "密码")):
        return [
            "优先检查参数规模与数学弱点：RSA(低指数/共模/Wiener/Fermat/已知高位Coppersmith/Pollard p-1)、ECC(奇异/光滑/Smart攻击)、格(LLL/CVP)、PRNG/MT19937状态恢复。",
            "先读题面源码中的加密结构与可复用密钥/IV/Nonce（ECB块替换、CBC字节翻转/Padding Oracle、CTR/GCM Nonce重用）；加密ZIP先查注释/伪加密/ZipCrypto已知明文(bkcrack)。",
            "古典/编码混合先判熵值与字符集（Base家族/维吉尼亚/仿射/栅栏/摩斯），用 `kit rsa` / `kit decode` 或本地 sympy/gmpy2/z3/pycryptodome 秒解。",
            base_rule,
        ]
    if "web" in c:
        return [
            "先看 RECON.md 中的首屏指纹（Server/X-Powered-By/Cookie/HTML注释/前端JS源码），定位技术栈与路由。",
            "高命中漏洞优先级：源码/备份泄露 -> 认证逻辑/JWT伪造/越权 -> SQLi/SSTI/反序列化(PHP/Python pickle/Java)/原型链污染 -> SSRF/LFI/路径穿越/命令注入。",
            "仅针对题目动态靶机验证，严禁扫描比赛平台；用 Python requests 写可复现脚本。",
            base_rule,
        ]
    if any(k in c for k in ("pwn", "二进制")):
        return [
            "先用 RECON.md + pyelftools/capstone 查架构(32/64)、PIE/NX/Canary/RELRO 与 libc 版本线索。",
            "优先定位栈溢出(ret2text/ret2libc/ROP/栈迁移)、格式化字符串(任意读写)、堆利用(UAF/Tcache/Fastbin)或整数溢出。",
            "本地先构造最小崩溃/泄露 PoC，确认偏移与远程对齐后再打动态靶机（注意 env extend 续期）。",
            base_rule,
        ]
    if any(k in c for k in ("rev", "逆向")):
        return [
            "先判文件类型（ELF/PE/.pyc/APK/WASM/Go/Rust/UPX加壳），查明文字符串与关键校验函数交叉引用。",
            "静态算法逆向优先识别魔改 Base64/RC4/TEA/XTEA/XXTEA/AES/SM4 与自实现 VM，能用 z3-solver 符号约束求解绝不手推。",
            "若是 .pyc/JS/C#/APK 优先反编译还原可读源码（JS packer 可直接试 `kit decode`），对照加密逻辑写逆向脚本验证。",
            base_rule,
        ]
    if any(k in c for k in ("forensic", "取证", "应急", "流量", "pcap")):
        return [
            "流量包(PCAP/PCAPNG)优先追踪 HTTP 导出对象、WebShell 通信(冰蝎/哥斯拉/蚁剑)、FTP/SMTP/ICMP/DNS 隐蔽信道与 TLS 密钥日志。",
            "Windows/Linux 磁盘与日志取证优先查 `$MFT` (`$SI` vs `$FN` 时间戳篡改)、`$LogFile`、EVTX、注册表/进程/PowerShell 编码命令。",
            "Office/PDF/压缩包文档用 openpyxl/python-docx/oletools/pypdf 检查隐藏表、宏代码、批注、元数据与嵌入对象。",
            base_rule,
        ]
    return [
        "先查 RECON.md 真实文件头/伪后缀/尾藏ZIP/PNG IEND后附加数据/ZIP注释与加密方式/明文Base64线索。",
        "图片隐写依次查：文件尾附加/宽高CRC修复 -> EXIF/tEXt -> LSB/通道位平面(PIL/numpy) -> 盲水印/频域FFT/二维码反色补定位。",
        "音频/取证/压缩包依次查：频谱图/摩斯/DTMF/LSB -> `$MFT`/`$LogFile`/PCAP -> 伪加密/明文攻击/弱口令字典/CRC32爆破；嵌套编码用脚本自动剥洋葱。",
        base_rule,
    ]


MAGIC_SIGS: list[tuple[bytes, str, set[str]]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG image", {".png"}),
    (b"\xff\xd8\xff", "JPEG image", {".jpg", ".jpeg"}),
    (b"GIF87a", "GIF image", {".gif"}),
    (b"GIF89a", "GIF image", {".gif"}),
    (b"PK\x03\x04", "ZIP/OOXML archive", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"}),
    (b"PK\x05\x06", "Empty ZIP archive", {".zip"}),
    (b"Rar!\x1a\x07", "RAR archive", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7z archive", {".7z"}),
    (b"\x1f\x8b\x08", "GZIP archive", {".gz", ".tgz"}),
    (b"\x7fELF", "ELF executable/library", {"", ".elf", ".so", ".o", ".bin", ".out"}),
    (b"MZ", "PE/Windows executable", {".exe", ".dll", ".sys", ".bin"}),
    (b"%PDF-", "PDF document", {".pdf"}),
    (b"SQLite format 3\x00", "SQLite 3 database", {".db", ".sqlite", ".sqlite3"}),
    (b"\xd4\xc3\xb2\xa1", "PCAP capture (LE)", {".pcap", ".cap"}),
    (b"\xa1\xb2\xc3\xd4", "PCAP capture (BE)", {".pcap", ".cap"}),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG capture", {".pcapng", ".pcap"}),
    (b"RIFF", "RIFF/WAV/WebP media", {".wav", ".webp", ".avi"}),
    (b"fLaC", "FLAC audio", {".flac"}),
    (b"ID3", "MP3 audio", {".mp3"}),
    (b"\xca\xfe\xba\xbe", "Java class / Mach-O fat", {".class", ""}),
]

FLAG_PATTERNS = re.compile(
    r"(?:flag|ccb|dasctf|xctf|ctf|gwctf|moectf|cakectf|greyhats|umdctf)\{[A-Za-z0-9_\-!@#$%^&*+=.?/:;]{3,120}\}",
    re.I,
)
B64_CLUE_RE = re.compile(r"\b(?:ZmxhZ3|Y2Ni|REFTQ1RG|Q1RGe|RkxBR3)[A-Za-z0-9+/=]{8,140}")
TEXT_EXTS = {".py", ".c", ".cpp", ".h", ".php", ".js", ".ts", ".go", ".rs", ".java", ".rb", ".sh", ".sage", ".sol", ".txt", ".md", ".json", ".yaml", ".yml", ".xml", ".html", ".css", ".sql", ".ini", ".cfg", ".conf", ".dockerfile", ".pub", ".pem"}
CODE_PREVIEW_EXTS = {".py", ".c", ".cpp", ".java", ".php", ".js", ".go", ".sage", ".sol", ".sh", ".txt", ".sql", ".pub", ".pem", ".enc"}


def _detect_magic(head: bytes, suffix: str) -> tuple[str, bool]:
    for sig, label, ok_exts in MAGIC_SIGS:
        if head.startswith(sig):
            mismatch = bool(suffix) and suffix.lower() not in ok_exts
            return label, mismatch
    if _looks_like_text(head):
        return "Text / source", False
    return "Binary / unknown", False


def _describe_trailing_payload(tail: bytes) -> str:
    """Summarize trailing bytes (magic type or short printable ASCII preview)."""
    if not tail:
        return ""
    for sig, label, _ in MAGIC_SIGS:
        if tail.startswith(sig):
            return f"starts with {label}"
    # Check if an embedded magic sits near the start
    for sig, label, _ in MAGIC_SIGS[:7]:
        pos = tail.find(sig)
        if 0 < pos <= 64:
            return f"contains {label} at +{pos}B"
    sample = tail[:120]
    printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in sample).strip()
    if sum(1 for b in sample if 32 <= b <= 126) >= max(4, len(sample) // 2):
        return f'ASCII preview: "{printable[:80]}"'
    return f"head hex: {tail[:12].hex()}"


def _inspect_elf(head: bytes, data_sample: bytes) -> list[str]:
    notes: list[str] = []
    if len(head) >= 20:
        bits = "64-bit" if head[4] == 2 else ("32-bit" if head[4] == 1 else "?-bit")
        endian = "LE" if head[5] == 1 else "BE"
        etype = struct.unpack("<H" if endian == "LE" else ">H", head[16:18])[0]
        emach = struct.unpack("<H" if endian == "LE" else ">H", head[18:20])[0]
        arch = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS", 243: "RISC-V"}.get(emach, f"arch={emach}")
        pie = "PIE/DSO" if etype == 3 else ("NO-PIE" if etype == 2 else f"type={etype}")
        notes.append(f"ELF {bits} {arch} {endian} ({pie})")
    if b"__stack_chk_fail" in data_sample:
        notes.append("Canary: likely ON")
    if b"GNU_STACK" in data_sample or b"libc.so" in data_sample:
        m = re.search(rb"GLIBC_2\.\d+", data_sample)
        if m:
            notes.append(f"libc hint: {m.group(0).decode('ascii', 'ignore')}")
    return notes


def _inspect_png_bytes(raw: bytes) -> list[str]:
    notes: list[str] = []
    if len(raw) >= 24 and raw[12:16] == b"IHDR":
        w, h = struct.unpack(">II", raw[16:24])
        notes.append(f"PNG {w}x{h}")
    # Inspect lightweight tEXt chunks (ignoring Adobe XMP boilerplate)
    pos = 8
    text_clues: list[str] = []
    while pos + 12 <= len(raw):
        clen = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        cdata_start = pos + 8
        cdata_end = cdata_start + clen
        if cdata_end + 4 > len(raw):
            break
        if ctype == b"tEXt" and clen <= 1024:
            chunk_txt = raw[cdata_start:cdata_end].replace(b"\x00", b": ").decode("utf-8", errors="ignore")
            low = chunk_txt.lower()
            if "adobe" not in low and "xmp" not in low and chunk_txt.strip():
                text_clues.append(chunk_txt.strip()[:90])
        elif ctype == b"IEND":
            trail_start = cdata_end + 4
            if trail_start < len(raw):
                tail = raw[trail_start:]
                desc = _describe_trailing_payload(tail)
                notes.append(f"Trailing {len(tail)} bytes after IEND! ({desc})")
            break
        pos = cdata_end + 4
    if text_clues:
        notes.append("PNG tEXt: " + " | ".join(text_clues[:3]))
    if b"PK\x03\x04" in raw[8:]:
        notes.append("Embedded ZIP (PK\\x03\\x04) detected inside PNG!")
    return notes


def _inspect_png(path: Path, size: int) -> list[str]:
    try:
        if size <= 15 * 1024 * 1024:
            return _inspect_png_bytes(path.read_bytes())
        with open(path, "rb") as fh:
            hdr = fh.read(32)
        if len(hdr) >= 24 and hdr[12:16] == b"IHDR":
            w, h = struct.unpack(">II", hdr[16:24])
            return [f"PNG {w}x{h} (large file)"]
    except OSError:
        pass
    return []


def _inspect_zip(
    path: Path,
    rel: str,
    *,
    code_previews: list[dict[str, str]],
    instant_hits: list[str],
) -> list[str]:
    notes: list[str] = []
    try:
        with zipfile.ZipFile(path, "r") as zf:
            infos = [i for i in zf.infolist() if not is_junk_path(i.filename)]
            enc_infos = [i for i in infos if i.flag_bits & 0x1]
            names = [i.filename for i in infos[:8]]
            tag = ""
            if enc_infos:
                methods = {i.compress_type for i in enc_infos}
                enc_kind = "WinZip AES" if 99 in methods else "ZipCrypto"
                tag = f" [ENCRYPTED: {enc_kind}]"
            notes.append(f"ZIP {len(infos)} entries{tag}" + (f": {', '.join(names)}" if names else ""))

            # Archive-level comment
            if zf.comment:
                cmt = zf.comment.decode("utf-8", errors="ignore").strip()[:120]
                if cmt:
                    notes.append(f'ZIP comment: "{cmt}"')

            # Entry comments & encryption/compression metadata
            entry_comments = []
            for info in infos[:10]:
                if info.comment:
                    ec = info.comment.decode("utf-8", errors="ignore").strip()[:60]
                    if ec:
                        entry_comments.append(f'{info.filename}="{ec}"')
            if entry_comments:
                notes.append("Entry comments: " + ", ".join(entry_comments[:4]))

            if enc_infos:
                meta_parts = []
                for info in enc_infos[:4]:
                    mode = "STORED" if info.compress_type == 0 else (f"AES(99)" if info.compress_type == 99 else f"DEF({info.compress_type})")
                    meta_parts.append(f"{info.filename}({mode}, {info.compress_size}B/{info.file_size}B, crc=0x{info.CRC:08x}, bits=0x{info.flag_bits:x})")
                notes.append("Encrypted details: " + "; ".join(meta_parts))
            else:
                # Unencrypted ZIP: peek small text/source & PNG entries in-memory without touching disk
                peeked = 0
                for info in infos:
                    if info.is_dir() or peeked >= 5:
                        continue
                    if info.file_size > 10 * 1024 * 1024:
                        continue
                    member_suffix = Path(info.filename).suffix.lower()
                    try:
                        data = zf.read(info)
                    except Exception:
                        continue
                    peeked += 1
                    if data.startswith(b"\x89PNG\r\n\x1a\n"):
                        png_notes = _inspect_png_bytes(data)
                        if png_notes:
                            notes.append(f"{info.filename}: {'; '.join(png_notes)}")
                    elif info.file_size <= 64 * 1024 and _looks_like_text(data):
                        txt = data.decode("utf-8", errors="ignore")
                        for m in FLAG_PATTERNS.findall(txt)[:3]:
                            hit = f"{rel} -> {info.filename}: {m}"
                            if hit not in instant_hits:
                                instant_hits.append(hit)
                        for m in B64_CLUE_RE.findall(txt)[:2]:
                            hit = f"{rel} -> {info.filename} (base64 clue): {m[:64]}"
                            if hit not in instant_hits:
                                instant_hits.append(hit)
                        if (
                            len(code_previews) < 3
                            and info.file_size <= 6144
                            and (member_suffix in CODE_PREVIEW_EXTS or _looks_like_text(data))
                            and not info.filename.lower().endswith(".json")
                        ):
                            code_previews.append({"file": f"{rel} -> {info.filename}", "content": txt.strip()[:2500]})
    except Exception:
        pass
    return notes


def _inspect_pcap_fast(path: Path, size: int) -> list[str]:
    """Ultra-fast byte-level PCAP/PCAPNG clue extraction (no heavy scapy import latency)."""
    if size > 15 * 1024 * 1024:
        return [f"Large capture ({size // (1024 * 1024)} MB) — analyze with scapy/tshark"]
    notes: list[str] = []
    try:
        raw = path.read_bytes()
        http_reqs = re.findall(rb"(?:GET|POST|PUT|DELETE) ([^\r\n ]{1,120}) HTTP/1\.", raw)
        if http_reqs:
            uniq = list(dict.fromkeys(r.decode("ascii", "ignore") for r in http_reqs))[:10]
            notes.append("HTTP paths: " + ", ".join(uniq))
        hosts = re.findall(rb"Host: ([A-Za-z0-9._:\-]{1,80})", raw)
        if hosts:
            uniq_h = list(dict.fromkeys(h.decode("ascii", "ignore") for h in hosts))[:5]
            notes.append("HTTP Hosts: " + ", ".join(uniq_h))
        fnames = re.findall(rb'filename="([^"\r\n]{1,80})"', raw)
        if fnames:
            uniq_f = list(dict.fromkeys(f.decode("utf-8", "ignore") for f in fnames))[:8]
            notes.append("Transferred filenames: " + ", ".join(uniq_f))
    except OSError:
        pass
    return notes


def _probe_web_homepage(target_url: str) -> dict[str, Any] | None:
    """Single polite GET to target root (strictly NO scanning or fuzzing)."""
    if not target_url or not target_url.startswith(("http://", "https://")):
        return None
    try:
        with httpx.Client(timeout=httpx.Timeout(4.0, connect=2.5), follow_redirects=True, verify=False) as hc:
            resp = hc.get(target_url)
            body = resp.text[:8192]
            title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            comments = [c.strip()[:160] for c in re.findall(r"<!--(.*?)-->", body, re.S) if c.strip()][:5]
            forms = re.findall(r"<form[^>]*>", body, re.I)[:4]
            scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body, re.I)[:6]
            cookies = list(resp.cookies.keys())
            flag_hits = list(dict.fromkeys(FLAG_PATTERNS.findall(body)))[:4]
            return {
                "url": str(resp.url),
                "status_code": resp.status_code,
                "server": resp.headers.get("server"),
                "powered_by": resp.headers.get("x-powered-by"),
                "content_type": resp.headers.get("content-type"),
                "cookies": cookies,
                "title": re.sub(r"\s+", " ", title_m.group(1)).strip()[:100] if title_m else None,
                "html_comments": comments,
                "forms_count": len(forms),
                "scripts": scripts,
                "flag_hits": flag_hits,
            }
    except Exception as exc:
        return {"url": target_url, "error": str(exc)[:140]}


def run_auto_recon(
    workspace_dir: Path,
    *,
    target_url: str | None = None,
    max_sec: float = 2.5,
) -> dict[str, Any]:
    """Run bounded 2-second static + single-GET recon and write `RECON.md` inside workspace."""
    t0 = time.time()
    deadline = t0 + max_sec
    files_info: list[dict[str, Any]] = []
    instant_hits: list[str] = []
    code_previews: list[dict[str, str]] = []
    summary_lines: list[str] = []

    skip_names = {"challenge.md", "challenge.json", "readme.md", "recon.md"}
    candidates: list[Path] = []
    if workspace_dir.is_dir():
        for p in sorted(workspace_dir.rglob("*")):
            if not p.is_file():
                continue
            rel_check = str(p.relative_to(workspace_dir)).replace("\\", "/")
            if p.name.lower() in skip_names or is_junk_path(rel_check):
                continue
            candidates.append(p)
            if len(candidates) >= 24:
                break

    for p in candidates:
        if time.time() >= deadline:
            summary_lines.append("Recon budget reached (2.5s); remaining files skipped.")
            break
        rel = str(p.relative_to(workspace_dir)).replace("\\", "/")
        try:
            size = p.stat().st_size
            with open(p, "rb") as fh:
                head = fh.read(512)
        except OSError:
            continue

        magic_type, mismatch = _detect_magic(head, p.suffix)
        notes: list[str] = []
        if mismatch:
            notes.append(f"EXTENSION MISMATCH! Suffix `{p.suffix}` vs real `{magic_type}`")

        if magic_type == "PNG image":
            notes.extend(_inspect_png(p, size))
        elif magic_type == "JPEG image" and size <= 15 * 1024 * 1024:
            try:
                raw_j = p.read_bytes()
                if b"PK\x03\x04" in raw_j[16:]:
                    notes.append("Embedded ZIP (PK\\x03\\x04) detected inside JPEG!")
                eoi = raw_j.rfind(b"\xff\xd9")
                if eoi != -1 and (eoi + 2) < len(raw_j):
                    tail = raw_j[eoi + 2 :]
                    notes.append(f"Trailing {len(tail)} bytes after JPEG EOI! ({_describe_trailing_payload(tail)})")
            except OSError:
                pass
        elif "ZIP" in magic_type and p.suffix.lower() == ".zip":
            notes.extend(_inspect_zip(p, rel, code_previews=code_previews, instant_hits=instant_hits))
        elif magic_type.startswith("ELF"):
            try:
                sample = p.read_bytes()[:1024 * 1024]
                notes.extend(_inspect_elf(head, sample))
            except OSError:
                pass
        elif "PCAP" in magic_type:
            notes.extend(_inspect_pcap_fast(p, size))

        # Scan text or small binary for instant flag / base64 clues
        if size <= 1024 * 1024:
            try:
                raw = p.read_bytes()
                text = raw.decode("utf-8", errors="ignore")
                for m in FLAG_PATTERNS.findall(text)[:4]:
                    hit = f"{rel}: {m}"
                    if hit not in instant_hits:
                        instant_hits.append(hit)
                for m in B64_CLUE_RE.findall(text)[:2]:
                    hit = f"{rel} (base64 clue): {m[:64]}"
                    if hit not in instant_hits:
                        instant_hits.append(hit)
                if (
                    len(code_previews) < 3
                    and size <= 6144
                    and _looks_like_text(raw)
                    and (p.suffix.lower() in CODE_PREVIEW_EXTS or magic_type == "Text / source")
                    and not rel.endswith(".json")
                ):
                    code_previews.append({"file": rel, "content": text.strip()[:2500]})
            except OSError:
                pass

        entry = {"file": rel, "size": size, "type": magic_type, "mismatch": mismatch, "notes": notes}
        files_info.append(entry)
        note_str = f" — {'; '.join(notes)}" if notes else ""
        summary_lines.append(f"- `{rel}` ({size} B, {magic_type}){note_str}")

    web_probe: dict[str, Any] | None = None
    if target_url and target_url.startswith(("http://", "https://")) and time.time() < deadline + 1.5:
        web_probe = _probe_web_homepage(target_url)
        if web_probe and not web_probe.get("error"):
            parts = [f"HTTP {web_probe['status_code']}"]
            if web_probe.get("server"):
                parts.append(f"Server: {web_probe['server']}")
            if web_probe.get("powered_by"):
                parts.append(f"X-Powered-By: {web_probe['powered_by']}")
            if web_probe.get("title"):
                parts.append(f"Title: {web_probe['title']}")
            if web_probe.get("cookies"):
                parts.append(f"Cookies: {', '.join(web_probe['cookies'])}")
            summary_lines.append(f"- Web Homepage ({web_probe['url']}): " + " | ".join(parts))
            for fh_hit in web_probe.get("flag_hits") or []:
                instant_hits.append(f"web-homepage: {fh_hit}")

    # Write compact RECON.md to workspace (strictly sanitized text)
    md = [
        "# Auto-Recon Report (Zero-Token 2s Pre-Scan)",
        "",
        f"- Elapsed: `{round(time.time() - t0, 2)}s` | Files scanned: `{len(files_info)}`",
        "",
    ]
    if instant_hits:
        md.extend(["## Instant Clues / Flag Hits", ""])
        for h in instant_hits:
            md.append(f"- `{h}`")
        md.append("")
    if summary_lines:
        md.extend(["## File & Target Fingerprints", ""])
        md.extend(summary_lines)
        md.append("")
    if web_probe:
        md.extend(["## Web Homepage Fingerprint", ""])
        if web_probe.get("html_comments"):
            md.append("HTML Comments:")
            for c in web_probe["html_comments"]:
                md.append(f"- `{c}`")
        if web_probe.get("scripts"):
            md.append(f"Scripts: {', '.join(web_probe['scripts'])}")
        md.append("")
    if code_previews:
        md.extend(["## Small Source Previews", ""])
        for cp in code_previews:
            md.extend([f"### `{cp['file']}`", "", "```", cp["content"], "```", ""])

    wsl_info = detect_wsl_tools()
    wsl_ws_path = win_to_wsl_path(workspace_dir) if wsl_info.get("available") else None
    if wsl_info.get("available"):
        md.extend(
            [
                "## WSL Linux Toolchain Ready",
                "",
                f"- Distros: `{', '.join(wsl_info.get('distros') or [])}`",
                f"- WSL Workspace Path: `{wsl_ws_path or workspace_dir}`",
                f"- Available Tools: `{', '.join(wsl_info.get('tools') or []) or 'none probed'}`",
                "",
            ]
        )

    recon_path = workspace_dir / "RECON.md"
    try:
        recon_path.write_text(sanitize_text("\n".join(md)), encoding="utf-8")
    except OSError:
        pass

    return sanitize_text(
        {
            "recon_path": str(recon_path),
            "elapsed_sec": round(time.time() - t0, 2),
            "files_scanned": len(files_info),
            "instant_hits": instant_hits,
            "summary_lines": summary_lines[:20],
            "web_probe": web_probe,
            "code_previews": code_previews,
            "wsl": {
                "available": bool(wsl_info.get("available")),
                "workspace_path": wsl_ws_path,
                "tools": wsl_info.get("tools") or [],
            }
            if wsl_info.get("available")
            else None,
        }
    )
