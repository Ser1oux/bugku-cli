"""Built-in zero-dependency CTF solver utilities bundled directly inside `bugku.exe`.

Gives every user (even on a clean Windows PC with no Python packages, WSL, or Kali)
instant access to:
1. `decode_onion`: Multi-layer Misc/Classical decoder (inspired by Ciphey / Ares)
2. `attack_rsa`: 10-in-1 pure-Python RSA attacker (inspired by RsaCtfTool / jvdsn/crypto-attacks)
3. `inspect_binary_strings`: Cross-platform `strings` + crypto constant fingerprint + embedded ZIP carver
4. `setup_env`: One-command optional bootstrapper for Python CTF libs & jvdsn/crypto-attacks
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import math
import re
import shutil
import subprocess
import time
import urllib.parse
import zipfile
import zlib
from pathlib import Path
from typing import Any

import httpx

from .recon import FLAG_PATTERNS, sanitize_text


# ---- 1. Multi-layer Onion Decoder (Ciphey / Ares inspired) ----

MORSE_MAP = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9", "..--.-": "_", "-.--.": "{", "-.--.-": "}",
}
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _is_printable_text(b: bytes) -> bool:
    if not b:
        return False
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return False
    good = sum(1 for ch in s if ch in "\t\r\n" or 32 <= ord(ch) <= 126 or ord(ch) >= 0x4E00)
    return (good / len(s)) >= 0.90


def _caesar(text: str, shift: int) -> str:
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _try_base58_decode(s: str) -> bytes | None:
    if len(s) < 8 or any(c not in BASE58_ALPHABET for c in s):
        return None
    n = 0
    for c in s:
        n = n * 58 + BASE58_ALPHABET.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def _try_single_step(text: str) -> list[tuple[str, str]]:
    """Return candidate (method, decoded_text) transitions for one onion layer."""
    s = text.strip()
    if not s:
        return []
    cands: list[tuple[str, str]] = []

    # 1. URL decode
    if "%" in s and re.search(r"%[0-9A-Fa-f]{2}", s):
        u = urllib.parse.unquote(s)
        if u != s:
            cands.append(("url", u))

    # 2. HTML entities
    if "&" in s and ";" in s:
        h = html.unescape(s)
        if h != s:
            cands.append(("html", h))

    # 3. Unicode escapes \uXXXX / \xXX
    if "\\u" in s or "\\x" in s:
        try:
            ue = codecs.decode(s, "unicode_escape")
            if ue != s:
                cands.append(("unicode_escape", ue))
        except Exception:
            pass

    compact = re.sub(r"\s+", "", s)

    # 4. Binary string (01001000 ...)
    if len(compact) >= 16 and len(compact) % 8 == 0 and set(compact) <= {"0", "1"}:
        b = bytes(int(compact[i : i + 8], 2) for i in range(0, len(compact), 8))
        if _is_printable_text(b):
            cands.append(("binary_8bit", b.decode("utf-8")))

    # 5. Hex
    hex_clean = compact[2:] if compact.lower().startswith("0x") else compact
    if len(hex_clean) >= 8 and len(hex_clean) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hex_clean):
        try:
            b = bytes.fromhex(hex_clean)
            if _is_printable_text(b):
                cands.append(("hex", b.decode("utf-8")))
            elif b.startswith((b"\x78\x9c", b"\x78\x01", b"\x78\xda")):
                dec = zlib.decompress(b)
                if _is_printable_text(dec):
                    cands.append(("hex+zlib", dec.decode("utf-8")))
        except Exception:
            pass

    # 6. Base32
    if len(compact) >= 8 and re.fullmatch(r"[A-Z2-7=]+", compact):
        try:
            padded = compact + "=" * (-len(compact) % 8)
            b = base64.b32decode(padded, casefold=False)
            if _is_printable_text(b):
                cands.append(("base32", b.decode("utf-8")))
        except Exception:
            pass

    # 7. Base64 / URL-safe Base64
    if len(compact) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        for name, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
            try:
                padded = compact + "=" * (-len(compact) % 4)
                b = fn(padded)
                if _is_printable_text(b):
                    decoded = b.decode("utf-8")
                    if decoded != s:
                        cands.append((name, decoded))
                        break
                elif b.startswith((b"\x78\x9c", b"\x78\x01", b"\x78\xda")):
                    dec = zlib.decompress(b)
                    if _is_printable_text(dec):
                        cands.append((f"{name}+zlib", dec.decode("utf-8")))
                        break
            except Exception:
                pass

    # 8. Base85 / Ascii85
    if len(compact) >= 8 and not re.fullmatch(r"[0-9a-fA-F]+", compact):
        for name, fn in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
            try:
                b = fn(compact.encode("ascii"))
                if _is_printable_text(b):
                    dec = b.decode("utf-8")
                    if dec != s and len(dec) >= 4:
                        cands.append((name, dec))
            except Exception:
                pass

    # 9. Base58
    if len(compact) >= 10 and re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", compact):
        b58 = _try_base58_decode(compact)
        if b58 and _is_printable_text(b58):
            dec = b58.decode("utf-8")
            if dec != s and FLAG_PATTERNS.search(dec):
                cands.append(("base58", dec))

    # 10. Morse code
    if set(s) <= {".", "-", " ", "/", "\t", "\n"} and ("." in s or "-" in s):
        tokens = re.split(r"\s+", s.replace("/", " / "))
        decoded_chars = [MORSE_MAP.get(tok, " " if tok == "/" else "") for tok in tokens]
        morse_txt = "".join(decoded_chars).strip()
        if len(morse_txt) >= 4:
            cands.append(("morse", morse_txt))

    # 11. Decimal ASCII list (e.g. "102 108 97 103 123 ...")
    nums = re.findall(r"\b\d{2,3}\b", s)
    if len(nums) >= 6 and re.fullmatch(r"[\d\s,;\[\]]+", s):
        vals = [int(n) for n in nums]
        if all(32 <= v <= 126 or v in (9, 10, 13) for v in vals):
            cands.append(("decimal_ascii", bytes(vals).decode("ascii")))

    return cands


def decode_onion(raw_input: str, *, max_depth: int = 12) -> dict[str, Any]:
    """Automatically peel multi-layer CTF encodings + check Caesar/ROT13/Reverse for flags."""
    visited: set[str] = set()
    queue: list[tuple[str, list[str]]] = [(raw_input.strip(), [])]
    best_results: list[dict[str, Any]] = []
    flag_hits: list[dict[str, Any]] = []

    def _check_classical_variants(cur: str, steps: list[str]) -> None:
        if FLAG_PATTERNS.search(cur):
            flag_hits.append({"value": cur, "steps": steps, "flags": FLAG_PATTERNS.findall(cur)})
        rev = cur[::-1]
        if FLAG_PATTERNS.search(rev):
            flag_hits.append({"value": rev, "steps": [*steps, "reverse"], "flags": FLAG_PATTERNS.findall(rev)})
        if len(cur) <= 500 and any("a" <= c.lower() <= "z" for c in cur):
            for sh in range(1, 26):
                shifted = _caesar(cur, sh)
                if FLAG_PATTERNS.search(shifted):
                    label = "rot13" if sh == 13 else f"caesar(+{sh})"
                    flag_hits.append({"value": shifted, "steps": [*steps, label], "flags": FLAG_PATTERNS.findall(shifted)})

    while queue and len(visited) < 80:
        cur, steps = queue.pop(0)
        if not cur or cur in visited:
            continue
        visited.add(cur)
        _check_classical_variants(cur, steps)
        if steps:
            best_results.append({"depth": len(steps), "steps": steps, "preview": cur[:400]})
        if len(steps) >= max_depth:
            continue
        for method, nxt in _try_single_step(cur):
            if nxt not in visited:
                queue.append((nxt, [*steps, method]))

    # Deduplicate flag hits by flag string
    seen_flags: set[str] = set()
    uniq_hits: list[dict[str, Any]] = []
    for h in flag_hits:
        key = "|".join(h["flags"])
        if key not in seen_flags:
            seen_flags.add(key)
            uniq_hits.append(h)

    best_results.sort(key=lambda x: -x["depth"])
    return sanitize_text(
        {
            "found_flag": bool(uniq_hits),
            "flag_hits": uniq_hits[:10],
            "deepest_decodings": best_results[:8],
            "layers_explored": len(visited),
        }
    )


# ---- 2. Built-in 10-in-1 Pure-Python RSA Attacker (RsaCtfTool / crypto-attacks inspired) ----

def _parse_int(val: str | int | None) -> int | None:
    if val is None:
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip().replace("_", "").replace(" ", "")
    if not s:
        return None
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def _iroot(n: int, k: int) -> tuple[int, bool]:
    """Exact integer k-th root via Newton's method for arbitrary precision ints."""
    if n < 0:
        raise ValueError("negative")
    if n < 2 or k == 1:
        return n, True
    hi = 1 << ((n.bit_length() + k - 1) // k + 1)
    lo = 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if pow(mid, k) <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo, pow(lo, k) == n


def _int_to_bytes(m: int) -> bytes:
    if m <= 0:
        return b""
    return m.to_bytes((m.bit_length() + 7) // 8, "big")


def _format_plaintext(m: int) -> dict[str, Any]:
    raw = _int_to_bytes(m)
    text = raw.decode("utf-8", errors="replace")
    return {
        "m_int": str(m),
        "hex": raw.hex(),
        "text": text,
        "flags": FLAG_PATTERNS.findall(text),
    }


def _wiener_attack(e: int, n: int) -> int | None:
    """Wiener's continued-fraction attack for small private exponent d."""
    # Generate continued fraction expansion of e/n
    a, b = e, n
    cf: list[int] = []
    while b:
        q, r = divmod(a, b)
        cf.append(q)
        a, b = b, r
        if len(cf) > 4000:
            break
    # Check convergents k/d
    p_prev, p_cur = 0, 1
    q_prev, q_cur = 1, 0
    for q in cf:
        p_next = q * p_cur + p_prev
        q_next = q * q_cur + q_prev
        p_prev, p_cur = p_cur, p_next
        q_prev, q_cur = q_cur, q_next
        k, d = p_cur, q_cur
        if k == 0 or d == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc >= 0:
            sq, exact = _iroot(disc, 2)
            if exact and (s + sq) % 2 == 0:
                p = (s + sq) // 2
                if 1 < p < n and n % p == 0:
                    return d
    return None


def _fermat_factor(n: int, max_steps: int = 120000) -> tuple[int, int] | None:
    a, exact = _iroot(n, 2)
    if exact:
        return a, a
    a += 1
    b2 = a * a - n
    for _ in range(max_steps):
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and q > 1 and p * q == n:
                return p, q
        b2 += 2 * a + 1
        a += 1
    return None


def _pollard_pm1(n: int, bound: int = 15000) -> int | None:
    a = 2
    for j in range(2, bound):
        a = pow(a, j, n)
        if j % 200 == 0:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return g
            if g == n:
                return None
    g = math.gcd(a - 1, n)
    return g if 1 < g < n else None


def _pollard_rho(n: int, max_iters: int = 80000) -> int | None:
    if n % 2 == 0:
        return 2
    for c in (1, 3, 5):
        x, y, d = 2, 2, 1
        for _ in range(max_iters):
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
            if d > 1:
                break
        if 1 < d < n:
            return d
    return None


def _trial_div(n: int, limit: int = 65537) -> int | None:
    if n % 2 == 0:
        return 2
    for d in range(3, limit + 1, 2):
        if n % d == 0:
            return d
    return None


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return a, 1, 0
    g, x, y = _egcd(b, a % b)
    return g, y, x - (a // b) * y


def _factordb_lookup(n: int) -> list[int]:
    try:
        with httpx.Client(timeout=5.0) as hc:
            r = hc.get("http://factordb.com/api", params={"query": str(n)})
            if r.status_code != 200:
                return []
            d = r.json()
            factors: list[int] = []
            for fac_str, exp in d.get("factors") or []:
                f = int(fac_str)
                if 1 < f < n:
                    factors.extend([f] * int(exp))
            return factors
    except Exception:
        return []


def attack_rsa(
    *,
    n: int | None = None,
    e: int | None = None,
    c: int | None = None,
    p: int | None = None,
    q: int | None = None,
    n2: int | None = None,
    e2: int | None = None,
    c2: int | None = None,
    use_factordb: bool = False,
) -> dict[str, Any]:
    """Run 10 built-in CTF RSA attacks in pure Python (no external dependencies)."""
    t0 = time.time()
    tried: list[str] = []

    # 0. Direct p, q decryption
    if p and q and e and c:
        tried.append("direct_pq")
        mod_n = n or (p * q)
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
        m = pow(c, d, mod_n)
        return sanitize_text({"solved": True, "attack": "direct_pq", "elapsed_sec": round(time.time() - t0, 3), "plaintext": _format_plaintext(m)})

    # 1. Common Modulus Attack (same n, coprime e1 & e2, given c1 & c2)
    if n and e and e2 and c is not None and c2 is not None:
        tried.append("common_modulus")
        g, s1, s2 = _egcd(e, e2)
        if g == 1:
            part1 = pow(c, s1, n) if s1 >= 0 else pow(pow(c, -1, n), -s1, n)
            part2 = pow(c2, s2, n) if s2 >= 0 else pow(pow(c2, -1, n), -s2, n)
            m = (part1 * part2) % n
            return sanitize_text({"solved": True, "attack": "common_modulus", "elapsed_sec": round(time.time() - t0, 3), "plaintext": _format_plaintext(m)})

    # 2. Shared Prime GCD (gcd(n, n2) > 1)
    if n and n2 and e and c is not None:
        tried.append("shared_prime_gcd")
        g = math.gcd(n, n2)
        if 1 < g < n:
            p_found, q_found = g, n // g
            phi = (p_found - 1) * (q_found - 1)
            d = pow(e, -1, phi)
            m = pow(c, d, n)
            return sanitize_text({"solved": True, "attack": "shared_prime_gcd", "p": str(p_found), "q": str(q_found), "elapsed_sec": round(time.time() - t0, 3), "plaintext": _format_plaintext(m)})

    # 3. Small e (exact e-th root & small k*n wraparound)
    if n and e and c is not None and e <= 17:
        tried.append("small_e_root")
        r, exact = _iroot(c, e)
        if exact:
            return sanitize_text({"solved": True, "attack": "small_e_direct_root", "elapsed_sec": round(time.time() - t0, 3), "plaintext": _format_plaintext(r)})
        if e <= 5:
            tried.append("small_e_wraparound")
            for k in range(1, 3000):
                r2, ex2 = _iroot(c + k * n, e)
                if ex2:
                    return sanitize_text({"solved": True, "attack": f"small_e_k={k}", "elapsed_sec": round(time.time() - t0, 3), "plaintext": _format_plaintext(r2)})

    # 4. Wiener's Attack
    if n and e and c is not None and e.bit_length() > n.bit_length() // 2:
        tried.append("wiener")
        d = _wiener_attack(e, n)
        if d:
            m = pow(c, d, n)
            return sanitize_text({"solved": True, "attack": "wiener", "d": str(d), "elapsed_sec": round(time.time() - t0, 3), "plaintext": _format_plaintext(m)})

    # 5-8. Factoring attacks (trial div -> Fermat -> Pollard p-1 -> Pollard rho -> optional FactorDB)
    factors: list[int] = []
    attack_name = ""
    if n and n > 3:
        for name, fn in (
            ("trial_division", lambda x: _trial_div(x)),
            ("fermat_close_primes", lambda x: (_fermat_factor(x) or (None,))[0]),
            ("pollard_p_minus_1", lambda x: _pollard_pm1(x)),
            ("pollard_rho", lambda x: _pollard_rho(x)),
        ):
            tried.append(name)
            f = fn(n)
            if f and 1 < f < n and n % f == 0:
                factors = [f, n // f]
                attack_name = name
                break
        if not factors and use_factordb:
            tried.append("factordb")
            fdb = _factordb_lookup(n)
            if fdb and math.prod(fdb) == n:
                factors = fdb
                attack_name = "factordb"

    if factors and e and c is not None:
        # Compute Euler phi for possibly multi-prime factors
        from collections import Counter

        phi = 1
        for prime, cnt in Counter(factors).items():
            phi *= (prime - 1) * (prime ** (cnt - 1))
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            m = pow(c, d, n)  # type: ignore[arg-type]
            return sanitize_text(
                {
                    "solved": True,
                    "attack": attack_name,
                    "factors": [str(x) for x in factors],
                    "elapsed_sec": round(time.time() - t0, 3),
                    "plaintext": _format_plaintext(m),
                }
            )
        return sanitize_text(
            {
                "solved": False,
                "attack": attack_name,
                "factors": [str(x) for x in factors],
                "message": "已分解 n，但 gcd(e, phi) > 1，请用 AMM/小根求逆进一步解出明文。",
                "tried": tried,
            }
        )

    return sanitize_text(
        {
            "solved": False,
            "tried": tried,
            "elapsed_sec": round(time.time() - t0, 3),
            "message": "内置快速攻击未直接解出；可尝试加 --factordb 或使用 Coppersmith / LLL / SageMath。",
        }
    )


# ---- 3. Cross-platform strings + Crypto Constant Fingerprint + Embedded ZIP Carver ----

CRYPTO_CONSTANTS: list[tuple[bytes, str]] = [
    (b"\x9e\x37\x79\xb9", "TEA / XTEA / XXTEA delta (0x9e3779b9 BE)"),
    (b"\xb9\x79\x37\x9e", "TEA / XTEA / XXTEA delta (0x9e3779b9 LE)"),
    (b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5", "AES S-Box"),
    (b"\xd6\x90\xe9\xfe\xcc\xe1\x3d\xb7", "SM4 S-Box"),
    (b"\x67\x45\x23\x01", "MD5 / SHA-1 IV (BE)"),
    (b"\x01\x23\x45\x67\x89\xab\xcd\xef", "MD5 / SHA-1 IV (LE)"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "Standard Base64 alphabet"),
    (b"expand 32-byte k", "ChaCha20 / Salsa20 constant"),
]


def inspect_binary_strings(
    file_path: Path,
    *,
    min_len: int = 5,
    carve: bool = False,
    limit: int = 80,
) -> dict[str, Any]:
    """Cross-platform `strings` + crypto S-box/constant fingerprint + embedded ZIP carver."""
    if not file_path.is_file():
        raise FileNotFoundError(f"文件不存在：{file_path}")
    raw = file_path.read_bytes()
    if len(raw) > 32 * 1024 * 1024:
        sample = raw[: 32 * 1024 * 1024]
    else:
        sample = raw

    crypto_hits = [label for sig, label in CRYPTO_CONSTANTS if sig in sample]
    ascii_re = re.compile(rb"[\x20-\x7e]{" + str(max(4, min_len)).encode() + rb",200}")
    all_strs = [m.group(0).decode("ascii", "ignore") for m in ascii_re.finditer(sample)]
    # UTF-16LE strings (common in Windows PE / .NET)
    u16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(max(4, min_len)).encode() + rb",120}")
    u16_strs = [m.group(0).decode("utf-16-le", "ignore") for m in u16_re.finditer(sample)]

    combined = list(dict.fromkeys([*all_strs, *u16_strs]))
    flag_hits = [s for s in combined if FLAG_PATTERNS.search(s)][:20]
    interesting_re = re.compile(r"(?:flag|ctf|ccb|key|pass|secret|http://|https://|/bin/sh|system|exec|admin|token|aes|rsa|rc4)", re.I)
    interesting = [s for s in combined if interesting_re.search(s)][:limit]

    carved_files: list[str] = []
    pk_offsets = [m.start() for m in re.finditer(b"PK\\x03\\x04", sample) if m.start() > 0][:5]
    if carve and pk_offsets:
        out_dir = file_path.parent / f"{file_path.stem}_carved"
        out_dir.mkdir(parents=True, exist_ok=True)
        for idx, off in enumerate(pk_offsets):
            zpath = out_dir / f"embedded_{idx}_0x{off:x}.zip"
            zpath.write_bytes(raw[off:])
            carved_files.append(str(zpath))
            try:
                with zipfile.ZipFile(zpath, "r") as zf:
                    zf.extractall(out_dir / f"extracted_{idx}")
            except Exception:
                pass

    return sanitize_text(
        {
            "file": str(file_path),
            "size": len(raw),
            "crypto_constants": crypto_hits,
            "flag_hits": flag_hits,
            "interesting_strings": interesting,
            "total_strings": len(combined),
            "embedded_zip_offsets": [hex(o) for o in pk_offsets],
            "carved_files": carved_files,
        }
    )


# ---- 4. Open-source One-Click Environment Bootstrapper ----

RECOMMENDED_PIP_PKGS = [
    "pycryptodome", "gmpy2", "sympy", "z3-solver", "pillow", "scapy",
    "requests", "beautifulsoup4", "openpyxl", "python-docx", "capstone",
    "pwntools", "pyelftools", "exifread", "oletools", "pypdf", "py7zr",
    "rarfile", "qrcode", "pyjwt",
]

WSL_APT_CMD = (
    "sudo apt update && sudo apt install -y "
    "file binutils gdb radare2 exiftool binwalk tshark p7zip-full steghide python3-pip"
)


def bootstrap_environment(
    root_dir: Path,
    *,
    install_python: bool = False,
    clone_crypto_attacks: bool = False,
) -> dict[str, Any]:
    """Help any open-source user bootstrap local CTF Python libraries & jvdsn/crypto-attacks."""
    actions: list[dict[str, Any]] = []

    if install_python:
        py = shutil.which("python") or shutil.which("python3")
        if not py:
            actions.append({"step": "python_libs", "ok": False, "error": "未找到系统 python，请先安装 Python 3.11+。"})
        else:
            proc = subprocess.run(
                [py, "-m", "pip", "install", "--disable-pip-version-check", *RECOMMENDED_PIP_PKGS],
                capture_output=True,
                text=True,
                timeout=300,
            )
            actions.append(
                {
                    "step": "python_libs",
                    "ok": proc.returncode == 0,
                    "packages": RECOMMENDED_PIP_PKGS,
                    "tail": (proc.stdout + "\n" + proc.stderr).strip()[-400:],
                }
            )

    if clone_crypto_attacks:
        git = shutil.which("git")
        dst = root_dir / "tools" / "crypto-attacks"
        if dst.exists():
            actions.append({"step": "crypto-attacks", "ok": True, "path": str(dst), "message": "已存在，跳过克隆"})
        elif not git:
            actions.append({"step": "crypto-attacks", "ok": False, "error": "未检测到 git"})
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(
                [git, "clone", "--depth", "1", "https://github.com/jvdsn/crypto-attacks.git", str(dst)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            actions.append(
                {
                    "step": "crypto-attacks",
                    "ok": proc.returncode == 0,
                    "path": str(dst),
                    "tail": (proc.stdout + "\n" + proc.stderr).strip()[-300:],
                }
            )

    return sanitize_text(
        {
            "actions": actions,
            "recommended_pip_command": f"python -m pip install {' '.join(RECOMMENDED_PIP_PKGS)}",
            "wsl_apt_command": WSL_APT_CMD,
            "recommended_reverse_mcp": {
                "IDA Pro": "https://github.com/mrexodia/ida-pro-mcp",
                "Ghidra": "https://github.com/LaurieWired/GhidraMCP",
                "radare2": "https://github.com/radareorg/radare2-mcp",
            },
        }
    )
