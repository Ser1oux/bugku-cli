"""Built-in zero-dependency CTF solver utilities bundled directly inside `bugku.exe`.

Gives every user (even on a clean Windows PC with no Python packages, WSL, or Kali)
instant access to:
1. `decode_onion`: Multi-layer Misc/Classical decoder + safe Dean Edwards JS packer unpacker
2. `attack_rsa`: 10-in-1 pure-Python RSA attacker with pure-Python PEM parser & PKCS#1 v1.5 unpadder
3. `inspect_binary_strings`: Cross-platform ASCII/UTF-16LE `strings` + crypto constant fingerprint + smart ZIP/PNG carver
4. `setup_env`: One-command optional bootstrapper for Python CTF libs & jvdsn/crypto-attacks
"""

from __future__ import annotations

import base64
import codecs
import html
import math
import re
import shutil
import struct
import subprocess
import time
import urllib.parse
import zipfile
import zlib
from pathlib import Path
from typing import Any

import httpx

from .recon import FLAG_PATTERNS, MAGIC_SIGS, sanitize_text


# ---- 1. Multi-layer Onion Decoder (Ciphey / Ares inspired + safe JS p,a,c,k,e,d unpacker) ----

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
_PACKER_RE = re.compile(
    r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\).*?"
    r"\}\s*\(\s*(['\"])((?:\\.|(?!\1).)*)\1\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(['\"])((?:\\.|(?!\5).)*)\5\.split\s*\(\s*['\"]\|['\"]\s*\)",
    re.S,
)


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


def _unpack_js_packer(text: str) -> str | None:
    """Safely unpack Dean Edwards `eval(function(p,a,c,k,e,d)...)` without executing JS."""
    m = _PACKER_RE.search(text)
    if not m:
        return None
    payload = m.group(2).replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\")
    radix = int(m.group(3))
    count = int(m.group(4))
    symtab = m.group(6).split("|")
    if radix < 2 or radix > 62 or count <= 0:
        return None

    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

    def _encode_base(num: int, base: int) -> str:
        if num == 0:
            return "0"
        chars: list[str] = []
        while num > 0:
            num, rem = divmod(num, base)
            chars.append(alphabet[rem])
        return "".join(reversed(chars))

    lookup: dict[str, str] = {}
    for idx in range(min(count, len(symtab))):
        key = _encode_base(idx, radix)
        if symtab[idx]:
            lookup[key] = symtab[idx]

    unpacked = re.sub(r"\b[0-9a-zA-Z]+\b", lambda tok: lookup.get(tok.group(0), tok.group(0)), payload)
    # Also collapse simple JS string concatenation like `'flag{'+'abc'+'}'`
    joined = re.sub(r"(['\"])\s*\+\s*\1", "", unpacked)
    return joined if joined != text else None


def _try_single_step(text: str) -> list[tuple[str, str]]:
    """Return candidate (method, decoded_text) transitions for one onion layer."""
    s = text.strip()
    if not s:
        return []
    cands: list[tuple[str, str]] = []

    # 0. Safe Dean Edwards JS packer unpack
    if "eval(" in s and ".split(" in s:
        unpacked = _unpack_js_packer(s)
        if unpacked:
            cands.append(("js_packer", unpacked))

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
    """Automatically peel multi-layer CTF encodings + JS packer + Caesar/ROT13/Reverse."""
    raw_stripped = raw_input.strip()
    visited: set[str] = set()
    queue: list[tuple[str, list[str]]] = [(raw_stripped, [])]
    best_results: list[dict[str, Any]] = []
    flag_hits: list[dict[str, Any]] = []

    def _check_classical_variants(cur: str, steps: list[str]) -> None:
        if FLAG_PATTERNS.search(cur):
            flag_hits.append({"value": cur[:600], "steps": steps, "flags": FLAG_PATTERNS.findall(cur)})
        rev = cur[::-1]
        if FLAG_PATTERNS.search(rev):
            flag_hits.append({"value": rev[:600], "steps": [*steps, "reverse"], "flags": FLAG_PATTERNS.findall(rev)})
        if len(cur) <= 500 and any("a" <= c.lower() <= "z" for c in cur):
            for sh in range(1, 26):
                shifted = _caesar(cur, sh)
                if FLAG_PATTERNS.search(shifted):
                    label = "rot13" if sh == 13 else f"caesar(+{sh})"
                    flag_hits.append({"value": shifted[:600], "steps": [*steps, label], "flags": FLAG_PATTERNS.findall(shifted)})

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

    seen_flags: set[str] = set()
    uniq_hits: list[dict[str, Any]] = []
    for h in flag_hits:
        key = "|".join(h["flags"])
        if key not in seen_flags:
            seen_flags.add(key)
            uniq_hits.append(h)

    best_results.sort(key=lambda x: -x["depth"])
    out: dict[str, Any] = {
        "found_flag": bool(uniq_hits),
        "flag_hits": uniq_hits[:10],
        "deepest_decodings": best_results[:8],
        "layers_explored": len(visited),
    }
    if not uniq_hits and not best_results:
        compact = re.sub(r"\s+", "", raw_stripped)
        out["diagnostics"] = {
            "length": len(raw_stripped),
            "compact_length": len(compact),
            "compact_mod_4": len(compact) % 4,
            "unique_chars": len(set(compact)),
            "has_base64_charset_only": bool(compact and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact)),
        }
    return sanitize_text(out)


# ---- 2. Built-in 10-in-1 Pure-Python RSA Attacker + Pure-Python PEM Parser + PKCS#1 v1.5 Unpadder ----

def _parse_int(val: str | int | None) -> int | None:
    if val is None:
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip().replace("_", "").replace(" ", "")
    if not s:
        return None
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def _read_der_len(buf: bytes, pos: int) -> tuple[int, int]:
    first = buf[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    nbytes = first & 0x7F
    val = int.from_bytes(buf[pos : pos + nbytes], "big")
    return val, pos + nbytes


def _extract_der_integers(buf: bytes) -> list[int]:
    """Recursively extract ASN.1 INTEGER values from RSA PEM DER (handles PKCS#1 & X.509 SPKI)."""
    ints: list[int] = []
    pos = 0
    end = len(buf)
    while pos + 2 <= end:
        tag = buf[pos]
        pos += 1
        length, pos = _read_der_len(buf, pos)
        if pos + length > end:
            break
        val = buf[pos : pos + length]
        pos += length
        if tag == 0x02:  # INTEGER
            ints.append(int.from_bytes(val, "big", signed=False))
        elif tag == 0x30:  # SEQUENCE
            ints.extend(_extract_der_integers(val))
        elif tag == 0x03 and len(val) > 1:  # BIT STRING (unwrap unused-bits byte)
            ints.extend(_extract_der_integers(val[1:]))
        elif tag == 0x04 and len(val) > 2:  # OCTET STRING (PKCS#8)
            ints.extend(_extract_der_integers(val))
    return ints


def parse_rsa_pem_file(pem_path: Path) -> tuple[int, int]:
    """Pure-Python RSA PEM public/private key parser returning `(n, e)` with zero external deps."""
    text = pem_path.read_text(encoding="utf-8", errors="ignore")
    b64_lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("-----")]
    if not b64_lines:
        raise ValueError(f"无法从 {pem_path} 提取 Base64 PEM 内容")
    der = base64.b64decode("".join(b64_lines))
    ints = _extract_der_integers(der)
    # Filter out small version integers (0) at front of private key
    big_ints = [x for x in ints if x >= 3]
    if len(big_ints) < 2:
        raise ValueError(f"PEM 文件中未找到完整的 RSA (n, e) 整数对：{pem_path}")
    # First large integer is n, second is e
    n_val = max(big_ints[:2])
    e_val = min(big_ints[:2]) if big_ints[0] != n_val else big_ints[1]
    return n_val, e_val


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


def _strip_pkcs1_v15(raw: bytes) -> bytes | None:
    """Detect and strip RSA PKCS#1 v1.5 type-1/type-2 padding (`[00] 01/02 <pad>=8+ 00 <msg>`)."""
    data = raw
    if data.startswith(b"\x00\x02") or data.startswith(b"\x00\x01"):
        data = data[1:]
    if len(data) >= 11 and data[0] in (1, 2):
        sep = data.find(b"\x00", 1)
        if sep >= 9:  # at least 8 bytes of non-zero padding
            pad = data[1:sep]
            if data[0] == 2 and all(b != 0 for b in pad):
                return data[sep + 1 :]
            if data[0] == 1 and all(b == 0xFF for b in pad):
                return data[sep + 1 :]
    return None


def _format_plaintext(m: int) -> dict[str, Any]:
    raw = _int_to_bytes(m)
    unpadded = _strip_pkcs1_v15(raw)
    clean_bytes = unpadded if unpadded is not None else raw
    text = clean_bytes.decode("utf-8", errors="replace")
    out: dict[str, Any] = {
        "m_int": str(m),
        "hex": raw.hex(),
        "text": text,
        "flags": FLAG_PATTERNS.findall(text),
    }
    if unpadded is not None:
        out["pkcs1_unpadded"] = True
        out["raw_text"] = raw.decode("utf-8", errors="replace")
    return out


def _wiener_attack(e: int, n: int) -> int | None:
    """Wiener's continued-fraction attack for small private exponent d."""
    a, b = e, n
    cf: list[int] = []
    while b:
        q, r = divmod(a, b)
        cf.append(q)
        a, b = b, r
        if len(cf) > 4000:
            break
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
    pem_path: Path | None = None,
    use_factordb: bool = False,
) -> dict[str, Any]:
    """Run 10 built-in CTF RSA attacks in pure Python (no external dependencies)."""
    t0 = time.time()
    tried: list[str] = []

    if pem_path is not None:
        pn, pe = parse_rsa_pem_file(pem_path)
        n = n or pn
        e = e or pe

    # 0. Direct p, q decryption
    if p and q and e and c is not None:
        tried.append("direct_pq")
        mod_n = n or (p * q)
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
        m = pow(c, d, mod_n)
        return sanitize_text({"solved": True, "attack": "direct_pq", "elapsed_sec": round(time.time() - t0, 3), "plaintext": _format_plaintext(m)})

    # 1. Common Modulus Attack
    if n and e and e2 and c is not None and c2 is not None:
        tried.append("common_modulus")
        g, s1, s2 = _egcd(e, e2)
        if g == 1:
            part1 = pow(c, s1, n) if s1 >= 0 else pow(pow(c, -1, n), -s1, n)
            part2 = pow(c2, s2, n) if s2 >= 0 else pow(pow(c2, -1, n), -s2, n)
            m = (part1 * part2) % n
            return sanitize_text({"solved": True, "attack": "common_modulus", "elapsed_sec": round(time.time() - t0, 3), "plaintext": _format_plaintext(m)})

    # 2. Shared Prime GCD
    if n and n2 and e and c is not None:
        tried.append("shared_prime_gcd")
        g = math.gcd(n, n2)
        if 1 < g < n:
            p_found, q_found = g, n // g
            phi = (p_found - 1) * (q_found - 1)
            d = pow(e, -1, phi)
            m = pow(c, d, n)
            return sanitize_text({"solved": True, "attack": "shared_prime_gcd", "p": str(p_found), "q": str(q_found), "elapsed_sec": round(time.time() - t0, 3), "plaintext": _format_plaintext(m)})

    # 3. Small e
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

    # 5-8. Factoring attacks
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


# ---- 3. Cross-platform strings + Crypto Constant Fingerprint + Smart Embedded ZIP/PNG Carver ----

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


def _guess_carved_ext(payload: bytes) -> str:
    for sig, _, exts in MAGIC_SIGS:
        if payload.startswith(sig):
            for ext in (".png", ".jpg", ".zip", ".7z", ".rar", ".pdf", ".gif"):
                if ext in exts:
                    return ext
    if payload and sum(1 for b in payload[:128] if b in (9, 10, 13) or 32 <= b <= 126) >= max(4, len(payload[:128]) * 0.85):
        return ".txt"
    return ".bin"


def inspect_binary_strings(
    file_path: Path,
    *,
    min_len: int = 5,
    carve: bool = False,
    limit: int = 80,
) -> dict[str, Any]:
    """Cross-platform ASCII/UTF-16LE `strings` + crypto constant fingerprint + smart ZIP/PNG carver."""
    if not file_path.is_file():
        raise FileNotFoundError(f"文件不存在：{file_path}")
    raw = file_path.read_bytes()
    sample = raw[: 32 * 1024 * 1024] if len(raw) > 32 * 1024 * 1024 else raw

    crypto_hits = [label for sig, label in CRYPTO_CONSTANTS if sig in sample]
    # Use 4096 max run length so long single-line JS/base64/flag strings never split at 200 chars
    ascii_re = re.compile(rb"[\x20-\x7e]{" + str(max(4, min_len)).encode() + rb",4096}")
    all_strs = [m.group(0).decode("ascii", "ignore") for m in ascii_re.finditer(sample)]
    # UTF-16LE strings (Windows PE / .NET / NTFS $MFT)
    u16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(max(4, min_len)).encode() + rb",2048}")
    u16_strs = [m.group(0).decode("utf-16-le", "ignore") for m in u16_re.finditer(sample)]

    combined = list(dict.fromkeys([*all_strs, *u16_strs]))
    flag_hits: list[str] = []
    for s in combined:
        for fm in FLAG_PATTERNS.findall(s):
            if fm not in flag_hits:
                flag_hits.append(fm)
        if len(flag_hits) >= 20:
            break

    interesting_re = re.compile(r"(?:flag|ctf|ccb|hint|key|pass|secret|http://|https://|/bin/sh|system|exec|admin|token|aes|rsa|rc4)", re.I)
    xmp_noise_re = re.compile(r"(?:ns\.adobe\.com|xmpmeta|rdf:RDF|xpacket|purl\.org/dc)", re.I)
    interesting = [
        (s[:300] + ("..." if len(s) > 300 else ""))
        for s in combined
        if interesting_re.search(s) and not xmp_noise_re.search(s)
    ][:limit]

    # Exclude outer ZIP's own Central Directory member Local File Header offsets!
    own_zip_offsets: set[int] = set()
    if raw.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                for info in zf.infolist():
                    own_zip_offsets.add(info.header_offset)
        except Exception:
            pass

    pk_offsets = [
        m.start()
        for m in re.finditer(b"PK\\x03\\x04", sample)
        if m.start() > 0 and m.start() not in own_zip_offsets
    ][:5]

    # Detect PNG post-IEND trailing payload or embedded PNGs
    png_trailing_offset: int | None = None
    embedded_png_offsets: list[int] = []
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        iend = raw.find(b"IEND")
        if iend != -1 and (iend + 8) < len(raw):
            png_trailing_offset = iend + 8
    embedded_png_offsets = [m.start() for m in re.finditer(b"\x89PNG\r\n\x1a\n", sample) if m.start() > 0][:5]

    carved_files: list[str] = []
    if carve and (pk_offsets or png_trailing_offset is not None or embedded_png_offsets):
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
        if png_trailing_offset is not None:
            tail = raw[png_trailing_offset:]
            ext = _guess_carved_ext(tail)
            tpath = out_dir / f"post_iend_0x{png_trailing_offset:x}{ext}"
            tpath.write_bytes(tail)
            carved_files.append(str(tpath))
        for idx, off in enumerate(embedded_png_offsets):
            if off == png_trailing_offset:
                continue
            ppath = out_dir / f"embedded_{idx}_0x{off:x}.png"
            ppath.write_bytes(raw[off:])
            carved_files.append(str(ppath))

    return sanitize_text(
        {
            "file": str(file_path),
            "size": len(raw),
            "crypto_constants": crypto_hits,
            "flag_hits": flag_hits,
            "interesting_strings": interesting,
            "utf16le_strings_count": len(u16_strs),
            "total_strings": len(combined),
            "embedded_zip_offsets": [hex(o) for o in pk_offsets],
            "embedded_png_offsets": [hex(o) for o in embedded_png_offsets],
            "png_trailing_offset": hex(png_trailing_offset) if png_trailing_offset is not None else None,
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
