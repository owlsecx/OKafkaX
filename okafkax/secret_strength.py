from __future__ import annotations

from typing import Dict, Optional
import math
import re

from .config import CONFIG
from .knowledge_base import _COMMON_PASSWORDS, _DEMO_LIKE_RE, _PROVIDER_RE

# ═══════════════════════════════════════════════════════════════
# SECRET STRENGTH
# ═══════════════════════════════════════════════════════════════


def mask_secret(s: str) -> str:
    if CONFIG.get("show_pass"):
        return s
    if not s:
        return "''"
    if _PROVIDER_RE.match(s):
        return s
    return s[:1] + "*" * min(8, max(3, len(s) - 2)) + (s[-1:] if len(s) > 4 else "")

def shannon_bits(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    h = -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())
    return h * len(s)

def charset_bits(s: str) -> float:
    pool = 0
    if re.search(r"[a-z]", s): pool += 26
    if re.search(r"[A-Z]", s): pool += 26
    if re.search(r"\d", s): pool += 10
    if re.search(r"[^A-Za-z0-9]", s): pool += 32
    return len(s) * math.log2(pool) if pool else 0.0

def secret_weakness(s: str, min_len: Optional[int] = None) -> Optional[str]:
    if min_len is None:
        min_len = int(CONFIG.get("min_pass_length", 14))
    if s is None:
        return None
    if _PROVIDER_RE.match(s.strip()):
        return None
    low = s.strip().lower()
    if not low:
        return "empty secret"
    if low in _COMMON_PASSWORDS:
        return "well-known default / dictionary secret"
    if _DEMO_LIKE_RE.match(low):
        return "documentation-sample style secret"
    if len(s) < min_len:
        return "shorter than " + str(min_len) + " characters"
    if len(set(s)) <= 3:
        return "too few distinct characters"
    if min(shannon_bits(s), charset_bits(s)) < 60:
        return "low estimated entropy (< 60 bits)"
    return None

def is_externalised(v: Optional[str]) -> bool:
    return bool(v) and bool(_PROVIDER_RE.match(str(v).strip()))
