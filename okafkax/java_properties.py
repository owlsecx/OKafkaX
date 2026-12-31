from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple
import re

from .path_helpers import Ctx

# ═══════════════════════════════════════════════════════════════
# JAVA PROPERTIES PARSER  (java.util.Properties#load semantics)
# ═══════════════════════════════════════════════════════════════


class Prop:
    __slots__ = ("key", "value", "line", "raw")

    def __init__(self, key: str, value: str, line: int, raw: str) -> None:
        self.key = key
        self.value = value
        self.line = line
        self.raw = raw

def _logical_lines(text: str) -> List[Tuple[int, str]]:
    """Join continuation lines (odd number of trailing backslashes) like Properties#load."""
    out: List[Tuple[int, str]] = []
    buf = ""
    start = 0
    cont = False
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.lstrip(" \t\f") if cont else raw
        if not cont:
            stripped = line.lstrip(" \t\f")
            if not stripped or stripped[0] in "#!":
                continue
            line = stripped
            start = i
        n = len(line) - len(line.rstrip("\\"))
        if n % 2 == 1:
            buf += line[:-1]
            cont = True
            continue
        buf += line
        out.append((start, buf))
        buf = ""
        cont = False
    if cont and buf:
        out.append((start, buf))
    return out

_ESC = {"t": "\t", "n": "\n", "r": "\r", "f": "\f"}

def _unescape(s: str) -> str:
    out = []
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            nx = s[i + 1]
            if nx == "u" and i + 5 < len(s) + 0 and re.match(r"[0-9a-fA-F]{4}", s[i + 2:i + 6]):
                out.append(chr(int(s[i + 2:i + 6], 16)))
                i += 6
                continue
            out.append(_ESC.get(nx, nx))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def split_property(line: str) -> Tuple[str, str]:
    """Split a logical line into key / value honoring escapes and separators."""
    i = 0
    n = len(line)
    key_end = n
    while i < n:
        ch = line[i]
        if ch == "\\":
            i += 2
            continue
        if ch in "=: \t\f":
            key_end = i
            break
        i += 1
    key = line[:key_end]
    j = key_end
    while j < n and line[j] in " \t\f":
        j += 1
    if j < n and line[j] in "=:":
        j += 1
    while j < n and line[j] in " \t\f":
        j += 1
    return _unescape(key), _unescape(line[j:])

class PropsFile:
    """A parsed .properties / zoo.cfg file with origin tracking."""

    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.props: Dict[str, Prop] = {}
        self.order: List[Prop] = []
        self.duplicates: List[Tuple[Prop, Prop]] = []
        self.malformed: List[Tuple[int, str]] = []
        self.error: Optional[str] = None
        self.text = ""

    def load(self) -> "PropsFile":
        try:
            data = self.path.read_bytes()
        except OSError as e:
            self.error = str(e)
            return self
        try:
            self.text = data.decode("utf-8")
        except UnicodeDecodeError:
            self.text = data.decode("latin-1")
        return self.parse(self.text)

    def parse(self, text: str) -> "PropsFile":
        for ln, logical in _logical_lines(text):
            k, v = split_property(logical)
            if not k:
                self.malformed.append((ln, logical[:80]))
                continue
            p = Prop(k, v.strip(), ln, logical)
            if k in self.props:
                self.duplicates.append((self.props[k], p))
            self.props[k] = p
            self.order.append(p)
        return self

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        p = self.props.get(key)
        return p.value if p is not None else default

    def line(self, key: str) -> int:
        p = self.props.get(key)
        return p.line if p is not None else 0

    def has(self, key: str) -> bool:
        return key in self.props

    def bool(self, key: str, default: bool = False) -> bool:
        v = self.get(key)
        if v is None:
            return default
        return v.strip().lower() in ("true", "yes", "1", "on")

    def int(self, key: str, default: int = 0) -> int:
        v = self.get(key)
        try:
            return int(str(v).strip()) if v is not None else default
        except ValueError:
            return default

    def keys_like(self, pattern: str) -> List[Prop]:
        rx = re.compile(pattern)
        return [p for p in self.order if rx.search(p.key) and self.props.get(p.key) is p]
