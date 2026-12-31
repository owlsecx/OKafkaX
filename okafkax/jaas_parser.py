from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .path_helpers import Ctx

# ═══════════════════════════════════════════════════════════════
# JAAS PARSER
# ═══════════════════════════════════════════════════════════════


class JaasModule:
    def __init__(self, cls: str, flag: str, options: Dict[str, str], line: int) -> None:
        self.cls = cls
        self.flag = flag
        self.options = options
        self.line = line

    @property
    def short(self) -> str:
        return self.cls.rsplit(".", 1)[-1]

    def users(self) -> Dict[str, str]:
        return {k[5:]: v for k, v in self.options.items() if k.startswith("user_")}

class JaasSection:
    def __init__(self, name: str, line: int) -> None:
        self.name = name
        self.line = line
        self.modules: List[JaasModule] = []

def _jaas_tokens(text: str) -> List[Tuple[str, int]]:
    """Tokenise JAAS text: words, quoted strings, '{', '}', ';', '='. Strips comments."""
    toks: List[Tuple[str, int]] = []
    i = 0
    n = len(text)
    line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue
        if text.startswith("//", i) or ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += text.count("\n", i, j)
            i = j
            continue
        if ch in "{};=":
            toks.append((ch, line))
            i += 1
            continue
        if ch in "\"'":
            q = ch
            j = i + 1
            buf = []
            while j < n and text[j] != q:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                if text[j] == "\n":
                    line += 1
                buf.append(text[j])
                j += 1
            toks.append(("\x00" + "".join(buf), line))
            i = j + 1
            continue
        j = i
        while j < n and not text[j].isspace() and text[j] not in "{};=\"'":
            j += 1
        toks.append((text[i:j], line))
        i = j
    return toks

def _tokval(t: str) -> str:
    return t[1:] if t.startswith("\x00") else t

def parse_jaas_modules(toks: List[Tuple[str, int]], pos: int, end_tok: Optional[str]
                       ) -> Tuple[List[JaasModule], int, List[str]]:
    """Parse `Class flag k=v ... ;` entries until end_tok (or end of tokens)."""
    mods: List[JaasModule] = []
    errors: List[str] = []
    n = len(toks)
    while pos < n:
        t, ln = toks[pos]
        if end_tok is not None and t == end_tok:
            return mods, pos, errors
        if t == ";":
            pos += 1
            continue
        cls = _tokval(t)
        pos += 1
        flag = ""
        if pos < n and toks[pos][0] not in (";", "}", "=") and \
                _tokval(toks[pos][0]).lower() in ("required", "requisite", "sufficient", "optional"):
            flag = _tokval(toks[pos][0]).lower()
            pos += 1
        else:
            errors.append("line " + str(ln) + ": missing control flag after " + cls)
        opts: Dict[str, str] = {}
        while pos < n and toks[pos][0] not in (";", "}"):
            k = _tokval(toks[pos][0])
            if pos + 2 < n + 1 and pos + 1 < n and toks[pos + 1][0] == "=":
                v = _tokval(toks[pos + 2][0]) if pos + 2 < n else ""
                opts[k] = v
                pos += 3
            else:
                errors.append("line " + str(toks[pos][1]) + ": unexpected token " + k[:30])
                pos += 1
        mods.append(JaasModule(cls, flag, opts, ln))
        if pos < n and toks[pos][0] == ";":
            pos += 1
        elif end_tok is None:
            break
    return mods, pos, errors

class JaasFile:
    def __init__(self, path: Optional[Path], ctx: Ctx, text: Optional[str] = None,
                 display: Optional[str] = None) -> None:
        self.path = path
        self.ctx = ctx
        self.display = display or (ctx.display(path) if path else "(inline)")
        self.sections: List[JaasSection] = []
        self.errors: List[str] = []
        self.error: Optional[str] = None
        self.text = text

    def load(self) -> "JaasFile":
        if self.text is None and self.path is not None:
            try:
                self.text = self.path.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                self.error = str(e)
                return self
        toks = _jaas_tokens(self.text or "")
        pos = 0
        n = len(toks)
        while pos < n:
            name, ln = toks[pos]
            if pos + 1 < n and toks[pos + 1][0] == "{":
                sec = JaasSection(_tokval(name), ln)
                mods, pos, errs = parse_jaas_modules(toks, pos + 2, "}")
                sec.modules = mods
                self.errors.extend(errs)
                self.sections.append(sec)
                pos += 1
                if pos < n and toks[pos][0] == ";":
                    pos += 1
                continue
            self.errors.append("line " + str(ln) + ": expected `Name {` near " + _tokval(name)[:30])
            pos += 1
        return self

    def section(self, name: str) -> Optional[JaasSection]:
        for s in self.sections:
            if s.name.lower() == name.lower():
                return s
        return None

    def names(self) -> List[str]:
        return [s.name for s in self.sections]

def parse_inline_jaas(value: str) -> List[JaasModule]:
    toks = _jaas_tokens(value)
    mods, _pos, _errs = parse_jaas_modules(toks, 0, None)
    return mods
