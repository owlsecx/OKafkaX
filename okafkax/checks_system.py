from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import difflib
import glob
import re

from .config import CONFIG
from .java_properties import PropsFile
from .knowledge_base import KAFKA_KEYS, ZK_KEYS, _DEPRECATED_KEYS
from .path_helpers import Ctx, is_group_writable, is_world_writable, mode_str
from .role_detection import ROLE_ZOOKEEPER
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — FILE PERMISSIONS & HYGIENE / JVM OPTIONS
# ═══════════════════════════════════════════════════════════════


def check_perms(path: Path, display: str) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return f
    if is_world_writable(path):
        f.append(finding("KFX-125", file=display, evidence="mode " + mode_str(path)))
    elif is_group_writable(path):
        f.append(finding("KFX-126", file=display, evidence="mode " + mode_str(path)))
    return f

def _known_keys_for(role: str) -> Set[str]:
    return ZK_KEYS if role == ROLE_ZOOKEEPER else KAFKA_KEYS

def check_hygiene(pf: PropsFile, role: str) -> List[Dict[str, Any]]:
    d = pf.display
    f: List[Dict[str, Any]] = []
    for old, new in pf.duplicates:
        if old.value != new.value:
            f.append(finding("KFX-130", file=d, line=new.line,
                             evidence=new.key + ": line " + str(old.line) + " overridden by line " + str(new.line)))
    for ln, raw in pf.malformed:
        f.append(finding("KFX-134", file=d, line=ln, evidence=raw))
    known = _known_keys_for(role)
    for p in pf.order:
        if pf.props.get(p.key) is not p:
            continue
        k = p.key
        if k in _DEPRECATED_KEYS and role != ROLE_ZOOKEEPER:
            f.append(finding("KFX-135", file=d, line=p.line, evidence=k + " → " + _DEPRECATED_KEYS[k]))
            continue
        if k in known or k.startswith(("listener.name.", "log.", "server.", "ssl.", "sasl.",
                                       "zookeeper.", "controller.", "replica.", "num.", "group.",
                                       "transaction.", "offsets.", "socket.", "config.providers.",
                                       "authProvider.", "metric", "confluent.", "quota.")):
            if k.startswith(("ssl.", "sasl.", "zookeeper.ssl.")) and k not in known:
                close = difflib.get_close_matches(k, sorted(known), n=1, cutoff=0.88)
                if close and close[0] != k and not k.endswith(close[0]):
                    f.append(finding("KFX-131", file=d, line=p.line, evidence=k + " → did you mean " + close[0] + "?"))
            continue
        close = difflib.get_close_matches(k, sorted(known), n=1, cutoff=0.86)
        if close and close[0] != k:
            f.append(finding("KFX-131", file=d, line=p.line, evidence=k + " → did you mean " + close[0] + "?"))
    return f

# ═══════════════════════════════════════════════════════════════
# CHECKS — JVM OPTIONS (systemd units / env files, --root aware)
# ═══════════════════════════════════════════════════════════════

_UNIT_GLOBS: List[str] = [
    "etc/systemd/system/*kafka*.service", "etc/systemd/system/*zookeeper*.service",
    "lib/systemd/system/*kafka*.service", "lib/systemd/system/*zookeeper*.service",
    "usr/lib/systemd/system/*kafka*.service", "usr/lib/systemd/system/*zookeeper*.service",
    "etc/systemd/system/*kafka*.service.d/*.conf", "etc/systemd/system/confluent-*.service",
    "etc/default/kafka*", "etc/default/zookeeper*", "etc/sysconfig/kafka*",
    "etc/sysconfig/zookeeper*", "opt/kafka*/bin/kafka-server-start.sh", "opt/kafka*/config/*.env",
    "etc/kafka/*.env", "etc/kafka/jvm.options", "opt/zookeeper*/conf/java.env",
]

_DFLAG_RE = re.compile(r"-D([A-Za-z0-9_.]+)=(\"[^\"]*\"|'[^']*'|[^\s\"']+)")

def parse_jvm_flags(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in _DFLAG_RE.finditer(text):
        out[m.group(1)] = m.group(2).strip("\"'")
    return out

def service_files(ctx: Ctx) -> List[Path]:
    base = ctx.root if ctx.root else Path("/")
    out: List[Path] = []
    for g in _UNIT_GLOBS:
        for p in sorted(glob.glob(str(base / g))):
            pp = Path(p)
            if path_is_file(pp) and pp not in out:
                out.append(pp)
    return out

def check_service(path: Path, ctx: Ctx) -> Tuple[List[Dict[str, Any]], Dict[str, str], List[str]]:
    """Return findings, JVM -D flags and linked JAAS paths for one unit / env file."""
    f: List[Dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [finding("KFX-136", file=ctx.display(path), evidence=str(e))], {}, []
    d = ctx.display(path)
    flags = parse_jvm_flags(text)
    jaas_links: List[str] = []
    if flags.get("com.sun.management.jmxremote.authenticate", "").lower() == "false":
        f.append(finding("KFX-120", file=d, evidence="jmxremote.authenticate=false port=" +
                         flags.get("com.sun.management.jmxremote.port", "?")))
    if flags.get("com.sun.management.jmxremote.ssl", "").lower() == "false" and \
            flags.get("com.sun.management.jmxremote.authenticate", "").lower() != "false":
        f.append(finding("KFX-121", file=d, evidence="jmxremote.ssl=false"))
    if flags.get("zookeeper.sasl.client", "").lower() == "false":
        f.append(finding("KFX-123", file=d, evidence="-Dzookeeper.sasl.client=false"))
    jp = flags.get("java.security.auth.login.config")
    if jp:
        jaas_links.append(jp)
        f.append(finding("KFX-122", file=d, evidence=jp))
    if path.name.endswith(".service") or path.parent.name.endswith(".service.d"):
        users = re.findall(r"^\s*User\s*=\s*(\S+)", text, re.M)
        if path.name.endswith(".service") and (not users or users[-1] in ("root", "0")):
            f.append(finding("KFX-124", file=d, evidence="User=" + (users[-1] if users else "(unset)")))
    f.extend(check_perms(path, d))
    return f, flags, jaas_links
