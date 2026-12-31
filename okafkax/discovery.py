from __future__ import annotations

from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
import os
import re

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# DISCOVERY  (--root / --scan)
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

_WALK_DIRS: Tuple[str, ...] = ("etc", "opt", "srv", "usr/local/etc", "usr/share", "data",
                               "home", "root", "var/lib")
_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "node_modules", ".git", "__pycache__",
                        "site-packages", "dist-packages", "logs", "kafka-logs", "version-2",
                        "lost+found", "cache", ".cache", "tmp"}
_PROPS_NAME_RE = re.compile(r"^(server|broker|controller|kraft|zookeeper|zoo|kafka)[\w.-]*\.(properties|cfg)$", re.I)
_JAAS_NAME_RE = re.compile(r"(jaas)[\w.-]*\.(conf|cfg)$|^[\w.-]*jaas[\w.-]*$", re.I)
_CTX_DIR_RE = re.compile(r"(kafka|zookeeper|confluent|strimzi|redpanda|kraft)", re.I)

def classify_path(p: Path) -> Optional[str]:
    name = p.name
    if _JAAS_NAME_RE.search(name):
        return "jaas"
    if name == "zoo.cfg" or _PROPS_NAME_RE.match(name):
        return "props"
    if name.endswith(".properties") and _CTX_DIR_RE.search(str(p.parent)):
        if re.match(r"^(log4j|tools-log4j|connect-log4j|trogdor|log4j2)", name, re.I):
            return None
        return "props"
    return None

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    limit = limit or int(CONFIG.get("max_files", 400))
    max_depth = int(CONFIG.get("max_depth", 8))
    out: Dict[str, List[Path]] = {"props": [], "jaas": []}
    seen: Set[str] = set()
    starts = [root / d for d in _WALK_DIRS] if str(root) == "/" or path_is_dir(root / "etc") else [root]
    count = 0
    for start in starts:
        if not path_is_dir(start):
            continue
        base_depth = len(start.parts)
        for dirpath, dirnames, filenames in os.walk(start, followlinks=False):
            depth = len(Path(dirpath).parts) - base_depth
            dirnames[:] = [x for x in dirnames if x not in _SKIP_DIRS and depth < max_depth]
            for fn in filenames:
                p = Path(dirpath) / fn
                kind = classify_path(p)
                if not kind:
                    continue
                try:
                    if not path_is_file(p) or p.stat().st_size > 2 * 1024 * 1024:
                        continue
                    key = str(p.resolve())
                except OSError:
                    continue
                if key in seen:
                    continue
                seen.add(key)
                out[kind].append(p)
                count += 1
                if count >= limit:
                    return out
    return out
