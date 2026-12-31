from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import re
import time

from .identity_constants import __version__
from .checks_listeners_broker import check_authz, check_interbroker, check_listeners
from .checks_sasl_tls import check_sasl, check_tls, inline_jaas_secrets, tls_param_checks
from .checks_secrets_zk import check_kraft, check_secrets, check_zkclient
from .checks_system import check_hygiene, check_perms, check_service, service_files
from .checks_topics_zk import check_jaas, check_topics, check_zookeeper
from .colour_design_system import C
from .config import CONFIG
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .jaas_parser import JaasFile
from .java_properties import PropsFile
from .listener_model import Broker, host_class
from .path_helpers import Ctx, mode_str
from .role_detection import ROLE_UNKNOWN, ROLE_ZOOKEEPER, detect_role, is_broker_role
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("KFX-133", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

def audit_props(path: Path, ctx: Ctx, jaas: Optional[List[JaasFile]] = None,
                jvm_flags: Optional[Dict[str, str]] = None, force_role: Optional[str] = None
                ) -> Dict[str, Any]:
    t0 = time.time()
    jaas = jaas or []
    jvm_flags = jvm_flags or {}
    pf = PropsFile(path, ctx).load()
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    role = ROLE_UNKNOWN
    if pf.error:
        ff.append(finding("KFX-136", file=pf.display, evidence=pf.error))
    else:
        role = force_role or detect_role(pf)
        if is_broker_role(role):
            b = Broker(pf, role)
            summary = b.summary()
            for fn in (lambda: check_listeners(b), lambda: check_interbroker(b),
                       lambda: check_authz(b), lambda: check_sasl(b, jaas),
                       lambda: check_tls(b), lambda: check_secrets(pf),
                       lambda: check_zkclient(b, jaas, jvm_flags), lambda: check_kraft(b),
                       lambda: check_topics(b)):
                _safe_run(ff, fn, pf.display)
        elif role == ROLE_ZOOKEEPER:
            summary = zk_summary(pf)
            _safe_run(ff, lambda: check_zookeeper(pf, jaas), pf.display)
            _safe_run(ff, lambda: check_secrets(pf), pf.display)
        else:
            summary = {"role": role}
            _safe_run(ff, lambda: check_secrets(pf), pf.display)
            _safe_run(ff, lambda: check_client(pf), pf.display)
        _safe_run(ff, lambda: check_perms(path, pf.display), pf.display)
        _safe_run(ff, lambda: check_hygiene(pf, role), pf.display)
        ff.append(finding("KFX-132", file=pf.display,
                          evidence=role + ", " + str(len(pf.props)) + " keys, mode " + mode_str(path)))
    ff = sort_findings(dedupe(ff))
    return {
        "target": pf.display, "path": str(path), "kind": "properties", "role": role,
        "summary": summary, "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def zk_summary(pf: PropsFile) -> Dict[str, Any]:
    return {
        "role": ROLE_ZOOKEEPER,
        "clientPort": (pf.get("clientPortAddress") or "*") + ":" + str(pf.get("clientPort") or "-"),
        "secureClientPort": pf.get("secureClientPort") or "-",
        "authProviders": ", ".join(p.value.rsplit(".", 1)[-1] for p in pf.keys_like(r"^authProvider\.")) or "-",
        "enforce": str(pf.get("enforce.auth.enabled") or pf.get("sessionRequireClientSASLAuth") or "false"),
        "4lw": pf.get("4lw.commands.whitelist") or "srvr (default)",
        "admin": pf.get("admin.enableServer") or "true (default)",
        "ensemble": str(len([k for k in pf.props if re.match(r"^server\.\d+$", k)])) + " server(s)",
        "dataDir": pf.get("dataDir") or "-",
    }

def check_client(pf: PropsFile) -> List[Dict[str, Any]]:
    """Light checks for client / Connect / MirrorMaker property files."""
    d = pf.display
    f: List[Dict[str, Any]] = []
    sp = (pf.get("security.protocol") or "").strip().upper()
    bs = pf.get("bootstrap.servers") or ""
    if pf.has("bootstrap.servers") and sp in ("", "PLAINTEXT"):
        remote = [h for h in bs.split(",") if h.strip() and host_class(h.strip().rsplit(":", 1)[0]) != "loopback"]
        if remote:
            f.append(finding("KFX-001", file=d, line=pf.line("security.protocol") or pf.line("bootstrap.servers"),
                             evidence="client security.protocol=" + (sp or "PLAINTEXT (default)") + " → " + bs[:60],
                             title="Client connects over PLAINTEXT", severity="high"))
    if sp == "SASL_PLAINTEXT":
        f.append(finding("KFX-002", file=d, line=pf.line("security.protocol"), evidence="client SASL_PLAINTEXT"))
    for p in pf.keys_like(r"(^|\.)ssl\.endpoint\.identification\.algorithm$"):
        if not p.value.strip():
            f.append(finding("KFX-043", file=d, line=p.line, evidence=p.key + "= (empty)"))
    f.extend(inline_jaas_secrets(pf))
    tls_param_checks(pf, r"(^|\.)ssl\.cipher\.suites$", r"(^|\.)ssl\.(enabled\.protocols|protocol)$", f)
    return f

def audit_jaas(j: JaasFile) -> Dict[str, Any]:
    t0 = time.time()
    if j.text is None and j.error is None:
        j.load()
    ff: List[Dict[str, Any]] = []
    _safe_run(ff, lambda: check_jaas(j), j.display)
    if j.path is not None and not j.error:
        _safe_run(ff, lambda: check_perms(j.path, j.display), j.display)
    ff = sort_findings(dedupe(ff))
    return {
        "target": j.display, "path": str(j.path or ""), "kind": "jaas", "role": "JAAS login config",
        "summary": {"role": "JAAS", "sections": ", ".join(j.names()) or "-"},
        "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def looks_like_jaas(path: Path) -> bool:
    try:
        head = path.read_text(encoding="utf-8", errors="replace")[:8192]
    except OSError:
        return False
    return bool(re.search(r"LoginModule\s+(required|requisite|sufficient|optional)", head))

def audit_targets(props: List[Path], ctx: Ctx, zk: Optional[List[Path]] = None,
                  jaas_paths: Optional[List[Path]] = None, with_units: bool = False
                  ) -> Dict[str, Any]:
    zk = zk or []
    jaas_paths = list(jaas_paths or [])
    reports: List[Dict[str, Any]] = []
    host_ff: List[Dict[str, Any]] = []
    flags: Dict[str, str] = {}
    if with_units and CONFIG.get("check_units", True):
        for sp in service_files(ctx):
            ff, fl, links = check_service(sp, ctx)
            host_ff.extend(ff)
            flags.update(fl)
            if CONFIG.get("follow_jaas", True):
                for ln in links:
                    rp = ctx.real(ln, sp.parent)
                    if path_is_file(rp) and rp not in jaas_paths:
                        jaas_paths.append(rp)
    # a props path that is actually JAAS goes to the JAAS list
    plain_props: List[Path] = []
    for p in props:
        if p.suffix in (".conf", "") and looks_like_jaas(p):
            if p not in jaas_paths:
                jaas_paths.append(p)
        else:
            plain_props.append(p)
    seen_j: Set[str] = set()
    jfiles: List[JaasFile] = []
    for jp in jaas_paths:
        try:
            k = str(jp.resolve())
        except OSError:
            k = str(jp)
        if k in seen_j:
            continue
        seen_j.add(k)
        jfiles.append(JaasFile(jp, ctx).load())
    for p in plain_props:
        reports.append(audit_props(p, ctx, jfiles, flags))
    for p in zk:
        reports.append(audit_props(p, ctx, jfiles, flags, force_role=ROLE_ZOOKEEPER))
    for j in jfiles:
        reports.append(audit_jaas(j))
    if host_ff:
        host_ff = sort_findings(dedupe(host_ff))
        reports.append({"target": "(host services / JVM options)", "path": "", "kind": "host",
                        "role": "host", "summary": {}, "findings": host_ff,
                        "score": compute_score(host_ff), "elapsed": 0.0,
                        "timestamp": stamp(utc=True) + "Z"})
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OKafkaX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
