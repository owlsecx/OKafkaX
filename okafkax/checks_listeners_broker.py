from __future__ import annotations

from typing import Any, Dict, List

from .knowledge_base import _AUTHZ_KRAFT, _AUTHZ_LEGACY, _AUTHZ_ZK, _SECURE_PROTOCOLS
from .listener_model import Broker, Listener, host_class
from .role_detection import ROLE_BROKER_ZK, ROLE_KRAFT_CONTROLLER, is_kraft
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — LISTENERS / INTER-BROKER / AUTHORIZATION
# ═══════════════════════════════════════════════════════════════


def check_listeners(b: Broker) -> List[Dict[str, Any]]:
    pf = b.pf
    f: List[Dict[str, Any]] = []
    d = pf.display
    lline = pf.line("listeners")
    if b.default_listeners:
        f.append(finding("KFX-006", file=d, evidence="listeners unset → PLAINTEXT://:9092"))
    for bad in b.bad_listeners + b.bad_adv:
        f.append(finding("KFX-134", file=d, line=lline, evidence="unparseable listener: " + bad))
    for l in b.listeners:
        if l.protocol == "?":
            f.append(finding("KFX-007", file=d, line=lline,
                             evidence=l.name + " not in listener.security.protocol.map"))
            continue
        hc = l.host_class()
        is_ctrl = l.name in b.controller_names
        if l.protocol == "PLAINTEXT":
            if is_ctrl:
                continue  # reported by the controller-channel check
            if hc == "loopback":
                f.append(finding("KFX-003", file=d, line=lline, evidence=l.raw))
            else:
                f.append(finding("KFX-001", file=d, line=lline,
                                 evidence=l.raw + " (" + hc + ")",
                                 severity="critical" if hc in ("wildcard", "public") else "high"))
        elif l.protocol == "SASL_PLAINTEXT" and hc != "loopback" and not is_ctrl:
            f.append(finding("KFX-002", file=d, line=lline, evidence=l.raw))
        if hc == "wildcard" and not is_ctrl:
            f.append(finding("KFX-004", file=d, line=lline, evidence=l.raw))
    names = {l.name for l in b.listeners}
    aline = pf.line("advertised.listeners")
    for a in b.advertised:
        if a.protocol == "PLAINTEXT" and host_class(a.host) != "loopback":
            f.append(finding("KFX-005", file=d, line=aline, evidence=a.raw))
        if names and a.name not in names:
            f.append(finding("KFX-008", file=d, line=aline, evidence=a.name))
        if a.name in b.controller_names:
            f.append(finding("KFX-009", file=d, line=aline, evidence=a.raw))
    return f

# ═══════════════════════════════════════════════════════════════
# CHECKS — INTER-BROKER / CONTROLLER
# ═══════════════════════════════════════════════════════════════

def check_interbroker(b: Broker) -> List[Dict[str, Any]]:
    pf = b.pf
    d = pf.display
    f: List[Dict[str, Any]] = []
    if pf.has("inter.broker.listener.name") and pf.has("security.inter.broker.protocol"):
        f.append(finding("KFX-014", file=d, line=pf.line("security.inter.broker.protocol"),
                         evidence="inter.broker.listener.name=" + str(pf.get("inter.broker.listener.name")) +
                         " + security.inter.broker.protocol=" + str(pf.get("security.inter.broker.protocol"))))
    if b.role != ROLE_KRAFT_CONTROLLER:
        name, proto, line = b.inter_broker()
        if pf.has("inter.broker.listener.name") and name and not b.by_name(name):
            f.append(finding("KFX-015", file=d, line=line, evidence=name))
        ev = (name or "?") + " → " + proto
        if proto == "PLAINTEXT":
            f.append(finding("KFX-010", file=d, line=line, evidence=ev))
        elif proto == "SASL_PLAINTEXT":
            f.append(finding("KFX-011", file=d, line=line, evidence=ev))
        elif proto == "SSL" and name:
            ca = b.client_auth(name)
            if ca != "required":
                f.append(finding("KFX-012", file=d, line=b.lkey_line(name, "ssl.client.auth"),
                                 evidence=ev + ", ssl.client.auth=" + ca))
    if is_kraft(b.role):
        for cn in b.controller_names:
            proto = b.pmap.get(cn, cn if cn in _SECURE_PROTOCOLS else "?")
            l = b.by_name(cn)
            ev = cn + " → " + proto + ((" " + l.raw) if l else "")
            if proto == "PLAINTEXT":
                f.append(finding("KFX-013", file=d, line=pf.line("controller.listener.names"), evidence=ev))
            elif proto == "SASL_PLAINTEXT":
                f.append(finding("KFX-011", file=d, line=pf.line("controller.listener.names"),
                                 evidence=ev, title="KRaft controller listener over SASL_PLAINTEXT"))
            elif proto == "SSL" and b.client_auth(cn) != "required":
                f.append(finding("KFX-012", file=d, line=pf.line("controller.listener.names"),
                                 evidence=ev + ", ssl.client.auth=" + b.client_auth(cn),
                                 title="Controller SSL listener without client authentication"))
    return f

# ═══════════════════════════════════════════════════════════════
# CHECKS — AUTHORIZATION
# ═══════════════════════════════════════════════════════════════

def anonymous_listeners(b: Broker) -> List[Listener]:
    out = []
    for l in b.listeners:
        if l.protocol == "PLAINTEXT":
            out.append(l)
        elif l.protocol == "SSL" and b.client_auth(l.name) != "required":
            out.append(l)
    return out

def check_authz(b: Broker) -> List[Dict[str, Any]]:
    pf = b.pf
    d = pf.display
    f: List[Dict[str, Any]] = []
    authz = (pf.get("authorizer.class.name") or "").strip()
    ae = pf.bool("allow.everyone.if.no.acl.found", False)
    if ae:
        f.append(finding("KFX-020", file=d, line=pf.line("allow.everyone.if.no.acl.found"),
                         evidence="allow.everyone.if.no.acl.found=" + str(pf.get("allow.everyone.if.no.acl.found")),
                         severity="critical" if authz else "high"))
    if not authz:
        f.append(finding("KFX-021", file=d, line=pf.line("authorizer.class.name"),
                         evidence="authorizer.class.name unset" if not pf.has("authorizer.class.name")
                         else "authorizer.class.name is empty"))
    else:
        if authz in _AUTHZ_LEGACY:
            f.append(finding("KFX-022", file=d, line=pf.line("authorizer.class.name"), evidence=authz))
        if is_kraft(b.role) and authz in (_AUTHZ_ZK | _AUTHZ_LEGACY):
            f.append(finding("KFX-025", file=d, line=pf.line("authorizer.class.name"),
                             evidence=authz + " in " + b.role))
        if b.role == ROLE_BROKER_ZK and authz in _AUTHZ_KRAFT:
            f.append(finding("KFX-025", file=d, line=pf.line("authorizer.class.name"),
                             evidence=authz + " in ZooKeeper mode"))
        anon = anonymous_listeners(b)
        if anon:
            f.append(finding("KFX-026", file=d, line=pf.line("listeners"),
                             evidence=", ".join(l.name + "/" + l.protocol for l in anon)))
        if not ae:
            f.append(finding("KFX-027", file=d, evidence=authz.rsplit(".", 1)[-1]))
    su = pf.get("super.users")
    if su:
        principals = [p.strip() for p in su.split(";") if p.strip()]
        bad = [p for p in principals if p.upper() in ("USER:ANONYMOUS", "USER:*", "*")
               or p.endswith(":*")]
        if bad:
            f.append(finding("KFX-023", file=d, line=pf.line("super.users"), evidence=", ".join(bad)))
        if len(principals) > 5:
            f.append(finding("KFX-024", file=d, line=pf.line("super.users"),
                             evidence=str(len(principals)) + " principals"))
    return f
