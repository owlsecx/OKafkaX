from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import ipaddress
import re

from .java_properties import Prop, PropsFile
from .knowledge_base import _DEFAULT_PROTO_MAP, _SECURE_PROTOCOLS
from .role_detection import ROLE_KRAFT_CONTROLLER, is_broker_role

# ═══════════════════════════════════════════════════════════════
# LISTENER MODEL
# ═══════════════════════════════════════════════════════════════


_LISTENER_RE = re.compile(r"^\s*([A-Za-z0-9_]+)://(\[[^\]]*\]|[^:\s]*)(?::(\d+))?\s*$")

class Listener:
    def __init__(self, name: str, host: str, port: int, protocol: str, raw: str) -> None:
        self.name = name.upper()
        self.host = host.strip("[]")
        self.port = port
        self.protocol = protocol
        self.raw = raw

    @property
    def tls(self) -> bool:
        return self.protocol in ("SSL", "SASL_SSL")

    @property
    def sasl(self) -> bool:
        return self.protocol in ("SASL_PLAINTEXT", "SASL_SSL")

    def host_class(self) -> str:
        return host_class(self.host)

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "host": self.host or "*", "port": self.port,
                "protocol": self.protocol, "scope": self.host_class()}

def host_class(h: str) -> str:
    h = (h or "").strip().strip("[]").lower()
    if h in ("", "0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if h in ("localhost", "ip6-localhost"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback:
            return "loopback"
        if ip.is_private or ip.is_link_local:
            return "private"
        return "public"
    except ValueError:
        return "hostname"

def parse_proto_map(pf: PropsFile) -> Dict[str, str]:
    raw = pf.get("listener.security.protocol.map")
    if raw is None:
        m = dict(_DEFAULT_PROTO_MAP)
        return m
    m: Dict[str, str] = {}
    for part in raw.split(","):
        if ":" in part:
            a, b = part.split(":", 1)
            m[a.strip().upper()] = b.strip().upper()
    return m

def parse_listeners(value: Optional[str], pmap: Dict[str, str]) -> Tuple[List[Listener], List[str]]:
    out: List[Listener] = []
    bad: List[str] = []
    if not value:
        return out, bad
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        m = _LISTENER_RE.match(part)
        if not m:
            bad.append(part)
            continue
        name = m.group(1).upper()
        proto = pmap.get(name, name if name in _SECURE_PROTOCOLS else "?")
        out.append(Listener(name, m.group(2) or "", int(m.group(3) or 0), proto, part))
    return out, bad

class Broker:
    """Effective security view of a broker / controller properties file."""

    def __init__(self, pf: PropsFile, role: str) -> None:
        self.pf = pf
        self.role = role
        self.pmap = parse_proto_map(pf)
        lv = pf.get("listeners")
        self.default_listeners = False
        if lv is None and is_broker_role(role):
            if pf.has("port") or pf.has("host.name"):
                lv = "PLAINTEXT://" + (pf.get("host.name") or "") + ":" + (pf.get("port") or "9092")
            elif role != ROLE_KRAFT_CONTROLLER:
                lv = "PLAINTEXT://:9092"
                self.default_listeners = True
        self.listeners, self.bad_listeners = parse_listeners(lv, self.pmap)
        self.advertised, self.bad_adv = parse_listeners(pf.get("advertised.listeners"), self.pmap)
        self.controller_names = [x.strip().upper() for x in
                                 (pf.get("controller.listener.names") or "").split(",") if x.strip()]

    def by_name(self, name: str) -> Optional[Listener]:
        for l in self.listeners:
            if l.name == name.upper():
                return l
        return None

    def lget(self, lname: str, key: str, default: Optional[str] = None) -> Optional[str]:
        """Listener-scoped override: listener.name.<lname>.<key> falls back to <key>."""
        v = self.pf.get("listener.name." + lname.lower() + "." + key)
        if v is None:
            v = self.pf.get("listener.name." + lname.upper() + "." + key)
        if v is None:
            v = self.pf.get(key, default)
        return v

    def lkey_line(self, lname: str, key: str) -> int:
        for k in ("listener.name." + lname.lower() + "." + key, key):
            if self.pf.has(k):
                return self.pf.line(k)
        return self.pf.line("listeners")

    def mechanisms(self, lname: str) -> List[str]:
        v = self.lget(lname, "sasl.enabled.mechanisms")
        if v is None:
            return []
        return [m.strip().upper() for m in v.split(",") if m.strip()]

    def inter_broker(self) -> Tuple[Optional[str], str, int]:
        """Return (listener name, protocol, line) of the inter-broker channel."""
        ib = self.pf.get("inter.broker.listener.name")
        if ib:
            ib = ib.strip().upper()
            return ib, self.pmap.get(ib, "?"), self.pf.line("inter.broker.listener.name")
        proto = (self.pf.get("security.inter.broker.protocol") or "PLAINTEXT").strip().upper()
        line = self.pf.line("security.inter.broker.protocol")
        for l in self.listeners:
            if l.protocol == proto and l.name not in self.controller_names:
                return l.name, proto, line
        return None, proto, line

    def client_auth(self, lname: str) -> str:
        return (self.lget(lname, "ssl.client.auth") or "none").strip().lower()

    def jaas_inline(self) -> List[Prop]:
        return self.pf.keys_like(r"(^|\.)sasl\.jaas\.config$")

    def summary(self) -> Dict[str, Any]:
        ib, ibp, _ = self.inter_broker()
        return {
            "role": self.role,
            "listeners": [l.to_dict() for l in self.listeners],
            "advertised": [l.raw for l in self.advertised],
            "inter_broker": (ib or "-") + " (" + ibp + ")",
            "controller_listeners": self.controller_names,
            "authorizer": self.pf.get("authorizer.class.name") or "(none)",
            "allow_everyone": self.pf.get("allow.everyone.if.no.acl.found") or "false (default)",
            "sasl_mechanisms": self.pf.get("sasl.enabled.mechanisms") or "-",
            "zookeeper": self.pf.get("zookeeper.connect") or "-",
            "quorum": (self.pf.get("controller.quorum.voters") or
                       self.pf.get("controller.quorum.bootstrap.servers") or "-"),
        }
