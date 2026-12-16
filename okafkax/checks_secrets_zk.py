from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .checks_sasl_tls import _check_store, tls_param_checks
from .jaas_parser import JaasFile
from .java_properties import Prop, PropsFile
from .knowledge_base import _COMMON_PASSWORDS, _SECRET_KEY_RE
from .listener_model import Broker, host_class
from .path_helpers import is_group_readable, is_world_readable, mode_str
from .role_detection import ROLE_BROKER_ZK, ROLE_KRAFT_COMBINED, is_kraft
from .rule_catalogue import finding
from .secret_strength import is_externalised, mask_secret, secret_weakness

# ═══════════════════════════════════════════════════════════════
# CHECKS — SECRETS AT REST / ZOOKEEPER / KRAFT QUORUM
# ═══════════════════════════════════════════════════════════════


def secret_props(pf: PropsFile) -> List[Prop]:
    return [p for p in pf.order if pf.props.get(p.key) is p and _SECRET_KEY_RE.search(p.key)]

def check_secrets(pf: PropsFile) -> List[Dict[str, Any]]:
    d = pf.display
    f: List[Dict[str, Any]] = []
    secrets = secret_props(pf)
    if not secrets:
        return f
    world = is_world_readable(pf.path)
    group = is_group_readable(pf.path)
    externalised = []
    for p in secrets:
        if is_externalised(p.value):
            externalised.append(p.key)
            continue
        if not p.value:
            continue
        ev = p.key + "=" + mask_secret(p.value) + " (file mode " + mode_str(pf.path) + ")"
        if world:
            f.append(finding("KFX-050", file=d, line=p.line, evidence=ev))
        elif group:
            f.append(finding("KFX-051", file=d, line=p.line, evidence=ev))
        else:
            f.append(finding("KFX-053", file=d, line=p.line, evidence=p.key))
        why = secret_weakness(p.value)
        if why:
            f.append(finding("KFX-052", file=d, line=p.line, evidence=p.key + ": " + why,
                             severity="high" if p.value.strip().lower() in _COMMON_PASSWORDS
                             else "medium"))
    if externalised and len(externalised) == len([p for p in secrets if p.value]):
        f.append(finding("KFX-054", file=d, evidence=", ".join(externalised[:4])))
    return f

# ═══════════════════════════════════════════════════════════════
# CHECKS — BROKER → ZOOKEEPER
# ═══════════════════════════════════════════════════════════════

def zk_hosts(connect: str) -> Tuple[List[Tuple[str, int]], str]:
    chroot = ""
    s = connect.strip()
    if "/" in s:
        s, chroot = s.split("/", 1)
        chroot = "/" + chroot
    hosts = []
    for h in s.split(","):
        h = h.strip()
        if not h:
            continue
        if h.startswith("["):
            m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", h)
            if m:
                hosts.append((m.group(1), int(m.group(2) or 2181)))
            continue
        if ":" in h:
            a, p = h.rsplit(":", 1)
            hosts.append((a, int(p) if p.isdigit() else 2181))
        else:
            hosts.append((h, 2181))
    return hosts, chroot

def check_zkclient(b: Broker, jaas: List[JaasFile], jvm_flags: Dict[str, str]) -> List[Dict[str, Any]]:
    pf = b.pf
    d = pf.display
    f: List[Dict[str, Any]] = []
    if b.role != ROLE_BROKER_ZK:
        return f
    zc = pf.get("zookeeper.connect")
    if not zc:
        return f
    f.append(finding("KFX-063", file=d, line=pf.line("zookeeper.connect"), evidence=zc))
    hosts, chroot = zk_hosts(zc)
    zk_tls = pf.bool("zookeeper.ssl.client.enable", False)
    zk_sasl_jaas = any(j.section("Client") for j in jaas)
    zk_mtls = bool(pf.get("zookeeper.ssl.keystore.location")) and zk_tls
    if not pf.bool("zookeeper.set.acl", False):
        f.append(finding("KFX-060", file=d, line=pf.line("zookeeper.set.acl"),
                         evidence="zookeeper.set.acl=" + str(pf.get("zookeeper.set.acl") or "false (default)")))
    elif not (zk_sasl_jaas or zk_mtls):
        f.append(finding("KFX-064", file=d, line=pf.line("zookeeper.set.acl"),
                         evidence="no JAAS `Client` section and no zookeeper.ssl.keystore"))
    remote = [h for h, _ in hosts if host_class(h) != "loopback"]
    if remote and not zk_tls:
        f.append(finding("KFX-061", file=d, line=pf.line("zookeeper.connect"),
                         evidence=", ".join(remote[:4])))
    if not chroot:
        f.append(finding("KFX-062", file=d, line=pf.line("zookeeper.connect"), evidence=zc))
    if jvm_flags.get("zookeeper.sasl.client", "").lower() == "false":
        f.append(finding("KFX-123", file=d, evidence="-Dzookeeper.sasl.client=false"))
    tls_param_checks(pf, r"^zookeeper\.ssl\.cipher\.suites$", r"^zookeeper\.ssl\.(enabled\.protocols|protocol)$", f)
    for key in ("zookeeper.ssl.keystore.location", "zookeeper.ssl.truststore.location"):
        f.extend(_check_store(pf, key, pf.ctx))
    return f

# ═══════════════════════════════════════════════════════════════
# CHECKS — KRAFT QUORUM
# ═══════════════════════════════════════════════════════════════

def check_kraft(b: Broker) -> List[Dict[str, Any]]:
    pf = b.pf
    d = pf.display
    f: List[Dict[str, Any]] = []
    if not is_kraft(b.role):
        return f
    f.append(finding("KFX-090", file=d, line=pf.line("process.roles"),
                     evidence="process.roles=" + str(pf.get("process.roles"))))
    if b.role == ROLE_KRAFT_COMBINED:
        f.append(finding("KFX-092", file=d, line=pf.line("process.roles"), evidence=str(pf.get("process.roles"))))
    if not pf.has("node.id"):
        f.append(finding("KFX-095", file=d, evidence="node.id missing"))
    if not b.controller_names:
        f.append(finding("KFX-094", file=d, evidence="controller.listener.names unset"))
    voters = pf.get("controller.quorum.voters")
    boot = pf.get("controller.quorum.bootstrap.servers")
    if not voters and not boot:
        f.append(finding("KFX-096", file=d, evidence="no voters / bootstrap servers"))
    elif voters:
        vs = [v for v in voters.split(",") if v.strip()]
        if len(vs) == 1:
            f.append(finding("KFX-093", file=d, line=pf.line("controller.quorum.voters"), evidence=voters))
        if len(vs) in (2, 4):
            f.append(finding("KFX-093", file=d, line=pf.line("controller.quorum.voters"),
                             evidence=str(len(vs)) + " voters (even count: no extra fault tolerance)",
                             title="Even-sized controller quorum"))
    if pf.has("zookeeper.connect") and not pf.bool("zookeeper.metadata.migration.enable", False):
        f.append(finding("KFX-135", file=d, line=pf.line("zookeeper.connect"),
                         evidence="zookeeper.connect ignored in KRaft mode"))
    return f

# ═══════════════════════════════════════════════════════════════
