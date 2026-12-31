from __future__ import annotations

from .presence import path_exists
from typing import Any, Dict, List
import re

from .checks_sasl_tls import tls_param_checks
from .config import CONFIG
from .jaas_parser import JaasFile
from .java_properties import PropsFile
from .knowledge_base import _TEMP_DIRS
from .listener_model import Broker, host_class
from .path_helpers import is_group_readable, is_world_readable, mode_str
from .role_detection import ROLE_KRAFT_CONTROLLER
from .rule_catalogue import finding
from .secret_strength import is_externalised, mask_secret, secret_weakness

# ═══════════════════════════════════════════════════════════════
# CHECKS — TOPICS / ZOOKEEPER SERVER / JAAS FILES
# ═══════════════════════════════════════════════════════════════


def _in_tmp(path: str) -> bool:
    p = path.strip()
    return any(p == t or p.startswith(t + "/") for t in _TEMP_DIRS)

def check_topics(b: Broker) -> List[Dict[str, Any]]:
    pf = b.pf
    d = pf.display
    f: List[Dict[str, Any]] = []
    if b.role == ROLE_KRAFT_CONTROLLER:
        md = pf.get("metadata.log.dir") or pf.get("log.dirs") or pf.get("log.dir") or "/tmp/kafka-logs"
        if any(_in_tmp(x) for x in md.split(",")):
            f.append(finding("KFX-102", file=d, line=pf.line("log.dirs") or pf.line("metadata.log.dir"),
                             evidence=md))
        return f
    ac = pf.get("auto.create.topics.enable")
    if ac is None or ac.strip().lower() == "true":
        sev = "medium" if (pf.bool("allow.everyone.if.no.acl.found") or
                           not pf.get("authorizer.class.name")) else "low"
        f.append(finding("KFX-100", file=d, line=pf.line("auto.create.topics.enable"),
                         evidence="auto.create.topics.enable=" + (ac if ac is not None else "true (default)"),
                         severity=sev))
    dt = pf.get("delete.topic.enable")
    if dt is None or dt.strip().lower() == "true":
        f.append(finding("KFX-101", file=d, line=pf.line("delete.topic.enable"),
                         evidence="delete.topic.enable=" + (dt or "true (default)")))
    ld = pf.get("log.dirs") or pf.get("log.dir") or "/tmp/kafka-logs"
    tmp = [x for x in ld.split(",") if _in_tmp(x)]
    if tmp:
        f.append(finding("KFX-102", file=d, line=pf.line("log.dirs") or pf.line("log.dir"),
                         evidence=", ".join(tmp) + ("" if pf.has("log.dirs") or pf.has("log.dir")
                                                    else " (default)")))
    if pf.bool("unclean.leader.election.enable", False):
        f.append(finding("KFX-103", file=d, line=pf.line("unclean.leader.election.enable"),
                         evidence="unclean.leader.election.enable=true"))
    rf_keys = ("default.replication.factor", "offsets.topic.replication.factor",
               "transaction.state.log.replication.factor")
    ones = [k for k in rf_keys if pf.has(k) and pf.int(k, 3) == 1]
    if ones:
        f.append(finding("KFX-104", file=d, line=pf.line(ones[0]), evidence=", ".join(k + "=1" for k in ones)))
    if pf.has("min.insync.replicas") and pf.int("min.insync.replicas", 2) <= 1:
        f.append(finding("KFX-107", file=d, line=pf.line("min.insync.replicas"),
                         evidence="min.insync.replicas=" + str(pf.get("min.insync.replicas"))))
    if not pf.has("max.connections.per.ip"):
        f.append(finding("KFX-105", file=d, evidence="max.connections.per.ip unset"))
    for k, lim in (("message.max.bytes", 100 * 1024 * 1024), ("socket.request.max.bytes", 200 * 1024 * 1024)):
        if pf.has(k) and pf.int(k, 0) > lim:
            f.append(finding("KFX-106", file=d, line=pf.line(k), evidence=k + "=" + str(pf.get(k))))
    return f

# ═══════════════════════════════════════════════════════════════
# CHECKS — ZOOKEEPER SERVER
# ═══════════════════════════════════════════════════════════════

def check_zookeeper(pf: PropsFile, jaas: List[JaasFile]) -> List[Dict[str, Any]]:
    d = pf.display
    f: List[Dict[str, Any]] = []
    f.append(finding("KFX-082", file=d, evidence="clientPort=" + str(pf.get("clientPort") or "-") +
                     " secureClientPort=" + str(pf.get("secureClientPort") or "-")))
    providers = [p for p in pf.keys_like(r"^authProvider\.") if p.value.strip()]
    sasl_prov = any("SASLAuthenticationProvider" in p.value for p in providers)
    x509_prov = any("X509AuthenticationProvider" in p.value for p in providers)
    enforce = (pf.bool("sessionRequireClientSASLAuth") or pf.bool("enforce.auth.enabled") or
               bool(pf.get("requireClientAuthScheme")))
    secure = pf.get("secureClientPort")
    plain = pf.get("clientPort")
    ssl_need = (pf.get("ssl.clientAuth") or "need").strip().lower() in ("need", "required")
    authed = (sasl_prov and enforce) or (secure and not plain and ssl_need and x509_prov)
    if not providers and not enforce:
        sev = "critical"
        if plain and host_class(pf.get("clientPortAddress") or "") == "loopback":
            sev = "medium"
        f.append(finding("KFX-070", file=d, line=pf.line("clientPort"),
                         evidence="no authProvider.*, no SASL enforcement", severity=sev))
    elif sasl_prov and not enforce:
        f.append(finding("KFX-076", file=d, line=providers[0].line, evidence=providers[0].key + "=" +
                         providers[0].value.rsplit(".", 1)[-1]))
    elif not authed and not sasl_prov and x509_prov and plain:
        f.append(finding("KFX-076", file=d, line=providers[0].line,
                         evidence="x509 provider but plaintext clientPort still open",
                         title="Certificate auth configured but plaintext port bypasses it"))
    if pf.get("skipACL", "").strip().lower() in ("yes", "true"):
        f.append(finding("KFX-071", file=d, line=pf.line("skipACL"), evidence="skipACL=" + str(pf.get("skipACL"))))
    wl = pf.get("4lw.commands.whitelist")
    if wl is not None and "*" in wl:
        f.append(finding("KFX-072", file=d, line=pf.line("4lw.commands.whitelist"), evidence=wl))
    elif wl:
        risky = [c for c in re.split(r"[,\s]+", wl) if c.strip() in ("dump", "envi", "cons", "wchc", "wchp", "crst", "srst")]
        if risky:
            f.append(finding("KFX-072", file=d, line=pf.line("4lw.commands.whitelist"),
                             evidence=", ".join(risky), severity="medium",
                             title="Sensitive four-letter-word commands whitelisted"))
    adm = pf.get("admin.enableServer")
    if adm is None or adm.strip().lower() == "true":
        addr = pf.get("admin.serverAddress") or "0.0.0.0"
        if host_class(addr) != "loopback":
            f.append(finding("KFX-073", file=d, line=pf.line("admin.enableServer"),
                             evidence="admin.enableServer=" + (adm or "true (default)") + " on " + addr +
                             ":" + str(pf.get("admin.serverPort") or "8080")))
    if plain and not secure:
        f.append(finding("KFX-074", file=d, line=pf.line("clientPort"), evidence="clientPort=" + plain))
    if plain and not pf.get("clientPortAddress"):
        f.append(finding("KFX-083", file=d, line=pf.line("clientPort"), evidence="clientPort=" + plain))
    servers = [p for p in pf.order if re.match(r"^server\.\d+$", p.key)]
    if len(servers) > 1:
        q_sasl = pf.bool("quorum.auth.enableSasl") and pf.bool("quorum.auth.learnerRequireSasl") \
            and pf.bool("quorum.auth.serverRequireSasl")
        q_ssl = pf.bool("sslQuorum")
        if not q_sasl and not q_ssl:
            f.append(finding("KFX-075", file=d, line=servers[0].line,
                             evidence=str(len(servers)) + " servers, sslQuorum/quorum.auth.* off"))
    if pf.has("maxClientCnxns") and pf.int("maxClientCnxns", 60) == 0:
        f.append(finding("KFX-077", file=d, line=pf.line("maxClientCnxns"), evidence="maxClientCnxns=0"))
    if pf.int("autopurge.purgeInterval", 0) == 0:
        f.append(finding("KFX-078", file=d, line=pf.line("autopurge.purgeInterval"),
                         evidence="autopurge.purgeInterval=" + str(pf.get("autopurge.purgeInterval") or "0 (default)")))
    for k in ("dataDir", "dataLogDir"):
        v = pf.get(k)
        if v and _in_tmp(v):
            f.append(finding("KFX-079", file=d, line=pf.line(k), evidence=k + "=" + v))
    if pf.bool("reconfigEnabled"):
        f.append(finding("KFX-080", file=d, line=pf.line("reconfigEnabled"), evidence="reconfigEnabled=true",
                         severity="high" if not providers else "medium"))
    if secure and (pf.get("ssl.clientAuth") or "").strip().lower() in ("none", "want"):
        f.append(finding("KFX-081", file=d, line=pf.line("ssl.clientAuth"), evidence="ssl.clientAuth=" +
                         str(pf.get("ssl.clientAuth"))))
    tls_param_checks(pf, r"^ssl\.(quorum\.)?ciphersuites$", r"^ssl\.(quorum\.)?(enabledProtocols|protocol)$", f)
    for p in pf.keys_like(r"^ssl\.(quorum\.)?hostnameVerification$"):
        if p.value.strip().lower() == "false":
            f.append(finding("KFX-043", file=d, line=p.line, evidence=p.key + "=false"))
    for p in pf.keys_like(r"^ssl\.(quorum\.)?(keyStore|trustStore)\.location$"):
        loc = p.value
        rp = pf.ctx.real(loc, pf.path.parent)
        if not path_exists(rp):
            f.append(finding("KFX-045", file=d, line=p.line, evidence=p.key + "=" + loc))
        elif CONFIG.get("check_perms", True) and "keyStore" in p.key and is_world_readable(rp):
            f.append(finding("KFX-046", file=d, line=p.line, evidence=loc + " mode " + mode_str(rp)))
    return f

# ═══════════════════════════════════════════════════════════════
# CHECKS — JAAS FILES
# ═══════════════════════════════════════════════════════════════

_SERVER_SECTIONS_RE = re.compile(r"(^|\.)(KafkaServer|Server|QuorumServer|KafkaController)$", re.I)

def check_jaas(j: JaasFile) -> List[Dict[str, Any]]:
    d = j.display
    f: List[Dict[str, Any]] = []
    if j.error:
        f.append(finding("KFX-136", file=d, evidence=j.error))
        return f
    for e in j.errors[:5]:
        f.append(finding("KFX-115", file=d, evidence=e))
    f.append(finding("KFX-118", file=d, evidence=", ".join(
        s.name + "[" + "/".join(m.short for m in s.modules) + "]" for s in j.sections) or "(no sections)"))
    has_pw = False
    for s in j.sections:
        server_side = bool(_SERVER_SECTIONS_RE.search(s.name))
        for m in s.modules:
            users = m.users()
            pw = m.options.get("password")
            if users or pw:
                has_pw = True
            if users and "PlainLoginModule" in m.cls and server_side:
                f.append(finding("KFX-110", file=d, line=m.line,
                                 evidence=s.name + ": " + str(len(users)) + " user_ entries (" +
                                 ", ".join(sorted(users)[:5]) + ")"))
            if users and "DigestLoginModule" in m.cls and "super" in users:
                f.append(finding("KFX-114", file=d, line=m.line, evidence=s.name + ": user_super"))
            for u, secret in list(users.items()) + ([(m.options.get("username", "password"), pw)] if pw else []):
                if is_externalised(secret):
                    continue
                why = secret_weakness(secret or "")
                if why:
                    f.append(finding("KFX-111", file=d, line=m.line,
                                     evidence=s.name + " " + u + "=" + mask_secret(secret or "") + ": " + why))
            if "Krb5LoginModule" in m.cls and server_side:
                ut = m.options.get("useTicketCache", "false").lower() == "true"
                kt = m.options.get("useKeyTab", "false").lower() == "true" and m.options.get("keyTab")
                if ut or not kt:
                    f.append(finding("KFX-112", file=d, line=m.line,
                                     evidence=s.name + " useTicketCache=" + str(ut).lower() +
                                     " useKeyTab=" + m.options.get("useKeyTab", "false")))
            kt_path = m.options.get("keyTab")
            if kt_path and CONFIG.get("check_perms", True):
                rp = j.ctx.real(kt_path, j.path.parent if j.path else None)
                if path_exists(rp) and (is_world_readable(rp) or is_group_readable(rp)):
                    f.append(finding("KFX-116", file=d, line=m.line, evidence=kt_path + " mode " + mode_str(rp),
                                     severity="high" if is_world_readable(rp) else "medium"))
            if m.options.get("debug", "").lower() == "true":
                f.append(finding("KFX-113", file=d, line=m.line, evidence=s.name + "/" + m.short))
            if "OAuthBearerLoginModule" in m.cls and any(k.startswith("unsecuredLogin") for k in m.options):
                f.append(finding("KFX-119", file=d, line=m.line, evidence=s.name))
    if has_pw and j.path is not None and CONFIG.get("check_perms", True):
        if is_world_readable(j.path):
            f.append(finding("KFX-117", file=d, evidence="mode " + mode_str(j.path)))
        elif is_group_readable(j.path):
            f.append(finding("KFX-117", file=d, evidence="mode " + mode_str(j.path), severity="low",
                             title="JAAS file with passwords is group-readable"))
    return f
