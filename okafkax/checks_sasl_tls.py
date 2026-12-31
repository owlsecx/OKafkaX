from __future__ import annotations

from .presence import path_exists
from typing import Any, Dict, List
import re

from .config import CONFIG
from .jaas_parser import JaasFile, parse_inline_jaas
from .java_properties import PropsFile
from .knowledge_base import _LEGACY_PROTOCOLS, _WEAK_CIPHER_RE
from .listener_model import Broker
from .path_helpers import Ctx, is_world_readable, mode_str
from .rule_catalogue import finding
from .secret_strength import is_externalised, mask_secret, secret_weakness

# ═══════════════════════════════════════════════════════════════
# CHECKS — SASL / TLS
# ═══════════════════════════════════════════════════════════════


_UNSECURED_OAUTH_RE = re.compile(r"OAuthBearerUnsecured", re.I)

def inline_jaas_secrets(pf: PropsFile) -> List[Dict[str, Any]]:
    """Cleartext passwords / user_ stores embedded in any *sasl.jaas.config value."""
    d = pf.display
    f: List[Dict[str, Any]] = []
    world = is_world_readable(pf.path)
    for p in pf.keys_like(r"(^|\.)sasl\.jaas\.config$"):
        for m in parse_inline_jaas(p.value):
            pw = m.options.get("password")
            users = m.users()
            if (pw and not is_externalised(pw)) or users:
                ev = p.key + ": " + m.short + (" password=" + mask_secret(pw) if pw else "")
                if users:
                    ev += " user_" + ",user_".join(sorted(users))
                f.append(finding("KFX-033", file=d, line=p.line, evidence=ev,
                                 severity="high" if world or users else "medium"))
                for u, s in list(users.items()) + ([("password", pw)] if pw else []):
                    why = secret_weakness(s or "")
                    if why and not is_externalised(s):
                        f.append(finding("KFX-052", file=d, line=p.line, evidence=p.key + " " + u + ": " + why))
            if "OAuthBearerLoginModule" in m.cls and any(k.startswith("unsecuredLogin") for k in m.options):
                f.append(finding("KFX-119", file=d, line=p.line, evidence=p.key))
    return f

def check_sasl(b: Broker, jaas: List[JaasFile]) -> List[Dict[str, Any]]:
    pf = b.pf
    d = pf.display
    f: List[Dict[str, Any]] = []
    sasl_ls = [l for l in b.listeners if l.sasl]
    if pf.has("sasl.enabled.mechanisms") and not sasl_ls:
        f.append(finding("KFX-035", file=d, line=pf.line("sasl.enabled.mechanisms"),
                         evidence="sasl.enabled.mechanisms=" + str(pf.get("sasl.enabled.mechanisms"))))
    jaas_server = any(j.section("KafkaServer") or
                      any(j.section(l.name.lower() + ".KafkaServer") for l in sasl_ls)
                      for j in jaas)
    inline = b.jaas_inline()
    for l in sasl_ls:
        mechs = b.mechanisms(l.name)
        if not mechs:
            f.append(finding("KFX-039", file=d, line=pf.line("listeners"), evidence=l.name))
            mechs = ["GSSAPI"]
        if "PLAIN" in mechs:
            if not l.tls:
                f.append(finding("KFX-030", file=d, line=b.lkey_line(l.name, "sasl.enabled.mechanisms"),
                                 evidence=l.name + "/" + l.protocol + " mechanisms=" + ",".join(mechs)))
            else:
                f.append(finding("KFX-031", file=d, line=b.lkey_line(l.name, "sasl.enabled.mechanisms"),
                                 evidence=l.name + " mechanisms=" + ",".join(mechs)))
        if "GSSAPI" in mechs and not b.lget(l.name, "sasl.kerberos.service.name"):
            f.append(finding("KFX-032", file=d, line=pf.line("listeners"), evidence=l.name))
        if "SCRAM-SHA-256" in mechs and "SCRAM-SHA-512" not in mechs:
            f.append(finding("KFX-034", file=d, line=b.lkey_line(l.name, "sasl.enabled.mechanisms"),
                             evidence=l.name))
        if "OAUTHBEARER" in mechs:
            handler = (b.lget(l.name, "oauthbearer.sasl.server.callback.handler.class") or
                       b.lget(l.name, "sasl.server.callback.handler.class") or "")
            jwks = b.lget(l.name, "sasl.oauthbearer.jwks.endpoint.url") or ""
            for p in pf.keys_like(r"oauthbearer\.sasl\.server\.callback\.handler\.class$"):
                handler = handler or p.value
            if (not handler and not jwks) or _UNSECURED_OAUTH_RE.search(handler):
                f.append(finding("KFX-037", file=d, line=pf.line("sasl.enabled.mechanisms"),
                                 evidence=l.name + " handler=" + (handler or "(default unsecured)")))
        has_inline = any(p.key.startswith("listener.name." + l.name.lower() + ".") or
                         p.key == "sasl.jaas.config" for p in inline)
        if not has_inline and not jaas_server:
            f.append(finding("KFX-036", file=d, line=pf.line("listeners"), evidence=l.name))
    if sasl_ls and pf.int("connections.max.reauth.ms", 0) == 0:
        f.append(finding("KFX-038", file=d, line=pf.line("connections.max.reauth.ms"),
                         evidence="connections.max.reauth.ms=" + str(pf.get("connections.max.reauth.ms") or "0 (default)")))
    f.extend(inline_jaas_secrets(pf))
    return f

# ═══════════════════════════════════════════════════════════════
# CHECKS — TLS
# ═══════════════════════════════════════════════════════════════

def weak_ciphers(value: str) -> List[str]:
    return [c.strip() for c in re.split(r"[,\s]+", value or "") if c.strip()
            and _WEAK_CIPHER_RE.search(c.strip())]

def legacy_protocols(value: str) -> List[str]:
    return [p.strip() for p in re.split(r"[,\s]+", value or "") if p.strip().upper() in _LEGACY_PROTOCOLS]

def tls_param_checks(pf: PropsFile, cipher_rx: str, proto_rx: str,
                     ff: List[Dict[str, Any]]) -> None:
    """Shared cipher-suite / protocol-version checks for any key naming scheme."""
    for p in pf.keys_like(cipher_rx):
        weak = weak_ciphers(p.value)
        if weak:
            ff.append(finding("KFX-041", file=pf.display, line=p.line,
                              evidence=p.key + ": " + ", ".join(weak[:6]) +
                              (" (+" + str(len(weak) - 6) + ")" if len(weak) > 6 else "")))
    for p in pf.keys_like(proto_rx):
        if legacy_protocols(p.value):
            ff.append(finding("KFX-042", file=pf.display, line=p.line, evidence=p.key + "=" + p.value))

def _check_store(pf: PropsFile, key: str, ctx: Ctx) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    loc = pf.get(key)
    if not loc or is_externalised(loc):
        return f
    rp = ctx.real(loc, pf.path.parent)
    if not path_exists(rp):
        f.append(finding("KFX-045", file=pf.display, line=pf.line(key), evidence=key + "=" + loc))
        return f
    if CONFIG.get("check_perms", True) and "keystore" in key.lower() and is_world_readable(rp):
        f.append(finding("KFX-046", file=pf.display, line=pf.line(key),
                         evidence=loc + " mode " + mode_str(rp)))
    return f

def check_tls(b: Broker) -> List[Dict[str, Any]]:
    pf = b.pf
    d = pf.display
    f: List[Dict[str, Any]] = []
    tls_ls = [l for l in b.listeners if l.tls]
    for l in tls_ls:
        has_ks = b.lget(l.name, "ssl.keystore.location") or b.lget(l.name, "ssl.keystore.certificate.chain")
        if not has_ks:
            f.append(finding("KFX-044", file=d, line=pf.line("listeners"), evidence=l.name))
        if l.protocol == "SSL" and l.name not in b.controller_names:
            ca = b.client_auth(l.name)
            if ca == "none":
                f.append(finding("KFX-040", file=d, line=b.lkey_line(l.name, "ssl.client.auth"),
                                 evidence=l.name + " ssl.client.auth=" +
                                 (b.lget(l.name, "ssl.client.auth") or "none (default)")))
            elif ca == "requested":
                f.append(finding("KFX-091", file=d, line=b.lkey_line(l.name, "ssl.client.auth"),
                                 evidence=l.name))
        if b.client_auth(l.name) == "required" and not (b.lget(l.name, "ssl.truststore.location") or
                                                          b.lget(l.name, "ssl.truststore.certificates")):
            f.append(finding("KFX-049", file=d, line=b.lkey_line(l.name, "ssl.client.auth"), evidence=l.name))
    for p in pf.keys_like(r"(^|\.)ssl\.client\.auth$"):
        if p.value.strip().lower() == "none" and not tls_ls:
            f.append(finding("KFX-040", file=d, line=p.line, evidence=p.key + "=none (no TLS listener)",
                             severity="low"))
    tls_param_checks(pf, r"(^|\.)ssl\.cipher\.suites$", r"(^|\.)ssl\.(enabled\.protocols|protocol)$", f)
    for p in pf.keys_like(r"(^|\.)ssl\.endpoint\.identification\.algorithm$"):
        if not p.value.strip():
            f.append(finding("KFX-043", file=d, line=p.line, evidence=p.key + "= (empty)"))
    for p in pf.keys_like(r"(^|\.)ssl\.(keystore|truststore)\.type$"):
        if p.value.strip().upper() == "JKS":
            f.append(finding("KFX-047", file=d, line=p.line, evidence=p.key + "=JKS"))
    for p in pf.keys_like(r"(^|\.)ssl\.secure\.random\.implementation$"):
        if p.value.strip().upper() in ("SHA1PRNG", "NATIVEPRNGNONBLOCKING", "WINDOWS-PRNG"):
            f.append(finding("KFX-048", file=d, line=p.line, evidence=p.value))
    for p in pf.keys_like(r"(^|\.)ssl\.(keystore|truststore)\.location$"):
        f.extend(_check_store(pf, p.key, pf.ctx))
    for p in pf.keys_like(r"(^|\.)ssl\.keystore\.key$"):
        if "PRIVATE KEY" in p.value and is_world_readable(pf.path):
            f.append(finding("KFX-046", file=d, line=p.line,
                             evidence=p.key + " inline PEM key in world-readable file"))
    return f
