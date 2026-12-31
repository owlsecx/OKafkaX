from __future__ import annotations

from .java_properties import PropsFile

# ═══════════════════════════════════════════════════════════════
# ROLE DETECTION
# ═══════════════════════════════════════════════════════════════


ROLE_BROKER_ZK = "broker (ZooKeeper mode)"
ROLE_KRAFT_BROKER = "KRaft broker"
ROLE_KRAFT_CONTROLLER = "KRaft controller"
ROLE_KRAFT_COMBINED = "KRaft combined"
ROLE_ZOOKEEPER = "ZooKeeper server"
ROLE_CLIENT = "client / connect properties"
ROLE_UNKNOWN = "unknown"

def detect_role(pf: PropsFile) -> str:
    keys = set(pf.props)
    roles = (pf.get("process.roles") or "").replace(" ", "").lower()
    if roles:
        rs = set(roles.split(","))
        if {"broker", "controller"} <= rs:
            return ROLE_KRAFT_COMBINED
        if "controller" in rs:
            return ROLE_KRAFT_CONTROLLER
        return ROLE_KRAFT_BROKER
    zk_hits = len(keys & {"tickTime", "dataDir", "clientPort", "initLimit", "syncLimit",
                          "secureClientPort", "4lw.commands.whitelist", "maxClientCnxns"})
    if zk_hits >= 2 or (zk_hits >= 1 and any(k.startswith("server.") and k[7:].isdigit()
                                             for k in keys)):
        return ROLE_ZOOKEEPER
    if keys & {"broker.id", "zookeeper.connect", "log.dirs", "log.dir", "listeners",
               "num.partitions", "inter.broker.listener.name"}:
        return ROLE_BROKER_ZK
    if keys & {"bootstrap.servers", "group.id", "security.protocol", "key.serializer",
               "plugin.path"}:
        return ROLE_CLIENT
    return ROLE_UNKNOWN

def is_broker_role(role: str) -> bool:
    return role in (ROLE_BROKER_ZK, ROLE_KRAFT_BROKER, ROLE_KRAFT_COMBINED, ROLE_KRAFT_CONTROLLER)

def is_kraft(role: str) -> bool:
    return role in (ROLE_KRAFT_BROKER, ROLE_KRAFT_CONTROLLER, ROLE_KRAFT_COMBINED)
