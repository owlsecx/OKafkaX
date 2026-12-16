from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import json
import os
import shutil
import tempfile

from .audit_scoring import audit_targets
from .config import CONFIG
from .exports import EXPORTERS
from .path_helpers import Ctx
from .rendering import render_result
from .role_detection import ROLE_BROKER_ZK
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_VULN = """# OKafkaX demo — deliberately insecure server.properties (ZooKeeper mode)
broker.id=0
listeners=PLAINTEXT://0.0.0.0:9092,SASL_PLAINTEXT://10.0.0.5:9093,SSL://:9094
advertised.listeners=PLAINTEXT://kafka1.example.com:9092
security.inter.broker.protocol=PLAINTEXT
sasl.enabled.mechanisms=PLAIN
authorizer.class.name=kafka.security.auth.SimpleAclAuthorizer
allow.everyone.if.no.acl.found=true
super.users=User:admin;User:ANONYMOUS
ssl.keystore.location={d}/kafka.keystore.jks
ssl.keystore.password=changeit
ssl.key.password=changeit
ssl.keystore.type=JKS
ssl.truststore.location={d}/missing.truststore.jks
ssl.truststore.password=changeit
ssl.client.auth=none
ssl.enabled.protocols=TLSv1.2,TLSv1.1,TLSv1
ssl.cipher.suites=TLS_RSA_WITH_RC4_128_SHA,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,SSL_RSA_EXPORT_WITH_DES40_CBC_SHA
ssl.endpoint.identification.algorithm=
listener.name.sasl_plaintext.plain.sasl.jaas.config=org.apache.kafka.common.security.plain.PlainLoginModule required \\
    username="admin" password="admin-secret" user_admin="admin-secret" user_alice="alice-secret";
zookeeper.connect=zk1.example.com:2181,zk2.example.com:2181
zookeeper.set.acl=false
auto.create.topics.enable=true
log.dirs=/tmp/kafka-logs
unclean.leader.election.enable=true
default.replication.factor=1
ssl.clinet.auth=required
allow.everyone.if.no.acl.found=false
allow.everyone.if.no.acl.found=true
"""

_DEMO_ZK = """# OKafkaX demo — insecure zookeeper.properties
dataDir=/tmp/zookeeper
clientPort=2181
maxClientCnxns=0
4lw.commands.whitelist=*
skipACL=yes
reconfigEnabled=true
server.1=zk1:2888:3888
server.2=zk2:2888:3888
server.3=zk3:2888:3888
"""

_DEMO_JAAS = """// OKafkaX demo — insecure kafka_server_jaas.conf
KafkaServer {
    org.apache.kafka.common.security.plain.PlainLoginModule required
    username="admin"
    password="admin-secret"
    user_admin="admin-secret"
    user_alice="alice-secret"
    debug=true;
};
Server {
    org.apache.zookeeper.server.auth.DigestLoginModule required
    user_super="zookeeper";
};
"""

_DEMO_HARD = """# OKafkaX demo — hardened KRaft broker (SASL_SSL everywhere)
process.roles=broker
node.id=4
controller.quorum.voters=1@ctrl1.internal:9097,2@ctrl2.internal:9097,3@ctrl3.internal:9097
controller.listener.names=CONTROLLER
listeners=SASL_SSL://10.0.0.5:9093
advertised.listeners=SASL_SSL://kafka1.internal:9093
listener.security.protocol.map=SASL_SSL:SASL_SSL,CONTROLLER:SSL
inter.broker.listener.name=SASL_SSL
sasl.enabled.mechanisms=SCRAM-SHA-512
sasl.mechanism.inter.broker.protocol=SCRAM-SHA-512
listener.name.sasl_ssl.scram-sha-512.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required \\
    username="broker" password="${{file:{d}/secrets.properties:broker.password}}";
listener.name.controller.ssl.client.auth=required
connections.max.reauth.ms=3600000
authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer
allow.everyone.if.no.acl.found=false
super.users=User:broker
config.providers=file
config.providers.file.class=org.apache.kafka.common.config.provider.FileConfigProvider
ssl.keystore.type=PKCS12
ssl.keystore.location={d}/broker.p12
ssl.keystore.password=${{file:{d}/secrets.properties:keystore.password}}
ssl.key.password=${{file:{d}/secrets.properties:key.password}}
ssl.truststore.type=PKCS12
ssl.truststore.location={d}/truststore.p12
ssl.truststore.password=${{file:{d}/secrets.properties:truststore.password}}
ssl.enabled.protocols=TLSv1.3,TLSv1.2
ssl.protocol=TLSv1.3
ssl.cipher.suites=TLS_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
ssl.endpoint.identification.algorithm=https
auto.create.topics.enable=false
delete.topic.enable=false
log.dirs=/var/lib/kafka/data
unclean.leader.election.enable=false
default.replication.factor=3
min.insync.replicas=2
max.connections.per.ip=1000
"""

_DEMO_EXPECT_VULN: List[Tuple[str, str]] = [
    ('KFX-001', 'PLAINTEXT listener on 0.0.0.0'), ('KFX-002', 'SASL_PLAINTEXT listener'),
    ('KFX-004', 'listener bound to all interfaces'), ('KFX-005', 'PLAINTEXT advertised to clients'),
    ('KFX-010', 'inter-broker PLAINTEXT'), ('KFX-020', 'allow.everyone.if.no.acl.found=true'),
    ('KFX-022', 'deprecated SimpleAclAuthorizer'), ('KFX-023', 'User:ANONYMOUS super user'),
    ('KFX-030', 'SASL/PLAIN on cleartext'), ('KFX-033', 'inline JAAS password'),
    ('KFX-040', 'ssl.client.auth=none'), ('KFX-041', 'weak cipher suites'),
    ('KFX-042', 'TLSv1 / TLSv1.1 enabled'), ('KFX-043', 'hostname verification disabled'),
    ('KFX-045', 'missing truststore file'), ('KFX-046', 'world-readable keystore'),
    ('KFX-047', 'JKS keystore'), ('KFX-050', 'world-readable store password'),
    ('KFX-052', "default secret 'changeit'"), ('KFX-060', 'zookeeper.set.acl=false'),
    ('KFX-061', 'unencrypted broker → ZooKeeper'), ('KFX-100', 'auto.create.topics.enable=true'),
    ('KFX-102', 'log.dirs in /tmp'), ('KFX-103', 'unclean leader election'), ('KFX-130', 'duplicate key'),
    ('KFX-131', 'misspelled ssl.clinet.auth'),
]

_DEMO_EXPECT_ZK: List[Tuple[str, str]] = [
    ('KFX-070', 'ZooKeeper without authentication'), ('KFX-071', 'skipACL=yes'),
    ('KFX-072', '4lw whitelist *'), ('KFX-073', 'AdminServer enabled'),
    ('KFX-075', 'quorum not authenticated'), ('KFX-079', 'dataDir in /tmp'),
]

_DEMO_EXPECT_JAAS: List[Tuple[str, str]] = [
    ('KFX-110', 'PlainLoginModule credential store'), ('KFX-111', 'weak JAAS passwords'),
    ('KFX-113', 'debug=true'), ('KFX-114', 'ZooKeeper user_super'), ('KFX-117', 'world-readable JAAS'),
]

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_check(rep: Dict[str, Any], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="okafkax-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        _demo_write(tmp / "kafka.keystore.jks", "DEMO-KEYSTORE\n", 0o644)
        vuln = _demo_write(tmp / "server.properties", _DEMO_VULN.format(d=str(tmp)), 0o644)
        zk = _demo_write(tmp / "zookeeper.properties", _DEMO_ZK, 0o644)
        jaas = _demo_write(tmp / "kafka_server_jaas.conf", _DEMO_JAAS, 0o644)
        hd = tmp / "hard"
        hd.mkdir(parents=True)
        os.chmod(hd, 0o750)
        _demo_write(hd / "broker.p12", "DEMO-PKCS12\n", 0o600)
        _demo_write(hd / "truststore.p12", "DEMO-PKCS12\n", 0o640)
        _demo_write(hd / "secrets.properties", "broker.password=" + "x" * 32 + "\n", 0o600)
        hard = _demo_write(hd / "server.properties", _DEMO_HARD.format(d=str(hd)), 0o640)

        ctx = Ctx(None)
        res_v = audit_targets([vuln], ctx, zk=[zk], jaas_paths=[jaas])
        res_h = audit_targets([hard], ctx)
        if verbose:
            render_result(res_v, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        by_target = {r["path"]: r for r in res_v["reports"]}
        rv = by_target.get(str(vuln))
        rz = by_target.get(str(zk))
        rj = by_target.get(str(jaas))
        missed: List[str] = []
        if not rv or not rz or not rj:
            err("expected three reports (broker, ZooKeeper, JAAS)")
            missed.append("reports")
        else:
            section("server.properties (PLAINTEXT + allow.everyone)")
            _demo_check(rv, _DEMO_EXPECT_VULN, missed)
            section("zookeeper.properties")
            _demo_check(rz, _DEMO_EXPECT_ZK, missed)
            section("kafka_server_jaas.conf")
            _demo_check(rj, _DEMO_EXPECT_JAAS, missed)
            if rv["role"] != ROLE_BROKER_ZK:
                err("role detection: " + rv["role"]); missed.append("role-broker")
            if rv["score"]["grade"] not in ("E", "F"):
                err("vulnerable broker graded " + rv["score"]["grade"] + " (expected E/F)")
                missed.append("grade")
        section("hardened SASL_SSL KRaft broker")
        rh = res_h["reports"][0]
        bad = [f for f in rh["findings"] if f["severity"] in ("critical", "high", "medium")]
        if bad:
            for f in bad:
                err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
            missed.append("hardened-fp")
        else:
            ok("hardened config: no medium/high/critical findings (grade " + rh["score"]["grade"] +
               ", role " + rh["role"] + ")")
        if "KFX-027" in {f["rule"] for f in rh["findings"]}:
            ok("KFX-027  default-deny authorizer recognised")
        else:
            err("KFX-027  default-deny authorizer not recognised"); missed.append("KFX-027")
        if "KFX-054" in {f["rule"] for f in rh["findings"]}:
            ok("KFX-054  ConfigProvider secrets recognised")
        else:
            err("KFX-054  ConfigProvider secrets not recognised"); missed.append("KFX-054")
        section("exports")
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                txt = fn(res_v)
                if fmt in ("json", "sarif"):
                    json.loads(txt)
                if "=changeit" in txt and not CONFIG.get("show_pass"):
                    raise ValueError("secret leaked into export")
                ok("export " + fmt.upper() + " ok (" + str(len(txt)) + " bytes)")
            except Exception as e:
                err("export " + fmt + " failed: " + str(e))
                missed.append("export-" + fmt)
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — all expected detections present.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
