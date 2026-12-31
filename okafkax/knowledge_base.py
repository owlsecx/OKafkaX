from __future__ import annotations

from typing import Dict, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


# Security-relevant Kafka broker / controller keys (used for typo detection).
KAFKA_KEYS: Set[str] = set("""
listeners advertised.listeners listener.security.protocol.map inter.broker.listener.name
security.inter.broker.protocol controller.listener.names process.roles node.id broker.id
controller.quorum.voters controller.quorum.bootstrap.servers authorizer.class.name
allow.everyone.if.no.acl.found super.users sasl.enabled.mechanisms sasl.mechanism.inter.broker.protocol
sasl.mechanism.controller.protocol sasl.jaas.config sasl.kerberos.service.name
sasl.server.callback.handler.class sasl.login.callback.handler.class sasl.oauthbearer.jwks.endpoint.url
sasl.oauthbearer.expected.audience sasl.oauthbearer.expected.issuer sasl.oauthbearer.token.endpoint.url
connections.max.reauth.ms ssl.client.auth ssl.cipher.suites ssl.enabled.protocols ssl.protocol
ssl.endpoint.identification.algorithm ssl.keystore.location ssl.keystore.password ssl.keystore.type
ssl.key.password ssl.truststore.location ssl.truststore.password ssl.truststore.type
ssl.keystore.certificate.chain ssl.keystore.key ssl.truststore.certificates ssl.secure.random.implementation
ssl.principal.mapping.rules ssl.engine.factory.class ssl.keymanager.algorithm ssl.trustmanager.algorithm
zookeeper.connect zookeeper.set.acl zookeeper.ssl.client.enable zookeeper.clientCnxnSocket
zookeeper.ssl.keystore.location zookeeper.ssl.keystore.password zookeeper.ssl.truststore.location
zookeeper.ssl.truststore.password zookeeper.ssl.keystore.type zookeeper.ssl.truststore.type
zookeeper.ssl.protocol zookeeper.ssl.enabled.protocols zookeeper.ssl.cipher.suites
zookeeper.ssl.endpoint.identification.algorithm zookeeper.connection.timeout.ms zookeeper.session.timeout.ms
auto.create.topics.enable delete.topic.enable log.dirs log.dir unclean.leader.election.enable
default.replication.factor offsets.topic.replication.factor transaction.state.log.replication.factor
transaction.state.log.min.isr min.insync.replicas max.connections max.connections.per.ip
max.connections.per.ip.overrides max.connection.creation.rate message.max.bytes socket.request.max.bytes
num.partitions log.retention.hours log.retention.ms password.encoder.secret password.encoder.old.secret
config.providers num.network.threads num.io.threads socket.send.buffer.bytes socket.receive.buffer.bytes
log.segment.bytes group.initial.rebalance.delay.ms metadata.log.dir sasl.mechanism principal.builder.class
""".split())

ZK_KEYS: Set[str] = set("""
tickTime initLimit syncLimit dataDir dataLogDir clientPort clientPortAddress secureClientPort
secureClientPortAddress maxClientCnxns autopurge.snapRetainCount autopurge.purgeInterval authProvider.1
authProvider.sasl authProvider.x509 requireClientAuthScheme sessionRequireClientSASLAuth enforce.auth.enabled
enforce.auth.schemes skipACL 4lw.commands.whitelist admin.enableServer admin.serverPort admin.serverAddress
serverCnxnFactory sslQuorum ssl.keyStore.location ssl.keyStore.password ssl.trustStore.location
ssl.trustStore.password ssl.clientAuth ssl.protocol ssl.enabledProtocols ssl.ciphersuites
ssl.quorum.keyStore.location ssl.quorum.keyStore.password ssl.quorum.trustStore.location
ssl.quorum.trustStore.password ssl.quorum.clientAuth ssl.quorum.hostnameVerification ssl.hostnameVerification
quorum.auth.enableSasl quorum.auth.learnerRequireSasl quorum.auth.serverRequireSasl
quorum.auth.kerberos.servicePrincipal reconfigEnabled standaloneEnabled jute.maxbuffer metricsProvider.className
portUnification
""".split())

_DEPRECATED_KEYS: Dict[str, str] = {
    "host.name": "listeners", "port": "listeners", "advertised.host.name": "advertised.listeners",
    "advertised.port": "advertised.listeners", "zookeeper.sasl.client": "JVM -Dzookeeper.sasl.client",
    "log.message.format.version": "(removed in 4.0)", "inter.broker.protocol.version":
    "metadata.version (KRaft)", "authorizer.class": "authorizer.class.name",
    "ssl.client.authentication": "ssl.client.auth",
}

_SECURE_PROTOCOLS: Set[str] = {"PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL"}
_DEFAULT_PROTO_MAP: Dict[str, str] = {p: p for p in _SECURE_PROTOCOLS}

_AUTHZ_ZK = {"kafka.security.authorizer.AclAuthorizer"}
_AUTHZ_KRAFT = {"org.apache.kafka.metadata.authorizer.StandardAuthorizer"}
_AUTHZ_LEGACY = {"kafka.security.auth.SimpleAclAuthorizer"}

_SECRET_KEY_RE = re.compile(
    r"(^|\.)(ssl\.(keystore|truststore|key)\.password|keyStore\.password|trustStore\.password|"
    r"password\.encoder\.(old\.)?secret|ssl\.keystore\.key|"
    r"ssl\.quorum\.(keyStore|trustStore)\.password)$", re.I)

_STORE_LOC_RE = re.compile(r"(^|\.)(ssl\.(keystore|truststore)\.location|keyStore\.location|"
                           r"trustStore\.location)$", re.I)

_PROVIDER_RE = re.compile(r"^\$\{[A-Za-z0-9_-]+:[^}]*\}$")

_WEAK_CIPHER_RE = re.compile(
    r"(NULL|EXPORT|_anon_|ANON|RC4|_DES_|DES40|3DES|DES_EDE|_MD5|IDEA|SEED|"
    r"^TLS_RSA_WITH_|^SSL_RSA_|_CBC_SHA$|PSK)", re.I)

_LEGACY_PROTOCOLS: Set[str] = {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1", "SSL", "SSLV2HELLO"}

_COMMON_PASSWORDS: Set[str] = set("""
changeit changeme password passw0rd secret admin admin123 admin-secret alice-secret
bob-secret confluent kafka kafka123 kafka-secret kafkapass test test123 test1234 123456
12345678 qwerty letmein default welcome serverpassword keystorepass truststorepass
zookeeper zkpassword super-secret supersecret broker-secret client-secret
""".split())

_DEMO_LIKE_RE = re.compile(r"^(user|alice|bob|admin|client|broker|kafka|test)[-_]?(secret|pass|pwd)$", re.I)

_TEMP_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")
