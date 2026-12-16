from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATE
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATE = """# ── OKafkaX hardened baseline — KRaft broker (Apache Kafka 3.7+ / 4.x) ──
process.roles=broker
node.id=<unique-id>
controller.quorum.bootstrap.servers=ctrl1:9097,ctrl2:9097,ctrl3:9097
controller.listener.names=CONTROLLER
listener.security.protocol.map=INTERNAL:SASL_SSL,EXTERNAL:SASL_SSL,CONTROLLER:SSL
listeners=INTERNAL://10.0.0.5:9093,EXTERNAL://192.0.2.10:9094
advertised.listeners=INTERNAL://kafka1.internal:9093,EXTERNAL://kafka1.example.com:9094
inter.broker.listener.name=INTERNAL

sasl.enabled.mechanisms=SCRAM-SHA-512
sasl.mechanism.inter.broker.protocol=SCRAM-SHA-512
listener.name.internal.scram-sha-512.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required \\
    username="broker" password="${file:/etc/kafka/secrets/broker.properties:password}";
listener.name.controller.ssl.client.auth=required
connections.max.reauth.ms=3600000

# authorization — default deny
authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer
allow.everyone.if.no.acl.found=false
super.users=User:broker

# secrets via ConfigProvider (file 0600 kafka:kafka)
config.providers=file
config.providers.file.class=org.apache.kafka.common.config.provider.FileConfigProvider

# TLS
ssl.keystore.type=PKCS12
ssl.keystore.location=/etc/kafka/tls/broker.p12
ssl.keystore.password=${file:/etc/kafka/secrets/tls.properties:keystore}
ssl.key.password=${file:/etc/kafka/secrets/tls.properties:key}
ssl.truststore.type=PKCS12
ssl.truststore.location=/etc/kafka/tls/truststore.p12
ssl.truststore.password=${file:/etc/kafka/secrets/tls.properties:truststore}
ssl.enabled.protocols=TLSv1.3,TLSv1.2
ssl.protocol=TLSv1.3
ssl.cipher.suites=TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
ssl.endpoint.identification.algorithm=https

auto.create.topics.enable=false
unclean.leader.election.enable=false
default.replication.factor=3
min.insync.replicas=2
log.dirs=/var/lib/kafka/data
max.connections.per.ip=1000
"""
