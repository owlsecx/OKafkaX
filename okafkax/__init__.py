# OKafkaX — Offline Apache Kafka / ZooKeeper Configuration Auditor
# Audits a Kafka deployment off disk and read-only: a Java-properties
# parser and a JAAS parser build listener, role and auth models, then
# checks listeners & network exposure, inter-broker / controller auth,
# authorization (ACLs), SASL, TLS, secrets at rest, broker→ZooKeeper
# and KRaft quorum security, topic durability & resource limits,
# ZooKeeper server config, JAAS files, file permissions and JVM
# options (systemd units, --root aware). Maps findings to CWE and
# MITRE ATT&CK with a score, an A–F grade, a hardened template and
# TXT / MD / JSON / CSV / SARIF export. Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
