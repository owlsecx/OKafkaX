from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── listeners ─────────────────────────────────────────────
    _rule('KFX-001', 'listeners', 'critical', 'PLAINTEXT listener reachable from the network', 'CWE-319', 'T1040',
          'A listener uses the PLAINTEXT security protocol (no TLS, no SASL) and is bound to a non-loopback address.'
          ' Any host that can reach the port can produce/consume as User:ANONYMOUS and all traffic, including record'
          ' payloads, is sniffable.',
          'Replace with SASL_SSL (or SSL with ssl.client.auth=required) and firewall the port.'),
    _rule('KFX-002', 'listeners', 'high', 'SASL_PLAINTEXT listener — credentials over cleartext', 'CWE-523', 'T1040',
          'SASL_PLAINTEXT authenticates clients but does not encrypt the channel. With the PLAIN mechanism the '
          'password itself crosses the wire in clear text.',
          'Use SASL_SSL for every listener that is not strictly loopback-only.'),
    _rule('KFX-003', 'listeners', 'low', 'PLAINTEXT listener on loopback only', 'CWE-319', '',
          'A PLAINTEXT listener is restricted to loopback. Local processes still connect unauthenticated as '
          'User:ANONYMOUS.', 'Prefer SASL_SSL even locally, or ensure authorizer ACLs deny User:ANONYMOUS.'),
    _rule('KFX-004', 'listeners', 'medium', 'Listener bound to all interfaces', 'CWE-1327', 'T1190',
          'The listener host is empty or a wildcard (0.0.0.0 / ::), so the broker accepts connections on every '
          'interface the host has.', 'Bind each listener to the specific interface address it is meant to serve.'),
    _rule('KFX-005', 'listeners', 'high', 'advertised.listeners publishes a PLAINTEXT endpoint', 'CWE-319', 'T1040',
          'Clients are told to reconnect to a PLAINTEXT endpoint returned in metadata, which downgrades even '
          'TLS-bootstrapped clients to cleartext.', 'Advertise only SASL_SSL / SSL endpoints to clients.'),
    _rule('KFX-006', 'listeners', 'high', 'listeners not defined — default PLAINTEXT://:9092', 'CWE-1188', 'T1190',
          'Without `listeners` (or legacy host.name/port) a broker defaults to PLAINTEXT on all interfaces on port '
          '9092.', 'Define explicit listeners, e.g. `listeners=SASL_SSL://10.0.0.5:9093`.'),
    _rule('KFX-007', 'listeners', 'medium', 'Listener name has no security protocol mapping', 'CWE-1286', '',
          'A custom listener name is not present in listener.security.protocol.map; the broker will refuse to start '
          'or the effective protocol is ambiguous.',
          'Map every listener name, e.g. `listener.security.protocol.map=INTERNAL:SASL_SSL,...`.'),
    _rule('KFX-008', 'listeners', 'low', 'Advertised listener not declared in listeners', 'CWE-1286', '',
          'An advertised listener name does not exist in `listeners`; clients will be handed an endpoint the broker '
          'does not serve.', 'Keep listener names in advertised.listeners and listeners consistent.'),
    _rule('KFX-009', 'listeners', 'medium', 'Controller listener advertised to clients', 'CWE-668', 'T1190',
          'A KRaft controller listener appears in advertised.listeners, exposing the metadata quorum endpoint to '
          'ordinary clients.', 'Remove controller listener names from advertised.listeners.'),
    # ── inter-broker / controller ─────────────────────────────
    _rule('KFX-010', 'interbroker', 'high', 'Inter-broker traffic over PLAINTEXT', 'CWE-319', 'T1557',
          'Replication and controller RPCs between brokers are neither authenticated nor encrypted. A rogue host on '
          'the replication network can join or tamper with data.',
          'Set `inter.broker.listener.name` to a SASL_SSL or SSL (mTLS) listener.'),
    _rule('KFX-011', 'interbroker', 'medium', 'Inter-broker traffic over SASL_PLAINTEXT', 'CWE-319', 'T1040',
          'Brokers authenticate to each other but replicate in cleartext.',
          'Move inter-broker traffic to a SASL_SSL listener.'),
    _rule('KFX-012', 'interbroker', 'medium', 'Inter-broker SSL without client authentication', 'CWE-295', 'T1557',
          'The inter-broker listener uses SSL but ssl.client.auth is not `required`, so brokers connect as '
          'User:ANONYMOUS and cannot be distinguished from arbitrary clients.',
          'Set listener.name.<ib>.ssl.client.auth=required or use SASL_SSL.'),
    _rule('KFX-013', 'interbroker', 'high', 'KRaft controller listener uses PLAINTEXT', 'CWE-319', 'T1557',
          'The controller quorum (metadata log) is reachable without encryption or authentication; an attacker can '
          'impersonate a controller or broker.', 'Map the controller listener to SSL (mTLS) or SASL_SSL.'),
    _rule('KFX-014', 'interbroker', 'low', 'Both inter.broker.listener.name and security.inter.broker.protocol set',
          'CWE-1286', '',
          'Kafka refuses to start when both are configured.', 'Keep only inter.broker.listener.name.'),
    _rule('KFX-015', 'interbroker', 'medium', 'Inter-broker listener not found', 'CWE-1286', '',
          'inter.broker.listener.name references a listener that is not declared.',
          'Point inter.broker.listener.name at an existing secured listener.'),
    # ── authorization ─────────────────────────────────────────
    _rule('KFX-020', 'authz', 'critical', 'allow.everyone.if.no.acl.found=true', 'CWE-276', 'T1078',
          'Any resource without an ACL is open to every principal — including User:ANONYMOUS from PLAINTEXT '
          'listeners. New topics are world-readable and writable by default.',
          'Set allow.everyone.if.no.acl.found=false and create explicit ACLs.'),
    _rule('KFX-021', 'authz', 'high', 'No authorizer configured', 'CWE-862', 'T1078',
          'authorizer.class.name is empty, so every authenticated (or anonymous) principal may perform every '
          'operation, including deleting topics and altering configs.',
          'Use org.apache.kafka.metadata.authorizer.StandardAuthorizer (KRaft) or '
          'kafka.security.authorizer.AclAuthorizer (ZooKeeper mode).'),
    _rule('KFX-022', 'authz', 'medium', 'Deprecated SimpleAclAuthorizer', 'CWE-477', '',
          'kafka.security.auth.SimpleAclAuthorizer was removed in Kafka 3.0; the broker will fail to start after '
          'upgrade.', 'Switch to kafka.security.authorizer.AclAuthorizer or StandardAuthorizer.'),
    _rule('KFX-023', 'authz', 'critical', 'super.users grants ANONYMOUS or wildcard principal',
          'CWE-269', 'T1078.001',
          'super.users bypasses all ACLs. User:ANONYMOUS or User:* makes every client a super user.',
          'List only specific operator / broker principals in super.users.'),
    _rule('KFX-024', 'authz', 'low', 'Large super.users list', 'CWE-250', '',
          'Many principals bypass ACLs entirely.',
          'Keep super.users to broker identities; grant operators targeted ACLs.'),
    _rule('KFX-025', 'authz', 'high', 'Authorizer does not match metadata mode', 'CWE-1286', '',
          'AclAuthorizer requires ZooKeeper, StandardAuthorizer requires KRaft. The mismatch prevents startup or '
          'silently leaves ACLs unenforced in custom builds.',
          'Use StandardAuthorizer with KRaft and AclAuthorizer with ZooKeeper.'),
    _rule('KFX-026', 'authz', 'medium', 'Authorizer enabled but clients may arrive as ANONYMOUS', 'CWE-287', 'T1078',
          'An authorizer is configured but some listeners do not authenticate clients (PLAINTEXT, or SSL without '
          'client auth). ACLs granted to User:ANONYMOUS or wildcards apply to every network peer.',
          'Authenticate every listener (SASL_SSL / mTLS) or deny User:ANONYMOUS explicitly.'),
    _rule('KFX-027', 'authz', 'pass', 'Authorizer configured with default-deny', '', '',
          'An authorizer is set and allow.everyone.if.no.acl.found is false.', '—'),
    # ── SASL ──────────────────────────────────────────────────
    _rule('KFX-030', 'sasl', 'high', 'SASL/PLAIN on an unencrypted listener', 'CWE-523', 'T1040',
          'PLAIN transmits the username and password verbatim; without TLS they are captured by anyone on path.',
          'Only enable PLAIN on SASL_SSL listeners, or migrate to SCRAM-SHA-512 / OAUTHBEARER.'),
    _rule('KFX-031', 'sasl', 'low', 'SASL/PLAIN enabled', 'CWE-522', '',
          'PLAIN validates passwords against a static JAAS store (or a custom callback); the broker sees the '
          'cleartext password.', 'Prefer SCRAM-SHA-512 (salted, stored in metadata) or OAUTHBEARER / GSSAPI.'),
    _rule('KFX-032', 'sasl', 'medium', 'GSSAPI enabled without sasl.kerberos.service.name', 'CWE-1286', '',
          'Kerberos authentication cannot work reliably without a service name.',
          'Set sasl.kerberos.service.name=kafka (and matching principals).'),
    _rule('KFX-033', 'sasl', 'high', 'Inline sasl.jaas.config contains a cleartext password', 'CWE-256', 'T1552.001',
          'A sasl.jaas.config value embeds password="..." or user_<name>="..." directly in the properties file.',
          'Use a ConfigProvider (${file:/etc/kafka/secrets.properties:key}) with 0600 perms.'),
    _rule('KFX-034', 'sasl', 'info', 'SCRAM-SHA-256 used where SCRAM-SHA-512 is available', 'CWE-916', '',
          'SCRAM-SHA-256 is acceptable; SHA-512 offers a larger security margin.',
          'Enable SCRAM-SHA-512 with a high iteration count (≥ 8192).'),
    _rule('KFX-035', 'sasl', 'low', 'SASL mechanisms configured but no SASL listener', 'CWE-1164', '',
          'sasl.enabled.mechanisms is set but no listener uses SASL_PLAINTEXT / SASL_SSL — the operator probably '
          'believes clients authenticate when they do not.',
          'Convert listeners to SASL_SSL or remove the dead settings.'),
    _rule('KFX-036', 'sasl', 'medium', 'SASL listener without any JAAS configuration', 'CWE-1286', '',
          'A SASL listener exists but neither sasl.jaas.config nor a JVM java.security.auth.login.config JAAS file '
          'was found.', 'Provide listener.name.<l>.<mech>.sasl.jaas.config or a KafkaServer JAAS section.'),
    _rule('KFX-037', 'sasl', 'critical', 'Unsecured OAUTHBEARER (unsigned JWT accepted)', 'CWE-347', 'T1550.001',
          'The default OAUTHBEARER callback handlers accept unsecured (alg=none) JWS tokens: any client can mint a '
          'token for any principal, including super users.',
          'Configure sasl.oauthbearer.jwks.endpoint.url with OAuthBearerValidatorCallbackHandler; never use '
          'unsecured handlers in production.'),
    _rule('KFX-038', 'sasl', 'low', 'connections.max.reauth.ms disabled', 'CWE-613', '',
          'Authenticated sessions are never re-authenticated; revoked credentials or expired tokens remain valid for'
          ' the life of the TCP connection.', 'Set connections.max.reauth.ms (e.g. 3600000).'),
    _rule('KFX-039', 'sasl', 'medium', 'SASL mechanism list empty — defaults to GSSAPI', 'CWE-1188', '',
          'A SASL listener exists but sasl.enabled.mechanisms is unset; only GSSAPI is enabled, which is rarely what'
          ' is intended.', 'Set sasl.enabled.mechanisms explicitly (e.g. SCRAM-SHA-512).'),
    # ── TLS ───────────────────────────────────────────────────
    _rule('KFX-040', 'tls', 'medium', 'ssl.client.auth=none on SSL listener', 'CWE-295', 'T1078',
          'An SSL listener does not request client certificates and has no SASL layer: every client is '
          'User:ANONYMOUS.', 'Set ssl.client.auth=required (mTLS) or use SASL_SSL.'),
    _rule('KFX-041', 'tls', 'high', 'Weak TLS cipher suite enabled', 'CWE-327', 'T1557',
          'ssl.cipher.suites contains NULL, EXPORT, anonymous, RC4, DES/3DES, MD5 or static-RSA suites.',
          'Restrict to AEAD forward-secret suites, e.g. TLS_AES_256_GCM_SHA384, '
          'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384.'),
    _rule('KFX-042', 'tls', 'high', 'Legacy TLS / SSL protocol enabled', 'CWE-326', 'T1557',
          'ssl.enabled.protocols or ssl.protocol permits SSLv3, TLSv1 or TLSv1.1.',
          'Set ssl.enabled.protocols=TLSv1.3,TLSv1.2 and ssl.protocol=TLSv1.3.'),
    _rule('KFX-043', 'tls', 'medium', 'Hostname verification disabled', 'CWE-297', 'T1557',
          'ssl.endpoint.identification.algorithm is empty, so the peer certificate hostname is not verified '
          '(broker-to-broker and client connections become MITM-able).',
          'Leave ssl.endpoint.identification.algorithm=https (the default since 2.0).'),
    _rule('KFX-044', 'tls', 'high', 'SSL listener without keystore', 'CWE-1286', '',
          'A listener requires TLS but ssl.keystore.location (or PEM keystore) is not set.',
          'Configure ssl.keystore.location / ssl.keystore.type (PKCS12) or PEM certificate chain.'),
    _rule('KFX-045', 'tls', 'low', 'Keystore / truststore file not found', 'CWE-1286', '',
          'The configured store path does not exist (relative to --root when given).',
          'Fix the path or deploy the store.'),
    _rule('KFX-046', 'tls', 'high', 'Keystore or private key file is world-readable', 'CWE-732', 'T1552.004',
          "Anyone on the host can copy the broker's private key and impersonate it.",
          'chmod 0600 (owner kafka) on keystores and PEM keys.'),
    _rule('KFX-047', 'tls', 'low', 'Legacy JKS keystore type', 'CWE-327', '',
          'JKS uses weak integrity protection; PKCS12 is the JDK default since 9.',
          'Convert with keytool -importkeystore -deststoretype PKCS12.'),
    _rule('KFX-048', 'tls', 'low', 'Weak SecureRandom implementation', 'CWE-338', '',
          'ssl.secure.random.implementation names SHA1PRNG or another legacy generator.',
          'Remove the setting to use the JVM default (NativePRNG / DRBG).'),
    _rule('KFX-049', 'tls', 'high', 'Client auth required but no truststore', 'CWE-1286', '',
          'ssl.client.auth=required is set yet no ssl.truststore.location is configured, so client certificates '
          'cannot be validated against a chosen CA.', 'Configure ssl.truststore.location with only your client CA.'),
    _rule('KFX-091', 'tls', 'low', 'ssl.client.auth=requested', 'CWE-295', '',
          'Client certificates are optional: clients that present none connect as User:ANONYMOUS.',
          'Use ssl.client.auth=required.'),
    # ── secrets ───────────────────────────────────────────────
    _rule('KFX-050', 'secrets', 'high', 'Store password in world-readable properties file', 'CWE-256', 'T1552.001',
          'ssl.keystore.password / ssl.key.password / ssl.truststore.password is stored in clear text in a file '
          'readable by every local user.',
          'chmod 0640 root:kafka and move secrets to a ConfigProvider-backed file (0600).'),
    _rule('KFX-051', 'secrets', 'medium', 'Store password in group-readable properties file', 'CWE-256', 'T1552.001',
          "A cleartext store password is readable by the file's group.",
          'Restrict permissions to 0600 or externalise via ConfigProvider.'),
    _rule('KFX-052', 'secrets', 'high', 'Default / weak secret', 'CWE-521', 'T1110.001',
          'A store password, JAAS password or encoder secret is a well-known default (changeit, password, confluent,'
          ' kafka-secret ...) or too short / low entropy.', 'Generate long random secrets (≥ 20 chars) and rotate.'),
    _rule('KFX-053', 'secrets', 'info', 'Cleartext secret at rest (permissions OK)', 'CWE-256', '',
          'A secret is stored in clear text but the file is not readable by other users.',
          'Consider config.providers=file / vault to keep secrets out of server.properties.'),
    _rule('KFX-054', 'secrets', 'pass', 'Secrets externalised via ConfigProvider', '', '',
          'Secret values use ${provider:path:key} indirection.', '—'),
    # ── broker → ZooKeeper ────────────────────────────────────
    _rule('KFX-060', 'zkclient', 'high', 'zookeeper.set.acl=false', 'CWE-276', 'T1565.001',
          'The broker creates its znodes (ACLs, configs, controller) with world:anyone CDRWA. Anyone who can reach '
          'ZooKeeper can rewrite ACLs or broker metadata.',
          'Authenticate brokers to ZooKeeper (SASL or mTLS) and set zookeeper.set.acl=true.'),
    _rule('KFX-061', 'zkclient', 'medium', 'Broker → ZooKeeper connection unencrypted', 'CWE-319', 'T1040',
          'zookeeper.connect targets a remote ensemble and zookeeper.ssl.client.enable is false.',
          'Enable zookeeper.ssl.client.enable with the Netty client socket and secureClientPort.'),
    _rule('KFX-062', 'zkclient', 'low', 'zookeeper.connect has no chroot', 'CWE-668', '',
          'Kafka znodes live at the ZooKeeper root, shared with any other tenant.',
          'Use a chroot, e.g. zk1:2181,zk2:2181/kafka.'),
    _rule('KFX-063', 'zkclient', 'info', 'ZooKeeper mode is deprecated (removed in Kafka 4.0)', 'CWE-1104', '',
          'ZooKeeper-based metadata is removed in Apache Kafka 4.0.', 'Plan migration to KRaft.'),
    _rule('KFX-064', 'zkclient', 'medium', 'zookeeper.set.acl=true without ZooKeeper credentials', 'CWE-1286', '',
          'set.acl is enabled but no ZooKeeper client authentication (SASL Client JAAS section or mTLS keystore) was'
          ' found; ACLs would be created for an unauthenticated identity.',
          'Add a `Client` JAAS section or zookeeper.ssl.keystore.* settings.'),
    # ── ZooKeeper server ──────────────────────────────────────
    _rule('KFX-070', 'zookeeper', 'critical', 'ZooKeeper without authentication', 'CWE-306', 'T1190',
          'No authProvider, no SASL requirement and no client-certificate auth: any client can connect and '
          'read/modify unprotected znodes (Kafka ACLs, configs, credentials).',
          'Set authProvider.sasl=org.apache.zookeeper.server.auth.SASLAuthenticationProvider, '
          'sessionRequireClientSASLAuth=true (or enforce.auth.enabled=true), and secureClientPort.'),
    _rule('KFX-071', 'zookeeper', 'critical', 'skipACL=yes — ACL checks disabled', 'CWE-284', 'T1565.001',
          'ZooKeeper ignores every znode ACL.', 'Remove skipACL or set skipACL=no.'),
    _rule('KFX-072', 'zookeeper', 'high', 'All four-letter-word commands whitelisted', 'CWE-200', 'T1082',
          '4lw.commands.whitelist=* exposes cons/dump/envi/wchp/mntr which leak sessions, paths and environment, and'
          ' `stat`-style DoS vectors.',
          'Whitelist only what monitoring needs, e.g. 4lw.commands.whitelist=srvr,ruok.'),
    _rule('KFX-073', 'zookeeper', 'medium', 'ZooKeeper AdminServer enabled', 'CWE-1188', 'T1190',
          'admin.enableServer defaults to true and serves an unauthenticated HTTP API on 8080.',
          'Set admin.enableServer=false or bind admin.serverAddress to loopback.'),
    _rule('KFX-074', 'zookeeper', 'medium', 'Plaintext ZooKeeper client port', 'CWE-319', 'T1040',
          'clientPort is open without TLS and no secureClientPort is configured.',
          'Configure secureClientPort with serverCnxnFactory=NettyServerCnxnFactory, then remove clientPort.'),
    _rule('KFX-075', 'zookeeper', 'medium', 'Quorum traffic not authenticated / encrypted', 'CWE-319', 'T1557',
          'An ensemble is defined (server.N) but neither quorum.auth.enableSasl nor sslQuorum is enabled; a rogue '
          'peer can join the quorum.', 'Enable sslQuorum=true (with ssl.quorum.*) and/or quorum SASL.'),
    _rule('KFX-076', 'zookeeper', 'high', 'SASL provider configured but authentication optional', 'CWE-287', 'T1078',
          'authProvider.sasl is set, but neither sessionRequireClientSASLAuth nor enforce.auth.enabled is true: '
          'unauthenticated sessions are still accepted.',
          'Set enforce.auth.enabled=true and enforce.auth.schemes=sasl (3.7+).'),
    _rule('KFX-077', 'zookeeper', 'low', 'maxClientCnxns unlimited', 'CWE-770', 'T1499',
          'maxClientCnxns=0 lets a single IP exhaust ZooKeeper connections.', 'Set maxClientCnxns=60 (or lower).'),
    _rule('KFX-078', 'zookeeper', 'low', 'Snapshot autopurge disabled', 'CWE-400', '',
          'autopurge.purgeInterval is 0; snapshots/txn logs grow until disk is full.',
          'Set autopurge.purgeInterval=24 and autopurge.snapRetainCount=3.'),
    _rule('KFX-079', 'zookeeper', 'medium', 'dataDir in a temporary directory', 'CWE-377', '',
          'ZooKeeper / Kafka data under /tmp is wiped at boot and other users may tamper with it.',
          'Move dataDir / dataLogDir to a dedicated, owner-only directory.'),
    _rule('KFX-080', 'zookeeper', 'medium', 'Dynamic reconfiguration enabled', 'CWE-284', '',
          'reconfigEnabled=true lets authorised (or, with skipACL / no auth, any) client change ensemble membership.',
          'Keep reconfigEnabled=false unless needed and protect /zookeeper/config.'),
    _rule('KFX-081', 'zookeeper', 'medium', 'ZooKeeper TLS without client authentication', 'CWE-295', '',
          'ssl.clientAuth=none on the secure client port.', 'Use ssl.clientAuth=need and authProvider.x509.'),
    _rule('KFX-082', 'zookeeper', 'info', 'ZooKeeper server role detected', '', '',
          'File parsed as a ZooKeeper server configuration.', '—'),
    _rule('KFX-083', 'zookeeper', 'medium', 'ZooKeeper client port bound to all interfaces', 'CWE-1327', 'T1190',
          'clientPortAddress is not set; the client port listens on every interface.',
          'Set clientPortAddress to the private interface.'),
    # ── KRaft ─────────────────────────────────────────────────
    _rule('KFX-090', 'kraft', 'info', 'KRaft mode detected', '', '',
          'process.roles is set; metadata is managed by the KRaft quorum.', '—'),
    _rule('KFX-092', 'kraft', 'low', 'Combined broker+controller node', 'CWE-653', '',
          'process.roles=broker,controller co-locates client traffic and the metadata quorum; a client-side exploit '
          'or overload reaches the controller directly.', 'Run dedicated controller nodes in production.'),
    _rule('KFX-093', 'kraft', 'low', 'Single-voter controller quorum', 'CWE-1088', 'T1499',
          'Only one controller voter is defined; losing it halts metadata changes cluster-wide.',
          'Use 3 or 5 controller voters.'),
    _rule('KFX-094', 'kraft', 'medium', 'No controller listener names', 'CWE-1286', '',
          'KRaft node without controller.listener.names.',
          'Set controller.listener.names=CONTROLLER and map it to SSL / SASL_SSL.'),
    _rule('KFX-095', 'kraft', 'low', 'node.id missing in KRaft configuration', 'CWE-1286', '',
          'KRaft requires node.id.', 'Set a unique node.id.'),
    _rule('KFX-096', 'kraft', 'medium', 'Controller quorum voters / bootstrap missing', 'CWE-1286', '',
          'Neither controller.quorum.voters nor controller.quorum.bootstrap.servers is set.',
          'Define the controller quorum explicitly.'),
    # ── JAAS ──────────────────────────────────────────────────
    _rule('KFX-110', 'jaas', 'medium', 'PlainLoginModule credential store in JAAS', 'CWE-256', 'T1552.001',
          'A KafkaServer section stores user_<name>="<password>" entries in clear text.',
          'Migrate to SCRAM (credentials salted in metadata) or a custom callback against an external IdP.'),
    _rule('KFX-111', 'jaas', 'high', 'Weak / default password in JAAS file', 'CWE-521', 'T1110.001',
          'A JAAS password is a default (admin-secret, alice-secret, password ...) or weak.',
          'Rotate to long random secrets.'),
    _rule('KFX-112', 'jaas', 'medium', 'Kerberos server login uses ticket cache', 'CWE-287', '',
          'Krb5LoginModule on a server section has useTicketCache=true or no keyTab, tying the service identity to a'
          " user's ticket cache.", 'Use useKeyTab=true keyTab=/etc/security/keytabs/kafka.keytab storeKey=true.'),
    _rule('KFX-113', 'jaas', 'low', 'JAAS debug=true', 'CWE-532', '',
          'Login modules print credentials / tickets details to logs.', 'Remove debug=true.'),
    _rule('KFX-114', 'jaas', 'high', 'ZooKeeper super user password in JAAS', 'CWE-798', 'T1078.003',
          'A ZooKeeper `Server` DigestLoginModule section defines user_super, which bypasses all znode ACLs.',
          'Remove user_super; use per-broker identities.'),
    _rule('KFX-115', 'jaas', 'low', 'JAAS file could not be fully parsed', 'CWE-1286', '',
          'Syntax error in JAAS configuration.', 'Fix the JAAS syntax.'),
    _rule('KFX-116', 'jaas', 'high', 'Keytab file readable by other users', 'CWE-732', 'T1558',
          'A Kerberos keytab referenced by JAAS is world- or group-readable.', 'chmod 0400 owner kafka.'),
    _rule('KFX-117', 'jaas', 'high', 'JAAS file with passwords is world-readable', 'CWE-732', 'T1552.001',
          'Any local user can read the SASL credentials in this JAAS file.', 'chmod 0600 (owner kafka).'),
    _rule('KFX-118', 'jaas', 'info', 'JAAS sections parsed', '', '',
          'Summary of login contexts in the JAAS file.', '—'),
    _rule('KFX-119', 'jaas', 'high', 'Unsecured OAUTHBEARER login module options', 'CWE-347', 'T1550.001',
          'OAuthBearerLoginModule uses unsecuredLoginStringClaim_* options, i.e. unsigned tokens.',
          'Configure a real OAuth/OIDC token endpoint and JWKS validation.'),
    # ── JVM / service ─────────────────────────────────────────
    _rule('KFX-120', 'jvm', 'critical', 'JMX remote without authentication', 'CWE-306', 'T1210',
          'com.sun.management.jmxremote.authenticate=false exposes MBeans (and often RCE via MLet / '
          'javax.management.loading) to anyone who can reach the JMX port.',
          'Enable JMX authentication + SSL, or bind JMX to localhost only.'),
    _rule('KFX-121', 'jvm', 'medium', 'JMX remote without SSL', 'CWE-319', 'T1040',
          'com.sun.management.jmxremote.ssl=false sends JMX credentials in clear text.',
          'Enable jmxremote.ssl with a keystore.'),
    _rule('KFX-122', 'jvm', 'info', 'JAAS file linked from JVM options', '', '',
          '-Djava.security.auth.login.config found in service / env file.', '—'),
    _rule('KFX-123', 'jvm', 'medium', 'ZooKeeper client SASL explicitly disabled', 'CWE-306', '',
          '-Dzookeeper.sasl.client=false disables SASL toward ZooKeeper.',
          'Remove the flag once ZooKeeper SASL is configured.'),
    _rule('KFX-124', 'jvm', 'medium', 'Service runs as root', 'CWE-250', 'T1068',
          'The Kafka / ZooKeeper systemd unit has no User= (or User=root).',
          'Run under a dedicated unprivileged `kafka` account.'),
    # ── topics / durability / resources ───────────────────────
    _rule('KFX-100', 'topics', 'low', 'auto.create.topics.enable=true', 'CWE-1188', 'T1499',
          'Any client that can produce/fetch metadata for an unknown topic creates it. Combined with weak ACLs this '
          'enables topic-squatting, typo-squatting and resource exhaustion. Note: true is the broker default when '
          'unset.', 'Set auto.create.topics.enable=false and create topics through automation.'),
    _rule('KFX-101', 'topics', 'info', 'delete.topic.enable=true', '', '',
          'Topics may be deleted by principals holding DELETE ACLs (default true).',
          'Confirm only admin principals hold Topic:DELETE.'),
    _rule('KFX-102', 'topics', 'medium', 'log.dirs under a temporary directory', 'CWE-377', '',
          'The default /tmp/kafka-logs (or another tmp path) is used for partition data.',
          'Point log.dirs at dedicated storage owned by kafka with 0750.'),
    _rule('KFX-103', 'topics', 'medium', 'unclean.leader.election.enable=true', 'CWE-1068', '',
          'Out-of-sync replicas may become leader: committed data can be silently lost.',
          'Set unclean.leader.election.enable=false.'),
    _rule('KFX-104', 'topics', 'low', 'Replication factor of 1 for internal or default topics', 'CWE-1088', '',
          'default.replication.factor / offsets / transaction state RF is 1 — a single broker failure loses data or '
          'consumer offsets.', 'Use replication factor 3 and min.insync.replicas=2.'),
    _rule('KFX-105', 'topics', 'low', 'No per-IP connection limit', 'CWE-770', 'T1499',
          'max.connections.per.ip is not set; one host can exhaust broker file descriptors.',
          'Set max.connections.per.ip (e.g. 1000) and max.connection.creation.rate.'),
    _rule('KFX-106', 'topics', 'low', 'Very large request / message size', 'CWE-770', 'T1499',
          'message.max.bytes or socket.request.max.bytes is above 100 MiB; large requests ease memory-exhaustion '
          'DoS.', 'Keep message.max.bytes near the default (~1 MiB) unless required.'),
    _rule('KFX-107', 'topics', 'low', 'min.insync.replicas=1', 'CWE-1088', '',
          'acks=all producers are acknowledged by a single replica.', 'Set min.insync.replicas=2 with RF 3.'),
    # ── permissions ───────────────────────────────────────────
    _rule('KFX-125', 'perms', 'high', 'Configuration file is world-writable', 'CWE-732', 'T1574',
          'Any local user can change listeners, authorizer or JAAS settings.', 'chmod 0640 root:kafka.'),
    _rule('KFX-126', 'perms', 'medium', 'Configuration file is group-writable', 'CWE-732', '',
          'Group members can modify the configuration.', 'chmod g-w.'),
    # ── parser / hygiene ──────────────────────────────────────
    _rule('KFX-130', 'parser', 'low', 'Duplicate key — last value wins', 'CWE-1286', '',
          'The same key appears more than once; java.util.Properties keeps the last occurrence, which may silently '
          'override a security setting.', 'Remove duplicates.'),
    _rule('KFX-131', 'parser', 'low', 'Unknown / possibly misspelled security key', 'CWE-1286', '',
          'The key is not a known Kafka / ZooKeeper setting but closely resembles one; Kafka only logs a warning and'
          ' the intended control is not applied.', 'Fix the spelling.'),
    _rule('KFX-132', 'parser', 'info', 'Configuration summary', '', '',
          'Parsed file overview.', '—'),
    _rule('KFX-133', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an unexpected exception.', 'Report this to owlsec.org.'),
    _rule('KFX-134', 'parser', 'low', 'Malformed line', 'CWE-1286', '',
          'The line could not be parsed as key/value.', 'Fix the syntax.'),
    _rule('KFX-135', 'parser', 'low', 'Deprecated / removed key', 'CWE-477', '',
          'The key was removed or deprecated (e.g. host.name, port, advertised.host.name, zookeeper.sasl.client) and'
          ' may be ignored.', 'Migrate to the modern equivalent.'),
    _rule('KFX-136', 'parser', 'info', 'File could not be read', '', '',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
