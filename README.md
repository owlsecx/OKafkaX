<h1 align="center">🦉 OKafkaX</h1>

<p align="center"><b>Offline Apache Kafka / ZooKeeper Configuration Auditor</b><br/>
listeners · inter-broker auth · SASL · TLS · ACLs · KRaft · ZooKeeper · JAAS · secrets</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OKafkaX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED SECURITY TESTING USE ONLY.** Audit only clusters you own or are
> explicitly permitted to assess.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OKafkaX audits an Apache Kafka / ZooKeeper deployment from its configuration on
disk, strictly read-only. A Java-properties parser (`java.util.Properties#load`
semantics) and a JAAS parser build listener, role and auth models, which are then
checked for listener / network exposure, inter-broker and controller
authentication, authorization (ACLs, `allow.everyone.if.no.acl.found`), SASL,
TLS, secrets at rest, broker→ZooKeeper and KRaft quorum security, topic
durability & resource limits, ZooKeeper server config, JAAS files, file
permissions and JVM options (systemd units / env files). Findings map to a CWE
and a MITRE ATT&CK technique, are scored into an A–F grade, and export as HTML /
TXT /
Markdown / JSON / CSV / SARIF.

## 💭 Why I built this

Kafka ships wide open: a `PLAINTEXT://0.0.0.0` listener, `security.inter.broker.
protocol=PLAINTEXT`, no authorizer and `allow.everyone.if.no.acl.found=true` is
an unauthenticated data pipeline on the network. The config is spread across
`server.properties`, JAAS files and JVM options, so I wanted one offline tool
that models listeners and auth across all of it, catches the KRaft/ZooKeeper
pitfalls, and produces a graded report plus the hardened template.

## ✨ Features

- **Listeners & exposure** — `PLAINTEXT` binds, advertised listeners, bind address
- **Inter-broker / controller** auth protocol
- **Authorization** — authorizer class, ACLs, `allow.everyone.if.no.acl.found`
- **SASL** (PLAIN / SCRAM / GSSAPI / OAUTHBEARER) and **TLS** (client auth, protocols)
- **Secrets at rest**, **broker→ZooKeeper** and **KRaft quorum** security
- **Topics** — durability, replication, resource limits
- **ZooKeeper server**, **JAAS files**, file permissions, **JVM options**
- Java-properties & JAAS parsers, listener / role models
- **Framework mapping** — CWE + MITRE ATT&CK, A–F grade
- `--root`-aware discovery
- **Exports** — HTML / TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened template** (`--template`), rule catalogue, **self-test** (`--demo`)
- Interactive menu-driven TUI and a full non-interactive CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any Kafka / ZooKeeper setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OKafkaX.git
cd OKafkaX
pip install .          # installs the `OKafkaX` command
# or: python3 -m okafkax
```

## 🚀 Usage

```bash
OKafkaX                                          # interactive menu
OKafkaX --demo                                   # insecure sample cluster
OKafkaX --conf /etc/kafka/server.properties      # audit a broker config
OKafkaX --jaas kafka_server_jaas.conf            # audit a JAAS file
OKafkaX --zk /etc/zookeeper/zoo.cfg              # audit ZooKeeper
OKafkaX --root ./rootfs --scan --format sarif -o out.sarif --fail-on high
OKafkaX --template | --list-rules | --version
OKafkaX --root ./image -o report.html            # the file name decides the format
OKafkaX --root ./image --accept accepted.json    # known exceptions, see below
OKafkaX --root ./image --baseline old.json       # new and resolved findings
OKafkaX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a Kafka / ZooKeeper configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "KFX-105", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`okafkax/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`knowledge_base`, `path_helpers`, `java_properties`, `role_detection`,
`listener_model`, `jaas_parser`, `secret_strength`, the check modules
(`checks_listeners_broker`, `checks_sasl_tls`, `checks_secrets_zk`,
`checks_topics_zk`, `checks_system`), `discovery`, `audit_scoring`, `rendering`,
`exports`, `save_clipboard`, `demo_selftest`, `hardened_template`,
`interactive_modules`, `main_menu`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `cli_non_interactive_mode` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OKafkaX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
