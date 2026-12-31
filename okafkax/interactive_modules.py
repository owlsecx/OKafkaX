from __future__ import annotations

from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __author__, __version__, __website__
from .audit_scoring import audit_targets, filter_min
from .checks_listeners_broker import check_listeners
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .discovery import discover
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_template import HARDENED_TEMPLATE
from .java_properties import PropsFile
from .listener_model import Broker
from .path_helpers import Ctx
from .rendering import _PROTO_COLOR, render_findings, render_result, top_actions
from .role_detection import ROLE_BROKER_ZK
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not path_is_file(p):
        err("Not a file: " + str(p))
        return None
    return p

def _run_and_show(props: List[Path], ctx: Ctx, zk: Optional[List[Path]] = None,
                  jaas: Optional[List[Path]] = None, units: bool = False, label: str = "") -> None:
    allp = list(props) + list(zk or []) + list(jaas or [])
    if not allp and not units:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    if allp:
        print()
    res = audit_targets(props, ctx, zk=zk, jaas_paths=jaas, with_units=units)
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def module_audit_broker() -> None:
    print_header("Audit a broker / controller properties file")
    hint("server.properties, broker.properties, controller.properties (ZooKeeper or KRaft mode).")
    p = _ask_path("Path to properties file")
    if not p:
        return
    jaas: List[Path] = []
    if confirm("Also audit a JAAS file (kafka_server_jaas.conf)?", False):
        j = _ask_path("Path to JAAS file")
        if j:
            jaas.append(j)
    _run_and_show([p], Ctx(None), jaas=jaas, label=_safe_name(str(p)))

def module_audit_zk() -> None:
    print_header("Audit a ZooKeeper server configuration")
    hint("zookeeper.properties or zoo.cfg — parsed as a ZooKeeper server regardless of contents.")
    p = _ask_path("Path to ZooKeeper config")
    if p:
        _run_and_show([], Ctx(None), zk=[p], label=_safe_name(str(p)))

def module_audit_jaas() -> None:
    print_header("Audit a JAAS login configuration")
    hint("KafkaServer / KafkaClient / Client / Server / QuorumServer sections.")
    p = _ask_path("Path to JAAS file")
    if p:
        _run_and_show([], Ctx(None), jaas=[p], label=_safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering Kafka / ZooKeeper / JAAS files under " + str(base) + " ...")
    found = discover(base)
    n = len(found["props"]) + len(found["jaas"])
    if not n:
        warn("No Kafka-family configuration found under " + str(base))
    for k in ("props", "jaas"):
        for f in found[k]:
            ok(k.ljust(6) + " " + ctx.display(f))
    _run_and_show(found["props"], ctx, jaas=found["jaas"], units=True, label=label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /opt, /srv, /usr/local/etc ... and systemd units. Read-only.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_listener_decoder() -> None:
    print_header("Listener decoder")
    hint("Paste a listeners= value and an optional listener.security.protocol.map.")
    lv = ask("listeners", "PLAINTEXT://0.0.0.0:9092,SASL_SSL://10.0.0.5:9093")
    mv = ask("protocol map (blank = default)")
    pf = PropsFile(Path("(pasted)"), Ctx(None)).parse(
        "listeners=" + lv + ("\nlistener.security.protocol.map=" + mv if mv else "") + "\n")
    b = Broker(pf, ROLE_BROKER_ZK)
    rows = []
    for l in b.listeners:
        risk = {"PLAINTEXT": "no auth, no encryption", "SASL_PLAINTEXT": "auth, no encryption",
                "SSL": "encrypted; auth only with mTLS", "SASL_SSL": "auth + encryption"}.get(l.protocol, "unmapped")
        rows.append([l.name, color(l.protocol, _PROTO_COLOR.get(l.protocol, C.WHITE)), l.host or "*",
                     str(l.port), l.host_class(), risk])
    if rows:
        table(["Name", "Protocol", "Host", "Port", "Scope", "Meaning"], rows, max_col=40)
    for bad in b.bad_listeners:
        err("Unparseable: " + bad)
    for f in check_listeners(b):
        print("  │ " + sev_label(f["severity"]) + " " + f["title"] + "  " + color(f["evidence"], C.CYAN))

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), CATEGORIES.get(r["category"], r["category"]),
                     r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=52)
    print()
    info(str(len(RULES)) + " rules.")

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration template")
    print(color(HARDENED_TEMPLATE, C.GREEN))
    offer_save(HARDENED_TEMPLATE, "server-hardened.properties")
    offer_clipboard(HARDENED_TEMPLATE)

def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OKafkaX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "okafkax-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_pass" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OKafkaX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Covers ZooKeeper-mode and KRaft brokers, controllers, ZooKeeper servers and JAAS files.")
    hint("Audit only systems you own or are authorised to assess.")
