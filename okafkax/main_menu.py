from __future__ import annotations

from .interactive_modules import module_compare
import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_audit_broker, module_audit_jaas, module_audit_root, module_audit_zk, module_category_view, module_demo, module_hardening_template, module_listener_decoder, module_rules, module_scan_local, module_settings
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Broker Config",  "server.properties (ZK / KRaft)"),
    ("2",  C.GREEN,   "Audit ZooKeeper",      "zookeeper.properties / zoo.cfg"),
    ("3",  C.GREEN,   "Audit JAAS File",      "kafka_server_jaas.conf"),
    ("4",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("5",  C.GREEN,   "Scan This Host",       "find configs + systemd units locally"),
    ("6",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("7",  C.CYAN,    "Listener Decoder",     "explain a listeners= value"),
    ("8",  C.MAGENTA, "Hardened Template",    "secure KRaft broker baseline"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("D",  C.BLUE,    "Self-Test Demo",       "vulnerable vs hardened config"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": module_audit_broker,
    "2": module_audit_zk,
    "3": module_audit_jaas,
    "4": module_audit_root,
    "5": module_scan_local,
    "6": module_category_view,
    "7": module_listener_decoder,
    "8": module_hardening_template,
    "R": module_rules,
    "D": module_demo,
    "C": module_compare, "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
