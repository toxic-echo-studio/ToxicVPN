"""Wspolne stale warstwy uzytkownika toxicvpn (1:1 z docs/CONTRACTS.md).
EN: Shared constants of the toxicvpn user layer (1:1 with docs/CONTRACTS.md)."""

from __future__ import annotations

from pathlib import Path

APP_VERSION = "0.3.2"
APP_REVISION_DATE = "2026-12-05"
HELPER_API_VERSION = 1
HELPER_PATH = "/usr/libexec/toxicvpn-helper"
POLICY_PATH = "/usr/share/polkit-1/actions/org.toxicecho.toxicvpn.helper.policy"

VAR_LIB_DIR = Path("/var/lib/toxicvpn")
PROFILES_DIR = VAR_LIB_DIR / "profiles"
MANIFEST_PATH = VAR_LIB_DIR / "manifest.json"
SYS_CLASS_NET = Path("/sys/class/net")
RESOLV_CONF_PATH = Path("/etc/resolv.conf")

FWMARK_WG_QUICK = 0xca6c
FWMARK_SPLIT = 0x100
SPLIT_ROUTE_TABLE = 51825

PROFILE_NAME_REGEX = r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$"
IFACE_NAME_REGEX = r"^[a-zA-Z0-9_.-]{1,15}$"
SOURCE_FILENAME_REGEX = r"^[a-zA-Z0-9][a-zA-Z0-9 _.()+#-]*\.conf$"

FORBIDDEN_PROFILE_NAMES = (
    "all",
    "default",
    "lo",
    "tunl0",
    "sit0",
    "gre0",
    "gretap0",
    "erspan0",
)

FORBIDDEN_CONF_DIRECTIVES = (
    "preup",
    "postup",
    "predown",
    "postdown",
    "saveconfig",
    "table",
    "fwmark",
)

ALLOWED_INTERFACE_DIRECTIVES = (
    "privatekey",
    "listenport",
    "address",
    "dns",
    "mtu",
)

ALLOWED_PEER_DIRECTIVES = (
    "publickey",
    "presharedkey",
    "allowedips",
    "endpoint",
    "persistentkeepalive",
)

MANAGED_BLOCK_BEGIN = "# --- BEGIN TOXICVPN MANAGED ---"
MANAGED_BLOCK_END = "# --- END TOXICVPN MANAGED ---"
DISABLED_DNS_PREFIX = "# TOXICVPN-DISABLED-DNS: "

VALID_SPLIT_MODES = ("off", "exclude", "only_in_tunnel")
VALID_DNS_MODES = ("tunnel", "custom", "system")

CONVENIENT_COMMANDS = ("status", "up", "down", "switch", "reapply")
PKEXEC_ONLY_COMMANDS = (
    "save",
    "adopt",
    "delete",
    "restore",
    "autostart",
    "convenient",
    "emergency-reset",
)

SPLIT_GATING_EXIT_CODE = 77
MTU_MIN = 1280
MTU_MAX = 1500
KEEPALIVE_MIN = 0
KEEPALIVE_MAX = 65535
