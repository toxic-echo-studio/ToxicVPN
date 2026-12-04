"""Bezstanowy odczyt stanu systemu i diagnostyka bez uprawnien roota.
EN: Stateless system state reading and diagnostics without root privileges."""

from __future__ import annotations

import dataclasses
import grp
import hashlib
import json
import os
import pwd
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

from core.constants import (
    HELPER_API_VERSION,
    HELPER_PATH,
    POLICY_PATH,
    RESOLV_CONF_PATH,
    SYS_CLASS_NET,
    VAR_LIB_DIR,
)
from core.i18n import t
from core.validator import is_wireguard_iface

POLKIT_AGENTS = (
    "polkit-mate-authentication-agent-1",
    "mate-polkit",
    "xfce-polkit",
    "polkit-gnome-authentication-agent-1",
    "lxpolkit",
    "polkit-kde-authentication-agent-1",
)

TOOL_SPECS = (
    ("wg", "wireguard-tools", "probe.tool_wg"),
    ("wg-quick", "wireguard-tools", "probe.tool_wg"),
    ("nft", "nftables", "probe.tool_nft"),
    ("resolvconf", "openresolv", "probe.tool_resolvconf"),
    ("pkexec", "pkexec", "probe.tool_pkexec"),
    ("sg", "login", "probe.tool_sg"),
)


@dataclasses.dataclass
class ProbeCmdResult:
    """Wynik komendy pomocniczej w system_probe.
    EN: Result of an auxiliary command in system_probe."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


def _default_cmd_runner(argv: list[str]) -> ProbeCmdResult:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, shell=False, check=False)
        return ProbeCmdResult(proc.returncode, proc.stdout, proc.stderr)
    except OSError as exc:
        return ProbeCmdResult(127, "", str(exc))


SBIN_FALLBACK_DIRS = ("/usr/local/sbin", "/usr/sbin", "/sbin")


def build_extended_path(
    base_path: Optional[str] = None,
    extra_dirs: Sequence[str] = SBIN_FALLBACK_DIRS,
) -> str:
    """Rozszerza PATH o katalogi sbin bez duplikatow i pustych wpisow.
    EN: Extends PATH with sbin directories without duplicates or empty entries."""
    raw = os.environ.get("PATH", "") if base_path is None else base_path
    seen: list[str] = []
    for entry in [*raw.split(os.pathsep), *extra_dirs]:
        if entry and entry not in seen:
            seen.append(entry)
    return os.pathsep.join(seen)


def _default_which(
    cmd: str,
    *,
    base_path: Optional[str] = None,
    extra_dirs: Sequence[str] = SBIN_FALLBACK_DIRS,
) -> Optional[str]:
    return shutil.which(cmd, path=build_extended_path(base_path, extra_dirs))


def _default_proc_names() -> set[str]:
    names: set[str] = set()
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return names
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
            if comm:
                names.add(comm)
            cmdline = (entry / "cmdline").read_bytes().split(b"\x00")
            if cmdline and cmdline[0]:
                names.add(os.path.basename(cmdline[0].decode("utf-8", errors="replace")))
        except OSError:
            continue
    return names


@dataclasses.dataclass
class ProbeEnv:
    """Wstrzykiwalne sciezki i funkcje systemowe dla testow jednostkowych.
    EN: Injectable paths and system functions for unit tests."""

    var_lib_dir: Path = VAR_LIB_DIR
    sys_class_net: Path = SYS_CLASS_NET
    resolv_conf_path: Path = RESOLV_CONF_PATH
    helper_path: str = HELPER_PATH
    policy_path: Path = Path(POLICY_PATH)
    cmd_runner: Callable[[list[str]], ProbeCmdResult] = _default_cmd_runner
    which_fn: Callable[[str], Optional[str]] = _default_which
    pwd_getpwuid: Callable[[int], Any] = pwd.getpwuid
    grp_getgrgid: Callable[[int], Any] = grp.getgrgid
    grp_getgrnam: Callable[[str], Any] = grp.getgrnam
    getuid_fn: Callable[[], int] = os.getuid
    getgroups_fn: Callable[[], list[int]] = os.getgroups
    proc_names_fn: Callable[[], set[str]] = _default_proc_names
    gtk3_check_fn: Optional[Callable[[], bool]] = None

    @property
    def profiles_dir(self) -> Path:
        return self.var_lib_dir / "profiles"

    @property
    def manifest_path(self) -> Path:
        return self.var_lib_dir / "manifest.json"


def load_managed_profiles(env: Optional[ProbeEnv] = None) -> list[dict[str, Any]]:
    """Odczytuje nietajne pliki /var/lib/toxicvpn/profiles/*.json bez roota.
    EN: Reads non-secret /var/lib/toxicvpn/profiles/*.json files without root."""
    e = env or ProbeEnv()
    profiles: list[dict[str, Any]] = []
    try:
        if not e.profiles_dir.is_dir():
            return []
        for path in sorted(e.profiles_dir.glob("*.json"), key=lambda p: p.name):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    profiles.append(data)
            except (OSError, json.JSONDecodeError):
                continue
    except PermissionError:
        return []
    return profiles


def load_manifest(env: Optional[ProbeEnv] = None) -> dict[str, Any]:
    """Odczytuje /var/lib/toxicvpn/manifest.json (lub zwraca pusty schemat).
    EN: Reads /var/lib/toxicvpn/manifest.json (or returns an empty schema)."""
    e = env or ProbeEnv()
    try:
        if not e.manifest_path.is_file():
            return {"schema_version": 1, "next_step_id": 1, "entries": []}
        data = json.loads(e.manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "entries" in data:
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"schema_version": 1, "next_step_id": 1, "entries": []}


def _read_int_file(path: Path) -> int:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return 0


def scan_wireguard_interfaces(env: Optional[ProbeEnv] = None) -> list[dict[str, Any]]:
    """Skanuje /sys/class/net/*/uevent (DEVTYPE=wireguard) i statystyki rx/tx.
    EN: Scans /sys/class/net/*/uevent (DEVTYPE=wireguard) and rx/tx statistics."""
    e = env or ProbeEnv()
    if not e.sys_class_net.is_dir():
        return []
    result: list[dict[str, Any]] = []
    for entry in sorted(e.sys_class_net.iterdir(), key=lambda p: p.name):
        if not is_wireguard_iface(e.sys_class_net, entry.name):
            continue
        operstate = "unknown"
        try:
            operstate = (entry / "operstate").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            pass
        result.append(
            {
                "name": entry.name,
                "operstate": operstate,
                "rx_bytes": _read_int_file(entry / "statistics" / "rx_bytes"),
                "tx_bytes": _read_int_file(entry / "statistics" / "tx_bytes"),
            }
        )
    return result


def get_autostart_states(
    profile_names: Iterable[str],
    env: Optional[ProbeEnv] = None,
) -> dict[str, bool]:
    """Sprawdza systemctl is-enabled wg-quick@<profil>.service bez roota.
    EN: Checks systemctl is-enabled wg-quick@<profile>.service without root."""
    e = env or ProbeEnv()
    states: dict[str, bool] = {}
    for prof in profile_names:
        res = e.cmd_runner(["systemctl", "is-enabled", f"wg-quick@{prof}.service"])
        states[prof] = res.returncode == 0 and res.stdout.strip() == "enabled"
    return states


def _file_sha256(path: Path) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def check_helper_version(
    env: Optional[ProbeEnv] = None,
    app_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Wywoluje bez roota toxicvpn-helper version i porownuje z HELPER_API_VERSION oraz SHA-256.
    EN: Calls toxicvpn-helper version without root and compares against HELPER_API_VERSION and SHA-256."""
    e = env or ProbeEnv()
    if not Path(e.helper_path).exists() and e.cmd_runner is _default_cmd_runner:
        return {
            "status": "missing",
            "api_version": None,
            "expected_version": HELPER_API_VERSION,
            "message": t("probe.helper_missing"),
        }

    res = e.cmd_runner([e.helper_path, "version"])
    if res.returncode == 127:
        return {
            "status": "missing",
            "api_version": None,
            "expected_version": HELPER_API_VERSION,
            "message": t("probe.helper_not_exec"),
        }
    try:
        payload = json.loads(res.stdout)
    except json.JSONDecodeError:
        return {
            "status": "error",
            "api_version": None,
            "expected_version": HELPER_API_VERSION,
            "message": t("probe.helper_bad_output", detail=f"rc={res.returncode}: {res.stderr.strip()}"),
        }

    if not payload.get("ok"):
        return {
            "status": "error",
            "api_version": None,
            "expected_version": HELPER_API_VERSION,
            "message": str(payload.get("message", t("error.UNKNOWN"))),
        }

    api_ver = payload.get("data", {}).get("api_version")
    if api_ver != HELPER_API_VERSION:
        return {
            "status": "version_mismatch",
            "api_version": api_ver,
            "expected_version": HELPER_API_VERSION,
            "message": t("probe.helper_mismatch", found=api_ver, expected=HELPER_API_VERSION),
        }

    if app_dir is not None:
        repo_helper = Path(app_dir) / "install" / "toxicvpn-helper"
        sys_helper = Path(e.helper_path)
        if repo_helper.is_file() and sys_helper.is_file():
            repo_hash = _file_sha256(repo_helper)
            sys_hash = _file_sha256(sys_helper)
            if repo_hash and sys_hash and repo_hash != sys_hash:
                return {
                    "status": "version_mismatch",
                    "api_version": api_ver,
                    "expected_version": HELPER_API_VERSION,
                    "message": t("probe.helper_hash_mismatch"),
                }

    return {
        "status": "ok",
        "api_version": api_ver,
        "expected_version": HELPER_API_VERSION,
        "message": t("probe.helper_ok", version=api_ver),
    }


def probe_convenient_mode(env: Optional[ProbeEnv] = None) -> dict[str, Any]:
    """Sprawdza tryb wygodny wylacznie przez sudo -n <helper> status (bez stat na /etc/sudoers.d/).
    EN: Checks convenient mode exclusively via sudo -n <helper> status (without stat on /etc/sudoers.d/)."""
    e = env or ProbeEnv()
    res = e.cmd_runner(["sudo", "-n", e.helper_path, "status"])
    if res.returncode != 0:
        return {"convenient_active": False, "status_data": None}
    try:
        payload = json.loads(res.stdout)
    except json.JSONDecodeError:
        return {"convenient_active": False, "status_data": None}
    if isinstance(payload, dict) and payload.get("ok") is True:
        return {"convenient_active": True, "status_data": payload.get("data")}
    return {"convenient_active": False, "status_data": None}


def _check_gtk3_available(env: ProbeEnv) -> bool:
    if env.gtk3_check_fn is not None:
        return env.gtk3_check_fn()
    res = env.cmd_runner(
        [
            "/usr/bin/python3",
            "-c",
            "import gi; gi.require_version('Gtk', '3.0'); gi.require_version('Gdk', '3.0'); from gi.repository import Gdk, Gtk",
        ]
    )
    return res.returncode == 0


def _detect_stub_dns(resolv_conf_path: Path) -> list[str]:
    stubs: list[str] = []
    try:
        text = resolv_conf_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return stubs
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("nameserver "):
            addr = stripped.split(None, 1)[1].strip()
            if addr in ("127.0.0.53", "127.0.0.1", "::1"):
                stubs.append(addr)
    return stubs


def run_diagnostics(
    app_dir: Path,
    env: Optional[ProbeEnv] = None,
) -> dict[str, Any]:
    """Generuje kompletny raport diagnostyczny i gotowe polecenia (bez wywolywania apt).
    EN: Generates a complete diagnostic report and ready-to-run commands (without invoking apt)."""
    e = env or ProbeEnv()
    tools: list[dict[str, Any]] = []
    missing_packages: list[str] = []

    for binary, pkg, role_key in TOOL_SPECS:
        found = e.which_fn(binary) is not None
        tools.append({"name": binary, "package": pkg, "role": t(role_key), "present": found})
        if not found and pkg not in missing_packages:
            missing_packages.append(pkg)

    gtk3_ok = _check_gtk3_available(e)
    tools.append(
        {
            "name": "python3-gi + Gtk 3.0",
            "package": "python3-gi gir1.2-gtk-3.0",
            "role": t("probe.tool_gtk3"),
            "present": gtk3_ok,
        }
    )
    if not gtk3_ok:
        for p in ("python3-gi", "gir1.2-gtk-3.0"):
            if p not in missing_packages:
                missing_packages.append(p)

    running_procs = e.proc_names_fn()
    detected_agents = [agent for agent in POLKIT_AGENTS if agent in running_procs]
    if not detected_agents and "mate-polkit" not in missing_packages:
        missing_packages.append("mate-polkit")

    apt_install_cmd = (
        f"sudo apt update && sudo apt install -y {' '.join(missing_packages)}"
        if missing_packages
        else ""
    )

    helper_status = check_helper_version(e, app_dir=app_dir)
    policy_present = e.policy_path.is_file()

    uid = e.getuid_fn()
    username = "user"
    primary_group = "unknown"
    primary_group_warning = False
    try:
        pw = e.pwd_getpwuid(uid)
        username = pw.pw_name
        primary_group = e.grp_getgrgid(pw.pw_gid).gr_name
        primary_group_warning = primary_group == "users"
    except KeyError:
        pass

    wg_split_exists = False
    wg_split_in_etc_group = False
    wg_split_active_in_session = False
    wg_split_relogin_needed = False
    try:
        gr = e.grp_getgrnam("wg-split")
        wg_split_exists = True
        wg_split_in_etc_group = username in gr.gr_mem or (
            primary_group == "wg-split"
        )
        wg_split_active_in_session = int(gr.gr_gid) in set(e.getgroups_fn())
        wg_split_relogin_needed = wg_split_in_etc_group and not wg_split_active_in_session
    except KeyError:
        pass

    stub_dns = _detect_stub_dns(e.resolv_conf_path)
    conv_probe = probe_convenient_mode(e)

    app_path = str(app_dir)
    commands = {
        "apt_install": apt_install_cmd,
        "bootstrap": (
            f"sudo install -o root -g root -m 0755 {app_path}/install/toxicvpn-helper {e.helper_path}\n"
            f"sudo install -o root -g root -m 0644 {app_path}/install/org.toxicecho.toxicvpn.helper.policy {e.policy_path}\n"
            f"sudo groupadd -f wg-split && sudo usermod -aG wg-split {username}\n"
            f"sudo install -d -o root -g {primary_group} -m 0750 /var/lib/toxicvpn /var/lib/toxicvpn/profiles"
        ),
        "update_helper": (
            f"sudo install -o root -g root -m 0755 {app_path}/install/toxicvpn-helper {e.helper_path}\n"
            f"sudo install -o root -g root -m 0644 {app_path}/install/org.toxicecho.toxicvpn.helper.policy {e.policy_path}"
        ),
        "emergency_reset": (
            f"sudo {e.helper_path} emergency-reset\n"
            "# Awaryjny 1-liner bez helpera:\n"
            "sudo nft destroy table inet toxicvpn 2>/dev/null || true\n"
            "while sudo ip -4 rule del fwmark 0x100 2>/dev/null; do :; done\n"
            "while sudo ip -6 rule del fwmark 0x100 2>/dev/null; do :; done\n"
            "sudo ip -4 route flush table 51825 2>/dev/null || true"
        ),
        "uninstall": (
            'for u in /etc/systemd/system/multi-user.target.wants/wg-quick@*.service; do [ -e "$u" ] && sudo systemctl disable --now "$(basename "$u")" 2>/dev/null || true; done\n'
            f"sudo {e.helper_path} emergency-reset 2>/dev/null || true\n"
            f"sudo rm -f {e.helper_path} {e.policy_path} /etc/sudoers.d/toxicvpn\n"
            "sudo rm -rf /var/lib/toxicvpn /run/toxicvpn\n"
            "sudo groupdel wg-split 2>/dev/null || true\n"
            'rm -f ~/.local/share/applications/toxicvpn.desktop '
            '"$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")/toxicvpn.desktop"'
        ),
    }

    return {
        "tools": tools,
        "missing_packages": missing_packages,
        "helper": helper_status,
        "policy_present": policy_present,
        "polkit_agents": detected_agents,
        "username": username,
        "primary_group": primary_group,
        "primary_group_warning": primary_group_warning,
        "wg_split": {
            "exists": wg_split_exists,
            "in_etc_group": wg_split_in_etc_group,
            "active_in_session": wg_split_active_in_session,
            "relogin_needed": wg_split_relogin_needed,
        },
        "stub_dns_detected": bool(stub_dns),
        "stub_dns_servers": stub_dns,
        "convenient_active": conv_probe["convenient_active"],
        "status_data": conv_probe["status_data"],
        "commands": commands,
    }
