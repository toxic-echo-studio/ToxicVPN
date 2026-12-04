"""Bezstratny parser plikow WireGuard .conf dla GUI (spojny z toxicvpn-helper).
EN: Lossless WireGuard .conf file parser for GUI (consistent with toxicvpn-helper)."""

from __future__ import annotations

import dataclasses
import ipaddress
from typing import Optional

from core.constants import (
    ALLOWED_INTERFACE_DIRECTIVES,
    ALLOWED_PEER_DIRECTIVES,
    DISABLED_DNS_PREFIX,
    FORBIDDEN_CONF_DIRECTIVES,
    HELPER_PATH,
    MANAGED_BLOCK_BEGIN,
    MANAGED_BLOCK_END,
)
from core.validator import validate_keepalive, validate_mtu


@dataclasses.dataclass
class ConfParseResult:
    """Strukturalny wynik parsowania pliku .conf.
    EN: Structured result of parsing a .conf file."""

    user_text: str
    managed_block_text: str
    profile_kind: str
    tunnel_dns: Optional[str]
    mtu: Optional[int]
    persistent_keepalive: Optional[int]
    has_ipv6_allowed_ips: bool
    has_ipv6_address: bool
    peer_count: int
    errors: list[str]

    @property
    def is_valid(self) -> bool:
        return not self.errors


def _has_disallowed_control_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if (code < 0x20 and ch not in ("\t", "\n", "\r")) or code == 0x7F:
            return True
    return False


def _parse_dns_ip_list(value: str) -> list[str]:
    parts = [p.strip() for p in value.split(",")]
    if not parts or any(not p for p in parts):
        raise ValueError("Pusta lub niepoprawna lista adresow DNS.")
    validated: list[str] = []
    for part in parts:
        validated.append(str(ipaddress.ip_address(part)))
    return validated


def _extract_first_ipv4(value: str) -> Optional[str]:
    for part in value.split(","):
        candidate = part.strip()
        if not candidate:
            continue
        try:
            return str(ipaddress.IPv4Address(candidate))
        except ValueError:
            continue
    return None


def parse_conf(conf_text: str) -> ConfParseResult:
    """Bezstratnie parsuje .conf, rozdziela blok zarzadzany i wykrywa bledy.
    EN: Losslessly parses .conf, separates the managed block, and detects errors."""
    if _has_disallowed_control_chars(conf_text):
        return ConfParseResult(
            user_text="",
            managed_block_text="",
            profile_kind="custom",
            tunnel_dns=None,
            mtu=None,
            persistent_keepalive=None,
            has_ipv6_allowed_ips=False,
            has_ipv6_address=False,
            peer_count=0,
            errors=["FORBIDDEN_DIRECTIVE: Wykryto niedozwolone znaki sterujace w pliku .conf."],
        )

    raw_lines = conf_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines = raw_lines[:-1]

    user_lines: list[str] = []
    managed_lines: list[str] = []
    errors: list[str] = []

    in_managed = False
    managed_blocks_seen = 0

    for line in raw_lines:
        stripped = line.strip()
        if stripped == MANAGED_BLOCK_BEGIN:
            if in_managed or managed_blocks_seen > 0:
                errors.append("FORBIDDEN_DIRECTIVE: Zagniezdzony lub zduplikowany blok TOXICVPN MANAGED.")
                continue
            in_managed = True
            managed_blocks_seen += 1
            managed_lines.append(line)
            continue
        if stripped == MANAGED_BLOCK_END:
            if not in_managed:
                errors.append("FORBIDDEN_DIRECTIVE: Znacznik END TOXICVPN MANAGED bez pasujacego BEGIN.")
                continue
            in_managed = False
            managed_lines.append(line)
            continue
        if in_managed:
            managed_lines.append(line)
        else:
            user_lines.append(line)

    if in_managed:
        errors.append("FORBIDDEN_DIRECTIVE: Niedomkniety blok TOXICVPN MANAGED.")

    interface_count = 0
    peer_count = 0
    current_section: Optional[str] = None
    has_ipv4_default_allowed = False
    has_ipv6_allowed = False
    has_ipv6_address = False
    tunnel_dns: Optional[str] = None
    mtu: Optional[int] = None
    keepalive: Optional[int] = None

    for line in user_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(DISABLED_DNS_PREFIX):
            if current_section != "interface":
                errors.append("FORBIDDEN_DIRECTIVE: Prefiks TOXICVPN-DISABLED-DNS poza sekcja [Interface].")
                continue
            rest = stripped[len(DISABLED_DNS_PREFIX):].strip()
            if "=" not in rest:
                errors.append("FORBIDDEN_DIRECTIVE: Niepoprawna linia TOXICVPN-DISABLED-DNS.")
                continue
            k, v = rest.split("=", 1)
            if k.strip().lower() != "dns":
                errors.append(f"FORBIDDEN_DIRECTIVE: Niedozwolona dyrektywa w TOXICVPN-DISABLED-DNS: {k.strip()!r}.")
                continue
            try:
                _parse_dns_ip_list(v)
            except ValueError:
                errors.append("FORBIDDEN_DIRECTIVE: Niepoprawna lista adresow IP w TOXICVPN-DISABLED-DNS.")
                continue
            if tunnel_dns is None:
                tunnel_dns = _extract_first_ipv4(v)
            continue
        if stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            sec = stripped[1:-1].lower()
            if sec not in ("interface", "peer"):
                errors.append(f"FORBIDDEN_DIRECTIVE: Nieznana sekcja [{stripped[1:-1]}].")
                current_section = None
                continue
            current_section = sec
            if sec == "interface":
                interface_count += 1
            elif sec == "peer":
                peer_count += 1
            continue
        if "=" not in stripped:
            errors.append(f"FORBIDDEN_DIRECTIVE: Niepoprawna linia w pliku .conf: {stripped!r}.")
            continue

        key_raw, val_raw = stripped.split("=", 1)
        key_low = key_raw.strip().lower()
        val_clean = val_raw.split("#", 1)[0].strip()

        if key_low in FORBIDDEN_CONF_DIRECTIVES:
            errors.append(f"FORBIDDEN_DIRECTIVE: Zabroniona dyrektywa {key_raw.strip()!r}.")
            continue

        if current_section == "interface":
            if key_low not in ALLOWED_INTERFACE_DIRECTIVES:
                errors.append(f"FORBIDDEN_DIRECTIVE: Nieznana dyrektywa w [Interface]: {key_raw.strip()!r}.")
                continue
        elif current_section == "peer":
            if key_low not in ALLOWED_PEER_DIRECTIVES:
                errors.append(f"FORBIDDEN_DIRECTIVE: Nieznana dyrektywa w [Peer]: {key_raw.strip()!r}.")
                continue
        else:
            errors.append(f"FORBIDDEN_DIRECTIVE: Dyrektywa {key_raw.strip()!r} poza sekcja.")
            continue

        if current_section == "interface":
            if key_low == "dns" and tunnel_dns is None:
                tunnel_dns = _extract_first_ipv4(val_clean)
            elif key_low == "address":
                if ":" in val_clean:
                    has_ipv6_address = True
            elif key_low == "mtu" and val_clean.isdigit():
                mtu = int(val_clean)
        elif current_section == "peer":
            if key_low == "allowedips":
                parts = [p.strip() for p in val_clean.split(",")]
                if "0.0.0.0/0" in parts:
                    has_ipv4_default_allowed = True
                if any(":" in p for p in parts):
                    has_ipv6_allowed = True
            elif key_low == "persistentkeepalive" and val_clean.isdigit():
                keepalive = int(val_clean)

    # Odczyt opcjonalnego MTU z bloku zarzadzanego jesli nie ma w user_lines
    if mtu is None:
        for line in managed_lines:
            stripped = line.strip()
            if "=" in stripped and not stripped.startswith("#"):
                k, v = stripped.split("=", 1)
                if k.strip().lower() == "mtu" and v.strip().isdigit():
                    mtu = int(v.strip())

    if interface_count != 1:
        errors.append(
            f"INVALID_ARGS: Plik .conf musi zawierac dokladnie jedna sekcje [Interface] (znaleziono {interface_count})."
        )

    profile_kind = "full_tunnel" if (peer_count == 1 and has_ipv4_default_allowed) else "custom"
    user_text = ("\n".join(user_lines) + "\n") if user_lines else ""
    managed_text = ("\n".join(managed_lines) + "\n") if managed_lines else ""

    return ConfParseResult(
        user_text=user_text,
        managed_block_text=managed_text,
        profile_kind=profile_kind,
        tunnel_dns=tunnel_dns,
        mtu=mtu,
        persistent_keepalive=keepalive,
        has_ipv6_allowed_ips=has_ipv6_allowed,
        has_ipv6_address=has_ipv6_address,
        peer_count=peer_count,
        errors=errors,
    )


def apply_quick_settings(
    conf_text: str,
    *,
    mtu: Optional[int] = None,
    persistent_keepalive: Optional[int] = None,
    update_mtu: bool = False,
    update_keepalive: bool = False,
) -> str:
    """Bezstratnie aktualizuje MTU i PersistentKeepalive bez dotykania AllowedIPs/Address.
    EN: Losslessly updates MTU and PersistentKeepalive without touching AllowedIPs/Address."""
    if update_mtu:
        validate_mtu(mtu)
    if update_keepalive:
        validate_keepalive(persistent_keepalive)

    raw_lines = conf_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines = raw_lines[:-1]

    out: list[str] = []
    current_section: Optional[str] = None
    in_managed = False
    mtu_written = False
    ka_written = False
    peer_seen = False

    def _flush_interface_mtu() -> None:
        nonlocal mtu_written
        if update_mtu and mtu is not None and not mtu_written:
            out.append(f"MTU = {mtu}")
            mtu_written = True

    for line in raw_lines:
        stripped = line.strip()
        if stripped == MANAGED_BLOCK_BEGIN:
            if current_section == "interface":
                _flush_interface_mtu()
            in_managed = True
            out.append(line)
            continue
        if stripped == MANAGED_BLOCK_END:
            in_managed = False
            out.append(line)
            continue
        if in_managed:
            out.append(line)
            continue

        if stripped.startswith("[") and stripped.endswith("]"):
            if current_section == "interface":
                _flush_interface_mtu()
            sec = stripped[1:-1].lower()
            current_section = sec
            if sec == "peer":
                peer_seen = True
            out.append(line)
            continue

        if not stripped.startswith("#") and "=" in stripped:
            key_low = stripped.split("=", 1)[0].strip().lower()
            if current_section == "interface" and key_low == "mtu" and update_mtu:
                if mtu is not None and not mtu_written:
                    out.append(f"MTU = {mtu}")
                    mtu_written = True
                continue
            if current_section == "peer" and key_low == "persistentkeepalive" and update_keepalive:
                if persistent_keepalive is not None and not ka_written:
                    out.append(f"PersistentKeepalive = {persistent_keepalive}")
                    ka_written = True
                continue

        out.append(line)

    if current_section == "interface":
        _flush_interface_mtu()

    if update_keepalive and persistent_keepalive is not None and not ka_written and peer_seen:
        out.append(f"PersistentKeepalive = {persistent_keepalive}")

    return "\n".join(out) + "\n"


def preview_managed_block(
    profile: str,
    split_mode: str,
    helper_path: str = HELPER_PATH,
) -> str:
    """Generuje podglad bloku zarzadzanego tylko do odczytu w UI.
    EN: Generates a read-only preview of the managed block in the UI."""
    lines = [
        "# Podglad tylko do odczytu (faktyczny blok zawsze deterministycznie regeneruje toxicvpn-helper)",
        MANAGED_BLOCK_BEGIN,
    ]
    if split_mode == "only_in_tunnel":
        lines.append("Table = off")
    lines.append(f"PostUp = {helper_path} hook-up {profile}")
    lines.append(f"PreDown = {helper_path} hook-down {profile}")
    lines.append(f"PostDown = {helper_path} hook-down {profile}")
    lines.append(MANAGED_BLOCK_END)
    return "\n".join(lines) + "\n"
