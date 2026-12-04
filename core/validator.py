"""Walidacja nazw profili, parametrow sieciowych i ustawien toxicvpn.
EN: Validation of profile names, network parameters, and toxicvpn settings."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Iterable, Optional

from core.constants import (
    FORBIDDEN_PROFILE_NAMES,
    IFACE_NAME_REGEX,
    KEEPALIVE_MAX,
    KEEPALIVE_MIN,
    MTU_MAX,
    MTU_MIN,
    PROFILE_NAME_REGEX,
    SOURCE_FILENAME_REGEX,
    SYS_CLASS_NET,
    VALID_DNS_MODES,
    VALID_SPLIT_MODES,
)

_PROFILE_RE = re.compile(PROFILE_NAME_REGEX)
_IFACE_RE = re.compile(IFACE_NAME_REGEX)
_SOURCE_FILE_RE = re.compile(SOURCE_FILENAME_REGEX)
_PROTON_WG_RE = re.compile(r"^wg-([a-zA-Z]{2})(?:-[a-zA-Z]+)?-(\d+)$", re.IGNORECASE)
_PROTON_FULL_RE = re.compile(r"^([a-zA-Z]{2})-(?:free|plus|core)?-?(\d+)\.protonvpn", re.IGNORECASE)


class ValidationError(ValueError):
    """Blad walidacji danych wejsciowych w warstwie core.
    EN: Input validation error in the core layer."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def is_wireguard_iface(sys_net_dir: Path, iface: str) -> bool:
    """Sprawdza po <sys_net_dir>/<iface>/uevent, czy interfejs jest typu wireguard.
    EN: Checks via <sys_net_dir>/<iface>/uevent whether the interface is of type wireguard."""
    uevent = sys_net_dir / iface / "uevent"
    try:
        content = uevent.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return any(line.strip() == "DEVTYPE=wireguard" for line in content.splitlines())


def validate_profile_name(
    name: str,
    sys_net_dir: Path = SYS_CLASS_NET,
    check_iface_conflict: bool = True,
) -> str:
    """Waliduje nazwe profilu: regex, czarna lista oraz kolizja z nie-WG interfejsem.
    EN: Validates a profile name: regex, blacklist, and collision with a non-WG interface."""
    if not isinstance(name, str) or not _PROFILE_RE.match(name):
        raise ValidationError("INVALID_PROFILE_NAME", f"Niepoprawna nazwa profilu: {name!r}")
    if name.lower() in FORBIDDEN_PROFILE_NAMES:
        raise ValidationError("INVALID_PROFILE_NAME", f"Zabroniona nazwa profilu: {name!r}")
    if check_iface_conflict:
        iface_dir = sys_net_dir / name
        if iface_dir.exists() and not is_wireguard_iface(sys_net_dir, name):
            raise ValidationError(
                "CONFLICT_IFACE",
                f"Nazwa profilu {name!r} koliduje z istniejacym interfejsem nie-WireGuard.",
            )
    return name


def validate_iface_name(name: str) -> str:
    """Waliduje nazwe interfejsu sieciowego.
    EN: Validates a network interface name."""
    if not isinstance(name, str) or not _IFACE_RE.match(name):
        raise ValidationError("INVALID_ARGS", f"Niepoprawna nazwa interfejsu: {name!r}")
    return name


def validate_source_filename(name: str) -> str:
    """Waliduje nazwe pliku zrodlowego .conf (bez sciezki).
    EN: Validates a source .conf filename (without path)."""
    if (
        not isinstance(name, str)
        or "/" in name
        or "\\" in name
        or ".." in name
        or not _SOURCE_FILE_RE.match(name)
    ):
        raise ValidationError("INVALID_ARGS", f"Niepoprawna nazwa pliku zrodlowego: {name!r}")
    return name


def validate_ipv4(value: str, field_name: str = "ip") -> str:
    """Waliduje pojedynczy adres IPv4 (bez CIDR i bez IPv6).
    EN: Validates a single IPv4 address (without CIDR and without IPv6)."""
    if not isinstance(value, str) or not value.strip() or "/" in value:
        raise ValidationError("INVALID_ARGS", f"Niepoprawny adres IPv4 w polu {field_name}: {value!r}")
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ValueError as exc:
        raise ValidationError("INVALID_ARGS", f"Niepoprawny adres IPv4 w polu {field_name}: {value!r}") from exc


def validate_mtu(value: Optional[int]) -> Optional[int]:
    """Waliduje wartosc MTU (None lub 1280..1500).
    EN: Validates an MTU value (None or 1280..1500)."""
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not (MTU_MIN <= value <= MTU_MAX):
        raise ValidationError("INVALID_ARGS", f"MTU musi byc liczba calkowita z zakresu {MTU_MIN}..{MTU_MAX}.")
    return value


def validate_keepalive(value: Optional[int]) -> Optional[int]:
    """Waliduje wartosc PersistentKeepalive (None lub 0..65535).
    EN: Validates a PersistentKeepalive value (None or 0..65535)."""
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not (KEEPALIVE_MIN <= value <= KEEPALIVE_MAX):
        raise ValidationError(
            "INVALID_ARGS",
            f"PersistentKeepalive musi byc liczba calkowita z zakresu {KEEPALIVE_MIN}..{KEEPALIVE_MAX}.",
        )
    return value


def validate_profile_settings(settings: dict[str, Any], profile_kind: str) -> dict[str, Any]:
    """Waliduje slownik ustawien profilu przed wyslaniem do toxicvpn-helper.
    EN: Validates the profile settings dict before sending to toxicvpn-helper."""
    if not isinstance(settings, dict):
        raise ValidationError("INVALID_ARGS", "Ustawienia profilu musza byc slownikiem.")
    if profile_kind not in ("full_tunnel", "custom"):
        raise ValidationError("INVALID_ARGS", f"Nieznany profile_kind: {profile_kind!r}")

    normalized = dict(settings)
    for bool_key in ("kill_switch", "block_ipv6", "block_ipv6_global", "block_lan", "block_forward"):
        if bool_key in normalized and not isinstance(normalized[bool_key], bool):
            raise ValidationError("INVALID_ARGS", f"Pole {bool_key} musi byc typu bool.")

    split_mode = normalized.get("split_mode", "off")
    if split_mode not in VALID_SPLIT_MODES:
        raise ValidationError("INVALID_ARGS", f"Niepoprawny split_mode: {split_mode!r}")
    if profile_kind == "custom" and split_mode != "off":
        raise ValidationError(
            "INVALID_ARGS",
            "Split Tunneling jest zablokowany dla profili niestandardowych (custom).",
        )

    dns_mode = normalized.get("dns_mode", "tunnel")
    if dns_mode not in VALID_DNS_MODES:
        raise ValidationError("INVALID_ARGS", f"Niepoprawny dns_mode: {dns_mode!r}")

    for ip_key in ("tunnel_dns", "custom_dns", "fallback_dns"):
        if ip_key in normalized and normalized[ip_key] is not None:
            normalized[ip_key] = validate_ipv4(normalized[ip_key], ip_key)

    if dns_mode == "custom" and not normalized.get("custom_dns"):
        raise ValidationError("INVALID_ARGS", "Tryb dns_mode='custom' wymaga podania poprawnego custom_dns.")

    if "mtu" in normalized:
        normalized["mtu"] = validate_mtu(normalized["mtu"])
    if "persistent_keepalive" in normalized:
        normalized["persistent_keepalive"] = validate_keepalive(normalized["persistent_keepalive"])

    return normalized


def suggest_profile_name(filename: str, existing_profiles: Iterable[str] = ()) -> str:
    """Generuje zsanitowana, unikalna nazwe profilu <= 15 znakow (w tym heurystyke Protona).
    EN: Generates a sanitized, unique profile name <= 15 chars (including Proton heuristic)."""
    existing = set(existing_profiles)
    stem = filename[:-5] if filename.lower().endswith(".conf") else filename

    m_wg = _PROTON_WG_RE.match(stem)
    m_full = _PROTON_FULL_RE.match(stem)
    if m_wg:
        base = f"proton-{m_wg.group(1).lower()}-{m_wg.group(2)}"
    elif m_full:
        base = f"proton-{m_full.group(1).lower()}-{m_full.group(2)}"
    else:
        cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", stem).strip("-_").lower()
        cleaned = re.sub(r"-{2,}", "-", cleaned)
        if not cleaned or not cleaned[0].isalnum():
            cleaned = f"wg-{cleaned}" if cleaned else "wg-profile"
        base = cleaned

    base = base[:15].rstrip("-_")
    if not base or base in FORBIDDEN_PROFILE_NAMES or not _PROFILE_RE.match(base):
        base = "wg-prof"

    candidate = base
    suffix = 2
    while candidate in existing or candidate in FORBIDDEN_PROFILE_NAMES or not _PROFILE_RE.match(candidate):
        tag = f"-{suffix}"
        candidate = f"{base[: 15 - len(tag)].rstrip('-_')}{tag}"
        suffix += 1
    return candidate
