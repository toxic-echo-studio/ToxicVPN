"""Czysta logika prezentacyjna UI (bez importu gi - w pelni testowalna w stdlib).

EN: Pure UI presentation logic (without gi import - fully testable with stdlib)."""

from __future__ import annotations

import time
from typing import Any, Optional

from core.i18n import t


def format_bytes(num_bytes: int) -> str:
    """Formatuje liczbe bajtow na czytelna jednostke binarna (B, KiB, MiB, GiB, TiB).

    EN: Formats a byte count into a human-readable binary unit (B, KiB, MiB, GiB, TiB)."""
    val = max(0, int(num_bytes))
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    idx = 0
    fval = float(val)
    while fval >= 1024.0 and idx < len(units) - 1:
        fval /= 1024.0
        idx += 1
    if idx == 0:
        return f"{int(fval)} B"
    return f"{fval:.1f} {units[idx]}"


def format_rate(bytes_per_sec: float) -> str:
    """Formatuje przeplywnosc w bajtach/s na czytelna jednostke.

    EN: Formats throughput in bytes/s into a human-readable unit."""
    rate = max(0.0, float(bytes_per_sec))
    if rate < 1024.0:
        return f"{int(round(rate))} B/s"
    units = ("KiB/s", "MiB/s", "GiB/s")
    val = rate / 1024.0
    idx = 0
    while val >= 1024.0 and idx < len(units) - 1:
        val /= 1024.0
        idx += 1
    return f"{val:.1f} {units[idx]}"


def format_handshake_age(epoch_ts: int, now_ts: Optional[float] = None) -> str:
    """Formatuje wiek ostatniego handshake WireGuard.

    EN: Formats the age of the last WireGuard handshake."""
    if not epoch_ts or epoch_ts <= 0:
        return t("helpers.no_handshake")
    ref = time.time() if now_ts is None else float(now_ts)
    delta = max(0, int(ref - epoch_ts))
    if delta < 60:
        return t("helpers.seconds_ago", seconds=delta)
    if delta < 3600:
        return t("helpers.minutes_ago", minutes=delta // 60)
    hours = delta // 3600
    mins = (delta % 3600) // 60
    return t("helpers.hours_minutes_ago", hours=hours, minutes=mins)


def kill_switch_label(split_mode: str) -> str:
    """Zwraca dynamiczna etykiete przelacznika Kill Switch zaleznie od split_mode.

    EN: Returns the dynamic label of the Kill Switch toggle depending on split_mode."""
    if split_mode == "only_in_tunnel":
        return t("helpers.ks_strict_split")
    return t("helpers.ks_session")


def compute_action_state(
    helper_status: str,
    selected_profile: Optional[str],
    active_profile: Optional[str],
    busy: bool,
) -> dict[str, Any]:
    """Wyznacza stan i etykiete glownego przycisku akcji oraz dostepnosc edycji.

    EN: Determines the state and label of the main action button and edit availability."""
    helper_ok = helper_status == "ok"
    can_modify = helper_ok and not busy

    if not selected_profile:
        return {
            "action": None,
            "button_label": t("action.turn_on"),
            "can_execute": False,
            "can_modify": can_modify,
        }

    if active_profile is None:
        return {
            "action": "up",
            "button_label": t("action.turn_on"),
            "can_execute": can_modify,
            "can_modify": can_modify,
        }

    if active_profile == selected_profile:
        return {
            "action": "down",
            "button_label": t("action.turn_off"),
            "can_execute": can_modify,
            "can_modify": can_modify,
        }

    return {
        "action": "switch",
        "button_label": t("action.switch_profile"),
        "can_execute": can_modify,
        "can_modify": can_modify,
    }


def format_nft_flags(nft_meta: Optional[dict[str, Any]]) -> list[tuple[str, bool]]:
    """Buduje liste pigułek flag odczytanych z komentarza tabeli nftables.

    EN: Builds a list of flag pills read from the nftables table comment."""
    if not nft_meta:
        return [
            (t("helpers.flags_ks", state="?"), False),
            (t("helpers.flags_ipv6", state="?"), False),
            (t("helpers.flags_lan", state="?"), False),
            (t("helpers.flags_split", mode="?"), False),
        ]
    ks_on = bool(nft_meta.get("kill_switch", False))
    ipv6_on = bool(nft_meta.get("block_ipv6", False))
    lan_on = bool(nft_meta.get("block_lan", False))
    mode = str(nft_meta.get("mode", "off"))
    split_on = mode in ("exclude", "only_in_tunnel", "switching")
    return [
        (t("helpers.flags_ks", state=t("helpers.state_on" if ks_on else "helpers.state_off")), ks_on),
        (t("helpers.flags_ipv6", state=t("helpers.state_block" if ipv6_on else "helpers.state_allow")), ipv6_on),
        (t("helpers.flags_lan", state=t("helpers.state_block" if lan_on else "helpers.state_allow")), lan_on),
        (t("helpers.flags_split", mode=mode), split_on),
    ]


def tunnel_kind_badge(meta: Optional[dict[str, Any]]) -> tuple[str, bool]:
    """Zwraca etykiete i flage wyroznienia dla plakietki trybu tunelu w naglowku.

    EN: Returns the label and highlight flag for the tunnel mode badge in the header."""
    if not meta:
        return ("", False)
    kind = str(meta.get("profile_kind", "custom"))
    if kind != "full_tunnel":
        return (t("main.kind_custom"), False)
    split_mode = str(meta.get("split_mode", "off"))
    if split_mode == "exclude":
        return (t("main.kind_split_exclude"), True)
    if split_mode == "only_in_tunnel":
        return (t("main.kind_split_only"), True)
    return (t("main.kind_full_tunnel"), False)
