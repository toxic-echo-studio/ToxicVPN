"""Generator i menedzer skrotow ~/.local/share/applications/wg-split-*.desktop."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

from core.constants import VALID_SPLIT_MODES

DEFAULT_APPLICATIONS_DIR = Path.home() / ".local" / "share" / "applications"
DESKTOP_PREFIX = "wg-split-"
_NEEDS_QUOTE_RE = re.compile(r'[\s"`$\\><~|&;()*?#\'!]')


def make_slug(app_name: str) -> str:
    """Tworzy bezpieczny slug nazwy aplikacji dla pliku .desktop."""
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", app_name.strip().lower()).strip("-_")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    return cleaned[:48] or "app"


def escape_desktop_exec_arg(arg: str) -> str:
    """Escapuje pojedynczy argument dla linii Exec= wg specyfikacji FreeDesktop."""
    if not arg:
        return '""'
    if not _NEEDS_QUOTE_RE.search(arg):
        return arg.replace("%", "%%")
    escaped = (
        arg.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace("`", "\\`")
        .replace("%", "%%")
    )
    return f'"{escaped}"'


def _apply_browser_profile_args(
    cmd_args: list[str],
    browser_profile: Optional[str],
    slug: str,
) -> list[str]:
    if not browser_profile:
        return list(cmd_args)
    if not cmd_args:
        return []
    exe = os.path.basename(cmd_args[0]).lower()
    args = list(cmd_args)
    if "firefox" in exe or "librewolf" in exe or "waterfox" in exe:
        args.extend(["-P", browser_profile, "--no-remote"])
    elif any(tok in exe for tok in ("chrom", "brave", "vivaldi", "edge", "opera")):
        profile_dir = str(Path.home() / ".config" / f"wg-split-{slug}-{make_slug(browser_profile)}")
        args.append(f"--user-data-dir={profile_dir}")
    return args


def build_desktop_entry(
    app_name: str,
    cmd_args: list[str],
    *,
    split_mode: str,
    split_run_path: str,
    icon: str = "network-vpn",
    comment: Optional[str] = None,
    browser_profile: Optional[str] = None,
) -> tuple[str, str]:
    """Buduje (slug, zawartosc .desktop) z jawna flaga gatingu (Poprawka D)."""
    if not cmd_args:
        raise ValueError("Lista cmd_args nie moze byc pusta.")
    if split_mode not in VALID_SPLIT_MODES or split_mode == "off":
        raise ValueError(f"Skrot split wymaga split_mode='only_in_tunnel' lub 'exclude' (otrzymano {split_mode!r}).")

    slug = make_slug(app_name)
    gating_flag = "--require-vpn" if split_mode == "only_in_tunnel" else "--allow-without-vpn"
    final_cmd = _apply_browser_profile_args(cmd_args, browser_profile, slug)

    exec_parts = [
        escape_desktop_exec_arg(split_run_path),
        gating_flag,
        "--",
        *(escape_desktop_exec_arg(a) for a in final_cmd),
    ]
    exec_line = " ".join(exec_parts)

    mode_label = "VPN only" if split_mode == "only_in_tunnel" else "VPN bypass"
    desc = comment or f"Uruchom {app_name} przez wg-split-run ({mode_label})"

    content = "\n".join(
        [
            "[Desktop Entry]",
            "Type=Application",
            "Version=1.0",
            f"Name={app_name} ({mode_label})",
            f"Comment={desc}",
            f"Exec={exec_line}",
            f"Icon={icon}",
            "Terminal=false",
            "Categories=Network;",
            f"X-WG-GUI-Split-Mode={split_mode}",
            "",
        ]
    )
    return slug, content


def write_desktop_entry(
    app_name: str,
    cmd_args: list[str],
    *,
    split_mode: str,
    split_run_path: str,
    icon: str = "network-vpn",
    comment: Optional[str] = None,
    browser_profile: Optional[str] = None,
    applications_dir: Path = DEFAULT_APPLICATIONS_DIR,
) -> Path:
    """Zapisuje plik ~/.local/share/applications/wg-split-<slug>.desktop."""
    slug, content = build_desktop_entry(
        app_name,
        cmd_args,
        split_mode=split_mode,
        split_run_path=split_run_path,
        icon=icon,
        comment=comment,
        browser_profile=browser_profile,
    )
    applications_dir.mkdir(parents=True, exist_ok=True)
    target = applications_dir / f"{DESKTOP_PREFIX}{slug}.desktop"
    target.write_text(content, encoding="utf-8")
    os.chmod(target, 0o644)
    return target


def list_split_desktop_entries(applications_dir: Path = DEFAULT_APPLICATIONS_DIR) -> list[dict[str, str]]:
    """Zwraca liste istniejacych skrotow wg-split-*.desktop."""
    if not applications_dir.is_dir():
        return []
    entries: list[dict[str, str]] = []
    for path in sorted(applications_dir.glob(f"{DESKTOP_PREFIX}*.desktop"), key=lambda p: p.name):
        slug = path.name[len(DESKTOP_PREFIX) : -len(".desktop")]
        name = slug
        exec_line = ""
        split_mode = ""
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Name="):
                    name = line.split("=", 1)[1]
                elif line.startswith("Exec="):
                    exec_line = line.split("=", 1)[1]
                elif line.startswith("X-WG-GUI-Split-Mode="):
                    split_mode = line.split("=", 1)[1]
        except OSError:
            continue
        entries.append(
            {
                "slug": slug,
                "name": name,
                "exec": exec_line,
                "split_mode": split_mode,
                "path": str(path),
            }
        )
    return entries


def remove_desktop_entry(slug: str, applications_dir: Path = DEFAULT_APPLICATIONS_DIR) -> bool:
    """Usuwa skrot wg-split-<slug>.desktop. Zwraca True jesli plik istnial."""
    safe_slug = make_slug(slug)
    target = applications_dir / f"{DESKTOP_PREFIX}{safe_slug}.desktop"
    if target.is_file():
        target.unlink()
        return True
    return False
