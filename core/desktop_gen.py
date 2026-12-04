"""Generator i menedzer skrotow ~/.local/share/applications/wg-split-*.desktop.
EN: Generator and manager of ~/.local/share/applications/wg-split-*.desktop shortcuts."""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any, Callable, Optional

from core.constants import VALID_SPLIT_MODES
from core.i18n import t

DEFAULT_APPLICATIONS_DIR = Path.home() / ".local" / "share" / "applications"
DESKTOP_PREFIX = "wg-split-"
_NEEDS_QUOTE_RE = re.compile(r'[\s"`$\\><~|&;()*?#\'!]')


def _sanitize_desktop_value(value: str) -> str:
    """Usuwa znaki nowej linii z wartosci pol .desktop, aby zapobiec wstrzykiwaniu kluczy.
    EN: Removes newline characters from .desktop field values to prevent key injection."""
    return value.replace("\r", " ").replace("\n", " ").strip()


def make_slug(app_name: str) -> str:
    """Tworzy bezpieczny slug nazwy aplikacji dla pliku .desktop.
    EN: Creates a safe application name slug for the .desktop file."""
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", app_name.strip().lower()).strip("-_")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    return cleaned[:48] or "app"


def escape_desktop_exec_arg(arg: str) -> str:
    """Escapuje pojedynczy argument dla linii Exec= wg specyfikacji FreeDesktop.
    EN: Escapes a single argument for the Exec= line per the FreeDesktop specification."""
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
    """Buduje (slug, zawartosc .desktop) z jawna flaga gatingu (Poprawka D).
    EN: Builds (slug, .desktop content) with an explicit gating flag (Patch D)."""
    if not cmd_args:
        raise ValueError("Lista cmd_args nie moze byc pusta.")
    if split_mode not in VALID_SPLIT_MODES or split_mode == "off":
        raise ValueError(f"Skrot split wymaga split_mode='only_in_tunnel' lub 'exclude' (otrzymano {split_mode!r}).")

    slug = make_slug(app_name)
    final_cmd = _apply_browser_profile_args(cmd_args, browser_profile, slug)

    exec_parts = [
        escape_desktop_exec_arg(split_run_path),
        "--expect-mode",
        split_mode,
        "--",
        *(escape_desktop_exec_arg(a) for a in final_cmd),
    ]
    exec_line = " ".join(exec_parts)

    mode_label = "VPN only" if split_mode == "only_in_tunnel" else "VPN bypass"
    safe_name = _sanitize_desktop_value(app_name)
    safe_desc = _sanitize_desktop_value(comment or t("desktop.split_comment", app_name=safe_name, mode_label=mode_label))
    safe_icon = _sanitize_desktop_value(icon)

    content = "\n".join(
        [
            "[Desktop Entry]",
            "Type=Application",
            "Version=1.0",
            f"Name={safe_name} ({mode_label})",
            f"Comment={safe_desc}",
            f"Exec={exec_line}",
            f"Icon={safe_icon}",
            "Terminal=false",
            "Categories=Network;",
            f"X-ToxicVPN-Split-Mode={split_mode}",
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
    """Zapisuje plik ~/.local/share/applications/wg-split-<slug>.desktop.
    EN: Writes the ~/.local/share/applications/wg-split-<slug>.desktop file."""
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
    """Zwraca liste istniejacych skrotow wg-split-*.desktop.
    EN: Returns a list of existing wg-split-*.desktop shortcuts."""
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
                elif line.startswith("X-ToxicVPN-Split-Mode="):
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
    """Usuwa skrot wg-split-<slug>.desktop. Zwraca True jesli plik istnial.
    EN: Removes the wg-split-<slug>.desktop shortcut. Returns True if the file existed."""
    safe_slug = make_slug(slug)
    target = applications_dir / f"{DESKTOP_PREFIX}{safe_slug}.desktop"
    if target.is_file():
        target.unlink()
        return True
    return False


# ==============================================================================
# Skroty samej aplikacji ToxicVPN (Menu XFCE + Pulpit)
# ==============================================================================
APP_DESKTOP_FILENAME = "toxicvpn.desktop"


def _default_cmd_runner(argv: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, shell=False, check=False)
        return proc.returncode, proc.stdout, proc.stderr
    except OSError as exc:
        return 127, "", str(exc)


def resolve_desktop_dir(
    home_dir: Optional[Path] = None,
    cmd_runner: Optional[Callable[[list[str]], tuple[int, str, str]]] = None,
) -> Path:
    """Wykrywa rzeczywisty katalog pulpitu uzytkownika (xdg-user-dir -> user-dirs.dirs -> Pulpit/Desktop).
    EN: Detects the user's actual desktop directory (xdg-user-dir -> user-dirs.dirs -> Pulpit/Desktop)."""
    home = home_dir or Path.home()
    run = cmd_runner or _default_cmd_runner

    rc, out, _ = run(["xdg-user-dir", "DESKTOP"])
    if rc == 0:
        cand_str = out.strip()
        if cand_str:
            cand = Path(cand_str)
            if cand != home:
                return cand

    user_dirs = home / ".config" / "user-dirs.dirs"
    if user_dirs.is_file():
        try:
            for line in user_dirs.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped.startswith("XDG_DESKTOP_DIR="):
                    val = stripped.split("=", 1)[1].strip().strip('"').strip("'")
                    val = val.replace("$HOME", str(home))
                    if val:
                        cand = Path(val)
                        if cand != home:
                            return cand
        except OSError:
            pass

    pulpit = home / "Pulpit"
    if pulpit.is_dir():
        return pulpit
    return home / "Desktop"


def build_app_desktop_entry(app_dir: Path, python_bin: str = "/usr/bin/python3") -> str:
    """Generuje poprawny plik .desktop dla aplikacji ToxicVPN.
    EN: Generates a valid .desktop file for the ToxicVPN application."""
    entry_script = str(app_dir / "toxicvpn.py")
    png_icon = app_dir / "assets" / "toxicvpn-logo.png"
    svg_icon = app_dir / "assets" / "toxicvpn.svg"
    icon_path = str(png_icon if png_icon.is_file() else svg_icon)
    exec_line = f"{escape_desktop_exec_arg(python_bin)} {escape_desktop_exec_arg(entry_script)}"
    return "\n".join(
        [
            "[Desktop Entry]",
            "Type=Application",
            "Version=1.0",
            "Name=ToxicVPN",
            "GenericName=WireGuard Manager",
            "GenericName[pl]=Menedżer WireGuard",
            "Comment=Stateless WireGuard configurator and monitor for XFCE",
            "Comment[pl]=Bezstanowy konfigurator i monitor WireGuard dla XFCE",
            f"Exec={exec_line}",
            f"Icon={icon_path}",
            "Terminal=false",
            "Categories=Network;System;Security;",
            "StartupNotify=true",
            "StartupWMClass=toxicvpn",
            "",
        ]
    )


def get_app_shortcut_status(
    *,
    home_dir: Optional[Path] = None,
    applications_dir: Optional[Path] = None,
    desktop_dir: Optional[Path] = None,
    cmd_runner: Optional[Callable[[list[str]], tuple[int, str, str]]] = None,
) -> dict[str, Any]:
    """Zwraca stan instalacji skrotow ToxicVPN w Menu XFCE i na Pulpicie.
    EN: Returns the installation status of ToxicVPN shortcuts in the XFCE Menu and on the Desktop."""
    home = home_dir or Path.home()
    apps_dir = applications_dir or (home / ".local" / "share" / "applications")
    desk_dir = desktop_dir or resolve_desktop_dir(home_dir=home, cmd_runner=cmd_runner)

    menu_path = apps_dir / APP_DESKTOP_FILENAME
    desk_path = desk_dir / APP_DESKTOP_FILENAME
    return {
        "menu_installed": menu_path.is_file(),
        "menu_path": str(menu_path),
        "desktop_installed": desk_path.is_file(),
        "desktop_path": str(desk_path),
    }


def install_app_menu_shortcut(
    app_dir: Path,
    *,
    python_bin: str = "/usr/bin/python3",
    home_dir: Optional[Path] = None,
    applications_dir: Optional[Path] = None,
    cmd_runner: Optional[Callable[[list[str]], tuple[int, str, str]]] = None,
) -> Path:
    """Tworzy ~/.local/share/applications/toxicvpn.desktop (0644) i odswieza baze menu.
    EN: Creates ~/.local/share/applications/toxicvpn.desktop (0644) and refreshes the menu database."""
    home = home_dir or Path.home()
    apps_dir = applications_dir or (home / ".local" / "share" / "applications")
    run = cmd_runner or _default_cmd_runner

    apps_dir.mkdir(parents=True, exist_ok=True)
    target = apps_dir / APP_DESKTOP_FILENAME
    target.write_text(build_app_desktop_entry(app_dir, python_bin=python_bin), encoding="utf-8")
    os.chmod(target, 0o644)
    run(["update-desktop-database", str(apps_dir)])
    return target


def remove_app_menu_shortcut(
    *,
    home_dir: Optional[Path] = None,
    applications_dir: Optional[Path] = None,
    cmd_runner: Optional[Callable[[list[str]], tuple[int, str, str]]] = None,
) -> bool:
    """Usuwa ~/.local/share/applications/toxicvpn.desktop i odswieza baze menu.
    EN: Removes ~/.local/share/applications/toxicvpn.desktop and refreshes the menu database."""
    home = home_dir or Path.home()
    apps_dir = applications_dir or (home / ".local" / "share" / "applications")
    run = cmd_runner or _default_cmd_runner

    removed = False
    target = apps_dir / APP_DESKTOP_FILENAME
    if target.is_file():
        target.unlink()
        removed = True
    if removed:
        run(["update-desktop-database", str(apps_dir)])
    return removed


def install_app_desktop_shortcut(
    app_dir: Path,
    *,
    python_bin: str = "/usr/bin/python3",
    home_dir: Optional[Path] = None,
    desktop_dir: Optional[Path] = None,
    cmd_runner: Optional[Callable[[list[str]], tuple[int, str, str]]] = None,
) -> Path:
    """Tworzy <desktop_dir>/toxicvpn.desktop (0755) i ustawia sume zaufania XFCE.
    EN: Creates <desktop_dir>/toxicvpn.desktop (0755) and sets the XFCE trust checksum."""
    home = home_dir or Path.home()
    run = cmd_runner or _default_cmd_runner
    target_dir = desktop_dir or resolve_desktop_dir(home_dir=home, cmd_runner=run)

    if not target_dir.is_dir():
        raise FileNotFoundError(f"Katalog pulpitu nie istnieje: {target_dir}")

    content = build_app_desktop_entry(app_dir, python_bin=python_bin)
    target = target_dir / APP_DESKTOP_FILENAME
    target.write_text(content, encoding="utf-8")
    os.chmod(target, 0o755)

    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    run(["gio", "set", str(target), "metadata::xfce-exe-checksum", digest])
    return target


def remove_app_desktop_shortcut(
    *,
    home_dir: Optional[Path] = None,
    desktop_dir: Optional[Path] = None,
    cmd_runner: Optional[Callable[[list[str]], tuple[int, str, str]]] = None,
) -> bool:
    """Usuwa <desktop_dir>/toxicvpn.desktop.
    EN: Removes <desktop_dir>/toxicvpn.desktop."""
    home = home_dir or Path.home()
    run = cmd_runner or _default_cmd_runner
    target_dir = desktop_dir or resolve_desktop_dir(home_dir=home, cmd_runner=run)

    removed = False
    target = target_dir / APP_DESKTOP_FILENAME
    if target.is_file():
        target.unlink()
        removed = True
    return removed


_DESKTOP_FIELD_CODES = frozenset(
    {"%f", "%F", "%u", "%U", "%d", "%D", "%n", "%N", "%i", "%c", "%k", "%v", "%m"}
)
_BROWSER_TOKENS = ("firefox", "librewolf", "waterfox", "chrom", "brave", "vivaldi", "edge", "opera")


def is_browser_command(cmd_args: list[str]) -> bool:
    """Sprawdza, czy komenda dotyczy przegladarki wymagajacej osobnego profilu.
    EN: Checks whether the command refers to a browser requiring a separate profile."""
    if not cmd_args:
        return False
    exe = os.path.basename(cmd_args[0]).lower()
    return any(tok in exe for tok in _BROWSER_TOKENS)


def clean_desktop_exec(raw_exec: str) -> str:
    """Usuwa kody pol FreeDesktop (%u, %F itp.) z linii Exec= pliku .desktop.
    EN: Removes FreeDesktop field codes (%u, %F, etc.) from the Exec= line of a .desktop file."""
    stripped = raw_exec.strip()
    if not stripped:
        return ""
    try:
        tokens = shlex.split(stripped)
    except ValueError:
        tokens = stripped.split()

    cleaned: list[str] = []
    for tok in tokens:
        if tok in _DESKTOP_FIELD_CODES:
            continue
        cleaned.append(tok.replace("%%", "%"))
    return shlex.join(cleaned)


def list_installed_applications(
    search_dirs: Optional[list[Path]] = None,
) -> list[dict[str, str]]:
    """Skanuje zainstalowane pliki .desktop (Type=Application) do wyboru w Split Tunnelingu.
    EN: Scans installed .desktop files (Type=Application) for selection in Split Tunneling."""
    dirs = search_dirs if search_dirs is not None else [
        DEFAULT_APPLICATIONS_DIR,
        Path("/usr/local/share/applications"),
        Path("/usr/share/applications"),
    ]
    seen_ids: set[str] = set()
    apps: list[dict[str, str]] = []

    for base_dir in dirs:
        if not base_dir.is_dir():
            continue
        try:
            paths = sorted(base_dir.glob("*.desktop"), key=lambda p: p.name)
        except OSError:
            continue
        for path in paths:
            fname = path.name
            if fname.startswith(DESKTOP_PREFIX) or fname == APP_DESKTOP_FILENAME:
                continue
            if fname in seen_ids:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            in_main = False
            entry_type = ""
            name = ""
            exec_raw = ""
            icon = ""
            no_display = False
            hidden = False

            for line in text.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if s.startswith("[") and s.endswith("]"):
                    in_main = (s == "[Desktop Entry]")
                    continue
                if not in_main or "=" not in s:
                    continue
                key, val = s.split("=", 1)
                key = key.strip()
                val = val.strip()
                if key == "Type":
                    entry_type = val
                elif key == "Name" and not name:
                    name = val
                elif key == "Exec" and not exec_raw:
                    exec_raw = val
                elif key == "Icon" and not icon:
                    icon = val
                elif key == "NoDisplay":
                    no_display = val.lower() == "true"
                elif key == "Hidden":
                    hidden = val.lower() == "true"

            if entry_type != "Application" or no_display or hidden or not name or not exec_raw:
                continue
            cmd = clean_desktop_exec(exec_raw)
            if not cmd:
                continue
            seen_ids.add(fname)
            apps.append(
                {
                    "desktop_id": fname,
                    "name": name,
                    "cmd": cmd,
                    "icon": icon or "network-vpn",
                }
            )

    apps.sort(key=lambda item: item["name"].lower())
    return apps
