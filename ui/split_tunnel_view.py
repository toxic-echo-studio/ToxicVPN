"""Zakladka Split Tunneling (tryby, fallback DNS, launcher, .desktop, ostrzezenia UX)."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path
from typing import Any, Callable, Optional

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import GLib, Gtk

from core import desktop_gen, validator
from core.runner import HelperRunner, RunnerResult

UX_WARNINGS_TEXT = (
    "Ograniczenia natywnego Split Tunnelingu (GID wg-split):\n"
    "1. Przeglądarki jednoinstancyjne (Firefox/Chromium): jeśli okno działa już poza wg-split, "
    "kolejne uruchomienie przejmuje istniejący proces. Użyj osobnego profilu przeglądarki.\n"
    "2. D-Bus / XDG Desktop Portal: aplikacje otwierane przez portal lub usługi systemd --user "
    "nie dziedziczą grupy wg-split.\n"
    "3. Flatpak / Snap: kontenery sandboxowe mogą ignorować GID sesji gospodarza.\n"
    "4. Nowo tworzone pliki przez aplikacje w wg-split otrzymują grupę wg-split (umask).\n"
    "5. Pakiety jądra bez gniazda (RST/ICMP) nie posiadają skgid i nie podlegają regule route_out.\n"
    "6. Roaming sieci (Wi-Fi <-> Ethernet): po zmianie interfejsu WAN kliknij 'Odśwież reguły (reapply)'."
)


class SplitTunnelView(Gtk.ScrolledWindow):
    """Widok konfiguracji Split Tunnelingu i skrotow .desktop."""

    def __init__(
        self,
        parent_window: Gtk.Window,
        app_dir: Path,
        runner: HelperRunner,
        on_saved: Callable[[], None],
        on_notify: Callable[[str], None],
    ) -> None:
        super().__init__()
        self.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        self.parent_window = parent_window
        self.app_dir = app_dir
        self.runner = runner
        self.on_saved = on_saved
        self.on_notify = on_notify

        self._profile_name: Optional[str] = None
        self._profile_meta: Optional[dict[str, Any]] = None
        self._can_modify = True

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        root.set_margin_start(12)
        root.set_margin_end(12)
        root.set_margin_top(10)
        root.set_margin_bottom(12)
        self.add(root)

        self.custom_warn = Gtk.Label(
            label="Profil niestandardowy (custom): Split Tunneling jest zablokowany (wymagany profil full-tunnel)."
        )
        self.custom_warn.set_xalign(0.0)
        self.custom_warn.set_line_wrap(True)
        self.custom_warn.get_style_context().add_class("warning-box")
        root.pack_start(self.custom_warn, False, False, 0)

        # Sekcja trybu Split Tunnelingu
        mode_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        mode_card.get_style_context().add_class("panel-card")
        mode_title = Gtk.Label(label="Tryb Split Tunnelingu (wg-split)")
        mode_title.set_xalign(0.0)
        mode_title.get_style_context().add_class("section-title")
        mode_card.pack_start(mode_title, False, False, 0)

        self.rb_off = Gtk.RadioButton.new_with_label_from_widget(None, "Wyłączony (off) - cały ruch przez tunel")
        self.rb_exclude = Gtk.RadioButton.new_with_label_from_widget(
            self.rb_off, "Wyklucz aplikacje (exclude) - wg-split idzie po WAN"
        )
        self.rb_only = Gtk.RadioButton.new_with_label_from_widget(
            self.rb_off, "Tylko w tunelu (only_in_tunnel) - tylko wg-split idzie przez VPN"
        )
        for rb in (self.rb_off, self.rb_exclude, self.rb_only):
            rb.connect("toggled", self._on_mode_changed)
            mode_card.pack_start(rb, False, False, 0)

        # Fallback DNS dla exclude
        fb_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        fb_lbl = Gtk.Label(label="Fallback DNS (dla exclude):")
        fb_box.pack_start(fb_lbl, False, False, 0)
        self.entry_fallback_dns = Gtk.Entry()
        self.entry_fallback_dns.set_placeholder_text("np. 1.1.1.1 (opcjonalny)")
        fb_box.pack_start(self.entry_fallback_dns, True, True, 0)

        for preset_lbl, preset_val in (("1.1.1.1", "1.1.1.1"), ("9.9.9.9", "9.9.9.9"), ("Brak fallbacku", "")):
            pbtn = Gtk.Button(label=preset_lbl)
            pbtn.get_style_context().add_class("btn-subtle")
            pbtn.connect("clicked", lambda _b, v=preset_val: self.entry_fallback_dns.set_text(v))
            fb_box.pack_start(pbtn, False, False, 0)
        mode_card.pack_start(fb_box, False, False, 4)

        self.btn_save_split = Gtk.Button(label="Zapisz ustawienia Split")
        self.btn_save_split.get_style_context().add_class("btn-primary")
        self.btn_save_split.connect("clicked", self._on_save_split)
        mode_card.pack_start(self.btn_save_split, False, False, 4)
        root.pack_start(mode_card, False, False, 0)

        # Sekcja Launchera
        launch_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        launch_card.get_style_context().add_class("panel-card")
        launch_title = Gtk.Label(label="Szybki launcher aplikacji w grupie wg-split")
        launch_title.set_xalign(0.0)
        launch_title.get_style_context().add_class("section-title")
        launch_card.pack_start(launch_title, False, False, 0)

        l_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.entry_launch_cmd = Gtk.Entry()
        self.entry_launch_cmd.set_placeholder_text("np. firefox lub transmission-gtk")
        l_row.pack_start(self.entry_launch_cmd, True, True, 0)
        self.btn_launch = Gtk.Button(label="Uruchom w wg-split")
        self.btn_launch.get_style_context().add_class("btn-subtle")
        self.btn_launch.connect("clicked", self._on_launch_app)
        l_row.pack_end(self.btn_launch, False, False, 0)
        launch_card.pack_start(l_row, False, False, 0)
        root.pack_start(launch_card, False, False, 0)

        # Generator skrotow .desktop
        desk_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        desk_card.get_style_context().add_class("panel-card")
        desk_title = Gtk.Label(label="Generator skrótów .desktop (~/.local/share/applications/)")
        desk_title.set_xalign(0.0)
        desk_title.get_style_context().add_class("section-title")
        desk_card.pack_start(desk_title, False, False, 0)

        grid = Gtk.Grid(column_spacing=8, row_spacing=6)
        grid.attach(Gtk.Label(label="Nazwa skrotu:", xalign=0.0), 0, 0, 1, 1)
        self.entry_desk_name = Gtk.Entry()
        self.entry_desk_name.set_placeholder_text("np. Firefox Prywatny")
        self.entry_desk_name.set_hexpand(True)
        grid.attach(self.entry_desk_name, 1, 0, 1, 1)

        grid.attach(Gtk.Label(label="Komenda:", xalign=0.0), 0, 1, 1, 1)
        self.entry_desk_cmd = Gtk.Entry()
        self.entry_desk_cmd.set_placeholder_text("np. firefox")
        self.entry_desk_cmd.set_hexpand(True)
        grid.attach(self.entry_desk_cmd, 1, 1, 1, 1)

        self.chk_browser_prof = Gtk.CheckButton(label="Osobny profil przeglądarki (nazwa):")
        grid.attach(self.chk_browser_prof, 0, 2, 1, 1)
        self.entry_browser_prof = Gtk.Entry()
        self.entry_browser_prof.set_text("wg-split")
        grid.attach(self.entry_browser_prof, 1, 2, 1, 1)
        desk_card.pack_start(grid, False, False, 0)

        self.btn_create_desktop = Gtk.Button(label="Utwórz skrót .desktop")
        self.btn_create_desktop.get_style_context().add_class("btn-primary")
        self.btn_create_desktop.connect("clicked", self._on_create_desktop)
        desk_card.pack_start(self.btn_create_desktop, False, False, 4)

        self.desktops_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        desk_card.pack_start(self.desktops_box, False, False, 0)
        root.pack_start(desk_card, False, False, 0)

        # Stala ramka ostrzezen UX
        warn_lbl = Gtk.Label(label=UX_WARNINGS_TEXT)
        warn_lbl.set_xalign(0.0)
        warn_lbl.set_line_wrap(True)
        warn_lbl.get_style_context().add_class("warning-box")
        root.pack_start(warn_lbl, False, False, 0)

        self._refresh_desktop_list()

    def set_profile(self, profile: Optional[str], meta: Optional[dict[str, Any]], can_modify: bool) -> None:
        self._profile_name = profile
        self._profile_meta = meta
        self._can_modify = can_modify

        is_custom = bool(meta and meta.get("profile_kind") == "custom")
        self.custom_warn.set_visible(is_custom)

        mode = (meta or {}).get("split_mode", "off")
        if mode == "exclude":
            self.rb_exclude.set_active(True)
        elif mode == "only_in_tunnel":
            self.rb_only.set_active(True)
        else:
            self.rb_off.set_active(True)

        self.entry_fallback_dns.set_text(str((meta or {}).get("fallback_dns") or ""))

        allow_split = bool(profile and meta and not is_custom and can_modify)
        for w in (self.rb_off, self.rb_exclude, self.rb_only, self.btn_save_split):
            w.set_sensitive(allow_split)
        self.entry_fallback_dns.set_sensitive(allow_split and self.rb_exclude.get_active())

    def _current_split_mode(self) -> str:
        if self.rb_exclude.get_active():
            return "exclude"
        if self.rb_only.get_active():
            return "only_in_tunnel"
        return "off"

    def _on_mode_changed(self, _rb: Gtk.RadioButton) -> None:
        self.entry_fallback_dns.set_sensitive(
            self.rb_exclude.get_sensitive() and self.rb_exclude.get_active()
        )

    def _on_save_split(self, _btn: Gtk.Button) -> None:
        if not self._profile_name or not self._profile_meta:
            return
        mode = self._current_split_mode()
        fb_raw = self.entry_fallback_dns.get_text().strip()
        fb_val: Optional[str] = None
        if fb_raw:
            try:
                fb_val = validator.validate_ipv4(fb_raw, "fallback_dns")
            except validator.ValidationError as exc:
                self.on_notify(exc.message)
                return

        self.btn_save_split.set_sensitive(False)
        payload = {
            "is_import": False,
            "conf_text": None,
            "reapply_if_active": True,
            "settings": {
                "split_mode": mode,
                "fallback_dns": fb_val,
            },
        }
        self.runner.run_helper_async(
            "save",
            [self._profile_name],
            stdin_json=payload,
            try_sudo=False,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=self._on_save_done,
        )

    def _on_save_done(self, res: RunnerResult) -> None:
        self.btn_save_split.set_sensitive(True)
        if res.ok:
            self.on_notify(f"Zapisano tryb Split Tunnelingu dla '{self._profile_name}'.")
            self.on_saved()
        elif res.cancelled:
            self.on_notify("Anulowano uwierzytelnienie Polkit.")
        else:
            self.on_notify(f"Błąd zapisu Split ({res.error_code}): {res.message}")

    def _on_launch_app(self, _btn: Gtk.Button) -> None:
        raw_cmd = self.entry_launch_cmd.get_text().strip()
        if not raw_cmd:
            self.on_notify("Podaj komendę aplikacji do uruchomienia w wg-split.")
            return
        try:
            cmd_args = shlex.split(raw_cmd)
        except ValueError as exc:
            self.on_notify(f"Błąd składni komendy: {exc}")
            return
        if not cmd_args:
            return

        mode = self._current_split_mode()
        flag = "--require-vpn" if mode == "only_in_tunnel" else "--allow-without-vpn"
        split_run = str(self.app_dir / "bin" / "wg-split-run")
        try:
            subprocess.Popen([split_run, flag, "--", *cmd_args], start_new_session=True)
            self.on_notify(f"Uruchomiono przez wg-split-run ({flag}): {cmd_args[0]}")
        except OSError as exc:
            self.on_notify(f"Błąd uruchomienia wg-split-run: {exc}")

    def _on_create_desktop(self, _btn: Gtk.Button) -> None:
        name = self.entry_desk_name.get_text().strip()
        raw_cmd = self.entry_desk_cmd.get_text().strip()
        if not name or not raw_cmd:
            self.on_notify("Podaj nazwę skrótu oraz komendę aplikacji.")
            return
        mode = self._current_split_mode()
        if mode == "off":
            self.on_notify("Wybierz tryb 'exclude' lub 'only_in_tunnel', aby wygenerować skrót .desktop.")
            return
        try:
            cmd_args = shlex.split(raw_cmd)
        except ValueError as exc:
            self.on_notify(f"Błąd składni komendy: {exc}")
            return

        bprof = self.entry_browser_prof.get_text().strip() if self.chk_browser_prof.get_active() else None
        split_run = str(self.app_dir / "bin" / "wg-split-run")
        path = desktop_gen.write_desktop_entry(
            name,
            cmd_args,
            split_mode=mode,
            split_run_path=split_run,
            browser_profile=bprof or None,
        )
        self.on_notify(f"Utworzono skrót: {path.name}")
        self._refresh_desktop_list()

    def _refresh_desktop_list(self) -> None:
        for child in list(self.desktops_box.get_children()):
            self.desktops_box.remove(child)
        entries = desktop_gen.list_split_desktop_entries()
        if not entries:
            lbl = Gtk.Label(label="Brak zapisanych skrótów wg-split-*.desktop.")
            lbl.set_xalign(0.0)
            lbl.get_style_context().add_class("dim-label")
            self.desktops_box.pack_start(lbl, False, False, 0)
        else:
            for item in entries:
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                lbl = Gtk.Label(label=f"{item['name']} [{item['split_mode']}]")
                lbl.set_xalign(0.0)
                row.pack_start(lbl, True, True, 0)
                del_btn = Gtk.Button(label="Usuń")
                del_btn.get_style_context().add_class("btn-subtle")
                del_btn.connect("clicked", lambda _b, s=item["slug"]: self._on_remove_desktop(s))
                row.pack_end(del_btn, False, False, 0)
                self.desktops_box.pack_start(row, False, False, 0)
        self.desktops_box.show_all()

    def _on_remove_desktop(self, slug: str) -> None:
        if desktop_gen.remove_desktop_entry(slug):
            self.on_notify(f"Usunięto skrót wg-split-{slug}.desktop")
        self._refresh_desktop_list()
