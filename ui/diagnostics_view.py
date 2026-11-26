"""Zakladka Diagnostyka i instalacja (bez wywolywania apt)."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Callable, Optional

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk

from core import desktop_gen, system_probe
from core.runner import HelperRunner, RunnerResult


class DiagnosticsView(Gtk.ScrolledWindow):
    """Wyswietla stan systemu, tryb wygodny oraz gotowe do skopiowania bloki komend."""

    def __init__(
        self,
        parent_window: Gtk.Window,
        app_dir: Path,
        runner: HelperRunner,
        on_state_changed: Callable[[], None],
        on_notify: Callable[[str], None],
        on_shortcuts_changed: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__()
        self.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        self.parent_window = parent_window
        self.app_dir = app_dir
        self.runner = runner
        self.on_state_changed = on_state_changed
        self.on_notify = on_notify
        self.on_shortcuts_changed = on_shortcuts_changed
        self._convenient_active = False

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        root.set_margin_start(12)
        root.set_margin_end(12)
        root.set_margin_top(10)
        root.set_margin_bottom(12)
        self.add(root)

        # Gorny pasek odswiezania i trybu wygodnego
        top_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_refresh = Gtk.Button(label="Odśwież diagnostykę")
        self.btn_refresh.get_style_context().add_class("btn-subtle")
        self.btn_refresh.connect("clicked", lambda _b: self.refresh_async())
        top_box.pack_start(self.btn_refresh, False, False, 0)

        self.convenient_label = Gtk.Label(label="Tryb wygodny (sudoers): sprawdzanie...")
        self.convenient_label.set_xalign(0.0)
        top_box.pack_start(self.convenient_label, True, True, 8)

        self.btn_convenient = Gtk.Button(label="Włącz tryb wygodny")
        self.btn_convenient.get_style_context().add_class("btn-subtle")
        self.btn_convenient.connect("clicked", self._on_toggle_convenient)
        top_box.pack_end(self.btn_convenient, False, False, 0)
        root.pack_start(top_box, False, False, 0)

        # Lista wynikow kontroli
        checks_title = Gtk.Label(label="Kontrole środowiska i bezpieczeństwa")
        checks_title.set_xalign(0.0)
        checks_title.get_style_context().add_class("section-title")
        root.pack_start(checks_title, False, False, 0)

        self.checks_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.checks_box.get_style_context().add_class("panel-card")
        root.pack_start(self.checks_box, False, False, 0)

        # Karta skrotow aplikacji (Menu XFCE i Pulpit)
        shortcuts_title = Gtk.Label(label="Skróty aplikacji (Menu XFCE i Pulpit)")
        shortcuts_title.set_xalign(0.0)
        shortcuts_title.get_style_context().add_class("section-title")
        root.pack_start(shortcuts_title, False, False, 0)

        sc_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        sc_card.get_style_context().add_class("panel-card")

        menu_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.menu_sc_lbl = Gtk.Label(label="Menu XFCE: sprawdzanie...")
        self.menu_sc_lbl.set_xalign(0.0)
        self.menu_sc_lbl.set_line_wrap(True)
        menu_row.pack_start(self.menu_sc_lbl, True, True, 0)
        self.btn_menu_sc = Gtk.Button(label="Dodaj do menu XFCE")
        self.btn_menu_sc.get_style_context().add_class("btn-subtle")
        self.btn_menu_sc.connect("clicked", lambda _b: self._on_toggle_menu_shortcut())
        menu_row.pack_end(self.btn_menu_sc, False, False, 0)
        sc_card.pack_start(menu_row, False, False, 0)

        desk_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.desk_sc_lbl = Gtk.Label(label="Pulpit: sprawdzanie...")
        self.desk_sc_lbl.set_xalign(0.0)
        self.desk_sc_lbl.set_line_wrap(True)
        desk_row.pack_start(self.desk_sc_lbl, True, True, 0)
        self.btn_desk_sc = Gtk.Button(label="Dodaj ikonę na pulpit")
        self.btn_desk_sc.get_style_context().add_class("btn-subtle")
        self.btn_desk_sc.connect("clicked", lambda _b: self._on_toggle_desktop_shortcut())
        desk_row.pack_end(self.btn_desk_sc, False, False, 0)
        sc_card.pack_start(desk_row, False, False, 0)

        root.pack_start(sc_card, False, False, 0)
        self.refresh_shortcuts()

        # Bloki komend do skopiowania
        cmds_title = Gtk.Label(label="Gotowe polecenia administratora (tylko do skopiowania)")
        cmds_title.set_xalign(0.0)
        cmds_title.get_style_context().add_class("section-title")
        root.pack_start(cmds_title, False, False, 0)

        self.commands_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        root.pack_start(self.commands_box, False, False, 0)

        self.refresh_async()

    def refresh_shortcuts(self) -> None:
        st = desktop_gen.get_app_shortcut_status()
        if st["menu_installed"]:
            self.menu_sc_lbl.set_text(f"Menu XFCE: zainstalowany ({st['menu_path']})")
            self.btn_menu_sc.set_label("Usuń z menu XFCE")
        else:
            self.menu_sc_lbl.set_text(f"Menu XFCE: brak ({st['menu_path']})")
            self.btn_menu_sc.set_label("Dodaj do menu XFCE")

        if st["desktop_installed"]:
            self.desk_sc_lbl.set_text(f"Pulpit: ikona zainstalowana ({st['desktop_path']})")
            self.btn_desk_sc.set_label("Usuń ikonę z pulpitu")
        else:
            self.desk_sc_lbl.set_text(f"Pulpit: brak ikony ({st['desktop_path']})")
            self.btn_desk_sc.set_label("Dodaj ikonę na pulpit")

    def _on_toggle_menu_shortcut(self) -> None:
        st = desktop_gen.get_app_shortcut_status()
        try:
            if st["menu_installed"]:
                desktop_gen.remove_app_menu_shortcut()
                self.on_notify(f"Usunięto skrót z menu XFCE: {st['menu_path']}")
            else:
                path = desktop_gen.install_app_menu_shortcut(self.app_dir)
                self.on_notify(f"Dodano skrót do menu XFCE: {path}")
        except OSError as exc:
            self.on_notify(f"Błąd obsługi skrótu menu XFCE: {exc}")
        self.refresh_shortcuts()
        if self.on_shortcuts_changed is not None:
            self.on_shortcuts_changed()

    def _on_toggle_desktop_shortcut(self) -> None:
        st = desktop_gen.get_app_shortcut_status()
        try:
            if st["desktop_installed"]:
                desktop_gen.remove_app_desktop_shortcut()
                self.on_notify(f"Usunięto ikonę z pulpitu: {st['desktop_path']}")
            else:
                path = desktop_gen.install_app_desktop_shortcut(self.app_dir)
                self.on_notify(f"Dodano ikonę na pulpit: {path}")
        except OSError as exc:
            self.on_notify(f"Błąd obsługi ikony pulpitu: {exc}")
        self.refresh_shortcuts()
        if self.on_shortcuts_changed is not None:
            self.on_shortcuts_changed()

    def refresh_async(self) -> None:
        self.btn_refresh.set_sensitive(False)

        def _worker() -> None:
            report = system_probe.run_diagnostics(self.app_dir)
            GLib.idle_add(self._apply_report, report)

        threading.Thread(target=_worker, name="wg-diag", daemon=True).start()

    def _add_check_row(self, status_tag: str, title: str, detail: str) -> None:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        pill = Gtk.Label(label=status_tag)
        pill.set_size_request(95, -1)
        if status_tag == "OK":
            pill.get_style_context().add_class("pill-connected")
        elif status_tag == "OSTRZEŻENIE":
            pill.get_style_context().add_class("pill-warn")
        else:
            pill.get_style_context().add_class("pill-danger")
        row.pack_start(pill, False, False, 0)

        lbl = Gtk.Label(label=f"{title}: {detail}")
        lbl.set_xalign(0.0)
        lbl.set_line_wrap(True)
        row.pack_start(lbl, True, True, 0)
        self.checks_box.pack_start(row, False, False, 2)

    def _add_command_block(self, title: str, command_text: str) -> None:
        if not command_text.strip():
            return
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        card.get_style_context().add_class("panel-card")

        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        lbl = Gtk.Label(label=title)
        lbl.set_xalign(0.0)
        lbl.get_style_context().add_class("section-title")
        hdr.pack_start(lbl, True, True, 0)

        copy_btn = Gtk.Button(label="Kopiuj do schowka")
        copy_btn.get_style_context().add_class("btn-subtle")
        copy_btn.connect("clicked", lambda _b, txt=command_text, t=title: self._copy_to_clipboard(txt, t))
        hdr.pack_end(copy_btn, False, False, 0)
        card.pack_start(hdr, False, False, 0)

        tv = Gtk.TextView()
        tv.set_editable(False)
        tv.set_cursor_visible(False)
        tv.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        tv.get_style_context().add_class("mono-readonly")
        tv.get_buffer().set_text(command_text)
        card.pack_start(tv, False, False, 0)
        self.commands_box.pack_start(card, False, False, 0)

    def _copy_to_clipboard(self, text: str, label: str) -> None:
        cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        cb.set_text(text, -1)
        cb.store()
        self.on_notify(f"Skopiowano do schowka: {label}")

    def _apply_report(self, report: dict[str, Any]) -> None:
        self.btn_refresh.set_sensitive(True)
        for child in list(self.checks_box.get_children()):
            self.checks_box.remove(child)
        for child in list(self.commands_box.get_children()):
            self.commands_box.remove(child)

        helper = report["helper"]
        h_status = helper["status"]
        self._add_check_row(
            "OK" if h_status == "ok" else "BRAK",
            "Backend wg-gui-helper",
            helper["message"],
        )

        self._add_check_row(
            "OK" if report["policy_present"] else "BRAK",
            "Polityka Polkit",
            "Zainstalowana" if report["policy_present"] else "Brak pliku org.wggui.helper.policy",
        )

        agents = report["polkit_agents"]
        self._add_check_row(
            "OK" if agents else "OSTRZEŻENIE",
            "Agent Polkit w sesji",
            ", ".join(agents) if agents else "Nie wykryto działającego agenta Polkit (okienko hasła może nie wyskoczyć)",
        )

        for tool in report["tools"]:
            self._add_check_row(
                "OK" if tool["present"] else "BRAK",
                f"Narzędzie {tool['name']}",
                f"{tool['role']} (pakiet: {tool['package']})",
            )

        self._add_check_row(
            "OSTRZEŻENIE" if report["primary_group_warning"] else "OK",
            f"Grupa główna ({report['primary_group']})",
            (
                "Współdzielona grupa 'users' - inni lokalni użytkownicy mogą czytać /var/lib/wg-gui/"
                if report["primary_group_warning"]
                else f"Izolowana grupa podstawowa użytkownika '{report['username']}'"
            ),
        )

        wgs = report["wg_split"]
        if not wgs["exists"]:
            self._add_check_row("BRAK", "Grupa wg-split", "Grupa nie istnieje w systemie")
        elif wgs["relogin_needed"]:
            self._add_check_row(
                "OSTRZEŻENIE",
                "Grupa wg-split",
                "Użytkownik dodany w /etc/group, ale wymagane przelogowanie sesji XFCE",
            )
        elif wgs["active_in_session"]:
            self._add_check_row("OK", "Grupa wg-split", "Aktywna w bieżącej sesji")
        else:
            self._add_check_row("OSTRZEŻENIE", "Grupa wg-split", "Użytkownik nie należy do grupy wg-split")

        self._add_check_row(
            "OSTRZEŻENIE" if report["stub_dns_detected"] else "OK",
            "Lokalny stub DNS (/etc/resolv.conf)",
            (
                f"Wykryto {', '.join(report['stub_dns_servers'])} - Split DNS na porcie 53 może wymagać wyjątku"
                if report["stub_dns_detected"]
                else "Brak lokalnego stuba 127.0.0.53 / 127.0.0.1"
            ),
        )

        self._convenient_active = bool(report["convenient_active"])
        if self._convenient_active:
            self.convenient_label.set_text("Tryb wygodny (sudoers): AKTYWNY (status/up/down/switch/reapply bez hasła)")
            self.btn_convenient.set_label("Wyłącz tryb wygodny")
        else:
            self.convenient_label.set_text("Tryb wygodny (sudoers): WYŁĄCZONY (pełna autoryzacja Polkit)")
            self.btn_convenient.set_label("Włącz tryb wygodny")
        self.btn_convenient.set_sensitive(h_status == "ok")

        cmds = report["commands"]
        if cmds.get("apt_install"):
            self._add_command_block("1. Brakujące pakiety Debian (sudo apt)", cmds["apt_install"])
        self._add_command_block("2. Jednorazowy Bootstrap (instalacja helpera, Polkit i grupy)", cmds["bootstrap"])
        self._add_command_block("3. Aktualizacja wg-gui-helper i polityki Polkit", cmds["update_helper"])
        self._add_command_block("4. Tryb ratunkowy (emergency-reset + 1-liner)", cmds["emergency_reset"])
        self._add_command_block("5. Pełna deinstalacja wg-gui", cmds["uninstall"])

        self.show_all()

    def _on_toggle_convenient(self, _btn: Gtk.Button) -> None:
        target_enable = not self._convenient_active
        if target_enable:
            dlg = Gtk.MessageDialog(
                transient_for=self.parent_window,
                modal=True,
                message_type=Gtk.MessageType.WARNING,
                buttons=Gtk.ButtonsType.OK_CANCEL,
                text="Ostrzeżenie bezpieczeństwa - tryb wygodny (sudoers)",
            )
            dlg.format_secondary_text(
                "Włączenie trybu wygodnego pozwala każdemu procesowi na Twoim koncie "
                "(w tym przeglądarce uruchomionej w wg-split) wywoływać status, up, down, "
                "switch oraz reapply bez hasła administratora.\n\n"
                "Komendy modyfikujące pliki (save, adopt, delete, restore, convenient, "
                "emergency-reset) nadal wymagają Polkit. Kontynuować?"
            )
            resp = dlg.run()
            dlg.destroy()
            if resp != Gtk.ResponseType.OK:
                return

        self.btn_convenient.set_sensitive(False)
        self.runner.run_helper_async(
            "convenient",
            ["on" if target_enable else "off"],
            try_sudo=False,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=self._on_convenient_done,
        )

    def _on_convenient_done(self, res: RunnerResult) -> None:
        if res.ok:
            state = "włączony" if (res.data or {}).get("enabled") else "wyłączony"
            self.on_notify(f"Tryb wygodny został {state}.")
            self.refresh_async()
            self.on_state_changed()
        elif res.cancelled:
            self.btn_convenient.set_sensitive(True)
            self.on_notify("Anulowano uwierzytelnienie Polkit.")
        else:
            self.btn_convenient.set_sensitive(True)
            self.on_notify(f"Błąd trybu wygodnego ({res.error_code}): {res.message}")
