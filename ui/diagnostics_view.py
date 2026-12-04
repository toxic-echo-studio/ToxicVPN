"""Zakladka Diagnostyka i instalacja (bez wywolywania apt).

EN: Diagnostics and installation tab (without invoking apt)."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Callable, Optional

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GLib, Gtk

from core import desktop_gen, system_probe
from core.i18n import t, translate_error
from core.runner import HelperRunner, RunnerResult


class DiagnosticsView(Gtk.ScrolledWindow):
    """Wyswietla stan systemu, tryb wygodny oraz gotowe do skopiowania bloki komend.

    EN: Displays system status, convenient mode, and ready-to-copy command blocks."""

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
        self.btn_refresh = Gtk.Button(label=t("diag.btn_refresh"))
        self.btn_refresh.get_style_context().add_class("btn-subtle")
        self.btn_refresh.connect("clicked", lambda _b: self.refresh_async())
        top_box.pack_start(self.btn_refresh, False, False, 0)

        self.convenient_label = Gtk.Label(label=t("diag.convenient_checking"))
        self.convenient_label.set_xalign(0.0)
        top_box.pack_start(self.convenient_label, True, True, 8)

        self.btn_convenient = Gtk.Button(label=t("diag.btn_convenient_enable"))
        self.btn_convenient.get_style_context().add_class("btn-subtle")
        self.btn_convenient.connect("clicked", self._on_toggle_convenient)
        top_box.pack_end(self.btn_convenient, False, False, 0)
        root.pack_start(top_box, False, False, 0)

        # Lista wynikow kontroli
        checks_title = Gtk.Label(label=t("diag.checks_title"))
        checks_title.set_xalign(0.0)
        checks_title.get_style_context().add_class("section-title")
        root.pack_start(checks_title, False, False, 0)

        self.checks_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.checks_box.get_style_context().add_class("panel-card")
        root.pack_start(self.checks_box, False, False, 0)

        # Karta skrotow aplikacji (Menu XFCE i Pulpit)
        shortcuts_title = Gtk.Label(label=t("diag.shortcuts_title"))
        shortcuts_title.set_xalign(0.0)
        shortcuts_title.get_style_context().add_class("section-title")
        root.pack_start(shortcuts_title, False, False, 0)

        sc_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        sc_card.get_style_context().add_class("panel-card")

        menu_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.menu_sc_lbl = Gtk.Label(label=t("main.menu_checking"))
        self.menu_sc_lbl.set_xalign(0.0)
        self.menu_sc_lbl.set_line_wrap(True)
        menu_row.pack_start(self.menu_sc_lbl, True, True, 0)
        self.btn_menu_sc = Gtk.Button(label=t("main.menu_add"))
        self.btn_menu_sc.get_style_context().add_class("btn-subtle")
        self.btn_menu_sc.connect("clicked", lambda _b: self._on_toggle_menu_shortcut())
        menu_row.pack_end(self.btn_menu_sc, False, False, 0)
        sc_card.pack_start(menu_row, False, False, 0)

        desk_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.desk_sc_lbl = Gtk.Label(label=t("main.desktop_checking"))
        self.desk_sc_lbl.set_xalign(0.0)
        self.desk_sc_lbl.set_line_wrap(True)
        desk_row.pack_start(self.desk_sc_lbl, True, True, 0)
        self.btn_desk_sc = Gtk.Button(label=t("main.desktop_add"))
        self.btn_desk_sc.get_style_context().add_class("btn-subtle")
        self.btn_desk_sc.connect("clicked", lambda _b: self._on_toggle_desktop_shortcut())
        desk_row.pack_end(self.btn_desk_sc, False, False, 0)
        sc_card.pack_start(desk_row, False, False, 0)

        root.pack_start(sc_card, False, False, 0)
        self.refresh_shortcuts()

        # Bloki komend do skopiowania
        cmds_title = Gtk.Label(label=t("diag.cmds_title"))
        cmds_title.set_xalign(0.0)
        cmds_title.get_style_context().add_class("section-title")
        root.pack_start(cmds_title, False, False, 0)

        self.commands_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        root.pack_start(self.commands_box, False, False, 0)

        self.refresh_async()

    def refresh_shortcuts(self) -> None:
        st = desktop_gen.get_app_shortcut_status()
        if st["menu_installed"]:
            self.menu_sc_lbl.set_text(t("diag.menu_installed", path=st["menu_path"]))
            self.btn_menu_sc.set_label(t("main.menu_remove"))
        else:
            self.menu_sc_lbl.set_text(t("diag.menu_missing", path=st["menu_path"]))
            self.btn_menu_sc.set_label(t("main.menu_add"))

        if st["desktop_installed"]:
            self.desk_sc_lbl.set_text(t("diag.desktop_installed", path=st["desktop_path"]))
            self.btn_desk_sc.set_label(t("main.desktop_remove"))
        else:
            self.desk_sc_lbl.set_text(t("diag.desktop_missing", path=st["desktop_path"]))
            self.btn_desk_sc.set_label(t("main.desktop_add"))

    def _on_toggle_menu_shortcut(self) -> None:
        st = desktop_gen.get_app_shortcut_status()
        try:
            if st["menu_installed"]:
                desktop_gen.remove_app_menu_shortcut()
                self.on_notify(t("main.shortcut_menu_removed", path=st["menu_path"]))
            else:
                path = desktop_gen.install_app_menu_shortcut(self.app_dir)
                self.on_notify(t("main.shortcut_menu_added", path=path))
        except OSError as exc:
            self.on_notify(t("main.shortcut_menu_error", error=exc))
        self.refresh_shortcuts()
        if self.on_shortcuts_changed is not None:
            self.on_shortcuts_changed()

    def _on_toggle_desktop_shortcut(self) -> None:
        st = desktop_gen.get_app_shortcut_status()
        try:
            if st["desktop_installed"]:
                desktop_gen.remove_app_desktop_shortcut()
                self.on_notify(t("main.shortcut_desktop_removed", path=st["desktop_path"]))
            else:
                path = desktop_gen.install_app_desktop_shortcut(self.app_dir)
                self.on_notify(t("main.shortcut_desktop_added", path=path))
        except OSError as exc:
            self.on_notify(t("main.shortcut_desktop_error", error=exc))
        self.refresh_shortcuts()
        if self.on_shortcuts_changed is not None:
            self.on_shortcuts_changed()

    def refresh_async(self) -> None:
        self.btn_refresh.set_sensitive(False)

        def _worker() -> None:
            report = system_probe.run_diagnostics(self.app_dir)
            GLib.idle_add(self._apply_report, report)

        threading.Thread(target=_worker, name="wg-diag", daemon=True).start()

    def _add_check_row(self, status_level: str, title: str, detail: str) -> None:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        if status_level == "ok":
            status_tag = t("diag.tag_ok")
            css_cls = "pill-connected"
        elif status_level == "warn":
            status_tag = t("diag.tag_warn")
            css_cls = "pill-warn"
        else:
            status_tag = t("diag.tag_missing")
            css_cls = "pill-danger"
        pill = Gtk.Label(label=status_tag)
        pill.set_size_request(95, -1)
        pill.get_style_context().add_class(css_cls)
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

        copy_btn = Gtk.Button(label=t("diag.copy_btn"))
        copy_btn.get_style_context().add_class("btn-subtle")
        copy_btn.connect("clicked", lambda _b, txt=command_text, lbl_t=title: self._copy_to_clipboard(txt, lbl_t))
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
        self.on_notify(t("diag.copied", label=label))

    def _apply_report(self, report: dict[str, Any]) -> None:
        self.btn_refresh.set_sensitive(True)
        for child in list(self.checks_box.get_children()):
            self.checks_box.remove(child)
        for child in list(self.commands_box.get_children()):
            self.commands_box.remove(child)

        helper = report["helper"]
        h_status = helper["status"]
        self._add_check_row(
            "ok" if h_status == "ok" else "missing",
            t("diag.helper_title"),
            helper["message"],
        )

        self._add_check_row(
            "ok" if report["policy_present"] else "missing",
            t("diag.policy_title"),
            t("diag.policy_installed") if report["policy_present"] else t("diag.policy_missing"),
        )

        agents = report["polkit_agents"]
        self._add_check_row(
            "ok" if agents else "warn",
            t("diag.polkit_title"),
            ", ".join(agents) if agents else t("diag.polkit_missing"),
        )

        for tool in report["tools"]:
            self._add_check_row(
                "ok" if tool["present"] else "missing",
                t("diag.tool_title", name=tool["name"]),
                t("diag.tool_detail", role=tool["role"], package=tool["package"]),
            )

        self._add_check_row(
            "warn" if report["primary_group_warning"] else "ok",
            t("diag.primary_group_title", group=report["primary_group"]),
            (
                t("diag.primary_group_warn")
                if report["primary_group_warning"]
                else t("diag.primary_group_ok", user=report["username"])
            ),
        )

        wgs = report["wg_split"]
        if not wgs["exists"]:
            self._add_check_row("missing", t("diag.wg_split_title"), t("diag.wg_split_missing"))
        elif wgs["relogin_needed"]:
            self._add_check_row("warn", t("diag.wg_split_title"), t("diag.wg_split_relogin"))
        elif wgs["active_in_session"]:
            self._add_check_row("ok", t("diag.wg_split_title"), t("diag.wg_split_active"))
        else:
            self._add_check_row("warn", t("diag.wg_split_title"), t("diag.wg_split_not_member"))

        self._add_check_row(
            "warn" if report["stub_dns_detected"] else "ok",
            t("diag.stub_dns_title"),
            (
                t("diag.stub_dns_warn", servers=", ".join(report["stub_dns_servers"]))
                if report["stub_dns_detected"]
                else t("diag.stub_dns_ok")
            ),
        )

        self._convenient_active = bool(report["convenient_active"])
        if self._convenient_active:
            self.convenient_label.set_text(t("diag.convenient_active"))
            self.btn_convenient.set_label(t("diag.btn_convenient_disable"))
        else:
            self.convenient_label.set_text(t("diag.convenient_inactive"))
            self.btn_convenient.set_label(t("diag.btn_convenient_enable"))
        self.btn_convenient.set_sensitive(h_status == "ok")

        cmds = report["commands"]
        if cmds.get("apt_install"):
            self._add_command_block(t("diag.cmd_apt"), cmds["apt_install"])
        self._add_command_block(t("diag.cmd_bootstrap"), cmds["bootstrap"])
        self._add_command_block(t("diag.cmd_update_helper"), cmds["update_helper"])
        self._add_command_block(t("diag.cmd_emergency"), cmds["emergency_reset"])
        self._add_command_block(t("diag.cmd_uninstall"), cmds["uninstall"])

        self.show_all()

    def _on_toggle_convenient(self, _btn: Gtk.Button) -> None:
        target_enable = not self._convenient_active
        if target_enable:
            dlg = Gtk.MessageDialog(
                transient_for=self.parent_window,
                modal=True,
                message_type=Gtk.MessageType.WARNING,
                buttons=Gtk.ButtonsType.OK_CANCEL,
                text=t("diag.convenient_warn_title"),
            )
            dlg.format_secondary_text(t("diag.convenient_warn_body"))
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
            msg_key = "diag.convenient_enabled" if (res.data or {}).get("enabled") else "diag.convenient_disabled"
            self.on_notify(t(msg_key))
            self.refresh_async()
            self.on_state_changed()
        elif res.cancelled:
            self.btn_convenient.set_sensitive(True)
            self.on_notify(t("common.polkit_cancelled"))
        else:
            self.btn_convenient.set_sensitive(True)
            self.on_notify(
                t("diag.convenient_error", code=res.error_code, message=translate_error(res.error_code, res.message))
            )
