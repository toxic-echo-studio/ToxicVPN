"""Glowne okno aplikacji ToxicVPN (GTK3).
EN: Main window of the ToxicVPN application (GTK3)."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any, Optional

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Pango", "1.0")
from gi.repository import GLib, Gtk, Pango

from core import desktop_gen, system_probe
from core.i18n import load_language_pref, save_language_pref, t, translate_error
from core.runner import HelperRunner, RunnerResult
from ui.about_dialog import AboutDialog
from ui.diagnostics_view import DiagnosticsView
from ui.helpers import (
    compute_action_state,
    format_bytes,
    format_handshake_age,
    format_nft_flags,
    format_rate,
    tunnel_kind_badge,
)
from ui.profile_editor import ProfileSettingsView, RawConfEditorView
from ui.split_tunnel_view import SplitTunnelView


class MainWindow(Gtk.ApplicationWindow):
    """Bezstanowe okno glowne ToxicVPN z karta statusu, banerem alarmowym i 4 zakladkami.
    EN: Stateless ToxicVPN main window with a status card, alarm banner, and 4 tabs."""

    def __init__(self, app: Gtk.Application, app_dir: Path) -> None:
        super().__init__(application=app, title=t("app.window_title"))
        self.set_default_size(980, 740)
        self.app_dir = app_dir
        self.runner = HelperRunner()

        self._helper_status = "unknown"
        self._busy = False
        self._poll_in_flight = False
        self._poll_timer_id: Optional[int] = None
        self._profiles_by_name: dict[str, dict[str, Any]] = {}
        self._autostart_states: dict[str, bool] = {}
        self._active_profile: Optional[str] = None
        self._last_rx_tx: dict[str, tuple[int, int, float]] = {}
        self._combo_guard = False
        self._lang_guard = False

        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.add(outer)

        # Baner brakujacego / niezgodnego helpera
        self.helper_revealer = Gtk.Revealer()
        helper_banner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        helper_banner.get_style_context().add_class("warning-box")
        self.helper_banner_lbl = Gtk.Label(label="")
        self.helper_banner_lbl.set_xalign(0.0)
        self.helper_banner_lbl.set_line_wrap(True)
        helper_banner.pack_start(self.helper_banner_lbl, True, True, 0)
        btn_open_diag = Gtk.Button(label=t("main.banner_open_diag"))
        btn_open_diag.get_style_context().add_class("btn-subtle")
        btn_open_diag.connect("clicked", lambda _b: self.notebook.set_current_page(3))
        helper_banner.pack_end(btn_open_diag, False, False, 0)
        self.helper_revealer.add(helper_banner)
        self.helper_revealer.set_reveal_child(False)
        outer.pack_start(self.helper_revealer, False, False, 0)

        # Czerwony baner alarmowy utraty regul nftables
        self.alarm_revealer = Gtk.Revealer()
        alarm_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        alarm_box.get_style_context().add_class("alarm-banner")
        alarm_lbl = Gtk.Label(label=t("main.alarm_nft_loss"))
        alarm_lbl.set_xalign(0.0)
        alarm_lbl.set_line_wrap(True)
        alarm_box.pack_start(alarm_lbl, True, True, 0)
        self.btn_alarm_reapply = Gtk.Button(label=t("main.alarm_reapply"))
        self.btn_alarm_reapply.get_style_context().add_class("btn-subtle")
        self.btn_alarm_reapply.connect("clicked", lambda _b: self._on_reapply_clicked())
        alarm_box.pack_end(self.btn_alarm_reapply, False, False, 0)
        self.alarm_revealer.add(alarm_box)
        self.alarm_revealer.set_reveal_child(False)
        outer.pack_start(self.alarm_revealer, False, False, 0)

        # Baner restartu po zmianie jezyka
        self.restart_revealer = Gtk.Revealer()
        restart_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        restart_box.get_style_context().add_class("warning-box")
        restart_lbl = Gtk.Label(label=t("main.restart_banner"))
        restart_lbl.set_xalign(0.0)
        restart_lbl.set_line_wrap(True)
        restart_box.pack_start(restart_lbl, True, True, 0)
        btn_restart = Gtk.Button(label=t("main.restart_now"))
        btn_restart.get_style_context().add_class("btn-primary")
        btn_restart.connect("clicked", lambda _b: self._restart_application())
        restart_box.pack_end(btn_restart, False, False, 0)
        self.restart_revealer.add(restart_box)
        self.restart_revealer.set_reveal_child(False)
        outer.pack_start(self.restart_revealer, False, False, 0)

        # Gorna karta statusu
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        card.get_style_context().add_class("status-card")

        row1 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        row1.pack_start(Gtk.Label(label=t("main.profile_label")), False, False, 0)
        self.profile_combo = Gtk.ComboBoxText()
        self.profile_combo.set_size_request(185, -1)
        self.profile_combo.connect("changed", self._on_profile_selected)
        row1.pack_start(self.profile_combo, False, False, 0)

        self.kind_badge = Gtk.Label(label="-")
        self.kind_badge.get_style_context().add_class("flag-badge")
        self.kind_badge.get_style_context().add_class("flag-badge-off")
        self.kind_badge.set_no_show_all(True)
        self.kind_badge.set_visible(False)
        row1.pack_start(self.kind_badge, False, False, 0)

        self.status_pill = Gtk.Label(label=t("main.status_disconnected"))
        self.status_pill.get_style_context().add_class("pill-disconnected")
        row1.pack_start(self.status_pill, False, False, 6)

        self.spinner = Gtk.Spinner()
        row1.pack_start(self.spinner, False, False, 0)

        self.btn_menu = Gtk.MenuButton(label=t("main.menu_btn"))
        self.btn_menu.set_tooltip_text(t("main.menu_tooltip"))
        self.btn_menu.get_style_context().add_class("btn-subtle")
        self._menu_popover = Gtk.Popover()
        pop_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        pop_box.set_margin_start(10)
        pop_box.set_margin_end(10)
        pop_box.set_margin_top(10)
        pop_box.set_margin_bottom(10)

        self._menu_status_lbl = Gtk.Label(label=t("main.menu_checking"))
        self._menu_status_lbl.set_xalign(0.0)
        self._menu_status_lbl.get_style_context().add_class("dim-label")
        pop_box.pack_start(self._menu_status_lbl, False, False, 0)

        self._btn_menu_shortcut = Gtk.Button(label=t("main.menu_add"))
        self._btn_menu_shortcut.get_style_context().add_class("btn-subtle")
        self._btn_menu_shortcut.connect("clicked", lambda _b: self._on_toggle_menu_shortcut())
        pop_box.pack_start(self._btn_menu_shortcut, False, False, 0)

        self._desktop_status_lbl = Gtk.Label(label=t("main.desktop_checking"))
        self._desktop_status_lbl.set_xalign(0.0)
        self._desktop_status_lbl.get_style_context().add_class("dim-label")
        pop_box.pack_start(self._desktop_status_lbl, False, False, 4)

        self._btn_desktop_shortcut = Gtk.Button(label=t("main.desktop_add"))
        self._btn_desktop_shortcut.get_style_context().add_class("btn-subtle")
        self._btn_desktop_shortcut.connect("clicked", lambda _b: self._on_toggle_desktop_shortcut())
        pop_box.pack_start(self._btn_desktop_shortcut, False, False, 0)

        pop_box.pack_start(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL), False, False, 4)

        lang_hdr = Gtk.Label(label=t("main.lang_section"))
        lang_hdr.set_xalign(0.0)
        lang_hdr.get_style_context().add_class("dim-label")
        pop_box.pack_start(lang_hdr, False, False, 0)

        current_pref = load_language_pref()
        rb_auto = Gtk.RadioButton.new_with_label_from_widget(None, t("main.lang_auto"))
        rb_pl = Gtk.RadioButton.new_with_label_from_widget(rb_auto, t("main.lang_pl"))
        rb_en = Gtk.RadioButton.new_with_label_from_widget(rb_auto, t("main.lang_en"))
        self._lang_guard = True
        if current_pref == "pl":
            rb_pl.set_active(True)
        elif current_pref == "en":
            rb_en.set_active(True)
        else:
            rb_auto.set_active(True)
        self._lang_guard = False

        for rb, pref_val in ((rb_auto, "auto"), (rb_pl, "pl"), (rb_en, "en")):
            rb.connect("toggled", self._on_language_toggled, pref_val)
            pop_box.pack_start(rb, False, False, 0)

        pop_box.pack_start(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL), False, False, 4)

        btn_about = Gtk.Button(label=t("main.about_btn"))
        btn_about.get_style_context().add_class("btn-subtle")
        btn_about.connect("clicked", lambda _b: self._on_about_clicked())
        pop_box.pack_start(btn_about, False, False, 0)

        pop_box.show_all()
        self._menu_popover.add(pop_box)
        self.btn_menu.set_popover(self._menu_popover)
        row1.pack_end(self.btn_menu, False, False, 0)

        self.btn_check_root = Gtk.Button(label=t("main.check_root_btn"))
        self.btn_check_root.get_style_context().add_class("btn-subtle")
        self.btn_check_root.connect("clicked", lambda _b: self._on_check_status_root())
        row1.pack_end(self.btn_check_root, False, False, 0)

        self.btn_reapply = Gtk.Button(label=t("main.reapply_btn"))
        self.btn_reapply.get_style_context().add_class("btn-subtle")
        self.btn_reapply.connect("clicked", lambda _b: self._on_reapply_clicked())
        row1.pack_end(self.btn_reapply, False, False, 0)

        self.btn_main_action = Gtk.Button(label=t("action.turn_on"))
        self.btn_main_action.get_style_context().add_class("btn-primary")
        self.btn_main_action.connect("clicked", lambda _b: self._on_main_action())
        row1.pack_end(self.btn_main_action, False, False, 0)
        card.pack_start(row1, False, False, 0)

        # Wiersz telemetrii i flag nftables
        row2 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.telemetry_lbl = Gtk.Label(label=t("main.telemetry_idle"))
        self.telemetry_lbl.set_xalign(0.0)
        row2.pack_start(self.telemetry_lbl, True, True, 0)

        self.flags_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        row2.pack_end(self.flags_box, False, False, 0)
        card.pack_start(row2, False, False, 0)

        # Expander ze szczegolami (ZERO PrivateKey)
        self.details_expander = Gtk.Expander(label=t("main.details_expander"))
        self.details_lbl = Gtk.Label(label=t("main.details_empty"))
        self.details_lbl.set_xalign(0.0)
        self.details_lbl.set_line_wrap(True)
        self.details_lbl.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        self.details_lbl.set_selectable(True)
        self.details_lbl.get_style_context().add_class("dim-label")
        self.details_expander.add(self.details_lbl)
        card.pack_start(self.details_expander, False, False, 0)

        self.notice_lbl = Gtk.Label(label=t("main.ready"))
        self.notice_lbl.set_xalign(0.0)
        self.notice_lbl.get_style_context().add_class("dim-label")
        card.pack_start(self.notice_lbl, False, False, 0)

        outer.pack_start(card, False, False, 0)

        # Notebook z 4 zakladkami
        self.notebook = Gtk.Notebook()
        self.notebook.set_margin_start(10)
        self.notebook.set_margin_end(10)
        self.notebook.set_margin_bottom(10)

        self.settings_view = ProfileSettingsView(
            self,
            self.runner,
            on_profiles_changed=self._reload_all,
            on_notify=self._set_notice,
        )
        self.split_view = SplitTunnelView(
            self,
            self.app_dir,
            self.runner,
            on_saved=lambda: self._reload_all(self._selected_profile()),
            on_notify=self._set_notice,
        )
        self.raw_view = RawConfEditorView(
            self,
            self.runner,
            on_saved=self._reload_all,
            on_notify=self._set_notice,
        )
        self.diag_view = DiagnosticsView(
            self,
            self.app_dir,
            self.runner,
            on_state_changed=lambda: self._reload_all(self._selected_profile()),
            on_notify=self._set_notice,
            on_shortcuts_changed=self.refresh_shortcut_menu,
        )

        self.notebook.append_page(self.settings_view, Gtk.Label(label=t("main.tab_settings")))
        self.notebook.append_page(self.split_view, Gtk.Label(label=t("main.tab_split")))
        self.notebook.append_page(self.raw_view, Gtk.Label(label=t("main.tab_raw")))
        self.notebook.append_page(self.diag_view, Gtk.Label(label=t("main.tab_diag")))
        outer.pack_start(self.notebook, True, True, 0)

        self.connect("destroy", self._on_destroy)
        self.refresh_shortcut_menu()
        self._check_helper_and_init()
        self._poll_timer_id = GLib.timeout_add_seconds(2, self._on_poll_tick)
        self.show_all()
        self._sync_child_views()

    def _on_language_toggled(self, rb: Gtk.RadioButton, pref: str) -> None:
        if self._lang_guard or not rb.get_active():
            return
        try:
            save_language_pref(pref)
            self.restart_revealer.set_reveal_child(True)
            self._set_notice(t("main.lang_saved_notice", lang=pref))
        except OSError as exc:
            self._set_notice(t("main.lang_save_error", error=exc))

    def _restart_application(self) -> None:
        entry = str(self.app_dir / "toxicvpn.py")
        os.execv(sys.executable, [sys.executable, entry])

    def _on_about_clicked(self) -> None:
        self._menu_popover.popdown()
        dlg = AboutDialog(self, self.app_dir)
        dlg.run()
        dlg.destroy()

    def refresh_shortcut_menu(self) -> None:
        st = desktop_gen.get_app_shortcut_status()
        if st["menu_installed"]:
            self._menu_status_lbl.set_text(t("main.menu_installed"))
            self._btn_menu_shortcut.set_label(t("main.menu_remove"))
        else:
            self._menu_status_lbl.set_text(t("main.menu_missing"))
            self._btn_menu_shortcut.set_label(t("main.menu_add"))

        if st["desktop_installed"]:
            self._desktop_status_lbl.set_text(t("main.desktop_installed"))
            self._btn_desktop_shortcut.set_label(t("main.desktop_remove"))
        else:
            self._desktop_status_lbl.set_text(t("main.desktop_missing"))
            self._btn_desktop_shortcut.set_label(t("main.desktop_add"))

    def _on_toggle_menu_shortcut(self) -> None:
        st = desktop_gen.get_app_shortcut_status()
        try:
            if st["menu_installed"]:
                desktop_gen.remove_app_menu_shortcut()
                self._set_notice(t("main.shortcut_menu_removed", path=st["menu_path"]))
            else:
                path = desktop_gen.install_app_menu_shortcut(self.app_dir)
                self._set_notice(t("main.shortcut_menu_added", path=path))
        except OSError as exc:
            self._set_notice(t("main.shortcut_menu_error", error=exc))
        self.refresh_shortcut_menu()
        self.diag_view.refresh_shortcuts()

    def _on_toggle_desktop_shortcut(self) -> None:
        st = desktop_gen.get_app_shortcut_status()
        try:
            if st["desktop_installed"]:
                desktop_gen.remove_app_desktop_shortcut()
                self._set_notice(t("main.shortcut_desktop_removed", path=st["desktop_path"]))
            else:
                path = desktop_gen.install_app_desktop_shortcut(self.app_dir)
                self._set_notice(t("main.shortcut_desktop_added", path=path))
        except OSError as exc:
            self._set_notice(t("main.shortcut_desktop_error", error=exc))
        self.refresh_shortcut_menu()
        self.diag_view.refresh_shortcuts()

    def _on_destroy(self, _widget: Gtk.Widget) -> None:
        if self._poll_timer_id is not None:
            GLib.source_remove(self._poll_timer_id)
            self._poll_timer_id = None

    def _set_notice(self, message: str) -> None:
        self.notice_lbl.set_text(message)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        if busy:
            self.spinner.start()
        else:
            self.spinner.stop()
        self._refresh_action_buttons()

    def _check_helper_and_init(self) -> None:
        res = system_probe.check_helper_version()
        self._helper_status = str(res["status"])
        if self._helper_status != "ok":
            self.helper_banner_lbl.set_text(t("main.helper_banner_warn", message=res["message"]))
            self.helper_revealer.set_reveal_child(True)
        else:
            self.helper_revealer.set_reveal_child(False)
        self._reload_all(None)

    def _selected_profile(self) -> Optional[str]:
        return self.profile_combo.get_active_id()

    def _reload_all(self, select_profile: Optional[str]) -> None:
        profiles = system_probe.load_managed_profiles()
        self._profiles_by_name = {str(p["profile"]): p for p in profiles if "profile" in p}
        self._autostart_states = system_probe.get_autostart_states(self._profiles_by_name.keys())

        prev = select_profile or self._selected_profile()
        self._combo_guard = True
        self.profile_combo.remove_all()
        for name in sorted(self._profiles_by_name):
            self.profile_combo.append(name, name)
        if prev and prev in self._profiles_by_name:
            self.profile_combo.set_active_id(prev)
        elif self._profiles_by_name:
            first = sorted(self._profiles_by_name)[0]
            self.profile_combo.set_active_id(first)
        self._combo_guard = False

        self._refresh_nonroot_telemetry()
        self._sync_child_views()
        self._poll_status_async(allow_pkexec=False)

    def _on_profile_selected(self, _combo: Gtk.ComboBoxText) -> None:
        if self._combo_guard:
            return
        self._sync_child_views()
        self._refresh_action_buttons()

    def _sync_child_views(self) -> None:
        prof = self._selected_profile()
        meta = self._profiles_by_name.get(prof) if prof else None
        can_mod = self._helper_status == "ok" and not self._busy

        label, split_active = tunnel_kind_badge(meta)
        self.kind_badge.set_text(label)
        ctx = self.kind_badge.get_style_context()
        ctx.remove_class("flag-badge-on")
        ctx.remove_class("flag-badge-off")
        ctx.add_class("flag-badge-on" if split_active else "flag-badge-off")
        self.kind_badge.set_visible(bool(label))

        self.settings_view.set_profile(
            prof,
            meta,
            bool(self._autostart_states.get(prof, False)) if prof else False,
            set(self._profiles_by_name.keys()),
            can_mod,
        )
        self.split_view.set_profile(prof, meta, can_mod)
        self.raw_view.set_profile(prof, str((meta or {}).get("split_mode", "off")), can_mod)
        self._refresh_action_buttons()

    def _refresh_action_buttons(self) -> None:
        prof = self._selected_profile()
        state = compute_action_state(self._helper_status, prof, self._active_profile, self._busy)
        self.btn_main_action.set_label(state["button_label"])
        self.btn_main_action.set_sensitive(state["can_execute"])
        self.btn_reapply.set_sensitive(bool(self._active_profile and state["can_modify"]))
        self.btn_check_root.set_sensitive(self._helper_status == "ok" and not self._busy)

    def _refresh_nonroot_telemetry(self) -> None:
        ifaces = system_probe.scan_wireguard_interfaces()
        active_managed = [i for i in ifaces if i["name"] in self._profiles_by_name]
        now = time.monotonic()

        if active_managed:
            cur = active_managed[0]
            self._active_profile = cur["name"]
            rx = cur["rx_bytes"]
            tx = cur["tx_bytes"]
            rx_rate = 0.0
            tx_rate = 0.0
            if cur["name"] in self._last_rx_tx:
                prx, ptx, pts = self._last_rx_tx[cur["name"]]
                dt = max(0.1, now - pts)
                rx_rate = max(0.0, (rx - prx) / dt)
                tx_rate = max(0.0, (tx - ptx) / dt)
            self._last_rx_tx[cur["name"]] = (rx, tx, now)
            self.telemetry_lbl.set_text(
                t(
                    "main.telemetry_active",
                    iface=cur["name"],
                    rx=format_bytes(rx),
                    rx_rate=format_rate(rx_rate),
                    tx=format_bytes(tx),
                    tx_rate=format_rate(tx_rate),
                )
            )
            self._set_status_pill(t("main.status_connected"), "pill-connected")
        else:
            self._active_profile = None
            self.telemetry_lbl.set_text(t("main.telemetry_idle"))
            self._set_status_pill(t("main.status_disconnected"), "pill-disconnected")

        self._refresh_action_buttons()

    def _set_status_pill(self, text: str, css_class: str) -> None:
        ctx = self.status_pill.get_style_context()
        for cls in ("pill-connected", "pill-disconnected", "pill-danger", "pill-warn"):
            ctx.remove_class(cls)
        ctx.add_class(css_class)
        self.status_pill.set_text(text)

    def _update_flag_badges(self, nft_meta: Optional[dict[str, Any]]) -> None:
        for child in list(self.flags_box.get_children()):
            self.flags_box.remove(child)
        for text, is_on in format_nft_flags(nft_meta):
            lbl = Gtk.Label(label=text)
            ctx = lbl.get_style_context()
            ctx.add_class("flag-badge")
            ctx.add_class("flag-badge-on" if is_on else "flag-badge-off")
            self.flags_box.pack_start(lbl, False, False, 0)
        self.flags_box.show_all()

    def _on_poll_tick(self) -> bool:
        self._refresh_nonroot_telemetry()
        if not self._poll_in_flight and not self._busy and self._helper_status == "ok":
            self._poll_status_async(allow_pkexec=False)
        return True

    def _poll_status_async(self, allow_pkexec: bool, manual: bool = False) -> None:
        if self._helper_status != "ok":
            if manual:
                self._set_busy(False)
            return
        self._poll_in_flight = True
        if manual:
            self._set_busy(True)
        prof = self._selected_profile()
        args = [prof] if prof else []
        self.runner.run_helper_async(
            "status",
            args,
            try_sudo=True,
            allow_pkexec=allow_pkexec,
            dispatch_fn=GLib.idle_add,
            on_done=lambda r: self._on_status_done(r, manual=manual),
        )

    def _on_status_done(self, res: RunnerResult, manual: bool = False) -> None:
        self._poll_in_flight = False
        if manual:
            self._set_busy(False)
        if not res.ok:
            if manual:
                self._set_notice(
                    t("common.polkit_cancelled")
                    if res.cancelled
                    else t("main.status_error", message=translate_error(res.error_code, res.message))
                )
            return

        data = res.data or {}
        loss = bool(data.get("nft_rule_loss_detected", False))
        self.alarm_revealer.set_reveal_child(loss)
        if loss:
            self._set_status_pill(t("main.status_rule_loss"), "pill-danger")
        self._update_flag_badges(data.get("nft_meta"))

        detail = data.get("profile_detail") or {}
        wg_stats = detail.get("wg_stats")
        if wg_stats and wg_stats.get("peers"):
            peer = wg_stats["peers"][0]
            hs = format_handshake_age(int(peer.get("latest_handshake", 0)))
            self.details_lbl.set_text(
                t(
                    "main.details_peer",
                    endpoint=peer.get("endpoint") or "-",
                    handshake=hs,
                    pubkey=peer.get("public_key", "-"),
                )
            )
        elif self._active_profile:
            self.details_lbl.set_text(t("main.details_active_iface", iface=self._active_profile))
        else:
            self.details_lbl.set_text(t("main.details_inactive"))

        if manual:
            self._set_notice(t("main.status_refreshed"))

    def _on_check_status_root(self) -> None:
        self._set_notice(t("main.checking_root_status"))
        self._poll_status_async(allow_pkexec=True, manual=True)

    def _on_main_action(self) -> None:
        prof = self._selected_profile()
        state = compute_action_state(self._helper_status, prof, self._active_profile, self._busy)
        action = state["action"]
        if not action or not prof:
            return
        self._set_busy(True)
        self._set_notice(t("main.executing_action", action=action, profile=prof))
        self.runner.run_helper_async(
            action,
            [prof],
            try_sudo=True,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=self._on_action_done,
        )

    def _on_reapply_clicked(self) -> None:
        prof = self._active_profile
        if not prof:
            return
        self._set_busy(True)
        self._set_notice(t("main.reapplying_rules", profile=prof))
        self.runner.run_helper_async(
            "reapply",
            [prof],
            try_sudo=True,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=self._on_action_done,
        )

    def _on_action_done(self, res: RunnerResult) -> None:
        self._set_busy(False)
        if res.ok:
            self._set_notice(t("main.action_ok", command=res.command))
        elif res.cancelled:
            self._set_notice(t("common.polkit_cancelled"))
        else:
            self._set_notice(
                t("main.action_error", command=res.command, code=res.error_code, message=translate_error(res.error_code, res.message))
            )
        self._refresh_nonroot_telemetry()
        self._poll_status_async(allow_pkexec=False)
