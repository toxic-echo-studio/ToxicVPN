"""Zakladka Ustawienia profilu, Edytor Raw .conf oraz dialog Adopcji.
EN: Profile Settings tab, Raw .conf Editor, and Adoption dialog."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import GLib, Gtk

from core import conf_parser, validator
from core.i18n import t, translate_error
from core.runner import HelperRunner, RunnerResult
from ui.backup_dialog import BackupDialog
from ui.helpers import kill_switch_label


class AdoptDialog(Gtk.Dialog):
    """Dialog skanowania i adopcji niezarzadzanych plikow .conf z /etc/wireguard/.
    EN: Dialog for scanning and adopting unmanaged .conf files from /etc/wireguard/."""

    def __init__(
        self,
        parent: Gtk.Window,
        runner: HelperRunner,
        on_adopted: Callable[[str], None],
    ) -> None:
        super().__init__(
            title=t("adopt.title"),
            transient_for=parent,
            modal=True,
        )
        self.set_default_size(600, 340)
        self.runner = runner
        self.on_adopted = on_adopted
        self._files: list[dict[str, Any]] = []

        self.add_button(t("common.cancel"), Gtk.ResponseType.CANCEL)
        box = self.get_content_area()
        box.set_spacing(8)
        box.set_margin_start(12)
        box.set_margin_end(12)
        box.set_margin_top(10)
        box.set_margin_bottom(10)

        self.info_lbl = Gtk.Label(label=t("adopt.scanning"))
        self.info_lbl.set_xalign(0.0)
        box.pack_start(self.info_lbl, False, False, 0)

        self.store = Gtk.ListStore(str, str, str, str)
        self.tree = Gtk.TreeView(model=self.store)
        for title, col_idx in (
            (t("adopt.col_file"), 0),
            (t("adopt.col_kind"), 1),
            (t("adopt.col_forbidden"), 2),
            (t("adopt.col_suggested"), 3),
        ):
            col = Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=col_idx)
            col.set_resizable(True)
            self.tree.append_column(col)
        self.tree.get_selection().connect("changed", self._on_sel_changed)

        sw = Gtk.ScrolledWindow()
        sw.add(self.tree)
        box.pack_start(sw, True, True, 0)

        name_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        name_row.pack_start(Gtk.Label(label=t("adopt.target_name_label")), False, False, 0)
        self.entry_name = Gtk.Entry()
        name_row.pack_start(self.entry_name, True, True, 0)
        self.btn_adopt = Gtk.Button(label=t("adopt.btn_adopt"))
        self.btn_adopt.get_style_context().add_class("btn-primary")
        self.btn_adopt.set_sensitive(False)
        self.btn_adopt.connect("clicked", self._on_adopt_clicked)
        name_row.pack_end(self.btn_adopt, False, False, 0)
        box.pack_start(name_row, False, False, 0)

        self.show_all()
        self.runner.run_helper_async(
            "adopt",
            ["scan"],
            try_sudo=False,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=self._on_scan_done,
        )

    def _on_scan_done(self, res: RunnerResult) -> None:
        if not res.ok:
            self.info_lbl.set_text(
                t("adopt.scan_error", message=translate_error(res.error_code, res.message))
            )
            return
        self._files = (res.data or {}).get("unmanaged_files", [])
        self.store.clear()
        for f in self._files:
            self.store.append(
                [
                    str(f.get("name", "")),
                    t("adopt.kind_orphan") if f.get("orphan") else str(f.get("profile_kind", "")),
                    t("common.yes_rejected") if f.get("has_forbidden") else t("common.no"),
                    str(f.get("suggested_profile", "")),
                ]
            )
        if self._files:
            self.info_lbl.set_text(t("adopt.found_count", count=len(self._files)))
        else:
            self.info_lbl.set_text(t("adopt.none_found"))

    def _on_sel_changed(self, sel: Gtk.TreeSelection) -> None:
        model, it = sel.get_selected()
        if it is None:
            self.btn_adopt.set_sensitive(False)
            return
        self.entry_name.set_text(str(model[it][3]))
        has_forb = str(model[it][2]) == t("common.yes_rejected")
        self.btn_adopt.set_sensitive(not has_forb)
        entry = next((f for f in self._files if str(f.get("name", "")) == str(model[it][0])), {})
        if has_forb:
            detail = str(entry.get("forbidden_detail", "")).strip()
            self.info_lbl.set_text(t("adopt.forbidden_reason", detail=detail or "?"))
        elif entry.get("orphan"):
            self.info_lbl.set_text(t("adopt.orphan_hint"))

    def _on_adopt_clicked(self, _btn: Gtk.Button) -> None:
        model, it = self.tree.get_selection().get_selected()
        if it is None:
            return
        src_name = str(model[it][0])
        target_name = self.entry_name.get_text().strip()
        try:
            validator.validate_profile_name(target_name)
        except validator.ValidationError as exc:
            self.info_lbl.set_text(exc.message)
            return

        self.btn_adopt.set_sensitive(False)
        self.runner.run_helper_async(
            "adopt",
            ["import", target_name],
            stdin_json={"source_filename": src_name, "settings": None},
            try_sudo=False,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=lambda r: self._on_import_done(r, target_name),
        )

    def _on_import_done(self, res: RunnerResult, target_name: str) -> None:
        if res.ok:
            self.on_adopted(target_name)
            self.destroy()
        else:
            self.btn_adopt.set_sensitive(True)
            self.info_lbl.set_text(
                t("adopt.import_error", code=res.error_code, message=translate_error(res.error_code, res.message))
            )


class ProfileSettingsView(Gtk.ScrolledWindow):
    """Zakladka 1: zarzadzanie profilami, przelaczniki bezpieczenstwa, DNS, MTU.
    EN: Tab 1: profile management, security toggles, DNS, MTU."""

    def __init__(
        self,
        parent_window: Gtk.Window,
        runner: HelperRunner,
        on_profiles_changed: Callable[[Optional[str]], None],
        on_notify: Callable[[str], None],
    ) -> None:
        super().__init__()
        self.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.set_propagate_natural_height(False)
        self.set_overlay_scrolling(False)
        self.parent_window = parent_window
        self.runner = runner
        self.on_profiles_changed = on_profiles_changed
        self.on_notify = on_notify

        self._profile_name: Optional[str] = None
        self._meta: Optional[dict[str, Any]] = None
        self._existing_profiles: set[str] = set()

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        root.set_margin_start(12)
        root.set_margin_end(12)
        root.set_margin_top(10)
        root.set_margin_bottom(12)
        self.add(root)

        # Pasek zarzadzania profilami
        mgmt_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_import = Gtk.Button(label=t("settings.btn_import"))
        self.btn_import.get_style_context().add_class("btn-primary")
        self.btn_import.connect("clicked", self._on_import_clicked)

        self.btn_adopt = Gtk.Button(label=t("settings.btn_adopt"))
        self.btn_adopt.get_style_context().add_class("btn-subtle")
        self.btn_adopt.connect("clicked", self._on_adopt_clicked)

        self.btn_backups = Gtk.Button(label=t("settings.btn_backups"))
        self.btn_backups.get_style_context().add_class("btn-subtle")
        self.btn_backups.connect("clicked", self._on_backups_clicked)

        self.btn_delete = Gtk.Button(label=t("settings.btn_delete"))
        self.btn_delete.get_style_context().add_class("btn-danger")
        self.btn_delete.connect("clicked", self._on_delete_clicked)

        for b in (self.btn_import, self.btn_adopt, self.btn_backups, self.btn_delete):
            mgmt_box.pack_start(b, False, False, 0)
        root.pack_start(mgmt_box, False, False, 0)

        self.custom_warn = Gtk.Label(label=t("settings.custom_warn"))
        self.custom_warn.set_xalign(0.0)
        self.custom_warn.set_line_wrap(True)
        self.custom_warn.get_style_context().add_class("warning-box")
        self.custom_warn.set_no_show_all(True)
        self.custom_warn.set_visible(False)
        root.pack_start(self.custom_warn, False, False, 0)

        # Karta bezpieczenstwa
        sec_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        sec_card.get_style_context().add_class("panel-card")

        self.chk_autostart = Gtk.CheckButton(label=t("settings.chk_autostart"))
        self.chk_autostart.connect("toggled", self._on_autostart_toggled)
        sec_card.pack_start(self.chk_autostart, False, False, 0)

        self.chk_kill_switch = Gtk.CheckButton(label=kill_switch_label("off"))
        sec_card.pack_start(self.chk_kill_switch, False, False, 0)

        self.chk_block_lan = Gtk.CheckButton(label=t("settings.chk_block_lan"))
        sec_card.pack_start(self.chk_block_lan, False, False, 0)

        self.chk_block_ipv6 = Gtk.CheckButton(label=t("settings.chk_block_ipv6"))
        sec_card.pack_start(self.chk_block_ipv6, False, False, 0)

        self.chk_block_ipv6_global = Gtk.CheckButton(label=t("settings.chk_block_ipv6_global"))
        sec_card.pack_start(self.chk_block_ipv6_global, False, False, 0)

        self.chk_block_forward = Gtk.CheckButton(label=t("settings.chk_block_forward"))
        sec_card.pack_start(self.chk_block_forward, False, False, 0)

        fwd_desc = Gtk.Label(label=t("settings.block_forward_desc"))
        fwd_desc.set_xalign(0.0)
        fwd_desc.set_line_wrap(True)
        fwd_desc.set_margin_start(22)
        fwd_desc.get_style_context().add_class("dim-label")
        sec_card.pack_start(fwd_desc, False, False, 0)
        root.pack_start(sec_card, False, False, 0)

        # Karta DNS / MTU / Keepalive
        net_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        net_card.get_style_context().add_class("panel-card")
        grid = Gtk.Grid(column_spacing=10, row_spacing=8)

        grid.attach(Gtk.Label(label=t("settings.dns_mode_label"), xalign=0.0), 0, 0, 1, 1)
        self.combo_dns = Gtk.ComboBoxText()
        self.combo_dns.append("tunnel", t("settings.dns_tunnel"))
        self.combo_dns.append("custom", t("settings.dns_custom"))
        self.combo_dns.append("system", t("settings.dns_system"))
        self.combo_dns.connect("changed", self._on_dns_mode_changed)
        grid.attach(self.combo_dns, 1, 0, 1, 1)

        grid.attach(Gtk.Label(label=t("settings.custom_dns_label"), xalign=0.0), 0, 1, 1, 1)
        self.entry_custom_dns = Gtk.Entry()
        self.entry_custom_dns.set_placeholder_text(t("settings.custom_dns_placeholder"))
        grid.attach(self.entry_custom_dns, 1, 1, 1, 1)

        grid.attach(Gtk.Label(label=t("settings.mtu_label"), xalign=0.0), 0, 2, 1, 1)
        self.entry_mtu = Gtk.Entry()
        self.entry_mtu.set_placeholder_text(t("settings.mtu_placeholder"))
        grid.attach(self.entry_mtu, 1, 2, 1, 1)

        grid.attach(Gtk.Label(label=t("settings.keepalive_label"), xalign=0.0), 0, 3, 1, 1)
        self.entry_keepalive = Gtk.Entry()
        self.entry_keepalive.set_placeholder_text(t("settings.keepalive_placeholder"))
        grid.attach(self.entry_keepalive, 1, 3, 1, 1)

        net_card.pack_start(grid, False, False, 0)

        rp_note = Gtk.Label(label=t("settings.rp_note"))
        rp_note.set_xalign(0.0)
        rp_note.set_line_wrap(True)
        rp_note.get_style_context().add_class("dim-label")
        net_card.pack_start(rp_note, False, False, 2)

        self.btn_save = Gtk.Button(label=t("settings.btn_save"))
        self.btn_save.get_style_context().add_class("btn-primary")
        self.btn_save.connect("clicked", self._on_save_clicked)
        net_card.pack_start(self.btn_save, False, False, 4)
        root.pack_start(net_card, False, False, 0)

        self._autostart_guard = False
        self._can_modify = True

    def set_profile(
        self,
        profile: Optional[str],
        meta: Optional[dict[str, Any]],
        autostart_enabled: bool,
        existing_profiles: set[str],
        can_modify: bool,
    ) -> None:
        self._profile_name = profile
        self._meta = meta
        self._existing_profiles = set(existing_profiles)
        self._can_modify = can_modify

        has_prof = bool(profile and meta)
        form_active = has_prof and can_modify
        self.btn_import.set_sensitive(can_modify)
        self.btn_adopt.set_sensitive(can_modify)
        self.btn_backups.set_sensitive(form_active)
        self.btn_delete.set_sensitive(form_active)
        self.btn_save.set_sensitive(form_active)
        self.chk_autostart.set_sensitive(form_active)
        self.chk_kill_switch.set_sensitive(form_active)
        self.chk_block_lan.set_sensitive(form_active)
        self.chk_block_ipv6.set_sensitive(form_active)
        self.chk_block_forward.set_sensitive(form_active)
        self.combo_dns.set_sensitive(form_active)
        self.entry_mtu.set_sensitive(form_active)
        self.entry_keepalive.set_sensitive(form_active)

        self.custom_warn.set_visible(bool(meta and meta.get("profile_kind") == "custom"))

        self._autostart_guard = True
        self.chk_autostart.set_active(autostart_enabled)
        self._autostart_guard = False

        if not has_prof or not meta:
            self.chk_block_ipv6_global.set_sensitive(False)
            self.entry_custom_dns.set_sensitive(False)
            return

        split_mode = str(meta.get("split_mode", "off"))
        self.chk_kill_switch.set_label(kill_switch_label(split_mode))
        self.chk_kill_switch.set_active(bool(meta.get("kill_switch", True)))
        self.chk_block_lan.set_active(bool(meta.get("block_lan", False)))
        self.chk_block_ipv6.set_active(bool(meta.get("block_ipv6", True)))
        self.chk_block_ipv6_global.set_active(bool(meta.get("block_ipv6_global", False)))
        self.chk_block_ipv6_global.set_sensitive(form_active and split_mode == "only_in_tunnel")
        self.chk_block_forward.set_active(bool(meta.get("block_forward", False)))

        self.combo_dns.set_active_id(str(meta.get("dns_mode", "tunnel")))
        self.entry_custom_dns.set_text(str(meta.get("custom_dns") or ""))
        self.entry_custom_dns.set_sensitive(form_active and self.combo_dns.get_active_id() == "custom")
        self.entry_mtu.set_text("" if meta.get("mtu") is None else str(meta["mtu"]))
        self.entry_keepalive.set_text(
            "" if meta.get("persistent_keepalive") is None else str(meta["persistent_keepalive"])
        )

    def _on_dns_mode_changed(self, _combo: Gtk.ComboBoxText) -> None:
        has_prof = bool(self._profile_name and self._meta)
        self.entry_custom_dns.set_sensitive(
            has_prof and self._can_modify and self.combo_dns.get_active_id() == "custom"
        )

    def _on_autostart_toggled(self, chk: Gtk.CheckButton) -> None:
        if self._autostart_guard or not self._profile_name:
            return
        enabled = chk.get_active()
        self.chk_autostart.set_sensitive(False)
        self.runner.run_helper_async(
            "autostart",
            [self._profile_name, "on" if enabled else "off"],
            try_sudo=False,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=self._on_autostart_done,
        )

    def _on_autostart_done(self, res: RunnerResult) -> None:
        self.chk_autostart.set_sensitive(True)
        if res.ok:
            self.on_notify(t("settings.autostart_updated"))
            self.on_profiles_changed(self._profile_name)
        elif res.cancelled:
            self.on_notify(t("common.polkit_cancelled"))
            self.on_profiles_changed(self._profile_name)
        else:
            self.on_notify(
                t("settings.autostart_error", code=res.error_code, message=translate_error(res.error_code, res.message))
            )
            self.on_profiles_changed(self._profile_name)

    def _on_save_clicked(self, _btn: Gtk.Button) -> None:
        if not self._profile_name or not self._meta:
            return
        dns_mode = self.combo_dns.get_active_id() or "tunnel"
        custom_dns = self.entry_custom_dns.get_text().strip() or None
        mtu_raw = self.entry_mtu.get_text().strip()
        ka_raw = self.entry_keepalive.get_text().strip()

        try:
            mtu_val = int(mtu_raw) if mtu_raw else None
            ka_val = int(ka_raw) if ka_raw else None
        except ValueError:
            self.on_notify(t("settings.int_error"))
            return

        settings = {
            "kill_switch": self.chk_kill_switch.get_active(),
            "block_lan": self.chk_block_lan.get_active(),
            "block_ipv6": self.chk_block_ipv6.get_active(),
            "block_ipv6_global": self.chk_block_ipv6_global.get_active(),
            "block_forward": self.chk_block_forward.get_active(),
            "split_mode": self._meta.get("split_mode", "off"),
            "dns_mode": dns_mode,
            "custom_dns": custom_dns,
            "mtu": mtu_val,
            "persistent_keepalive": ka_val,
        }
        try:
            validated = validator.validate_profile_settings(settings, str(self._meta.get("profile_kind", "full_tunnel")))
        except validator.ValidationError as exc:
            self.on_notify(exc.message)
            return

        self.btn_save.set_sensitive(False)
        payload = {
            "is_import": False,
            "conf_text": None,
            "reapply_if_active": True,
            "settings": validated,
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
        self.btn_save.set_sensitive(True)
        if res.ok:
            self.on_notify(t("settings.saved", profile=self._profile_name))
            self.on_profiles_changed(self._profile_name)
        elif res.cancelled:
            self.on_notify(t("common.polkit_cancelled"))
        else:
            self.on_notify(
                t("settings.save_error", code=res.error_code, message=translate_error(res.error_code, res.message))
            )

    def _on_import_clicked(self, _btn: Gtk.Button) -> None:
        fc = Gtk.FileChooserDialog(
            title=t("settings.chooser_title"),
            transient_for=self.parent_window,
            action=Gtk.FileChooserAction.OPEN,
        )
        fc.add_buttons(t("common.cancel"), Gtk.ResponseType.CANCEL, t("settings.chooser_select"), Gtk.ResponseType.OK)
        flt = Gtk.FileFilter()
        flt.set_name(t("settings.chooser_filter"))
        flt.add_pattern("*.conf")
        fc.add_filter(flt)
        resp = fc.run()
        chosen = fc.get_filename()
        fc.destroy()
        if resp != Gtk.ResponseType.OK or not chosen:
            return

        path = Path(chosen)
        try:
            raw_conf = path.read_text(encoding="utf-8")
        except OSError as exc:
            self.on_notify(t("settings.read_error", error=exc))
            return

        parsed = conf_parser.parse_conf(raw_conf)
        if not parsed.is_valid:
            self.on_notify(t("settings.conf_errors", error=parsed.errors[0]))
            return

        suggested = validator.suggest_profile_name(path.name, self._existing_profiles)
        dlg = Gtk.Dialog(title=t("settings.new_profile_title"), transient_for=self.parent_window, modal=True)
        dlg.add_buttons(t("common.cancel"), Gtk.ResponseType.CANCEL, t("settings.btn_import_confirm"), Gtk.ResponseType.OK)
        box = dlg.get_content_area()
        box.set_spacing(8)
        box.set_margin_start(12)
        box.set_margin_end(12)
        box.set_margin_top(10)
        box.set_margin_bottom(10)
        box.pack_start(Gtk.Label(label=t("settings.new_profile_label")), False, False, 0)
        entry = Gtk.Entry()
        entry.set_text(suggested)
        box.pack_start(entry, False, False, 0)
        dlg.show_all()
        dresp = dlg.run()
        new_name = entry.get_text().strip()
        dlg.destroy()
        if dresp != Gtk.ResponseType.OK:
            return

        try:
            validator.validate_profile_name(new_name)
        except validator.ValidationError as exc:
            self.on_notify(exc.message)
            return

        payload = {
            "is_import": True,
            "conf_text": raw_conf,
            "original_filename": path.name,
            "settings": {
                "kill_switch": True,
                "block_ipv6": True,
                "block_lan": False,
                "split_mode": "off",
            },
        }
        self.runner.run_helper_async(
            "save",
            [new_name],
            stdin_json=payload,
            try_sudo=False,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=lambda r: self._on_import_done(r, new_name),
        )

    def _on_import_done(self, res: RunnerResult, new_name: str) -> None:
        if res.ok:
            self.on_notify(t("settings.imported", profile=new_name))
            self.on_profiles_changed(new_name)
        elif res.cancelled:
            self.on_notify(t("common.polkit_cancelled"))
        else:
            self.on_notify(
                t("settings.import_error", code=res.error_code, message=translate_error(res.error_code, res.message))
            )

    def _on_adopt_clicked(self, _btn: Gtk.Button) -> None:
        dlg = AdoptDialog(
            self.parent_window,
            self.runner,
            on_adopted=lambda name: (
                self.on_notify(t("settings.adopted", profile=name)),
                self.on_profiles_changed(name),
            ),
        )
        dlg.run()
        dlg.destroy()

    def _on_backups_clicked(self, _btn: Gtk.Button) -> None:
        if not self._profile_name:
            return
        dlg = BackupDialog(
            self.parent_window,
            self._profile_name,
            self.runner,
            on_restored=lambda: self.on_profiles_changed(self._profile_name),
        )
        dlg.run()
        dlg.destroy()

    def _on_delete_clicked(self, _btn: Gtk.Button) -> None:
        if not self._profile_name:
            return
        dlg = Gtk.MessageDialog(
            transient_for=self.parent_window,
            modal=True,
            message_type=Gtk.MessageType.WARNING,
            buttons=Gtk.ButtonsType.NONE,
            text=t("settings.delete_title", profile=self._profile_name),
        )
        dlg.format_secondary_text(t("settings.delete_body"))
        dlg.add_button(t("common.cancel"), Gtk.ResponseType.CANCEL)
        dlg.add_button(t("settings.btn_archive"), 101)
        dlg.add_button(t("settings.btn_purge"), 102)
        resp = dlg.run()
        dlg.destroy()

        if resp not in (101, 102):
            return
        mode = "archive" if resp == 101 else "purge"
        self.runner.run_helper_async(
            "delete",
            [self._profile_name, mode],
            try_sudo=False,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=self._on_delete_done,
        )

    def _on_delete_done(self, res: RunnerResult) -> None:
        if res.ok:
            self.on_notify(t("settings.deleted", profile=self._profile_name))
            self.on_profiles_changed(None)
        elif res.cancelled:
            self.on_notify(t("common.polkit_cancelled"))
        else:
            self.on_notify(
                t("settings.delete_error", code=res.error_code, message=translate_error(res.error_code, res.message))
            )


class RawConfEditorView(Gtk.Box):
    """Zakladka 3: Edytor Raw .conf z blokiem zarzadzanym RO i walidacja na zywo.
    EN: Tab 3: Raw .conf Editor with a read-only managed block and live validation."""

    def __init__(
        self,
        parent_window: Gtk.Window,
        runner: HelperRunner,
        on_saved: Callable[[Optional[str]], None],
        on_notify: Callable[[str], None],
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.set_margin_start(12)
        self.set_margin_end(12)
        self.set_margin_top(10)
        self.set_margin_bottom(12)

        self.parent_window = parent_window
        self.runner = runner
        self.on_saved = on_saved
        self.on_notify = on_notify
        self._profile_name: Optional[str] = None
        self._split_mode = "off"
        self._can_modify = True

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        btn_load = Gtk.Button(label=t("raw.btn_load"))
        btn_load.get_style_context().add_class("btn-subtle")
        btn_load.connect("clicked", self._on_load_file)
        top.pack_start(btn_load, False, False, 0)

        self.btn_save_raw = Gtk.Button(label=t("raw.btn_save"))
        self.btn_save_raw.get_style_context().add_class("btn-primary")
        self.btn_save_raw.connect("clicked", self._on_save_raw)
        top.pack_end(self.btn_save_raw, False, False, 0)
        self.pack_start(top, False, False, 0)

        self.validation_lbl = Gtk.Label(label=t("raw.hint"))
        self.validation_lbl.set_xalign(0.0)
        self.validation_lbl.set_line_wrap(True)
        self.pack_start(self.validation_lbl, False, False, 0)

        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)

        self.editor_view = Gtk.TextView()
        self.editor_view.get_style_context().add_class("mono-editor")
        self.editor_buf = self.editor_view.get_buffer()
        self.editor_buf.connect("changed", self._on_text_changed)
        sw1 = Gtk.ScrolledWindow()
        sw1.add(self.editor_view)
        paned.pack1(sw1, True, False)

        ro_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        ro_hdr = Gtk.Label(label=t("raw.ro_header"))
        ro_hdr.set_xalign(0.0)
        ro_hdr.get_style_context().add_class("dim-label")
        ro_box.pack_start(ro_hdr, False, False, 0)

        self.ro_view = Gtk.TextView()
        self.ro_view.set_editable(False)
        self.ro_view.set_cursor_visible(False)
        self.ro_view.get_style_context().add_class("mono-readonly")
        self.ro_buf = self.ro_view.get_buffer()
        sw2 = Gtk.ScrolledWindow()
        sw2.add(self.ro_view)
        ro_box.pack_start(sw2, True, True, 0)
        paned.pack2(ro_box, False, False)

        self.pack_start(paned, True, True, 0)

    def set_profile(self, profile: Optional[str], split_mode: str, can_modify: bool) -> None:
        self._profile_name = profile
        self._split_mode = split_mode
        self._can_modify = can_modify
        self.ro_buf.set_text(
            conf_parser.preview_managed_block(profile or t("raw.profile_placeholder"), split_mode)
        )
        self._validate_current_buffer()

    def _on_text_changed(self, _buf: Gtk.TextBuffer) -> None:
        self._validate_current_buffer()

    def _validate_current_buffer(self) -> None:
        text = self.editor_buf.get_text(
            self.editor_buf.get_start_iter(),
            self.editor_buf.get_end_iter(),
            False,
        )
        if not text.strip():
            self.validation_lbl.set_text(t("raw.buffer_empty"))
            self.btn_save_raw.set_sensitive(False)
            return

        res = conf_parser.parse_conf(text)
        if res.is_valid:
            self.validation_lbl.set_text(
                t("raw.validation_ok", kind=res.profile_kind, peers=res.peer_count)
            )
            self.btn_save_raw.set_sensitive(bool(self._profile_name and self._can_modify))
        else:
            self.validation_lbl.set_text(t("raw.validation_err", errors=" | ".join(res.errors)))
            self.btn_save_raw.set_sensitive(False)

    def _on_load_file(self, _btn: Gtk.Button) -> None:
        fc = Gtk.FileChooserDialog(
            title=t("raw.chooser_title"),
            transient_for=self.parent_window,
            action=Gtk.FileChooserAction.OPEN,
        )
        fc.add_buttons(t("common.cancel"), Gtk.ResponseType.CANCEL, t("raw.btn_load_confirm"), Gtk.ResponseType.OK)
        resp = fc.run()
        chosen = fc.get_filename()
        fc.destroy()
        if resp == Gtk.ResponseType.OK and chosen:
            try:
                self.editor_buf.set_text(Path(chosen).read_text(encoding="utf-8"))
            except OSError as exc:
                self.on_notify(t("raw.read_error", error=exc))

    def _on_save_raw(self, _btn: Gtk.Button) -> None:
        if not self._profile_name:
            return
        text = self.editor_buf.get_text(
            self.editor_buf.get_start_iter(),
            self.editor_buf.get_end_iter(),
            False,
        )
        self.btn_save_raw.set_sensitive(False)
        payload = {
            "is_import": False,
            "conf_text": text,
            "reapply_if_active": True,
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
        self._validate_current_buffer()
        if res.ok:
            self.on_notify(t("raw.saved", profile=self._profile_name))
            self.on_saved(self._profile_name)
        elif res.cancelled:
            self.on_notify(t("common.polkit_cancelled"))
        else:
            self.on_notify(
                t("raw.save_error", code=res.error_code, message=translate_error(res.error_code, res.message))
            )
