"""Zakladka Split Tunneling (tryby, fallback DNS, launcher, .desktop, ostrzezenia UX).
EN: Split Tunneling tab (modes, fallback DNS, launcher, .desktop, UX warnings)."""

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
from core.i18n import t, translate_error
from core.runner import HelperRunner, RunnerResult


class SplitTunnelView(Gtk.ScrolledWindow):
    """Widok konfiguracji Split Tunnelingu i skrotow .desktop.
    EN: Split Tunneling configuration and .desktop shortcuts view."""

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
        self.set_propagate_natural_height(False)
        self.set_overlay_scrolling(False)

        self.parent_window = parent_window
        self.app_dir = app_dir
        self.runner = runner
        self.on_saved = on_saved
        self.on_notify = on_notify

        self._profile_name: Optional[str] = None
        self._profile_meta: Optional[dict[str, Any]] = None
        self._can_modify = True
        self._selected_desktop_icon: Optional[str] = None

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        root.set_margin_start(12)
        root.set_margin_end(12)
        root.set_margin_top(10)
        root.set_margin_bottom(12)
        self.add(root)

        self.custom_warn = Gtk.Label(label=t("split.custom_warn"))
        self.custom_warn.set_xalign(0.0)
        self.custom_warn.set_line_wrap(True)
        self.custom_warn.get_style_context().add_class("warning-box")
        self.custom_warn.set_no_show_all(True)
        self.custom_warn.set_visible(False)
        root.pack_start(self.custom_warn, False, False, 0)

        # Sekcja trybu Split Tunnelingu
        mode_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        mode_card.get_style_context().add_class("panel-card")
        mode_title = Gtk.Label(label=t("split.mode_title"))
        mode_title.set_xalign(0.0)
        mode_title.get_style_context().add_class("section-title")
        mode_card.pack_start(mode_title, False, False, 0)

        self.rb_off = Gtk.RadioButton.new_with_label_from_widget(None, t("split.rb_off"))
        self.rb_exclude = Gtk.RadioButton.new_with_label_from_widget(
            self.rb_off, t("split.rb_exclude")
        )
        self.rb_only = Gtk.RadioButton.new_with_label_from_widget(
            self.rb_off, t("split.rb_only")
        )
        for rb in (self.rb_off, self.rb_exclude, self.rb_only):
            rb.connect("toggled", self._on_mode_changed)
            mode_card.pack_start(rb, False, False, 0)

        # Fallback DNS dla exclude
        fb_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        fb_lbl = Gtk.Label(label=t("split.fallback_dns_label"))
        fb_box.pack_start(fb_lbl, False, False, 0)
        self.entry_fallback_dns = Gtk.Entry()
        self.entry_fallback_dns.set_placeholder_text(t("split.fallback_dns_placeholder"))
        fb_box.pack_start(self.entry_fallback_dns, True, True, 0)

        for preset_lbl, preset_val in (("1.1.1.1", "1.1.1.1"), ("9.9.9.9", "9.9.9.9"), (t("split.fallback_none"), "")):
            pbtn = Gtk.Button(label=preset_lbl)
            pbtn.get_style_context().add_class("btn-subtle")
            pbtn.connect("clicked", lambda _b, v=preset_val: self.entry_fallback_dns.set_text(v))
            fb_box.pack_start(pbtn, False, False, 0)
        mode_card.pack_start(fb_box, False, False, 4)

        self.btn_save_split = Gtk.Button(label=t("split.btn_save"))
        self.btn_save_split.get_style_context().add_class("btn-primary")
        self.btn_save_split.connect("clicked", self._on_save_split)
        mode_card.pack_start(self.btn_save_split, False, False, 4)
        root.pack_start(mode_card, False, False, 0)

        # Sekcja Launchera
        launch_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        launch_card.get_style_context().add_class("panel-card")
        launch_title = Gtk.Label(label=t("split.launcher_title"))
        launch_title.set_xalign(0.0)
        launch_title.get_style_context().add_class("section-title")
        launch_card.pack_start(launch_title, False, False, 0)

        l_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.entry_launch_cmd = Gtk.Entry()
        self.entry_launch_cmd.set_placeholder_text(t("split.launcher_placeholder"))
        l_row.pack_start(self.entry_launch_cmd, True, True, 0)
        self.btn_launch = Gtk.Button(label=t("split.btn_launch"))
        self.btn_launch.get_style_context().add_class("btn-subtle")
        self.btn_launch.connect("clicked", self._on_launch_app)
        l_row.pack_end(self.btn_launch, False, False, 0)
        launch_card.pack_start(l_row, False, False, 0)
        root.pack_start(launch_card, False, False, 0)

        # Generator skrotow .desktop
        desk_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        desk_card.get_style_context().add_class("panel-card")
        desk_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.desk_title = Gtk.Label(label=t("split.desktop_title"))
        self.desk_title.set_xalign(0.0)
        self.desk_title.get_style_context().add_class("section-title")
        desk_hdr.pack_start(self.desk_title, True, True, 0)
        self.btn_pick_app = Gtk.Button(label=t("split.btn_pick_app"))
        self.btn_pick_app.get_style_context().add_class("btn-subtle")
        self.btn_pick_app.connect("clicked", self._on_pick_app)
        desk_hdr.pack_end(self.btn_pick_app, False, False, 0)
        desk_card.pack_start(desk_hdr, False, False, 0)

        grid = Gtk.Grid(column_spacing=8, row_spacing=6)
        grid.attach(Gtk.Label(label=t("split.desktop_name_label"), xalign=0.0), 0, 0, 1, 1)
        self.entry_desk_name = Gtk.Entry()
        self.entry_desk_name.set_placeholder_text(t("split.desktop_name_placeholder"))
        self.entry_desk_name.set_hexpand(True)
        grid.attach(self.entry_desk_name, 1, 0, 1, 1)

        grid.attach(Gtk.Label(label=t("split.desktop_cmd_label"), xalign=0.0), 0, 1, 1, 1)
        self.entry_desk_cmd = Gtk.Entry()
        self.entry_desk_cmd.set_placeholder_text(t("split.desktop_cmd_placeholder"))
        self.entry_desk_cmd.set_hexpand(True)
        grid.attach(self.entry_desk_cmd, 1, 1, 1, 1)

        self.chk_browser_prof = Gtk.CheckButton(label=t("split.chk_browser_prof"))
        grid.attach(self.chk_browser_prof, 0, 2, 1, 1)
        self.entry_browser_prof = Gtk.Entry()
        self.entry_browser_prof.set_text("wg-split")
        grid.attach(self.entry_browser_prof, 1, 2, 1, 1)
        desk_card.pack_start(grid, False, False, 0)

        self.btn_create_desktop = Gtk.Button(label=t("split.btn_create_desktop"))
        self.btn_create_desktop.get_style_context().add_class("btn-primary")
        self.btn_create_desktop.connect("clicked", self._on_create_desktop)
        desk_card.pack_start(self.btn_create_desktop, False, False, 4)

        self.desktops_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        desk_card.pack_start(self.desktops_box, False, False, 0)
        root.pack_start(desk_card, False, False, 0)

        # Stala ramka ostrzezen UX
        warn_lbl = Gtk.Label(label=t("split.ux_warnings"))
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
        self._update_desktop_section_title()

    def _current_split_mode(self) -> str:
        if self.rb_exclude.get_active():
            return "exclude"
        if self.rb_only.get_active():
            return "only_in_tunnel"
        return "off"

    def _update_desktop_section_title(self) -> None:
        mode = self._current_split_mode()
        if mode == "exclude":
            self.desk_title.set_text(t("split.desktop_title_exclude"))
        elif mode == "only_in_tunnel":
            self.desk_title.set_text(t("split.desktop_title_only"))
        else:
            self.desk_title.set_text(t("split.desktop_title"))

    def _on_mode_changed(self, _rb: Gtk.RadioButton) -> None:
        self.entry_fallback_dns.set_sensitive(
            self.rb_exclude.get_sensitive() and self.rb_exclude.get_active()
        )
        self._update_desktop_section_title()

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
            self.on_notify(t("split.saved", profile=self._profile_name))
            self.on_saved()
        elif res.cancelled:
            self.on_notify(t("common.polkit_cancelled"))
        else:
            self.on_notify(
                t("split.save_error", code=res.error_code, message=translate_error(res.error_code, res.message))
            )

    def _on_launch_app(self, _btn: Gtk.Button) -> None:
        raw_cmd = self.entry_launch_cmd.get_text().strip()
        if not raw_cmd:
            self.on_notify(t("split.launch_empty"))
            return
        try:
            cmd_args = shlex.split(raw_cmd)
        except ValueError as exc:
            self.on_notify(t("split.cmd_syntax_error", error=exc))
            return
        if not cmd_args:
            return

        mode = self._current_split_mode()
        if mode in ("only_in_tunnel", "exclude"):
            gating_args = ["--expect-mode", mode]
            flag_label = f"--expect-mode {mode}"
        else:
            gating_args = ["--allow-without-vpn"]
            flag_label = "--allow-without-vpn"
        split_run = str(self.app_dir / "bin" / "wg-split-run")
        try:
            subprocess.Popen([split_run, *gating_args, "--", *cmd_args], start_new_session=True)
            self.on_notify(t("split.launched", flag=flag_label, exe=cmd_args[0]))
        except OSError as exc:
            self.on_notify(t("split.launch_error", error=exc))

    def _on_pick_app(self, _btn: Gtk.Button) -> None:
        apps = desktop_gen.list_installed_applications()
        dlg = Gtk.Dialog(
            title=t("split.picker_title"),
            transient_for=self.parent_window,
            modal=True,
        )
        dlg.set_default_size(500, 420)
        dlg.add_button(t("common.cancel"), Gtk.ResponseType.CANCEL)
        btn_ok = dlg.add_button(t("split.picker_select"), Gtk.ResponseType.OK)
        btn_ok.get_style_context().add_class("btn-primary")

        box = dlg.get_content_area()
        box.set_spacing(8)
        box.set_margin_start(12)
        box.set_margin_end(12)
        box.set_margin_top(10)
        box.set_margin_bottom(10)

        search = Gtk.SearchEntry()
        search.set_placeholder_text(t("split.picker_search_placeholder"))
        box.pack_start(search, False, False, 0)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_vexpand(True)
        listbox = Gtk.ListBox()
        listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        scroll.add(listbox)
        box.pack_start(scroll, True, True, 0)

        empty_lbl = Gtk.Label(label=t("split.picker_empty"))
        empty_lbl.get_style_context().add_class("dim-label")
        listbox.set_placeholder(empty_lbl)

        for app in apps:
            row = Gtk.ListBoxRow()
            row._app_data = app  # type: ignore[attr-defined]
            hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            hbox.set_margin_start(6)
            hbox.set_margin_end(6)
            hbox.set_margin_top(4)
            hbox.set_margin_bottom(4)
            title_lbl = Gtk.Label(label=app["name"], xalign=0.0)
            cmd_lbl = Gtk.Label(label=app["cmd"], xalign=1.0)
            cmd_lbl.get_style_context().add_class("dim-label")
            hbox.pack_start(title_lbl, True, True, 0)
            hbox.pack_end(cmd_lbl, False, False, 0)
            row.add(hbox)
            listbox.add(row)

        def _filter_fn(row: Gtk.ListBoxRow) -> bool:
            q = search.get_text().strip().lower()
            if not q:
                return True
            app_data = getattr(row, "_app_data", {})
            return q in app_data.get("name", "").lower() or q in app_data.get("cmd", "").lower()

        listbox.set_filter_func(_filter_fn)
        search.connect("search-changed", lambda _e: listbox.invalidate_filter())
        listbox.connect("row-activated", lambda _lb, _r: dlg.response(Gtk.ResponseType.OK))

        dlg.show_all()
        resp = dlg.run()
        selected_row = listbox.get_selected_row()
        selected_app = getattr(selected_row, "_app_data", None) if selected_row is not None else None
        dlg.destroy()

        if resp == Gtk.ResponseType.OK and isinstance(selected_app, dict):
            self.entry_desk_name.set_text(selected_app["name"])
            self.entry_desk_cmd.set_text(selected_app["cmd"])
            self._selected_desktop_icon = selected_app.get("icon") or "network-vpn"
            try:
                parsed_cmd = shlex.split(selected_app["cmd"])
            except ValueError:
                parsed_cmd = []
            if desktop_gen.is_browser_command(parsed_cmd):
                self.chk_browser_prof.set_active(True)

    def _on_create_desktop(self, _btn: Gtk.Button) -> None:
        name = self.entry_desk_name.get_text().strip()
        raw_cmd = self.entry_desk_cmd.get_text().strip()
        if not name or not raw_cmd:
            self.on_notify(t("split.desktop_missing_fields"))
            return
        mode = self._current_split_mode()
        if mode == "off":
            self.on_notify(t("split.desktop_requires_mode"))
            return
        try:
            cmd_args = shlex.split(raw_cmd)
        except ValueError as exc:
            self.on_notify(t("split.cmd_syntax_error", error=exc))
            return

        bprof = self.entry_browser_prof.get_text().strip() if self.chk_browser_prof.get_active() else None
        split_run = str(self.app_dir / "bin" / "wg-split-run")
        path = desktop_gen.write_desktop_entry(
            name,
            cmd_args,
            split_mode=mode,
            split_run_path=split_run,
            icon=self._selected_desktop_icon or "network-vpn",
            browser_profile=bprof or None,
        )
        self._selected_desktop_icon = None
        self.on_notify(t("split.desktop_created", filename=path.name))
        self._refresh_desktop_list()

    def _refresh_desktop_list(self) -> None:
        for child in list(self.desktops_box.get_children()):
            self.desktops_box.remove(child)
        entries = desktop_gen.list_split_desktop_entries()
        if not entries:
            lbl = Gtk.Label(label=t("split.desktop_none"))
            lbl.set_xalign(0.0)
            lbl.get_style_context().add_class("dim-label")
            self.desktops_box.pack_start(lbl, False, False, 0)
        else:
            for item in entries:
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                lbl = Gtk.Label(label=f"{item['name']} [{item['split_mode']}]")
                lbl.set_xalign(0.0)
                row.pack_start(lbl, True, True, 0)
                del_btn = Gtk.Button(label=t("common.remove"))
                del_btn.get_style_context().add_class("btn-subtle")
                del_btn.connect("clicked", lambda _b, s=item["slug"]: self._on_remove_desktop(s))
                row.pack_end(del_btn, False, False, 0)
                if item.get("exec"):
                    run_btn = Gtk.Button(label=t("split.btn_run_entry"))
                    run_btn.get_style_context().add_class("btn-subtle")
                    run_btn.connect("clicked", lambda _b, cmd=item["exec"]: self._on_run_desktop_entry(cmd))
                    row.pack_end(run_btn, False, False, 0)
                self.desktops_box.pack_start(row, False, False, 0)
        self.desktops_box.show_all()

    def _on_run_desktop_entry(self, exec_line: str) -> None:
        try:
            cmd_args = shlex.split(exec_line)
        except ValueError as exc:
            self.on_notify(t("split.cmd_syntax_error", error=exc))
            return
        if not cmd_args:
            return
        try:
            subprocess.Popen(cmd_args, start_new_session=True)
            self.on_notify(t("split.launched", flag=cmd_args[1] if len(cmd_args) > 1 else "wg-split", exe=cmd_args[-1]))
        except OSError as exc:
            self.on_notify(t("split.launch_error", error=exc))

    def _on_remove_desktop(self, slug: str) -> None:
        if desktop_gen.remove_desktop_entry(slug):
            self.on_notify(t("split.desktop_removed", slug=slug))
        self._refresh_desktop_list()
