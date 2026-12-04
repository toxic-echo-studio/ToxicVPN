"""Okno dialogowe historii kopii zapasowych i przywracania (manifest.json).
EN: Dialog window for backup history and restore (manifest.json)."""

from __future__ import annotations

from typing import Any, Callable

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import GLib, Gtk

from core import system_probe
from core.i18n import t, translate_error
from core.runner import HelperRunner, RunnerResult


class BackupDialog(Gtk.Dialog):
    """Wyswietla os czasu manifest.json dla profilu i pozwala przywrocic stan.
    EN: Displays the manifest.json timeline for a profile and allows restoring a state."""

    def __init__(
        self,
        parent: Gtk.Window,
        profile: str,
        runner: HelperRunner,
        on_restored: Callable[[], None],
    ) -> None:
        super().__init__(
            title=t("backup.title", profile=profile),
            transient_for=parent,
            modal=True,
        )
        self.set_default_size(680, 420)
        self.profile = profile
        self.runner = runner
        self.on_restored = on_restored
        self._busy = False

        self.add_button(t("common.close"), Gtk.ResponseType.CLOSE)

        box = self.get_content_area()
        box.set_spacing(8)
        box.set_margin_start(12)
        box.set_margin_end(12)
        box.set_margin_top(10)
        box.set_margin_bottom(10)

        header = Gtk.Label(label=t("backup.header", profile=profile))
        header.set_xalign(0.0)
        header.set_line_wrap(True)
        box.pack_start(header, False, False, 0)

        # Lista: step_id, timestamp, action, backup_file, note
        self.store = Gtk.ListStore(int, str, str, str, str)
        self.tree = Gtk.TreeView(model=self.store)
        self.tree.set_headers_visible(True)

        columns = (
            (t("backup.col_step"), 0, 55),
            (t("backup.col_time"), 1, 165),
            (t("backup.col_action"), 2, 80),
            (t("backup.col_file"), 3, 180),
            (t("backup.col_note"), 4, 180),
        )
        for title, col_idx, width in columns:
            renderer = Gtk.CellRendererText()
            col = Gtk.TreeViewColumn(title, renderer, text=col_idx)
            col.set_min_width(width)
            col.set_resizable(True)
            self.tree.append_column(col)

        scrolled = Gtk.ScrolledWindow()
        scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scrolled.add(self.tree)
        box.pack_start(scrolled, True, True, 0)

        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_back1 = Gtk.Button(label=t("backup.btn_back1"))
        self.btn_back2 = Gtk.Button(label=t("backup.btn_back2"))
        self.btn_step = Gtk.Button(label=t("backup.btn_step"))
        self.btn_orig = Gtk.Button(label=t("backup.btn_orig"))
        self.btn_orig.get_style_context().add_class("btn-danger")

        self.btn_back1.connect("clicked", lambda _b: self._confirm_restore("back", "1"))
        self.btn_back2.connect("clicked", lambda _b: self._confirm_restore("back", "2"))
        self.btn_step.connect("clicked", self._on_restore_selected_step)
        self.btn_orig.connect("clicked", lambda _b: self._confirm_restore("original", None))

        for btn in (self.btn_back1, self.btn_back2, self.btn_step, self.btn_orig):
            btn_box.pack_start(btn, False, False, 0)
        box.pack_start(btn_box, False, False, 0)

        self.status_label = Gtk.Label(label="")
        self.status_label.set_xalign(0.0)
        box.pack_start(self.status_label, False, False, 0)

        self._load_entries()
        self.show_all()

    def _load_entries(self) -> None:
        self.store.clear()
        manifest = system_probe.load_manifest()
        entries = [
            e for e in manifest.get("entries", [])
            if e.get("profile") == self.profile
        ]
        for entry in reversed(entries):
            self.store.append(
                [
                    int(entry.get("step_id", 0)),
                    str(entry.get("timestamp", "")),
                    str(entry.get("action", "")),
                    str(entry.get("backup_file") or "-"),
                    str(entry.get("note", "")),
                ]
            )

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for btn in (self.btn_back1, self.btn_back2, self.btn_step, self.btn_orig):
            btn.set_sensitive(not busy)

    def _on_restore_selected_step(self, _btn: Gtk.Button) -> None:
        sel = self.tree.get_selection()
        model, tree_iter = sel.get_selected()
        if tree_iter is None:
            self.status_label.set_text(t("backup.select_row"))
            return
        step_id = int(model[tree_iter][0])
        backup_file = str(model[tree_iter][3])
        if backup_file == "-":
            self.status_label.set_text(t("backup.no_file_for_entry"))
            return
        self._confirm_restore("step", str(step_id))

    def _confirm_restore(self, mode: str, value: Any) -> None:
        if self._busy:
            return
        desc = f"{mode}" if value is None else f"{mode} {value}"
        confirm = Gtk.MessageDialog(
            transient_for=self,
            modal=True,
            message_type=Gtk.MessageType.QUESTION,
            buttons=Gtk.ButtonsType.YES_NO,
            text=t("backup.confirm_title", profile=self.profile, desc=desc),
        )
        confirm.format_secondary_text(t("backup.confirm_body"))
        resp = confirm.run()
        confirm.destroy()
        if resp != Gtk.ResponseType.YES:
            return

        self._set_busy(True)
        self.status_label.set_text(t("backup.restoring", desc=desc))
        args = [self.profile, mode] if value is None else [self.profile, mode, str(value)]
        self.runner.run_helper_async(
            "restore",
            args,
            try_sudo=False,
            allow_pkexec=True,
            dispatch_fn=GLib.idle_add,
            on_done=self._on_restore_done,
        )

    def _on_restore_done(self, res: RunnerResult) -> None:
        self._set_busy(False)
        if res.ok:
            restored_from = (res.data or {}).get("restored_from", "")
            self.status_label.set_text(t("backup.restored_from", path=restored_from))
            self._load_entries()
            self.on_restored()
        elif res.cancelled:
            self.status_label.set_text(t("common.polkit_cancelled"))
        else:
            self.status_label.set_text(
                t("backup.restore_error", code=res.error_code, message=translate_error(res.error_code, res.message))
            )
