"""Okno dialogowe historii kopii zapasowych i przywracania (manifest.json)."""

from __future__ import annotations

from typing import Any, Callable

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import GLib, Gtk

from core import system_probe
from core.runner import HelperRunner, RunnerResult


class BackupDialog(Gtk.Dialog):
    """Wyswietla os czasu manifest.json dla profilu i pozwala przywrocic stan."""

    def __init__(
        self,
        parent: Gtk.Window,
        profile: str,
        runner: HelperRunner,
        on_restored: Callable[[], None],
    ) -> None:
        super().__init__(
            title=f"Kopie zapasowe - {profile}",
            transient_for=parent,
            modal=True,
        )
        self.set_default_size(680, 420)
        self.profile = profile
        self.runner = runner
        self.on_restored = on_restored
        self._busy = False

        self.add_button("Zamknij", Gtk.ResponseType.CLOSE)

        box = self.get_content_area()
        box.set_spacing(8)
        box.set_margin_start(12)
        box.set_margin_end(12)
        box.set_margin_top(10)
        box.set_margin_bottom(10)

        header = Gtk.Label(
            label=(
                f"Historia operacji i kopii krokowych dla profilu '{profile}'. "
                "Kopia pierwotna (.VPNbak0) pozostaje nienaruszalna."
            )
        )
        header.set_xalign(0.0)
        header.set_line_wrap(True)
        box.pack_start(header, False, False, 0)

        # Lista: step_id, timestamp, action, backup_file, note
        self.store = Gtk.ListStore(int, str, str, str, str)
        self.tree = Gtk.TreeView(model=self.store)
        self.tree.set_headers_visible(True)

        columns = (
            ("Krok", 0, 55),
            ("Czas UTC", 1, 165),
            ("Akcja", 2, 80),
            ("Plik kopii", 3, 180),
            ("Opis", 4, 180),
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
        self.btn_back1 = Gtk.Button(label="Cofnij o 1 krok (back 1)")
        self.btn_back2 = Gtk.Button(label="Cofnij o 2 kroki (back 2)")
        self.btn_step = Gtk.Button(label="Przywroc zaznaczony krok")
        self.btn_orig = Gtk.Button(label="Przywroc oryginal (.VPNbak0)")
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
            self.status_label.set_text("Wybierz wiersz z historii, aby przywrocic konkretny krok.")
            return
        step_id = int(model[tree_iter][0])
        backup_file = str(model[tree_iter][3])
        if backup_file == "-":
            self.status_label.set_text("Wybrany wpis nie posiada przypisanego pliku kopii.")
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
            text=f"Przywrocic profil '{self.profile}' ({desc})?",
        )
        confirm.format_secondary_text(
            "Spowoduje to nadpisanie biezacego pliku .conf i ustawien profilu. "
            "Jesli profil jest aktywny, zostanie przeladowany."
        )
        resp = confirm.run()
        confirm.destroy()
        if resp != Gtk.ResponseType.YES:
            return

        self._set_busy(True)
        self.status_label.set_text(f"Przywracanie ({desc})...")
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
            self.status_label.set_text(f"Przywrocono z: {restored_from}")
            self._load_entries()
            self.on_restored()
        elif res.cancelled:
            self.status_label.set_text("Anulowano uwierzytelnienie Polkit.")
        else:
            self.status_label.set_text(f"Blad ({res.error_code}): {res.message}")
