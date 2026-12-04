"""Okno dialogowe O programie / About dla aplikacji ToxicVPN.
EN: About dialog window for the ToxicVPN application."""

from __future__ import annotations

from pathlib import Path

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf, Gtk

from core.constants import APP_REVISION_DATE, APP_VERSION
from core.i18n import t


class AboutDialog(Gtk.Dialog):
    """Wyświetla logo, nazwę programu, autora i link do Toxic Echo studio.
    EN: Displays the logo, application name, author, and link to Toxic Echo studio."""

    def __init__(self, parent: Gtk.Window, app_dir: Path) -> None:
        super().__init__(
            title=t("about.title"),
            transient_for=parent,
            modal=True,
        )
        self.set_default_size(360, 280)
        self.set_resizable(False)
        self.add_button(t("common.close"), Gtk.ResponseType.CLOSE)

        box = self.get_content_area()
        box.set_spacing(10)
        box.set_margin_start(24)
        box.set_margin_end(24)
        box.set_margin_top(20)
        box.set_margin_bottom(16)

        logo_path = app_dir / "assets" / "toxicvpn-logo.png"
        if not logo_path.is_file():
            logo_path = app_dir / "assets" / "toxicvpn.svg"

        if logo_path.is_file():
            try:
                pixbuf = GdkPixbuf.Pixbuf.new_from_file_at_scale(
                    str(logo_path), 96, 96, True
                )
                image = Gtk.Image.new_from_pixbuf(pixbuf)
                image.set_halign(Gtk.Align.CENTER)
                box.pack_start(image, False, False, 4)
            except Exception:
                pass

        title_lbl = Gtk.Label()
        title_lbl.set_markup("<b><big>ToxicVPN</big></b>")
        title_lbl.set_halign(Gtk.Align.CENTER)
        box.pack_start(title_lbl, False, False, 0)

        subtitle_lbl = Gtk.Label(label="WireGuard Manager")
        subtitle_lbl.set_halign(Gtk.Align.CENTER)
        subtitle_lbl.get_style_context().add_class("dim-label")
        box.pack_start(subtitle_lbl, False, False, 0)

        version_lbl = Gtk.Label(label=t("about.version", version=APP_VERSION))
        version_lbl.set_halign(Gtk.Align.CENTER)
        version_lbl.get_style_context().add_class("dim-label")
        box.pack_start(version_lbl, False, False, 0)

        rev_lbl = Gtk.Label(label=t("about.revision", date=APP_REVISION_DATE))
        rev_lbl.set_halign(Gtk.Align.CENTER)
        rev_lbl.get_style_context().add_class("dim-label")
        box.pack_start(rev_lbl, False, False, 0)

        by_lbl = Gtk.Label(label=t("about.by"))
        by_lbl.set_halign(Gtk.Align.CENTER)
        by_lbl.set_margin_top(6)
        box.pack_start(by_lbl, False, False, 0)

        author_lbl = Gtk.Label()
        author_lbl.set_markup("<b>Toxic Echo studio</b>")
        author_lbl.set_halign(Gtk.Align.CENTER)
        box.pack_start(author_lbl, False, False, 0)

        link_btn = Gtk.LinkButton.new_with_label(
            "https://toxic-echo.studio",
            "https://toxic-echo.studio",
        )
        link_btn.set_halign(Gtk.Align.CENTER)
        box.pack_start(link_btn, False, False, 2)

        self.show_all()
