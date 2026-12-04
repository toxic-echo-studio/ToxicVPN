#!/usr/bin/env python3
"""Punkt wejscia aplikacji desktopowej ToxicVPN (Python 3 + GTK3).
EN: Entry point of the ToxicVPN desktop application (Python 3 + GTK3)."""

from __future__ import annotations

import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from core.i18n import init_i18n, t


def _load_gtk3() -> tuple[object, object, object, object, object]:
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        gi.require_version("Gdk", "3.0")
        gi.require_version("GdkPixbuf", "2.0")
        from gi.repository import Gdk, GdkPixbuf, Gio, GLib, Gtk

        return Gtk, Gdk, GdkPixbuf, Gio, GLib
    except (ImportError, ValueError) as exc:
        sys.stderr.write(t("app.gtk_missing_error", error=exc))
        sys.exit(1)


def main() -> int:
    init_i18n()
    Gtk, Gdk, GdkPixbuf, Gio, GLib = _load_gtk3()
    from ui.main_window import MainWindow

    class ToxicVpnApplication(Gtk.Application):
        def __init__(self) -> None:
            super().__init__(
                application_id="org.toxicecho.toxicvpn",
                flags=Gio.ApplicationFlags.FLAGS_NONE,
            )
            self._window = None

        def do_startup(self) -> None:
            Gtk.Application.do_startup(self)
            GLib.set_prgname("toxicvpn")
            GLib.set_application_name(t("app.name"))
            settings = Gtk.Settings.get_default()
            if settings is not None:
                settings.set_property("gtk-application-prefer-dark-theme", True)

            css_path = APP_DIR / "assets" / "style.css"
            if css_path.is_file():
                provider = Gtk.CssProvider()
                provider.load_from_path(str(css_path))
                screen = Gdk.Screen.get_default()
                if screen is not None:
                    Gtk.StyleContext.add_provider_for_screen(
                        screen,
                        provider,
                        Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
                    )

        def do_activate(self) -> None:
            if self._window is None:
                self._window = MainWindow(self, APP_DIR)
                png_icon = APP_DIR / "assets" / "toxicvpn-logo.png"
                svg_icon = APP_DIR / "assets" / "toxicvpn.svg"
                icon_path = png_icon if png_icon.is_file() else svg_icon
                if icon_path.is_file():
                    try:
                        pixbuf = GdkPixbuf.Pixbuf.new_from_file_at_scale(
                            str(icon_path), 64, 64, True
                        )
                        self._window.set_icon(pixbuf)
                    except Exception:
                        try:
                            self._window.set_icon_from_file(str(icon_path))
                        except Exception:
                            pass
            self._window.present()

    app = ToxicVpnApplication()
    return int(app.run(sys.argv))


if __name__ == "__main__":
    sys.exit(main())
