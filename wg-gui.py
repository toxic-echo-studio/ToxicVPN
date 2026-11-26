#!/usr/bin/env python3
"""Punkt wejscia aplikacji desktopowej wg-gui (Python 3 + GTK3)."""

from __future__ import annotations

import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))


def _load_gtk3() -> tuple[object, object, object, object]:
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        gi.require_version("Gdk", "3.0")
        from gi.repository import Gdk, Gio, GLib, Gtk

        return Gtk, Gdk, Gio, GLib
    except (ImportError, ValueError) as exc:
        sys.stderr.write(
            "BŁĄD: Brak wymaganych bibliotek GTK3 (PyGObject).\n"
            f"Szczegóły: {exc}\n"
            "Zainstaluj je w systemie poleceniem:\n"
            "  sudo apt update && sudo apt install -y python3-gi gir1.2-gtk-3.0\n"
        )
        sys.exit(1)


def main() -> int:
    Gtk, Gdk, Gio, _GLib = _load_gtk3()
    from ui.main_window import MainWindow

    class WgGuiApplication(Gtk.Application):
        def __init__(self) -> None:
            super().__init__(
                application_id="org.wggui.app",
                flags=Gio.ApplicationFlags.FLAGS_NONE,
            )
            self._window = None

        def do_startup(self) -> None:
            Gtk.Application.do_startup(self)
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
                icon_path = APP_DIR / "assets" / "wg-gui.svg"
                if icon_path.is_file():
                    try:
                        self._window.set_icon_from_file(str(icon_path))
                    except Exception:
                        pass
            self._window.present()

    app = WgGuiApplication()
    return int(app.run(sys.argv))


if __name__ == "__main__":
    sys.exit(main())
