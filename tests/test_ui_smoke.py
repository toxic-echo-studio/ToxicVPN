"""Testy smoke i logiki prezentacyjnej UI dla toxicvpn.
EN: Smoke and UI presentation logic tests for toxicvpn."""

from __future__ import annotations

import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from core import i18n
from ui import helpers

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestUiHelpers(unittest.TestCase):
    """Testuje czysta logike prezentacyjna w ui/helpers.py (bez gi).
    EN: Tests pure presentation logic in ui/helpers.py (without gi)."""

    def setUp(self) -> None:
        self._prev_lang = i18n.get_language()
        i18n.set_language("pl")

    def tearDown(self) -> None:
        i18n.set_language(self._prev_lang)

    def test_format_bytes_and_rate(self) -> None:
        self.assertEqual(helpers.format_bytes(0), "0 B")
        self.assertEqual(helpers.format_bytes(512), "512 B")
        self.assertEqual(helpers.format_bytes(1536), "1.5 KiB")
        self.assertEqual(helpers.format_bytes(5 * 1024 * 1024), "5.0 MiB")

        self.assertEqual(helpers.format_rate(0.0), "0 B/s")
        self.assertEqual(helpers.format_rate(2048.0), "2.0 KiB/s")
        self.assertEqual(helpers.format_rate(3 * 1024 * 1024), "3.0 MiB/s")

    def test_format_handshake_age(self) -> None:
        self.assertEqual(helpers.format_handshake_age(0, 1000.0), "Brak handshake")
        self.assertEqual(helpers.format_handshake_age(980, 1000.0), "20 s temu")
        self.assertEqual(helpers.format_handshake_age(820, 1000.0), "3 min temu")
        self.assertEqual(helpers.format_handshake_age(1000, 8200.0), "2 godz. 0 min temu")

    def test_kill_switch_label_all_modes(self) -> None:
        self.assertIn("Sesyjny Kill Switch", helpers.kill_switch_label("off"))
        self.assertIn("Sesyjny Kill Switch", helpers.kill_switch_label("exclude"))
        self.assertIn("Strict Split", helpers.kill_switch_label("only_in_tunnel"))

    def test_compute_action_state(self) -> None:
        # Brak helpera
        s_missing = helpers.compute_action_state("missing", "p1", None, False)
        self.assertFalse(s_missing["can_execute"])
        self.assertFalse(s_missing["can_modify"])

        # Rozlaczony
        s_up = helpers.compute_action_state("ok", "p1", None, False)
        self.assertEqual(s_up["action"], "up")
        self.assertEqual(s_up["button_label"], "Włącz VPN")
        self.assertTrue(s_up["can_execute"])

        # Ten sam aktywny -> Wylacz
        s_down = helpers.compute_action_state("ok", "p1", "p1", False)
        self.assertEqual(s_down["action"], "down")
        self.assertEqual(s_down["button_label"], "Wyłącz VPN")
        self.assertTrue(s_down["can_execute"])

        # Inny aktywny -> Przelacz
        s_sw = helpers.compute_action_state("ok", "p2", "p1", False)
        self.assertEqual(s_sw["action"], "switch")
        self.assertEqual(s_sw["button_label"], "Przełącz profil")
        self.assertTrue(s_sw["can_execute"])

        # Zajety
        s_busy = helpers.compute_action_state("ok", "p1", None, True)
        self.assertFalse(s_busy["can_execute"])
        self.assertFalse(s_busy["can_modify"])

    def test_format_nft_flags(self) -> None:
        flags_empty = helpers.format_nft_flags(None)
        self.assertEqual(len(flags_empty), 4)
        self.assertTrue(all(not on for _, on in flags_empty))

        flags = helpers.format_nft_flags(
            {"kill_switch": True, "block_ipv6": True, "block_lan": False, "mode": "exclude"}
        )
        self.assertEqual(flags[0], ("KS: ON", True))
        self.assertEqual(flags[1], ("IPv6: BLOCK", True))
        self.assertEqual(flags[2], ("LAN: ALLOW", False))
        self.assertEqual(flags[3], ("Split: exclude", True))

    def test_tunnel_kind_badge(self) -> None:
        self.assertEqual(helpers.tunnel_kind_badge(None), ("", False))
        self.assertEqual(
            helpers.tunnel_kind_badge({"profile_kind": "full_tunnel", "split_mode": "off"}),
            ("full-tunnel", False),
        )
        self.assertEqual(
            helpers.tunnel_kind_badge({"profile_kind": "full_tunnel", "split_mode": "exclude"}),
            ("split: wyklucz", True),
        )
        self.assertEqual(
            helpers.tunnel_kind_badge({"profile_kind": "full_tunnel", "split_mode": "only_in_tunnel"}),
            ("split: tylko tunel", True),
        )
        self.assertEqual(
            helpers.tunnel_kind_badge({"profile_kind": "custom", "split_mode": "off"}),
            ("niestandardowy", False),
        )


class TestAssetsAndUiCompilation(unittest.TestCase):
    """Weryfikuje zasoby wizualne, kompilacje UI oraz opcjonalny import GTK3.
    EN: Verifies visual assets, UI compilation, and optional GTK3 import."""

    def test_svg_xml_and_css_selectors(self) -> None:
        logo_png = PROJECT_ROOT / "assets" / "toxicvpn-logo.png"
        self.assertTrue(logo_png.is_file())
        self.assertTrue(logo_png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

        svg_path = PROJECT_ROOT / "assets" / "toxicvpn.svg"
        tree = ET.parse(str(svg_path))
        root = tree.getroot()
        self.assertTrue(root.tag.endswith("svg"))
        self.assertEqual(root.attrib.get("viewBox"), "0 0 64 64")

        css_text = (PROJECT_ROOT / "assets" / "style.css").read_text(encoding="utf-8")
        for selector in (
            ".status-card",
            ".alarm-banner",
            ".warning-box",
            ".mono-editor",
            ".mono-readonly",
            ".pill-connected",
            ".pill-disconnected",
            ".pill-danger",
            ".flag-badge",
        ):
            with self.subTest(selector=selector):
                self.assertIn(selector, css_text)

    def test_py_compile_ui_and_entrypoint(self) -> None:
        files = [PROJECT_ROOT / "toxicvpn.py", *sorted((PROJECT_ROOT / "ui").glob("*.py"))]
        proc = subprocess.run(
            [sys.executable, "-m", "py_compile", *(str(p) for p in files)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_gdk_require_version_before_repository_import(self) -> None:
        files = [PROJECT_ROOT / "toxicvpn.py", *sorted((PROJECT_ROOT / "ui").glob("*.py"))]
        for path in files:
            text = path.read_text(encoding="utf-8")
            if "from gi.repository" in text:
                with self.subTest(file=path.name):
                    self.assertIn('gi.require_version("Gtk", "3.0")', text)
                    self.assertIn('gi.require_version("Gdk", "3.0")', text)
                    self.assertLess(
                        text.index('gi.require_version("Gdk", "3.0")'),
                        text.index("from gi.repository"),
                    )

    def test_system_gtk3_ui_import_smoke(self) -> None:
        sys_py = Path("/usr/bin/python3")
        if not sys_py.is_file():
            return
        probe = subprocess.run(
            [str(sys_py), "-c", "import gi; gi.require_version('Gtk', '3.0'); gi.require_version('Gdk', '3.0')"],
            capture_output=True,
            text=True,
            check=False,
        )
        if probe.returncode != 0:
            # Host bez python3-gi - pomijamy bez falszywego bledu w .venv
            return

        smoke_code = (
            f"import importlib.util, sys; sys.path.insert(0, {str(PROJECT_ROOT)!r}); "
            "spec = importlib.util.spec_from_file_location('toxicvpn_entry', "
            f"{str(PROJECT_ROOT / 'toxicvpn.py')!r}); "
            "entry = importlib.util.module_from_spec(spec); spec.loader.exec_module(entry); "
            "entry._load_gtk3(); "
            "from ui import helpers, about_dialog, backup_dialog, diagnostics_view, profile_editor, split_tunnel_view, main_window; "
            "assert hasattr(main_window, 'MainWindow') and hasattr(about_dialog, 'AboutDialog')"
        )
        res = subprocess.run(
            [str(sys_py), "-W", "error::Warning", "-c", smoke_code],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertNotIn("PyGIWarning", res.stderr)


if __name__ == "__main__":
    unittest.main()
