"""Testy systemu tlumaczen i18n (locales/*.json, core/i18n.py, spojnosc kluczy AST).
EN: Tests for the i18n translation system (locales/*.json, core/i18n.py, AST key consistency)."""

from __future__ import annotations

import ast
import json
import re
import tempfile
import unittest
from pathlib import Path

from core import i18n
from ui import helpers

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOCALES_DIR = PROJECT_ROOT / "locales"
PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z0-9_]+)\}")


class TestI18nCatalogsAndAst(unittest.TestCase):
    """Weryfikuje spojnosc pl.json / en.json oraz wszystkich wywolan t(...) w kodzie.
    EN: Verifies consistency of pl.json / en.json and all t(...) calls in the code."""

    def test_locales_parity_placeholders_and_no_dashes(self) -> None:
        pl_path = LOCALES_DIR / "pl.json"
        en_path = LOCALES_DIR / "en.json"
        self.assertTrue(pl_path.is_file())
        self.assertTrue(en_path.is_file())

        pl_data = json.loads(pl_path.read_text(encoding="utf-8"))
        en_data = json.loads(en_path.read_text(encoding="utf-8"))

        self.assertEqual(set(pl_data.keys()), set(en_data.keys()))
        self.assertGreater(len(pl_data), 100)

        for key in pl_data:
            with self.subTest(key=key):
                self.assertIsInstance(pl_data[key], str)
                self.assertIsInstance(en_data[key], str)
                self.assertNotIn("\u2013", pl_data[key])
                self.assertNotIn("\u2014", pl_data[key])
                self.assertNotIn("\u2013", en_data[key])
                self.assertNotIn("\u2014", en_data[key])
                pl_ph = set(PLACEHOLDER_RE.findall(pl_data[key]))
                en_ph = set(PLACEHOLDER_RE.findall(en_data[key]))
                self.assertEqual(pl_ph, en_ph)

    def test_all_ast_t_calls_exist_in_locales(self) -> None:
        pl_data = json.loads((LOCALES_DIR / "pl.json").read_text(encoding="utf-8"))
        py_files = [
            PROJECT_ROOT / "toxicvpn.py",
            PROJECT_ROOT / "bin" / "wg-split-run",
            *sorted((PROJECT_ROOT / "core").glob("*.py")),
            *sorted((PROJECT_ROOT / "ui").glob("*.py")),
        ]
        found_keys: set[str] = set()
        for path in py_files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "t"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                ):
                    found_keys.add(node.args[0].value)

        self.assertGreater(len(found_keys), 50)
        missing = sorted(k for k in found_keys if k not in pl_data)
        self.assertEqual(missing, [], msg=f"Brakujące klucze i18n w pl.json: {missing}")


class TestI18nRuntime(unittest.TestCase):
    """Weryfikuje detekcje jezyka, ui.json, przelaczanie PL/EN oraz translate_error.
    EN: Verifies language detection, ui.json, PL/EN switching, and translate_error."""

    def setUp(self) -> None:
        self._prev_lang = i18n.get_language()

    def tearDown(self) -> None:
        i18n.set_language(self._prev_lang)

    def test_detect_system_language(self) -> None:
        self.assertEqual(i18n.detect_system_language({"LANG": "pl_PL.UTF-8"}), "pl")
        self.assertEqual(i18n.detect_system_language({"LANG": "en_US.UTF-8"}), "en")
        self.assertEqual(i18n.detect_system_language({"LC_ALL": "C", "LANG": "pl_PL.UTF-8"}), "pl")
        self.assertEqual(i18n.detect_system_language({"LC_MESSAGES": "pl", "LANG": "en_US"}), "pl")
        self.assertEqual(i18n.detect_system_language({"LANGUAGE": "pl_PL:en_US"}), "pl")
        self.assertEqual(i18n.detect_system_language({"LANG": "de_DE.UTF-8"}), "en")
        self.assertEqual(i18n.detect_system_language({}), "en")

    def test_prefs_roundtrip_and_init(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prefs = Path(td) / "toxicvpn" / "ui.json"
            self.assertEqual(i18n.load_language_pref(prefs), "auto")

            i18n.save_language_pref("pl", prefs)
            self.assertEqual(i18n.load_language_pref(prefs), "pl")
            self.assertEqual(i18n.init_i18n(prefs_path=prefs, env={"LANG": "en_US.UTF-8"}), "pl")

            i18n.save_language_pref("auto", prefs)
            self.assertEqual(i18n.init_i18n(prefs_path=prefs, env={"LANG": "en_US.UTF-8"}), "en")
            self.assertEqual(i18n.init_i18n(prefs_path=prefs, env={"LANG": "pl_PL.UTF-8"}), "pl")

            with self.assertRaises(ValueError):
                i18n.save_language_pref("fr", prefs)

    def test_helpers_and_translate_error_pl_en(self) -> None:
        i18n.set_language("pl")
        self.assertEqual(helpers.compute_action_state("ok", "p1", None, False)["button_label"], "Włącz VPN")
        self.assertEqual(helpers.format_handshake_age(0), "Brak handshake")
        self.assertIn("Anulowano", i18n.translate_error("AUTH_CANCELLED", "raw"))
        invalid_with_detail = i18n.translate_error("INVALID_ARGS", "Profil 'p1' juz istnieje.")
        self.assertIn("Nieprawidłowe argumenty polecenia.", invalid_with_detail)
        self.assertIn("Profil 'p1' juz istnieje.", invalid_with_detail)
        self.assertEqual(i18n.translate_error("INVALID_ARGS", ""), "Nieprawidłowe argumenty polecenia.")

        i18n.set_language("en")
        self.assertEqual(helpers.compute_action_state("ok", "p1", None, False)["button_label"], "Connect VPN")
        self.assertEqual(helpers.format_handshake_age(0), "No handshake")
        self.assertIn("cancelled", i18n.translate_error("AUTH_CANCELLED", "raw").lower())
        self.assertEqual(i18n.translate_error("NON_EXISTENT_CODE", "Fallback msg"), "Fallback msg")


if __name__ == "__main__":
    unittest.main()
