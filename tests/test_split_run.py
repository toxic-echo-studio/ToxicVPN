"""Testy jednostkowe wrappera uzytkownika bin/wg-split-run.
EN: Unit tests for the user wrapper bin/wg-split-run."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SPLIT_RUN_FILE = PROJECT_ROOT / "bin" / "wg-split-run"


def load_split_run_module() -> types.ModuleType:
    mod_name = "wg_split_run_mod"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    loader = importlib.machinery.SourceFileLoader(mod_name, str(SPLIT_RUN_FILE))
    spec = importlib.util.spec_from_loader(mod_name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    loader.exec_module(mod)
    return mod


class TestSplitRun(unittest.TestCase):
    """Weryfikuje gating VPN, skladnie CLI, obsluge grupy wg-split i shlex.join.
    EN: Verifies VPN gating, CLI syntax, wg-split group handling, and shlex.join."""

    def setUp(self) -> None:
        self.mod = load_split_run_module()
        from core import i18n

        from unittest import mock

        self._prev_lang = i18n.get_language()
        i18n.set_language("pl")
        self._init_i18n_patch = mock.patch.object(self.mod, "init_i18n", lambda *a, **k: "pl")
        self._init_i18n_patch.start()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.profiles_dir = self.root / "var/lib/toxicvpn/profiles"
        self.status_file = self.root / "run/toxicvpn/status.json"
        self.sys_net = self.root / "sys/class/net"
        self.profiles_dir.mkdir(parents=True)
        self.status_file.parent.mkdir(parents=True)
        self.sys_net.mkdir(parents=True)
        self.stderr = io.StringIO()
        self.exec_calls: list[tuple[str, list[str]]] = []
        self.cmd_calls: list[list[str]] = []
        self.convenient_nft_present: Any = None
        self.status_active_ifaces: list[str] = ["proton-pl"]
        self.status_nft_meta: dict[str, Any] = {"profile": "proton-pl", "mode": "only_in_tunnel"}
        self.status_split_routing_ok: bool = True
        self.nonroot_routes_51825: str = "default dev proton-pl metric 100\nblackhole default metric 1000\n"
        self.nonroot_ip4_rules: str = (
            "85:\tfrom all to 10.2.0.1 fwmark 0x100 lookup 51825\n"
            "90:\tfrom all lookup main suppress_prefixlength 0\n"
            "100:\tfrom all fwmark 0x100 lookup 51825\n"
        )
        self.active_gids = [1000, 987]
        self.group_exists = True
        self.group_members = ["mighn"]

        self.env = self.mod.SplitRunEnv(
            profiles_dir=self.profiles_dir,
            status_file=self.status_file,
            sys_class_net=self.sys_net,
            cmd_runner=self._fake_cmd,
            execvp_fn=self._fake_execvp,
            grp_getgrnam=self._fake_grp,
            pwd_getpwuid=lambda _u: types.SimpleNamespace(pw_name="mighn"),
            getuid_fn=lambda: 1000,
            getgroups_fn=lambda: list(self.active_gids),
            stderr=self.stderr,
        )

    def tearDown(self) -> None:
        from core import i18n

        self._init_i18n_patch.stop()
        i18n.set_language(self._prev_lang)
        self.tmp.cleanup()

    def _fake_grp(self, name: str) -> Any:
        if not self.group_exists or name != "wg-split":
            raise KeyError(name)
        return types.SimpleNamespace(gr_gid=987, gr_mem=list(self.group_members))

    def _fake_cmd(self, argv: list[str]) -> Any:
        self.cmd_calls.append(list(argv))
        if argv == ["ip", "-4", "route", "show", "table", "51825"]:
            return self.mod.SimpleCmdResult(0, self.nonroot_routes_51825, "")
        if argv == ["ip", "-4", "rule", "show"]:
            return self.mod.SimpleCmdResult(0, self.nonroot_ip4_rules, "")
        if argv[:2] == ["sudo", "-n"] and self.convenient_nft_present is not None:
            return self.mod.SimpleCmdResult(
                0,
                json.dumps(
                    {
                        "ok": True,
                        "command": "status",
                        "data": {
                            "nft_table_present": bool(self.convenient_nft_present),
                            "active_interfaces": list(self.status_active_ifaces),
                            "nft_meta": dict(self.status_nft_meta),
                            "split_routing_ok": self.status_split_routing_ok,
                        },
                    }
                ),
            )
        return self.mod.SimpleCmdResult(1, "", "")

    def _fake_execvp(self, file: str, argv: list[str]) -> None:
        self.exec_calls.append((file, list(argv)))

    def _enable_wg_iface(self, name: str = "proton-pl") -> None:
        d = self.sys_net / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "uevent").write_text(f"DEVTYPE=wireguard\nINTERFACE={name}\n", encoding="utf-8")

    def test_require_vpn_blocks_without_wg_and_blocks_on_missing_nft(self) -> None:
        # Brak interfejsu WG -> exit 77
        rc = self.mod.run_split_cli(["--require-vpn", "--", "firefox"], self.env)
        self.assertEqual(rc, 77)
        self.assertEqual(self.exec_calls, [])

        # WG jest UP, ale tryb wygodny zglasza nft_table_present=False -> exit 77
        self._enable_wg_iface()
        self.convenient_nft_present = False
        rc2 = self.mod.run_split_cli(["--require-vpn", "--", "firefox"], self.env)
        self.assertEqual(rc2, 77)
        self.assertEqual(self.exec_calls, [])

        # WG UP + nft_table_present=True -> przepuszcza z poprawnym shlex.join
        self.convenient_nft_present = True
        rc3 = self.mod.run_split_cli(
            ["--require-vpn", "--", "firefox", "--title", 'hello "world" test'],
            self.env,
        )
        self.assertEqual(rc3, 0)
        self.assertEqual(len(self.exec_calls), 1)
        file_arg, exec_argv = self.exec_calls[0]
        self.assertEqual(file_arg, "sg")
        self.assertEqual(exec_argv[:3], ["sg", "wg-split", "-c"])
        self.assertIn("exec firefox --title", exec_argv[3])
        self.assertIn('hello "world" test', exec_argv[3])

    def test_allow_without_vpn_passes_when_vpn_down(self) -> None:
        rc = self.mod.run_split_cli(["--allow-without-vpn", "--", "echo", "ok"], self.env)
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.exec_calls), 1)

    def test_default_fail_closed_without_flags(self) -> None:
        # Brak profili only_in_tunnel -> przepuszcza przy wylaczonym VPN
        (self.profiles_dir / "p1.json").write_text(json.dumps({"split_mode": "exclude"}), encoding="utf-8")
        rc_pass = self.mod.run_split_cli(["--", "echo", "ok"], self.env)
        self.assertEqual(rc_pass, 0)
        self.assertEqual(len(self.exec_calls), 1)

        # Profil z only_in_tunnel + brak WG -> blokuje (exit 77)
        self.exec_calls.clear()
        (self.profiles_dir / "p2.json").write_text(json.dumps({"split_mode": "only_in_tunnel"}), encoding="utf-8")
        rc_block = self.mod.run_split_cli(["--", "echo", "ok"], self.env)
        self.assertEqual(rc_block, 77)
        self.assertEqual(self.exec_calls, [])

    def test_syntax_errors_return_exit_2(self) -> None:
        bad_argvs = [
            [],
            ["firefox"],
            ["--require-vpn", "--"],
            ["--require-vpn", "--allow-without-vpn", "--", "firefox"],
            ["--unknown-flag", "--", "firefox"],
        ]
        for argv in bad_argvs:
            with self.subTest(argv=argv):
                rc = self.mod.run_split_cli(argv, self.env)
                self.assertEqual(rc, 2)

    def test_missing_group_or_relogin_required(self) -> None:
        self.group_exists = False
        rc1 = self.mod.run_split_cli(["--allow-without-vpn", "--", "echo", "ok"], self.env)
        self.assertEqual(rc1, 1)
        self.assertIn("Brak grupy systemowej", self.stderr.getvalue())

        self.stderr.truncate(0)
        self.stderr.seek(0)
        self.group_exists = True
        self.active_gids = [1000]  # jest w /etc/group, ale nie w biezacej sesji
        rc2 = self.mod.run_split_cli(["--allow-without-vpn", "--", "echo", "ok"], self.env)
        self.assertEqual(rc2, 1)
        self.assertIn("Przeloguj sesję XFCE", self.stderr.getvalue())

    def test_status_unknown_blocks_fail_closed(self) -> None:
        self._enable_wg_iface("proton-pl")
        self.convenient_nft_present = None  # np. tryb Polkit bez sudoers -> sudo -n rc=1
        rc = self.mod.run_split_cli(["--require-vpn", "--", "firefox"], self.env)
        self.assertEqual(rc, 77)
        self.assertEqual(self.exec_calls, [])

    def test_profiles_dir_permission_error_and_corrupt_json_fail_closed(self) -> None:
        # Uszkodzony JSON w profiles_dir bez flag -> fail-closed (exit 77 gdy brak WG)
        bad_json = self.profiles_dir / "broken.json"
        bad_json.write_text("{not-valid-json", encoding="utf-8")
        rc_corrupt = self.mod.run_split_cli(["--", "echo", "ok"], self.env)
        self.assertEqual(rc_corrupt, 77)
        self.assertEqual(self.exec_calls, [])
        bad_json.unlink()

        # Brak uprawnien odczytu profiles_dir -> fail-closed (exit 77 gdy brak WG)
        import os

        if os.geteuid() != 0:
            self.profiles_dir.chmod(0o000)
            try:
                rc_perm = self.mod.run_split_cli(["--", "echo", "ok"], self.env)
                self.assertEqual(rc_perm, 77)
                self.assertEqual(self.exec_calls, [])
            finally:
                self.profiles_dir.chmod(0o755)

    def test_mismatched_profile_or_incomplete_routing_blocks(self) -> None:
        self._enable_wg_iface("other-wg")
        self.convenient_nft_present = True
        self.status_active_ifaces = ["other-wg"]
        self.status_nft_meta = {"profile": "proton-pl", "mode": "only_in_tunnel"}
        self.status_split_routing_ok = True
        rc_mismatch = self.mod.run_split_cli(["--require-vpn", "--", "firefox"], self.env)
        self.assertEqual(rc_mismatch, 77)

        # Wlasciwy interfejs, ale tryb exclude zamiast only_in_tunnel -> blokada
        self._enable_wg_iface("proton-pl")
        self.status_active_ifaces = ["proton-pl"]
        self.status_nft_meta = {"profile": "proton-pl", "mode": "exclude"}
        rc_mode = self.mod.run_split_cli(["--require-vpn", "--", "firefox"], self.env)
        self.assertEqual(rc_mode, 77)

        # Wlasciwy tryb, ale split_routing_ok=False -> blokada
        self.status_nft_meta = {"profile": "proton-pl", "mode": "only_in_tunnel"}
        self.status_split_routing_ok = False
        rc_route = self.mod.run_split_cli(["--require-vpn", "--", "firefox"], self.env)
        self.assertEqual(rc_route, 77)

    def test_expect_mode_and_nonroot_status_json_fallback(self) -> None:
        # 1. Bez sudoers (convenient_nft_present=None), ale z /run/toxicvpn/status.json + ip route/rule bez roota
        self._enable_wg_iface("proton-pl")
        self.convenient_nft_present = None
        self.status_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "active_profile": "proton-pl",
                    "mode": "only_in_tunnel",
                    "nft_table_present": True,
                }
            ),
            encoding="utf-8",
        )
        rc_only_ok = self.mod.run_split_cli(["--expect-mode", "only_in_tunnel", "--", "firefox"], self.env)
        self.assertEqual(rc_only_ok, 0)
        self.assertEqual(len(self.exec_calls), 1)

        # --expect-mode exclude przy aktywnym only_in_tunnel -> kod 77
        self.exec_calls.clear()
        rc_ex_mismatch = self.mod.run_split_cli(["--expect-mode", "exclude", "--", "chromium"], self.env)
        self.assertEqual(rc_ex_mismatch, 77)
        self.assertEqual(self.exec_calls, [])

        # --expect-mode exclude przy aktywnym exclude (przez status.json) -> przepuszcza
        self.status_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "active_profile": "proton-pl",
                    "mode": "exclude",
                    "nft_table_present": True,
                }
            ),
            encoding="utf-8",
        )
        rc_ex_ok = self.mod.run_split_cli(["--expect-mode", "exclude", "--", "chromium"], self.env)
        self.assertEqual(rc_ex_ok, 0)
        self.assertEqual(len(self.exec_calls), 1)

        # --expect-mode exclude przy aktywnym off -> kod 77
        self.exec_calls.clear()
        self.status_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "active_profile": "proton-pl",
                    "mode": "off",
                    "nft_table_present": True,
                }
            ),
            encoding="utf-8",
        )
        rc_ex_off = self.mod.run_split_cli(["--expect-mode", "exclude", "--", "chromium"], self.env)
        self.assertEqual(rc_ex_off, 77)

        # Brak aktywnego WG: --expect-mode exclude przepuszcza tylko jesli istnieje profil w trybie exclude
        (self.sys_net / "proton-pl" / "uevent").unlink()
        (self.profiles_dir / "p1.json").write_text(json.dumps({"split_mode": "only_in_tunnel"}), encoding="utf-8")
        rc_inact_bad = self.mod.run_split_cli(["--expect-mode", "exclude", "--", "chromium"], self.env)
        self.assertEqual(rc_inact_bad, 77)

        (self.profiles_dir / "p2.json").write_text(json.dumps({"split_mode": "exclude"}), encoding="utf-8")
        rc_inact_ok = self.mod.run_split_cli(["--expect-mode", "exclude", "--", "chromium"], self.env)
        self.assertEqual(rc_inact_ok, 0)


if __name__ == "__main__":
    unittest.main()
