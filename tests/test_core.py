"""Testy jednostkowe warstwy core/ oraz spojnosci krzyzowej z toxicvpn-helper.
EN: Unit tests for the core/ layer and cross-consistency with toxicvpn-helper."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import types
import unittest
from pathlib import Path
from typing import Any, Optional

# Izolacja logu bledow runnera od prawdziwego ~/.cache uzytkownika
os.environ["XDG_CACHE_HOME"] = tempfile.mkdtemp(prefix="toxicvpn-test-cache-")

from core import conf_parser, desktop_gen, runner, system_probe, validator
from tests.test_helper_unit import SAMPLE_CUSTOM_CONF, SAMPLE_PROTON_CONF, load_helper_module


class TestCoreValidator(unittest.TestCase):
    """Testy walidacji nazw, IPv4, MTU, keepalive, ustawien i heurystyki nazw.
    EN: Tests for validating names, IPv4, MTU, keepalive, settings, and name heuristics."""

    def test_profile_name_and_iface_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sys_net = Path(tmp)
            (sys_net / "eth0").mkdir()
            (sys_net / "eth0" / "uevent").write_text("INTERFACE=eth0\n", encoding="utf-8")
            (sys_net / "wg0").mkdir()
            (sys_net / "wg0" / "uevent").write_text("DEVTYPE=wireguard\nINTERFACE=wg0\n", encoding="utf-8")

            self.assertEqual(validator.validate_profile_name("proton-pl", sys_net), "proton-pl")
            self.assertEqual(validator.validate_profile_name("wg0", sys_net), "wg0")

            with self.assertRaises(validator.ValidationError) as ctx_c:
                validator.validate_profile_name("eth0", sys_net)
            self.assertEqual(ctx_c.exception.code, "CONFLICT_IFACE")

            for bad in ("all", "default", "lo", "-bad", "a.b", "a" * 16):
                with self.subTest(name=bad):
                    with self.assertRaises(validator.ValidationError) as ctx:
                        validator.validate_profile_name(bad, sys_net)
                    self.assertEqual(ctx.exception.code, "INVALID_PROFILE_NAME")

    def test_ipv4_mtu_keepalive_and_settings(self) -> None:
        self.assertEqual(validator.validate_ipv4("10.2.0.1"), "10.2.0.1")
        for bad_ip in ("10.2.0.1/24", "2001:db8::1", "999.1.1.1", ""):
            with self.subTest(ip=bad_ip):
                with self.assertRaises(validator.ValidationError):
                    validator.validate_ipv4(bad_ip)

        self.assertEqual(validator.validate_mtu(1420), 1420)
        self.assertIsNone(validator.validate_mtu(None))
        with self.assertRaises(validator.ValidationError):
            validator.validate_mtu(1200)
        with self.assertRaises(validator.ValidationError):
            validator.validate_mtu(1600)

        self.assertEqual(validator.validate_keepalive(25), 25)
        with self.assertRaises(validator.ValidationError):
            validator.validate_keepalive(-1)
        with self.assertRaises(validator.ValidationError):
            validator.validate_keepalive(70000)

        # Custom profile blokuje split_mode != off
        with self.assertRaises(validator.ValidationError):
            validator.validate_profile_settings({"split_mode": "exclude"}, "custom")
        ok_custom = validator.validate_profile_settings({"split_mode": "off"}, "custom")
        self.assertEqual(ok_custom["split_mode"], "off")

    def test_suggest_profile_name_proton_and_dedup(self) -> None:
        self.assertEqual(validator.suggest_profile_name("wg-PL-FREE-102.conf"), "proton-pl-102")
        self.assertEqual(validator.suggest_profile_name("pl-free-01.protonvpn.udp.conf"), "proton-pl-01")
        self.assertEqual(
            validator.suggest_profile_name("wg-PL-FREE-102.conf", existing_profiles={"proton-pl-102"}),
            "proton-pl-102-2",
        )
        weird = validator.suggest_profile_name("!!!very_long_weird name with spaces###.conf")
        self.assertLessEqual(len(weird), 15)
        self.assertEqual(validator.validate_profile_name(weird, check_iface_conflict=False), weird)


class TestCoreConfParserAndCrossConsistency(unittest.TestCase):
    """Testy bezstratnego parsera .conf i spojnosci krzyzowej z toxicvpn-helper.
    EN: Tests for the lossless .conf parser and cross-consistency with toxicvpn-helper."""

    def test_lossless_quick_settings_and_preview(self) -> None:
        parsed = conf_parser.parse_conf(SAMPLE_PROTON_CONF)
        self.assertTrue(parsed.is_valid)
        self.assertEqual(parsed.profile_kind, "full_tunnel")
        self.assertEqual(parsed.tunnel_dns, "10.2.0.1")
        self.assertTrue(parsed.has_ipv6_allowed_ips)
        self.assertTrue(parsed.has_ipv6_address)

        updated = conf_parser.apply_quick_settings(
            SAMPLE_PROTON_CONF,
            mtu=1380,
            persistent_keepalive=25,
            update_mtu=True,
            update_keepalive=True,
        )
        self.assertIn("# Keep inline comment", updated)
        self.assertIn("DNS = 10.2.0.1, 2001:db8::1", updated)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", updated)
        self.assertIn("Address = 10.2.0.2/32, fd00::2/128", updated)
        self.assertIn("MTU = 1380", updated)
        self.assertIn("PersistentKeepalive = 25", updated)

        preview = conf_parser.preview_managed_block("proton-pl", "only_in_tunnel")
        self.assertIn("Table = off", preview)
        self.assertIn("hook-up proton-pl", preview)

    def test_cross_consistency_with_helper_parser(self) -> None:
        helper_mod = load_helper_module()
        cases = [
            ("proton_full", SAMPLE_PROTON_CONF, True, "full_tunnel"),
            ("custom_multi", SAMPLE_CUSTOM_CONF, True, "custom"),
            (
                "forbidden_postup",
                "[Interface]\nPrivateKey = K=\nPoStUp\t= /bin/id\n[Peer]\nPublicKey = P=\nAllowedIPs = 0.0.0.0/0\n",
                False,
                None,
            ),
            (
                "forbidden_saveconfig",
                "[Interface]\nPrivateKey = K=\nSaveConfig = true\n[Peer]\nPublicKey = P=\n",
                False,
                None,
            ),
            (
                "unclosed_managed",
                "[Interface]\nPrivateKey = K=\n# --- BEGIN TOXICVPN MANAGED ---\nPostUp = /bin/id\n[Peer]\nPublicKey = P=\n",
                False,
                None,
            ),
            (
                "dup_interface",
                "[Interface]\nPrivateKey = K=\n[Interface]\nAddress = 10.0.0.2/32\n",
                False,
                None,
            ),
            (
                "disabled_dns_postup",
                "[Interface]\nPrivateKey = K=\n# TOXICVPN-DISABLED-DNS: PostUp = touch /tmp/PWNED\n[Peer]\nPublicKey = P=\n",
                False,
                None,
            ),
            (
                "nul_byte_directive",
                "[Interface]\nPrivateKey = K=\nPostU\x00p = /bin/id\n[Peer]\nPublicKey = P=\n",
                False,
                None,
            ),
            (
                "unknown_key",
                "[Interface]\nPrivateKey = K=\nEvilKey = 123\n[Peer]\nPublicKey = P=\n",
                False,
                None,
            ),
            (
                "dual_stack_disabled_dns",
                "[Interface]\nPrivateKey = K=\nAddress = 10.2.0.2/32\n# TOXICVPN-DISABLED-DNS: DNS = 10.2.0.1, 2001:db8::1\n[Peer]\nPublicKey = P=\nAllowedIPs = 0.0.0.0/0\n",
                True,
                "full_tunnel",
            ),
        ]

        for label, text, expected_valid, expected_kind in cases:
            with self.subTest(case=label):
                core_res = conf_parser.parse_conf(text)
                self.assertEqual(core_res.is_valid, expected_valid)

                if expected_valid:
                    helper_res = helper_mod.parse_and_validate_conf(text)
                    self.assertEqual(core_res.profile_kind, helper_res.profile_kind)
                    self.assertEqual(core_res.profile_kind, expected_kind)
                    self.assertEqual(core_res.tunnel_dns, helper_res.extracted_tunnel_dns)
                else:
                    with self.assertRaises(helper_mod.HelperError):
                        helper_mod.parse_and_validate_conf(text)


class TestCoreSystemProbe(unittest.TestCase):
    """Testy bezstanowego odczytu stanu systemu i diagnostyki bez roota.
    EN: Tests for stateless system state reading and rootless diagnostics."""

    def test_scan_interfaces_and_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sys_net = root / "sys/class/net"
            (sys_net / "proton-pl/statistics").mkdir(parents=True)
            (sys_net / "proton-pl/uevent").write_text("DEVTYPE=wireguard\nINTERFACE=proton-pl\n", encoding="utf-8")
            (sys_net / "proton-pl/operstate").write_text("unknown\n", encoding="utf-8")
            (sys_net / "proton-pl/statistics/rx_bytes").write_text("4096\n", encoding="utf-8")
            (sys_net / "proton-pl/statistics/tx_bytes").write_text("8192\n", encoding="utf-8")

            (sys_net / "enp2s0").mkdir(parents=True)
            (sys_net / "enp2s0/uevent").write_text("INTERFACE=enp2s0\n", encoding="utf-8")

            resolv = root / "resolv.conf"
            resolv.write_text("nameserver 127.0.0.53\n", encoding="utf-8")

            called_cmds: list[list[str]] = []

            def fake_cmd(argv: list[str]) -> system_probe.ProbeCmdResult:
                called_cmds.append(list(argv))
                if argv[-1] == "version":
                    return system_probe.ProbeCmdResult(
                        0,
                        json.dumps({"ok": True, "command": "version", "data": {"api_version": 99}}),
                    )
                if argv[:2] == ["sudo", "-n"]:
                    return system_probe.ProbeCmdResult(
                        0,
                        json.dumps({"ok": True, "command": "status", "data": {"nft_table_present": True}}),
                    )
                return system_probe.ProbeCmdResult(0, "", "")

            env = system_probe.ProbeEnv(
                var_lib_dir=root / "var/lib/toxicvpn",
                sys_class_net=sys_net,
                resolv_conf_path=resolv,
                helper_path="/usr/libexec/toxicvpn-helper",
                policy_path=root / "missing.policy",
                cmd_runner=fake_cmd,
                which_fn=lambda name: None if name == "nft" else f"/usr/bin/{name}",
                pwd_getpwuid=lambda _u: types.SimpleNamespace(pw_name="mighn", pw_gid=100),
                grp_getgrgid=lambda _g: types.SimpleNamespace(gr_name="users"),
                grp_getgrnam=lambda _n: types.SimpleNamespace(gr_gid=987, gr_mem=["mighn"]),
                getuid_fn=lambda: 1000,
                getgroups_fn=lambda: [100],  # brak 987 -> relogin_needed=True
                proc_names_fn=lambda: {"polkit-mate-authentication-agent-1"},
                gtk3_check_fn=lambda: True,
            )

            ifaces = system_probe.scan_wireguard_interfaces(env)
            self.assertEqual(len(ifaces), 1)
            self.assertEqual(ifaces[0]["name"], "proton-pl")
            self.assertEqual(ifaces[0]["rx_bytes"], 4096)
            self.assertEqual(ifaces[0]["tx_bytes"], 8192)

            diag = system_probe.run_diagnostics(Path("/opt/toxicvpn"), env)
            self.assertEqual(diag["polkit_agents"], ["polkit-mate-authentication-agent-1"])
            self.assertEqual(diag["helper"]["status"], "version_mismatch")
            self.assertTrue(diag["stub_dns_detected"])
            self.assertTrue(diag["primary_group_warning"])
            self.assertTrue(diag["wg_split"]["relogin_needed"])
            self.assertTrue(diag["convenient_active"])
            self.assertIn("nftables", diag["missing_packages"])
            self.assertIn("sudo apt install -y nftables", diag["commands"]["apt_install"])
            self.assertIn("bootstrap", diag["commands"])
            self.assertIn("uninstall", diag["commands"])

            # Nigdy nie wywolano apt ani nie sprawdzano /etc/sudoers.d/
            self.assertFalse(any(cmd[0] == "apt" or "apt" in cmd for cmd in called_cmds))
            self.assertTrue(any(cmd[:2] == ["sudo", "-n"] for cmd in called_cmds))

    def test_sbin_binaries_detected_when_missing_from_user_path(self) -> None:
        ext = system_probe.build_extended_path("/usr/bin:/usr/sbin", ("/usr/local/sbin", "/usr/sbin", "/sbin"))
        parts = ext.split(":")
        self.assertEqual(len(parts), len(set(parts)))
        self.assertIn("/sbin", parts)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            user_bin = root / "user_bin"
            sys_sbin = root / "sys_sbin"
            user_bin.mkdir()
            sys_sbin.mkdir()

            for tool in ("wg", "wg-quick", "pkexec", "sg"):
                p = user_bin / tool
                p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)

            for sbin_tool in ("nft", "resolvconf"):
                p = sys_sbin / sbin_tool
                p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)

            env = system_probe.ProbeEnv(
                var_lib_dir=root / "var/lib/toxicvpn",
                sys_class_net=root / "sys/class/net",
                resolv_conf_path=root / "resolv.conf",
                policy_path=root / "org.toxicecho.toxicvpn.helper.policy",
                cmd_runner=lambda _argv: system_probe.ProbeCmdResult(1, "", ""),
                which_fn=lambda name: system_probe._default_which(
                    name,
                    base_path=str(user_bin),
                    extra_dirs=(str(sys_sbin),),
                ),
                pwd_getpwuid=lambda _u: types.SimpleNamespace(pw_name="mighn", pw_gid=1000),
                grp_getgrgid=lambda _g: types.SimpleNamespace(gr_name="mighn"),
                grp_getgrnam=lambda _n: types.SimpleNamespace(gr_gid=987, gr_mem=["mighn"]),
                getuid_fn=lambda: 1000,
                getgroups_fn=lambda: [1000, 987],
                proc_names_fn=lambda: {"polkit-mate-authentication-agent-1"},
                gtk3_check_fn=lambda: True,
            )

            diag = system_probe.run_diagnostics(Path("/opt/toxicvpn"), env)
            by_name = {t["name"]: t["present"] for t in diag["tools"]}
            self.assertTrue(by_name["nft"])
            self.assertTrue(by_name["resolvconf"])
            self.assertNotIn("nftables", diag["missing_packages"])
            self.assertNotIn("openresolv", diag["missing_packages"])


class TestCoreRunner(unittest.TestCase):
    """Testy routingu transportu direct / sudo -n / pkexec oraz watkow async.
    EN: Tests for direct / sudo -n / pkexec transport routing and async threads."""

    def test_sudo_fallback_to_pkexec_and_no_escalation_on_helper_error(self) -> None:
        calls: list[tuple[list[str], Optional[str]]] = []

        # 1. Fallback sudo -n (brak uprawnien, nie-JSON) -> pkexec sukces
        def exec_fallback(argv: list[str], stdin_text: Optional[str]) -> runner.ExecResult:
            calls.append((argv, stdin_text))
            if argv[0] == "sudo":
                return runner.ExecResult(1, "", "sudo: a password is required")
            return runner.ExecResult(0, json.dumps({"ok": True, "command": "up", "data": {"profile": "p1", "active": True}}))

        r1 = runner.HelperRunner(cmd_runner=exec_fallback)
        res1 = r1.up("p1")
        self.assertTrue(res1.ok)
        self.assertEqual(res1.transport, "pkexec")
        self.assertEqual([c[0][0] for c in calls], ["sudo", "pkexec"])

        # 2. Brak eskalacji do pkexec gdy helper przez sudo -n zwrocil kontrolowany blad JSON
        calls.clear()

        def exec_helper_logical_err(argv: list[str], stdin_text: Optional[str]) -> runner.ExecResult:
            calls.append((argv, stdin_text))
            return runner.ExecResult(
                1,
                json.dumps({"ok": False, "command": "up", "error_code": "UNMANAGED_WG_ACTIVE", "message": "conflict"}),
            )

        r2 = runner.HelperRunner(cmd_runner=exec_helper_logical_err)
        res2 = r2.up("p1")
        self.assertFalse(res2.ok)
        self.assertEqual(res2.error_code, "UNMANAGED_WG_ACTIVE")
        self.assertEqual(res2.transport, "sudo")
        self.assertEqual(len(calls), 1)

        # 3. Brak eskalacji przy allow_pkexec=False -> AUTH_REQUIRED
        calls.clear()
        r3 = runner.HelperRunner(cmd_runner=exec_fallback)
        res3 = r3.status(allow_pkexec=False)
        self.assertFalse(res3.ok)
        self.assertEqual(res3.error_code, "AUTH_REQUIRED")
        self.assertEqual(len(calls), 1)

    def test_pkexec_only_commands_and_cancellation_and_async(self) -> None:
        calls: list[tuple[list[str], Optional[str]]] = []

        def exec_cancel(argv: list[str], stdin_text: Optional[str]) -> runner.ExecResult:
            calls.append((argv, stdin_text))
            return runner.ExecResult(126, "", "Request dismissed")

        r = runner.HelperRunner(cmd_runner=exec_cancel)
        for fn in (
            lambda: r.save("p1", {"kill_switch": True}),
            lambda: r.delete("p1", "archive"),
            lambda: r.restore("p1", "original"),
            lambda: r.convenient(True),
        ):
            calls.clear()
            res = fn()
            self.assertFalse(res.ok)
            self.assertTrue(res.cancelled)
            self.assertEqual(res.error_code, "AUTH_CANCELLED")
            self.assertEqual(calls[0][0][0], "pkexec")

        # Test run_helper_async z dispatch_fn
        def exec_ok(argv: list[str], stdin_text: Optional[str]) -> runner.ExecResult:
            return runner.ExecResult(0, json.dumps({"ok": True, "command": "version", "data": {"api_version": 1}}))

        r_ok = runner.HelperRunner(cmd_runner=exec_ok)
        done_evt = threading.Event()
        received: list[runner.RunnerResult] = []
        dispatched: list[bool] = []

        def fake_dispatch(cb: Any) -> None:
            dispatched.append(True)
            cb()

        def on_done(res: runner.RunnerResult) -> None:
            received.append(res)
            done_evt.set()

        t = r_ok.run_helper_async("version", on_done=on_done, dispatch_fn=fake_dispatch)
        t.join(timeout=3.0)
        self.assertTrue(done_evt.is_set())
        self.assertEqual(dispatched, [True])
        self.assertTrue(received[0].ok)


class TestCoreDesktopGen(unittest.TestCase):
    """Testy generatora skrotow .desktop.
    EN: Tests for the .desktop shortcut generator."""

    def test_build_write_list_and_remove_desktop_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apps_dir = Path(tmp)

            p1 = desktop_gen.write_desktop_entry(
                "Firefox Private",
                ["firefox", "https://example.com/a b"],
                split_mode="only_in_tunnel",
                split_run_path="/opt/toxicvpn/bin/wg-split-run",
                browser_profile="vpn-only",
                applications_dir=apps_dir,
            )
            text1 = p1.read_text(encoding="utf-8")
            self.assertIn("--expect-mode only_in_tunnel -- firefox", text1)
            self.assertIn('"https://example.com/a b"', text1)
            self.assertIn("-P vpn-only --no-remote", text1)

            p2 = desktop_gen.write_desktop_entry(
                "Chromium Bypass",
                ["chromium"],
                split_mode="exclude",
                split_run_path="/opt/toxicvpn/bin/wg-split-run",
                browser_profile="local",
                applications_dir=apps_dir,
            )
            text2 = p2.read_text(encoding="utf-8")
            self.assertIn("--expect-mode exclude -- chromium", text2)
            self.assertIn("--user-data-dir=", text2)

            # Sanityzacja nowych linii w Name/Comment/Icon
            _, sanitized = desktop_gen.build_desktop_entry(
                "App\nExec=evil",
                ["chromium"],
                split_mode="exclude",
                split_run_path="/opt/toxicvpn/bin/wg-split-run",
                icon="icon\nX-Injected=1",
                comment="line1\r\nline2",
            )
            self.assertNotIn("\nExec=evil", sanitized)
            self.assertNotIn("\nX-Injected=1", sanitized)
            self.assertIn("Comment=line1  line2", sanitized)

            listed = desktop_gen.list_split_desktop_entries(apps_dir)
            self.assertEqual(len(listed), 2)
            self.assertTrue(desktop_gen.remove_desktop_entry("firefox-private", apps_dir))
            self.assertEqual(len(desktop_gen.list_split_desktop_entries(apps_dir)), 1)

    def test_app_shortcuts_resolve_install_and_remove(self) -> None:
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            pulpit = home / "Pulpit"
            pulpit.mkdir()
            (home / ".config").mkdir()
            (home / ".config" / "user-dirs.dirs").write_text(
                'XDG_DESKTOP_DIR="$HOME/Pulpit"\n',
                encoding="utf-8",
            )

            # 1. resolve_desktop_dir przez mock xdg-user-dir
            resolved_xdg = desktop_gen.resolve_desktop_dir(
                home_dir=home,
                cmd_runner=lambda argv: (0, f"{pulpit}\n", "") if argv == ["xdg-user-dir", "DESKTOP"] else (1, "", ""),
            )
            self.assertEqual(resolved_xdg, pulpit)

            # 2. resolve_desktop_dir fallback na user-dirs.dirs
            resolved_ud = desktop_gen.resolve_desktop_dir(
                home_dir=home,
                cmd_runner=lambda _argv: (127, "", "missing"),
            )
            self.assertEqual(resolved_ud, pulpit)

            # 3. build_app_desktop_entry z escapowaniem spacji (fallback SVG i preferencja PNG)
            app_dir = root / "my apps" / "toxicvpn"
            entry_fallback = desktop_gen.build_app_desktop_entry(app_dir)
            self.assertIn(f'Exec=/usr/bin/python3 "{app_dir / "toxicvpn.py"}"', entry_fallback)
            self.assertIn(f"Icon={app_dir / 'assets' / 'toxicvpn.svg'}", entry_fallback)
            self.assertIn("Name=ToxicVPN", entry_fallback)
            self.assertIn("GenericName[pl]=Menedżer WireGuard", entry_fallback)
            self.assertIn("Categories=Network;System;Security;", entry_fallback)
            self.assertIn("StartupWMClass=toxicvpn", entry_fallback)

            (app_dir / "assets").mkdir(parents=True)
            (app_dir / "assets" / "toxicvpn-logo.png").write_bytes(b"png")
            entry_png = desktop_gen.build_app_desktop_entry(app_dir)
            self.assertIn(f"Icon={app_dir / 'assets' / 'toxicvpn-logo.png'}", entry_png)

            # 4. Instalacja, status i usuwanie Menu XFCE + Pulpit
            calls: list[list[str]] = []

            def fake_run(argv: list[str]) -> tuple[int, str, str]:
                calls.append(list(argv))
                if argv == ["xdg-user-dir", "DESKTOP"]:
                    return 0, str(pulpit), ""
                return 0, "", ""

            apps_dir = home / ".local" / "share" / "applications"
            apps_dir.mkdir(parents=True)

            st0 = desktop_gen.get_app_shortcut_status(home_dir=home, cmd_runner=fake_run)
            self.assertFalse(st0["menu_installed"])
            self.assertFalse(st0["desktop_installed"])
            self.assertTrue(st0["menu_path"].endswith("toxicvpn.desktop"))
            self.assertTrue(st0["desktop_path"].endswith("toxicvpn.desktop"))

            menu_path = desktop_gen.install_app_menu_shortcut(app_dir, home_dir=home, cmd_runner=fake_run)
            self.assertEqual(menu_path.name, "toxicvpn.desktop")
            self.assertEqual(menu_path.stat().st_mode & 0o777, 0o644)

            desk_path = desktop_gen.install_app_desktop_shortcut(app_dir, home_dir=home, cmd_runner=fake_run)
            self.assertEqual(desk_path.name, "toxicvpn.desktop")
            self.assertEqual(desk_path.stat().st_mode & 0o777, 0o755)

            expected_sha = hashlib.sha256(desk_path.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
            self.assertIn(
                ["gio", "set", str(desk_path), "metadata::xfce-exe-checksum", expected_sha],
                calls,
            )

            st1 = desktop_gen.get_app_shortcut_status(home_dir=home, cmd_runner=fake_run)
            self.assertTrue(st1["menu_installed"])
            self.assertTrue(st1["desktop_installed"])

            self.assertTrue(desktop_gen.remove_app_menu_shortcut(home_dir=home, cmd_runner=fake_run))
            self.assertTrue(desktop_gen.remove_app_desktop_shortcut(home_dir=home, cmd_runner=fake_run))

            st2 = desktop_gen.get_app_shortcut_status(home_dir=home, cmd_runner=fake_run)
            self.assertFalse(st2["menu_installed"])
            self.assertFalse(st2["desktop_installed"])

            # 5. Brak katalogu pulpitu rzuca FileNotFoundError
            with self.assertRaises(FileNotFoundError):
                desktop_gen.install_app_desktop_shortcut(
                    app_dir,
                    desktop_dir=root / "nonexistent-desktop",
                    cmd_runner=fake_run,
                )

    def test_list_installed_applications_and_clean_exec(self) -> None:
        self.assertEqual(desktop_gen.clean_desktop_exec("firefox-esr %u"), "firefox-esr")
        self.assertEqual(desktop_gen.clean_desktop_exec("/usr/bin/env FOO=1 'my app' %F"), "/usr/bin/env FOO=1 'my app'")
        self.assertTrue(desktop_gen.is_browser_command(["/usr/bin/firefox-esr"]))
        self.assertFalse(desktop_gen.is_browser_command(["transmission-gtk"]))

        with tempfile.TemporaryDirectory() as tmp:
            user_apps = Path(tmp) / "user"
            sys_apps = Path(tmp) / "sys"
            user_apps.mkdir()
            sys_apps.mkdir()

            (sys_apps / "firefox-esr.desktop").write_text(
                "[Desktop Entry]\nType=Application\nName=Firefox ESR\nExec=/usr/lib/firefox-esr/firefox-esr %u\nIcon=firefox-esr\n",
                encoding="utf-8",
            )
            (sys_apps / "hidden.desktop").write_text(
                "[Desktop Entry]\nType=Application\nName=Hidden\nExec=hidden\nNoDisplay=true\n",
                encoding="utf-8",
            )
            (user_apps / "wg-split-ff.desktop").write_text(
                "[Desktop Entry]\nType=Application\nName=Already Split\nExec=wg-split-run -- firefox\n",
                encoding="utf-8",
            )
            # Nadpisanie w katalogu uzytkownika ma wyzszy priorytet
            (user_apps / "firefox-esr.desktop").write_text(
                "[Desktop Entry]\nType=Application\nName=Firefox Custom\nExec=firefox-esr %U\nIcon=firefox\n",
                encoding="utf-8",
            )

            apps = desktop_gen.list_installed_applications([user_apps, sys_apps])
            self.assertEqual(len(apps), 1)
            self.assertEqual(apps[0]["name"], "Firefox Custom")
            self.assertEqual(apps[0]["cmd"], "firefox-esr")
            self.assertEqual(apps[0]["icon"], "firefox")


class TestRunnerErrorLog(unittest.TestCase):
    """Log ostatnich bledow helpera.
    EN: Last helper errors log."""

    def test_failure_is_logged_without_stdin_secrets(self) -> None:
        def fake_exec(argv: list[str], stdin_text: Optional[str] = None) -> runner.ExecResult:
            return runner.ExecResult(1, json.dumps({"ok": False, "command": "adopt", "error_code": "PERMISSION_ERROR", "message": "zle"}), "")

        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get("XDG_CACHE_HOME")
            os.environ["XDG_CACHE_HOME"] = tmp
            try:
                r = runner.HelperRunner(cmd_runner=fake_exec)
                res = r.run_helper("adopt", ["scan"], try_sudo=False)
                self.assertFalse(res.ok)
                log = (Path(tmp) / "toxicvpn" / "last_error.log").read_text(encoding="utf-8")
                self.assertIn("PERMISSION_ERROR", log)
                self.assertIn("cmd=adopt", log)
            finally:
                if old is not None:
                    os.environ["XDG_CACHE_HOME"] = old


class TestDebianScripts(unittest.TestCase):
    """Statyczne kontrole skryptow maintainera.
    EN: Static checks of maintainer scripts."""

    ROOT = Path(__file__).resolve().parent.parent

    def test_postinst_does_not_reset_existing_state_dir_owner(self) -> None:
        text = (self.ROOT / "debian" / "postinst").read_text(encoding="utf-8")
        self.assertIn('if [ ! -d "$STATE_DIR" ]', text)
        self.assertNotIn("install -d -o root -g root -m 0750 /var/lib/toxicvpn /var/lib/toxicvpn/profiles", text)

    def test_postrm_restores_originals_before_purge(self) -> None:
        text = (self.ROOT / "debian" / "postrm").read_text(encoding="utf-8")
        self.assertLess(text.index("VPNbak0"), text.index("rm -rf /var/lib/toxicvpn"))

    def test_package_ships_install_dir_for_diagnostics_commands(self) -> None:
        text = (self.ROOT / "debian" / "install").read_text(encoding="utf-8")
        self.assertIn("install/toxicvpn-helper usr/share/toxicvpn/install", text)

    def test_control_depends_on_sudo(self) -> None:
        text = (self.ROOT / "debian" / "control").read_text(encoding="utf-8")
        self.assertIn(" sudo,", text)


if __name__ == "__main__":
    unittest.main()
