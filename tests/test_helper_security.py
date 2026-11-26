"""Negatywne testy bezpieczenstwa dla install/wg-gui-helper."""

from __future__ import annotations

import json
import os
import stat
import types
import unittest

from tests.test_helper_unit import HelperTestBase, SAMPLE_PROTON_CONF


class TestHelperSecurity(HelperTestBase):
    """Weryfikuje niezmienniki bezpieczenstwa wg-gui-helper."""

    def test_01_fake_unclosed_nested_or_duplicate_managed_blocks_rejected(self) -> None:
        payloads = [
            # Niedomkniety blok ukrywajacy PostUp
            """[Interface]
PrivateKey = K1=
Address = 10.2.0.2/32
# --- BEGIN WG-GUI MANAGED ---
PostUp = /bin/sh -c id
[Peer]
PublicKey = P1=
AllowedIPs = 0.0.0.0/0
""",
            # Odwrocony znacznik END bez BEGIN
            """[Interface]
PrivateKey = K1=
Address = 10.2.0.2/32
# --- END WG-GUI MANAGED ---
[Peer]
PublicKey = P1=
AllowedIPs = 0.0.0.0/0
""",
            # Zagniezdzony BEGIN
            """[Interface]
PrivateKey = K1=
Address = 10.2.0.2/32
# --- BEGIN WG-GUI MANAGED ---
# --- BEGIN WG-GUI MANAGED ---
PostUp = /bin/sh -c id
# --- END WG-GUI MANAGED ---
[Peer]
PublicKey = P1=
AllowedIPs = 0.0.0.0/0
""",
            # Dwa osobne bloki MANAGED
            """[Interface]
PrivateKey = K1=
Address = 10.2.0.2/32
# --- BEGIN WG-GUI MANAGED ---
# --- END WG-GUI MANAGED ---
# --- BEGIN WG-GUI MANAGED ---
PostUp = /bin/sh -c id
# --- END WG-GUI MANAGED ---
[Peer]
PublicKey = P1=
AllowedIPs = 0.0.0.0/0
""",
        ]
        for idx, bad_conf in enumerate(payloads):
            with self.subTest(case=idx):
                rc, resp = self.helper.dispatch(
                    ["save", f"badblk{idx}"],
                    json.dumps({"is_import": True, "conf_text": bad_conf}),
                )
                self.assertNotEqual(rc, 0)
                self.assertEqual(resp["error_code"], "FORBIDDEN_DIRECTIVE")

    def test_02_forbidden_directives_case_and_whitespace_and_dup_interface(self) -> None:
        forbidden_lines = [
            "pOsTuP   = /bin/sh -c id",
            "SaveConfig\t=\ttrue",
            "PreUp=/bin/true",
            "PreDown = /bin/true",
            "PostDown = /bin/true",
            "Table = 1",
            "FwMark = 0x1",
        ]
        for idx, fline in enumerate(forbidden_lines):
            conf = f"[Interface]\nPrivateKey = K=\nAddress = 10.2.0.2/32\n{fline}\n[Peer]\nPublicKey = P=\nAllowedIPs = 0.0.0.0/0\n"
            with self.subTest(directive=fline):
                rc, resp = self.helper.dispatch(
                    ["save", f"forb{idx}"],
                    json.dumps({"is_import": True, "conf_text": conf}),
                )
                self.assertNotEqual(rc, 0)
                self.assertEqual(resp["error_code"], "FORBIDDEN_DIRECTIVE")

        dup_iface = "[Interface]\nPrivateKey = K=\n[Interface]\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = P=\n"
        rc_dup, resp_dup = self.helper.dispatch(
            ["save", "dupif"],
            json.dumps({"is_import": True, "conf_text": dup_iface}),
        )
        self.assertNotEqual(rc_dup, 0)
        self.assertEqual(resp_dup["error_code"], "INVALID_ARGS")

    def test_03_dangerous_profile_names_and_non_wg_iface_conflict(self) -> None:
        bad_names = ["all", "default", "lo", "tunl0", "-flag", "a.b", "../etc", "a/b", "a" * 16]
        for bad in bad_names:
            with self.subTest(profile=bad):
                rc, resp = self.helper.dispatch(
                    ["save", bad],
                    json.dumps({"is_import": True, "conf_text": SAMPLE_PROTON_CONF}),
                )
                self.assertNotEqual(rc, 0)
                self.assertEqual(resp["error_code"], "INVALID_PROFILE_NAME")

        self._add_sys_iface("eth0", is_wg=False)
        rc_c, resp_c = self.helper.dispatch(
            ["save", "eth0"],
            json.dumps({"is_import": True, "conf_text": SAMPLE_PROTON_CONF}),
        )
        self.assertNotEqual(rc_c, 0)
        self.assertEqual(resp_c["error_code"], "CONFLICT_IFACE")

    def test_04_symlinks_and_bad_ownership_or_mode_rejected(self) -> None:
        self.env.wg_dir.mkdir(parents=True, exist_ok=True)
        real_secret = self.root / "outside.conf"
        real_secret.write_text(SAMPLE_PROTON_CONF, encoding="utf-8")
        sym = self.env.wg_dir / "symprof.conf"
        os.symlink(str(real_secret), str(sym))

        # O_NOFOLLOW odrzuca symlink
        rc_sym, resp_sym = self.helper.dispatch(
            ["adopt", "import", "symprof"],
            json.dumps({"source_filename": "symprof.conf"}),
        )
        self.assertNotEqual(rc_sym, 0)
        self.assertEqual(resp_sym["error_code"], "PERMISSION_ERROR")

        # Test sciezki z check_root_owner=True i mockowanym fstat (uid != 0, mode 0644, 0666)
        regular = self.env.wg_dir / "reg.conf"
        regular.write_text(SAMPLE_PROTON_CONF, encoding="utf-8")
        self.env.check_root_owner = True

        bad_stats = [
            types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000, st_gid=0),
            types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=1000),
            types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0),
            types.SimpleNamespace(st_mode=stat.S_IFREG | 0o666, st_uid=0, st_gid=0),
        ]
        for idx, fake_st in enumerate(bad_stats):
            with self.subTest(fstat_case=idx):
                self.env.fstat_fn = lambda _fd, st=fake_st: st
                with self.assertRaises(self.mod.HelperError) as ctx:
                    self.mod.safe_read_root_file(regular, self.env)
                self.assertEqual(ctx.exception.error_code, "PERMISSION_ERROR")

    def test_05_path_traversal_in_adopt_import_rejected(self) -> None:
        for bad_src in ("../passwd", "/etc/shadow", "sub/test.conf", "..\\a.conf", "noext"):
            with self.subTest(source_filename=bad_src):
                rc, resp = self.helper.dispatch(
                    ["adopt", "import", "validprof"],
                    json.dumps({"source_filename": bad_src}),
                )
                self.assertNotEqual(rc, 0)
                self.assertEqual(resp["error_code"], "INVALID_ARGS")

    def test_06_convenient_pkexec_uid_and_visudo_validation(self) -> None:
        # Brak PKEXEC_UID
        self.pkexec_uid = None
        rc1, resp1 = self.helper.dispatch(["convenient", "on"])
        self.assertNotEqual(rc1, 0)
        self.assertEqual(resp1["error_code"], "PERMISSION_ERROR")
        self.assertFalse(self.env.sudoers_file.exists())

        # PKEXEC_UID=0 (root)
        self.pkexec_uid = "0"
        rc2, resp2 = self.helper.dispatch(["convenient", "on"])
        self.assertNotEqual(rc2, 0)
        self.assertEqual(resp2["error_code"], "PERMISSION_ERROR")

        # Niebezpieczna nazwa uzytkownika
        self.pkexec_uid = "2000"
        self.users[2000] = ("bad;user", 2000)
        rc3, resp3 = self.helper.dispatch(["convenient", "on"])
        self.assertNotEqual(rc3, 0)
        self.assertEqual(resp3["error_code"], "PERMISSION_ERROR")

        # Nieudana walidacja visudo -cf -> plik sudoers NIE powstaje
        self.pkexec_uid = "1000"
        self.runner.fail_on[("visudo", "-cf")] = 1
        rc4, resp4 = self.helper.dispatch(["convenient", "on"])
        self.assertNotEqual(rc4, 0)
        self.assertEqual(resp4["error_code"], "PERMISSION_ERROR")
        self.assertFalse(self.env.sudoers_file.exists())

        # Poprawny visudo -cf -> plik powstaje z dokladnym szablonem
        self.runner.fail_on.clear()
        rc5, resp5 = self.helper.dispatch(["convenient", "on"])
        self.assertEqual(rc5, 0)
        self.assertTrue(resp5["data"]["enabled"])
        sudoers_text = self.env.sudoers_file.read_text(encoding="utf-8")
        self.assertIn("mighn ALL=(root) NOPASSWD: /usr/local/libexec/wg-gui-helper status\n", sudoers_text)
        self.assertNotIn('status ""', sudoers_text)
        self.assertNotIn("save", sudoers_text)
        self.assertNotIn("emergency-reset", sudoers_text)

    def test_07_missing_wg_split_group_aborts_before_nft(self) -> None:
        self.groups.clear()
        for mode in ("exclude", "only_in_tunnel"):
            with self.subTest(split_mode=mode):
                prof = f"p-{mode[:4]}"
                self._import_proton(prof, {"split_mode": mode})
                self.runner.calls.clear()
                rc, resp = self.helper.dispatch(["hook-up", prof])
                self.assertNotEqual(rc, 0)
                self.assertEqual(resp["error_code"], "SPLIT_GROUP_MISSING")
                self.assertFalse(any(argv[0] == "nft" for argv, _ in self.runner.calls))

    def test_08_unmanaged_wg_active_blocks_up_and_switch(self) -> None:
        self._import_proton("proton-pl")
        self._add_sys_iface("rogue-wg", is_wg=True)

        rc_up, resp_up = self.helper.dispatch(["up", "proton-pl"])
        self.assertNotEqual(rc_up, 0)
        self.assertEqual(resp_up["error_code"], "UNMANAGED_WG_ACTIVE")

        rc_sw, resp_sw = self.helper.dispatch(["switch", "proton-pl"])
        self.assertNotEqual(rc_sw, 0)
        self.assertEqual(resp_sw["error_code"], "UNMANAGED_WG_ACTIVE")

    def test_09_no_private_or_preshared_keys_leak_anywhere(self) -> None:
        rc_s, resp_s = self._import_proton("proton-pl")
        self.assertEqual(rc_s, 0)
        self._add_sys_iface("proton-pl", is_wg=True)
        rc_st, resp_st = self.helper.dispatch(["status", "proton-pl"])
        self.assertEqual(rc_st, 0)
        rc_r, resp_r = self.helper.dispatch(["restore", "proton-pl", "original"])
        self.assertEqual(rc_r, 0)

        secrets_to_forbid = (
            "TEST_PRIVATE_KEY_NEVER_LEAK_1234567890=",
            "TEST_PSK_NEVER_LEAK_9876543210=",
        )
        surfaces = [
            json.dumps(resp_s),
            json.dumps(resp_st),
            json.dumps(resp_r),
            (self.env.profiles_dir / "proton-pl.json").read_text(encoding="utf-8"),
            self.env.manifest_file.read_text(encoding="utf-8"),
        ]
        for secret in secrets_to_forbid:
            for idx, text in enumerate(surfaces):
                with self.subTest(secret=secret, surface=idx):
                    self.assertNotIn(secret, text)

    def test_10_non_root_rejected_except_version(self) -> None:
        self.euid = 1000
        rc_v, resp_v = self.helper.dispatch(["version"])
        self.assertEqual(rc_v, 0)
        self.assertTrue(resp_v["ok"])

        for argv in (["status"], ["up", "proton-pl"], ["emergency-reset"], ["convenient", "off"]):
            with self.subTest(argv=argv):
                rc, resp = self.helper.dispatch(argv)
                self.assertNotEqual(rc, 0)
                self.assertEqual(resp["error_code"], "PERMISSION_ERROR")


if __name__ == "__main__":
    unittest.main()
