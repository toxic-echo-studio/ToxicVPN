"""Testy jednostkowe funkcjonalnosci wszystkich 15 podkomend toxicvpn-helper.
EN: Unit tests for the functionality of all 15 toxicvpn-helper subcommands."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import sys
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
HELPER_FILE = PROJECT_ROOT / "install" / "toxicvpn-helper"
POLICY_FILE = PROJECT_ROOT / "install" / "org.toxicecho.toxicvpn.helper.policy"

SAMPLE_PROTON_CONF = """# Proton VPN test profile
[Interface]
# Keep inline comment
PrivateKey = TEST_PRIVATE_KEY_NEVER_LEAK_1234567890=
Address = 10.2.0.2/32, fd00::2/128
DNS = 10.2.0.1, 2001:db8::1

[Peer]
PublicKey = TEST_PEER_PUBLIC_KEY_ABCDEFGHIJ=
PresharedKey = TEST_PSK_NEVER_LEAK_9876543210=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.10:51820
"""

SAMPLE_CUSTOM_CONF = """[Interface]
PrivateKey = CUSTOM_PRIVATE_KEY_0000000000=
Address = 10.10.0.2/24

[Peer]
PublicKey = PEER1_PUB=
AllowedIPs = 10.10.0.0/24
Endpoint = 198.51.100.20:51820

[Peer]
PublicKey = PEER2_PUB=
AllowedIPs = 10.20.0.0/24
Endpoint = 198.51.100.21:51820
"""


def load_helper_module() -> types.ModuleType:
    """Importuje jednoplikowy skrypt install/toxicvpn-helper przez SourceFileLoader.
    EN: Imports the single-file script install/toxicvpn-helper via SourceFileLoader."""
    mod_name = "toxicvpn_self.mod"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    loader = importlib.machinery.SourceFileLoader(mod_name, str(HELPER_FILE))
    spec = importlib.util.spec_from_loader(mod_name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    loader.exec_module(mod)
    return mod


class FakeRunner:
    """Deterministyczny mock wywolan systemowych (nft, ip, systemctl, sysctl, wg, visudo).
    EN: Deterministic mock of system calls (nft, ip, systemctl, sysctl, wg, visudo)."""

    def __init__(self, mod: types.ModuleType) -> None:
        self.mod = mod
        self.calls: list[tuple[list[str], Optional[str]]] = []
        self.fail_on: dict[tuple[str, ...], int] = {}
        self.nft_table_json: Optional[str] = None
        self.wg_dump_stdout: str = (
            "TEST_PRIVATE_KEY_NEVER_LEAK_1234567890=\tPUB_LOCAL=\t51820\t0xca6c\n"
            "TEST_PEER_PUBLIC_KEY_ABCDEFGHIJ=\tTEST_PSK_NEVER_LEAK_9876543210=\t"
            "198.51.100.10:51820\t0.0.0.0/0,::/0\t1700000000\t1024\t2048\t25\n"
        )
        self.enabled_units: set[str] = set()
        self.rp_values: dict[str, int] = {"enp2s0": 1, "proton-pl": 1}
        self.ip4_rules_has_split = False
        self.ip6_rules_has_split = False
        self.ip4_rules: list[str] = []
        self.ip6_rules: list[str] = []
        self.table_51825_routes: list[str] = []
        self.table_51825_routes_v6: list[str] = []

    def __call__(self, argv: list[str], stdin_text: Optional[str] = None) -> Any:
        self.calls.append((list(argv), stdin_text))

        for prefix, rc in self.fail_on.items():
            if tuple(argv[: len(prefix)]) == prefix:
                return self.mod.CmdResult(rc, "", f"mocked failure for {' '.join(prefix)}")

        if argv == ["ip", "-4", "route", "show", "table", "51825"]:
            return self.mod.CmdResult(0, "\n".join(self.table_51825_routes) + ("\n" if self.table_51825_routes else ""), "")
        if argv == ["ip", "-6", "route", "show", "table", "51825"]:
            return self.mod.CmdResult(0, "\n".join(self.table_51825_routes_v6) + ("\n" if self.table_51825_routes_v6 else ""), "")
        if argv[:4] == ["ip", "-4", "route", "replace"] and "51825" in argv:
            if "blackhole" in argv:
                self.table_51825_routes.append("blackhole default metric 1000")
            elif "dev" in argv:
                dev = argv[argv.index("dev") + 1]
                self.table_51825_routes.append(f"default dev {dev} metric 100")
            return self.mod.CmdResult(0, "", "")
        if argv[:4] == ["ip", "-6", "route", "replace"] and "51825" in argv:
            if "blackhole" in argv:
                self.table_51825_routes_v6.append("blackhole default metric 1000")
            elif "dev" in argv:
                dev = argv[argv.index("dev") + 1]
                self.table_51825_routes_v6.append(f"default dev {dev} metric 100")
            return self.mod.CmdResult(0, "", "")
        if argv == ["ip", "-4", "route", "flush", "table", "51825"]:
            self.table_51825_routes.clear()
            return self.mod.CmdResult(0, "", "")
        if argv == ["ip", "-6", "route", "flush", "table", "51825"]:
            self.table_51825_routes_v6.clear()
            return self.mod.CmdResult(0, "", "")
        if argv[:4] == ["ip", "-4", "route", "show"]:
            return self.mod.CmdResult(0, "default via 192.168.1.1 dev enp2s0 proto dhcp metric 100\n", "")

        if argv[:2] == ["nmcli", "-t"]:
            return self.mod.CmdResult(0, "IP4.DNS[1]:192.168.1.1\n", "")

        if argv[:3] == ["ip", "-4", "rule"] and argv[3] == "show":
            if self.ip4_rules:
                return self.mod.CmdResult(0, "0:\tfrom all lookup local\n" + "\n".join(self.ip4_rules) + "\n", "")
            out = "100:\tfrom all fwmark 0x100 lookup main\n" if self.ip4_rules_has_split else "0:\tfrom all lookup local\n"
            return self.mod.CmdResult(0, out, "")
        if argv[:4] == ["ip", "-4", "rule", "add"]:
            self.ip4_rules_has_split = True
            pref = argv[argv.index("pref") + 1] if "pref" in argv else "100"
            desc = " ".join(argv[4 : argv.index("pref")] if "pref" in argv else argv[4:])
            self.ip4_rules.append(f"{pref}:\t{desc}")
            return self.mod.CmdResult(0, "", "")
        if argv[:4] == ["ip", "-4", "rule", "del"]:
            if self.ip4_rules:
                tokens = argv[4:]
                pref = tokens[tokens.index("pref") + 1] if "pref" in tokens else None
                for idx, ln in enumerate(self.ip4_rules):
                    if pref and not ln.startswith(f"{pref}:"):
                        continue
                    if "fwmark" in tokens and "fwmark 0x100" not in ln:
                        continue
                    if "suppress_prefixlength" in tokens and "suppress_prefixlength 0" not in ln:
                        continue
                    self.ip4_rules.pop(idx)
                    self.ip4_rules_has_split = any("fwmark 0x100" in x for x in self.ip4_rules)
                    return self.mod.CmdResult(0, "", "")
            if self.ip4_rules_has_split:
                self.ip4_rules_has_split = False
                return self.mod.CmdResult(0, "", "")
            return self.mod.CmdResult(2, "", "RTNETLINK answers: No such file or directory")

        if argv[:3] == ["ip", "-6", "rule"] and argv[3] == "show":
            if self.ip6_rules:
                return self.mod.CmdResult(0, "0:\tfrom all lookup local\n" + "\n".join(self.ip6_rules) + "\n", "")
            out = "100:\tfrom all fwmark 0x100 lookup main\n" if self.ip6_rules_has_split else "0:\tfrom all lookup local\n"
            return self.mod.CmdResult(0, out, "")
        if argv[:4] == ["ip", "-6", "rule", "add"]:
            self.ip6_rules_has_split = True
            pref = argv[argv.index("pref") + 1] if "pref" in argv else "100"
            desc = " ".join(argv[4 : argv.index("pref")] if "pref" in argv else argv[4:])
            self.ip6_rules.append(f"{pref}:\t{desc}")
            return self.mod.CmdResult(0, "", "")
        if argv[:4] == ["ip", "-6", "rule", "del"]:
            if self.ip6_rules:
                self.ip6_rules.clear()
            if self.ip6_rules_has_split:
                self.ip6_rules_has_split = False
                return self.mod.CmdResult(0, "", "")
            return self.mod.CmdResult(2, "", "RTNETLINK answers: No such file or directory")

        if argv[:2] == ["sysctl", "-n"]:
            dev = argv[2].split(".")[-2]
            return self.mod.CmdResult(0, f"{self.rp_values.get(dev, 1)}\n", "")
        if argv[:2] == ["sysctl", "-w"]:
            key, val = argv[2].split("=", 1)
            dev = key.split(".")[-2]
            self.rp_values[dev] = int(val)
            return self.mod.CmdResult(0, f"{key} = {val}\n", "")

        if argv[:2] == ["nft", "-j"]:
            if self.nft_table_json is None:
                return self.mod.CmdResult(1, "", "Error: No such file or directory")
            return self.mod.CmdResult(0, self.nft_table_json, "")

        if argv[:2] == ["wg", "show"]:
            return self.mod.CmdResult(0, self.wg_dump_stdout, "")

        if argv[:2] == ["systemctl", "is-enabled"]:
            if argv[2] in self.enabled_units:
                return self.mod.CmdResult(0, "enabled\n", "")
            return self.mod.CmdResult(1, "disabled\n", "")
        if argv[:2] == ["systemctl", "enable"]:
            self.enabled_units.add(argv[2])
            return self.mod.CmdResult(0, "", "")
        if argv[:2] == ["systemctl", "disable"]:
            self.enabled_units.discard(argv[2])
            return self.mod.CmdResult(0, "", "")

        return self.mod.CmdResult(0, "", "")


class HelperTestBase(unittest.TestCase):
    """Wspolna baza z izolowanym katalogiem tymczasowym i HelperEnv.
    EN: Common base with an isolated temporary directory and HelperEnv."""

    def setUp(self) -> None:
        self.mod = load_helper_module()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.runner = FakeRunner(self.mod)
        self.euid = 0
        self.pkexec_uid: Optional[str] = "1000"
        self.groups: dict[str, int] = {"wg-split": 987}
        self.users: dict[int, tuple[str, int]] = {1000: ("mighn", 1000)}

        self.env = self.mod.HelperEnv(
            wg_dir=self.root / "etc/wireguard",
            state_dir=self.root / "var/lib/toxicvpn",
            run_dir=self.root / "run/toxicvpn",
            sudoers_file=self.root / "etc/sudoers.d/toxicvpn",
            sys_class_net=self.root / "sys/class/net",
            nm_resolv_conf=self.root / "run/NetworkManager/resolv.conf",
            check_root_owner=False,
            cmd_runner=self.runner,
            euid_provider=lambda: self.euid,
            pkexec_uid_provider=lambda: self.pkexec_uid,
            pwd_lookup=self._pwd_lookup,
            group_lookup=self._group_lookup,
            now_fn=lambda: "2026-11-26T18:00:00Z",
            pid_provider=lambda: 4242,
        )
        self.env.sys_class_net.mkdir(parents=True, exist_ok=True)
        self.helper = self.mod.ToxicVpnHelper(self.env)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _pwd_lookup(self, uid: int) -> Any:
        if uid not in self.users:
            raise KeyError(uid)
        name, gid = self.users[uid]
        return types.SimpleNamespace(pw_name=name, pw_gid=gid)

    def _group_lookup(self, name: str) -> Any:
        if name not in self.groups:
            raise KeyError(name)
        return types.SimpleNamespace(gr_gid=self.groups[name])

    def _add_sys_iface(self, name: str, is_wg: bool) -> None:
        d = self.env.sys_class_net / name
        d.mkdir(parents=True, exist_ok=True)
        uevent = "DEVTYPE=wireguard\nINTERFACE=" + name + "\n" if is_wg else "INTERFACE=" + name + "\n"
        (d / "uevent").write_text(uevent, encoding="utf-8")

    def _import_proton(self, name: str = "proton-pl", extra: Optional[dict[str, Any]] = None) -> tuple[int, dict[str, Any]]:
        payload: dict[str, Any] = {
            "is_import": True,
            "conf_text": SAMPLE_PROTON_CONF,
            "original_filename": "pl-free-01.protonvpn.udp.conf",
        }
        if extra:
            payload.update(extra)
        return self.helper.dispatch(["save", name], json.dumps(payload))


class TestHelperUnit(HelperTestBase):
    """Testy funkcjonalne wszystkich 15 podkomend i logiki sieciowej.
    EN: Functional tests for all 15 subcommands and networking logic."""

    def test_version_works_without_root_and_rejects_extra_args(self) -> None:
        self.euid = 1000
        rc, resp = self.helper.dispatch(["version"])
        self.assertEqual(rc, 0)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["data"]["api_version"], 1)

        rc_err, resp_err = self.helper.dispatch(["version", "extra"])
        self.assertNotEqual(rc_err, 0)
        self.assertEqual(resp_err["error_code"], "INVALID_ARGS")

    def test_arity_validation_across_subcommands(self) -> None:
        bad_calls = [
            [],
            ["unknown-cmd"],
            ["up"],
            ["down", "a", "b"],
            ["switch"],
            ["reapply"],
            ["hook-up"],
            ["save"],
            ["adopt"],
            ["adopt", "scan", "extra"],
            ["adopt", "import"],
            ["delete", "proton-pl"],
            ["delete", "proton-pl", "invalid"],
            ["restore", "proton-pl"],
            ["restore", "proton-pl", "back", "0"],
            ["autostart", "proton-pl"],
            ["autostart", "proton-pl", "maybe"],
            ["convenient"],
            ["convenient", "maybe"],
            ["emergency-reset", "extra"],
        ]
        for argv in bad_calls:
            with self.subTest(argv=argv):
                rc, resp = self.helper.dispatch(argv)
                self.assertNotEqual(rc, 0)
                self.assertFalse(resp["ok"])
                self.assertEqual(resp["error_code"], "INVALID_ARGS")

    def test_save_import_proton_lossless_dns_and_custom_split_block(self) -> None:
        rc, resp = self._import_proton("proton-pl")
        self.assertEqual(rc, 0)
        self.assertEqual(resp["data"]["profile_json"]["profile_kind"], "full_tunnel")
        self.assertEqual(resp["data"]["profile_json"]["tunnel_dns"], "10.2.0.1")
        self.assertTrue((self.env.wg_dir / "proton-pl.conf.VPNbak0").is_file())

        conf_text = (self.env.wg_dir / "proton-pl.conf").read_text(encoding="utf-8")
        self.assertIn("# Keep inline comment", conf_text)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", conf_text)
        self.assertIn("Address = 10.2.0.2/32, fd00::2/128", conf_text)
        self.assertIn("DNS = 10.2.0.1, 2001:db8::1", conf_text)

        # Przelaczenie na only_in_tunnel prefiksuje DNS i dodaje Table = off
        rc2, _ = self.helper.dispatch(["save", "proton-pl"], json.dumps({"split_mode": "only_in_tunnel"}))
        self.assertEqual(rc2, 0)
        conf_only = (self.env.wg_dir / "proton-pl.conf").read_text(encoding="utf-8")
        self.assertIn("# TOXICVPN-DISABLED-DNS: DNS = 10.2.0.1, 2001:db8::1", conf_only)
        self.assertIn("Table = off", conf_only)

        # Powrot do off + tunnel bezstratnie odprefiksowuje oryginalny DNS
        rc3, _ = self.helper.dispatch(["save", "proton-pl"], json.dumps({"split_mode": "off", "dns_mode": "tunnel"}))
        self.assertEqual(rc3, 0)
        conf_back = (self.env.wg_dir / "proton-pl.conf").read_text(encoding="utf-8")
        self.assertIn("DNS = 10.2.0.1, 2001:db8::1", conf_back)
        self.assertNotIn("# TOXICVPN-DISABLED-DNS:", conf_back)
        self.assertNotIn("Table = off", conf_back)

        # Profil custom: dozwolony z split_mode=off, odrzucany dla split_mode=exclude
        rc_c_bad, resp_c_bad = self.helper.dispatch(
            ["save", "mycustom"],
            json.dumps({"is_import": True, "conf_text": SAMPLE_CUSTOM_CONF, "split_mode": "exclude"}),
        )
        self.assertNotEqual(rc_c_bad, 0)
        self.assertEqual(resp_c_bad["error_code"], "INVALID_ARGS")

        rc_c_ok, resp_c_ok = self.helper.dispatch(
            ["save", "mycustom"],
            json.dumps({"is_import": True, "conf_text": SAMPLE_CUSTOM_CONF}),
        )
        self.assertEqual(rc_c_ok, 0)
        self.assertEqual(resp_c_ok["data"]["profile_json"]["profile_kind"], "custom")

    def test_save_import_accepts_spaces_and_parens_in_original_filename(self) -> None:
        rc, resp = self._import_proton(
            "proton-ny",
            {"original_filename": "ProtonV1-US-NY-801 (test).conf"},
        )
        self.assertEqual(rc, 0)
        self.assertEqual(
            resp["data"]["profile_json"]["original_filename"],
            "ProtonV1-US-NY-801 (test).conf",
        )

    def test_save_with_conf_text_null_preserves_keys_and_reapplies_active(self) -> None:
        self._import_proton("proton-pl")
        self._add_sys_iface("proton-pl", is_wg=True)
        self.runner.calls.clear()

        payload = {
            "is_import": False,
            "conf_text": None,
            "reapply_if_active": True,
            "settings": {
                "block_lan": True,
                "mtu": 1380,
                "split_mode": "only_in_tunnel",
            },
        }
        rc, resp = self.helper.dispatch(["save", "proton-pl"], json.dumps(payload))
        self.assertEqual(rc, 0)
        self.assertTrue(resp["data"]["reapplied"])
        self.assertTrue(resp["data"]["profile_json"]["block_lan"])
        self.assertEqual(resp["data"]["profile_json"]["mtu"], 1380)
        self.assertEqual(resp["data"]["profile_json"]["split_mode"], "only_in_tunnel")

        conf_text = (self.env.wg_dir / "proton-pl.conf").read_text(encoding="utf-8")
        self.assertIn("PrivateKey = TEST_PRIVATE_KEY_NEVER_LEAK_1234567890=", conf_text)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", conf_text)
        self.assertIn("Table = off", conf_text)
        self.assertIn("# TOXICVPN-DISABLED-DNS: DNS = 10.2.0.1, 2001:db8::1", conf_text)
        self.assertIn("MTU = 1380", conf_text)
        self.assertTrue(any(argv == ["systemctl", "stop", "wg-quick@proton-pl"] for argv, _ in self.runner.calls))
        self.assertTrue(any(argv == ["systemctl", "start", "wg-quick@proton-pl"] for argv, _ in self.runner.calls))

    def test_adopt_scan_and_import(self) -> None:
        self.env.wg_dir.mkdir(parents=True, exist_ok=True)
        long_file = self.env.wg_dir / "wg-PL-FREE-102-protonvpn.conf"
        long_file.write_text(SAMPLE_PROTON_CONF, encoding="utf-8")

        rc_scan, resp_scan = self.helper.dispatch(["adopt", "scan"])
        self.assertEqual(rc_scan, 0)
        files = resp_scan["data"]["unmanaged_files"]
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0]["name"], "wg-PL-FREE-102-protonvpn.conf")
        self.assertFalse(files[0]["valid_name"])
        self.assertEqual(files[0]["profile_kind"], "full_tunnel")
        self.assertLessEqual(len(files[0]["suggested_profile"]), 15)

        suggested = files[0]["suggested_profile"]
        rc_imp, resp_imp = self.helper.dispatch(
            ["adopt", "import", suggested],
            json.dumps({"source_filename": "wg-PL-FREE-102-protonvpn.conf"}),
        )
        self.assertEqual(rc_imp, 0)
        self.assertEqual(resp_imp["data"]["backup_file"], f"{suggested}.conf.VPNbak0")
        self.assertTrue((self.env.wg_dir / f"{suggested}.conf.VPNbak0").is_file())
        self.assertTrue((self.env.profiles_dir / f"{suggested}.json").is_file())

    def test_hook_up_all_three_modes_and_rp_filter_idempotency(self) -> None:
        self._import_proton("proton-pl")

        # 1. Tryb off + block_lan=True
        self.helper.dispatch(["save", "proton-pl"], json.dumps({"split_mode": "off", "block_lan": True}))
        rc, resp = self.helper.dispatch(["hook-up", "proton-pl"])
        self.assertEqual(rc, 0)
        nft_scripts = [stdin for argv, stdin in self.runner.calls if argv == ["nft", "-f", "-"] and stdin]
        s_off = nft_scripts[-1]
        self.assertIn("destroy table inet toxicvpn", s_off)
        self.assertIn('comment "toxicvpn:v1:profile=proton-pl:mode=off:ks=1:lan_block=1:ipv6_block=1"', s_off)
        self.assertIn('oifname "proton-pl" tcp flags syn / syn,rst tcp option maxseg size set rt mtu', s_off)
        self.assertIn('oifname != "proton-pl" ip daddr $LAN_NETS reject with icmp type admin-prohibited', s_off)
        self.assertIn('iifname != "proton-pl" ip saddr $LAN_NETS drop', s_off)
        self.assertIn("meta nfproto ipv6 reject with icmpv6 type admin-prohibited", s_off)
        self.assertIn("reject with icmpx type admin-prohibited", s_off)

        # Weryfikacja idempotencji rp_filter_<dev>.json
        rp_file = self.env.run_dir / "rp_filter_enp2s0.json"
        self.assertTrue(rp_file.is_file())
        self.assertEqual(json.loads(rp_file.read_text(encoding="utf-8"))["original_value"], 1)

        # 2. Tryb exclude
        self.helper.dispatch(["save", "proton-pl"], json.dumps({"split_mode": "exclude", "block_lan": False}))
        rc_ex, _ = self.helper.dispatch(["hook-up", "proton-pl"])
        self.assertEqual(rc_ex, 0)
        s_ex = [stdin for argv, stdin in self.runner.calls if argv == ["nft", "-f", "-"] and stdin][-1]
        self.assertIn("meta skgid 987 meta mark set 0x100", s_ex)
        self.assertIn('meta mark 0x100 oifname != "lo" oifname != "proton-pl" masquerade', s_ex)
        self.assertIn("dnat ip to 192.168.1.1:53", s_ex)
        self.assertTrue(any(argv[:4] == ["ip", "-6", "rule", "add"] for argv, _ in self.runner.calls))
        # Ponowny hook-up NIE nadpisal original_value (wciaz 1, mimo ze biezaca wartosc to 2)
        self.assertEqual(json.loads(rp_file.read_text(encoding="utf-8"))["original_value"], 1)

        # 3. Tryb only_in_tunnel + block_ipv6_global=True
        self.helper.dispatch(
            ["save", "proton-pl"],
            json.dumps({"split_mode": "only_in_tunnel", "block_ipv6_global": True}),
        )
        rc_only, _ = self.helper.dispatch(["hook-up", "proton-pl"])
        self.assertEqual(rc_only, 0)
        s_only = [stdin for argv, stdin in self.runner.calls if argv == ["nft", "-f", "-"] and stdin][-1]
        self.assertIn("udp dport ", s_only)
        self.assertIn("meta mark set 0xca6c return", s_only)
        self.assertIn('oifname != "lo" meta skgid 987 meta mark set 0x100', s_only)
        self.assertLess(
            s_only.index("meta mark set 0xca6c return"),
            s_only.index('oifname != "lo" meta skgid 987 meta mark set 0x100'),
        )
        self.assertIn('meta mark 0x100 meta nfproto ipv4 accept', s_only)
        self.assertIn('meta mark 0x100 oifname "proton-pl" masquerade', s_only)
        self.assertIn('meta mark 0x100 iifname != "proton-pl" oifname != "lo" oifname != "proton-pl" drop', s_only)
        self.assertIn("dnat ip to 10.2.0.1:53", s_only)
        self.assertIn("meta nfproto ipv6 reject with icmpv6 type admin-prohibited", s_only)
        self.assertTrue(
            any(
                argv == ["ip", "-4", "route", "replace", "blackhole", "default", "table", "51825", "metric", "1000"]
                for argv, _ in self.runner.calls
            )
        )
        self.assertTrue(
            any(
                argv == ["ip", "-4", "rule", "add", "fwmark", "0x100", "to", "10.2.0.1/32", "lookup", "51825", "pref", "85"]
                for argv, _ in self.runner.calls
            )
        )
        self.assertTrue(
            any(
                argv == ["ip", "-4", "rule", "add", "from", "all", "lookup", "main", "suppress_prefixlength", "0", "pref", "90"]
                for argv, _ in self.runner.calls
            )
        )
        self.assertTrue(
            any(
                argv == ["ip", "-4", "rule", "add", "fwmark", "0x100", "lookup", "51825", "pref", "100"]
                for argv, _ in self.runner.calls
            )
        )
        self.helper.dispatch(["hook-down", "proton-pl"])
        self.assertTrue(
            any(
                argv == ["ip", "-4", "rule", "del", "from", "all", "lookup", "main", "suppress_prefixlength", "0", "pref", "90"]
                for argv, _ in self.runner.calls
            )
        )

    def test_hook_up_rollback_on_ip_rule_failure(self) -> None:
        self._import_proton("proton-pl", {"split_mode": "exclude"})
        self.runner.fail_on[("ip", "-4", "rule", "add")] = 2
        rc, resp = self.helper.dispatch(["hook-up", "proton-pl"])
        self.assertNotEqual(rc, 0)
        self.assertFalse(resp["ok"])
        self.assertTrue(any(argv == ["nft", "destroy", "table", "inet", "toxicvpn"] for argv, _ in self.runner.calls))

    def test_hook_down_best_effort_and_switching_marker(self) -> None:
        self._import_proton("proton-pl")
        # Nawet gdy nft zawiedzie, hook-down ZAWSZE zwraca exit 0
        self.runner.fail_on[("nft", "destroy")] = 1
        rc, resp = self.helper.dispatch(["hook-down", "proton-pl"])
        self.assertEqual(rc, 0)
        self.assertTrue(resp["ok"])
        self.assertFalse(resp["data"]["switching"])
        self.assertTrue(resp["data"]["warnings"])

        # Z poprawnym /run/toxicvpn/switching i zywym PID: NIE wywoluje nft destroy
        self.runner.calls.clear()
        self.runner.fail_on.clear()
        self.env.run_dir.mkdir(parents=True, exist_ok=True)
        self.env.switching_file.write_text(json.dumps({"pid": 4242, "timestamp": "2026-11-26T18:00:00Z"}), encoding="utf-8")
        orig_pid_exists = self.env.pid_exists_fn
        self.env.pid_exists_fn = lambda pid: pid == 4242
        try:
            rc2, resp2 = self.helper.dispatch(["hook-down", "proton-pl"])
            self.assertEqual(rc2, 0)
            self.assertTrue(resp2["data"]["switching"])
            self.assertFalse(resp2["data"]["nft_removed"])
            self.assertFalse(any(argv == ["nft", "destroy", "table", "inet", "toxicvpn"] for argv, _ in self.runner.calls))

            # Z martwym PID: usuwa osierocony plik switching i sprzata tabele
            self.runner.calls.clear()
            self.env.pid_exists_fn = lambda _pid: False
            rc3, resp3 = self.helper.dispatch(["hook-down", "proton-pl"])
            self.assertEqual(rc3, 0)
            self.assertFalse(resp3["data"]["switching"])
            self.assertTrue(resp3["data"]["nft_removed"])
            self.assertFalse(self.env.switching_file.exists())
        finally:
            self.env.pid_exists_fn = orig_pid_exists

    def test_switch_loads_switching_table_and_cleans_up_on_error(self) -> None:
        self._import_proton("prof-a")
        self._import_proton("prof-b")
        self._add_sys_iface("prof-a", is_wg=True)

        rc, resp = self.helper.dispatch(["switch", "prof-b"])
        self.assertEqual(rc, 0)
        self.assertEqual(resp["data"]["previous_profile"], "prof-a")
        self.assertEqual(resp["data"]["active_profile"], "prof-b")
        self.assertFalse(self.env.switching_file.exists())
        sw_scripts = [stdin for argv, stdin in self.runner.calls if argv == ["nft", "-f", "-"] and stdin and "mode=switching" in stdin]
        self.assertEqual(len(sw_scripts), 1)

        # Blad startu nowego profilu probuje przywrocic poprzedni profil,
        # a jesli rollback tez zawiedzie, zostawia tabele switching (fail-closed).
        self.runner.calls.clear()
        self.runner.fail_on[("systemctl", "start", "wg-quick@prof-b")] = 1
        self.runner.fail_on[("systemctl", "start", "wg-quick@prof-a")] = 1
        rc_fail, resp_fail = self.helper.dispatch(["switch", "prof-b"])
        self.assertNotEqual(rc_fail, 0)
        self.assertEqual(resp_fail["error_code"], "SYSTEMCTL_ERROR")
        self.assertIn("Kill Switch pozostal aktywny", resp_fail["message"])
        self.assertFalse(self.env.switching_file.exists())
        self.assertFalse(any(argv == ["nft", "destroy", "table", "inet", "toxicvpn"] for argv, _ in self.runner.calls))

        # Gdy rollback do poprzedniego profilu sie powiedzie, zwraca blad bez pozostawiania switching
        self.runner.calls.clear()
        self.runner.fail_on.pop(("systemctl", "start", "wg-quick@prof-a"), None)
        rc_rb, resp_rb = self.helper.dispatch(["switch", "prof-b"])
        self.assertNotEqual(rc_rb, 0)
        self.assertEqual(resp_rb["error_code"], "SYSTEMCTL_ERROR")
        self.assertTrue(any(argv == ["systemctl", "start", "wg-quick@prof-a"] for argv, _ in self.runner.calls))

    def test_status_parses_wg_dump_and_detects_nft_rule_loss(self) -> None:
        self._import_proton("proton-pl")
        self._add_sys_iface("proton-pl", is_wg=True)

        # Brak tabeli nft przy aktywnym zarzadzanym WG -> nft_rule_loss_detected = True
        self.runner.nft_table_json = None
        rc, resp = self.helper.dispatch(["status", "proton-pl"])
        self.assertEqual(rc, 0)
        self.assertTrue(resp["data"]["nft_rule_loss_detected"])
        self.assertFalse(resp["data"]["nft_table_present"])
        self.assertEqual(resp["data"]["profile_detail"]["wg_stats"]["listen_port"], 51820)

        # Z obecna tabela nft i komentarzem
        self.runner.nft_table_json = json.dumps(
            {
                "nftables": [
                    {
                        "table": {
                            "family": "inet",
                            "name": "toxicvpn",
                            "comment": "toxicvpn:v1:profile=proton-pl:mode=off:ks=1:lan_block=0:ipv6_block=1",
                        }
                    }
                ]
            }
        )
        rc2, resp2 = self.helper.dispatch(["status"])
        self.assertEqual(rc2, 0)
        self.assertTrue(resp2["data"]["nft_table_present"])
        self.assertFalse(resp2["data"]["nft_rule_loss_detected"])
        self.assertEqual(resp2["data"]["nft_meta"]["profile"], "proton-pl")

    def test_autostart_enforces_single_profile(self) -> None:
        self._import_proton("prof-a")
        self._import_proton("prof-b")

        rc1, _ = self.helper.dispatch(["autostart", "prof-a", "on"])
        self.assertEqual(rc1, 0)
        self.assertIn("wg-quick@prof-a", self.runner.enabled_units)

        rc2, _ = self.helper.dispatch(["autostart", "prof-b", "on"])
        self.assertEqual(rc2, 0)
        self.assertNotIn("wg-quick@prof-a", self.runner.enabled_units)
        self.assertIn("wg-quick@prof-b", self.runner.enabled_units)

        rc3, resp3 = self.helper.dispatch(["autostart", "prof-b", "off"])
        self.assertEqual(rc3, 0)
        self.assertFalse(resp3["data"]["enabled"])
        self.assertNotIn("wg-quick@prof-b", self.runner.enabled_units)

    def test_backup_retention_15_saves_keeps_bak0_and_10_steps(self) -> None:
        self._import_proton("proton-pl")
        for idx in range(15):
            rc, _ = self.helper.dispatch(["save", "proton-pl"], json.dumps({"mtu": 1300 + idx}))
            self.assertEqual(rc, 0)

        baks = sorted(p.name for p in self.env.wg_dir.glob("proton-pl.conf.VPNbak*"))
        self.assertIn("proton-pl.conf.VPNbak0", baks)
        step_baks = [b for b in baks if b != "proton-pl.conf.VPNbak0"]
        self.assertEqual(len(step_baks), 10)

    def test_restore_original_back_and_step(self) -> None:
        self._import_proton("proton-pl")
        # Krok 2: zmiana MTU na 1380 (zapisuje poprzedni stan mtu=None jako VPNbak2)
        rc2, resp2 = self.helper.dispatch(["save", "proton-pl"], json.dumps({"mtu": 1380}))
        self.assertEqual(rc2, 0)
        step2_id = resp2["data"]["step_id"]

        # Krok 3: zmiana MTU na 1400 (zapisuje stan mtu=1380 jako VPNbak3)
        rc3, _ = self.helper.dispatch(["save", "proton-pl"], json.dumps({"mtu": 1400}))
        self.assertEqual(rc3, 0)

        # restore back 1 -> przywraca stan sprzed kroku 3 (mtu=1380)
        rc_b1, _ = self.helper.dispatch(["restore", "proton-pl", "back", "1"])
        self.assertEqual(rc_b1, 0)
        self.assertEqual(json.loads((self.env.profiles_dir / "proton-pl.json").read_text())["mtu"], 1380)

        # restore step step2_id -> przywraca stan sprzed kroku 2 (mtu=None)
        rc_st, _ = self.helper.dispatch(["restore", "proton-pl", "step", str(step2_id)])
        self.assertEqual(rc_st, 0)
        self.assertIsNone(json.loads((self.env.profiles_dir / "proton-pl.json").read_text())["mtu"])

        # restore original -> przywraca z VPNbak0
        rc_orig, resp_orig = self.helper.dispatch(["restore", "proton-pl", "original"])
        self.assertEqual(rc_orig, 0)
        self.assertEqual(resp_orig["data"]["restored_from"], "proton-pl.conf.VPNbak0")

    def test_delete_archive_and_purge(self) -> None:
        self._import_proton("prof-arch")
        rc_a, resp_a = self.helper.dispatch(["delete", "prof-arch", "archive"])
        self.assertEqual(rc_a, 0)
        self.assertEqual(resp_a["data"]["mode"], "archive")
        archived_dir = Path(resp_a["data"]["archived_to"])
        self.assertTrue((archived_dir / "prof-arch.conf").is_file())
        self.assertTrue((archived_dir / "prof-arch.conf.VPNbak0").is_file())
        self.assertFalse((self.env.wg_dir / "prof-arch.conf").exists())
        self.assertFalse((self.env.profiles_dir / "prof-arch.json").exists())

        self._import_proton("prof-purge")
        rc_p, resp_p = self.helper.dispatch(["delete", "prof-purge", "purge"])
        self.assertEqual(rc_p, 0)
        self.assertIsNone(resp_p["data"]["archived_to"])
        self.assertFalse((self.env.wg_dir / "prof-purge.conf").exists())
        self.assertFalse((self.env.wg_dir / "prof-purge.conf.VPNbak0").exists())

    def test_emergency_reset_cleans_everything(self) -> None:
        self._import_proton("proton-pl", {"split_mode": "exclude"})
        self._add_sys_iface("proton-pl", is_wg=True)
        self.helper.dispatch(["hook-up", "proton-pl"])
        self.env.switching_file.write_text('{"pid": 1}\n', encoding="utf-8")

        rc, resp = self.helper.dispatch(["emergency-reset"])
        self.assertEqual(rc, 0)
        self.assertTrue(resp["data"]["nft_removed"])
        self.assertFalse(self.env.switching_file.exists())
        self.assertIn("enp2s0", resp["data"]["rp_filter_restored"])
        self.assertEqual(self.runner.rp_values["enp2s0"], 1)
        self.assertFalse(self.runner.ip4_rules_has_split)
        self.assertFalse(self.runner.ip6_rules_has_split)

    def test_polkit_policy_xml_valid(self) -> None:
        tree = ET.parse(str(POLICY_FILE))
        root = tree.getroot()
        self.assertEqual(root.tag, "policyconfig")
        action = root.find("action")
        self.assertIsNotNone(action)
        assert action is not None
        self.assertEqual(action.attrib.get("id"), "org.toxicecho.toxicvpn.helper.exec")
        defaults = action.find("defaults")
        assert defaults is not None
        self.assertEqual(defaults.findtext("allow_active"), "auth_admin")
        annotate = action.find("annotate")
        assert annotate is not None
        self.assertEqual(annotate.attrib.get("key"), "org.freedesktop.policykit.exec.path")
        self.assertEqual(annotate.text, "/usr/libexec/toxicvpn-helper")
        descs = action.findall("description")
        self.assertTrue(any(d.attrib.get("{http://www.w3.org/XML/1998/namespace}lang") == "pl" for d in descs))

    def test_default_cmd_runner_missing_binary_and_lock_does_not_mask_oserror(self) -> None:
        from unittest import mock

        with mock.patch.dict("os.environ", {"PATH": "/tmp/attacker_bin:/usr/bin", "LD_PRELOAD": "/tmp/evil.so", "FOO_TEST": "bar"}, clear=True):
            sub_env = self.mod._build_subproc_env()
        self.assertEqual(set(sub_env.keys()), {"PATH", "LANG", "LC_ALL"})
        self.assertNotIn("/tmp/attacker_bin", sub_env["PATH"].split(":"))
        self.assertIn("/usr/sbin", sub_env["PATH"].split(":"))
        self.assertIn("/sbin", sub_env["PATH"].split(":"))
        self.assertEqual(sub_env["LANG"], "C")
        self.assertEqual(sub_env["LC_ALL"], "C")

        res = self.mod._default_cmd_runner(["nonexistent-binary-toxicvpn-test-12345"])
        self.assertEqual(res.returncode, 127)
        self.assertTrue(res.stderr)

        def raising_runner(_argv: list[str], _stdin: Optional[str] = None) -> Any:
            raise FileNotFoundError("boom-missing-bin")

        self.env.cmd_runner = raising_runner
        self._import_proton("proton-pl")
        rc, resp = self.helper.dispatch(["up", "proton-pl"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(resp["error_code"], "INTERNAL_ERROR")
        self.assertNotEqual(resp["error_code"], "LOCK_ERROR")

    def test_restore_creates_backup_and_preserves_undo_history_and_retention(self) -> None:
        self._import_proton("proton-pl")
        self.helper.dispatch(["save", "proton-pl"], json.dumps({"mtu": 1380}))
        self.helper.dispatch(["save", "proton-pl"], json.dumps({"mtu": 1400}))

        # Restore back 1 (do mtu=1380) -> musi utworzyc nowa kopie stanu sprzed restore (mtu=1400)
        rc_r, resp_r = self.helper.dispatch(["restore", "proton-pl", "back", "1"])
        self.assertEqual(rc_r, 0)
        new_bak = resp_r["data"]["backup_file"]
        self.assertIsNotNone(new_bak)
        self.assertNotEqual(new_bak, resp_r["data"]["restored_from"])
        self.assertTrue((self.env.wg_dir / str(new_bak)).is_file())

        # Teraz restore back 1 powinien przywrocic stan sprzed pierwszego restore (mtu=1400)
        rc_undo, _ = self.helper.dispatch(["restore", "proton-pl", "back", "1"])
        self.assertEqual(rc_undo, 0)
        self.assertEqual(json.loads((self.env.profiles_dir / "proton-pl.json").read_text())["mtu"], 1400)

        # Retencja po wielu krokach oznacza wygasle wpisy w manifescie
        for i in range(12):
            self.helper.dispatch(["save", "proton-pl"], json.dumps({"mtu": 1300 + i}))
        manifest = json.loads(self.env.manifest_file.read_text(encoding="utf-8"))
        expired = [e for e in manifest["entries"] if e.get("backup_expired") is True]
        self.assertGreaterEqual(len(expired), 1)
        self.assertTrue(all(e["backup_file"] is None for e in expired))

    def test_delete_aborts_on_stop_failure_and_handles_disabled_vs_disable_failure(self) -> None:
        self._import_proton("prof-act")
        self._add_sys_iface("prof-act", is_wg=True)

        # Blad systemctl stop -> przerywa bez usuwania plikow
        self.runner.fail_on[("systemctl", "stop", "wg-quick@prof-act")] = 1
        rc_stop_fail, resp_stop_fail = self.helper.dispatch(["delete", "prof-act", "purge"])
        self.assertNotEqual(rc_stop_fail, 0)
        self.assertEqual(resp_stop_fail["error_code"], "SYSTEMCTL_ERROR")
        self.assertTrue((self.env.wg_dir / "prof-act.conf").is_file())
        self.assertTrue((self.env.profiles_dir / "prof-act.json").is_file())

        # Wylaczona usluga (is-enabled -> disabled) przechodzi poprawnie bez bledu
        self.runner.fail_on.clear()
        self.runner.enabled_units.discard("wg-quick@prof-act")
        rc_ok, _ = self.helper.dispatch(["delete", "prof-act", "purge"])
        self.assertEqual(rc_ok, 0)
        self.assertFalse((self.env.wg_dir / "prof-act.conf").exists())

        # Wlaczona usluga + blad systemctl disable -> przerywa przed usunieciem plikow
        self._import_proton("prof-en")
        self.runner.enabled_units.add("wg-quick@prof-en")
        self.runner.fail_on[("systemctl", "disable", "wg-quick@prof-en")] = 1
        rc_dis_fail, resp_dis_fail = self.helper.dispatch(["delete", "prof-en", "archive"])
        self.assertNotEqual(rc_dis_fail, 0)
        self.assertEqual(resp_dis_fail["error_code"], "SYSTEMCTL_ERROR")
        self.assertTrue((self.env.wg_dir / "prof-en.conf").is_file())
        self.assertTrue((self.env.profiles_dir / "prof-en.json").is_file())

    def test_adopt_import_prevents_overwrite_but_allows_same_unmanaged_file(self) -> None:
        self._import_proton("existing")
        (self.env.wg_dir / "other.conf").write_text(SAMPLE_PROTON_CONF, encoding="utf-8")

        # Proba nadpisania istniejacego zarzadzanego profilu -> blad
        rc_ov, resp_ov = self.helper.dispatch(
            ["adopt", "import", "existing"],
            json.dumps({"source_filename": "other.conf"}),
        )
        self.assertNotEqual(rc_ov, 0)
        self.assertEqual(resp_ov["error_code"], "INVALID_ARGS")

        # Legalna adopcja niezarzadzanego foo.conf pod nazwa foo -> sukces
        (self.env.wg_dir / "foo.conf").write_text(SAMPLE_PROTON_CONF, encoding="utf-8")
        rc_ok, _ = self.helper.dispatch(
            ["adopt", "import", "foo"],
            json.dumps({"source_filename": "foo.conf"}),
        )
        self.assertEqual(rc_ok, 0)
        self.assertTrue((self.env.wg_dir / "foo.conf.VPNbak0").is_file())
        self.assertTrue((self.env.profiles_dir / "foo.json").is_file())

    def test_split_routing_collision_partial_interrupt_reapply_and_foreign_pref90(self) -> None:
        self._import_proton("proton-pl", {"split_mode": "only_in_tunnel"})

        # Obca regula pref 90 powoduje wykrycie kolizji przy hook-up
        self.runner.ip4_rules = ["90:\tfrom 10.0.0.0/8 lookup 200"]
        rc_col, resp_col = self.helper.dispatch(["hook-up", "proton-pl"])
        self.assertNotEqual(rc_col, 0)
        self.assertIn("kolizje", resp_col["message"].lower())
        # Obca regula pref 90 nadal nienaruszona
        self.assertEqual(self.runner.ip4_rules, ["90:\tfrom 10.0.0.0/8 lookup 200"])

        # Bez kolizji: hook-up + ponowny reapply dziala idempotentnie (brak duplikatow)
        self.runner.ip4_rules.clear()
        rc_up1, _ = self.helper.dispatch(["hook-up", "proton-pl"])
        self.assertEqual(rc_up1, 0)
        count_after_first = len(self.runner.ip4_rules)
        rc_up2, _ = self.helper.dispatch(["hook-up", "proton-pl"])
        self.assertEqual(rc_up2, 0)
        self.assertEqual(len(self.runner.ip4_rules), count_after_first)

        # Symulacja przerwania w polowie dodawania regul + obca regula pref 90 w systemie
        self.runner.ip4_rules.append("90:\tfrom 10.0.0.0/8 lookup 200")
        rc_down, _ = self.helper.dispatch(["hook-down", "proton-pl"])
        self.assertEqual(rc_down, 0)
        self.assertEqual(self.runner.ip4_rules, ["90:\tfrom 10.0.0.0/8 lookup 200"])

    def test_save_and_restore_rollback_on_systemctl_failure_and_manifest_warning(self) -> None:
        self._import_proton("proton-pl")
        self._add_sys_iface("proton-pl", is_wg=True)
        orig_conf = (self.env.wg_dir / "proton-pl.conf").read_text(encoding="utf-8")

        # 1. Blad systemctl start w save -> rollback plikow + brak wpisu w manifescie
        self.runner.fail_on[("systemctl", "start", "wg-quick@proton-pl")] = 1
        rc_fail, resp_fail = self.helper.dispatch(
            ["save", "proton-pl"],
            json.dumps({"mtu": 1350, "reapply_if_active": True}),
        )
        self.assertNotEqual(rc_fail, 0)
        self.assertEqual(resp_fail["error_code"], "SYSTEMCTL_ERROR")
        self.assertEqual((self.env.wg_dir / "proton-pl.conf").read_text(encoding="utf-8"), orig_conf)
        self.assertIsNone(json.loads((self.env.profiles_dir / "proton-pl.json").read_text())["mtu"])
        manifest = json.loads(self.env.manifest_file.read_text(encoding="utf-8"))
        self.assertEqual(len(manifest["entries"]), 1)

        # 2. Blad systemctl stop w restore -> rollback plikow
        self.runner.fail_on.clear()
        self.helper.dispatch(["save", "proton-pl"], json.dumps({"mtu": 1380}))
        self.runner.fail_on[("systemctl", "stop", "wg-quick@proton-pl")] = 1
        rc_rest_fail, _ = self.helper.dispatch(["restore", "proton-pl", "original"])
        self.assertNotEqual(rc_rest_fail, 0)
        self.assertEqual(json.loads((self.env.profiles_dir / "proton-pl.json").read_text())["mtu"], 1380)

    def test_status_split_routing_ok_validation(self) -> None:
        self._import_proton("proton-pl", {"split_mode": "only_in_tunnel"})
        self._add_sys_iface("proton-pl", is_wg=True)
        self.helper.dispatch(["hook-up", "proton-pl"])
        self.runner.nft_table_json = json.dumps(
            {
                "nftables": [
                    {
                        "table": {
                            "family": "inet",
                            "name": "toxicvpn",
                            "comment": "toxicvpn:v1:profile=proton-pl:mode=only_in_tunnel:ks=1:lan_block=0:ipv6_block=1",
                        }
                    },
                    {
                        "rule": {
                            "chain": "route_out",
                            "handle": 10,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "skgid"}}, "right": 987}},
                                {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 256}},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "filter_out",
                            "handle": 11,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"accept": None},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "nat_post",
                            "handle": 12,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"match": {"left": {"meta": {"key": "oifname"}}, "right": "proton-pl"}},
                                {"masquerade": None},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "filter_post",
                            "handle": 13,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"match": {"op": "!=", "left": {"meta": {"key": "oifname"}}, "right": "proton-pl"}},
                                {"drop": None},
                            ],
                        }
                    },
                ]
            }
        )
        rc_ok, resp_ok = self.helper.dispatch(["status"])
        self.assertEqual(rc_ok, 0)
        self.assertTrue(resp_ok["data"]["split_routing_ok"])

        # Falszywy pozytyw: filter_out z samym reject bez accept -> split_routing_ok=False
        saved_json = self.runner.nft_table_json
        self.runner.nft_table_json = json.dumps(
            {
                "nftables": [
                    {
                        "table": {
                            "family": "inet",
                            "name": "toxicvpn",
                            "comment": "toxicvpn:v1:profile=proton-pl:mode=only_in_tunnel:ks=1:lan_block=0:ipv6_block=1",
                        }
                    },
                    {
                        "rule": {
                            "chain": "route_out",
                            "handle": 10,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "skgid"}}, "right": 987}},
                                {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 256}},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "filter_out",
                            "handle": 11,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"reject": {"type": "icmpx", "expr": "admin-prohibited"}},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "nat_post",
                            "handle": 12,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"match": {"left": {"meta": {"key": "oifname"}}, "right": "proton-pl"}},
                                {"masquerade": None},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "filter_post",
                            "handle": 13,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"match": {"op": "!=", "left": {"meta": {"key": "oifname"}}, "right": "proton-pl"}},
                                {"drop": None},
                            ],
                        }
                    },
                ]
            }
        )
        rc_rej, resp_rej = self.helper.dispatch(["status"])
        self.assertEqual(rc_rej, 0)
        self.assertFalse(resp_rej["data"]["split_routing_ok"])

        # Brak reguly drop w filter_post przy ks=1 -> split_routing_ok=False
        self.runner.nft_table_json = json.dumps(
            {
                "nftables": [
                    {
                        "table": {
                            "family": "inet",
                            "name": "toxicvpn",
                            "comment": "toxicvpn:v1:profile=proton-pl:mode=only_in_tunnel:ks=1:lan_block=0:ipv6_block=1",
                        }
                    },
                    {
                        "rule": {
                            "chain": "route_out",
                            "handle": 10,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "skgid"}}, "right": 987}},
                                {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 256}},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "filter_out",
                            "handle": 11,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"accept": None},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "nat_post",
                            "handle": 12,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"match": {"left": {"meta": {"key": "oifname"}}, "right": "proton-pl"}},
                                {"masquerade": None},
                            ],
                        }
                    },
                ]
            }
        )
        rc_nofp, resp_nofp = self.helper.dispatch(["status"])
        self.assertEqual(rc_nofp, 0)
        self.assertFalse(resp_nofp["data"]["split_routing_ok"])

        # Falszywy pozytyw: samo meta mark 0xca6c accept z handle 256 bez regul split -> split_routing_ok=False
        self.runner.nft_table_json = json.dumps(
            {
                "nftables": [
                    {
                        "table": {
                            "family": "inet",
                            "name": "toxicvpn",
                            "comment": "toxicvpn:v1:profile=proton-pl:mode=only_in_tunnel:ks=1:lan_block=0:ipv6_block=1",
                        }
                    },
                    {
                        "rule": {
                            "chain": "filter_out",
                            "handle": 256,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 0xCA6C}},
                                {"accept": None},
                            ],
                        }
                    },
                ]
            }
        )
        rc_fake, resp_fake = self.helper.dispatch(["status"])
        self.assertEqual(rc_fake, 0)
        self.assertFalse(resp_fake["data"]["split_routing_ok"])
        self.runner.nft_table_json = saved_json

        # Usuniecie blackhole z tabeli 51825 -> split_routing_ok=False
        self.runner.table_51825_routes = ["default dev proton-pl metric 100"]
        rc_bad, resp_bad = self.helper.dispatch(["status"])
        self.assertEqual(rc_bad, 0)
        self.assertFalse(resp_bad["data"]["split_routing_ok"])

    def test_restore_all_rp_filters_keeps_state_on_sysctl_error_for_existing_iface(self) -> None:
        self._add_sys_iface("enp2s0", is_wg=False)
        self.env.run_dir.mkdir(parents=True, exist_ok=True)
        rp_file = self.env.run_dir / "rp_filter_enp2s0.json"
        rp_file.write_text(
            json.dumps({"iface": "enp2s0", "original_value": 1, "saved_at": "2026-11-26T18:00:00Z"}),
            encoding="utf-8",
        )
        self.runner.fail_on[("sysctl", "-w")] = 1
        restored = self.helper._restore_all_rp_filters(warnings=None)
        self.assertEqual(restored, [])
        self.assertTrue(rp_file.is_file())

    def test_only_in_tunnel_ipv6_routing_when_block_ipv6_false(self) -> None:
        self._import_proton("proton-pl", {"split_mode": "only_in_tunnel", "block_ipv6": False, "block_ipv6_global": False})
        rc, _ = self.helper.dispatch(["hook-up", "proton-pl"])
        self.assertEqual(rc, 0)
        s_only = [stdin for argv, stdin in self.runner.calls if argv == ["nft", "-f", "-"] and stdin][-1]
        self.assertIn("meta mark 0x100 accept", s_only)
        self.assertNotIn("meta mark 0x100 meta nfproto ipv4 accept", s_only)
        self.assertTrue(
            any(argv == ["ip", "-6", "route", "replace", "default", "dev", "proton-pl", "table", "51825", "metric", "100"] for argv, _ in self.runner.calls)
        )
        self.assertTrue(
            any(argv == ["ip", "-6", "rule", "add", "fwmark", "0x100", "lookup", "51825", "pref", "100"] for argv, _ in self.runner.calls)
        )
        self.helper.dispatch(["hook-down", "proton-pl"])
        self.assertTrue(any(argv == ["ip", "-6", "route", "flush", "table", "51825"] for argv, _ in self.runner.calls))

    def test_status_split_routing_checks_ipv6_when_block_ipv6_false(self) -> None:
        self._import_proton("proton-pl", {"split_mode": "only_in_tunnel", "block_ipv6": False, "block_ipv6_global": False})
        self._add_sys_iface("proton-pl", is_wg=True)
        self.helper.dispatch(["hook-up", "proton-pl"])
        self.runner.nft_table_json = json.dumps(
            {
                "nftables": [
                    {
                        "table": {
                            "family": "inet",
                            "name": "toxicvpn",
                            "comment": "toxicvpn:v1:profile=proton-pl:mode=only_in_tunnel:ks=1:lan_block=0:ipv6_block=0",
                        }
                    },
                    {
                        "rule": {
                            "chain": "route_out",
                            "handle": 10,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "skgid"}}, "right": 987}},
                                {"mangle": {"key": {"meta": {"key": "mark"}}, "value": 256}},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "filter_out",
                            "handle": 11,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"accept": None},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "nat_post",
                            "handle": 12,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"match": {"left": {"meta": {"key": "oifname"}}, "right": "proton-pl"}},
                                {"masquerade": None},
                            ],
                        }
                    },
                    {
                        "rule": {
                            "chain": "filter_post",
                            "handle": 13,
                            "expr": [
                                {"match": {"left": {"meta": {"key": "mark"}}, "right": 256}},
                                {"match": {"op": "!=", "left": {"meta": {"key": "oifname"}}, "right": "proton-pl"}},
                                {"drop": None},
                            ],
                        }
                    },
                ]
            }
        )
        rc_ok, resp_ok = self.helper.dispatch(["status"])
        self.assertEqual(rc_ok, 0)
        self.assertTrue(resp_ok["data"]["split_routing_ok"])

        self.runner.table_51825_routes_v6 = ["default dev proton-pl metric 100"]
        rc_bad, resp_bad = self.helper.dispatch(["status"])
        self.assertEqual(rc_bad, 0)
        self.assertFalse(resp_bad["data"]["split_routing_ok"])

    def test_audit_fixes_reapply_up_switch_forward_tunnelvision_keepalive_and_save_noop(self) -> None:
        self._import_proton("prof-a")
        self._import_proton("prof-b")

        # 1. reapply na nieaktywnym profilu -> INVALID_ARGS, zero zmian nft
        self.runner.calls.clear()
        rc_re, resp_re = self.helper.dispatch(["reapply", "prof-a"])
        self.assertNotEqual(rc_re, 0)
        self.assertEqual(resp_re["error_code"], "INVALID_ARGS")
        self.assertFalse(any(argv == ["nft", "-f", "-"] for argv, _ in self.runner.calls))

        # 2. up na juz aktywnym innym profilu -> INVALID_ARGS
        self._add_sys_iface("prof-a", is_wg=True)
        rc_up2, resp_up2 = self.helper.dispatch(["up", "prof-b"])
        self.assertNotEqual(rc_up2, 0)
        self.assertEqual(resp_up2["error_code"], "INVALID_ARGS")

        # 3. switch na juz aktywny profil -> no-op bez tabeli switching
        self.runner.calls.clear()
        rc_sw, resp_sw = self.helper.dispatch(["switch", "prof-a"])
        self.assertEqual(rc_sw, 0)
        self.assertEqual(resp_sw["data"]["active_profile"], "prof-a")
        self.assertFalse(any(argv == ["nft", "-f", "-"] for argv, _ in self.runner.calls))

        # 4. block_forward=True dodaje filter_fwd oraz CGNAT nie jest w LAN_NETS
        self.assertNotIn("100.64.0.0/10", self.mod.LAN_NETS)
        self.assertIn("100.64.0.0/10", self.mod.CGNAT_NETS)
        rc_save, resp_save = self.helper.dispatch(
            ["save", "prof-a"],
            stdin_text=json.dumps({"is_import": False, "conf_text": None, "reapply_if_active": True, "block_forward": True}),
        )
        self.assertEqual(rc_save, 0)
        nft_scripts = [stdin for argv, stdin in self.runner.calls if argv == ["nft", "-f", "-"] and stdin]
        self.assertTrue(any("chain filter_fwd" in s for s in nft_scripts))

        # 5. save bez zmian nie tworzy zbednego backupu
        rc_noop, resp_noop = self.helper.dispatch(
            ["save", "prof-a"],
            stdin_text=json.dumps({"is_import": False, "conf_text": None, "block_forward": True}),
        )
        self.assertEqual(rc_noop, 0)
        self.assertIsNone(resp_noop["data"]["backup_file"])
        self.assertIsNone(resp_noop["data"]["step_id"])

        # 6. only_in_tunnel z kill_switch=False nadal ma filter_post drop (TunnelVision)
        nft_only = self.mod.build_nft_script(
            profile="prof-a",
            settings={
                "split_mode": "only_in_tunnel",
                "kill_switch": False,
                "block_lan": False,
                "block_ipv6": True,
                "block_ipv6_global": False,
                "block_forward": False,
            },
            split_gid=987,
            router_dns=None,
            tunnel_dns="10.2.0.1",
            wg_endpoints=[],
        )
        self.assertIn('meta mark 0x100 iifname != "prof-a" oifname != "lo" oifname != "prof-a" drop', nft_only)

        # 7. PersistentKeepalive per [Peer] przy wielu peerach i odwroconej kolejnosci sekcji
        multi_conf = (
            "[Peer]\nPublicKey = P1=\nAllowedIPs = 10.0.0.0/8\n"
            "[Peer]\nPublicKey = P2=\nAllowedIPs = 10.1.0.0/16\n"
            "[Interface]\nPrivateKey = K=\nAddress = 10.2.0.2/32\n"
        )
        parsed_multi = self.mod.parse_and_validate_conf(multi_conf, allow_disabled_dns=False)
        rendered_multi = self.mod.render_managed_conf(
            parsed_multi,
            "prof-m",
            {"split_mode": "off", "dns_mode": "system", "persistent_keepalive": 25},
            self.mod.HELPER_PATH,
        )
        self.assertEqual(rendered_multi.count("PersistentKeepalive = 25"), 2)

        # 8. Scislejszy parser odrzuca ';' oraz '[ Interface ]', a DNS z inline '#' zachowuje adres
        with self.assertRaises(self.mod.HelperError):
            self.mod.parse_and_validate_conf("[Interface]\n; bad\nPrivateKey = K=\n[Peer]\nPublicKey = P=\n")
        with self.assertRaises(self.mod.HelperError):
            self.mod.parse_and_validate_conf("[ Interface ]\nPrivateKey = K=\n[Peer]\nPublicKey = P=\n")
        parsed_dns = self.mod.parse_and_validate_conf(
            "[Interface]\nPrivateKey = K=\nDNS = 10.2.0.1 # proton\n[Peer]\nPublicKey = P=\nAllowedIPs = 0.0.0.0/0 # all\n"
        )
        self.assertEqual(parsed_dns.extracted_tunnel_dns, "10.2.0.1")
        self.assertEqual(parsed_dns.profile_kind, "full_tunnel")

class TestOrphanRecovery(HelperTestBase):
    """Odzyskiwanie osieroconych profili zarzadzanych po utracie /var/lib/toxicvpn.
    EN: Recovery of orphaned managed profiles after /var/lib/toxicvpn was lost."""

    def _make_orphan(self, name: str = "proton-pl") -> None:
        rc, _ = self._import_proton(name)
        self.assertEqual(rc, 0)
        meta = self.env.profiles_dir / f"{name}.json"
        self.assertTrue(meta.is_file())
        meta.unlink()
        self.env.manifest_file.unlink()

    def test_scan_marks_orphan_without_forbidden_flag(self) -> None:
        self._make_orphan()
        rc, resp = self.helper.dispatch(["adopt", "scan"])
        self.assertEqual(rc, 0)
        files = resp["data"]["unmanaged_files"]
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0]["orphan"])
        self.assertFalse(files[0]["has_forbidden"])
        self.assertEqual(files[0]["suggested_profile"], "proton-pl")

    def test_recover_orphan_restores_metadata_and_keeps_bak0(self) -> None:
        self._make_orphan()
        bak0 = self.env.wg_dir / "proton-pl.conf.VPNbak0"
        bak0_before = bak0.read_text(encoding="utf-8")
        rc, resp = self.helper.dispatch(
            ["adopt", "import", "proton-pl"],
            json.dumps({"source_filename": "proton-pl.conf"}),
        )
        self.assertEqual(rc, 0, resp)
        self.assertTrue((self.env.profiles_dir / "proton-pl.json").is_file())
        self.assertEqual(bak0.read_text(encoding="utf-8"), bak0_before)
        conf_text = (self.env.wg_dir / "proton-pl.conf").read_text(encoding="utf-8")
        self.assertEqual(conf_text.count("BEGIN TOXICVPN MANAGED"), 1)

    def test_recover_orphan_uses_archived_settings(self) -> None:
        rc, _ = self._import_proton("proton-pl", {"settings": {"split_mode": "only_in_tunnel"}})
        self.assertEqual(rc, 0)
        (self.env.profiles_dir / "proton-pl.json").unlink()
        self.env.manifest_file.unlink()
        rc, resp = self.helper.dispatch(
            ["adopt", "import", "proton-pl"],
            json.dumps({"source_filename": "proton-pl.conf"}),
        )
        self.assertEqual(rc, 0, resp)
        meta = json.loads((self.env.profiles_dir / "proton-pl.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["split_mode"], "only_in_tunnel")

    def test_recover_orphan_without_bak0_rebuilds_original(self) -> None:
        self._make_orphan()
        (self.env.wg_dir / "proton-pl.conf.VPNbak0").unlink()
        rc, resp = self.helper.dispatch(
            ["adopt", "import", "proton-pl"],
            json.dumps({"source_filename": "proton-pl.conf"}),
        )
        self.assertEqual(rc, 0, resp)
        bak0_text = (self.env.wg_dir / "proton-pl.conf.VPNbak0").read_text(encoding="utf-8")
        self.assertNotIn("TOXICVPN", bak0_text)
        self.assertIn("DNS = 10.2.0.1", bak0_text)

    def test_recover_requires_same_profile_name(self) -> None:
        self._make_orphan()
        rc, resp = self.helper.dispatch(
            ["adopt", "import", "other"],
            json.dumps({"source_filename": "proton-pl.conf"}),
        )
        self.assertNotEqual(rc, 0)
        self.assertEqual(resp["error_code"], "INVALID_ARGS")

    def test_scan_reports_forbidden_detail(self) -> None:
        self.env.wg_dir.mkdir(parents=True, exist_ok=True)
        bad = SAMPLE_PROTON_CONF.replace("[Peer]", "PostUp = echo x\n[Peer]", 1)
        (self.env.wg_dir / "bad.conf").write_text(bad, encoding="utf-8")
        rc, resp = self.helper.dispatch(["adopt", "scan"])
        self.assertEqual(rc, 0)
        entry = resp["data"]["unmanaged_files"][0]
        self.assertTrue(entry["has_forbidden"])
        self.assertIn("PostUp", entry["forbidden_detail"])

    def test_derive_settings_from_managed_block(self) -> None:
        raw = (
            "[Interface]\n# TOXICVPN-DISABLED-DNS: DNS = 10.2.0.1\n"
            "# --- BEGIN TOXICVPN MANAGED ---\nTable = off\nMTU = 1380\n"
            "# --- END TOXICVPN MANAGED ---\n"
        )
        self.assertEqual(
            self.mod.derive_settings_from_managed(raw),
            {"split_mode": "only_in_tunnel", "mtu": 1380},
        )


if __name__ == "__main__":
    unittest.main()
