"""Testy struktury projektu, kontraktow i skryptow dla Iteracji 1 toxicvpn.
EN: Project structure, contracts, and scripts tests for toxicvpn Iteration 1."""

from __future__ import annotations

import json
import re
import subprocess
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestIteration1Structure(unittest.TestCase):
    """Weryfikuje istnienie wymaganych katalogow i plikow Iteracji 1.
    EN: Verifies the existence of required directories and files for Iteration 1."""

    REQUIRED_DIRS = (
        "docs",
        "bin",
        "core",
        "ui",
        "install",
        "assets",
        "scripts",
        "tests",
    )

    REQUIRED_FILES = (
        ".gitignore",
        "docs/SPEC_v5.1.md",
        "docs/CONTRACTS.md",
        "docs/STAGE0_REPORT.md",
        "core/__init__.py",
        "ui/__init__.py",
        "tests/__init__.py",
        "tests/test_contracts.py",
        "scripts/stage0_probe.sh",
        "scripts/worker_vm_prep.sh",
    )

    def test_required_directories_exist(self) -> None:
        for rel_dir in self.REQUIRED_DIRS:
            with self.subTest(directory=rel_dir):
                self.assertTrue((PROJECT_ROOT / rel_dir).is_dir())

    def test_required_files_exist(self) -> None:
        for rel_file in self.REQUIRED_FILES:
            with self.subTest(file=rel_file):
                self.assertTrue((PROJECT_ROOT / rel_file).is_file())


class TestGitignoreRules(unittest.TestCase):
    """Weryfikuje wykluczenia sekretow WireGuard i obrazow VM w .gitignore.
    EN: Verifies exclusions of WireGuard secrets and VM images in .gitignore."""

    def test_gitignore_blocks_sensitive_and_vm_patterns(self) -> None:
        content = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
        lines = {line.strip() for line in content.splitlines() if line.strip() and not line.strip().startswith("#")}

        required_patterns = (
            "*.conf",
            "*.VPNbak*",
            "*.key",
            "*.pem",
            "*.qcow2",
            "*.img",
            "*.iso",
            ".venv/",
        )
        for pattern in required_patterns:
            with self.subTest(pattern=pattern):
                self.assertIn(pattern, lines)


class TestShellScriptsSyntax(unittest.TestCase):
    """Weryfikuje poprawnosc skladni skryptow bash za pomoca bash -n.
    EN: Verifies bash script syntax validity using bash -n."""

    SCRIPTS = (
        "scripts/stage0_probe.sh",
        "scripts/worker_vm_prep.sh",
    )

    def test_bash_syntax_valid(self) -> None:
        for rel_script in self.SCRIPTS:
            script_path = PROJECT_ROOT / rel_script
            with self.subTest(script=rel_script):
                proc = subprocess.run(
                    ["bash", "-n", str(script_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)


class TestDocsAndContractsConsistency(unittest.TestCase):
    """Weryfikuje spojnosc SPEC_v5.1.md oraz CONTRACTS.md.
    EN: Verifies consistency between SPEC_v5.1.md and CONTRACTS.md."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.spec_text = (PROJECT_ROOT / "docs/SPEC_v5.1.md").read_text(encoding="utf-8")
        cls.contracts_text = (PROJECT_ROOT / "docs/CONTRACTS.md").read_text(encoding="utf-8")

    def test_all_15_helper_subcommands_present_in_contracts(self) -> None:
        subcommands = (
            "version",
            "status",
            "up",
            "down",
            "switch",
            "reapply",
            "hook-up",
            "hook-down",
            "save",
            "adopt",
            "delete",
            "restore",
            "autostart",
            "convenient",
            "emergency-reset",
        )
        self.assertEqual(len(subcommands), 15)
        for cmd in subcommands:
            with self.subTest(subcommand=cmd):
                self.assertRegex(self.contracts_text, rf"`{re.escape(cmd)}[\s`]")

    def test_five_v51_fixes_present_in_spec(self) -> None:
        required_markers = (
            "/run/toxicvpn/switching",
            "ip -6 rule add fwmark 0x100 lookup main pref 100",
            "tcp flags syn / syn,rst tcp option maxseg size set rt mtu",
            "meta skgid <gid>",
            'meta mark 0x100 oifname != "lo" oifname != "<iface>" masquerade',
            "# TOXICVPN-DISABLED-DNS:",
            "--require-vpn",
            "--allow-without-vpn",
            "restore <profil> original",
            "restore <profil> back <N>",
            "restore <profil> step <STEP_ID>",
        )
        for marker in required_markers:
            with self.subTest(marker=marker):
                self.assertIn(marker, self.spec_text)

    def test_nft_comment_format_present(self) -> None:
        expected = (
            "toxicvpn:v1:profile=<P>:mode=<off|exclude|only_in_tunnel|switching>"
            ":ks=<0|1>:lan_block=<0|1>:ipv6_block=<0|1>"
        )
        self.assertIn(expected, self.contracts_text)

    def test_split_run_flags_and_exit_code_present(self) -> None:
        self.assertIn("--require-vpn", self.contracts_text)
        self.assertIn("--allow-without-vpn", self.contracts_text)
        self.assertIn("`77`", self.contracts_text)

    def test_regex_constants_compile_and_validate(self) -> None:
        profile_match = re.search(r'PROFILE_NAME_REGEX\s*=\s*r"([^"]+)"', self.contracts_text)
        iface_match = re.search(r'IFACE_NAME_REGEX\s*=\s*r"([^"]+)"', self.contracts_text)
        source_match = re.search(r'SOURCE_FILENAME_REGEX\s*=\s*r"([^"]+)"', self.contracts_text)
        self.assertIsNotNone(profile_match)
        self.assertIsNotNone(iface_match)
        self.assertIsNotNone(source_match)

        profile_re = re.compile(profile_match.group(1))
        iface_re = re.compile(iface_match.group(1))
        source_re = re.compile(source_match.group(1))

        self.assertIsNotNone(profile_re.match("proton-pl"))
        self.assertIsNotNone(profile_re.match("wg0"))
        self.assertIsNone(profile_re.match("-bad"))
        self.assertIsNone(profile_re.match("a" * 16))
        self.assertIsNone(profile_re.match("bad.name"))

        self.assertIsNotNone(iface_re.match("enp2s0"))
        self.assertIsNotNone(iface_re.match("eth0.100"))
        self.assertIsNone(iface_re.match("a" * 16))

        self.assertIsNotNone(source_re.match("pl-free-01.protonvpn.udp.conf"))
        self.assertIsNotNone(source_re.match("ProtonV1-US-NY-801 (test).conf"))
        self.assertIsNone(source_re.match(".hidden.conf"))
        self.assertIsNone(source_re.match(" leading-space.conf"))
        self.assertIsNone(source_re.match("../secret.conf"))
        self.assertIsNone(source_re.match("/etc/wireguard/wg0.conf"))
        self.assertIsNone(source_re.match("wg0.txt"))

    def test_adopt_and_save_import_contract_frozen(self) -> None:
        self.assertIn("source_filename", self.contracts_text)
        self.assertNotIn("source_path", self.contracts_text)
        self.assertNotIn("raw_conf", self.contracts_text)
        self.assertIn('"is_import": true', self.contracts_text)
        self.assertIn('"conf_text": str', self.contracts_text)
        self.assertIn("Położenie jedyne i obowiązkowe:", self.contracts_text)
        self.assertNotIn("Fallback (zależny od wyniku Etapu 0)", self.contracts_text)

    def test_json_examples_in_contracts_are_valid_and_complete(self) -> None:
        json_blocks = re.findall(r"```json\n(.*?)\n```", self.contracts_text, flags=re.DOTALL)
        self.assertGreaterEqual(len(json_blocks), 5)

        parsed_objects = []
        for idx, raw_block in enumerate(json_blocks):
            with self.subTest(json_block=idx):
                parsed = json.loads(raw_block)
                self.assertIsInstance(parsed, dict)
                parsed_objects.append(parsed)

        profile_examples = [obj for obj in parsed_objects if "profile_kind" in obj]
        self.assertEqual(len(profile_examples), 1)
        expected_profile_keys = {
            "schema_version",
            "profile",
            "original_filename",
            "profile_kind",
            "kill_switch",
            "block_ipv6",
            "block_ipv6_global",
            "block_lan",
            "block_forward",
            "split_mode",
            "dns_mode",
            "tunnel_dns",
            "custom_dns",
            "fallback_dns",
            "mtu",
            "persistent_keepalive",
            "updated_at",
        }
        self.assertEqual(set(profile_examples[0].keys()), expected_profile_keys)
        self.assertEqual(profile_examples[0]["schema_version"], 1)

        manifest_examples = [obj for obj in parsed_objects if "next_step_id" in obj]
        self.assertEqual(len(manifest_examples), 1)
        self.assertEqual(set(manifest_examples[0].keys()), {"schema_version", "next_step_id", "entries"})
        self.assertEqual(manifest_examples[0]["schema_version"], 1)
        self.assertGreaterEqual(len(manifest_examples[0]["entries"]), 1)
        expected_entry_keys = {
            "step_id",
            "timestamp",
            "profile",
            "action",
            "backup_file",
            "profile_json_snapshot",
            "note",
        }
        self.assertEqual(set(manifest_examples[0]["entries"][0].keys()), expected_entry_keys)

        rp_examples = [obj for obj in parsed_objects if "original_value" in obj]
        self.assertEqual(len(rp_examples), 1)
        self.assertEqual(set(rp_examples[0].keys()), {"iface", "original_value", "saved_at"})


if __name__ == "__main__":
    unittest.main()
