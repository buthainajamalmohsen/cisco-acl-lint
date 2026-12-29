"""Unit tests for cisco-acl-lint."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from cisco_acl_lint.cli import main
from cisco_acl_lint.formatters import format_json, format_sarif, format_text
from cisco_acl_lint.parser import parse_config
from cisco_acl_lint.rules import run_checks

ROOT = Path(__file__).resolve().parent.parent


class TestCiscoAclLint(unittest.TestCase):
    def test_insecure_example_triggers_expected_rules(self) -> None:
        cfg_path = ROOT / "examples" / "insecure_branch.cfg"
        cfg = parse_config(cfg_path.read_text(encoding="utf-8"), path=str(cfg_path))
        findings = run_checks(cfg)
        ids = {f.rule_id for f in findings}
        for expected in ("ACL001", "ACL002", "ACL003", "ACL004", "ACL005", "ACL006", "ACL007", "ACL008", "VLAN001", "VLAN002", "VLAN003", "VLAN004", "VLAN005"):
            self.assertIn(expected, ids, f"Missing expected rule {expected}; got {sorted(ids)}")

    def test_hardened_example_is_clean(self) -> None:
        cfg_path = ROOT / "examples" / "hardened_branch.cfg"
        cfg = parse_config(cfg_path.read_text(encoding="utf-8"), path=str(cfg_path))
        findings = run_checks(cfg)
        self.assertEqual(findings, [])

    def test_subnet_shadowing_detection(self) -> None:
        text = """
ip access-list extended SUBNET-TEST
 permit ip 10.0.0.0 0.0.255.255 host 10.1.0.5
 permit tcp 10.0.1.0 0.0.0.255 host 10.1.0.5 eq 443
interface Vlan1
 ip access-group SUBNET-TEST in
"""
        findings = run_checks(parse_config(text, path="subnet.cfg"))
        self.assertTrue(any(f.rule_id == "ACL005" for f in findings))

    def test_ignore_flag_filters_rules(self) -> None:
        text = """
ip access-list extended TEST
 permit ip any any
"""
        findings = run_checks(parse_config(text, path="test.cfg"), ignore={"ACL001", "ACL006"})
        self.assertEqual(findings, [])

    def test_shutdown_interface_is_skipped(self) -> None:
        text = """
interface FastEthernet0/9
 switchport mode access
 shutdown
"""
        findings = run_checks(parse_config(text, path="shut.cfg"))
        self.assertEqual(findings, [])

    def test_json_and_sarif_output(self) -> None:
        cfg_path = ROOT / "examples" / "insecure_branch.cfg"
        findings = run_checks(parse_config(cfg_path.read_text(encoding="utf-8"), path="insecure.cfg"))

        text_out = format_text(findings)
        self.assertIn("ACL001", text_out)

        json_data = json.loads(format_json(findings))
        self.assertEqual(json_data["tool"], "cisco-acl-lint")
        self.assertEqual(json_data["total"], len(findings))

        sarif_data = json.loads(format_sarif(findings))
        self.assertEqual(sarif_data["version"], "2.1.0")
        self.assertEqual(len(sarif_data["runs"][0]["results"]), len(findings))

    def test_cli_exit_codes(self) -> None:
        insecure = str(ROOT / "examples" / "insecure_branch.cfg")
        hardened = str(ROOT / "examples" / "hardened_branch.cfg")
        self.assertEqual(main([hardened, "--fail-on", "low"]), 0)
        self.assertEqual(main([insecure, "--fail-on", "high"]), 1)
        self.assertEqual(main([insecure, "--fail-on", "none"]), 0)
        self.assertEqual(main(["does-not-exist.cfg"]), 2)


if __name__ == "__main__":
    unittest.main()
