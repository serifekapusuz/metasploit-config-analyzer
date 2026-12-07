"""Metasploit çevrimdışı yapılandırma analiz aracı birim testleri."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from msf_config_analyzer.analyzer import ConfigAnalyzer  # noqa: E402
from msf_config_analyzer.models import ConfigRecord, ImpactCategory, Severity  # noqa: E402
from msf_config_analyzer.parser import load_configs_from_path  # noqa: E402
from msf_config_analyzer.reporter import write_all_reports  # noqa: E402


class TestConsistencyRules(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = ConfigAnalyzer()
        self.scope = ["10.10.0.0/16", "192.168.56.0/24"]

    def test_valid_config_scores_100(self) -> None:
        rec = ConfigRecord(
            record_id="T-VALID",
            title="Geçerli Kayıt",
            module="exploit/linux/http/sample",
            target_os="linux",
            target_arch="x64",
            authorized_scope=self.scope,
            options={
                "RHOSTS": "192.168.56.50",
                "RPORT": "443",
                "SSL": "true",
                "TARGETURI": "/api",
                "PAYLOAD": "linux/x64/meterpreter/reverse_tcp",
                "LHOST": "192.168.56.1",
                "LPORT": "4444",
                "THREADS": "8",
                "ConnectTimeout": "10",
                "WORKSPACE": "lab_ok",
            },
        )
        res = self.analyzer.analyze_record(rec)
        self.assertEqual(res.status, "TUTARLI")
        self.assertEqual(res.consistency_score, 100)
        self.assertEqual(len(res.findings), 0)

    def test_missing_rhosts_and_lhost(self) -> None:
        rec = ConfigRecord(
            record_id="T-MISS",
            title="Eksik Parametreler",
            module="exploit/linux/http/sample",
            options={"PAYLOAD": "linux/x64/meterpreter/reverse_tcp"},
        )
        res = self.analyzer.analyze_record(rec)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("MSF-R01B", rule_ids)
        self.assertIn("MSF-R01C", rule_ids)
        self.assertEqual(res.status, "KRITIK_HATALI")

    def test_invalid_rhosts_and_port_range(self) -> None:
        rec = ConfigRecord(
            record_id="T-SYNTAX",
            title="Geçersiz IP ve Port",
            module="auxiliary/scanner/http/title",
            options={"RHOSTS": "192.168.56.999", "RPORT": "99999"},
        )
        res = self.analyzer.analyze_record(rec)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("MSF-R02", rule_ids)
        self.assertIn("MSF-R03", rule_ids)

    def test_loopback_lhost_causes_false_negative(self) -> None:
        rec = ConfigRecord(
            record_id="T-LOOPBACK",
            title="Loopback LHOST",
            module="exploit/linux/http/sample",
            authorized_scope=self.scope,
            options={
                "RHOSTS": "192.168.56.100",
                "RPORT": "80",
                "PAYLOAD": "linux/x64/meterpreter/reverse_tcp",
                "LHOST": "127.0.0.1",
                "LPORT": "4444",
            },
        )
        res = self.analyzer.analyze_record(rec)
        loop_findings = [f for f in res.findings if f.rule_id == "MSF-R04B"]
        self.assertEqual(len(loop_findings), 1)
        self.assertEqual(loop_findings[0].impact_category, ImpactCategory.FALSE_NEGATIVE)

    def test_ssl_port_mismatch_both_directions(self) -> None:
        rec_https_no_ssl = ConfigRecord(
            record_id="T-SSL1",
            title="443 SSL false",
            module="auxiliary/scanner/http/http_version",
            authorized_scope=self.scope,
            options={"RHOSTS": "10.10.1.1", "RPORT": "443", "SSL": "false"},
        )
        res1 = self.analyzer.analyze_record(rec_https_no_ssl)
        self.assertIn("MSF-R07A", {f.rule_id for f in res1.findings})

        rec_http_with_ssl = ConfigRecord(
            record_id="T-SSL2",
            title="80 SSL true",
            module="auxiliary/scanner/http/http_version",
            authorized_scope=self.scope,
            options={"RHOSTS": "10.10.1.1", "RPORT": "80", "SSL": "true"},
        )
        res2 = self.analyzer.analyze_record(rec_http_with_ssl)
        self.assertIn("MSF-R07B", {f.rule_id for f in res2.findings})

    def test_payload_os_and_arch_mismatch(self) -> None:
        rec = ConfigRecord(
            record_id="T-ARCH",
            title="OS ve Mimari Uyumsuzluğu",
            module="exploit/linux/misc/sample",
            target_os="linux",
            target_arch="x64",
            authorized_scope=self.scope,
            options={
                "RHOSTS": "10.10.1.5",
                "RPORT": "9000",
                "PAYLOAD": "windows/x86/meterpreter/reverse_tcp",
                "LHOST": "10.10.1.1",
                "LPORT": "4444",
            },
        )
        res = self.analyzer.analyze_record(rec)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("MSF-R08A", rule_ids)
        self.assertIn("MSF-R08B", rule_ids)

    def test_out_of_scope_and_nat_mismatch(self) -> None:
        rec = ConfigRecord(
            record_id="T-SCOPE",
            title="Kapsam Dışı Hedef",
            module="exploit/linux/http/sample",
            authorized_scope=self.scope,
            options={
                "RHOSTS": "198.51.100.20",
                "RPORT": "443",
                "SSL": "true",
                "PAYLOAD": "linux/x64/meterpreter/reverse_tcp",
                "LHOST": "192.168.56.2",
                "LPORT": "4444",
            },
        )
        res = self.analyzer.analyze_record(rec)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("MSF-R10", rule_ids)
        self.assertIn("MSF-R05", rule_ids)

    def test_auxiliary_with_payload_and_targeturi_and_workspace(self) -> None:
        rec = ConfigRecord(
            record_id="T-AUX",
            title="Auxiliary + Payload + TARGETURI + default workspace",
            module="auxiliary/scanner/http/dir_scanner",
            authorized_scope=self.scope,
            options={
                "RHOSTS": "10.10.5.5",
                "RPORT": "80",
                "SSL": "false",
                "TARGETURI": "admin",
                "PAYLOAD": "linux/x64/shell_reverse_tcp",
                "LHOST": "10.10.5.1",
                "LPORT": "4444",
                "WORKSPACE": "default",
                "THREADS": "128",
                "ConnectTimeout": "0",
            },
        )
        res = self.analyzer.analyze_record(rec)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("MSF-R11B", rule_ids)
        self.assertIn("MSF-R11C", rule_ids)
        self.assertIn("MSF-R12", rule_ids)
        self.assertIn("MSF-R13", rule_ids)
        self.assertIn("MSF-R14", rule_ids)


class TestParsersAndReporting(unittest.TestCase):
    def test_load_all_project_datasets(self) -> None:
        records = load_configs_from_path(ROOT / "data")
        # 3 reference + 14 synthetic JSON + 2 show_options txt + 1 faulty rc = 20 kayıt
        self.assertEqual(len(records), 20)

        analyzer = ConfigAnalyzer()
        summary = analyzer.analyze_batch(records)
        self.assertEqual(summary.total_records, 20)
        self.assertEqual(summary.consistent_records, 4)  # 3 reference + SYN-001
        self.assertEqual(summary.inconsistent_records, 16)
        self.assertGreater(summary.total_findings, 20)

        with tempfile.TemporaryDirectory() as tmp:
            written = write_all_reports(summary, Path(tmp))
            for path in written.values():
                self.assertTrue(path.exists())
                self.assertGreater(path.stat().st_size, 200)


if __name__ == "__main__":
    unittest.main()
