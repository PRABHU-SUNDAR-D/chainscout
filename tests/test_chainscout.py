import io
import tempfile
import unittest
from unittest.mock import patch, Mock
from pathlib import Path
from chainscout import render_html, render_pdf, run_slither, scan_paths, scan_text

class ScannerTests(unittest.TestCase):
    def test_tx_origin(self):
        self.assertIn("CS001",{f.rule_id for f in scan_text("contract A { function f() public { require(tx.origin == owner); } }")})
    def test_comments_strings_ignored(self):
        self.assertEqual([],scan_text('// tx.origin\ncontract A { string s = "selfdestruct(x)"; /* delegatecall(x); */ }'))
    def test_line_numbers(self):
        f=scan_text("contract A {\n// comment\nfunction f() public { block.timestamp; }\n}")
        self.assertEqual(3,f[0].line)
    def test_more_patterns(self):
        ids={x.rule_id for x in scan_text('contract A { function f(address x) public { x.call(""); x.delegatecall(""); assembly {} } }')}
        self.assertTrue({"CS002","CS003","CS007"}.issubset(ids))
    def test_blockhash(self):
        self.assertIn("CS008",{x.rule_id for x in scan_text("bytes32 x = blockhash(block.number - 1);")})
    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/"A.sol").write_text("contract A { function f() public { tx.origin; } }")
            self.assertEqual(1,len(scan_paths([Path(d)])))
    def test_html_escapes_untrusted_text(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"report.html"; render_html(scan_text("contract A { tx.origin; }","<unsafe>.sol"),out)
            self.assertIn("&lt;unsafe&gt;.sol",out.read_text())
    def test_empty_report(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"report.html"; render_html([],out)
            self.assertIn("does not mean the project is secure",out.read_text())
    def test_pdf_report(self):
        out=io.BytesIO()
        render_pdf(scan_text("contract A { tx.origin; }"),out,files_scanned=1)
        self.assertTrue(out.getvalue().startswith(b"%PDF-"))
    def test_pdf_empty_report(self):
        out=io.BytesIO()
        render_pdf([],out,files_scanned=2)
        self.assertTrue(out.getvalue().startswith(b"%PDF-"))


class SlitherIntegrationTests(unittest.TestCase):
    @patch("chainscout.shutil.which", return_value="/usr/bin/slither")
    @patch("chainscout.subprocess.run")
    def test_maps_slither_detector_to_finding(self, run, which):
        run.return_value = Mock(returncode=1, stdout='{"results":{"detectors":[{"check":"reentrancy-eth","impact":"High","confidence":"Medium","description":"External call before state update","elements":[{"source_mapping":{"filename_relative":"src/Vault.sol","lines":[42]}}]}]}}', stderr="")
        findings = run_slither([Path("project")])
        self.assertEqual(1, len(findings))
        self.assertEqual("SLITHER:reentrancy-eth", findings[0].rule_id)
        self.assertEqual("high", findings[0].severity)
        self.assertEqual("src/Vault.sol", findings[0].file)
        self.assertEqual(42, findings[0].line)
        self.assertIn("External call", findings[0].evidence)

    @patch("chainscout.shutil.which", return_value=None)
    def test_missing_slither_has_actionable_error(self, which):
        with self.assertRaisesRegex(RuntimeError, "pip install slither-analyzer"):
            run_slither([Path("project")])

    @patch("chainscout.shutil.which", return_value="/usr/bin/slither")
    @patch("chainscout.subprocess.run")
    def test_invalid_slither_json_is_reported(self, run, which):
        run.return_value = Mock(returncode=0, stdout="not-json", stderr="")
        with self.assertRaisesRegex(RuntimeError, "Invalid Slither JSON"):
            run_slither([Path("project")])

    @patch("chainscout.shutil.which", return_value="/usr/bin/slither")
    @patch("chainscout.subprocess.run")
    def test_slither_timeout_is_reported(self, run, which):
        from subprocess import TimeoutExpired
        run.side_effect = TimeoutExpired("slither", 120)
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            run_slither([Path("project")])

    @patch("chainscout.shutil.which", return_value="/usr/bin/slither")
    @patch("chainscout.subprocess.run")
    def test_slither_execution_error_is_reported(self, run, which):
        run.return_value = Mock(returncode=2, stdout="", stderr="solc not found")
        with self.assertRaisesRegex(RuntimeError, "solc not found"):
            run_slither([Path("project")])



class FixtureRegressionTests(unittest.TestCase):
    def test_intentionally_risky_fixture_triggers_expected_candidates(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "examples" / "intentionally_risky.sol").read_text(encoding="utf-8")
        ids = {finding.rule_id for finding in scan_text(source, "examples/intentionally_risky.sol")}
        self.assertTrue({"CS001", "CS003", "CS004"}.issubset(ids))

    def test_safe_pattern_fixture_has_no_configured_matches(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "examples" / "safe_example.sol").read_text(encoding="utf-8")
        self.assertEqual([], scan_text(source, "examples/safe_example.sol"))


if __name__=="__main__": unittest.main()
