import tempfile
import unittest
from pathlib import Path
from chainscout import render_html, scan_paths, scan_text

class ScannerTests(unittest.TestCase):
    def test_tx_origin_detected(self):
        self.assertIn("CS001",{f.rule_id for f in scan_text("contract A { function f() public { require(tx.origin == owner); } }")})
    def test_comments_and_strings_ignored(self):
        self.assertEqual([],scan_text('// tx.origin\ncontract A { string x = "selfdestruct(x)"; /* delegatecall(x); */ }'))
    def test_line_numbers_preserved(self):
        findings=scan_text("contract A {\n// comment\nfunction f() public { block.timestamp; }\n}")
        self.assertEqual(3,findings[0].line)
    def test_multiple_patterns(self):
        ids={f.rule_id for f in scan_text('contract A { function f(address x) public { x.call(""); x.delegatecall(""); assembly { } } }')}
        self.assertTrue({"CS002","CS003","CS007"}.issubset(ids))
    def test_blockhash(self):
        self.assertIn("CS008",{f.rule_id for f in scan_text("bytes32 x = blockhash(block.number - 1);")})
    def test_scan_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"A.sol"; p.write_text("contract A { function f() public { tx.origin; } }")
            self.assertEqual(1,len(scan_paths([Path(tmp)])))
    def test_html_report_escapes_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"report.html"
            render_html(scan_text("contract A { function f() public { tx.origin; } }","<unsafe>.sol"),out)
            self.assertIn("&lt;unsafe&gt;.sol",out.read_text())
    def test_empty_html_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"report.html"; render_html([],out)
            self.assertIn("does not mean the project is secure",out.read_text())

if __name__=="__main__": unittest.main()
