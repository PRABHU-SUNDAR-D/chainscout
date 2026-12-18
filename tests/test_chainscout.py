import io
import tempfile
import unittest
from pathlib import Path
from chainscout import render_html, render_pdf, scan_paths, scan_text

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

if __name__=="__main__": unittest.main()
