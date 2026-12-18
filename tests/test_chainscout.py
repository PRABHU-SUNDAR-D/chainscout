import unittest
from chainscout import scan_text

class ScannerTests(unittest.TestCase):
    def test_tx_origin_detected(self):
        self.assertIn("CS001",{f.rule_id for f in scan_text("contract A { function f() public { require(tx.origin == owner); } }")})
    def test_comments_ignored(self):
        self.assertEqual([],scan_text("// tx.origin\ncontract A { /* selfdestruct(x); */ }"))
    def test_call_patterns(self):
        ids={f.rule_id for f in scan_text('contract A { function f(address x) public { x.call(""); x.delegatecall(""); } }')}
        self.assertTrue({"CS002","CS003"}.issubset(ids))
    def test_timestamp(self):
        self.assertIn("CS004",{f.rule_id for f in scan_text("contract A { function f() public view returns(uint) { return block.timestamp; } }")})
if __name__=="__main__": unittest.main()
