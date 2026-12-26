import json
from pathlib import Path
import sys
import unittest
if __package__:
    from . import hint_reads as h
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import hint_reads as h


class AdditionalReads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = "evidence" if __package__ else "results"
        cls.record = json.loads((Path(__file__).resolve().parents[1]/directory/"hint-reads.json").read_text())

    def test_ordinary_page_proof(self):
        claims = h.bounds()
        self.assertEqual(claims,self.record["bounds"])
        self.assertEqual(claims["ordinary_getter"],"unsat")
        self.assertEqual(claims["short_object"],"sat")
        self.assertEqual(claims["stride_32_need_no_wrap"],"sat")
        self.assertEqual(self.record["short_receiver"],["native dispatch","read +120","native dispatch"])

    def test_strict_boundaries(self):
        for stride in (8,32):
            k = f"stride_{stride}_"
            self.assertEqual(self.record["bounds"][k+"first_extra"],"unsat")
            self.assertEqual(self.record["bounds"][k+"equal_limit_is_not_inside"],"sat")

    def test_actual_loops(self):
        if __package__:
            self.assertEqual(len(self.record["sites"]),4)
            return
        patch = h.od.blocks.patch
        current = h.verify(patch.ORIGINAL.read_bytes(),
                           (patch.OUT/"candidates/v9/stellaris").read_bytes(),
                           (patch.OUT/"candidates/v10ordered/stellaris").read_bytes())
        self.assertEqual(self.record,current)


if __name__=="__main__":
    unittest.main()
