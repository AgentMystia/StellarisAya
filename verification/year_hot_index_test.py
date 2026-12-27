"""Machine-independent algebra and actually assembled relation-index candidates."""
import unittest
import json
from pathlib import Path
from collections import Counter

from benchmarks import year_hot_index as trial
from patcher.year_hot_index import START,JOIN,END,assemble
from . import year_hot_index as index
from .register_machine import DIS


class RelationIndex(unittest.TestCase):
    def test_measurements(self):
        root = Path(__file__).resolve().parents[1]
        data = json.loads((root/"benchmarks/year-hot-index.json").read_bytes())
        signals = json.loads((root/"evidence/year-hot-index-signals.json").read_bytes())
        self.assertEqual(set(data["summary"]),trial.keys())
        self.assertEqual(len(data["records"]),8)
        for k in trial.ROLES:
            self.assertEqual(signals[k]["program"],data["roles"][k]["program"])
            self.assertEqual(signals[k]["sha256"],signals["O"]["sha256"])
            self.assertEqual(signals[k]["count"],131072)
        for k,want in (("F",(23,7)),("X",(27,3))):
            counts = Counter()
            for g,record in data["summary"].items():
                times = {b:[r["ns"][b][g] for r in data["records"]] for b in trial.ROLES}
                for b in ("O","M","R"):
                    self.assertEqual(record[k][b],trial.base.paired(times[k],times[b]))
                counts[record[k]["M"]["direction"]]+=1
            self.assertEqual((counts["faster"],counts["slower"]),want)

    def test_all_low_and_upper_bytes(self):
        for u in range(65536):
            for key in (u,(u<<16)|((u*29+17)&65535)):
                h = 2166136261
                for byte in key.to_bytes(4,"little"):
                    h = ((h^byte)*16777619)&0xffffffff
                before,answer = index.model(key)
                self.assertEqual(h,answer)
                if key<65536:
                    self.assertEqual(before["rax"],before["rbp"]*index.P**2&index.MASK)
                    self.assertEqual(before["rcx"],before["rbp"]*index.P&index.MASK)

    def test_real_encoding(self):
        f,x = (assemble(kind) for kind in ("F","X"))
        self.assertEqual(len(f),END-START)
        self.assertEqual(len(x),END-START)
        self.assertNotEqual(f[:22],x[:22])
        self.assertEqual(f[22:],x[22:])
        for data in (f,x):
            code = list(DIS.disasm(data,START))
            self.assertEqual(code[-2].address,JOIN)
            self.assertEqual(code[-2].op_str,"eax, ebx")
            self.assertEqual(code[-1].address,JOIN+2)
            self.assertEqual(code[-1].op_str,"eax, eax, 0x1000193")
            self.assertEqual(set(index.edits(code[:-2])),{"direction","mask","byte","square"})
            self.assertEqual([op.operands[0].imm for op in code if op.mnemonic=="je"],[JOIN])

    def test_case_inventory(self):
        cases = trial.keys()
        self.assertEqual(len(cases),165)
        self.assertEqual(sum(k.startswith("ship/") for k in cases),105)
        self.assertEqual(sum(k.startswith("index/") for k in cases),60)


if __name__=="__main__":
    unittest.main()
