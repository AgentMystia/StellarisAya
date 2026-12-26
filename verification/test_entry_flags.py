"""Negative controls for the incoming-status fixed point and call summary."""
import json
from pathlib import Path
import sys
import unittest

if __package__:
    from . import entry_flags as ef
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import entry_flags as ef

RECORDS = Path(__file__).resolve().parents[1]/("evidence" if __package__ else "results")


def walk(raw, roots=(0,), *, robust=False):
    code = bytes.fromhex(raw)
    return ef.walk(code, set(roots), [(0,len(code))], robust=robust)


class EntryFlags(unittest.TestCase):
    def test_fail_closed(self):
        for code in ("7a00 c3", "0f9bc0 c3", "9f c3", "9c c3", "11c0 c3", "0f44c1 c3"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                walk(code)

    def test_partial_writes(self):
        self.assertEqual(ef.advance("inc", "eax", ef.ALL), ef.CF)
        self.assertEqual(ef.advance("test", "rax, rax", ef.ALL), ef.AF)
        self.assertEqual(ef.advance("shl", "eax, cl", ef.ALL, 32), ef.ALL)
        self.assertEqual(ef.advance("shr", "rax, 0x20", ef.ALL, 64), ef.AF | ef.CF | ef.OF)
        walk("ffc0 7a00 c3")
        walk("0fa3c8 7200 c3")
        for code in ("ffc0 7200 c3", "0fa3c8 7400 c3", "d3e8 7400 c3"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                walk(code)

    def test_call_and_return(self):
        # Check both a callee inspecting PF and a caller inspecting PF after RET.
        for code in ("e801000000 c3 7a00 c3", "e803000000 7a00 c3 c3", "ffd0 7a00 c3"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                walk(code)
        self.assertEqual(walk("ffd0 39c1 7a00 c3")["indirect"], {"call":1})

    def test_switching_roots_and_loop(self):
        code = "eb02 eb00 900f05 c3"
        r = walk(code, (0,2,4))
        self.assertEqual(r["boundaries"]["0x5/63"]["entries"], ["0x0","0x2","0x4"])
        self.assertEqual(walk("ebfe")["states"], 1)
        # The same PC reached after different partial writes must be
        # analysed separately, even if its address was already visited.
        with self.assertRaises(ValueError):
            walk("ffc0 eb02 85c0 7200 c3", (0,4))

    def test_indirect_closure(self):
        file = RECORDS/"entry-flags.json"
        r = json.loads(file.read_text())
        for k in ("stock","v9"):
            x = r[k]
            self.assertEqual(x["exposed_relative"], [])
            self.assertEqual(x["relative"], 84401)
            self.assertEqual(x["roots"], x["frames"]+2)
            self.assertEqual(len(x["boundaries"]), 9)
        self.assertEqual(r["stock"]["boundaries"], r["v9"]["boundaries"])

    def test_fresh_undefined_bits(self):
        # TEST leaves only AF in doubt. A later undefined PF or OF can
        # become unequal even though TEST had fixed it.
        for pair in ("f7f1 7a00", "0fa3c8 7a00", "0fbdc1 7a00", "f7e1 7a00",
                     "0fafc1 7a00", "c1c002 7000", "c1e002 7000"):
            with self.subTest(pair=pair):
                raw = "85c0 "+pair+" c3"
                walk(raw)
                with self.assertRaisesRegex(ValueError,"live status read"):
                    walk(raw,robust=True)
        self.assertEqual(ef.advance("and","eax, ecx",ef.CF,robust=True),ef.AF)
        self.assertEqual(ef.advance("bsf","eax, ecx",ef.CF,robust=True),ef.ALL^ef.ZF)
        self.assertEqual(ef.advance("shr","eax, cl",ef.AF,32,robust=True),ef.ALL)

    def test_callee_may_return_arbitrary_flags(self):
        # TEST; call (indirect or direct through DIV); JP.
        for raw in ("85c0 ffd0 7a00 c3","85c0 e803000000 7a00 c3 f7f1 c3"):
            with self.subTest(raw=raw):
                walk(raw)
                with self.assertRaisesRegex(ValueError,"live status read"):
                    walk(raw,robust=True)
        r = walk("85c0 e801000000 c3 0f05 c3",(0,8),robust=True)
        self.assertEqual(r["boundaries"]["0x8/63"]["entries"],["0x0","0x8"])

    def test_full_equality_is_a_cut(self):
        # After CMP the machines may choose the same future DIV result,
        # including undefined arithmetic flags. Independent future choices
        # on already equal states would give a different theorem.
        self.assertEqual(walk("39c0 f7f1 7a00 c3",robust=True)["states"],1)
        self.assertEqual(ef.advance("idiv","ecx",0,robust=True),0)
        self.assertEqual(ef.advance("call","rax",0,robust=True),0)

    def test_robust_caller_roots(self):
        folder = RECORDS
        report = json.loads((folder/"entry-robust.json").read_text())
        sites = json.loads((folder/"fixed-predicates.json").read_text())["sites"]
        roots = {k for row in sites.values() for k in (*row["kills"],*row["opaque"])}
        self.assertEqual(len(roots),29)
        self.assertEqual(roots,set(report["successors"]))
        self.assertEqual(report["continuations"]["boundaries"],{})
        self.assertEqual(report["continuations"]["indirect"],{"call":16,"jmp":8})
        for k in ("stock","v9"):
            self.assertEqual(report[k]["exposed_relative"],[])
            self.assertEqual(report[k]["exposed"],9)
            self.assertEqual(report[k]["boundaries"]["0x3815568/53"]["flags"],
                             ["ZF","SF","PF","AF"])


if __name__ == "__main__":
    unittest.main()
