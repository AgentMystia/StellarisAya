"""Check the independent assignment and matched input design."""
from collections import Counter
from itertools import permutations, product
import json
import unittest

from benchmarks import root_order as test
from . import guarded_seed, inline_small_seed


class RootOrderTests(unittest.TestCase):
    def test_work(self):
        rows = test.datasets()
        self.assertEqual(len(rows), 27)
        self.assertEqual(sum(len(seq) for seq,_ in rows.values()),6212)
        self.assertEqual(len({tuple(seq) for seq,_ in rows.values()}),27)
        previous = json.loads(test.OLD.read_bytes())["cases"]
        hashes = {v["values"] for v in previous.values()}
        self.assertFalse(any(test.bench.digest(test.bench.packed(seq)) in hashes for seq,_ in rows.values()))
        for key in test.WINDOWS:
            self.assertEqual(Counter(rows[key][0]), {i:10 for i in range(8,32)})
        for key in test.EXTRA:
            self.assertCountEqual(rows[key][0],rows["mix7"][0])
        for module in (guarded_seed, inline_small_seed):
            for n in (9,25,63,64,(1 << 62)+3,100000**2):
                self.assertEqual(sum(module.divisions("root_a",n)),1)

    def test_crossing(self):
        self.assertEqual(set(test.MAPS),{"".join(t) for t in permutations("abc")})
        for position in range(4):
            self.assertEqual(Counter(row[position] for _,_,row in test.ORDERS),
                             {k:3 for k in test.LABELS})
        pairs = Counter((a,b) for _,_,row in test.ORDERS for a,b in zip(row,row[1:]))
        self.assertEqual(pairs,{(a,b):3 for a in test.LABELS for b in test.LABELS if a != b})
        for target in "abc":
            seen = set()
            for mapping,direction,_ in test.ORDERS:
                slot = mapping.index(target)
                before = mapping[(slot+(1 if direction else -1))%3]
                seen.add((slot,direction,before))
            self.assertEqual(seen,set(product(range(3),range(2),set("abc")-{target})))

    def test_history(self):
        old = test.historical()
        self.assertEqual(sum(sum(x["rounds"]) for x in old.values()),164)
        self.assertEqual(old["guarded"]["slow"], {"a":[0,0], "b":[3,0], "c":[4,0]})
        self.assertEqual(old["inline"]["slow"], {"a":[0,0], "b":[3,0], "c":[5,0]})
        for k in ("stock","linear","bridge","split"):
            self.assertEqual(sum(sum(v) for v in old[k]["slow"].values()),0)

    def test_observations(self):
        data = json.loads((test.HERE/"root_order.json").read_bytes())
        rows = test.cells(data)
        self.assertEqual(len(rows),3888)
        for label, expected in zip(test.LABELS, (0,44,8,16), strict=True):
            all_windows = [(key,r) for key,r in rows.items() if key[0] == label and key[3] in test.WINDOWS]
            slow = [(key,r) for key,r in all_windows if r["ns"] > 5]
            self.assertEqual((len(all_windows),len(slow)),(144,expected))
            if label == "guarded":
                self.assertTrue(all(k[2] == "c" and r["direction"] == 0 for k,r in slow))
                self.assertEqual(Counter(r["before"] for _,r in slow),{"a":8,"b":8})
                self.assertEqual(Counter(r["slot"] for _,r in slow),{"b":8,"c":8})
        for site, value in zip("abc",(0.699,0.742,-0.299),strict=True):
            signed = test.effects(rows,site)[4]
            self.assertAlmostEqual(test.median(signed),value,places=3)
        data["records"][0]["mapping"]="bca"
        with self.assertRaisesRegex(ValueError, "order or time"):
            test.validate(data)
