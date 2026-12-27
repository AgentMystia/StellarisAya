"""Validate the two address interventions, process balance and retained results."""
from collections import Counter
from itertools import product
import json
import unittest

from benchmarks import root_placement as test


class PlacementTests(unittest.TestCase):
    def test_positions(self):
        proof = json.loads(test.PROOF.read_bytes())
        self.assertEqual(proof["faults"]["records_per_image"],342)
        for label, info in proof["roles"].items():
            gate, shift = test.placement.factors(label)
            self.assertEqual(info["identity"], test.placement.EXPECTED[label])
            self.assertEqual(info["layout"]["gate"],gate)
            self.assertEqual(info["layout"]["shift"],shift)
            self.assertEqual(info["layout"]["roots"]["root_c"]["start"],0x3829900+shift)
            self.assertEqual(info["layout"]["roots"]["root_c"]["size"],315)
            self.assertEqual(info["vectors"],dict(inputs=3213,faults=57))
            self.assertEqual(info["frames"],dict(index_entries=147534,signal_positions=930,gaps=141629,root_ranges=3))
            self.assertEqual(len(info["proof"]["checks"]),9)
            self.assertEqual({v["status"] for v in info["proof"]["checks"].values()},{"unsat"})

    def test_order(self):
        orders = test.ORDERS
        self.assertEqual(len(orders),24)
        for i,(mapping,d,row) in enumerate(orders):
            self.assertEqual(orders[-1-i], (mapping,d,row[::-1]))
        for i in range(4):
            self.assertEqual(Counter(row[i] for _,_,row in orders),{k:6 for k in test.ROLES})
        adj = Counter((x,y) for _,_,row in orders for x,y in zip(row,row[1:]))
        self.assertEqual(adj, {(x,y):6 for x in test.ROLES for y in test.ROLES if x!=y})
        for half in (orders[:12],orders[12:]):
            for target in "abc":
                seen = set()
                for mapping,d,_ in half:
                    slot = mapping.index(target)
                    seen.add((slot,d,mapping[(slot+(1 if d else -1))%3]))
                self.assertEqual(seen,set(product(range(3),range(2),set("abc")-{target})))

    def test_case_table(self):
        rows = test.datasets()
        self.assertEqual(len(rows),27)
        self.assertEqual(len({tuple(seq) for seq,_ in rows.values()}),27)
        self.assertEqual(sum(len(seq) for seq,_ in rows.values()),6212)
        for k in test.PRIMARY:
            values, reps = rows[k]
            self.assertEqual((len(values),reps),(240,1024))
            self.assertTrue(all(8<=n<32 for n in values))
        for k in test.SECONDARY:
            values, reps = rows[k]
            self.assertEqual((len(values),reps,len(set(values))),(208,256,1))

    def test_contrast(self):
        # A known synthetic signal recovers the conditional differences
        # even with an arbitrary linear drift between whole rotations.
        table = {(label,t,"c"):dict(value=t+i) for t in range(24)
                 for label,i in zip(test.ROLES,(10,12,13,18),strict=True)}
        effects = test.effects(table,"c")
        self.assertEqual(effects["gate"],[3.5]*24)
        self.assertEqual(effects["move"],[4.5]*24)
        self.assertEqual(effects["interaction"],[3]*24)

    def test_archived_cells(self):
        data = json.loads((test.HERE/"root_placement.json").read_bytes())
        main, later = test.cells(data), test.cells(data,test.SECONDARY)
        self.assertEqual(sum(len(r["ns"]) for r in data["records"]),7776)
        for site, expected in (("a",[0,0,0,0]), ("b",[4,6,16,4]), ("c",[22,36,37,28])):
            self.assertEqual([sum(main[k,t,site]["slow"] for t in range(24)) for k in test.ROLES],expected)
        rows = [r for (_,_,site),r in main.items() if site=="c" and r["slow"]]
        self.assertEqual(len(rows),33)
        self.assertEqual({r["direction"] for r in rows},{0})
        self.assertEqual(Counter(r["slot"] for r in rows),{1:11,2:10,3:12})
        self.assertEqual(sum(r["slow"]==4 for r in rows),30)
        flags = Counter()
        for k,r in later.items():
            if k[-1] == "c":
                flags.update(i for i,x in enumerate(r["values"]) if x>5)
                if r["values"][0]>5:
                    self.assertEqual(main[k]["slow"],4)
        self.assertEqual(flags,{0:27,1:27,4:1,5:1})
        data["records"][0]["mapping"] = "bac"
        with self.assertRaisesRegex(ValueError,"order or times"):
            test.validate(data)
