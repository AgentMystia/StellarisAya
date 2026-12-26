"""Exercise the address lemma independently of the normal object invariant."""
import json
from pathlib import Path
import sys
import unittest

if __package__:
    from . import starbase_names as sn
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import starbase_names as sn

ROOT = Path(__file__).resolve().parents[1]/("evidence" if __package__ else "results")


def record(key):
    return json.loads((ROOT/(key+".json")).read_text())


class NameGeometry(unittest.TestCase):
    def test_all_slot_residues(self):
        self.assertEqual(len({v%176 for v in sn.SLOTS}), 9)
        for slot in (*sn.SLOTS, 0x5c0):
            self.assertEqual(sn.interval(slot,1,0), [])
            self.assertEqual(sn.interval(slot,1,1), [0])
            self.assertEqual(sn.interval(slot,1,0,4), [-4])
        self.assertEqual(sn.SLOTS[3],0x838)
        self.assertEqual(sn.SLOTS[3]-160,0x798)

    def test_both_reload_paths(self):
        roots = record("starbase-names")["routes"]
        origins = record("fixed-access")["details"]
        for route in sn.ROUTES:
            v = roots[route.kind]
            self.assertEqual(len(v["fields"]),9)
            self.assertEqual(len(v["post"]["children"]),5)
            pc = v["post"]["comparisons"][3]
            self.assertEqual(origins[pc]["displacement"],0x838)
            self.assertEqual(origins[pc]["origins"],[f"entry {route.post:#x} rdi"])

    def test_owners_and_collision(self):
        r = record("name-replay")
        trace = r["shared_trace"]
        self.assertEqual(trace["owners"],10)
        for n in ("first","replacement"):
            part = trace[n]
            self.assertEqual((part["child"],part["child_update"],part["reload"]), (4,1,1))
            self.assertEqual(part["add"],trace["owners"])
        for v in r["overlap"].values():
            a,b = v["no_publication"],v["before_reload"]
            self.assertEqual(a["final_slot"],b["final_slot"])
            self.assertEqual(a["refs"],[2,1])
            self.assertEqual(b["refs"],[1,2])
        for role in ("stock","v9","restored"):
            for site in r["cases"][role].values():
                self.assertEqual(site,record("merge-chain")["cases"][role])


if __name__=="__main__":
    unittest.main()
