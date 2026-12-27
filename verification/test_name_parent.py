"""Require all local name comparisons, including slow and short cases."""
from collections import Counter
from copy import deepcopy
import json
import unittest

from benchmarks import name_parent as n
from . import name_walk


class NameParent(unittest.TestCase):
    def test_binding(self):
        proof=json.loads((n.ROOT/"evidence/name-parent.json").read_bytes())
        metadata=json.loads(n.META.read_bytes())
        self.assertEqual(metadata["rows"],3320)
        self.assertEqual(metadata["image"],n.ORIGINAL)
        self.assertEqual([q["hits"] for q in metadata["queries"]],[[2166],[2167],[2168],[2169]])
        self.assertEqual(sum(q["rows"] for q in metadata["queries"]),8674)
        self.assertEqual(sum(q["equal_length"] for q in metadata["queries"]),241)
        self.assertEqual(sum(q["equal_eight_and_length"] for q in metadata["queries"]),5)
        self.assertEqual(proof["images"],n.IMAGES)
        for k,width in (("W",4),("H",3)):
            p=proof["proofs"][k]
            self.assertEqual(p["candidate"],n.IMAGES[k])
            self.assertEqual(p["differential"],15649)
            self.assertEqual(p["obligations"],name_walk.induction(width))
            self.assertEqual(p["vectors"]["different_register_context"],180)
            self.assertTrue(all(p["controls"].values()))
        self.assertEqual(proof["proofs"]["H"]["first_eight"],name_walk.prefix_eight())
        self.assertNotIn("first_eight",proof["proofs"]["W"])

    def test_independent_results(self):
        data=json.loads((n.HERE/"name-parent.json").read_bytes())
        self.assertEqual(data["files"]["proof.json"], n.digest(n.ROOT/"evidence/name-parent.json"))
        self.assertEqual(data["files"]["runner"], n.digest(n.HERE/"name_parent.cpp"))
        rows=n.summarize(data)
        for col in zip(*n.ORDER,strict=True):
            self.assertEqual(Counter(col),dict(S=2,N=2,W=2,H=2))
        for row in rows.values():
            self.assertEqual(row["H"]["W"]["direction"],"mixed")
        for name in ("none","scattered","absent","long_prefix","middle_member"):
            self.assertEqual(rows[name]["W"]["N"]["direction"],"faster")
        self.assertGreater(rows["empty"]["W"]["S"]["median_pct"],0)
        for mutation in ("missing","disable"):
            copy=deepcopy(data)
            if mutation=="missing":
                copy["cases"]["absent"]["ns"]["W"].pop()
            else:
                copy["cases"]["disabled_duplicate"]["result"]=0
            with self.assertRaises(ValueError):
                n.summarize(copy)
