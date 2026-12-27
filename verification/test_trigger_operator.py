"""The old high CMP remains present, and the new edge reaches its original JE."""
import json
from unittest import TestCase

from . import trigger_operator_audit as audit
from . import trigger_operator as trial


class TriggerOperator(TestCase):
    def test_sources(self):
        data = json.loads(trial.CERT.read_bytes())
        self.assertEqual(data["sources"],audit.sources())
        self.assertEqual(data["algebra"]["stock"]["status"],"unsat")
        self.assertEqual(data["algebra"]["fold"]["status"],"unsat")
        for key,row in data["mutants"].items():
            self.assertEqual(data["algebra"][key]["status"],"sat")
            self.assertNotEqual(row["original"],row["mutated"])
        self.assertEqual(data["execution"]["published"],144)
        self.assertEqual(data["execution"]["ret_fault"],144)
        self.assertEqual(data["execution"]["pop_fault"],144)
        self.assertEqual(data["execution"]["throw_entry"],2)

    def test_edges(self):
        data = json.loads(trial.CERT.read_bytes())
        for key in ("A","J"):
            row = data["images"][key]
            self.assertEqual(row["changes"],["0x2d7dc1a","0x2d7dc1e","0x2d7dc1f"])
            self.assertEqual(row["before"]["visible"],row["after"]["visible"])
            self.assertEqual(row["before"]["frame"],row["after"]["frame"])
            for variant,destination in (("before",trial.HIGH),("after",trial.HIGH_JOIN)):
                incoming = row[variant]["incoming"]
                self.assertEqual(incoming["rel8"],[[hex(trial.BRANCH),hex(destination)]])
                self.assertEqual(incoming["rel32"],[])
                self.assertFalse(incoming["fallthrough"])
