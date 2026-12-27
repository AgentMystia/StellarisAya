"""Check complete entry-domain and mutation records for the scope trial."""
from pathlib import Path
import json
import unittest

from . import scope_guard as scope


class Scope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=Path(__file__).resolve().parents[1]/"evidence/scope-guard.json"
        cls.data=json.loads(path.read_bytes())

    def test_domain(self):
        self.assertEqual(self.data["original"],scope.ORIGINAL)
        self.assertEqual(set(self.data["scope"]),set(scope.KEYS))
        self.assertEqual(len(set(self.data["scope"].values())),6)
        for key in scope.KEYS:
            detail=self.data["branches"][key]
            self.assertEqual(set(detail["counts"]["cuts"]),{hex(x) for x in scope.CUTS})
            proof=detail["queries"]
            self.assertEqual(proof["field"]["status"],"unsat")
            self.assertEqual(proof["unrestricted"]["status"],"sat" if key[0] in "IM" else "unsat")
            if key[0] in "IM":
                self.assertEqual(proof["all_direct"]["status"],"unsat")
            stop=scope.LOW+4 if key[0] in "IM" else scope.EMPTY
            self.assertEqual(self.data["execution"]["direct"][key],hex(stop))

    def test_entries_and_inputs(self):
        top=self.data["topology"]
        self.assertEqual(len(top["virtual"]),8)
        self.assertEqual(sorted(top["destinations"].values()),[1,1,1,1,1,2,57])
        self.assertEqual(top["edges"]["rel32"],0)
        self.assertEqual(top["edges"]["other_embedded"],[])
        run=self.data["execution"]
        self.assertEqual(run["total"],2271)
        self.assertEqual(run["total"],sum(run["exits"].values()))
        self.assertEqual(run["cases"]["publish"],512)
        self.assertEqual([run["exits"][hex(scope.START+k)] for k in (0,4,8,12)],[1,16,20,1])
        self.assertEqual(len(self.data["controls"]),6)
        for mutant in self.data["controls"].values():
            self.assertTrue(mutant["different"])
            self.assertEqual(mutant["query"]["status"],"sat")

    def test_exceptional_tags(self):
        for t in (1<<32,1<<21):
            self.assertEqual(scope.predict(t,0,scope.ID),scope.HIGH+7)
            for side in (t-1,t+1):
                self.assertEqual(scope.predict(side,0,scope.ID),scope.EMPTY)
                self.assertNotEqual(scope.predict(side,1,scope.ID),scope.EMPTY)
        for t in (0,1,1023,1<<63,scope.MASK):
            self.assertEqual(scope.predict(t,0,0),scope.LOW+4)
        for t in (1024,(1<<21)-1):
            self.assertEqual(scope.predict(t,0,0),scope.MIDDLE+7)
