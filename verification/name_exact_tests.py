"""Evidence and counterexamples for the bounded comparison of name bytes."""
import json
from unittest import TestCase

from . import name_exact as n


class ShortComparison(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads(n.PROOF.read_bytes())

    def test_length_and_mask(self):
        self.assertEqual(n.masks(), self.record["proof"])
        self.assertEqual(n.masks()["masks"], (1 << 33)-1)
        self.assertEqual(n.masks()["positions"], sum(range(33)))
        self.assertEqual(n.length.prove(), self.record["solver"])
        for i in range(32):
            self.assertEqual((1 << i).bit_length(), i+1)
            self.assertNotEqual((1 << i) & ((1 << (i+1))-1), 0)
            self.assertEqual((1 << i) & ((1 << i)-1), 0)

    def test_read_accesses(self):
        rows = self.record["shapes"]["rows"]
        self.assertEqual(sum(x["rows"] for x in rows), 8674)
        self.assertEqual(sum(x["equal_length"] for x in rows), 241)
        self.assertEqual(sum(x["omitted_reread"] for x in rows), 8433)
        self.assertTrue(all(x["omitted"] == x["omitted_reread"] for x in rows))
        self.assertEqual(self.record["native"]["source"], n.parent.digest(n.CPP))
        self.assertEqual(self.record["native"]["faults"], 2*sum(range(33)))
        self.assertEqual(self.record["native"]["rereads"], sum(range(33)))
        self.assertEqual(self.record["native"]["normal"], 16*sum(range(1,34)))

    def test_separate_binding(self):
        self.assertEqual(n.leaves(), self.record["samples"])
        self.assertFalse(self.record["game"]["binding_observed"])
        self.assertFalse(self.record["samples"]["caller_observed"])
        self.assertFalse(self.record["samples"]["module_identity_observed"])
        self.assertGreater(int(self.record["game"]["slot"],16), int(self.record["game"]["relro_end"],16))
        self.assertNotEqual(*[row["build_id"] for row in self.record["bodies"].values()])

    def test_changed_operand(self):
        # The independent container image is sufficient for these mutations.
        path, start, _ = n.LIBS["local_copy"]
        image = path.read_bytes()
        self.assertEqual(n.decode(image, start, False), self.record["bodies"]["local_copy"]["loads"])
        for pos in (3, 11, 20, 26, 51, 55):
            changed = image[:start+pos]+b"\x90"+image[start+pos+1:]
            with self.assertRaises(ValueError):
                n.decode(changed, start, False)
