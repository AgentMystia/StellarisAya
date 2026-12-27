import json
import os
from pathlib import Path
from unittest import TestCase,skipUnless
from . import modifier_inputs as inputs

A = Path(os.environ.get("GAME","/bootstrap/stellaris"))
SAVED = Path(__file__).resolve().parents[1]/"evidence/modifier-inputs.json"


class EntryTests(TestCase):
    def test_conditions(self):
        saved = json.loads(SAVED.read_bytes())
        self.assertEqual(saved["predicate"],inputs.truth())
        self.assertEqual(set(saved["control"]["entry"]),set(map(hex,inputs.SITES)))
        self.assertEqual(saved["observations"]["later_calls"],[14,12])
        for item in saved["control"]["filters"].values():
            self.assertEqual(item["assign"],["0xa2acbe","0xa2acc1"])
            self.assertTrue(item["calls"])
        current = saved["observations"]
        self.assertEqual(current["high"]["count"],1)
        self.assertEqual(current["zero"]["count"],0)
        self.assertEqual(current["scale"]["amount"],-61749384)
        self.assertEqual(current["changed_key"]["key_length"],2)

    @skipUnless(A.is_file(),"requires the matching private 27144646 input")
    def test_recompute(self):
        raw = A.read_bytes()
        self.assertEqual(inputs.audit(raw),json.loads(SAVED.read_bytes()))
        for _,pc,_ in inputs.SITES.values():
            changed = bytearray(raw)
            changed[pc+1]^=1
            with self.assertRaises(ValueError):
                inputs.arguments(changed)

    @skipUnless(A.is_file(),"requires the matching private 27144646 input")
    def test_bad_mask_runtime(self):
        raw = bytearray(A.read_bytes())
        self.assertEqual(inputs.build.digest(raw),inputs.ORIGINAL)
        # Force the zero flag test to use a zero mask even for the high bit case.
        self.assertEqual(raw[0xa2ae32:0xa2ae35].hex(),"4485f9")
        raw[0xa2ae32:0xa2ae35]=bytes.fromhex("4085d9")
        probe=inputs.Probe(bytes(raw))
        self.assertEqual(probe.inspect(None,0x80000000)["count"],0)
