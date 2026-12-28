"""Independent controls for Motion's access, root and fault comparisons."""
from math import isqrt
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from . import motion_review as review


STOCK = review.band_motion.SOURCES["stock"]


class Controls(TestCase):
    def test_wave_rejects_short_aliases_before_join(self):
        from benchmarks.trig_proof import DIS
        for code in ("89 c3","88 c3","88 e3","66 89 c3","0f 4f cb","88 da","89 da","d3 e3"):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError,"Wave partial register"):
                review.check_wave_aliases(DIS.disasm(bytes.fromhex(code),0))
        review.check_wave_aliases(DIS.disasm(bytes.fromhex("48 89 c3 48 89 da"),0))

    def test_stock_and_trial_quotient_failures(self):
        old, new = review.band_trig.SQUARE, review.band_trig.PRODUCT
        review.wave_divisions(old, new)
        for label, a, b in (("stock", old-1, new), ("trial", old, new-1)):
            with self.subTest(label=label):
                with self.assertRaises(ValueError) as failure:
                    review.wave_divisions(a, b)
                self.assertEqual(failure.exception.args, ("Wave quotient", label+" high half", "sat"))

    def test_boundary_arguments(self):
        numbers = {k: review.band_trig.pair(*v) for k, v in review.ANGLES.items()}
        self.assertEqual([numbers[k] for k in ("below_seed", "first_seed", "next_seed")],
                         [199721, 199729, 199730])
        self.assertEqual([numbers[k] for k in ("narrow", "wide")], [2**32-3, 2**32])
        self.assertEqual(numbers["maximum"], 2*100453**2)
        n = numbers["last_plus_one"]
        self.assertEqual(n+1, (isqrt(n)+1)**2)

    def test_first_difference_keeps_values_and_flags(self):
        state = (0,) * len(review.REG_NAMES)
        row = ("read", review.POP, 0x2008, 1, b"z", state)
        changed = list(state)
        changed[review.REG_NAMES.index("eflags")] ^= 0x10
        diff = review.first_difference([row, row], [row, (*row[:4], b"Z", tuple(changed))])
        self.assertEqual(diff["index"], 1)
        self.assertTrue(diff["response"])
        self.assertFalse(diff["request"])
        self.assertEqual(diff["registers"], ["eflags"])
        self.assertEqual(review.first_difference([row], [])["lengths"], [1, 0])


@skipUnless(STOCK.is_file(), "requires the local Linux 27144646 reference")
class StockControls(TestCase):
    @classmethod
    def setUpClass(cls):
        from patcher import motion_local

        cls.stock = STOCK.read_bytes()
        with TemporaryDirectory() as folder:
            cls.trial, _ = motion_local.assemble(cls.stock, Path(folder))

    def test_wave_all_five_joins(self):
        from benchmarks import trig_oracle, trig_proof, trig_wave

        review.wave_relation(self.stock, self.trial)
        joins = {trig_wave.SECOND: {0x3492191},
                 trig_wave.FOURTH: {0x3492212, 0x349227f, 0x34922d4},
                 trig_wave.EXIT: {0x34922e4}}
        expected = set().union(*joins.values())

        class Helper(trig_oracle.Helper):
            def instruction(self, vm, pc, size, data):
                super().instruction(vm, pc, size, data)
                address = pc - review.blocks.B
                if address in expected:
                    self.states[address] = vm.reg_read_batch(review.REG_IDS)

            def state(self, x):
                self.states = {}
                return self.run(x)

        old, new = Helper(self.stock), Helper(self.trial)
        seen = set()
        for x in trig_oracle.cases():
            self.assertEqual(old.state(x), new.state(x), x)
            if abs(x) > trig_proof.LIMIT:
                self.assertEqual(old.trace, new.trace)
                continue
            target = (trig_wave.SECOND if abs(x) > trig_proof.INNER else
                      trig_wave.EXIT if 0 <= x <= review.band_trig.QUARTER else trig_wave.FOURTH)
            suffix = old.trace[old.trace.index(target):]
            self.assertEqual(suffix, new.trace[new.trace.index(target):], x)
            pc = next(p for p in suffix if p in joins[target])
            self.assertEqual(old.states[pc], new.states[pc], (x, hex(pc)))
            seen.add(pc)
        self.assertEqual(seen, expected)

    def test_fourth_seed_changes_vector_with_one_stable_angle(self):
        # Only change the initial coordinate coefficient. Both components
        # independently load the same word. No scripted read is required.
        item = review.motion_parent.legacy(self.stock, 6)[0]
        item["input"]["coeff"][3] = 39253
        old, new = review.Reader(self.stock), review.Reader(self.trial)
        result = old.run(item)
        self.assertEqual(result, new.run(item))
        self.assertEqual(old.timeline, new.timeline)
        self.assertEqual(old.arguments, [("d", 10011403945)])
        reads = [int.from_bytes(row[4], "little") for row in old.log
                 if row[1] in (review.READ, review.REREAD)]
        self.assertEqual(reads, [39253, 39253])
        self.assertEqual(result[0]["output"]["vector"], [-38231, 92403])
        at = 0x1c2ba59
        self.assertEqual(int.from_bytes(self.trial[at:at+4], "little"), 49933)
        damaged = bytearray(self.trial)
        damaged[at] ^= 1
        wrong = review.Reader(bytes(damaged))
        changed = wrong.run(item)
        diff = review.first_difference(old.timeline, wrong.timeline)
        self.assertEqual(diff["stock"], "0x1c2ba9b")
        self.assertEqual(diff["registers"], ["rsi", "eflags"])
        self.assertEqual(changed[0]["output"]["vector"], [-38231, 92404])

    def test_all_paths_and_permission_faults(self):
        result = review.audit(self.stock, self.stock)
        self.assertEqual(set(result["paths"]), set(review.PATHS))
        self.assertEqual(sum(result["paths"].values()), 44)
        self.assertEqual(result["root_states"], 136)
        self.assertEqual(result["accesses"], 4120)
        cases = [x for group in result["faults"].values() for x in group]
        self.assertEqual(len(cases), 20)
        self.assertEqual({x["reason"]: x["op"] for x in cases if x["reason"].startswith("after_")},
                         dict(after_a="write", after_b="read", after_c="write", after_d="write"))
        for name in ("rbx", "eflags"):
            self.assertEqual(result["controls"][name]["registers"], [name])

    def test_root_flag_change_dies_before_next_memory_event(self):
        trial = bytearray(self.stock)
        at = 0x1c2c700
        self.assertEqual(trial[at], 2)
        trial[at] = 3  # CMP RDI,3 takes the same branch for n=1 but changes PF.
        old, new = review.Reader(self.stock), review.Reader(bytes(trial))
        item = review.motion_parent.legacy(self.stock, 6)[5]
        with self.assertRaisesRegex(ValueError, "Motion difference") as failure:
            review.compare(old, new, item, review.ANGLES["small"])
        self.assertEqual(old.log, new.log)
        self.assertEqual(failure.exception.args[1], "cuts")
        diff = failure.exception.args[-1]
        self.assertEqual(diff["stock"], "0x1c2c74c")
        self.assertEqual(diff["registers"], ["eflags"])
