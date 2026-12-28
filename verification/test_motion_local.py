"""Stock, timing, historical and altered-input controls for the local build."""
from copy import deepcopy
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from benchmarks import motion_local as timing, motion_pairs
from patcher import motion_local as product
from . import history_inputs, motion_clock_inputs, motion_local as check, motion_period, motion_work, name_owner


HERE = Path(__file__).resolve().parents[1]
EVIDENCE = HERE/"evidence/v30d"
STOCK = Path(os.environ.get("GAME", HERE.parents[1]/"bootstrap/stellaris"))
OLD_NAME = HERE.parent/"build/static-recompile/candidates/v21name/stellaris"
RUNS = HERE.parent/"build/static-recompile/live"


def evidence(name):
    return json.loads((EVIDENCE/(name+".json")).read_bytes())


class Published(TestCase):
    def test_all_pairs_and_maxima(self):
        records = evidence("timing")
        proof = evidence("proof")
        self.assertEqual(proof["product"], product.PRODUCT)
        self.assertEqual(sum(proof["changed"].values()), 341)
        self.assertEqual(sum(proof["layout"]["angles"]["paths"].values()), 2**64)
        report = timing.evaluate(records, EVIDENCE/"proof.json")
        for item in report.values():
            self.assertEqual((item["faster"], item["faster_maxima"]), (168, 21))
            self.assertLess(item["worst_pct"], 0)

    def test_no_silent_exclusions(self):
        earlier = timing.evaluate(evidence("three-timing"), EVIDENCE/"three-proof.json")
        self.assertEqual(earlier["A"]["faster"], 166)
        self.assertGreater(earlier["A"]["worst_pct"], 0)
        records = evidence("timing")
        for change in ("dropped", "swapped", "mean", "original"):
            altered = deepcopy(records)
            if change == "dropped":
                altered["total_ns"][0].pop()
            elif change == "swapped":
                altered["total_ns"][2].reverse()
            elif change == "mean":
                altered["groups"]["tick31_all"]["ns"]["A"] += 1
            else:
                altered["fixtures"]["A"]["image_sha256"] = product.PRODUCT
            with self.subTest(change=change), self.assertRaises(ValueError):
                timing.evaluate(altered, EVIDENCE/"proof.json")

    def test_proof_queries(self):
        self.assertEqual(check.arithmetic(), evidence("proof")["arithmetic"])

    def test_independent_inputs(self):
        report = evidence("paired-angles")
        self.assertEqual(motion_pairs.summarize(report), report["groups"])
        self.assertEqual(motion_pairs.native.sha_file(motion_pairs.DRIVER), report["driver"])
        self.assertEqual(motion_pairs.native.sha_file(motion_pairs.stage.ASM), report["asm"])
        rows = list(report["groups"].values())
        for key in ("A","B"):
            self.assertTrue(all(r["paired"]["C"+key]["faster"]==8 for r in rows))
            self.assertTrue(all(r["maximum"]["C"] < r["maximum"][key] for r in rows))
        self.assertEqual(sum(r["paired"]["CV"]["faster"] for r in rows),136)
        report["ns"][0][0][1].pop(next(iter(report["ns"][0][0][1])))
        with self.assertRaises(ValueError):
            motion_pairs.summarize(report)

    def test_all_widths(self):
        bound = motion_work.bound()
        self.assertEqual(bound, evidence("motion-work")["bounds"])
        self.assertEqual(bound["wide_errors"][-1], 0)
        for name,r in bound["upper"].items():
            with self.subTest(classification=name):
                self.assertLessEqual(r["I"],-42)
                self.assertLessEqual(r["B"],-146)
                self.assertLessEqual(r["J"],-5)
                self.assertLessEqual(r["D"],0)


@skipUnless(STOCK.is_file(), "local 27144646 input required")
class Linked(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = STOCK.read_bytes()
        with TemporaryDirectory() as tmp:
            cls.image = product.build_from_stock(cls.stock, Path(tmp)/"trial")

    def test_real_image(self):
        self.assertEqual(check.shape(self.stock, self.image), evidence("proof")["changed"])
        self.assertEqual(check.vectors(self.stock, self.image), evidence("proof")["roots"])

    def test_independent_parent_replays(self):
        r = evidence("paired-angles")
        stimulus, outputs = motion_pairs.setup(self.stock)
        self.assertEqual(motion_pairs.native.sha(stimulus),r["inputs"])
        self.assertEqual(motion_pairs.native.sha(outputs),r["outputs"])
        actual = motion_work.linked(self.stock, self.image)
        self.assertEqual(json.loads(json.dumps(actual)),evidence("motion-work"))

    def test_foreign_byte_wrong_constant_and_redirect(self):
        for at in (0x1c2ba59, 0x1c2ba54, 0x1c2c73a, 0x34920dc, 0x2d7f2f4, 0x40):
            altered = bytearray(self.image)
            altered[at] ^= 1
            with self.subTest(at=hex(at)), self.assertRaises(ValueError):
                check.shape(self.stock, altered)

    def test_route_both_stock_histories(self):
        actual = history_inputs.verify(self.stock, self.image)
        self.assertEqual(json.loads(json.dumps(actual)), evidence("route"))

    def test_periods_and_wrap(self):
        with TemporaryDirectory() as tmp:
            program = Path(tmp)/"trial"
            program.write_bytes(self.image)
            report = motion_period.audit(STOCK, program)
        self.assertEqual(report["total"], 4_398_398)
        for name in ("stock", "trial"):
            self.assertEqual(report["programs"][name]["image_sha256"],
                             evidence("period")["programs"][name]["image_sha256"])
        self.assertEqual(report["cases"], evidence("period")["cases"])
        self.assertEqual(report["callers"],evidence("period")["callers"])
        self.assertEqual(report["callers"]["zero"],3)
        self.assertEqual(report["callers"]["inputs"],2_513_276)
        self.assertEqual(report["stable"], evidence("period")["stable"])
        self.assertEqual(sum(report["stable"]["words"].values()), 1 << 64)
        for key in report["stable"]["words"]:
            old, new = map(int, key.split("/"))
            self.assertLess(new, old)

    @skipUnless((RUNS/"eq12pAO/home/predicates.tsv").is_file() and
                (RUNS/"eq12pAN/home/predicates.tsv").is_file(), "requires both stock clock histories")
    def test_both_clock_histories(self):
        with TemporaryDirectory() as tmp:
            program = Path(tmp)/"trial"
            program.write_bytes(self.image)
            report = motion_clock_inputs.audit(STOCK, program, RUNS)
        self.assertEqual(json.loads(json.dumps(report)), evidence("clock"))

    @skipUnless(OLD_NAME.is_file(), "requires the isolated v21name experiment")
    def test_names(self):
        actual = name_owner.verify(self.stock, OLD_NAME.read_bytes())
        self.assertEqual(json.loads(json.dumps(actual)), evidence("name-comparison"))
        for n in (0, 15, 24, 25, 27, 32):
            self.assertEqual(name_owner.scenario(self.stock, b"x"*n),
                             name_owner.scenario(self.image, b"x"*n))
        self.assertEqual(name_owner.scenario(self.stock, b"x"*24, remove=True),
                         name_owner.scenario(self.image, b"x"*24, remove=True))
