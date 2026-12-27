"""Tie the complete research product to the exact tested caller programs and inputs."""
import json
from pathlib import Path
from unittest import TestCase

from patcher import ORIGINAL,angle_product as m,build,fourth_cost as d
from benchmarks import trig_proof,trig_wave
from .angle_product import canonical,validate_change


BASE=Path(__file__).resolve().parents[1]
E=BASE/"evidence"
B=BASE/"benchmarks"


def read(name):
    return json.loads(name.read_bytes())


class Combined(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=read(E/"proof-v28m.json")
        cls.parent=read(E/"proof-v27dc.json")
        cls.caller=read(B/"trig_fourth2_proof.json")

    def test_receipts(self):
        data=self.data
        self.assertEqual(data["version"],m.VERSION)
        self.assertEqual((data["stock"],data["parent"],data["product"]),(ORIGINAL,d.PRODUCT,m.PRODUCT))
        self.assertEqual(data["manifest"],dict(version=m.VERSION,original=ORIGINAL,sha256=m.PRODUCT,
                         parent=d.PRODUCT,interval=[m.START,m.STOP],prior=m.ORIGIN,wave=m.WAVE,
                         source=m.SOURCE,positions=87))
        self.assertEqual(build.digest(trig_wave.SOURCE.read_bytes()),m.SOURCE)
        self.assertEqual(len(data["evidence"]),6)
        for key,value in data["evidence"].items():
            path=(B if key.startswith("trig_") else E)/key
            self.assertEqual(build.digest(path.read_bytes()),value)
        self.assertEqual(set(data["negative"]),{hex(i) for i in
                         (m.START-1,m.START,m.STOP-1,m.STOP,build.CODE,build.CODE+d.PLAN.width-1)})
        with self.assertRaisesRegex(ValueError,"outside Wave"):
            validate_change(b"ab",b"ac")
        with self.assertRaisesRegex(ValueError,"source interval"):
            validate_change(b"ab",b"ab")

    def test_assembly_and_frames(self):
        a=self.data["angle"]
        self.assertEqual(a["arithmetic"],canonical(trig_proof.arithmetic()))
        self.assertEqual(sum(a["arithmetic"]["paths"].values()),1<<64)
        self.assertEqual(a["symbolic"],read(B/"trig_wave_proof.json")["symbolic"])
        self.assertEqual(a["callers"],self.caller["callers"])
        self.assertEqual(a["unwind"],self.caller["unwind"])
        self.assertEqual(a["live"],self.caller["projection"]["live"])
        self.assertEqual(a["unwind"]["signal_positions"],604)
        self.assertEqual(a["references"]["actual_rip_operands"],0)
        self.assertEqual(a["overlay"]["instructions"],175)
        self.assertEqual(a["edges"]["frames"]["0x34920b0"],dict(end="0x3492312",direct=11,
                         calls=[],landing_pads=[],instructions=175))
        self.assertEqual(self.data["roots"],self.parent["recovery"]["edges"])
        self.assertEqual(self.data["frames"],self.parent["native"])
        self.assertEqual(self.data["reader"],self.parent["reader"]|dict(product=m.PRODUCT))
        self.assertEqual(self.data["metadata"]["overlaps"],0)
        self.assertEqual(self.data["metadata"]["identity"],m.PRODUCT)

    def test_motion_inputs(self):
        f=self.data["fixture"]
        original=read(B/"trig_fourth_proof.json")
        self.assertEqual(f["regular"]["spans"],f["observed"]["spans"])
        for record,proof in ((f["regular"],self.caller),(f["observed"],self.caller["native"])):
            self.assertEqual(record["image_sha256"],m.PRODUCT)
            self.assertEqual(record["binary_sha256"],proof["programs"]["W"]["program"])
            self.assertEqual(record["runner_sha256"],proof["programs"]["W"]["runner"])
        self.assertEqual(f["provider"],self.caller["native"]["programs"]["W"]["staged"])
        self.assertEqual(sum(f["counts"].values()),1806)
        self.assertEqual(f["counts"]["special_d"],242)
        self.assertEqual(f["payload"],original["payload"])
        self.assertEqual(f["outputs"],original["outputs"])
