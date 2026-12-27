"""Checked parents, predeclared timing order, nearest controls and stop rules."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import fixed_parent as base,fixed_parent_v as follow,fixed_literal as runner
from . import fixed_literal as direct


def read(path):
    return json.loads(path.read_bytes())


class Usage(TestCase):
    def test_sources(self):
        use=read(base.USAGE)
        self.assertEqual(use["main"],[274100,388806])
        self.assertEqual(use["function"],[154,292])
        self.assertEqual(len(use["calls"]),109)
        self.assertEqual(sum(use["counts"].values()),242)
        self.assertEqual(use["constants"],{"-100000":1,"0":25,"1000":6,"100000":1})
        self.assertEqual(use["ranking"][:2],["0x1769ae0","0x1c40c70"])
        self.assertEqual(use["calls"]["0x1769ae0"]["samples"],[954,2288])
        self.assertEqual(use["calls"]["0x1c40c70"]["samples"],[209,548])
        calls=[(int(pc,16),int(dest,16)) for seg in use["segments"].values()
               for pc,dest in seg["immediate"]]
        self.assertEqual({pc for pc,target in calls if target==direct.START},base.native.SITE)
        self.assertEqual(sum(len(x["virtual"]) for x in use["segments"].values()),2)

    def test_alternatives(self):
        d=read(runner.CERT)
        self.assertEqual(d["checks"],read(direct.NATIVE)["checks"])
        data=d["programs"]
        self.assertEqual(data["Z"]["guard"]["steps"],11)
        self.assertEqual(data["U"]["guard"]["steps"],18)
        self.assertIsNone(data["V"]["guard"])
        self.assertEqual(data["V"]["steps"],21)
        for k in "ZUV":
            self.assertEqual(data[k]["terms"]["gpr"],16)
            self.assertEqual(data[k]["terms"]["add"],["fraction",["shl","q",15]])
            self.assertEqual(data[k]["closure"]["references"]["actual_rip_operands"],0)
        self.assertEqual(data["Z"]["mutants"]["word"]["x"],1<<32)
        self.assertEqual(data["U"]["mutants"]["stale"]["actual"]["rdx"],[2,0])
        self.assertEqual(data["V"]["mutants"]["order"]["actual"],dict(eflags=[68,85]))
        self.assertEqual(data["V"]["mutants"]["negative_multiple"]["actual"]["rax"],[0,1])

    def test_five_versions(self):
        data=read(follow.LEAF)
        report=runner.analyze(data)
        self.assertEqual((len(data["runs"]),len(report["rows"])),(50,20))
        self.assertEqual((report["eligible"],report["next"]),(["V","Z"],"V"))
        self.assertEqual(len(report["warnings"]["U"]["O"]),4)
        self.assertEqual(report["warnings"]["V"],dict(O=[],X=[]))
        for r in report["rows"].values():
            for k in "ZV":
                self.assertEqual((r[k]["O"]["slow"],r[k]["O"]["direction"]),(0,"faster"))
        self.assertLess(report["rows"]["zero/feed"]["Z"]["O"]["median_pct"],-73)
        self.assertGreater(report["rows"]["full/separate"]["U"]["O"]["slow"],8)
        for p in zip(*runner.ORDER,strict=True):
            self.assertEqual([p.count(k) for k in runner.KEYS],[2]*5)
        bad=deepcopy(data)
        bad["runs"][1]["times"].pop()
        with self.assertRaisesRegex(ValueError,"process sequence"):
            runner.analyze(bad)

    def test_complete_callers(self):
        x=read(follow.PREVIOUS)
        v=read(base.HERE/"fixed-parent-v.json")
        self.assertEqual(x["records"],v["records"])
        self.assertEqual(x["programs"]["O"],v["programs"]["O"])
        self.assertEqual((len(x["records"]),len(x["runs"]),len(v["runs"])),(34,24,24))
        self.assertEqual(x["programs"]["X"]["controls"],dict(
            constant="filter/first 0 source or site",stale="each/invalid 0 source or site",
            sign="each/seven 0 conversion result"))
        self.assertEqual(v["negative"],"each/one 0 conversion result")
        primary=base.analyze(x)
        self.assertEqual(primary["useful"],dict(filter=False,clamp=False,each=True))
        self.assertEqual(primary["faster"],["threshold/limits","each/mixed","each/large",
                                             "each/zero","each/nonzero"])
        alternative=follow.analyze(v)
        self.assertFalse(alternative["faster"])
        for study in (primary,alternative):
            self.assertFalse(study["advance"])
            self.assertFalse(study["warnings"])
            self.assertFalse(study["slower"])
            self.assertEqual(study["rows"]["filter/miss"]["visits"],32*64)
            self.assertEqual(study["rows"]["filter/empty"]["visits"],0)
            self.assertEqual(study["rows"]["clamp/direct"]["visits"],0)
            self.assertEqual(study["rows"]["each/zero"]["visits"],4096)
        broken=deepcopy(v)
        broken["records"][0][3]=111
        with self.assertRaisesRegex(ValueError,"study change"):
            follow.analyze(broken)
        broken=deepcopy(x)
        broken["programs"]["X"]["outside"]="0"*64
        with self.assertRaisesRegex(ValueError,"driver identity"):
            base.analyze(broken)
