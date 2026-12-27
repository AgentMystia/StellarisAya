"""Check proof bounds, independent signed arithmetic and native differential evidence."""
from hashlib import sha256
from copy import deepcopy
import json
from unittest import TestCase

from . import fixed_coordinate as fixed,fixed_coordinate_native as native,fixed_terms


class FixedScale(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert=json.loads(native.CERTIFICATE.read_bytes())
        cls.native=json.loads(native.CERTIFICATE.with_name("fixed-coordinate-native.json").read_bytes())

    def test_all_signed_inputs(self):
        self.assertEqual(self.cert["arithmetic"],fixed.theorem())
        self.assertEqual(self.cert["arithmetic"]["remainders"],199999)
        for r in self.cert["arithmetic"]["reciprocals"].values():
            self.assertGreater(r["delta"],0)
            self.assertGreater(r["slack"],0)
        for k in (fixed.SMALL-1,fixed.SMALL+100):
            with self.assertRaisesRegex(ValueError,"precision"):
                fixed.reciprocal(k,30,1024,3125,99999)
        for x in (fixed.MIN,fixed.MIN+1,-100004,-100000,-99999,-4,-1,0,1,4,99999,100000,100004,
                  fixed.MAX-1,fixed.MAX):
            out=fixed.values(x)
            expected=abs(x)*1024//3125
            self.assertEqual(out["rdx"],(-expected if x<0 else expected)&fixed.MASK)
            self.assertEqual(out["rax"],int(x<0 and x%100000!=0))
        self.assertEqual(fixed.values(-1)["eflags"],0x44)
        self.assertEqual(fixed.values(-100004)["eflags"]&1,1)
        self.assertEqual(fixed.values(-100000)["eflags"]&1,0)

    def test_expression_domain(self):
        for data in (b"",b"\x90",b"\x89\xc1",b"\x48\x8b\x06",b"\x48\xc1\xe8\x40",b"\x48\xf7\xf9"):
            with self.assertRaises(ValueError):
                fixed_terms.extract(data)
        state,flags=fixed_terms.extract(bytes.fromhex("488d7416004801f2"))
        self.assertEqual(state["rsi"],("add","rsi","rdx"))
        self.assertEqual(flags,("rdx",state["rsi"]))
        self.assertEqual(state["rdx"],("add",*flags))

    def test_connected_blocks(self):
        c=self.cert
        self.assertEqual(c["original"],fixed.ORIGINAL)
        self.assertEqual((c["calls"]["count"],c["calls"]["parents"]),(242,109))
        self.assertEqual(len(set(x[1] for x in c["calls"]["edges"])),242)
        self.assertEqual(len(set(x[0] for x in c["calls"]["edges"])),109)
        for key,n in zip(fixed.KEYS,(22,21,19),strict=True):
            p=c["programs"][key]
            self.assertEqual(p["instructions"],n)
            self.assertEqual(p["length"],81)
            self.assertEqual(p["high"]+p["low"],3)
            self.assertEqual(p["high"],2 if key=="O" else 1)
            self.assertEqual(p["terms"]["gpr"],16)
            self.assertIn("high_half" if key=="O" else "low_half",p["terms"]["rules"])
            self.assertEqual(p["terms"]["add"],["fraction",["shl","q",15]])
            self.assertEqual(p["frame"]["frames"][hex(fixed.START)]["end"],hex(fixed.END))
            self.assertEqual(p["incoming"]["rel32"],0)
            self.assertEqual(p["references"]["actual_rip_operands"],0)

    def test_native(self):
        n=self.native
        self.assertEqual(n["proof"],sha256(native.CERTIFICATE.read_bytes()).hexdigest())
        self.assertEqual(n["source"],sha256(native.SOURCE.read_bytes()).hexdigest())
        self.assertEqual(n["wrapper"],sha256(native.WRAPPER.encode()).hexdigest())
        self.assertEqual(len(set(n["programs"].values())),3)
        self.assertEqual(n["checks"]["normal"],1811616)
        self.assertEqual(n["checks"]["overlap"],10080)
        self.assertEqual(n["checks"]["faults"],len(set(native.cases())))
        for key in "XY":
            controls=self.cert["programs"][key]["controls"]
            self.assertEqual(controls["order"]["reason"],"different final flags")
            self.assertEqual(controls["order"]["difference"],{"eflags":[68,85]})
            self.assertEqual(controls["reciprocal"]["difference"],{"rdx":[1024,1023]})
            for name in ("reciprocal","negative","order"):
                self.assertEqual(n["controls"][key][name]["difference"],controls[name]["difference"])

    def test_complete_function_processes(self):
        from benchmarks import fixed_coordinate as runner
        data=json.loads((runner.HERE/"fixed-coordinate.json").read_bytes())
        report=runner.analyze(data)
        self.assertEqual((report["eligible"],report["next"]),(["X"],"X"))
        self.assertEqual(len(data["runs"]),36)
        for position in zip(*runner.ORDER,strict=True):
            self.assertEqual([position.count(k) for k in runner.KEYS],[4,4,4])
        for name,row in report["rows"].items():
            self.assertEqual((row["X"]["direction"],row["X"]["slow"]),("faster",0))
            self.assertLess(row["X"]["max_pct"],-8)
            dependent=name.endswith("/feed")
            self.assertEqual(row["Y"]["direction"],"mixed" if dependent else "slower")
            self.assertTrue((-10.3<row["X"]["median_pct"]<-10.2) if dependent else
                            (-9.3<row["X"]["median_pct"]<-9))
        wrong=deepcopy(data)
        wrong["runs"][5]["times"][3]=0
        with self.assertRaisesRegex(ValueError,"incomplete run"):
            runner.analyze(wrong)
        tamper=deepcopy(data)
        tamper["images"]["M"]=runner.ORIGINAL
        with self.assertRaisesRegex(ValueError,"plan mismatch"):
            runner.analyze(tamper)
