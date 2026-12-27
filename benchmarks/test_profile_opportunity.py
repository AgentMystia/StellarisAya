from copy import deepcopy
from unittest import TestCase
from . import profile_opportunity as op


class OpportunityTests(TestCase):
    def test_integer_accounting(self):
        self.assertEqual(op.cell(1,3,1_000_000_000),dict(sample=1,of=3,ppm=333333,ms=333,half_ms=167))
        self.assertIsNone(op.cell(1,2,None)["ms"])
        self.assertEqual(op.old_clocks(dict(ms={"A1":3,"A2":5},shortfall_ms=[1,2]))[0]["eliminate_ppm"],333334)
        for n,d in ((3,2),(0,0),(-1,1)):
            with self.assertRaises(ValueError):
                op.cell(n,d,None)
        row=dict(lengths=[[31,1],[32,1],[256,4],[512,1]],invalid=3,points=10)
        self.assertEqual(op.long_table(row),dict(valid=7,n32=6,n64=5,n128=5,n256=5,n512=1))
        row["points"]+=1
        with self.assertRaises(ValueError):
            op.long_table(row)

    def test_independent_frame_totals(self):
        table={"0x10":4,"0x12":2}
        scopes={"0x12":{"samples":2},"0x15":{"samples":0}}
        view=dict(modules=dict(stellaris=7),regions=dict(detail=scopes),missing_frames=1,
                  coverage=dict(remaining_main=5))
        self.assertEqual(op.frame_check(table,view),{"0x10":4})
        for key in ("missing","group","assigned"):
            v=deepcopy(view)
            if key=="missing":
                v["missing_frames"]=0
            if key=="group":
                v["coverage"]["remaining_main"]+=1
            if key=="assigned":
                v["regions"]["detail"]["0x12"]["samples"]-=1
            with self.assertRaises(ValueError):
                op.frame_check(table,v)

    def test_select_on_both_original_arms(self):
        # First function owns nearly all stock time in one window only.
        # Second has more exposure across both. R heavily favors the first.
        data,frames={},{}
        for date in ("a","b"):
            data[date],frames[date]={},{}
            for role in op.ARMS:
                second = (2 if date=="a" else 8) if role=="A" else 1
                view=dict(coverage=dict(remaining_main=10,denominator=20),
                          modules=dict(stellaris=10),regions=dict(detail={}),missing_frames=0)
                wall=dict(view,total=20,observed_ns=1_000_000_000,advancing=view)
                data[date][role]=dict(windows=dict(year=wall,fixed=wall))
                frames[date][role]={k:{"0x4":9-second,"0x8":second,"0x9":1}for k in op.VIEWS}
        result=op.unclassified(data,frames,limit=1)
        self.assertEqual([k["key"]for k in result],["0x8"])
        self.assertEqual(result[0]["minimum_ms"],100)
        self.assertEqual(result[0]["samples"]["a"]["R"]["year"]["of"],20)
        self.assertIsNone(result[0]["samples"]["a"]["A"]["moving"]["ms"])
