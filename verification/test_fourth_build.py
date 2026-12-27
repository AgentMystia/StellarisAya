"""Independent checks on both D receipts. No access to a native image is needed."""
import json
from pathlib import Path
from unittest import TestCase

from patcher import ORIGINAL, V25RA,build,fourth_root as first,fourth_cost as second
from . import band_math as m
from .fourth_cases import NEAR
from .fourth_counts import minus,evaluate


EVIDENCE=Path(__file__).resolve().parents[1]/"evidence"


def read(config):
    return json.loads((EVIDENCE/("proof-"+config.PLAN.version+".json")).read_bytes())


class Results(TestCase):
    def test_identities(self):
        for config in (first,second):
            r=read(config)
            self.assertEqual(r["stock"],ORIGINAL)
            self.assertEqual(r["product"],config.PRODUCT)
            self.assertEqual(r["parent"],config.EXPECTED)
            shape=r["recovery"]
            self.assertEqual(shape["relative_to"],V25RA)
            self.assertEqual(shape["prior"],build.digest((EVIDENCE/"proof-v25ra.json").read_bytes()))
            self.assertEqual(shape["index"]["width"],config.PLAN.width)
            self.assertEqual(len(shape["edges"]["direct"]),16)
            self.assertEqual(shape["edges"]["direct"]["0x1c2ba0a"],"0x3829aa0")
            self.assertEqual(len(r["controls"]),8)
            self.assertEqual(r["native"],dict(index_entries=147532,gaps=141627,root_ranges=1,
                                              signal_positions=config.PLAN.width))
            self.assertEqual(r["reader"]["rows_including_inherited"],1271416)
            self.assertEqual(r["metadata"]["overlaps"],0)
            self.assertEqual(r["metadata"]["identity"],config.PRODUCT)
            self.assertEqual(len(shape["exposure"]),4)
            self.assertEqual(shape["exposure"][1]["start"],hex(config.SITES["root_d"][1]))
            self.assertEqual(shape["exposure"][1]["stop"],"0x1c2ba10")

    def test_formula_and_observations(self):
        a,b=read(first),read(second)
        self.assertEqual(a["interval"],json.loads(json.dumps(m.certificate())))
        for k in ("interval","induction","arithmetic","negative","faults"):
            self.assertEqual(a[k],b[k])
        self.assertEqual(len(a["arithmetic"]["queries"]),4)
        self.assertEqual(len(b["changed"]["queries"]),9)
        for q in (a["arithmetic"],b["changed"]):
            self.assertTrue(all(v["status"]=="unsat" for v in q["queries"].values()))
        self.assertEqual(len(a["negative"]),7)
        for v in a["negative"].values():
            self.assertEqual(v["check"]["status"],"sat")
            self.assertTrue(v["changed"] or v["path"])
        self.assertEqual(a["negative"]["order"]["changed"],["eflags"])
        self.assertEqual((a["faults"]["per_program"],a["faults"]["pc"]),(114,"0x1c2ba15"))
        for r in (a,b):
            native=r["exhaustive"]
            self.assertEqual(native["calls"],2*m.WIDTH)
            self.assertEqual(native["inputs"],120300000)
            self.assertEqual(native["stock"]["runner"],native["trial"]["runner"])
            for key in ("stock","trial"):
                item=native[key]
                self.assertEqual(item["exit"],0)
                self.assertEqual(item["sites"],{"root_d":dict(entry="0x1c2b9fa",exit="0x1c2ba9b",
                                                             inputs=120300000)})
            self.assertEqual(native["stock"]["source"],ORIGINAL)
            self.assertEqual(native["trial"]["source"],r["product"])
        self.assertEqual(a["diagnostics"]["sizes"],dict(tiny=2,direct=6009,fallback=1363,fault=57))
        self.assertEqual(b["costs"]["observed"],dict(tiny=2,narrow=229,wide=631,direct=6009,signed=560))
        self.assertEqual(b["costs"]["totals"]["faults"],57)

    def test_wrong_d2_routes(self):
        data=json.loads((EVIDENCE/"fourth-controls.json").read_bytes())
        self.assertEqual(data["images"],[ORIGINAL,first.PRODUCT,second.PRODUCT])
        self.assertEqual(data["baseline"],read(second)["changed"]["queries"])
        for name,expected in dict(sign=(0,20),upper_bit=(19,19),guard=(20,0),narrow_dividend=(1,1),
                                  wide_dividend=(19,32),narrow_cmp=(3,1),wide_cmp=(19,1)).items():
            r=data["controls"][name]
            self.assertEqual(r["check"]["status"],"sat")
            self.assertEqual(tuple(map(len,r["divisions"])),expected)
            self.assertNotEqual(r["before"],r["after"])
            self.assertEqual(not r["changed"],name in ("sign","upper_bit","guard"))
            self.assertNotEqual(r["divisions"][0]==r["divisions"][1] and not r["changed"],True)

    def test_cost_equations(self):
        c=read(second)["costs"]
        self.assertEqual(c["dimensions"],["instructions","bytes","branches","divisions"])
        self.assertEqual(c["extra_multiply_by_path"],dict(direct=2))
        for name,stats in c["models"].items():
            old,new,lo=stats["stock"],stats["trial"],stats["minimum"]
            self.assertEqual(list(minus(evaluate(old,lo),evaluate(new,lo))),stats["saving"])
            self.assertEqual(list(minus(old[1],new[1])),stats["increment"])
            self.assertTrue(all(n>=0 for n in stats["increment"]+stats["saving"]))
            self.assertEqual(stats["saving"][0],dict(tiny=0,narrow=5,wide=88,direct=215,signed=5)[name])
        self.assertEqual(c["models"]["wide"]["minimum"],16)
        self.assertEqual(c["models"]["direct"]["minimum"],16)
        self.assertEqual(c["models"]["direct"]["trial"][0],[30,110,5,0])
        first_rows=read(first)["diagnostics"]["boundary"]
        for j,value in enumerate(NEAR):
            row=c["examples"][str(value)]
            before=first_rows[str(value)]
            self.assertEqual(row["stock"][0],before["stock_instructions"])
            self.assertEqual(row["stock"][3],before["stock_divisions"])
            self.assertEqual(row["trial"][3],before["trial_divisions"])
            self.assertEqual(m.selected(value),j in (1,2))
            if j in (0,3):
                self.assertEqual(before["trial_instructions"],row["stock"][0]+4)
            else:
                self.assertEqual(row["trial"][0],30)
                self.assertEqual(before["trial_instructions"],27)
            self.assertTrue(all(a>=b for a,b in zip(row["stock"],row["trial"],strict=True)))
