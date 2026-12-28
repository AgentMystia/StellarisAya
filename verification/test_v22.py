"""Regression checks for same-address builds and isolated publication."""
import json
from math import isqrt
from pathlib import Path
import tempfile
import unittest

import aya
from patcher import ORIGINAL, V22P, V22Q, inplace
from patcher.release import PRODUCT as DEFAULT_PRODUCT
from . import compact_roots, inplace_closure, inplace_evidence


ROOT = Path(__file__).resolve().parents[1]


def report(version):
    return json.loads((ROOT/"evidence"/f"proof-{version}.json").read_bytes())


class FixedBuilds(unittest.TestCase):
    def test_late_split(self):
        late=json.loads((ROOT/"evidence/v22-late.json").read_bytes())
        self.assertTrue(late["consistent"] and late["two_signs"])
        self.assertEqual(late["pages"],dict(pages=1<<20,low_bytes=256,positive_pages=1<<19,
                                           nonpositive_pages=1<<19))
        rows={r["tag"]:r for r in late["runs"]}
        self.assertEqual(list(rows),["eq03r"+k for k in ("A1","P1","P2","A2")])
        self.assertEqual(len({r["history"] for r in rows.values()}),2)
        self.assertEqual({m["positive"] for m in late["within_sign"]},{True,False})
        for record in late["within_sign"]:
            a,b=[rows[t] for t in record["tags"]]
            self.assertEqual((a["role"],b["role"]),("A","P"))
            self.assertEqual(a["history"],b["history"])
            self.assertEqual(record["synchronous"],dict(ticks=3594,first=None,ai_changes=0,global_changes=0))
            for run in (a,b):
                positive=record["positive"]
                self.assertEqual(run["route"]["positive"],positive)
                self.assertEqual(run["route"]["low_byte"],7)
                self.assertEqual(len(run["route"]["result"]),12 if positive else 0)
                self.assertEqual(run["final_count"],972239057 if positive else 972219193)
        first=late["first_pair"]
        self.assertEqual(first["first"]["index"],2398)
        self.assertEqual(first["first_controller"]["lag"],340)
        self.assertEqual(first["first"]["counts"],[961365365,961365363])

    def test_live_observations(self):
        data = json.loads((ROOT/"evidence/v22-fixed.json").read_bytes())
        dlc = data["dlc"]
        self.assertEqual({r["image"] for r in dlc["images"]}, {ORIGINAL,V22P,V22Q})
        self.assertEqual(dlc["host"],dlc["local"])
        self.assertEqual((len(dlc["host"]["enabled"]),len(dlc["host"]["unknown"])),(29,4))
        self.assertFalse(dlc["host"]["disabled"])
        self.assertEqual(set(data["P"]),{"2200.01.01","2274.03.07","2310.03.25","2320.03.25"})
        self.assertEqual(set(data["Q"]),{"2200.01.01"})
        self.assertEqual(data["P"]["2200.01.01"]["runs"][0],data["Q"]["2200.01.01"]["runs"][0])
        for key, sha in (("P",V22P),("Q",V22Q)):
            for date,row in data[key].items():
                self.assertEqual(row["images"],{ORIGINAL:"B",sha:"C"})
                self.assertEqual(row["start"]["date"],date)
                self.assertTrue(row["same_history"])
                self.assertEqual(row["observer"]["requested_ms"],125)
                self.assertEqual(row["display"],{"dlc_hz":90,"serial_hz":320})
                pair, = row["pairs"]
                self.assertTrue(pair["observations_equal"])
                self.assertEqual(pair["synchronous"],dict(ticks=3600-row["start"]["tick"],
                                                           ai_changes=0,global_changes=0,first=None))
                a,b = row["runs"]
                self.assertEqual(a["autosaves"],2)
                self.assertEqual(a["unattached_ids"],216 if date=="2200.01.01" else 0)
                self.assertEqual([a["role"],b["role"]],["B","C"])
                self.assertEqual({k:v for k,v in a.items() if k not in ("tag","role")},
                                 {k:v for k,v in b.items() if k not in ("tag","role")})
                self.assertEqual("trade_input" in row,date=="2310.03.25")
                if "trade_input" in row:
                    self.assertEqual(row["trade_input"]["calls"],53)
                    self.assertEqual(row["trade_input"]["original_history"],a["history"])
                    self.assertNotEqual(row["settings"]["settings.txt"],
                                        row["trade_input"]["source_settings"]["settings.txt"])

    def test_isolation(self):
        self.assertEqual(aya._variant(False, False)[1], DEFAULT_PRODUCT)
        self.assertEqual({k:v[0] for k,v in inplace.VARIANTS.items()}, {"v22p":V22P, "v22q":V22Q})
        with tempfile.TemporaryDirectory() as dir_name:
            d = Path(dir_name)
            for name in inplace.VARIANTS:
                with self.assertRaisesRegex(ValueError, "isolated"):
                    aya.switch("install", d/"unknown", v11=name)
                with self.assertRaisesRegex(ValueError, "new directory"):
                    aya.research(d/"unknown", name, d)
            source = d/"unknown"
            source.write_bytes(b"not an executable")
            with self.assertRaisesRegex(ValueError, "Unexpected"):
                aya.research(source, "v22p", d/"fresh")
            self.assertEqual(list(d.iterdir()), [source])

    def test_composed_sites(self):
        for name, (sha, groups) in inplace.VARIANTS.items():
            r = report(name)
            self.assertEqual((r["build"], r["original"], r["candidate"]), (27144646, ORIGINAL, sha))
            layout = r["layout"]
            expected = 216 if name=="v22p" else 312
            self.assertEqual((layout["changed_bytes"],layout["file_length"],layout["fde_count"]),
                             (expected, 75410520, 147531))
            sites = {key:v for g in groups for key,v in inplace.GROUPS[g][1].items()}
            guarded = inplace_closure.guarded(sites)
            self.assertEqual(set(layout["intervals"]), set(sites))
            self.assertEqual(sum(row["changed"] for row in layout["intervals"].values()), expected)
            for key, row in layout["intervals"].items():
                self.assertEqual([hex(t) for t in sites[key][1:3]], [row["start"], row["stop"]])
                self.assertNotEqual(row["old"], row["new"])
                self.assertEqual(row["calls"], [["0x1076221","0x8023e0"]] if key=="name_walk" else [])
            for label in ("stock", "candidate"):
                closure = layout["closure"][label]
                self.assertEqual(closure["guarded_entries"], {n:hex(v[1]) for n,v in guarded.items()})
                self.assertEqual(set(closure["blocks"]), set(sites)-{"name_walk"})
                self.assertEqual(closure["data"]["actual_rip_operands"],0)
            self.assertEqual((r["context"]["candidate"],r["insert"]["candidate"]), (sha,sha))
            self.assertEqual(r["names"] is None, name=="v22p")
        names = report("v22q")["names"]
        self.assertEqual(names["differential"],15649)
        vectors = names["vectors"]
        self.assertEqual((vectors["faults"],vectors["different_register_context"],
                          vectors["different_return_word"]), (180,180,39))

    def test_identity_rejects_extra_bytes_or_call(self):
        stock = bytes.fromhex("90 e8 00000000 90")
        changed = bytes.fromhex("90 e8 01000000 90")
        spec = {"test":("unused",1,6,0,0)}
        for product, reason in ((stock,"missing"), (changed,"changed call"), (stock+b"\x90","length"),
                                (b"\x91"+changed[1:],"outside")):
            with self.assertRaisesRegex(ValueError, reason):
                inplace_evidence.identity(stock,product,spec)
        for opcode in ("488b07", "31c0ffd0", "f7f1"):
            data = bytes.fromhex(opcode)
            with self.assertRaises(ValueError):
                inplace_closure.operations(data, {"test":("unused",0,len(data),0,0)})

    def test_call_sites(self):
        frame = type("Frame",(dict,),{"lsda_pointer":0})(initial_location=512,address_range=12)
        for header in ("ffff01","ff9b1501"):
            data = bytes.fromhex(header+" 08 00020000 02030b01")
            self.assertEqual(inplace_closure.landings(data,frame), [(523,1)])
            for bad in (data[:-1],data[:-2]+b"\x0c\x01",data[:-4]+b"\x01"+data[-3:]):
                with self.assertRaises(ValueError):
                    inplace_closure.landings(bad,frame)

    def test_seed_bounds(self):
        for k in range(3,63):
            lo,hi = 1<<k, (2<<k)-1
            self.assertGreater(compact_roots.seed(lo),isqrt(hi))
            self.assertLessEqual(compact_roots.seed(hi),lo//2)
        for n in [0,1,*range(2,8),1<<63,(1<<64)-1]:
            self.assertEqual(compact_roots.seed(n),n if n<2 else n//2)
        for label in inplace.VARIANTS:
            r = report(label)["roots"]
            self.assertEqual(r["proof"], compact_roots.proof())
            for name in inplace.ROOTS:
                self.assertEqual(r["counts"][name]["divide_exceptions"],6)
                self.assertEqual(r["counts"][name]["inputs"],552)
                self.assertIn("rsi",r["negative"][name])
