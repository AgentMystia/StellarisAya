"""Synthetic negative controls and consistency of the published caller inventory."""
import json
import unittest
from collections import Counter

from patcher import ORIGINAL,angle_product
from .year_hot_origins import (HERE,FIRST,END,WORD,STACK,FORWARD,FOUR,ARG4,PACKED,
                               Routine,direct,vector_address,check_slot)


BASE = 0x4000


def input_to_last(text):
    body = Routine(bytes.fromhex(text+" 90"),BASE)
    return body.sources(body.pcs[-1],"rdx")


class Origins(unittest.TestCase):
    def test_both_sides(self):
        two = input_to_last("ba 55 02 00 00  85 c0 74 05  ba 01 00 01 00")
        self.assertEqual(two["bounds"],[597,65537])
        self.assertEqual([v["kind"] for v in two["sources"]],["constant","constant"])
        choice = input_to_last("ba 55 02 00 00  0f 45 d1")
        self.assertEqual(choice["bounds"],[0,WORD])
        self.assertEqual([(v["register"],v["kind"]) for v in choice["sources"]],
                         [("rcx","argument"),("rdx","constant")])

    def test_cycles_and_padding(self):
        for tail in ("85 c0 75 fc","eb 01 90"):
            self.assertEqual(input_to_last("ba 55 02 00 00 "+tail)["bounds"],[597,597])
        # A late back edge can carry a much wider value than the first pass.
        body = Routine(bytes.fromhex("ba 01 00 00 00 90 ba 01 00 01 00 75 f8 c3"),BASE)
        self.assertEqual(body.sources(BASE+5,"rdx")["bounds"],[1,65537])

    def test_conservative_sources(self):
        for tail,kind in (("b2 00","partial_write"),("b6 00","partial_write"),
                          ("66 ba 01 00","partial_write"),("f7 e1","implicit"),
                          ("8b 17","load"),("0f bf d0","movsx")):
            value = input_to_last("31 d2 "+tail)
            self.assertEqual(value["sources"][0]["kind"],kind)
            self.assertEqual(value["bounds"],[0,WORD])
        for text,top in (("0f b6 d0",255),("0f b7 d0",65535),("c1 ea 10",65535),
                         ("81 e2 fc ff 00 00",65532),("c1 ea 20",WORD),("48 c1 ea 10",WORD)):
            self.assertEqual(input_to_last(text)["bounds"],[0,top])
        self.assertEqual(input_to_last("ba ff ff ff ff")["bounds"],[WORD,WORD])

    def test_abi_calls(self):
        kept = input_to_last("bb 55 02 00 00 e8 00 04 00 00 89 da")
        self.assertEqual(kept["bounds"],[597,597])
        for call in ("e8 00 04 00 00","ff d0"):
            lost = input_to_last("be 55 02 00 00 "+call+" 89 f2")
            self.assertEqual(lost["bounds"],[0,WORD])
            self.assertEqual(lost["sources"][0]["kind"],"call")

    def test_instruction_boundaries(self):
        fn = Routine(bytes.fromhex("ba e8 00 00 00 48 8d 15 34 12 00 00 ff e0"),BASE)
        self.assertIsNone(direct(fn.containing(BASE+1)))
        self.assertEqual(direct(fn.containing(BASE+6)),BASE+12+0x1234)
        self.assertEqual(fn.unresolved,[hex(BASE+12)])
        with self.assertRaises(ValueError):
            Routine(bytes.fromhex("eb 01 ba 00 00 00 00"),BASE)

    def test_private_slot(self):
        def check(body):
            f = Routine(bytes.fromhex("89 74 24 0c "+body+" 8b 54 24 0c"),BASE)
            check_slot(f,BASE,f.pcs[-1],"rsp",12)
        check("89 74 24 08  e8 00 04 00 00  89 44 24 10")
        for body in ("89 74 24 0c","89 74 24 09","89 74 24 0f","48 83 ec 08","89 34 04"):
            with self.assertRaises(ValueError):
                check(body)
        f = Routine(bytes.fromhex("74 04 89 74 24 0c 8b 54 24 0c"),BASE)
        with self.assertRaises(ValueError):
            check_slot(f,BASE+2,f.pcs[-1],"rsp",12)

    def test_constant_packet(self):
        def recover(code):
            f = Routine(bytes.fromhex(code+" e8 00 04 00 00"),BASE)
            return vector_address(f,f.pcs[-1])
        code = "0f 28 05 10 00 00 00  0f 11 44 24 30  c7 44 24 40 11 02 00 00  48 89 e6"
        self.assertEqual(recover(code),BASE+7+16)
        for broken in ("74 07 "+code,code.replace("24 30","24 34"),code.replace("24 40","24 3c"),
                       code.replace("11 44","11 4c"),code.replace("89 e6","89 e7")):
            with self.assertRaises(ValueError):
                recover(broken)

    def test_published(self):
        doc = json.loads((HERE/"evidence/year-hot-origins.json").read_bytes())
        refs = json.loads((HERE/"evidence/register-traffic.json").read_bytes())["profiles"]
        self.assertEqual(doc["images"],dict(O=ORIGINAL,M=angle_product.PRODUCT))
        self.assertEqual([r["trace"] for r in refs],[r["trace"] for r in doc["profiles"]])
        self.assertEqual([r["main"] for r in doc["profiles"]],[274100,388806])
        ship = doc["callee"]
        self.assertEqual((ship["pc"],ship["samples"],ship["mask"]),
                         (hex(FIRST),[3778,11281],[64,170]))
        previous = hex(FIRST)
        sums = [0,0]
        for key,row in sorted(ship["regions"].items()):
            self.assertEqual(key,previous)
            previous = row["stop"]
            for i,n in enumerate(row["samples"]):
                sums[i] += n
        self.assertEqual(previous,ship["end"])
        self.assertEqual(sums,ship["samples"])
        self.assertIn(hex(END),ship["regions"])
        self.assertEqual(ship["regions"]["0x1ca2b53"]["samples"],[179,465])
        self.assertEqual(ship["regions"]["0x1ca2b00"]["samples"],[1644,4402])
        self.assertEqual(ship["regions"]["0x1ca2c00"]["samples"],[852,3029])
        self.assertEqual((len(doc["parents"]),len(doc["sites"]),len(doc["internal"])),(45,101,22))
        self.assertEqual(len(doc["controls"]["embedded"]),4)
        self.assertFalse(any(v for k,v in doc["controls"].items() if k!="embedded"))
        fixed = []
        dynamic = set()
        for pc,site in doc["sites"].items():
            self.assertTrue(site["reachable"])
            self.assertEqual(site["kind"],"call")
            a,b = site["args"]["rdx"]["bounds"]
            sources = site["args"]["rdx"]["sources"]
            if all(s["kind"]=="constant" for s in sources):
                fixed.extend(s["bounds"][0] for s in sources)
            else:
                dynamic.add(int(pc,16))
        self.assertEqual(dynamic,{0x1ae922e,0x1c24a03,0x1ca30ff,*PACKED})
        self.assertEqual(doc["sites"]["0x144160f"]["args"]["rdx"]["bounds"],[478,479])
        self.assertEqual((len(fixed),len(set(fixed)),min(fixed),max(fixed)),(95,74,32,578))
        self.assertEqual(sum(k<256 for k in fixed),65)
        for field,totals in (("samples",[1,0]),("continuation",[4,1])):
            self.assertEqual([sum(t[field][i] for t in doc["sites"].values()) for i in (0,1)],totals)
        for site in doc["sites"].values():
            self.assertIn(site["parent"],doc["parents"])
            for info in site["args"].values():
                intervals = [s["bounds"] for s in info["sources"]]
                self.assertEqual(info["bounds"],[min(lo for lo,hi in intervals),
                                                  max(hi for lo,hi in intervals)])

    def test_second_layer(self):
        doc = json.loads((HERE/"evidence/year-hot-origins.json").read_bytes())["upstream"]
        stack,other,pack,arg = (doc["sites"][hex(pc)] for pc in (STACK,FORWARD,FOUR,ARG4))
        self.assertEqual(list(map(len,(stack,other,pack,arg))),[3,0,12,11])
        self.assertEqual(sorted(r["bounds"] for r in stack.values()),[[0,WORD],[88,88],[89,89]])
        self.assertEqual(stack["0x13b63ce"]["origin"],dict(base="rdi",field="0x614",read="0x13b5eb9",
            writers={"0x13b5fa4":"0x13b5efc","0x13b62a3":"0x13b621d","0x13b62bd":"0x13b621d"}))
        self.assertFalse(any(v for k,v in doc["controls"].items() if k!="embedded"))
        self.assertTrue(all(v["reachable"] for rows in doc["sites"].values() for v in rows.values()))
        self.assertEqual(max(r["bounds"][1] for r in arg.values()),91)
        self.assertEqual(arg["0x1c47adc"]["bounds"],[61,62])
        self.assertEqual(Counter(r["packet"] for r in pack.values()),
                         Counter({a:4 for a in doc["packets"]}))
        self.assertEqual(sorted(doc["packets"].values()),
                         [[34,36,443,35],[41,43,444,42],[51,53,445,52]])


if __name__=="__main__":
    unittest.main()
