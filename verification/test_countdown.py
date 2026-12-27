"""Independent arithmetic and process-order controls for the countdown experiment."""
from collections import Counter
from copy import deepcopy
import json
import unittest

from benchmarks import countdown as cpu
from patcher.countdown import SITES,ENTRIES,VARIANTS


class Remaining(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=cpu.PLAN.parents[1]
        cls.timing=json.loads((cls.root/"benchmarks/countdown.json").read_bytes())

    def test_machine_proof(self):
        total=mutants=published=0
        for key in VARIANTS:
            info=self.timing["programs"][key]
            raw=(self.root/"evidence"/("countdown-"+key+".json")).read_bytes()
            self.assertEqual(cpu.build.digest(raw),info["verified"]["digest"])
            record=json.loads(raw)
            self.assertEqual(record["candidate"],info["image"])
            self.assertEqual(record["original"],cpu.ORIGINAL)
            self.assertEqual(record["boundaries"],info["verified"]["reads"])
            self.assertEqual(record["publications"],info["verified"]["publications"])
            width=int(key[1:])
            for name in ENTRIES:
                site=record["sites"][name]
                self.assertEqual((site["lanes"],site["body"]),(width,hex(ENTRIES[name])))
                self.assertTrue(site["arbitrary_cursor"])
                self.assertEqual(int(site["candidate"]["top"],16),ENTRIES[name]+32)
                tests=site["candidate"]["answers"]
                self.assertTrue(all(q["status"]=="unsat" for q in tests.values()))
                self.assertEqual(len(tests),width+2)
                total+=len(tests)
                bad=record["controls"][name]
                self.assertEqual(set(bad),{"cursor","borrow","address","early","flags","restore"})
                for m in bad.values():
                    self.assertEqual(m["test"]["status"],"sat")
                    self.assertTrue(m["changed"] or m["reads"][0]!=m["reads"][1])
                    mutants+=1
                pub=record["publications"][name]
                self.assertEqual(pub,dict.fromkeys(("left","right","none"),2*width+1))
                published+=sum(pub.values())
                caught=record["boundaries"]["first_fault_context"][name]
                self.assertEqual((caught["stock"],caught["candidate"]),(4*width,0))
            b=record["boundaries"]
            self.assertEqual((b["normal"],b["faults"],b["publications"]),(1173,102,36))
        self.assertEqual((total,mutants,published),(204,108,1062))

    def test_native_pairs(self):
        scores=cpu.summarize(self.timing)
        self.assertEqual(len(self.timing["runs"]),162)
        for key,fast,slow in zip(VARIANTS,(103,66,130,149,148,140),(112,98,102,103,100,97),strict=True):
            costs=Counter(row[key]["O"]["direction"] for row in scores.values())
            self.assertEqual((costs["faster"],costs["slower"]),(fast,slow))
        for key in ("D16","P16"):
            self.assertEqual(scores["resource/miss/8"][key]["C"]["direction"],"slower")
            self.assertFalse(any(row[key]["C"]["direction"]=="slower"
                                 for tag,row in scores.items() if int(tag.split("/")[-1])>=108))
        for field in ("order","missing","duration","answer"):
            data=deepcopy(self.timing)
            if field=="order":
                data["runs"][3],data["runs"][4]=data["runs"][4],data["runs"][3]
            if field=="missing":
                data["runs"].pop()
            if field=="duration":
                data["runs"][4]["ns"][22]=0
            if field=="answer":
                data["answers"].pop()
            with self.assertRaises(ValueError):
                cpu.summarize(data)

    def test_regime(self):
        self.assertEqual(tuple(ENTRIES),tuple(SITES))
        self.assertEqual({v[1:] for v in VARIANTS},{"4","8","16"})
        self.assertEqual(len(cpu.ORDERS),18)
        self.assertEqual(len(set(cpu.ORDERS)),18)
        self.assertEqual(len(cpu.CASES),312)
        self.assertEqual(len(set(cpu.CASES)),312)
        for a,b in zip(cpu.ORDERS[::2],cpu.ORDERS[1::2],strict=True):
            self.assertEqual(a,b[::-1])
        for places in zip(*cpu.ORDERS,strict=True):
            self.assertEqual(Counter(places),dict.fromkeys(cpu.VERSIONS,2))

    def test_borrow_and_wrap(self):
        for bits in (8,64):
            mask=(1<<bits)-1
            for b in (16,32,64):
                for e in (*range(b,b*3+1),mask-2,mask-1,mask):
                    for q in (0,(e-b)&~3):
                        for address in (0,1,mask-6,mask):
                            current=(q+address)&mask
                            r=e-b-q
                            self.assertGreaterEqual(r,0)
                            for delta in range(0,b,4):
                                position=(current+delta)&mask
                                limit=(r+position+b-delta)&mask
                                self.assertEqual((position-address)&mask,q+delta)
                                self.assertEqual((limit-address)&mask,e)
                            updated=(current+b)&mask
                            countdown=(r-b)&mask
                            if r<b:
                                self.assertEqual((updated-address+countdown+b)&mask,e)
                                self.assertEqual((updated-address)&mask,q+b)
                            else:
                                self.assertEqual(countdown,e-b-(q+b))

    def test_zero_and_unaligned_bounds(self):
        # A zero cursor and zero limit must still issue a first read at a
        # direct internal entry. Compare every finite prefix in a small ring.
        for end in range(32):
            for initial in range(32):
                for target in (None,0,2,10):
                    scalar=[]
                    offset=initial
                    for j in range(16):
                        scalar.append(offset)
                        offset=(offset+4)%32
                        if target==j or offset==end:
                            break
                    for width in (2,4):
                        offset=initial
                        trial=[]
                        left=end if initial==0 else 0
                        while len(trial)<16:
                            group=width if left>=4*width else 1
                            for j in range(group):
                                trial.append((offset+j*4)%32)
                                if len(trial)==16 or len(trial)-1==target:
                                    break
                            offset=(offset+4*group)%32
                            left=max(0,left-4*group)
                            if len(trial)-1==target or offset==end:
                                break
                        self.assertEqual(scalar,trial)
