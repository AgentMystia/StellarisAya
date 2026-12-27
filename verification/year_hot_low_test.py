"""Independent scalar callers and integer checks for the D8 and D2 variants."""
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from patcher import build
from patcher.year_hot_low import CHANGES,SOURCE,grouped
from patcher.year_hot_prefix import SITES,TARGETS
from benchmarks import year_hot as native, year_hot_low as trial
from . import blocks,year_hot as hot,year_hot_prefix_test as previous,year_hot_low as low
from . import year_hot_lengths as lengths


HOME = Path(__file__).resolve().parents[1]


def fixture(second):
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder/"frames.inc").write_text(".macro original_frame name\n.cfi_startproc\n.endm\n")
        (folder/"motion.inc").write_text(".text\nnop\n")
        (folder/"grouped.inc").write_text(grouped(second))
        source = SOURCE.read_text()
        sites = CHANGES.copy()
        for name in ("ship_b","combine"):
            b,k,p,_ = blocks.ARG[name]
            _,head,_,hit,_ = SITES[name]
            tag = f'.section .site_{name},"ax",@progbits'
            text = [tag,f"cmp dword ptr [{b}+{p}],e{k[1:]}",f".byte 0x74,{hit-head-5}",f"add {p},4"]
            source = source.replace(tag,"\n".join(text))
            kind,_,end,h,m = sites[name]
            sites[name] = (kind,head,end,h,m)
        (folder/"loops.S").write_text(source)
        with patch.object(build,"PATCHES",folder):
            chunks,_ = build.compile_code(folder,set(),sites,{"WIDTH=8"})
        for name,(_,lo,hi,_,_) in sites.items():
            start,body = chunks[".site_"+name]
            if start!=lo or start+len(body)!=hi:
                raise ValueError("wrong low-byte body",name,hex(start),len(body))
        return previous.guest(chunks)


class SignedLow(unittest.TestCase):
    def test_lengths(self):
        data = json.loads((HOME/"evidence/year-hot-lengths.json").read_bytes())
        row = data["year"]
        self.assertEqual(row["source"],lengths.HASH)
        self.assertEqual(row["summary"],lengths.summary(row["rows"]))
        a,b = (row["summary"][p] for p in (lengths.HEAD,lengths.TAIL))
        self.assertEqual((a["count"],a["median"],a["upper"],a["p90"],a["maximum"],a["main"]),
                         (32,52,55,126,214,[60]))
        self.assertEqual((b["count"],len(b["main"])),(683,19))
        self.assertEqual(b["selected"],{"47":10,"118":1,"206":0})
        big = 1<<30
        self.assertEqual(lengths.lengths(lengths.HEAD,47,0),[[55,0],[big+55,0],[big+55,big]])
        self.assertEqual(lengths.lengths(lengths.TAIL,47,46),[[47,46],[big+47,big+46]])
        self.assertEqual(data["selection"]["source"],lengths.UI)
        self.assertEqual(data["selection"]["ship"]["ship_a"]["all"],{"107":179,"108":33,"114":23})

    def test_actual_receipts(self):
        data = json.loads((HOME/"benchmarks/year-hot-low.json").read_bytes())
        old = json.loads((HOME/"benchmarks/year-hot.json").read_bytes())
        names = list(trial.ROLES)
        self.assertEqual(set(data["roles"]),set(names))
        self.assertEqual((data["cpu"],data["work"]),(31,131072))
        for k in names[:3]:
            self.assertEqual(data["roles"][k],old["roles"][k])
        groups = set(old["summary"])
        orders = []
        for i in range(4):
            seq = names[i:]+names[:i]
            orders.extend((seq,seq[::-1]))
        for job,expected in zip(data["records"],orders,strict=True):
            self.assertEqual(job["order"],expected)
            self.assertEqual(set(job["ns"]),set(names))
            for row in job["ns"].values():
                self.assertEqual(set(row),groups)
                self.assertTrue(all(type(v) is int and v>0 for v in row.values()))
        counts = Counter()
        self.assertEqual(set(data["summary"]),groups)
        for key in groups:
            costs = {k:[r["ns"][k][key] for r in data["records"]] for k in names}
            for k in names[3:]:
                for b in names[:3]:
                    seen = native.paired(costs[k],costs[b])
                    self.assertEqual(data["summary"][key][k][b],seen)
                    counts[k,b,seen["direction"]] += 1
        for k,expected in (("D8",((28,8),(29,7),(31,75))),("D2",((22,8),(22,8),(30,71)))):
            for b,want in zip(names[:3],expected,strict=True):
                self.assertEqual((counts[k,b,"faster"],counts[k,b,"slower"]),want)
            proof = json.loads((HOME/"evidence"/f"year-hot-{k}.json").read_bytes())
            self.assertEqual(proof["candidate"],data["roles"][k]["image"])
            self.assertEqual(proof["algebra"],low.algebra())
            self.assertEqual(proof["ships"],dict(calls=324,paired_data_events=23484))
            self.assertEqual(proof["merge"]["paired_data_events"],173950)
            for field in ("faults","signals","cases","outputs"):
                self.assertEqual(data["roles"][k][field],data["roles"]["O"][field])
            for name,site in proof["sites"].items():
                a,b = map(lambda s:int(s,16),site["premature"]["flags"])
                self.assertEqual(a^b,1)
                self.assertEqual(site["visits"]["8"],[0,0,0,int(name=="combine")])
                self.assertEqual(site["guards"],dict(signal=828,late_match=272))
                self.assertEqual(site["low"],dict.fromkeys(("left","right","none"),17))
                self.assertEqual(site["high"],dict.fromkeys(("left","right","none"),33))

    def test_signed_loop(self):
        for second in (False,True):
            machine = fixture(second)
            for name,(_,start,_,hit,miss) in SITES.items():
                b,k,p,e = blocks.ARG[name]
                machine.ctl_set_exits([hit,miss])
                for place in (0x73000100,0x73000ffb,0x73000f77):
                    for n in (1,2,4,8,16,20,31,32,33,47,63,64,65,66,80,118,206,337):
                        for i in sorted({0,1,n//2,n-1,n}):
                            machine.mem_write(place,hot.OTHER*i+hot.MATCH*(n-i))
                            for reg,v in ((b,place),(k,hot.KEY),(p,0),(e,n*4)):
                                machine.reg_write(blocks.REG[reg],v)
                            machine.emu_start(start,0,count=4000)
                            self.assertEqual(machine.reg_read(blocks.REG["rip"]),miss if i==n else hit)
                            self.assertEqual(machine.reg_read(blocks.REG[p]),4*i)
                            self.assertEqual(machine.reg_read(blocks.REG[e]),4*n)
                            self.assertEqual(machine.reg_read(blocks.REG["eflags"])&0x8d5,0x44)

    def test_flags_on_every_initial_byte(self):
        for n in range(1,256):
            e = n*4
            for p in range(4,min(e+1,128),4):
                byte = e%256
                if byte<128 and byte>p:
                    self.assertGreater(e-p,0)
                    self.assertLess(byte-p,128)
                    self.assertEqual((e-p)&255,byte-p)
                else:
                    break
        outcomes = low.algebra()
        self.assertEqual({k for k,t in outcomes.items() if t["status"]=="sat"},
                         {"early_return_witness","low_alone_not_enough"})

    def test_no_early_return(self):
        for q in range(0,256,4):
            for d in range(4,520,4):
                remaining = ((d-4)&255)+4
                self.assertLessEqual(remaining,min(256,d))
                self.assertEqual((q+remaining)&255,(q+d)&255)
        self.assertEqual(set(SITES),set(TARGETS))


if __name__=="__main__":
    unittest.main()
