"""Exercise linked helpers with independently assembled synthetic scalar callers."""
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import unicorn as uc

from benchmarks import year_hot as native
from patcher import ORIGINAL, RELEASE, angle_product, build
from patcher.year_hot import BRANCHES, SOURCE, SITES, TARGETS
from . import blocks, contracts, scan_refinement as scans, year_hot as hot
from .register_machine import DIS


def compile_guests(width):
    """No protected inputs. The test emits only a scalar head at each synthetic entry."""
    with TemporaryDirectory() as path:
        folder = Path(path)
        (folder/"frames.inc").write_text(".macro original_frame name\n.cfi_startproc\n.endm\n")
        text = [".intel_syntax noprefix"]
        for name,(_,at,_,hit,_) in SITES.items():
            b,k,p,_ = blocks.ARG[name]
            text.extend([f'.section .site_{name},"ax",@progbits',
                         f"cmp dword ptr [{b}+{p}],{k.replace('r','e',1)}"])
            if hit-at<128:
                text.append(f".byte 0x74,{hit-at-5}")
            else:
                text.extend([".byte 0x0f,0x84",f".long {hit-at-9}"])
            text.append(f"add {p},4")
        text.append(SOURCE.read_text())
        (folder/"loops.S").write_text("\n".join(text)+"\n")
        with patch.object(build,"PATCHES",folder):
            sections,_ = build.compile_code(folder,set(),SITES,{f"WIDTH={width}"})
        return sections


class YearHot(unittest.TestCase):
    def test_year_archive(self):
        home = Path(__file__).resolve().parents[1]
        data = json.loads((home/"benchmarks/year-hot.json").read_bytes())
        names = ["O","M","R","Y8","Y16"]
        roles = data["roles"]
        self.assertEqual((data["cpu"],data["work"]),(31,131072))
        self.assertEqual(set(roles),set(names))
        self.assertEqual([roles[n]["image"] for n in names[:3]],[ORIGINAL,angle_product.PRODUCT,RELEASE])
        self.assertEqual({r["cases"] for r in roles.values()},{159})
        self.assertEqual({r["outputs"] for r in roles.values()},
                         {"d613904e560e090175a6eb93922e62757f98428cdd51be8c960d64d20da0a52a"})
        for key in ("O","M","Y8","Y16"):
            self.assertEqual(roles[key]["signals"],roles["O"]["signals"])
            self.assertEqual(roles[key]["faults"],len(list(native.cases())))
        sizes = [0,1,4,8,16,17,20,31,32,47,80,118,206,337]
        keys = {f"{family}/{n}/{mode}" for family in ("merge/100000","merge/200000","ship/0")
                for n in sizes for mode in range(4 if n else 1)}
        self.assertEqual(set(data["summary"]),keys)
        orders = []
        for j in range(4):
            seq = names[j:]+names[:j]
            orders += [seq,seq[::-1]]
        for order,run in zip(orders,data["records"],strict=True):
            self.assertEqual(run["order"],order)
            self.assertEqual(set(run["ns"]),set(names))
            for values in run["ns"].values():
                self.assertEqual(set(values),keys)
                self.assertTrue(all(type(t) is int and t>0 for t in values.values()))
        counts = Counter()
        for key,comparison in data["summary"].items():
            values = {k:[r["ns"][k][key] for r in data["records"]] for k in names}
            for trial in names[3:]:
                for control in names[:3]:
                    result = native.paired(values[trial],values[control])
                    self.assertEqual(comparison[trial][control],result)
                    counts[trial,control,result["direction"]] += 1
        for name,ref in (("Y8",((33,38),(36,43),(40,102))),("Y16",((30,48),(30,58),(34,101)))):
            for version,pair in zip(names[:3],ref,strict=True):
                self.assertEqual((counts[name,version,"faster"],counts[name,version,"slower"]),pair)
            self.assertGreater(data["summary"]["ship/0/4/2"][name]["M"]["change_pct"],100)
            self.assertLess(data["summary"]["ship/0/206/3"][name]["M"]["change_pct"],-45)

    def test_proof_archive(self):
        home = Path(__file__).resolve().parents[1]
        data = json.loads((home/"benchmarks/year-hot.json").read_bytes())
        for width in (8,16):
            row = json.loads((home/"evidence"/f"year-hot-Y{width}.json").read_bytes())
            self.assertEqual((row["original"],row["base"],row["width"]),
                             (ORIGINAL,angle_product.PRODUCT,width))
            self.assertEqual(row["candidate"],data["roles"][f"Y{width}"]["image"])
            self.assertEqual((row["boundaries"]["normal"],row["boundaries"]["faults"]),(1564,136))
            self.assertEqual(row["merge"],dict(full_calls=66,paired_data_events=173950,
                                               markers=44,distinct_text=22))
            self.assertEqual(set(row["sites"]),set(SITES))
            for k,site in row["sites"].items():
                self.assertEqual(int(site["head"],16),SITES[k][1])
                self.assertEqual(int(site["body"],16),TARGETS[k])
                self.assertEqual(site["layout"]["short_matches"],width)
                self.assertEqual(site["publish"],dict.fromkeys(("left","right","none"),2*width+1))
                self.assertEqual(set(site["negative"]),{"page","next","end","hit"})
                self.assertIn("rip",site["negative"]["page"]["changed"])
                claims = site["trial"]["answers"]
                self.assertEqual(len(claims),width+3)
                self.assertEqual({r["status"] for r in claims.values()},{"unsat"})

    def test_registered_stopping_rule(self):
        self.assertEqual(native.paired([9]*8,[10]*8)["direction"],"faster")
        self.assertEqual(native.paired([11]*8,[10]*8)["direction"],"slower")
        self.assertEqual(native.paired([9]*7+[11],[10]*8)["direction"],"mixed")
        self.assertEqual(native.paired([10,10,10,10,11,11,11,19],[20]*8)["direction"],"mixed")
        with self.assertRaises(ValueError):
            native.paired([7]*7,[10]*8)

    def test_guard_and_wrap(self):
        for width in (8,16):
            span = width*4
            for offset in range(4096):
                for last in (offset,offset+(1<<64)-4096):
                    end = (last+span)&hot.MASK
                    self.assertEqual(bool(end&(4096-span)),last>>12==end>>12)

    def test_site_binding(self):
        self.assertEqual(set(SITES),set(TARGETS))
        self.assertEqual(len(list(native.cases())),7104)
        for name,(_,head,_,_,_) in SITES.items():
            self.assertEqual(BRANCHES[name][1]-head,13 if name=="scale" else 9)
            self.assertEqual(BRANCHES[name][2]-BRANCHES[name][1],5)
            regs = native.entries(name,0x200004,4,100)
            b,k,p,e = blocks.ARG[name]
            self.assertEqual((regs[b],regs[k],regs[p],regs[e]),(0x200004,hot.KEY,4,100))
            self.assertEqual(set(regs),set(blocks.REG)-{"eflags","rsp","rip"})

    def test_every_lane_and_short_branch(self):
        for width in (8,16):
            sections = compile_guests(width)
            guest = uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
            guest.ctl_exits_enabled(True)
            mapped = set()
            for start,data in sections.values():
                for page in range(start&-4096,start+len(data),4096):
                    if page not in mapped:
                        guest.mem_map(page,4096,uc.UC_PROT_EXEC|uc.UC_PROT_READ)
                        mapped.add(page)
                guest.mem_write(start,data)
            addr = 0x73000100
            guest.mem_map(addr&-4096,4096,uc.UC_PROT_READ)
            fast,blob = sections[".fast"]
            for name,(_,head,_,hit,miss) in SITES.items():
                start,data = sections[".site_"+name]
                self.assertEqual(start,head)
                self.assertEqual(start+len(data),BRANCHES[name][2])
                at = TARGETS[name]
                code = list(DIS.disasm(blob[at-fast:at-fast+512],at))
                self.assertEqual(hot.layout(code,width)["short_matches"],width)
                b,k,p,e = blocks.ARG[name]
                needle = contracts.register(k.replace("r","e",1))
                self.assertEqual(k,needle)
                guest.ctl_set_exits([hit,miss])
                for n in (1,2,width,width+1,width+2,width*2+1,width*2+4):
                    for index in range(n+1):
                        guest.mem_write(addr,hot.OTHER*index+hot.MATCH*(n-index))
                        for reg,value in ((b,addr),(k,hot.KEY),(p,0),(e,n*4)):
                            guest.reg_write(blocks.REG[reg],value)
                        guest.emu_start(head,0,count=1000)
                        self.assertEqual(guest.reg_read(blocks.REG["rip"]),miss if index==n else hit)
                        self.assertEqual(guest.reg_read(blocks.REG[p]),index*4)
                        self.assertEqual(guest.reg_read(blocks.REG[e]),n*4)
                        self.assertEqual(guest.reg_read(blocks.REG["eflags"])&0x8d5,0x44)


if __name__=="__main__":
    unittest.main()
