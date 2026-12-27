"""Scalar-prefix fixtures assembled without the game or recorded measurements."""
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import unicorn as uc

from patcher import build
from patcher.year_hot_prefix import CHANGES, SITES, SOURCE, TARGETS, grouped
from benchmarks import year_hot as native
from . import blocks, year_hot as hot


def sections(n):
    # In the game the second CMP/JE remains outside all patches. Supply
    # this same generic instruction pair to our freestanding caller.
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path/"frames.inc").write_text(".macro original_frame name\n.cfi_startproc\n.endm\n")
        (path/"motion.inc").write_text(".text\nnop\n")
        (path/"grouped.inc").write_text(grouped())
        marker = '.section .site_ship_b,"ax",@progbits'
        code = SOURCE.read_text().replace(marker,marker+"\ncmp dword ptr [rcx+rdi],edx\n.byte 0x74,0x3a")
        (path/"loops.S").write_text(code)
        sites = CHANGES.copy()
        kind,a,b,h,m = sites["ship_b"]
        sites["ship_b"] = (kind,a-5,b,h,m)
        with patch.object(build,"PATCHES",path):
            image,_ = build.compile_code(path,set(),sites,{f"PREFIX={n}","WIDTH=8"})
        for name,(_,start,end,_,_) in sites.items():
            addr,body = image[".site_"+name]
            if addr!=start or addr+len(body)!=end:
                raise ValueError("wrong region",name,hex(addr),len(body))
        return image


def guest(image):
    g = uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
    g.ctl_exits_enabled(True)
    pages = set()
    for start,data in image.values():
        for page in range(start&-4096,start+len(data),4096):
            if page not in pages:
                g.mem_map(page,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
                pages.add(page)
        g.mem_write(start,data)
    g.mem_map(0x73000000,8192,uc.UC_PROT_READ)
    return g


class Prefix(unittest.TestCase):
    def test_recorded_prefix_cohorts(self):
        home = Path(__file__).resolve().parents[1]
        earlier = json.loads((home/"benchmarks/year-hot.json").read_bytes())
        data = json.loads((home/"benchmarks/year-hot-prefix.json").read_bytes())
        names = ["O","M","R","P8","P16"]
        self.assertEqual((data["cpu"],data["work"]),(31,131072))
        self.assertEqual(set(data["roles"]),set(names))
        for k in names[:3]:
            self.assertEqual(data["roles"][k],earlier["roles"][k])
        keys = set(earlier["summary"])
        self.assertEqual(set(data["summary"]),keys)
        order = []
        for i in range(4):
            seq = names[i:]+names[:i]
            order += [seq,seq[::-1]]
        for run,want in zip(data["records"],order,strict=True):
            self.assertEqual(run["order"],want)
            self.assertEqual(set(run["ns"]),set(names))
            for record in run["ns"].values():
                self.assertEqual(set(record),keys)
                self.assertTrue(all(type(v) is int and v>0 for v in record.values()))
        totals = Counter()
        for key in keys:
            durations = {k:[v["ns"][k][key] for v in data["records"]] for k in names}
            for k in names[3:]:
                for b in names[:3]:
                    actual = native.paired(durations[k],durations[b])
                    self.assertEqual(data["summary"][key][k][b],actual)
                    totals[k,b,actual["direction"]] += 1
        for k,want in (("P8",((19,26),(20,26),(45,92))),("P16",((16,31),(16,29),(41,90)))):
            for b,pair in zip(names[:3],want,strict=True):
                self.assertEqual((totals[k,b,"faster"],totals[k,b,"slower"]),pair)
            self.assertLess(abs(data["summary"]["ship/0/118/1"][k]["M"]["change_pct"]),1)
            self.assertEqual(data["summary"]["ship/0/47/3"][k]["M"]["direction"],"slower")

    def test_recorded_prefix_proofs(self):
        home = Path(__file__).resolve().parents[1]
        roles = json.loads((home/"benchmarks/year-hot-prefix.json").read_bytes())["roles"]
        for n in (8,16):
            k = f"P{n}"
            row = json.loads((home/"evidence"/f"year-hot-{k}.json").read_bytes())
            self.assertEqual((row["prefix"],row["width"]),(n,8))
            self.assertEqual((row["original"],row["base"],row["candidate"]),
                             tuple(roles[s]["image"] for s in ("O","M",k)))
            for key in ("signals","faults","cases","outputs"):
                self.assertEqual(roles[k][key],roles["O"][key])
            self.assertEqual(row["ships"],dict(calls=324,paired_data_events=23484))
            self.assertEqual(row["merge"],dict(full_calls=66,paired_data_events=173950,
                                               markers=44,distinct_text=22))
            self.assertEqual(set(row["sites"]),set(SITES))
            for name,site in row["sites"].items():
                self.assertEqual(site["gate"]["gate"]["status"],"unsat")
                self.assertEqual(site["gate"]["arbitrary_high"]["status"],"sat")
                self.assertEqual(len(site["long"]["answers"]),11)
                self.assertEqual(site["publish"],dict.fromkeys(("left","right","none"),n+17))
                self.assertEqual(len(row["negative"][name]),2)
                for length,counts in row["visits"][name].items():
                    self.assertEqual(counts,[0,0,int(int(length)>n+1),int(int(length)>n)])

    def test_cold_flags(self):
        g = guest(sections(8))
        for start,finish,target in ((0x1ca2b10,0x1ca2b53,"r8"),(0x1ca2c37,0x1ca2c3c,"rax")):
            g.ctl_set_exits([finish])
            for flags in (0x242,0x282):
                g.reg_write(blocks.REG["eflags"],flags)
                g.reg_write(blocks.REG["r8"],12345)
                g.reg_write(blocks.REG["rax"],678)
                g.emu_start(start,0,count=60)
                self.assertEqual(g.reg_read(blocks.REG["rip"]),finish)
                self.assertEqual(g.reg_read(blocks.REG[target]),0 if target=="r8" else 12345)

    def test_early_and_late_visits(self):
        for n in (8,16):
            g = guest(sections(n))
            for name,(_,head,_,hit,miss) in SITES.items():
                table,key,cursor,end = blocks.ARG[name]
                visits = []
                hook = g.hook_add(uc.UC_HOOK_CODE,lambda u,p,w,v:visits.append(p),
                                  begin=TARGETS[name],end=TARGETS[name])
                g.ctl_set_exits([hit,miss])
                for addr in (0x73000100,0x73000ffb):
                    for first in (0,4,1<<32,(1<<64)-4):
                        for count in (1,2,4,8,9,16,17,32,47):
                            for index in range(count+1):
                                visits.clear()
                                g.mem_write(addr,hot.OTHER*index+hot.MATCH*(count-index))
                                for reg,value in ((table,addr-first),(key,hot.KEY),(cursor,first),
                                                  (end,first+4*count)):
                                    g.reg_write(blocks.REG[reg],value&hot.MASK)
                                g.emu_start(head,0,count=2000)
                                self.assertEqual(g.reg_read(blocks.REG["rip"]),miss if index==count else hit)
                                self.assertEqual(g.reg_read(blocks.REG[cursor]),(first+4*index)&hot.MASK)
                                self.assertEqual(g.reg_read(blocks.REG[end]),(first+4*count)&hot.MASK)
                                self.assertEqual(g.reg_read(blocks.REG["eflags"])&0x8d5,0x44)
                                if not first:
                                    self.assertEqual(bool(visits),index>n)
                g.hook_del(hook)


if __name__=="__main__":
    unittest.main()
