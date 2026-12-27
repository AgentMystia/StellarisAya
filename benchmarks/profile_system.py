"""Classify external sample positions, without inferring a service or busy time."""
from bisect import bisect_right
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from io import BytesIO

from .controlled_history import require


class Library:
    """Flat-offset ELF64 RX segment checked against the two private mapping lists."""
    def __init__(self,blob,identity):
        from elftools.elf.elffile import ELFFile
        from capstone import Cs,CS_ARCH_X86,CS_MODE_64
        from patcher import unwind
        self.blob=blob
        require(identity["same_inode"] and sha256(blob).hexdigest()==identity["sha256"],"library changed")
        elf=ELFFile(BytesIO(blob))
        ids=set()
        self.rx=[]
        for part in elf.iter_segments():
            if part["p_type"]=="PT_NOTE":
                ids.update(n["n_desc"] for n in part.iter_notes() if n["n_type"]=="NT_GNU_BUILD_ID")
            if part["p_type"]=="PT_LOAD" and part["p_flags"]&1:
                lo=part["p_offset"]
                require(lo==part["p_vaddr"],"non-flat library")
                self.rx.append((lo,lo+part["p_filesz"]))
        require(ids and sorted(ids)==identity["build_ids"] and self.rx and
                elf["e_machine"]=="EM_X86_64","mismatched sampled library")
        self.index=unwind.index(elf)
        self.base,self.reader=unwind._info(elf)
        require(all(l[0]<r[0]for l,r in zip(self.index,self.index[1:])),"unsorted anchors")
        self.decoder=Cs(CS_ARCH_X86,CS_MODE_64)

    @lru_cache(maxsize=256)
    def region(self,pc):
        j=bisect_right(self.index,(pc,1<<62))-1
        if j<0:
            return None
        first,slot=self.index[j]
        frame=self.reader._parse_entry_at(slot-self.base)
        end=first+frame["address_range"]
        if not (frame["initial_location"]==first and first<=pc<end and
                any(a<=first<end<=b for a,b in self.rx)):
            return None
        positions={}
        prior=None
        for ins in self.decoder.disasm(self.blob[first:end],first):
            if ins.address>pc:
                break
            if ins.mnemonic=="syscall" and ins.bytes.hex()=="0f05":
                positions[ins.address]="at"
            elif prior=="syscall":
                positions[ins.address]="next"
            prior=ins.mnemonic
        return positions.get(pc)

    def label(self,pc):
        require(any(a<=pc<b for a,b in self.rx),"non-executable offset")
        if self.blob[pc:pc+2]!=b"\x0f\x05" and self.blob[pc-2:pc]!=b"\x0f\x05":
            return "other"
        return self.region(pc) or "unverified"


def summarize(pcs,library):
    counts=Counter()
    hot=[]
    for pc,n in sorted(pcs.items(),key=lambda q:(-q[1],q[0])):
        require(type(n) is int and n>0,"invalid library samples")
        status=library.label(pc)
        counts[status]+=n
        if status!="other":
            hot.append([hex(pc),n,status])
    summary=dict(total=sum(pcs.values()),counts=dict(counts),locations=hot)
    audit(summary)
    return summary


def audit(record):
    counts=record["counts"]
    hot=record["locations"]
    require(set(counts)<={"other","at","next","unverified"} and all(n>0 for n in counts.values())
            and sum(counts.values())==record["total"],"library denominator")
    sums=Counter()
    for addr,n,status in hot:
        require(hex(int(addr,16))==addr and n>0 and status!="other","bad library offset")
        sums[status]+=n
    require(len(set(p[0]for p in hot))==len(hot) and
            sorted(hot,key=lambda x:(-x[1],int(x[0],16)))==hot and
            sums=={k:n for k,n in counts.items()if k!="other"},"missing positions")
    return sum(counts.get(k,0)for k in ("at","next"))
