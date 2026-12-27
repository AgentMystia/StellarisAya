"""Direct stock-to-v29cb byte accounting and exception metadata checks.

No intermediate game binary or generated list of edits is consulted.
The allowed partitions are local proof domains, not masks for a digest.
"""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
from io import BytesIO

from elftools.elf.elffile import ELFFile

from patcher import build, composed, unwind
from . import page_roots as page
from .root_flow import require


# Actual instruction intervals. The other sections of each parent are immutable.
CORE = {key: (a,b) for key, (_,a,b,*_) in composed.sites("v24e").items()}
CORE.update(root_d=(0x1C2BA04,0x1C2BA10), wave=(0x34920D8,0x3492137),
            flag_empty=(0x2D7F2E5,0x2D7F2E7), flag_loop=(0x2D7F2F6,0x2D7F301),
            flag_tail=(0x2D7F313,0x2D7F320))
ROOT = (0x3829680,0x3829B35)
FLAGS = (0x3829C00,0x3829D81)
CODE = CORE | {"root_helper":ROOT, "flag_helper":FLAGS}
FLAG = 0x2D7F290
OLD_END = 0x2D7F313
GAP = (0x3829D2F,0x3829D40)
ROOT_ALIGNMENT = (0x3829A9B,0x3829AA0)
PADDING = (ROOT_ALIGNMENT,GAP)


def sha(data):
    return sha256(data).hexdigest()


def elf_headers(before, after):
    require(before.header == after.header and page.page_sets(before) == page.page_sets(after),
            "ELF header or mapped pages")
    ranges = {}
    for i, (x, y) in enumerate(zip(before.iter_segments(), after.iter_segments(), strict=True)):
        expected = dict(x.header)
        if i == 3 or x["p_type"] == "PT_GNU_EH_FRAME":
            if i == 3:
                require(x["p_type"] == "PT_LOAD" and x["p_flags"] == 5 and
                        x["p_offset"] == x["p_vaddr"] == build.RX_START and
                        x["p_offset"] + x["p_filesz"] == build.RX_END, "RX identity")
                increment = FLAGS[1]-build.RX_END
            else:
                increment = 16
            for field in ("p_filesz","p_memsz"):
                expected[field] += increment
            pos = before["e_phoff"] + i*before["e_phentsize"] + 32
            ranges[f"phdr_{i}"] = (pos,pos+16)
        require(expected == dict(y.header), "segment header", i)
    for i, (x, y) in enumerate(zip(before.iter_sections(), after.iter_sections(), strict=True)):
        expected = dict(x.header)
        pos = before["e_shoff"] + i*before["e_shentsize"]
        if x.name == ".eh_frame":
            expected["sh_addr"] += 16
            expected["sh_offset"] += 16
            expected["sh_size"] -= 16
            ranges["section_fde"] = (pos+16,pos+40)
        elif x.name == ".eh_frame_hdr":
            expected["sh_size"] += 16
            ranges["section_index"] = (pos+32,pos+40)
        require(x.name == y.name and expected == dict(y.header), "section header", x.name)
    require(len(ranges)==4, "wrong header edit count")
    return ranges


def regions(stock, image):
    a = ELFFile(BytesIO(stock))
    j = ELFFile(BytesIO(image))
    headers = elf_headers(a,j)
    require(a.get_section_by_name(".eh_frame_hdr")["sh_addr"] == page.INDEX and
            j.get_section_by_name(".eh_frame")["sh_addr"] == page.BASE + 16 and
            not any(stock[build.RX_END:build.LIMIT]) and not any(image[slice(*GAP)]),
            "unexpected executable padding")
    return (headers | CODE |
            {"unwind_index":(page.INDEX,page.BASE+16-4),
             "unwind_alignment":(page.BASE+12,page.BASE+16),
             "unwind_records":(page.BASE+16,a.get_section_by_name(".gcc_except_table")["sh_addr"])})


def partition(stock, image, ranges):
    """Every byte belongs either to one named domain or to an untouched gap."""
    require(len(stock)==len(image), "image size")
    pos = total = 0
    changes = {}
    for name,(lo,hi) in sorted(ranges.items(),key=lambda kv:kv[1]):
        require(pos<=lo<hi<=len(stock), "overlap or invalid extent", name)
        if memoryview(stock)[pos:lo] != memoryview(image)[pos:lo]:
            # Only pay the Python scan cost for a rejected image.
            for p in range(pos,lo,4096):
                end = min(p+4096,lo)
                if stock[p:end] != image[p:end]:
                    bad = next(k for k in range(p,end) if stock[k]!=image[k])
                    raise ValueError("unregistered byte",hex(bad))
        old, new = stock[lo:hi], image[lo:hi]
        changed = sum(a!=b for a,b in zip(old,new,strict=True))
        changes[name] = dict(start=hex(lo),stop=hex(hi),bytes=hi-lo,changed=changed,
                             stock=sha(old),final=sha(new))
        total += hi-lo
        pos = hi
    require(stock[pos:]==image[pos:], "unregistered suffix")
    return dict(bytes=len(stock),unchanged_outside=len(stock)-total,
                changed=sum(r["changed"] for r in changes.values()), regions=changes)


def frame_directory(stock, image):
    """Parse and account for both directories ab initio, including original gaps."""
    a, j = (ELFFile(BytesIO(b)) for b in (stock,image))
    old, new = unwind.index(a), unwind.index(j)
    require(len(old) == 147531 and len(new) == len(old)+2,"directory size")
    base, reader = unwind._info(a)
    final, current = unwind._info(j)
    require((base,final)==(page.BASE,page.BASE+16) and
            not any(image[final-4:final]), "unwind alignment")
    mapping = {base:final,page.OTHER:page.OTHER}
    parts = []
    for x,y in mapping.items():
        common = page.cie(stock,x)
        require(common==page.cie(image,y), "different CIE")
        parts.append((y,y+len(common)))
    counts = Counter()
    reduced = []
    prev = 0
    for (ip,src),(addr,dst) in zip(old,new[:-2],strict=True):
        require(ip == addr and prev<=ip, "changed frame start", hex(ip))
        parent, span, end = page.decode(stock,ip,src)
        actual, extent, stop = page.decode(image,ip,dst)
        require(mapping[parent] == actual and extent == span + (13 if ip==FLAG else 0),
                "changed CIE or span", hex(ip))
        parts.append((dst,stop))
        counts["moved"] += src != dst
        counts["original_gaps"] += 0 < prev < ip
        prev = ip+extent
        delta = (end-src) - (stop-dst)
        if parent == page.OTHER:
            require(src==dst and stock[src:end]==image[dst:stop], "personality or LSDA movement")
            counts["personality"] += 1
        elif ip == FLAG:
            before = reader._parse_entry_at(src-base)
            after = current._parse_entry_at(dst-final)
            require(ip+span==OLD_END and delta==-4 and not before.lsda_pointer and not after.lsda_pointer
                    and not after.augmentation_bytes, "flag frame")
            require(all(unwind._state(before,pc)==unwind._state(after,pc)
                        for pc in range(ip,OLD_END)), "changed flag recovery")
            require(all(unwind._state(after,pc)==(32,{3:-32,14:-24,15:-16,16:-8})
                        for pc in range(OLD_END,ip+extent)), "flag tail recovery")
            counts["extended"] += 1
        else:
            require(delta in (0,4) and not stock[src+16] and
                    stock[src+12:end-delta] == image[dst+12:stop], "changed original recovery", hex(ip))
            if delta:
                old_ops = reader._parse_entry_at(src-base).instructions
                require(len(old_ops)>=4 and all(not i.opcode for i in old_ops[-4:]) and
                        not any(stock[end-4:end]), "removed nonpadding rule")
                reduced.append(hex(ip))
            counts["ordinary"] += 1
    require(len(reduced)==20 and counts["extended"]==1, "missing recovery change")
    inherited = {}
    roots = [CORE["root_"+letter][0] for letter in "abcd"]
    for (pc,slot),(start,stop),entries in zip(new[-2:],(ROOT,FLAGS),(roots,[0x2D7F2E0]),strict=True):
        origin,width,end = page.decode(image,pc,slot)
        require(prev <= pc == start and pc+width == stop and origin==final, "helper coordinates")
        prev = stop
        parts.append((slot,end))
        helper = current._parse_entry_at(slot-final)
        require(not helper.lsda_pointer and not helper.augmentation_bytes, "helper LSDA")
        state = unwind._state(helper,pc)
        require(all(unwind._state(helper,k)==state for k in range(pc,stop)), "helper recovery")
        for entry in entries:
            _, addr = old[bisect_right(old,(entry,1<<48))-1]
            f = reader._parse_entry_at(addr-base)
            require(f["initial_location"]<=entry<f["initial_location"]+f["address_range"] and
                    state==unwind._state(f,entry), "recovery does not match origin")
        inherited[hex(pc)] = dict(bytes=width, entries=list(map(hex,entries)), cfa=state[0],
                                   slots={str(k):v for k,v in state[1].items()})
    cursor = final
    for x,y in sorted(parts):
        require(cursor==x and x<y, "overlapping or missing FDE",hex(cursor))
        cursor = y
    require(cursor+4 == j.get_section_by_name(".gcc_except_table")["sh_addr"] and
            image[cursor:cursor+4]==bytes(4), "FDE terminator")
    return dict(before=len(old),after=len(new),counts=dict(counts),shortened=reduced,helpers=inherited)
