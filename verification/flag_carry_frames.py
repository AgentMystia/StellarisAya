"""Check v29cb's changes to M, including the entire 13-byte CFA continuation."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
from struct import pack

from elftools.elf.elffile import ELFFile

from patcher import build, unwind
from patcher.flag_carry_product import EMPTY, START, SHORT, HEAD, POP, TAIL, END, HELPER, ROOT_END
from . import frame_interpretation as reader, native_samples, page_roots as pages, piecewise_native
from .flag_threshold_carry import WIDTH
from .root_flow import require


STOP = HELPER+WIDTH
SLOTS = (32, {3: -32, 14: -24, 15: -16, 16: -8})


def regions(stock, parent, image, proof):
    original, before, after = (ELFFile(BytesIO(b)) for b in (stock, parent, image))
    require(len(stock) == len(parent) == len(image) and original.header == before.header == after.header and
            pages.page_sets(original) == pages.page_sets(before) == pages.page_sets(after), "load pages")
    require(build.digest(image[START:END]) == proof["predicate"] and
            build.digest(image[HELPER:STOP]) == proof["helper"], "unbound scan")
    ranges = [(EMPTY+1, EMPTY+2), (SHORT, POP), (TAIL, END), (HELPER, STOP)]
    for i, (x, y) in enumerate(zip(before.iter_segments(), after.iter_segments(), strict=True)):
        header = dict(x.header)
        if i == 3 or x["p_type"] == "PT_GNU_EH_FRAME":
            delta = STOP-ROOT_END if i == 3 else 8
            header["p_filesz"] += delta
            header["p_memsz"] += delta
            pos = before["e_phoff"]+i*before["e_phentsize"]+32
            ranges.append((pos, pos+16))
        require(header == dict(y.header), "unexpected segment", i)
    for i, (x, y) in enumerate(zip(before.iter_sections(), after.iter_sections(), strict=True)):
        header = dict(x.header)
        pos = before["e_shoff"]+i*before["e_shentsize"]
        if x.name == ".eh_frame":
            header["sh_addr"] += 8
            header["sh_offset"] += 8
            header["sh_size"] -= 8
            ranges.append((pos+16, pos+40))
        if x.name == ".eh_frame_hdr":
            header["sh_size"] += 8
            ranges.append((pos+32, pos+40))
        require(x.name == y.name and header == dict(y.header), "unexpected section", i)
    ranges.append((pages.INDEX, before.get_section_by_name(".gcc_except_table")["sh_addr"]))
    limit, diff = 0, {}
    for a, b in sorted(ranges):
        require(limit <= a < b <= len(image) and parent[limit:a] == image[limit:a], "unrelated edit", hex(a))
        diff[hex(a)] = sum(i != j for i, j in zip(parent[a:b], image[a:b], strict=True))
        limit = b
    require(len(diff) == 9 and parent[limit:] == image[limit:], "changed suffix")
    return dict(size=len(image), pages=pages.page_sets(after), differences=diff)


def rules(image, entries):
    base, table = unwind._info(ELFFile(BytesIO(image)))
    for pc, first, stop, why in ((START, TAIL, END, "tail"), (HELPER, HELPER, STOP, "helper")):
        frame = table._parse_entry_at(entries[pc]-base)
        require(frame["initial_location"] == pc and frame["address_range"] == stop-pc and
                not frame.lsda_pointer and not frame.augmentation_bytes, why+" extent")
        require(all(unwind._state(frame, k) == SLOTS for k in range(first, stop)), why+" CFA")


def frames(parent, image):
    previous, current = (ELFFile(BytesIO(b)) for b in (parent, image))
    left, right = unwind.index(previous), unwind.index(current)
    a, old = unwind._info(previous)
    b, new = unwind._info(current)
    require((a, b) == (pages.BASE+8, pages.BASE+16) and len(left) == 147532 and
            len(right) == 147533 and right[-1][0] == HELPER, "unwind directory")
    moved = {a: b, pages.OTHER: pages.OTHER}
    intervals, counts = [], Counter()
    for src, dst in moved.items():
        common = pages.cie(parent, src)
        require(pages.cie(image, dst) == common, "different CIE")
        intervals.append((dst, dst+len(common)))
    last = 0
    for (pc, src), (actual, dst) in zip(left, right[:-1], strict=True):
        require(pc == actual and last <= pc, "frame ordering", hex(pc))
        counts["gaps"] += int(0 < last < pc)
        origin, span, hi = pages.decode(parent, pc, src)
        target, width, stop = pages.decode(image, pc, dst)
        require(target == moved[origin] and width == span+(13 if pc == START else 0), "frame range")
        last = pc+width
        intervals.append((dst, stop))
        counts["moved"] += int(src != dst)
        if origin == pages.OTHER:
            require(src == dst and parent[src:hi] == image[dst:stop], "moved personality")
            counts["personality"] += 1
        elif pc == START:
            l, r = old._parse_entry_at(src-a), new._parse_entry_at(dst-b)
            require(pc+span == TAIL and stop-dst == hi-src+4 and not l.lsda_pointer and
                    all(unwind._state(l, pos) == unwind._state(r, pos) for pos in range(START, TAIL)) and
                    all(unwind._state(r, pos) == SLOTS for pos in range(HEAD-16, POP+1)), "original frame")
        else:
            shrink = (hi-src)-(stop-dst)
            require(shrink in (0, 4) and not parent[src+16] and
                    parent[src+12:hi-shrink] == image[dst+12:stop], "recovery instructions", hex(pc))
            if shrink:
                ops = old._parse_entry_at(src-a).instructions
                require(len(ops) >= 4 and all(not op.opcode for op in ops[-4:]), "trimmed real CFA opcode")
                counts["shortened"] += 1
    require(counts["shortened"] == 10 and last == ROOT_END < HELPER, "root range or frame size")
    counts["gaps"] += 1
    pos = right[-1][1]
    common, width, end = pages.decode(image, HELPER, pos)
    require(common == b and width == WIDTH, "helper FDE")
    intervals.append((pos, end))
    cursor = b
    for start, end in sorted(intervals):
        require(cursor == start and end > start, "FDE hole or overlap")
        cursor = end
    require(cursor+4 == current.get_section_by_name(".gcc_except_table")["sh_addr"] and
            image[cursor:cursor+4] == bytes(4), "missing terminator")
    rules(image, dict(right))
    return dict(entries=len(right), counts=dict(counts), tail=[hex(TAIL), hex(END)], cfa=SLOTS[0],
                saved={str(k):v for k,v in SLOTS[1].items()})


def interpreted(path, identity, verified):
    """Read the new file with binutils, accounting for every row in the M receipt."""
    table = reader.extract(path, identity)
    require(len(table) == 147533, "independent entry count")
    def consume(pc, stop):
        rows = table.pop(pc)
        require(rows[0] == pack("<QQ", pc, stop) and rows[-2].startswith(b"LOC "), "frame extent", hex(pc))
        return dict(zip(rows[-2].decode().split(), rows[-1].decode().split(), strict=True))
    roots = consume(pages.CODE, ROOT_END)
    extra = consume(HELPER, STOP)
    require(roots == verified["shared"] and extra == dict(LOC=f"{HELPER:016x}", CFA="rsp+32",
            rbx="c-32", r14="c-24", r15="c-16", ra="c-8"), "readelf recovery")
    flag = table[START]
    require(flag[0] == pack("<QQ", START, END) and
            flag[-1].decode().split() == [f"{TAIL:016x}", *list(extra.values())[1:]], "readelf tail rule")
    table[START] = [pack("<QQ", START, TAIL), *flag[1:-1]]
    canonical = sha256()
    count = 0
    for pc in sorted(table):
        for row in table[pc]:
            canonical.update(pack("<I", len(row)))
            canonical.update(row)
            count += bool(reader.re.match(rb"[0-9a-f]{16} ", row))
    require(len(table) == verified["existing"] and count == verified["rows_including_inherited"] and
            canonical.hexdigest() == verified["normalized"], "changed original frame interpretation")
    return dict(original=len(table), rows=count, normalized=canonical.hexdigest(), roots=roots, helper=extra)


def native(folder, image, info):
    groups = []
    widths = {}
    for name, start, stop in (("entry", HEAD-16, POP), ("tail", TAIL, END), ("helper", HELPER, STOP),
                              ("root", pages.CODE, ROOT_END)):
        pushes = ("r15", "r14", "rbx")
        if name == "root":
            pushes = ("rbp", "r15", "r14", "r13", "r12", "rbx")
        groups.append([native_samples.Range("shared", start, stop, pushes, 72 if name == "root" else 0)])
        widths[name] = stop-start
    spec = dict(new_frames=info["entries"], roots={"shared": dict(size=sum(widths.values()))})
    report = piecewise_native.sample_frames(folder, image, spec, groups, info["counts"]["gaps"], shared=True)
    return dict(samples=widths, positions=report["signal_positions"], entries=report["index_entries"])


def controls(stock, parent, image, proof):
    entries = dict(unwind.index(ELFFile(BytesIO(image))))
    a, b = entries[START], entries[HELPER]
    changed = bytearray(image)
    output = {}
    for pos, reason in ((a+12, "tail extent"), (a+56, "tail CFA"), (b+12, "helper extent"),
                        (b+18, "helper CFA"), (64+3*56+4, "load pages"), (POP-2, "unbound scan"),
                        (HELPER, "unbound scan"), (HEAD-16, "unbound scan")):
        # Reuse of the old five-byte transfer span would leave the last
        # eight positions of the new continuation without a CFA.
        mask = (END-START) ^ (TAIL+5-START) if pos == a+12 else 1
        changed[pos] ^= mask
        try:
            if pos in (a+12, a+56, b+12, b+18):
                rules(changed, entries)
            else:
                regions(stock, parent, changed, proof)
        except ValueError as exc:
            require(exc.args[0] == reason, "unexpected control", reason, exc.args)
            output[hex(pos)] = reason
        else:
            raise ValueError("missed mutation", hex(pos))
        changed[pos] ^= mask
    return output
