"""Offline evidence for the guarded v11 candidate.

The original is the only behavioral oracle. The v9 and v10 images are kept as
historical controls so that every closed difference remains reproducible.
"""
import json
from hashlib import sha256
from pathlib import Path
import random
import struct
import sys

from capstone import CS_GRP_JUMP
import unicorn as uc

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from patcher import ORDERED, ORIGINAL, RELEASE, V11, V11S
from verification import (blocks, header_exclusion, ordered_copy, ordered_suite,
                          stream_overlay, v11_filter)
from verification.blocks import B, END, HEAP, SP, q, Guest

check = ordered_copy.check
ENTRY, EXIT = 0xA2ADF6, 0xA2AFA8


def run_to_boundary(g, state, dest, *, expected_fault=None, frame_bytes=0):
    """Compare destination effects up to a normal exit or a specified memory access.

    The allocator is absent from this fixture. Only a real Unicorn memory
    fault at the named site counts, never a timeout or a harness exception.
    """
    writes = []
    invalid = []
    def store(vm, kind, addr, width, val, data):
        writes.append((addr - dest, width, val & ((1 << (8 * width)) - 1)))
    def fault(vm, kind, addr, width, val, data):
        invalid.append(dict(pc=hex(vm.reg_read(blocks.REG["rip"]) - B),
                            access=kind, address=hex(addr), width=width))
        return False
    g.uc.hook_add(uc.UC_HOOK_MEM_WRITE, store, begin=dest, end=END + 0xbfff)
    if frame_bytes:
        g.uc.hook_add(uc.UC_HOOK_MEM_WRITE, store, begin=SP, end=SP+frame_bytes-1)
    g.uc.hook_add(uc.UC_HOOK_MEM_INVALID, fault)
    try:
        g.run(state)
    except RuntimeError as error:
        if expected_fault is None or not isinstance(error.__cause__, uc.UcError):
            raise
        check(len(invalid) == 1 and invalid[0]["pc"] == hex(expected_fault),
              ("unexpected fault", invalid))
        access = invalid[0]
        access["errno"] = error.__cause__.errno
    else:
        check(expected_fault is None, ("expected memory fault", expected_fault))
        access = None
    memory = bytes(g.uc.mem_read(dest, 0xb000))
    if frame_bytes:
        memory += bytes(g.uc.mem_read(SP,frame_bytes))
    return memory, writes, access


def prefix(memory, writes, fault):
    return dict(fault=fault, stores=len(writes),
                ordered_stores_sha256=sha256(json.dumps(writes).encode()).hexdigest(),
                destination_sha256=sha256(memory).hexdigest())


def merge_witness(image, expected_fault=0xa38326, *, stack_key=False):
    """Clobber the row count or the saved pointer to its descriptor.
    Both cases must take the original path up to the faulting load."""
    g = Guest(image)
    g.enter = B + 0xA37D20
    g.exits = [B + 0xA37D51]
    g.uc.ctl_set_exits(g.exits)
    dest = END + 0x1000
    src = dest + 0x300
    keys = SP + 0x48 if stack_key else dest + 0x200
    rows = dest + 0x500 if stack_key else dest + 0x44
    g.uc.mem_write(dest + 8, struct.pack("<QQII", 0, keys, 4, 0))
    g.uc.mem_write(dest + 0x30, struct.pack("<QQII", 0, rows, 4, 0))
    g.uc.mem_write(src, struct.pack("<QII", 5000, 2, 0))
    g.uc.mem_write(SP + 0x50, q(dest + 8))
    g.uc.mem_write(SP + 0x48, q(dest + 0x30))
    g.uc.mem_write(SP + 0x18, struct.pack("<I", 2))
    state = dict(rsp=SP, r12=dest, r14=src, r15=src+16, rsi=0)
    result = run_to_boundary(g, state, dest, expected_fault=expected_fault,
                             frame_bytes=0x58 if stack_key else 0)
    if stack_key:
        check(bytes(g.uc.mem_read(keys,8)) == q((dest & ~0xffffffff) | 2), "spilled pointer")
    return result


def filter_run(image, records, include, exclude, *, ids=None, rows=None, src=None, cap=None, used=0,
               flags=None, paths=None, expected_fault=None, watch_frame=False):
    """One masked copy with a full write trace of the destination object.

    The candidate's slow and fast exits are counted so that a differential
    can require the intended path instead of comparing two original loops.
    """
    g = Guest(image)
    g.enter = B + ENTRY
    g.exits = [B + EXIT]
    g.uc.ctl_set_exits(g.exits)
    dest, desc = END + 0x1000, END + 0x3000
    src = END + 0x2000 if src is None else src
    table = HEAP + 0x14000
    g.uc.mem_map(B + 0x47C7000, 4096, 1)
    g.uc.mem_write(B + 0x47C7538, q(table))
    n = len(records)
    ids = dest + 0x400 if ids is None else ids
    rows = dest + 0x800 if rows is None else rows
    cap = n if cap is None else cap
    # The two descriptor count fields double as the destination capacities.
    g.uc.mem_write(dest + 0x10, struct.pack("<QII", ids, cap, used))
    g.uc.mem_write(dest + 0x38, struct.pack("<QII", rows, cap, used))
    for i in range(used):
        g.uc.mem_write(ids + 4 * i, struct.pack("<I", 5))
        g.uc.mem_write(rows + 16 * i, struct.pack("<Qii", 9, 5, 0))
    g.uc.mem_write(SP + 0x40, q(dest + 8))
    g.uc.mem_write(SP + 0x38, q(dest + 0x30))
    g.uc.mem_write(desc + 0x38, q(src))
    g.uc.mem_write(desc + 0x44, struct.pack("<I", n))
    g.uc.mem_write(src, b"".join(records))
    for r in records:
        key = struct.unpack_from("<i", r, 8)[0]
        bits = flags[key] if flags is not None else 1
        g.uc.mem_write(table + 176 * key + 156, struct.pack("<I", bits))
    taken = []
    if paths:
        for name in ("slow", "done"):
            pc = B + int(paths[name], 16)
            def count(vm, address, size, label):
                taken.append(label)
            g.uc.hook_add(uc.UC_HOOK_CODE, count, name, begin=pc, end=pc)
    state = dict(rsp=SP, rax=table, rbp=dest, r14=desc, r12=n,
                 r15=include, rbx=exclude, rcx=100000)
    memory, writes, fault = run_to_boundary(g, state, dest, expected_fault=expected_fault,
                                            frame_bytes=0x48 if watch_frame else 0)
    counts = tuple(struct.unpack_from("<I", memory, offset)[0] for offset in (28, 68))
    return memory, counts, writes, fault, taken


def append_run(image, *, alias=False):
    """One paired insertion at 0xa2ae3b with room for both elements.

    Returns the destination object, the ordered stores and the number of
    original helper calls. The candidate must combine the two insertions
    for an ordinary layout and must call both helpers for an aliased one.
    """
    g = Guest(image)
    g.enter = B + 0xA2AE3B
    g.exits = [B + 0xA2AE5F]
    g.uc.ctl_set_exits(g.exits)
    dest = END + 0x1000
    keys = dest + 0x10 if alias else dest + 0x400
    rows = dest + 0x800
    g.uc.mem_write(dest + 0x10, struct.pack("<QII", keys, 3, 0))
    g.uc.mem_write(dest + 0x38, struct.pack("<QII", rows, 3, 0))
    g.uc.mem_write(SP + 0x40, q(dest + 8))
    g.uc.mem_write(SP + 0x38, q(dest + 0x30))
    g.uc.mem_write(SP + 0x0C, struct.pack("<I", 77))
    row = struct.pack("<Qii", 4242, 77, 0)
    g.uc.mem_write(SP + 0x10, row)
    writes = []
    def access(vm, kind, address, size, value, unused):
        writes.append((address - dest, size, value & ((1 << (size * 8)) - 1)))
    g.uc.hook_add(uc.UC_HOOK_MEM_WRITE, access, begin=dest, end=dest + 0xFFF)
    calls = []
    for helper in (0xA2B210, 0xA2B3B0):
        def called(vm, address, size, data):
            calls.append(address - B)
        g.uc.hook_add(uc.UC_HOOK_CODE, called, begin=B + helper, end=B + helper)
    xmm0 = struct.unpack("<Q", row[:8])[0] | (struct.unpack("<Q", row[8:])[0] << 64)
    g.uc.reg_write(uc.x86_const.UC_X86_REG_XMM0, xmm0)
    g.run(dict(rsp=SP, rbp=dest, r12=16, r13=0))
    return bytes(g.uc.mem_read(dest, 0x1000)), writes, len(calls)


def cases(seed, count):
    rng = random.Random(seed)
    for i in range(count):
        n = rng.choice([8, 9, 10, 11, 12, 15, 16, 17, 31, 32, 33, 64, 100])
        records = [struct.pack("<Qii", rng.getrandbits(63), rng.randrange(-5, 20), 0)
                   for _ in range(n)]
        flags = {k: rng.getrandbits(32) for k in range(-5, 20)}
        yield dict(records=records, flags=flags,
                   include=rng.choice([0xFFFFFFFF, 1, 0x80000000, rng.getrandbits(32)]),
                   exclude=rng.choice([0, 1, rng.getrandbits(32)]))


def differential(stock, new, paths, seed):
    """Compare complete ordered prefixes, including the intended v11 exit."""
    totals = {"done": 0, "slow": 0}
    def compare(expected, **case):
        a = filter_run(stock, **case)
        b = filter_run(new, paths=paths, **case)
        check(b[4] == [expected], ("unexpected path", totals, expected, b[4]))
        check(a[:4] == b[:4], ("copy difference", seed, totals, len(case["records"])))
        totals[expected] += 1
        return a

    mixed = 0
    for case in cases(seed, 300):
        _, counts, _, _, _ = compare("done", **case)
        mixed += 0 < counts[0] < len(case["records"])
    check(mixed > 0, "no mixed category masks")
    fixed = [struct.pack("<Qii", i, i, 0) for i in range(1, 13)]
    for mask in range(256):
        flags = {i + 1: (mask >> i) & 1 for i in range(8)}
        _, counts, _, _, _ = compare("done", records=fixed[:8], include=1, exclude=0, flags=flags)
        check(counts == (mask.bit_count(),) * 2, ("mask", mask, counts))
    for n, used in ((1, 0), (7, 0), (9, 1), (9, 3)):
        compare("slow", records=fixed[:n], include=1, exclude=0, cap=12, used=used)
    aliases = {}
    for field, offset in (("ids", 28), ("rows", 68)):
        a = compare("slow", records=fixed[:8], include=1, exclude=0,
                    flags={i: int(i == 1) for i in range(1, 9)},
                    **{field: END + 0x1000 + offset})
        check(a[1] == (1, int(field == "ids")), ("header", field, a[1]))
        aliases[field] = dict(offset=offset, counts=a[1], path="slow")
    bounds = {}
    dest = END + 0x1000
    # Move the row vector across the exclusive end of ten key slots.
    for delta in (-1, 0, 1):
        compare("slow" if delta < 0 else "done", records=fixed[:10], include=1, exclude=0,
                ids=dest + 0x400, rows=dest + 0x400 + 40 + delta)
    for cap in (0, 4, 8, 11, 12, 13):
        fault = 0xa2b23e if cap < 12 else None
        a = compare("slow" if fault else "done", records=fixed, include=1, exclude=0,
                    cap=cap, expected_fault=fault)
        bounds[str(cap)] = prefix(a[0], a[2], a[3])
    return dict(seed=seed, cases=sum(totals.values()), paths=totals, random_mixed=mixed,
                eight_row_masks=256, aliases=aliases), bounds


def guard_negatives(stock, new):
    """Damage to the guard, its skip edges, the fallback and the append miss
    edge must be rejected by the structural check."""
    _, hi = v11_filter.fast_range(new)
    info = v11_filter.instructions(stock, new)
    guard_end = int(info["guard_end"], 16)
    site = next(v11_filter.dis.disasm(new[0xA2ADF6:0xA2ADFB], 0xA2ADF6))
    target = site.operands[0].imm
    code = list(v11_filter.dis.disasm(new[target:hi], target))
    points = [(i.address, i.size) for i in code if i.address < guard_end
              and i.group(CS_GRP_JUMP) and i.mnemonic != "jmp"]
    points += [(i.address, i.size) for i in code if i.address < guard_end
               and i.mnemonic == "jmp" and i.op_str == "0xa2ae0d"]
    points.append((target, code[0].size))
    site = next(v11_filter.dis.disasm(new[0xA2AE3B:0xA2AE40], 0xA2AE3B))
    pair = site.operands[0].imm
    body = list(v11_filter.dis.disasm(new[pair:0x382A000], pair))
    points += [(i.address, i.size) for i in body
               if i.mnemonic == "jmp" and i.op_str == "0xa2ae43"]
    for mode in ("copy","merge"):
        guard = info["guards"][mode]
        for i in v11_filter.dis.disasm(new[guard["start"]:guard["end"]], guard["start"]):
            if i.mnemonic in ("jbe", "jb", "jne"):
                points.append((i.address, i.size))
    expected = 69 if info["checks"]==23 else 68
    if "source_range" in info["guards"]["copy"]:
        expected += 2  # Final-row skip and range rejection.
    check(len(points) == expected, ("guard negative coverage", len(points)))
    rejected = 0
    changed = bytearray(new)
    for pc, size in points:
        # Exercise the skip edges and both operands of the entry clear.
        deltas = (0, 2) if pc == target else ((1,) if size >= 2 else (0,))
        for delta in deltas:
            changed[pc + delta] ^= 1
            try:
                v11_filter.instructions(stock, bytes(changed))
            except ValueError:
                rejected += 1
            else:
                raise AssertionError(("accepted damaged guard", hex(pc), delta))
            finally:
                changed[pc + delta] ^= 1
    return dict(points=len(points), rejected=rejected)


def append_pair_check(stock, new):
    """The fallback's combined insertion: used for an ordinary layout,
    declined for an aliased one, and equal to the two helpers in both."""
    a, b = append_run(stock), append_run(new)
    check(a[:2] == b[:2] and a[2] == 2 and b[2] == 0,
          ("combined insertion", a[2], b[2], a[1] == b[1]))
    x, y = append_run(stock, alias=True), append_run(new, alias=True)
    check(x[:2] == y[:2] and x[2] == 2 and y[2] == 2, "aliased insertion must call both helpers")
    return dict(ordinary=dict(helper_calls=[a[2], b[2]], stores=[w[1] for w in b[1]]),
                aliased=dict(helper_calls=[x[2], y[2]], stores=[w[1] for w in y[1]]),
                first_store_offsets=[w[0] for w in b[1]])


def tail_boundaries(new, guards):
    """Execute the two insertion guards, stopping before either body runs.

    Offsets denote the current slot, not the allocation base. Repeating
    at nonzero lengths distinguishes a base check from a slot check.
    """
    dest = END + 0x1000
    trials = {}
    for name in ("copy", "merge"):
        region = guards[name]
        layouts = [(0x100, 0x200, 0x300, True), (32, 72, 0x300, name == "merge"),
                   (28, 0x200, 0x300, False), (0x100, 68, 0x300, False),
                   (0x100, 72, 0x300, True), (0x100, 71, 0x300, False),
                   (12, 0x200, 0x300, True), (13, 0x200, 0x300, False)]
        if name == "merge":
            layouts.extend([(0x100,0x103,0x300,False), (0x100,0x104,0x300,True),
                            (0x100,0x200,0x103,False), (0x100,0x200,0x20f,False),
                            (0x100,0x200,0x210,True), (0x100,0x200,31,False),
                            (0x100,0x200,32,True), (0x100,0x200,71,False)])
        for k, r, source, allowed in layouts:
            for used in (0, 1):
                g = Guest(new)
                g.enter = B + blocks.patch.SITES["append" if name == "copy" else "merge_append"][1]
                g.exits = [B + region[key] for key in ("end", "miss")]
                g.uc.ctl_set_exits(g.exits)
                for off, slot, stride in ((16,k,4), (56,r,16)):
                    address = dest + slot - used * stride
                    g.uc.mem_write(dest + off, struct.pack("<QII", address, 4, used))
                g.uc.mem_write(SP + 0x50, q(dest + 8))
                g.uc.mem_write(SP + 0x48, q(dest + 0x30))
                g.uc.mem_write(SP + 0x40, q(dest + 8))
                g.uc.mem_write(SP + 0x38, q(dest + 0x30))
                ip = g.run(dict(rsp=SP, rbp=dest, r12=dest if name=="merge" else 16, r13=0,
                                rsi=used, r14=dest+source, r15=dest+source+16))
                check(ip == region["end" if allowed else "miss"], (name, k, r, source, used))
        trials[name] = dict(cases=2*len(layouts), accepted=2*sum(x[3] for x in layouts))
    return trials


def shared_contracts(stock, v9, new, version=True):
    """Rerun stateful comparisons against stock on the actual v11 image."""
    o = ordered_suite
    o.ordered_delta.markers(stock, v9, new)
    results = {}
    for module in (o.random_contract, o.decision_effects, o.weight_cases, o.coupled_flags,
                   o.negated_logic, o.country_rolls, o.country_prefix, o.vector_lifetime, o.hint_reads):
        options = {} if module in (o.random_contract, o.decision_effects) else {"v11": version}
        report = module.verify(stock, v9, new, **options)
        name = module.__name__.split(".")[-1]
        results[name] = dict(sha256=sha256(json.dumps(report, sort_keys=True).encode()).hexdigest(),
                             scope=report.get("scope", report.get("assumptions", report.get("conditions"))))
    return results


def verify(stock, v9, v10, new, *, previous=None, current=False, serial=False, precise=False,
           simd=False, single_pass=False):
    check(not single_pass or simd, "single-pass blocks require SIMD")
    version = True if previous is None else "v11s"
    if current or serial:
        check(previous is not None, "missing v11 control")
        version = "v12u" if serial else "v12"
    if precise or simd:
        check(current and serial and precise, "precise searches require current rows and serial loops")
        version = "v17" if simd else "v13"
        if single_pass:
            version = "v18"
    images = [blocks.patch.digest(x) for x in (stock, v9, v10, new)]
    check(images == [ORIGINAL, RELEASE, ORDERED, ordered_suite.ordered_delta.candidate_hash(version)], "input versions")
    extra = {}
    if simd:
        from verification import v17_markers
        extra["marker_schedules"] = v17_markers.verify(stock, v9, new)
    if previous is not None:
        check(blocks.patch.digest(previous)==V11, "v11 stack control")
        from verification import stack_alias
        extra["stack"] = stack_alias.verify(stock, previous, new, version=version)
    copy = ordered_copy.verify(stock, v9, new, v11=version)
    structure = copy["loop"]
    if precise:
        check(all("source_range" in structure["guards"][k] for k in ("copy","merge")),
              "missing source range guard")
    overlay = stream_overlay.verify(stock, v9, new, v11=version, paths=structure)
    baseline = merge_witness(stock)
    check(merge_witness(new) == baseline, "merge +68 prefix")
    for historical in (v9, v10):
        merge_witness(historical, expected_fault=None)
    merge = prefix(*baseline)
    matrix = v11_filter.guard_matrix(stock, new)
    matrix["tail_boundaries"] = tail_boundaries(new, structure["guards"])
    header = header_exclusion.verify(stock, v9, new, v10=v10, v11=version)
    append = append_pair_check(stock, new)
    rows, caps = differential(stock, new, structure, 27144646)
    negatives = guard_negatives(stock, new)
    incoming = ordered_suite.incoming(stock, new, current=current, serial=serial)
    return dict(**extra, images=images, shared=shared_contracts(stock, v9, new, version), inline=header["inline"], invalid_view=header["invalid_view"],
                key_overlap=header["key_overlap"], merge=merge, incoming=incoming,
                structure=structure, guard_matrix=matrix, append_pair=append,
                header=header, copy=copy, overlay=overlay,
                differential=rows, capacity=caps,
                guard_negatives=negatives,
                scope="The original is the only oracle. The differential covers "
                      "valid inline storage, reduced capacities, sub-eight rows "
                      "and forged descriptor pointers, and asserts which path the "
                      "candidate took. Fault prefixes cover the destination, excluding private stack and unmodeled allocator effects. "
                      "The filter matrix executes every pairwise "
                      "overlap. The guard negatives only show that the structural "
                      "check rejects damage; they are not a proof that every "
                      "damaged binary misbehaves.")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("v9", type=Path)
    parser.add_argument("v10", type=Path)
    parser.add_argument("v11", type=Path)
    parser.add_argument("--v11s", type=Path, help="Run the stack variant with v11 as a control")
    args = parser.parse_args()
    images = (args.original,args.v9,args.v10,args.v11s or args.v11)
    report = verify(*(p.read_bytes() for p in images),
                    previous=args.v11.read_bytes() if args.v11s else None)
    print(json.dumps(report, indent=1, sort_keys=True))
