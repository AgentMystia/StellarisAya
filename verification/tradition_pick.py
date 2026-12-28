"""Replay one opening hive's adoption choice in the 4.6.2 minister and command.

From StellarisRE, use PYTHONPATH=StellarisAya python3 -B -m verification.tradition_pick
STOCK V30D [--common ../game/common] [--live build/static-recompile/live].

The positive scores and eligibility are reconstructed inputs. We use the
parent's synthetic treasury, cost and script predicates. The native routines
choose, validate, pay and emit the on-action. No campaign is started.
"""
from argparse import ArgumentParser
from bisect import bisect_right
from decimal import Decimal
from hashlib import file_digest
from itertools import accumulate
import json
from pathlib import Path
import re
import struct
import sys

from patcher import ORIGINAL
from patcher.motion_local import PRODUCT
from verification.random_event_fixture import word
from verification.root_flow import require


PARENT = Path(__file__).resolve().parents[2]
COUNTRY = 16_777_224
COUNTERS = range(16_779_032, 16_779_038)
UNIT = 100_000
COST, FUNDS = 300 * UNIT, 500 * UNIT
FUNDING = ((FUNDS, FUNDS), (COST, COST), (COST-1, FUNDS), (FUNDS, COST-1))
NAMES = tuple(f"tr_{name}_adopt" for name in (
    "adaptability", "aptitude", "diplomacy", "discovery", "domination", "expansion",
    "logistics", "prosperity", "statecraft", "subterfuge", "supremacy", "synchronicity",
    "unyielding"))
SCORES = tuple(w * (UNIT // 10) for w in (125, 25, 25, 1000, 100, 1000, 200, 200, 25, 50, 100, 100, 50))
LIMITS = tuple(accumulate(SCORES))
TOTAL = LIMITS[-1]
# The parent fixture models adoption, two locked nodes and completion per tree.
TABLE = tuple(w for score in SCORES for w in (score, 0, 0, 0))


def check_scores(common):
    """Check file order and active factors. Other modifiers are assumed inactive."""
    order = []
    for path in sorted((common / "traditions").glob("00_*.txt")):
        keys = re.findall(r"^(tr_\w+_adopt)\s*=", path.read_text(encoding="utf-8-sig"), re.M)
        order.extend(key for key in keys if key in NAMES)
    require(tuple(order) == NAMES, "adoption order", order)
    weights = {}
    for path in (common / "tradition_categories").glob("00_*.txt"):
        script = re.sub(r"#.*", "", path.read_text(encoding="utf-8-sig"))
        key = re.search(r'adoption_bonus\s*=\s*"(\w+)"', script)
        if not key or key[1] not in NAMES:
            continue
        base = re.search(r"ai_weight\s*=\s*\{\s*factor\s*=\s*([\d.]+)", script)
        require(base and key[1] not in weights, "category", path.name)
        value = Decimal(base[1]) * UNIT
        condition = r"is_hive_empire\s*=\s*yes|is_gestalt\s*=\s*yes|years_passed\s*<\s*20"
        active = rf"modifier\s*=\s*\{{\s*factor\s*=\s*([\d.]+)\s*(?:{condition})\s*\}}"
        for factor in re.findall(active, script[base.end():]):
            value *= Decimal(factor)
        weights[key[1]] = value
    require(weights == dict(zip(NAMES, SCORES, strict=True)), "active factors", weights)


def draw(counter):
    return word(counter, COUNTRY) & 0x7fffffff


def pick(value):
    # All scores are nonnegative and their sum fits a positive signed int.
    # 0x34de667 takes the unsigned remainder, 0x34de695 compares strictly.
    return bisect_right(LIMITS, value % TOTAL)


def transitions():
    """Both sides of every possible category change in the 31-bit domain."""
    stop = 1 << 31
    yield 0
    for offset in range(0, stop, TOTAL):
        for limit in LIMITS:
            if offset + limit < stop:
                yield offset + limit - 1
                yield offset + limit
    yield stop - 1


def expand(m, ctx):
    """Extend the two-tree fixture before the minister's first instruction."""
    def clone(ptr, size):
        return m.alloc(size, m.read(ptr, size))

    def array(address, items):
        data = struct.pack(f"<{len(items)}Q", *items)
        m.write(address, struct.pack("<Qii", m.alloc(len(data), data), len(items), len(items)))

    rows = ctx["entries"]
    require(len(rows) == 8, "unexpected parent layout")
    first = m.read_u64(rows[0] + 0x88)
    for i, score in enumerate(SCORES[2:], 2):
        group = clone(first, 0x300)
        m.write_i32(group + 8, i)
        ctx["predicates"][group + 0x80] = 1
        m.write_u64(group + 0x158, score)
        for template in rows[:4]:
            entry = clone(template, 0x650)
            m.write_i32(entry + 8, len(rows))
            m.write_u64(entry + 0x88, group)
            for offset in (0x90, 0x158):
                ctx["predicates"][entry + offset] = 1
            rows.append(entry)
        m.write(group + 0x180, struct.pack("<QQ", rows[-4], rows[-1]))
        array(group + 0x198, rows[-3:-1])
    # Give every individual entry a distinct nonzero score, disjoint from
    # the group scores. Adoption must use the group and skip the locked nodes.
    for i, entry in enumerate(rows):
        m.write_u64(entry + 0x598, 123456 + i)
    array(m.read_u64(m.base + 0x4ac7760) + 0x40, rows)


def replay(path, digest):
    with path.open("rb") as f:
        require(__debug__ and file_digest(f, "sha256").hexdigest() == digest, "ELF", path)
    import unicorn as uc
    from unicorn import x86_const as x
    sys.path.insert(0, str(PARENT / "tools" / "analysis"))
    try:
        from oracle import Machine, load_case
        case = load_case("ai_tradition")
    finally:
        sys.path.pop(0)
    m, ctx, observed = Machine(path), {}, []
    case.SETUP(m, ctx)
    for pc, handler in case.STUBS.items():
        m.stub(pc, lambda args, fn=handler: fn(m, args, ctx))

    def observe(cpu, address, *_):
        pc = address - m.base
        if pc == case.ROUTINE:
            expand(m, ctx)
        elif pc == 0x18c0936:
            observed.append(struct.unpack("<II", m.read(cpu.reg_read(x.UC_X86_REG_RDI), 8)))
        elif pc == 0x18c094b:
            n = cpu.reg_read(x.UC_X86_REG_EDI)
            require(n == len(TABLE), "entry count", n)
            actual = struct.unpack(f"<{n}q", m.read(cpu.reg_read(x.UC_X86_REG_RSI), 8*n))
            require(actual == TABLE, "computed scores", actual)
            observed.append(cpu.reg_read(x.UC_X86_REG_EDX))
        else:
            observed.append(cpu.reg_read(x.UC_X86_REG_EAX))

    for pc in (case.ROUTINE, 0x18c0936, 0x18c094b, 0x18c0950):
        m.uc.hook_add(uc.UC_HOOK_CODE, observe, begin=m.base + pc, end=m.base + pc)

    table = m.alloc(len(TABLE)*8, struct.pack(f"<{len(TABLE)}q", *TABLE))
    edges = 0
    for value in transitions():
        index = m.call(0x34de5c0, (len(TABLE), table, value, 0xffffffff), timeout=0, count=2000)
        require(m.uc.reg_read(x.UC_X86_REG_RIP) in (m.return_address, m.return_address + 1)
                and index == 4 * pick(value), "weighted selection", value, index)
        edges += 1

    results = []
    for counter in COUNTERS:
        for stock, budget in FUNDING:
            observed.clear()
            vector = (1, 2, counter, COUNTRY, stock, budget, 7, 0, 3, 255, 255, *TABLE[:8])
            actual = case.RUN(m, vector, ctx)
            attempt = budget >= COST
            paid = int(attempt and stock >= COST)
            selected = 4 * pick(draw(counter)) if attempt else -1
            expected = [(counter, COUNTRY), draw(counter), selected] if attempt else []
            require(observed == expected, "minister draw", counter, observed)
            after = counter + attempt
            event = word(1, 2) & 0x7fffffff
            require(actual == (selected, paid, stock-paid*COST, 1 << selected if paid else 0,
                               selected if paid else -1, paid, after, 1+paid, paid,
                               event if paid else -1, -1, draw(after)), "execution", vector, actual)
            require(ctx["events"] == ([event] if paid else []), "on-action", ctx["events"])
            results.append(actual)
    require(not m.unhandled, "unhandled", m.unhandled)
    return edges, results


def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("stock", type=Path)
    p.add_argument("v30d", type=Path)
    p.add_argument("--common", type=Path)
    p.add_argument("--live", type=Path)
    args = p.parse_args()
    if args.common:
        check_scores(args.common)
    stock = replay(args.stock, ORIGINAL)
    require(stock == replay(args.v30d, PRODUCT), "different execution")
    report = dict(images=dict(original=ORIGINAL, v30d=PRODUCT), stream=COUNTRY,
                  assumed_scores=dict(zip(NAMES, SCORES, strict=True)),
                  checked_files=bool(args.common), boundary_draws=stock[0], minister_cases=len(stock[1]),
                  matched_outcomes=[dict(stock=s, budget=b, private_draws=row[6]-COUNTERS.start,
                                         paid=bool(row[1]), balance=row[2], global_draws=row[8])
                                    for (s, b), row in zip(FUNDING, stock[1][:len(FUNDING)], strict=True)],
                  draws={n: [draw(n), draw(n) % TOTAL, NAMES[pick(draw(n))]] for n in COUNTERS})
    if args.live:
        from verification.tradition_pick_history import compare
        report["history"] = compare(args.live)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
