"""Check the July opening hive's edict table against stock and v30d.

Use the stock quarter check, has_tradition, scoring, random draw, cost,
upkeep, table assignment, and the writer's decision to include each field.
The setup supplies one edict, an empty budget, zero modifiers, the applicable
script weight, and a constant multiplier derived from the real size trigger.
Only the writer sinks are intercepted. No observation of the actual decision
frame or assumption about the order of draws in the live month is needed.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import file_digest
import json
from pathlib import Path
import re
import struct
import sys

from patcher import ORIGINAL
from patcher.motion_local import PRODUCT
from verification.random_event_fixture import ROOT
from verification.root_flow import require
from verification.tradition_pick import COUNTRY, NAMES, PARENT, UNIT, draw, pick
from verification.tradition_pick_history import CANDIDATE, ORIGINALS, OTHERS, POINT, saved_country, windows


DISCOVERY = "tr_discovery_adopt"
SUPPORTED = (DISCOVERY, "tr_subterfuge_adopt", "tr_domination_adopt")
COUNTERS = (16_779_689, 16_779_688)
SCORED, RESOURCES = 0x47B8, 0x47B9


def check_script(common):
    def script(path):
        return re.sub(r"\s+", "", re.sub(r"#.*", "", (common / path).read_text(encoding="utf-8-sig")))

    edicts = script("edicts/00_edicts.txt")
    item = edicts.split("map_the_stars={", 1)[1].split("land_of_opportunity={", 1)[0]
    lane = "={unity=@Edict1Costmultiplier=value:edict_size_effect}"
    require("@Edict1Cost=10@Edict2Cost=" in edicts and
            "resources={category=edictscost" + lane + "upkeep" + lane + "}" in item and
            "potential={has_tradition=" + DISCOVERY + "}" in item and
            "ai_weight={weight=0modifier={weight=@EdictHighPrioyears_passed<50}}" in item,
            "unexpected map_the_stars")
    require("@EdictHighPrio=100@" in script("scripted_variables/00_scripted_variables.txt")
            and "edict_size_effect={base=0.01mult=trigger:empire_sprawl_over_capadd=1}" in
            script("script_values/00_script_values.txt")
            and re.search(r"EMPIRE_SIZE_BASE=100(?![.\d])", script("defines/00_defines.txt")),
            "edict inputs")


def replay(path, digest):
    import unicorn as uc
    from unicorn import x86_const as x
    with path.open("rb") as f:
        require(__debug__ and file_digest(f, "sha256").hexdigest() == digest, "wrong image", path)
    previous = sys.path[:]
    sys.path.insert(0, str(PARENT / "tools/analysis"))
    try:
        from oracle import Machine, snippet
        from cases import housing, pop_apply_add, tradition
    finally:
        sys.path[:] = previous

    m, ctx, calls, fields = Machine(path), {}, [], []
    tradition.SETUP(m, ctx)
    require(m.read_u64(m.base + 0x4759EB8 + 0x20) == m.base + 0x2E1CEB0, "has_tradition")

    def observe(cpu, address, *_):
        pc = address - m.base
        if pc in (0x18D79DF, 0x18D79F4):
            value = m.read_u64(m.read_u64(cpu.reg_read(x.UC_X86_REG_RBP) - 0x80))
        elif pc == 0x18D78BE:
            value = cpu.reg_read(x.UC_X86_REG_EAX)
        else:
            value = cpu.reg_read(x.UC_X86_REG_AL)
        calls.append((pc, value))

    def write_field(args):
        target, token, value = args[:3]
        require(target == 0x1234 and token in (SCORED, RESOURCES), "writer")
        if token == RESOURCES:
            view = m.read_u64(value + 0x10)
            value = m.read_u64(m.read_u64(m.read_u64(view)))
        fields.append((token, value))
        return 0

    m.stub(0x355D0E0, write_field)
    m.stub(0x355BEC0, write_field)
    for pc in (0x18D7853, 0x18D78BE, 0x18D79DF, 0x18D79F4):
        m.uc.hook_add(uc.UC_HOOK_CODE, observe, begin=m.base + pc, end=m.base + pc)

    def obj(size):
        return housing.alloc(m, size)

    def put(address, fmt, *values):
        m.write(address, struct.pack("<" + fmt, *values))

    def table(address, amount):
        array, data = obj(32), obj(32)
        put(address, "Q", array)
        put(array, "Qii", data, 4, 4)
        put(data, "q", amount)
        return data

    def flow(address, multiplier):
        row, factor = obj(32), obj(0x3D0)
        put(address + 8, "Qii", obj(0x100), 1, 1)
        put(address + 0x20, "Q", row)
        put(address + 0x38, "Q", factor)
        table(row, 10 * UNIT)
        put(factor + 0x3C8, "q", multiplier)

    def case(index, counter, month=3, size=141, weight=100 * UNIT):
        calls.clear()
        fields.clear()
        vector = (1, 83, 100_000_000, 0, 1 << index, 1, 15, 15)
        owner, _, _, adopted, vt, pointers, call = tradition.RUN(m, vector, ctx, prepare_only=True)
        ai, minister, edict = obj(0x640), obj(0x90), obj(0x900)
        put(ai, "Q", m.base + 0x45C6868)
        put(ai + 0x32C, "II", counter, COUNTRY)
        put(minister, "QQ", m.base + 0x45C8828, ai)
        out = table(ai + 0x478, 51)  # distinguish replacement and no update
        for field in (0x578, 0x590, 0x5E0):
            pool = obj(0x60)
            put(ai + field, "Qii", pool, 1, 1)
            table(pool, 0)
        world = m.read_u64(m.base + 0x4ACF698)
        put(world + 0x128, "i", month)
        put(world + 0xC0, "i", 62808000 + 24 * (30 * month + 23))  # 24th day of each month
        put(edict, "Q", vt(True))
        put(edict + 0x20, "QQ", m.alloc(32, b"map_the_stars\0"), 13)
        put(edict + 0x4D4, "i", -1)
        put(edict + 0x800, "q", weight)
        put(edict + 0x868, "i", -1)
        reg, null = obj(0x100), obj(0x900)
        put(m.base + 0x4AC72B8, "Q", reg)
        pointers(reg + 0x38, [edict])
        put(null, "Q", vt(False))
        put(m.base + 0x4AC33B8, "Q", null)
        # A real potential tree with one CHasTraditionTrigger child and empty allow.
        root, node = edict + 0x1B0, obj(0x100)
        put(root, "Q", m.base + ROOT)
        put(edict + 0x278, "Q", m.base + ROOT)
        put(root + 0x78, "Qii", m.alloc(8, struct.pack("<Q", node)), 1, 1)
        put(node, "Q", m.base + 0x4759EB8)
        put(node + 0x70, "Q", adopted[0])
        registry = m.read_u64(m.base + 0x4AC3D78)
        put(registry + 0xC8, "Q", m.read_u64(m.read_u64(registry + 0x40)))
        put(m.base + 0x4B12248, "q", 100_000_000_000)
        put(m.base + 0x4B0F138, "q", -90000)
        fallback, category, econ = obj(0x200), obj(0x200), obj(0x90)
        put(m.base + 0x4AC5448, "Q", econ)
        pointers(econ + 0x38, [category])
        put(fallback, "Q", vt(False))
        put(m.base + 0x4AC28D8, "Q", fallback)
        put(edict + 0x88, "Q", category)
        put(category, "Q", vt(True))
        put(category + 0xC8, "Q", fallback)
        pairs = obj(4 * 32)
        put(category + 0xD8, "Q", pairs)
        for j in range(4):
            put(pairs + j * 32, "iiiiii", 1, 2, 1, 2, 1, 2)
        put(category + 0xEC, "iiiiii", 3, 0, 3, 0, 3, 0)
        put(category + 0x168, "I", 0x3FFF)
        housing.attach_modifiers(m, owner + 0x3620, [1, 2, 3], [0, 0, 0])
        mod = vt(True)
        put(mod + 0x48, "Q", m.base + pop_apply_add.IS_VALID_FALSE)
        put(owner + 0x3620, "Q", mod)
        put(owner + 0x3410, "i", size)
        scope, delta = obj(0x200), obj(8)
        call(0x16C3680, scope)
        call(0x16BFD40, scope, owner)
        require(call(0x2DE51F0, 0, scope, delta) & 255 == 1 and m.read_u64(delta) == size - 100,
                "empire_sprawl_over_cap")
        for offset in (0x90, 0x120):
            flow(edict + offset, UNIT + m.read_u64(delta) * (UNIT // 100))
        call(0x18BC570, minister)
        flags = m.read_u64(ai + 0x568)
        cpu = snippet(m, 0x184FCE6, 0x184FD3A, {
            x.UC_X86_REG_EAX: flags, x.UC_X86_REG_RBX: ai, x.UC_X86_REG_R13: 0x1234,
            x.UC_X86_REG_RBP: m.stack_top-0x10000, x.UC_X86_REG_RSP: m.stack_top-0x10200})
        require(cpu.reg_read(x.UC_X86_REG_RIP) == m.base + 0x184FD3A and not m.unhandled, "writer end")
        quarter = month % 3 == 0
        charged = quarter and index == 0 and weight > 0
        draws = int(charged and weight >= 10 * UNIT)
        cost = 10 * size * (UNIT // 100)
        amount = 2 * cost * charged if quarter else 51
        after = (counter + draws) & 0xffffffff
        expected = [(0x18D7853, int(index == 0))] if quarter else []
        if draws:
            expected.append((0x18D78BE, draw(counter)))
        if charged:
            expected.extend(((0x18D79DF, cost), (0x18D79F4, amount)))
        keys = [(SCORED, 1)] if quarter else []
        if amount:
            keys.append((RESOURCES, amount))
        require(calls == expected and fields == keys, "different scoring or save", calls, fields)
        require(m.read(ai + 0x32C, 8) == struct.pack("<II", after, COUNTRY)
                and m.read(out, 32) == struct.pack("<4Q", amount, 0, 0, 0), "AI state")
        return dict(tradition=SUPPORTED[index], counter=counter, month=month, size=size, weight=weight,
                    after=after, draws=draws, fields=fields.copy(), calls=calls.copy())

    rows = [case(i, c) for c in COUNTERS for i in range(3)]
    rows.extend(case(0, COUNTERS[0], month=month) for month in range(12) if month != 3)
    rows.extend(case(0, COUNTERS[0], size=s) for s in (100, 140, 142))
    rows.extend(case(0, COUNTERS[0], weight=w) for w in (0, 10*UNIT-1, 10*UNIT))
    rows.append(case(0, 0xffffffff))
    m.elf.stream.close()
    return rows


def inspect_country(data, predicted):
    """Fail closed on extra categories, currency rows, duplicate keys or missing scoring."""
    require(predicted in SUPPORTED and re.findall(rb"^\t\tempire_size=(\d+)$", data, re.M) == [b"141"]
            and re.findall(rb"^\t\t\tai_has_scored_usable_edicts=(\w+)$", data, re.M) == [b"yes"],
            "size or scoring")
    last, = re.findall(rb'^\t\tlast_picked_tradition="(\w+)"$', data, re.M)
    only, = re.findall(rb'\n\t\ttraditions=\s*\{\s*"(\w+)"\s*\}', data)
    require(last == only == predicted.encode(), "adoption mismatch")
    key = b"ai_usable_edict_resources="
    if predicted == DISCOVERY:
        require(data.count(key) == 1 and key + b"\n\t\t\t{\n\t\t\t\tunity=28.2\n\t\t\t}\n" in data,
                "discovery resources")
    else:
        require(key not in data, "unexpected edict resources")


def histories(live):
    previous = sys.path[:]
    sys.path.insert(0, str(PARENT / "static-recompile/verification"))
    try:
        import paired_candidate as pair
        from country_traces import decode
    finally:
        sys.path[:] = previous
    groups, examples, short = {}, {}, []
    for cohort, tags, identity in (("stock", ORIGINALS, ORIGINAL), ("v30d", [CANDIDATE], PRODUCT),
                                   ("other_candidates", OTHERS, None)):
        counts, increments = Counter(), Counter()
        for tag in tags:
            daily = windows(live / tag, identity, pair, decode)
            end = daily[POINT][1]
            label = NAMES[pick(draw(end - 1))]
            before, after = daily[1134]
            inspect_country(saved_country(live / tag, "autosave_2200.07.01"), label)
            counts[label] += 1
            increments[f"{label}/{after-before}"] += 1
            if after-before != 98 + (label == DISCOVERY):
                short.append(tag)
            if tag in ("eq29wA1", CANDIDATE, "eq29wA2"):
                examples[tag] = dict(tradition=label, after_834=end, before_1134=before,
                                     after_1134=after, after_1794=daily[1794][1])
        groups[cohort] = dict(labels=counts, increments=increments)
    # These two windows have a total of 98 despite showing the discovery budget.
    # Do not infer a particular live call from the end-to-end count.
    require(short == ["eq29wA2", "writerOpenV2"], "different aggregate draws", short)
    return dict(groups=groups, examples=examples, exceptions_to_98_plus_discovery=short)


def compare(stock, candidate, common=None, live=None):
    if common is not None:
        check_script(common)
    stock_rows = replay(stock, ORIGINAL)
    require(stock_rows == replay(candidate, PRODUCT), "edict computation differs")
    result = dict(original=ORIGINAL, product=PRODUCT, script_checked=common is not None,
                  cases=len(stock_rows), april=stock_rows[:6], controls=stock_rows[6:])
    if live is not None:
        result["history"] = histories(live)
    return result


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--common", type=Path)
    parser.add_argument("--live", type=Path)
    print(json.dumps(compare(**vars(parser.parse_args())), sort_keys=True, indent=1))
