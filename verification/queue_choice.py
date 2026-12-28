"""Execute the 4.6.2 daily AI choice leading to queue 35, offline.

The observation supplies the country, ordered colonies, populations, both
demand entries and the existing unit. Script predicates and diplomatic state
are explicit inputs. The game traverses the type table, ranks by stock, resolves ties,
checks the winning population, constructs a command and destroys the copy.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import file_digest, sha256
import json
from pathlib import Path
import struct
import sys

from patcher import ORIGINAL
from patcher.motion_local import PRODUCT
from .random_event_fixture import word
from .root_flow import require


TOOLS = Path(__file__).resolve().parents[2] / "tools/analysis"
COUNTRY = 16_777_225
CYBORG, MACHINE = 251_658_253, 16_777_228
COLONIES = (9, 40, 41, 42)
PLANETS = (135, 198, 275, 355)
QUEUES = (35, 133, 136, 139)
GROUPS = ((152, 21, 149, 151), (167, 263), (173, 264), (179, 265))
SPECIES = (CYBORG, MACHINE, CYBORG, MACHINE) + (MACHINE,) * 6
SLOT = 5
ASSAULT, ROBOTIC = 10, 19
UNITS = (16_777_291, 16_777_441)


def draw(n):
    return word(n, COUNTRY) & 0x7fffffff


def select(n, colonies=COLONIES):
    """Keep the first maximum unless a later tie takes an odd draw."""
    result = colonies[0]
    for i, candidate in enumerate(colonies[1:]):
        if draw(n + SLOT + i) & 1:
            result = candidate
    return result


def predict(n):
    """Five days, beginning just before the fourth tick of day 175."""
    return max(0, 180 - first_day(n, 180))


def daily_calls(d):
    """Observed number of draws with this queue free in the fixed cohort."""
    return 14 + 56 * (d % 7 == 2) + 62 * (d == 185)


def first_day(n, end=203):
    for d in range(175, end):
        if select(n) == 9:
            return d
        n += daily_calls(d)
    return end


def fixture(m):
    from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, x86_const as x
    m.uc.mem_map(m.trampoline_base, m.trampoline_size, UC_PROT_EXEC | UC_PROT_READ)
    draws, scores, choices, orders = [], [], [], []

    def put(ptr, fmt, *values):
        m.write(ptr, struct.pack("<" + fmt, *values))

    def get(ptr, fmt="I"):
        return struct.unpack("<" + fmt, m.read(ptr, struct.calcsize("<" + fmt)))[0]

    def array(ptr, fmt, items):
        n = len(items)
        data = struct.pack(f"<{n}{fmt}", *items)
        put(ptr, "Qii", m.alloc(len(data), data), n, n)

    def table(offset, records, field=0x10):
        n = max(k & 0xffffff for k in records) + 1
        db, rows = m.alloc(0x40), m.alloc(n * 16)
        put(m.base + offset, "Q", db)
        put(db + 0x18, "QI", rows, n)
        for k, ptr in records.items():
            put(rows + (k & 0xffffff) * 16 + 8, "Q", ptr)
            put(ptr + field, "I", k)

    def virtual(*handlers):
        vt = m.alloc(0x248)
        for offset, handler in handlers:
            name = f"slot {vt:x}.{offset:x}"
            put(vt + offset, "Q", m.trampoline(name))
            m.hooks[name] = lambda vm, args, f=handler: f(args)
        return vt

    yes = lambda a: 1
    no = lambda a: 0
    ai, minister, country = m.alloc(0x620), m.alloc(0x300), m.alloc(0x3600)
    put(ai, "Q", m.base + 0x45c6868)
    strategies = [m.alloc(12, struct.pack("<iii", 10, 0, k)) for k in (ASSAULT, ROBOTIC)]
    array(ai + 0x10 + 24 * 10, "Q", strategies)
    put(minister + 8, "Q", ai)
    put(ai + 0x3a0, "I", COUNTRY)
    put(country, "Q", virtual((0x40, lambda a: country)))
    table(0x4ace2d0, {COUNTRY: country}, 0x20)
    array(country + 0x2b50, "I", COLONIES)
    state = m.alloc(0x750)
    put(m.base + 0x4acf698, "Q", state)
    put(state + 0x748, "Q", m.alloc(0xd00))
    types = [m.alloc(0x700) for _ in range(ROBOTIC + 1)]
    catalog = m.alloc(0x80)
    put(m.base + 0x4ac5b28, "Q", catalog)
    array(catalog + 0x40, "Q", types)
    for i, ptr in enumerate(types):
        put(ptr, "Qi", virtual((0x10, yes)), i)
        put(ptr + 0x338, "Q", 0x100010100000000)
        put(ptr + 0x460, "Q", virtual((0x20, yes)))
    empty = m.alloc(0x20)
    put(empty, "Q", virtual((0x10, no)))
    put(m.base + 0x4ac3690, "Q", empty)
    inactive = m.alloc(0x40)
    put(inactive, "Q", m.base + 0x44f1f80)
    m.stub(0x1483700, no)
    units = {ident: m.alloc(0x300) for ident in UNITS}
    table(0x4acfc28, units)
    for existing in units.values():
        put(existing, "Q", virtual((0x40, yes)))
        put(existing + 0x138, "Qq", types[ROBOTIC], 22_000_000)
        put(existing + 0x2b9, "B", 1)
    array(country + 0x2b38, "I", UNITS[:1])
    colonies = {k: m.alloc(0x1100) for k in COLONIES}
    queues = {k: m.alloc(0x40) for k in QUEUES}
    planets = {k: m.alloc(0x1000) for k in PLANETS}
    table(0x4ace2d8, colonies)
    table(0x4acfba0, queues, 8)
    table(0x4aceab0, planets, 0x18)
    for k, p, q, groups in zip(COLONIES, PLANETS, QUEUES, GROUPS, strict=True):
        ptr = colonies[k]
        put(ptr, "Q", virtual((0x40, yes)))
        array(ptr + 0x20, "I", groups)
        put(ptr + 0xc0, "I", q)
        put(ptr + 0x10f0, "Q", p)
        put(planets[p] + 0x20, "Q", m.base + 0x45d80f0)
        put(planets[p] + 0xd0, "I", COUNTRY)
        put(planets[p] + 0x568, "I", COUNTRY)
        put(planets[p] + 0xd30, "Q", inactive)
        put(planets[p] + 0x148, "Q", m.alloc(0x650))
    groups = {k: m.alloc(0x210) for ids in GROUPS for k in ids}
    table(0x4acfc38, groups)
    for ptr, ident in zip(groups.values(), SPECIES, strict=True):
        put(ptr + 0x198, "I", ident)
    species = {k: m.alloc(0x40) for k in (CYBORG, MACHINE)}
    table(0x4ace2e0, species)
    for ptr in species.values():
        put(ptr, "Q", virtual((0x40, yes)))
    dummy = m.alloc(0x40)
    put(dummy, "Q", virtual((0x40, no)))
    put(m.base + 0x4ac2ce0, "Q", dummy)
    # The original constructs FROM and evaluates potential after selecting
    # one colony. Supply the script result on that specific species only.
    def permitted(args):
        scope = args[1]
        source = get(scope + 0x38, "Q")
        require(get(scope + 8, "Q") == 1 << 40 and get(source + 8, "Q") == 0x800, "scope")
        return int(get(source + 0x10) == CYBORG)

    predicate = m.alloc(0x40)
    put(predicate, "Q", virtual((0x10, permitted)))
    array(types[ASSAULT] + 0x528 + 0x78, "Q", [predicate])
    m.stub(0x11c5820, yes)  # tech prerequisite
    m.stub(0x13797d0, yes)  # potential_country
    m.stub(0xb39740, yes)   # species rights
    m.stub(0x13783a0, lambda a: 100_000)

    def issue(args):
        require(args[0] == ai, "wrong command recipient")
        cmd = args[1]
        obj = get(cmd + 0x20, "Q")
        orders.append((get(cmd + 0x28), get(cmd + 0x2c), get(obj + 0x18),
                       types.index(get(obj + 8, "Q")), get(obj + 0x10)))
        return 1

    m.stub(0x18ee730, issue)

    def capture(cpu, address, *_):
        site = address - m.base
        if site == 0x18af13a:
            scores.append(cpu.reg_read(x.UC_X86_REG_RBX))
        elif site == 0x1948490:
            choices.append((types.index(cpu.reg_read(x.UC_X86_REG_RSI)),
                            get(cpu.reg_read(x.UC_X86_REG_RDX) + 0x10)))
        else:
            draws.append((site, cpu.reg_read(x.UC_X86_REG_EAX)))

    for pc in (0x18ae734, 0x18ae74e, 0x18af156, 0x18af13a, 0x1948490):
        m.uc.hook_add(UC_HOOK_CODE, capture, begin=m.base + pc, end=m.base + pc)

    def run(n, busy, unit, demand):
        for collection in (draws, scores, choices, orders):
            collection.clear()
        put(ai + 0x32c, "II", n + SLOT - 2, COUNTRY)
        put(get(country + 0x2b38, "Q"), "I", unit)
        put(strategies[0], "I", demand)
        put(queues[35] + 0x2c, "I", int(busy))
        m.call(0x18ae700, [minister], timeout=0, count=100000)
        require(not m.unhandled and m.uc.reg_read(x.UC_X86_REG_RIP) == m.return_address + 1,
                "unhandled", m.unhandled, hex(m.uc.reg_read(x.UC_X86_REG_RIP)))
        eligible = COLONIES[int(busy):]
        chosen = select(n, eligible)
        calls = (0x18ae734, 0x18ae74e) + (0x18af156,) * (len(eligible)-1)
        expect = [(site, draw(n + SLOT - 2 + i)) for i, site in enumerate(calls)]
        require(draws == expect and get(ai + 0x32c) == n + SLOT - 2 + len(calls), "draws", draws, expect)
        require(scores == [100_000, 90_910] * len(eligible), "scores", scores)
        require(choices == [(ASSAULT, chosen)], "selection", choices, chosen)
        require(orders == ([(COUNTRY, 35, 9, ASSAULT, CYBORG)] if chosen == 9 else []), "order", orders)
        return n, busy, tuple(draws), tuple(scores), tuple(choices), tuple(orders), unit, demand

    return run


def replay(path, digest, inputs):
    with path.open("rb") as f:
        require(file_digest(f, "sha256").hexdigest() == digest, "wrong image")
    sys.path.insert(0, str(TOOLS))
    try:
        from machine import Machine
        m = Machine(path)
    finally:
        sys.path.pop(0)
    try:
        run = fixture(m)
        rows = []
        for n in inputs:
            for busy in (False, True):
                row = run(n, busy, UNITS[0], 11 - busy)
                twin = run(n, busy, UNITS[1], 11 - busy)
                require(row[:6] == twin[:6], "unit id changed behavior")
                rows.extend((row, twin))
        return rows
    finally:
        m.elf.stream.close()


def compare(stock, trial):
    # Includes all 250 windows, the later entries up to day 202 and
    # all eight tie sequences. No choice of inputs by result.
    inputs = range(16_781_330, 16_782_040)
    rows = replay(stock, ORIGINAL, inputs)
    require(rows == replay(trial, PRODUCT, inputs), "different choice on the same input")
    parity = Counter("".join(str(y & 1) for _, y in seq[2:])
                     for n, busy, seq, *_ in rows if not busy)
    require(len(parity) == 8 and sum(parity.values()) == len(inputs)*len(UNITS), "missing tie order")
    examples = {}
    for n, busy, seq, scores, choices, orders, unit, demand in rows:
        if n in (16_781_362, 16_781_367, 16_781_432) and not busy:
            examples[n] = dict(ties=[y for _, y in seq[2:]], winner=choices[0][1],
                               queue=orders[0][1] if orders else None)
    return dict(stock=ORIGINAL, trial=PRODUCT, checks=len(rows),
                inclusive=[inputs.start, inputs.stop-1], parity=dict(parity),
                choices=dict(Counter(row[4][0][1] for row in rows if not row[1])),
                commands=sum(bool(row[5]) for row in rows), examples=examples,
                trace=sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest())


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stock", type=Path)
    cli.add_argument("trial", type=Path)
    args = cli.parse_args()
    print(json.dumps(compare(args.stock, args.trial), indent=1, sort_keys=True))
