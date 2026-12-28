"""Queue 35, July 2200. Replay a chosen command, its callback and daily updates.

Run with python3 -B -m verification.queue_progress STOCK V30D in a StellarisRE
checkout. The two ELF files are data read by the parent's isolated oracle.
The item is created from a free slot. Only resource charging and the normal
time settings getter are stubbed. The stock tick increment, remainder and
two branch predicates give the number of subsequent daily updates. We choose
when to issue the command. AI decisions, intervening tick work and callbacks
after completion are outside the fixture.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from patcher import ORIGINAL
from patcher.motion_local import PRODUCT
from verification.random_event_fixture import word


TOOLS = Path(__file__).resolve().parents[2] / "tools" / "analysis"
ITEM, PLANET, QUEUE, OWNER = 33_554_444, 9, 35, 16_777_225
UNIT, DURATION = 100_000, 90
STREAM = 1_898_371_333
# Possible starting counters for a single final extra draw at tick 4.
# Neither a counter sample nor the save alone identifies the caller.
COUNTERS = {175: 5_179_804, 176: 5_197_673, 177: 5_215_552, 178: 5_233_425, 179: 5_251_296}


def require(actual, expected, where):
    if actual != expected:
        raise ValueError(where, actual, expected)


def replay(path, expected_digest):
    with Path(path).open("rb") as image:
        require(hashlib.file_digest(image, "sha256").hexdigest(), expected_digest, "ELF")
    import unicorn as uc
    from unicorn import x86_const as x
    sys.path.insert(0, str(TOOLS))
    try:
        from machine import Machine
        from cases import district_queue as q, seeds
    finally:
        sys.path.remove(str(TOOLS))
    m = Machine(path)
    seeds.SETUP(m, {})
    draws, code = [], {}
    trace = hashlib.sha256()

    def capture(cpu, address, size, context):
        if address == m.base + 0x182A483:  # +0x38, immediately after the tracked draw
            draws.append(cpu.reg_read(x.UC_X86_REG_EAX))
        if address not in code:
            code[address] = struct.pack("<QI", address, size) + bytes(m.read(address, size))
        trace.update(code[address])

    m.uc.hook_add(uc.UC_HOOK_CODE, capture)
    m.stub(0x9D7B80, lambda args: options)  # normal time, like district_queue
    m.write(m.base + 0x551B650, b"\x01")  # logging initialized, disabled
    m.write(m.base + 0x551B5C0, b"\x00")

    def charge(args):
        item, country = args[:2]
        require(q.read(m, item + 8), ITEM, "created id")
        require(q.read(m, item + 0x20), QUEUE, "created queue")
        require(m.read(item + 0x28, 16), bytes(16), "progress and required at creation")
        q.write(m, item + 0x24, q.read(m, country + 0x20))
        return 0

    m.stub(0x12B0620, charge)

    def tick_gates():
        # Isolate the tick arithmetic and the two following conditional jumps
        # from unrelated work in CGameState. R13D is preserved across that work.
        state = q.zero(m, 0x20)
        m.uc.reg_write(x.UC_X86_REG_RBX, state)
        q.write(m, state + 8, 1749)
        fourth, daily = [], []
        for tick in range(1750, 1801):
            m.uc.emu_start(m.base + 0xB996F0, m.base + 0xB996F4, count=1)
            require(q.read(m, state + 8), tick, "tick increment")
            m.uc.emu_start(m.base + 0xB99778, m.base + 0xB99798, count=16)
            require(m.uc.reg_read(x.UC_X86_REG_R13D), tick % 10, "tick phase")
            for start, take, skip, visits in (
                    (0xB99AFD, 0xB99B03, 0xB99B1A, fourth),
                    (0xB99B6F, 0xB99B78, 0xB9A131, daily)):
                m.uc.emu_start(m.base + start, m.base + take, count=2)
                end = m.uc.reg_read(x.UC_X86_REG_RIP) - m.base
                if end == take:
                    visits.append(tick)
                else:
                    require(end, skip, "tick branch")
        # Verify the links as static call sites. The omitted work between the
        # predicates and the calls is not part of the isolated execution.
        for site, target in ((0xB99B06, 0xB9C160), (0xB99C5E, 0xB9C3F0),
                             (0xBA1B36, 0x12A7260), (0x12A7276, 0x12A3A50),
                             (0x12A3DC6, q.ROUTINE), (0x12A3E66, q.ROUTINE),
                             (0x12A3F56, q.ROUTINE), (0x12A8696, q.ROUTINE),
                             (0x12A94A6, q.ROUTINE), (0x12A9566, q.ROUTINE)):
            require(m.read(m.base + site, 5), struct.pack("<Bi", 0xE8, target - site - 5),
                    ("call", hex(site)))
        require(fourth, list(range(1754, 1800, 10)), "fourth ticks")
        require(daily, list(range(1750, 1801, 10)), "daily ticks")
        return fourth, daily

    def table(key, record, ident, offset):
        # Keep the actual slot and high generation byte in both references.
        count = (ident & 0xFFFFFF) + 1
        db, rows = q.zero(m, 0x40), q.zero(m, count * 16)
        m.write_u64(m.base + key, db)
        m.write_u64(db + 0x18, rows)
        q.write(m, db + 0x20, count)
        q.write(m, record + offset, ident)
        m.write_u64(rows + 16 * (count - 1) + 8, record)

    def enqueue(queue, buildable):
        # One free slot, previously generation 1. Seed both progress fields
        # with nonzero bytes to check the constructor, 0x12b02a0, clears them.
        state, managers = q.zero(m, 0x750), q.zero(m, 0xD00)
        m.write_u64(m.base + 0x4ACF698, state)
        m.write_u64(state + 0x748, managers)
        manager = managers + 0xB50
        db = manager + 0x98
        m.write_u64(m.base + 0x4ACFBA8, db)
        slot = ITEM & 0xFFFFFF
        pages, page = q.zero(m, 8), q.zero(m, 1024 * 0x78)
        rows = q.zero(m, 16 * (slot + 1))
        item = page + slot * 0x78
        m.write_u64(pages, page)
        m.write_u64(db + 8, pages)
        q.write(m, db + 0x10, 1)
        m.write_u64(db + 0x18, rows)
        q.write(m, db + 0x20, slot + 1)
        q.write(m, db + 0x2C, slot)
        q.write(m, rows + slot * 16, 0xFFFFFF)
        q.write(m, item + 8, ITEM - (1 << 24))
        m.write(item + 0x28, b"\xA5" * 16)
        m.write_u64(manager + 0xD8, q.zero(m, 16))
        q.write(m, manager + 0xE0, 2)
        country, command = q.zero(m, 0x28), q.zero(m, 0x30)
        table(0x4ACE2D0, country, OWNER, 0x20)
        table(0x4ACFBA0, queue, QUEUE, 8)
        m.write_u64(command + 0x20, buildable)
        q.write(m, command + 0x28, OWNER)
        q.write(m, command + 0x2C, QUEUE)
        # CAddBuildableToQueueCommand -> 0x12adf40 -> 0x12adfb0.
        require(m.call(0x182BCF0, [command]), ITEM, "enqueue")
        require(m.read_u64(command + 0x20), 0, "consumed buildable")
        require(m.read_u64(rows + slot * 16 + 8), item, "allocated item")
        require(q.read(m, item + 0x24), OWNER, "owner")
        return item

    def run(count, days, *, disabled=False, slots=1, modifier=0):
        nonlocal options
        m.reset_heap()
        options = q.zero(m, 0x50)
        draws.clear()
        m.write_u64(m.base + seeds.GLOBAL_RANDOM, count | (STREAM << 32))
        q.write(m, m.base + seeds.MIRROR_COUNT, count)
        q.write(m, m.base + seeds.MIRROR_SEED, STREAM)
        kind, buildable = q.zero(m, 0x800), q.zero(m, 0x30)
        planet = q.zero(m, 0x220)
        table(seeds.PLANET_DATABASE, planet, PLANET, 0x10)
        # Base time 90, empty on-queued effect list and no time modifier.
        m.write_u64(kind + 0x340, DURATION * UNIT)
        m.write_u64(buildable, m.base + 0x45C27F8)
        m.write_u64(buildable + 8, kind)
        q.write(m, buildable + 0x18, PLANET)
        if modifier:
            key, amounts = q.zero(m, 4), q.zero(m, 16)
            m.write_u64(m.base + 0x47C7538, q.zero(m, 0x7600))
            q.write(m, key, 0xA9)
            m.write_u64(amounts, modifier)
            m.write_u64(planet + 0x160, key)
            q.write(m, planet + 0x16C, 1)
            m.write_u64(planet + 0x188, amounts)
        queue, result = q.zero(m, 0x60), q.zero(m, 0x20)
        refs, completed = q.zero(m, 8), q.zero(m, 16)
        m.write_u64(queue + 0x20, refs)
        q.write(m, queue + 0x28, 2)
        q.write(m, queue + 0x48, slots)
        m.write(queue + 0x4D, bytes([disabled]))
        m.write_u64(result + 8, completed)
        q.write(m, result + 0x10, 2)

        item = enqueue(queue, buildable)
        after = (count + 1) & 0xFFFFFFFF
        step = 0 if disabled or not slots else UNIT + modifier
        for day in range(days + 1):
            if day:
                m.call(q.ROUTINE, [queue, result])
            require(draws, [word(count, STREAM) & 0x7FFFFFFF], "callback draw")
            require(m.read_u64(m.base + seeds.GLOBAL_RANDOM), after | (STREAM << 32), "rng")
            require(q.read(m, m.base + seeds.MIRROR_COUNT), after, "mirror")
            require(m.read_u64(item + 0x30), DURATION * UNIT, "required")
            progress = q.signed(m.read_u64(item + 0x28))
            require(progress, step * day, ("progress", day))
            done = int(progress >= DURATION * UNIT)
            require(q.read(m, queue + 0x2C), 1 - done, "remaining")
            require(q.read(m, result + 0x14), done, "completed")
            require(m.read(result + 0x18, 1), bytes([done]), "empty")
            if done:
                require(m.read_u64(completed), item, "completed item")
            else:
                require(q.read(m, refs), ITEM, "active item")
        return dict(counter=count, after=after, draw=draws[0], updates=days,
                    progress=progress, done=done)

    options = 0
    try:
        fourth, daily = tick_gates()
        days = {}
        for tick in fourth:
            day = tick // 10
            updates = [t for t in daily if t > tick]
            days[day] = dict(run(COUNTERS[day], len(updates)), command_tick=tick,
                             update_ticks=updates)
        n = COUNTERS[177]
        controls = dict(counter177_two_days=run(n, 2), counter178_three_days=run(COUNTERS[178], 3),
                        disabled=run(n, 3, disabled=True), no_slot=run(n, 3, slots=0),
                        faster=run(n, 3, modifier=25000), slower=run(n, 3, modifier=-25000),
                        complete=run(n, DURATION), wrap=run(0xFFFFFFFF, 3))
        require(m.unhandled, [], "imports")
        for offset in (0x12ADFB0, 0x12B02A0, 0x182A430, 0x2F018C0, 0x182A8E0,
                       q.ROUTINE, 0x12B1040, 0x182A6F0):
            require(m.base + offset in code, True, hex(offset))
        return dict(days=days, controls=controls, unique_pcs=len(code), trace_sha256=trace.hexdigest())
    finally:
        m.elf.stream.close()


def compare(stock, candidate):
    original = replay(stock, ORIGINAL)
    require(replay(candidate, PRODUCT), original, "v30d")
    return dict(stock=ORIGINAL, v30d=PRODUCT, unit=UNIT, seed=STREAM,
                item=ITEM, planet=PLANET, queue=QUEUE, owner=OWNER, **original)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.stock, args.candidate), indent=2))
