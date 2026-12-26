"""Compose the literal global-flag reader with the linked erase and set helpers.

One other participant may finish an entire update between two reader
instructions. Storage is fixed and has spare capacity. A vector read is
one instruction here, even if Unicorn emits two memory hooks. No claim
about torn loads, permitted game schedules, or how often a race happens.
"""
import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from patcher import ORIGINAL, V13, V17, V18, V19, V20, build
from . import decision_effects_paths as paths, random_event_fixture as sim

GAME = sim.HEAP
TABLE = GAME + 0x290
TRIGGER = GAME + 0x700
DATE = GAME + 0xC0
TARGET = 108
CAPACITY = 16


def seed(g, base):
    g.write(sim.BASE + paths.GAME, sim.q(GAME))
    g.write(TRIGGER, sim.q(sim.BASE + paths.HAS))
    g.write(TRIGGER + 0x210, sim.pack(TARGET))
    g.write(DATE, sim.pack(62808000))
    for col, (address, fmt) in enumerate(((base, "H"), (GAME + 0x5000, "I"), (GAME + 0x6000, "I"))):
        g.write(TABLE + 0x10 + 24 * col, sim.q(address) + sim.pack(CAPACITY, 9))
        g.write(address, struct.pack("<9" + fmt, *range(100, 109)))


def writer(g, base, erase, append):
    """Capture real stores outside the helper stack, including stale slots."""
    seed(g, base)
    stores = []

    def record(vm, kind, address, size, value, _):
        stores.append((address, (value & ((1 << (size*8)) - 1)).to_bytes(size, "little")))

    hook = g.uc.hook_add(uc.UC_HOOK_MEM_WRITE, record, begin=GAME, end=GAME + 0x7000)
    try:
        g.call(0x2EF72E0, TABLE, erase)
        if append:
            g.call(0x2EF7200, TABLE, 900, DATE, 0xffffffff, 0)
    finally:
        g.uc.hook_del(hook)
    assert g.get(TABLE + 0x1c, 4) == (9 if append else 8)
    assert g.get(base + 2 * (erase - 100), 2) == TARGET
    assert g.get(base + 16, 2) == (900 if append else TARGET)
    return stores


def reader(g, base, stores, cut):
    seed(g, base)
    reads = 0
    published = False
    pending = False

    def read(vm, kind, address, size, value, _):
        nonlocal pending
        pending = True

    def step(vm, pc, size, _):
        nonlocal pending, published, reads
        if pending:
            reads += 1
            pending = False
        if reads == cut and not published:
            for address, value in stores:
                vm.mem_write(address, value)
            published = True

    hooks = (g.uc.hook_add(uc.UC_HOOK_MEM_READ, read, begin=base, end=base + 17),
             g.uc.hook_add(uc.UC_HOOK_CODE, step))
    try:
        entry = g.get(sim.BASE + paths.HAS + 0x20) - sim.BASE
        answer = g.call(entry, TRIGGER, 0) & 0xff
    finally:
        for hook in hooks:
            g.uc.hook_del(hook)
    assert answer in (0, 1) and published == (cut <= reads)
    return answer, reads


def outcomes(image, stock):
    paths.writes(image)
    result = {}
    with sim.Guest(image) as guest:
        paths.flag_leaf(image, guest, image is not stock, stock)
        for layout, offset in (("same_page", 14), ("cross_page", 4092)):
            # The full v18 block is aligned when the vector starts at +14.
            base = GAME + 0x2000 + offset
            for label, erase, append in (("remove_last", TARGET, False),
                                         ("move_only", 101, False),
                                         ("move_then_append", 101, True)):
                stores = writer(guest, base, erase, append)
                # Cut zero precedes the length load. The other cuts follow
                # each data read of the uninterrupted execution. In this
                # fixture the first key is unchanged and the old count
                # always leaves the stale last element readable.
                answer, length = reader(guest, base, stores, 100)
                assert answer == 1
                answers = [reader(guest, base, stores, i)[0] for i in range(length + 1)]
                result[f"{layout}/{label}"] = answers
    return result


def compare(stock, products):
    expected = {"stock": ORIGINAL, "v13": V13, "v17": V17, "v18": V18, "v19": V19}
    if "v20" in products:
        expected["v20"] = V20
    images = {"stock": stock, **products}
    assert {k: build.digest(v) for k, v in images.items()} == expected
    cases = {name: outcomes(image, stock) for name, image in images.items()}
    assert cases["stock"] == cases["v13"] == cases["v19"]
    if "v20" in cases:
        assert cases["v20"] == cases["stock"]
    for name, results in cases.items():
        for layout in ("same_page", "cross_page"):
            assert set(results[layout + "/remove_last"]) == {0, 1}
            assert set(results[layout + "/move_only"]) == {1}
            observed = results[layout + "/move_then_append"]
            missed = name != "v18" or layout == "cross_page"
            assert set(observed) == ({0, 1} if missed else {1})
    return dict(images=expected, answers=cases, scope=__doc__.strip())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("game", type=Path)
    parser.add_argument("--v20", action="store_true", help="include the four-way candidate")
    args = parser.parse_args()
    folder = Path(__file__).resolve().parents[1] / "build"
    products = {v: (folder / v / "stellaris").read_bytes() for v in ("v13", "v17", "v18", "v19")}
    if args.v20:
        products["v20"] = (folder / "v20/stellaris").read_bytes()
    print(json.dumps(compare(args.game.read_bytes(), products), indent=1, sort_keys=True))
