"""Replay the global-flag predicate on name sequences from local saves.

The literal-key path uses only 16-bit equality. Relabel all distinct
serialized names injectively, preserving order and multiplicity. This
tests the real predicate and its getter, not the game's deserializer.
"""
import argparse
import json
from pathlib import Path
import struct

from unicorn import x86_const as reg

from benchmarks.snapshots import digest, indexed, read_save
from patcher import ORIGINAL, RELEASE, V17, V18, V19, V20
from . import decision_effects_paths as paths, random_event_fixture as sim


def encode(rows):
    names = sorted(set().union(*(s.flags for s in rows)))
    if len(names) >= 65536:
        raise ValueError("no spare 16-bit miss key")
    ids = {name: i for i, name in enumerate(names, 1)}
    queries = range(len(names) + 1)
    return [tuple(ids[k] for k in s.flags) for s in rows], queries


def run(stock, image, tables, queries):
    with sim.Guest(image) as guest:
        paths.flag_leaf(image, guest, image is not stock, stock)
        game = guest.alloc(0x300)
        guest.write(sim.BASE + paths.GAME, sim.q(game))
        trigger = guest.alloc(0x238)
        guest.write(trigger, sim.q(sim.BASE + paths.HAS))
        entry = guest.get(sim.BASE + paths.HAS + 0x20) - sim.BASE
        indices = []

        def observe(vm, pc, size, _):
            indices.append(-1 if pc == sim.BASE + 0x2D7F2FF else vm.reg_read(reg.UC_X86_REG_EAX))

        for pc in (0x2D7F2FF, 0x2D7F307):
            guest.watch(pc, observe)

        traces = []
        for keys in tables:
            length = len(keys)
            raw = struct.pack(f"<{length}H", *keys)
            page = (guest.alloc(0x3000) + 4095) & -4096
            answers = []
            for address in (page, page + 4094):
                guest.write(address, raw)
                guest.write(game + 0x2A0, struct.pack("<QII", address, length, length))
                for key in queries:
                    guest.write(trigger + 0x210, struct.pack("<H", key))
                    indices.clear()
                    result = guest.call(entry, trigger, 0) & 0xff
                    expected = keys.index(key) if key in keys else -1
                    if indices != [expected] or result != int(expected >= 0):
                        raise AssertionError((length, key, expected, indices, result))
                    answers.append((indices[0], result))
                if bytes(guest.uc.mem_read(address, len(raw))) != raw:
                    raise AssertionError("flag vector changed")
            traces.append(answers)
        return traces


def replay(stock, products, rows):
    images = dict(stock=stock, **products)
    identities = {k: digest(v) for k, v in images.items()}
    expected = dict(stock=ORIGINAL, v9=RELEASE, v17=V17, v18=V18)
    if "v19" in products:
        expected["v19"] = V19
    if "v20" in products:
        expected["v20"] = V20
    if identities != expected:
        raise ValueError("unexpected input images")
    tables, queries = encode(rows)
    reference = run(stock, stock, tables, queries)
    for name, image in products.items():
        if run(stock, image, tables, queries) != reference:
            raise AssertionError(name)
    cases = []
    for row, trace in zip(rows, reference, strict=True):
        cases.append(dict(input=row.summary(), calls=len(trace), hits=sum(v for _, v in trace),
                          trace_sha256=digest(json.dumps(trace, separators=(",", ":")).encode())))
    return dict(images=identities, queries=len(queries), cases=cases,
                calls_per_image=sum(case["calls"] for case in cases), scope=__doc__.strip())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("game", type=Path)
    parser.add_argument("saves", type=Path)
    parser.add_argument("--extra", type=Path, action="append", default=[])
    parser.add_argument("--v19", action="store_true", help="include the ordered flag reader")
    parser.add_argument("--v20", action="store_true", help="include v19 and the four-way candidate")
    args = parser.parse_args()
    folder = Path(__file__).resolve().parents[1] / "build"
    versions = ["v9", "v17", "v18"]
    if args.v19 or args.v20:
        versions.append("v19")
    if args.v20:
        versions.append("v20")
    products = {v: (folder / v / "stellaris").read_bytes() for v in versions}
    rows = [*indexed(args.saves), *map(read_save, args.extra)]
    print(json.dumps(replay(args.game.read_bytes(), products, rows), indent=1, sort_keys=True))
