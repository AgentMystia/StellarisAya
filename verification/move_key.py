"""Separate ordered reads from block reads at a two-key update.

This synthetic external writer changes one aligned 4- or 8-byte word.
Publication occurs only between reader instructions. No assumption is
made that a writer with this behavior is reachable in the game.
"""
import argparse
import json
from pathlib import Path
from random import Random

from patcher import ORIGINAL, V13, RESEARCH, build
from . import blocks, contracts, scan_interference, search, serial_vectors


def case(machines, site, loop, state, base, n, move):
    needle = (int(loop.key, 0) if loop.key[0].isdigit()
              else state[contracts.register(loop.key)])
    key, other = (blocks.q(i)[:loop.size] for i in (needle, needle ^ 1))
    values = other + other + key + other * (n-3)
    write = key + other if move else other + key
    assert (base + loop.size) % len(write) == 0
    expected = values[:loop.size] + write + values[3*loop.size:]
    state.update({loop.base: base, loop.offset: 0, loop.limit: n*loop.step})
    answers = []
    for pos in (0, 1, 2):
        results = [scan_interference.observe(g, site, state, base, values, pos*loop.size,
                                             write, destination=loop.size) for g in machines]
        assert results[0] == results[1]
        indices = []
        for pc, registers, memory in results:
            assert memory == expected
            cursor, remainder = divmod(registers[loop.offset], loop.step)
            assert not remainder and pc == (loop.miss if cursor == n else loop.hit)
            indices.append(-1 if cursor == n else cursor)
        assert indices[0] == ((1, -1, 2)[pos] if move else 2)
        if indices[-1] == indices[0]:
            assert results[-1] == results[0]
        answers.append((indices[0], indices[-1]))
    return answers


def compare(stock, ordered, candidate, *, version="v19"):
    images = stock, ordered, candidate
    assert tuple(map(build.digest, images)) == (ORIGINAL, V13, RESEARCH[version])
    sites = build.PRECISE_SCANS
    machines = [serial_vectors.guest(image, sites) for image in images]
    rng = Random(27144646)
    page = blocks.END - 4096
    groups = {"same_observations": [], "lost_miss": []}
    for name, site in sorted(sites.items()):
        loop = search.verify(serial_vectors.dis, stock, candidate, site, precise=True)
        assert not search.verify(serial_vectors.dis, stock, ordered, site, precise=True).simd
        state = blocks.registers(rng)
        # Element 1 begins on a 16-byte boundary. For the cross-page
        # control the probe is on the previous, also readable, page.
        for offset, n, move in ((0, 9, True), (16, 8, True), (16, 9, False)):
            base = page + offset - loop.size
            control = case(machines, site, loop, state, base, n, move)
            assert all(a == b for a, b in control), (name, control)
        pairs = case(machines, site, loop, state, page + 16 - loop.size, 9, True)
        expected = [(1, 1), (-1, 2 if loop.simd else -1), (2, 2)]
        assert pairs == expected, (name, pairs)
        groups["lost_miss" if loop.simd else "same_observations"].append(name)
    assert set(groups["lost_miss"]) == contracts.simd_sites(version)
    indices = dict(stock=[1, -1, 2], ordered=[1, -1, 2], scalar=[1, -1, 2])
    if groups["lost_miss"]:
        indices["simd"] = [1, 2, 2]
    return dict(stock=ORIGINAL, ordered=V13, candidate=RESEARCH[version], scope=__doc__.strip(),
                cuts_after=[0, 1, 2], same_page=indices, sites=groups,
                controls=["cross_page", "below_threshold", "unchanged_word"],
                trials_per_image=12*len(sites))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("game", type=Path)
    parser.add_argument("--version", choices=("v19", "v20"), default="v19")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1] / "build"
    report = compare(args.game.read_bytes(), (root / "v13/stellaris").read_bytes(),
                     (root / args.version / "stellaris").read_bytes(), version=args.version)
    print(json.dumps(report, indent=1, sort_keys=True))
