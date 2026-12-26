"""One write after a chosen lane's first load in a decoded search.

The hook runs *before the next instruction*, so the first read has
completed, including both halves of a MOVDQU. The same event rule applies
to the stock CMP. These are conditional litmus tests, not evidence that
game threads race or that a particular scheduler reaches this history.
"""
from random import Random

import unicorn as uc

from patcher import ORIGINAL, V17, V18, V19, V20, build
from . import blocks, contracts, search, serial_vectors


def observe(machine, site, state, base, values, cut, replacement, *, destination=None):
    """Publish replacement after the first read containing byte offset cut."""
    _, entry, _, hit, miss = site
    machine.enter = blocks.B + entry
    machine.exits = [blocks.B + pc for pc in (hit, miss)]
    machine.uc.ctl_set_exits(machine.exits)
    target = base + cut
    address = target if destination is None else base + destination
    written = False

    def after_read(vm, pc, size, _):
        nonlocal written
        if not written and any(addr <= target < addr + n for _, addr, n in machine.trace):
            vm.mem_write(address, replacement)
            written = True

    hook = machine.uc.hook_add(uc.UC_HOOK_CODE, after_read)
    try:
        exit_pc, reads, registers = serial_vectors.run(machine, state, base, values)
    finally:
        machine.uc.hook_del(hook)
    assert written and all(kind == uc.UC_MEM_READ for kind, _, _ in reads)
    memory = bytes(machine.uc.mem_read(base, len(values)))
    live = {k: v for k, v in registers.items() if k not in contracts.SERIAL_SCRATCH}
    return exit_pc, live, memory


def compare(stock, previous, candidate=None):
    """Insert at the missed probe, or erase a hit before a possible re-read."""
    assert (build.digest(stock), build.digest(previous)) == (ORIGINAL, V17)
    assert candidate is None or build.digest(candidate) in (V18, V19, V20)
    images = (stock, previous) if candidate is None else (stock, previous, candidate)
    scans = {name: build.PRECISE_SCANS[name] for name in sorted(contracts.SERIAL_SIMD)}
    machines = [serial_vectors.guest(image, scans) for image in images]
    rng = Random(27144646)
    base = blocks.END - 4096
    results = {}
    for name, site in scans.items():
        loop = search.verify(serial_vectors.dis, stock, previous, site, precise=True)
        assert loop.simd
        state = blocks.registers(rng)
        needle = (int(loop.key, 16) if loop.key.startswith("0x")
                  else state[contracts.register(loop.key)])
        key, other = (blocks.q(value)[:loop.size] for value in (needle, needle ^ 1))
        counts = dict(controls=0, changed_exit=0, changed_flags=0)
        for n in (7, 8, 9, 16, 17):
            state.update({loop.base: base, loop.offset: 0, loop.limit: n * loop.step})
            for lane, erase in ((0, False), (3, True)):
                values = [other] * n
                values[lane] = key if erase else other
                for change in (False, True):
                    replacement = (other if erase else key) if change else values[lane]
                    ref, old, *actual = [
                        observe(g, site, state, base, b"".join(values), lane * loop.size, replacement)
                        for g in machines
                    ]
                    assert ref[0] == (loop.hit if erase else loop.miss)
                    assert ref[1][loop.offset] == (lane if erase else n) * loop.step
                    assert old[2] == ref[2]
                    if not change or n < 8:
                        assert old == ref
                        counts["controls"] += 1
                    elif erase:
                        assert old[0] == ref[0]
                        assert {k for k in ref[1] if old[1][k] != ref[1][k]} == {"eflags"}
                        assert ref[1]["eflags"] & 0x40 and not old[1]["eflags"] & 0x40
                        counts["changed_flags"] += 1
                    else:
                        assert old[0] == loop.hit and old[1][loop.offset] == 0
                        counts["changed_exit"] += 1
                    if actual:
                        assert actual == [ref], (name, n, lane, change)
        results[name] = counts
    return results
