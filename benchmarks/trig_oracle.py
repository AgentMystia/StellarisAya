"""Trace Wave to the first POP, return and the full Motion caller."""
from collections import Counter
from copy import deepcopy
import json
from random import Random
from struct import pack

import unicorn as uc

from verification import blocks, motion_parent as parent, motion_replay as replay
from verification.root_flow import require
from . import band_trig as model, band_trig_check as inputs, trig_proof as proof, trig_wave as wave


class Helper:
    def __init__(self, raw, block=None):
        vm = self.vm = blocks.Guest(raw).uc
        at = blocks.B + (wave.ENTRY & -4096)
        vm.mem_map(at, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        vm.mem_write(blocks.B+wave.ENTRY, raw[wave.ENTRY:wave.END])
        if block is not None:
            vm.mem_write(blocks.B+wave.START, block)
        self.end = at+4080
        vm.ctl_set_exits([self.end])
        vm.hook_add(uc.UC_HOOK_CODE, self.instruction)
        vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.memory)
        self.initial = vm.context_save()

    def instruction(self, vm, pc, size, _):
        self.trace.append(pc-blocks.B)
        if pc == blocks.B+proof.POP:
            self.pop = replay.snapshot(vm)

    def memory(self, vm, kind, addr, size, value, _):
        pc = vm.reg_read(blocks.REG["rip"])-blocks.B
        require(not wave.START <= pc < proof.POP and size == 8, "changed memory contract", pc)
        data = blocks.q(value % model.MOD) if kind == uc.UC_MEM_WRITE else bytes(vm.mem_read(addr, size))
        self.data.append((pc, kind, addr, data))

    def run(self, x, slot=blocks.DUMMY):
        self.trace, self.data, self.pop = [], [], None
        vm = self.vm
        vm.context_restore(self.initial)
        vm.mem_write(blocks.SP-64, b"\x55"*56 + blocks.q(self.end))
        vm.mem_write(slot, pack("<q", x))
        rng = Random(27144646+x)
        state = blocks.registers(rng)
        state.update(rsp=blocks.SP-8, rdi=slot)
        state["eflags"] |= rng.getrandbits(16) & 0xcd5
        for key, value in state.items():
            vm.reg_write(blocks.REG[key], value)
        vm.emu_start(blocks.B+wave.ENTRY, 0, count=512)
        require(vm.reg_read(blocks.REG["rip"]) == self.end and self.pop and len(self.data) == 6,
                "different helper return")
        return self.pop, replay.snapshot(vm), tuple(self.data), bytes(vm.mem_read(blocks.SP-64, 64))


def cases():
    values = {model.signed(x+i) for x in (0, 316, 317, model.QUARTER, proof.INNER, proof.LIMIT, model.SIGN)
              for i in range(-6, 7)}
    for k in range(64):
        values.update(model.signed((1 << k)+d) for d in (-1, 0, 1))
    # Exact first integers at which the rounded cubic and quartic leave
    # the bounded arm. Their neighbors include the first fallback input.
    for powers in (2, 3):
        lo, hi = 0, proof.INNER
        while hi-lo > 1:
            mid = (lo+hi)//2
            result = mid
            for _ in range(powers):
                result = result*mid//model.SCALE
            if result <= proof.LIMIT:
                lo = mid
            else:
                hi = mid
        values.update(range(lo-8, hi+9))
    return sorted(values | {model.signed(-x) for x in values})


def cost(raw, block):
    stock, trial = Helper(raw), Helper(raw, block)
    paths = Counter()
    for x in cases():
        require(stock.run(x) == trial.run(x), "pre-POP state, return, access or stack", x)
        kind = ("unchanged" if abs(x)>proof.LIMIT else "large_square" if abs(x)>proof.INNER else
                "direct" if 0 <= x <= model.QUARTER else "general")
        if kind == "unchanged":
            require(stock.trace == trial.trace, "unrelated path")
            continue
        target = {"large_square": wave.SECOND, "direct": wave.EXIT, "general": wave.FOURTH}[kind]
        a, b = stock.trace.index(target), trial.trace.index(target)
        require(stock.trace[a:] == trial.trace[b:], "unexpected continuation", x)
        paths[kind, a, b] += 1
    require(len(paths) == 3 and all(a >= b for _, a, b in paths), "unclassified dynamic cost")
    aliases = 0
    for slot in (blocks.SP-24, blocks.SP-16, blocks.SP-23, blocks.DUMMY+1):
        for value in (0, -1, model.QUARTER, -model.SIGN):
            require(stock.run(value, slot) == trial.run(value, slot), "input alias", slot, value)
            aliases += 1
    return {"samples": len(cases()), "aliases": aliases,
            "costs": {k: dict(stock=a, wave=b, samples=count) for (k, a, b), count in paths.items()}}


def negative(raw, block):
    tests = (
        ("square_shift", "square", 12, 13, 157080),
        ("large_branch", "cube", 20, 0x82, proof.LIMIT),
        ("cube_sign", "cube", 45, 62, -157080),
        ("signed_guard", "select", 57, 0x82, -157080),
        ("live_before_pop", "fourth", 76, 0xdb, 157080),
        ("lost_exchange", "fourth", 77, 0x90, 157080),
        ("fifth_shift", "fifth", 87, 13, 157080),
    )
    results = {}
    stock = Helper(raw)
    for label, stage, pos, value, x in tests:
        mutant = block[:pos]+bytes([value])+block[pos+1:]
        try:
            proof.shape(mutant)
        except ValueError as exc:
            require(exc.args[0] == "Wave operands", "unknown structural rejection")
        else:
            raise ValueError("missed operand", label)
        solver = proof.symbolic(mutant, negative=stage)["queries"][stage]
        trial = Helper(raw, mutant)
        a, b = stock.run(x), trial.run(x)
        differences = {}
        for key, left, right in zip(("pre_pop", "return"), a[:2], b[:2], strict=True):
            differences[key] = [r for r, v, w in zip(blocks.REG, left[0], right[0], strict=True) if v != w]
        require(differences["pre_pop"], "missed negative control", label)
        if label == "live_before_pop":
            require(differences == {"pre_pop": ["rbx"], "return": []}, "incorrect restoration witness")
        results[label] = dict(x=x, pc=hex(wave.START+pos), solver=solver, changed=differences)
    return results


class Effects:
    """Track the pure interval separately, retaining actual data events and both joins."""
    def __init__(self, image, block):
        super().__init__(image, detailed=True)
        self.ops = 0
        if block:
            self.vm.mem_write(blocks.B+wave.START, block)

    def _instruction(self, vm, address, size, data):
        pc = address-blocks.B
        if pc == wave.START:
            require(vm.reg_read(blocks.REG["r8"]) <= model.QUARTER,
                    "unaccounted angle", self.tick, pc)
            self.events.append(("wave", replay.snapshot(vm)))
        if wave.START <= pc < proof.POP:
            self.ops += 1
            return
        if pc == proof.POP:
            self.events.append(("before_pop", replay.snapshot(vm)))
        super()._instruction(vm, address, size, data)

    def _memory(self, vm, kind, address, size, value, data):
        pc = vm.reg_read(blocks.REG["rip"])-blocks.B
        require(not wave.START <= pc < proof.POP, "access before helper rejoin", pc)
        super()._memory(vm, kind, address, size, value, data)


class Full(Effects, replay.Replay):
    pass


class Interleaved(Effects, inputs.TwoReads):
    pass


def complete(sets, images, block, *, injected=False):
    cls = Interleaved if injected else Full
    engines = {(label, altered): cls(raw, block if altered else None)
               for label, raw in images.items() for altered in (False, True)}
    stock = engines["stock", False]
    report = {}
    for group, items in sets.items():
        ticks, events, waves = [], 0, 0
        for sample in items:
            for key, engine in engines.items():
                engine.ops = 0
                observed = engine.run(*sample) if injected else engine.replay_one(sample)
                if engine is stock:
                    reference = observed
                    ticks.append(observed)
                    n = sum(event[0] == "wave" for event in engine.events)
                    require(n == sum(event[0] == "before_pop" for event in engine.events),
                            "incomplete helper")
                    waves += n
                    events += len(engine.events)
                    continue
                diff = parent.first_difference(stock.events, engine.events)
                require(engine.ops == stock.ops - 21*n*int(key[1]), "unexpected helper path", key, group)
                require(observed == reference and diff is None, "changed parent event", group, key, diff)
        report[group] = dict(calls=len(items), events=events, helpers=waves, instructions_saved=waves*21,
                             output=parent.fingerprint(ticks))
    return report


def templates(raw):
    cert = json.loads(inputs.MATH.read_bytes())
    cases = parent.legacy(raw, 512, 9281)
    truth = replay.Replay(raw)
    stable = []
    for index in (1, 6, 14, 19):
        for x, y in inputs.examples(cert):
            if x == y:
                item = deepcopy(cases[index])
                item["input"]["coeff"][2] = x
                item["output"] = truth.replay_one(item, check=False)["output"]
                stable.append(item)
    selected = {"a": (5,), "b": (1, 6, 14, 19), "c": (1, 19)}
    staged = [(cases[i], site, pair) for site, indices in selected.items() for i in indices
              for pair in inputs.examples(cert)]
    require(len(stable) == 160 and len(staged) == 399, "changed B10 or interleaving set")
    return cases, stable, staged


def ordinary(raw):
    cases, stable, staged = templates(raw)
    recorded = inputs.common.recorded_windows(inputs.common.registered("live"))
    groups = {f'tick{header["first"]}': items for ((header, items), _) in recorded}
    require(list(groups) == ["tick31", "tick1801", "tick3451"] and
            all(len(items) == 256 for items in groups.values()), "wrong recorded windows")
    return groups | {"legacy": cases, "stable": stable}, {"interleaved": staged}
