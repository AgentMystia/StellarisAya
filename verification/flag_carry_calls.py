"""Re-extract the measured country predicate and replay the complete linked calls."""
from io import BytesIO
import json
import struct
import subprocess
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from benchmarks import flag_country as country, flag_threshold_carry as records
from benchmarks import motion_parent as motion, trig_fourth2 as fourth, trig_fourth2_trace as states
from benchmarks import trig_fourth_native as native
from patcher import build
from patcher.flag_carry_product import START, HELPER, POP
from . import flag_cut as cut, flag_page, save_flags, flag_threshold_carry as trial
from . import random_event_fixture as sim, decision_effects_paths as paths
from .flag_threshold import HIT, RESTORE, rem, signed
from .root_flow import require


def original_dispatch(g):
    for off, target in ((0x10, 0x1248f30), (0x20, START), (0x78, 0x2d95130),
                        (0xc0, 0x1249a50), (0x100, 0x2d95140)):
        require(g.get(sim.BASE+paths.HAS+off) == sim.BASE+target, "changed global dispatch")


def global_queries(image, tables, queries):
    # Observe the shared original POP rather than MISS. At MISS the new
    # code is still deciding whether it must continue with another key.
    with sim.Guest(image) as g:
        original_dispatch(g)
        game, trigger = g.alloc(0x300), g.alloc(0x238)
        g.write(sim.BASE+paths.GAME, sim.q(game))
        g.write(trigger, sim.q(sim.BASE+paths.HAS))
        indices = []
        def observe(vm, pc, size, _):
            indices.append(-1 if pc == sim.BASE+POP else vm.reg_read(sim.X.UC_X86_REG_EAX))
        for pc in (POP, HIT):
            g.watch(pc, observe)
        results = []
        for keys in tables:
            raw = struct.pack(f"<{len(keys)}H", *keys)
            page = (g.alloc(0x3000)+4095) & -4096
            answers = []
            for address in (page, page+4094):
                g.write(address, raw)
                g.write(game+0x2a0, struct.pack("<QII", address, len(keys), len(keys)))
                for key in queries:
                    g.write(trigger+0x210, struct.pack("<H", key))
                    indices.clear()
                    value = g.call(START, trigger, 0)
                    where = keys.index(key) if key in keys else -1
                    require(indices == [where] and value == (0 if where < 0 else (where & ~255) | 1),
                            "first global match", where, value)
                    answers.append((where, value))
                require(bytes(g.uc.mem_read(address, len(raw))) == raw, "read modified table")
            results.append(answers)
    return results


def updates(image):
    paths.writes(image)
    history = {}
    with sim.Guest(image) as g:
        original_dispatch(g)
        for label, offset in (("same_page", 14), ("cross_page", 4092)):
            base = cut.GAME+0x2000+offset
            for name, erase, append in (("remove_last", cut.TARGET, False), ("move_only", 101, False),
                                        ("move_then_append", 101, True)):
                stores = cut.writer(g, base, erase, append)
                answer, length = cut.reader(g, base, stores, 100)
                require(answer == 1 and length == 9, "unexpected stable read")
                history[label+"/"+name] = [cut.reader(g, base, stores, n) for n in range(length+1)]
    return history


def saves(stock, image, live):
    rows = flag_page.saved(live)
    tables, queries = save_flags.encode(rows)
    ordinary = save_flags.run(stock, stock, tables, queries)
    require(global_queries(image, tables, queries) == ordinary, "saved table answers")
    observed = updates(stock)
    require(observed == updates(image), "different update interleaving")
    prior = json.loads(trial.CERT.with_name("flag-page.json").read_bytes())["reference"]
    require([flag_page.digest(group) for group in ordinary] == [r["answers"] for r in prior["saves"]] and
            {key: [answer for answer, n in group] for key, group in observed.items()} == prior["updates"],
            "different stock observation")
    return dict(lengths=list(map(len, tables)), keys=len(queries), calls=sum(map(len, ordinary)),
                updates=sum(map(len, observed.values())), results=flag_page.digest(ordinary),
                interleaved=flag_page.digest(observed))


def linked(folder, stock, image, live):
    previous = json.loads(records.RESULT.read_bytes())
    records.validate(previous)
    header, rows = country.source.header(country.select(live))
    require(rows == previous["records"] and build.digest(header) ==
            json.loads(country.PLAN.with_name("flag-country.json").read_bytes())["header"], "different workload")
    (folder/"recorded.inc").write_bytes(header)
    for mode, check in (("test", "1"), ("trial", "0")):
        subprocess.run(["gcc", "-c", "-ffreestanding", "-fno-pic", "-fno-builtin", "-fno-stack-protector",
                        "-fno-tree-loop-distribute-patterns", "-Wall", "-Wextra", "-Werror", "-O2", "-I.",
                        "-DCOUNTRY=1", "-DCHECK_ONLY="+check, country.driver.MAIN, "-o", mode+".o"],
                       cwd=folder, check=True)
    template = country.slices(stock, "O")
    reports = {}
    for key, data in (("O", stock), ("CB", image)):
        elf = ELFFile(BytesIO(data))
        parts = {}
        for name, (pc, raw, flags) in template.items():
            size = len(raw)
            owner, = (seg for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD" and
                      seg["p_vaddr"] <= pc < pc+size <= seg["p_vaddr"]+seg["p_memsz"])
            require(owner["p_flags"] == flags, "country segment", name)
            if flags == 6:
                require(pc in (country.DATABASE, country.FALLBACK) and raw == bytes(8), "country slot")
                material = raw  # The driver supplies both writable database pointers, including BSS.
            else:
                off, = elf.address_offsets(pc, size)
                material = data[off:off+size]
            parts[name] = pc, material, flags
        if key == "CB":
            off, = elf.address_offsets(HELPER, trial.WIDTH)
            parts["scan"] = (HELPER, data[off:off+trial.WIDTH], 5)
        country.compile_sections(folder, parts)
        report = reports[key] = {}
        known = previous["programs"][key]
        for mode in ("test", "trial"):
            subprocess.run(["ld", "--build-id=none", "-T", "layout.ld", "units.o", mode+".o", "-o", "assembled"],
                           cwd=folder, check=True)
            file = folder/"assembled"
            payload = file.read_bytes()
            require(country.linked(payload, parts, key) == known["pieces"], "different guest sections")
            report[mode] = build.digest(payload)
            require(report[mode] == known[mode], "not the timed program", key, mode, report[mode])
            if mode == "test":
                calls = country.driver.collect(file, report[mode], rows, True)
                require(len(calls) == 78 and not any(calls), "unexpected timed calls")
    return dict(series=len(rows), queries=sum(r["calls"] for r in rows), programs=reports,
                measured=build.digest(records.RESULT.read_bytes()), header=build.digest(header))


def movement(folder, path, stock, prior):
    additions = native.additions("R") | {fourth.d.HELPER: states.STOP-fourth.d.HELPER}
    program = motion.compile_fixture(folder, path, additions)
    expected = prior["fixture"]
    require(program == expected["regular"] | dict(image_sha256=build.digest(path.read_bytes())),
            "changed M fixture")
    cases, _ = fourth.d.ordinary(stock)
    corpus = motion.corpus(cases, 1)
    checked = motion.run_one(folder/"motion", corpus)
    require(all(r["ns"] == 0 and r["calls"] == len(cases[k]) for k, r in checked.items()) and
            motion.sha(corpus.payload) == expected["payload"] and motion.sha(corpus.outputs) == expected["outputs"],
            "M observations")
    return dict(calls=sum(map(len, cases.values())), program=program["binary_sha256"], output=expected["outputs"])


def reads(folder, stock, image, z8, cert):
    require(trial.first.prefix(image, "LC") == cert["proof"] and
            trial.first.inherit(stock, z8, image, "LC") == cert["link"], "changed loop proof")
    wrong = image[:POP-2]+b"\x77"+image[POP-1:]
    a, b, c = (rem.probe(program, 257, 1) for program in (stock, image, wrong))
    require(a == b and a[0] is None and c[0] == POP and c[2]["rax"] == 0xffffff00 and
            trial.first.prefix(wrong, "LC", True)["queries"]["visible"] == cert["wrong"]["query"],
            "lost linked borrow counterexample")
    with patch.object(rem.native, "SOURCE", signed.SOURCE):
        baseline, _ = rem.native.process(folder/"fault-stock", stock, 0)
        with patch.object(rem.native, "HEAD", RESTORE):
            other, signals = rem.native.process(folder/"fault-cb", image, trial.WIDTH)
    require(baseline == other and len(baseline) == 10720 and signals == cert["signals"], "signal mismatch")
    exits = rem.exits(folder/"clearing", image, trial.WIDTH)
    events = rem.events(stock, image)
    require(exits == cert["exits"] and events == cert["events"], "different read or exit")
    return dict(faults=len(other), signals=signals, exits=exits, events=events, control=cert["wrong"])


def paired_country(stock, image, live):
    """Keep the old fixture's original observations. Compare CB at both common exits."""
    import sys
    import unicorn as uc
    from . import blocks, motion_replay

    external = trial.CERT.parents[2]/"static-recompile/verification"
    with patch.object(sys, "path", [str(external), *sys.path]):
        import flag_country_replay as previous
    require(str(external/"flag_country_replay.py") == previous.__file__, "country reader")
    prior = json.loads(country.REPLAY.read_bytes())
    table = previous.aliases(stock)
    require(table == previous.aliases(image), "country aliases")

    class Pair(previous.Replay):
        def __init__(self, other):
            self.other = other
            super().__init__(stock)
            self.other_events = []
            self.cuts = ([], [])
            other.hooks.append(other.uc.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE,
                lambda vm, k, addr, n, value, _: self.other_events.append((k, addr, n))))
            for g, log in zip((self, other), self.cuts, strict=True):
                for pc in (previous.ENTRY, HIT, POP):
                    g.watch(pc, lambda vm, addr, size, _, log=log: log.append(motion_replay.snapshot(vm)))

        def write(self, addr, raw):
            # Replay.execute prepares the trigger, scope, table and stack once for both guests.
            self.other.write(addr, raw)
            super().write(addr, raw)

        def run(self, start, stop):
            other = self.other
            self.other_events.clear()
            for log in self.cuts:
                log.clear()
            other.uc.context_restore(other.old)
            for reg in blocks.REG.values():
                other.uc.reg_write(reg, self.uc.reg_read(reg))
            super().run(start, stop)
            other.run(start, stop)
            require(self.events == self.other_events and not other.imports and
                    len(self.cuts[0]) == 2 and self.cuts[0] == self.cuts[1] and
                    motion_replay.snapshot(self.uc) == motion_replay.snapshot(other.uc) and
                    self.uc.mem_read(previous.SP-56, 64) == other.uc.mem_read(previous.SP-56, 64),
                    "different country history", hex(start))

    with sim.Guest(image) as other, Pair(other) as pair:
        observations = dict(controls=previous.controls(pair), histories={})
        for tag in previous.COUNTRY:
            directory = live/tag
            require(build.digest((directory/"home/flag-country.jsonl").read_bytes()) == prior["observations"][tag],
                    "changed sample", tag)
            groups = previous.read_dispatch(directory, table, country=True)
            limit = previous.capture.LIMIT
            observations["histories"][tag] = dict(
                windows=[previous.replay(pair, rows[:limit]) for rows in groups],
                extension=previous.replay(pair, groups[0][limit:]))
    require(observations == prior["per_program"], "independent original replay")
    rows = [part for group in observations["histories"].values()
            for segment in group["windows"]+[group["extension"]] for part in segment.values()]
    return dict(reader=build.digest((external/"flag_country_replay.py").read_bytes()), aliases=len(table),
                controls=sum(r["calls"] for r in observations["controls"].values()),
                original=build.digest(country.REPLAY.read_bytes()), comparisons=flag_page.digest(observations),
                **{key:sum(r[key] for r in rows) for key in ("calls", "reads", "hits", "events")})
