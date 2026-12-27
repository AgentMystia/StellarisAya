"""Observe every Motion call, the A/B/C/D/E joins, both angle loads and the Wave cut."""
from collections import Counter
from hashlib import sha256
import json
from math import isqrt

from verification import blocks, motion_parent as parent, motion_replay as reader, movement
from verification import mutation_refinement_roots as roots
from verification.root_flow import require
from . import band_trig as math, band_trig_check as angles, trig_fourth as d, trig_oracle as helpers
from . import trig_routes_check as previous


GATES = angles.GATES | {"d": previous.GATE_D}


def terminal(before, after, n):
    """D ends immediately before TEST. Check the final CMP, including AF."""
    root = isqrt(n)
    expected = before | dict(rsi=root, rip=blocks.B+d.END_D)
    if n < 2:
        flags = roots.compare_flags(n, 2)
    else:
        total = root + n//root
        expected.update(rax=total, rdx=total//2)
        flags = roots.compare_flags(total//2, root)
    expected["eflags"] = (before["eflags"] & ~roots.STATUS) | flags
    require(after == expected, "different D terminal", n, [k for k in expected if expected[k] != after[k]])


class Complete(helpers.Effects, previous.Five):
    """Reuse the unchanged controls for A/B/C/E. D's old loop is optional only in-band."""
    def __init__(self, raw, role, block):
        super().__init__(raw, block if role == "W" else None)
        self.pilot = role in ("D", "W")

    def _instruction(self, vm, address, size, data):
        pc = address-blocks.B
        if self.inject:
            self.supply(vm, pc, size)
        if pc == d.START_D:
            require(self.current is self.d_state is None, "overlapping D")
            state = self.d_state = {k: vm.reg_read(r) for k, r in blocks.REG.items()}
            n = state["rdi"]
            require(0 < n == state["rbp"]**2 % math.MOD + state["rcx"]**2 % math.MOD and
                    state["rax"] == state["rbp"]**2 % math.MOD and
                    state["rbx"] == (-state["rbp"]) % math.MOD, "unexpected D components")
            self.snapshots.append(("d", "before", reader.snapshot(vm)))
            self.events.append(self.snapshots[-1])
        if self.d_state is None:
            return super()._instruction(vm, address, size, data)
        if pc == d.END_D:
            n = self.d_state["rdi"]
            terminal(self.d_state, {k: vm.reg_read(r) for k, r in blocks.REG.items()}, n)
            inside = d.LO <= n < d.STOP
            narrow, wide = self.d_divisions
            require(self.d_jump == int(self.pilot and n >= 2) and
                    (narrow+wide == 0) == (n < 2 or self.pilot and inside), "D divider branch", n)
            self.snapshots.append(("d", "after", reader.snapshot(vm)))
            self.events.append(self.snapshots[-1])
            self.events_five.append(("d", n, narrow, wide))
            self.d_state = None
            return reader.Replay._instruction(self, vm, address, size, data)
        self.d_jump += pc == d.HELPER
        self.d_ops += 1
        op = self.code[pc:pc+size]
        for width, encoded in enumerate((b"\xf7\xf6", b"\x48\xf7\xfe")):
            if op == encoded:
                self.d_divisions[width] += 1
                self.d_history.append((pc, width, reader.snapshot(vm)))

    def _memory(self, vm, kind, address, size, value, data):
        require(self.d_state is None, "memory access in D")
        super()._memory(vm, kind, address, size, value, data)

    def supply(self, vm, pc, size):
        if self.pending is not None:
            old, next_pc = self.pending
            require(pc == next_pc, "interrupted angle load")
            vm.mem_write(self.ptr, old)
            self.pending = None
        if pc == GATES[self.site]:
            require(self.i is None, "duplicate angle pair")
            self.i = 0
        if self.i in (0, 1) and pc in angles.INPUT:
            require(pc == angles.INPUT[self.i] and vm.reg_read(blocks.REG["rdi"]) == self.ptr,
                    "different helper ordering")
            self.pending = bytes(vm.mem_read(self.ptr, 8)), pc+size
            vm.mem_write(self.ptr, blocks.q(self.values[self.i] % math.MOD))
            self.i += 1

    def execute(self, item, site=None, values=None):
        self.d_state = None
        self.d_jump = self.d_ops = self.ops = 0
        self.d_divisions = [0, 0]
        self.d_history = []
        self.inject = values is not None
        if self.inject:
            self.site, self.values = site, values
            self.ptr = movement.OBJECT+0xb10 if site == "b" else movement.ANGLE
            self.pending = self.i = None
        result = self.run(item, reference=self.inject)
        require(self.d_state is None, "unterminated D")
        if self.inject:
            require(self.pending is None and self.i == 2, "incomplete synthetic pair")
            loads = [(e[1], e[2], e[3], int.from_bytes(e[4], "little", signed=True))
                     for e in self.events if e[0] == "read" and e[1] in angles.INPUT and e[2] == self.ptr]
            require(loads == [(pc, self.ptr, 8, word) for pc, word in zip(angles.INPUT, values, strict=True)],
                    "independent read observations")
            n = math.pair(*values)
            require([x[1] for x in self.events_five if x[0] == site] == ([n] if n else []),
                    "unexpected synthetic inputs", site, values)
        return result


def four(engines, label, items, *, staged=False):
    histories, outcomes, native = [], [], []
    old = engines["O"]
    distribution, d_ops = Counter(), Counter()
    costs = {k: {key: Counter() for key in "abcde"} for k in engines}
    event_count = helpers_seen = 0
    observed = sha256()
    for index, sample in enumerate(items):
        item, site, values = sample if staged else (sample, None, None)
        reference = old.execute(item, site, values)
        seq = [(k, n) for k, n, _, _ in old.events_five]
        path = "".join(k for k, _ in seq)
        distribution[path or "bypass"] += 1
        visits = sum(x[0] == "wave" for x in old.events)
        require(visits == sum(x[0] == "before_pop" for x in old.events), "unmatched helper entry")
        histories.append((item["tick"], seq, reference["output"]))
        outcomes.append(reference)
        observed.update(repr(old.snapshots).encode("ascii"))
        observed.update(repr(old.events).encode("ascii"))
        helpers_seen += visits
        event_count += len(old.events)
        if staged:
            reads = [(e[1], int.from_bytes(e[4], "little", signed=True))
                     for e in old.events if e[0] == "read" and e[1] in angles.INPUT]
            require(len(reads) in (2, 4) and [e[0] for e in reads] == list(angles.INPUT)*(len(reads)//2),
                    "incomplete native angle sequence")
            native.append((item | dict(output=reference["output"], route=reference["route"]),
                           tuple(e[1] for e in reads)))
        for role, trial in engines.items():
            if trial is not old:
                got = trial.execute(item, site, values)
                difference = parent.first_difference(old.events, trial.events)
                require(got == reference and difference is None and trial.snapshots == old.snapshots and
                        seq == [(k, n) for k, n, _, _ in trial.events_five],
                        "Motion mismatch", label, index, role, difference)
                require(trial.ops == old.ops-21*visits*(role == "W"), "unexpected Wave path", label, index)
            d_ops[role] += trial.d_ops
            for key, n, narrow, wide in trial.events_five:
                totals = costs[role][key]
                totals["calls"] += 1
                totals["narrow"] += narrow
                totals["wide"] += wide
                if key == "d":
                    totals["small" if n < 2 else "hit" if d.LO <= n < d.STOP else "miss"] += 1
        require(engines["W"].events_five == engines["D"].events_five and
                [v for v in engines["D"].events_five if v[0] != "d"] ==
                [v for v in engines["R"].events_five if v[0] != "d"],
                "unexpected change outside D", label, index)
        if path == "d":
            n = seq[0][1]
            hit = d.LO <= n < d.STOP
            require(engines["R"].d_ops == old.d_ops and engines["W"].d_ops == engines["D"].d_ops,
                    "independent interval")
            require(engines["R"].d_history == old.d_history and
                    engines["W"].d_history == engines["D"].d_history == ([] if hit else old.d_history),
                    "D division PC or state", label, index)
            if hit:
                require(engines["D"].d_ops < old.d_ops, "no bounded saving")
            else:
                require(engines["D"].d_ops == old.d_ops+4*(n >= 2), "different fallback")
    result = dict(calls=len(items), visits=distribution, events=event_count, helpers=helpers_seen,
                  d_ops=d_ops, divisions=costs, inputs=parent.fingerprint(items),
                  ordered=parent.fingerprint(histories), outputs=parent.fingerprint(outcomes),
                  state=observed.hexdigest())
    return result, native


def verify(images, block, inputs, staged, edges):
    earlier = json.loads(previous.PROOF.read_bytes())["groups"]
    wave = json.loads(d.compat.previous.PROOF.read_bytes())
    engines = {key: Complete(images[role], key, block) for key, role in d.IMAGES.items()}
    result = {}
    for label, cases in inputs.items():
        item, _ = four(engines, label, cases)
        if label in earlier:
            require(item["ordered"] == earlier[label]["observed"] and item["visits"] == earlier[label]["visits"],
                    "original five-site order", label)
        if label in wave["parent"]:
            require(item["outputs"] == wave["parent"][label]["output"] and
                    item["helpers"] == wave["parent"][label]["helpers"], "previous Wave calls", label)
        result[label] = item
    result["interleaved"], abc = four(engines, "interleaved", staged, staged=True)
    require(result["interleaved"]["outputs"] == wave["synthetic"]["interleaved"]["output"],
            "different 399 synthetic calls")
    probes = [(inputs["legacy"][0], "d", pair) for pair in d.pairs(edges)]
    result["independent_d"], native = four(engines, "independent_d", probes, staged=True)
    return result, dict(interleaved=abc, independent_d=native)
