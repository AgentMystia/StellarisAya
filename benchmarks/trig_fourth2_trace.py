"""Use D2's actual positive DIV instructions and preserve the archived five-site contract."""
from collections import Counter
from hashlib import sha256

from verification import blocks, motion_parent as parent, motion_replay as reader
from verification import mutation_refinement_roots as roots
from verification.root_flow import require
from . import trig_fourth as d, trig_fourth_trace as old


DIV32, DIV64 = d.HELPER+13, d.HELPER+69
OLD32, OLD64 = 0x1c2ba40, 0x1c2ba15
CUT, STOP = d.START_D+10, d.HELPER+149
IMAGES = dict(O="stock", R="v25ra", D="v27dc", W="v27dc")


class D2(old.Complete):
    """A/B/C/E and both D joins are unchanged. Only D's interior is different."""
    def _instruction(self, vm, address, size, data):
        pc = address-blocks.B
        if pc == d.START_D:
            x, y = (d.math.signed(vm.reg_read(blocks.REG[r])) for r in ("rbp", "rcx"))
            require(max(abs(x), abs(y)) <= 100453 and
                    1 <= x*x+y*y == vm.reg_read(blocks.REG["rdi"]) <= 2*100453**2,
                    "D2 parent components", self.tick)
        if self.d_state is None or pc == d.END_D:
            return super()._instruction(vm, address, size, data)
        require(not self.inject or self.pending is None, "unfinished angle read")
        self.d_jump += pc == d.HELPER
        self.d_ops += 1
        op = self.code[pc:pc+size]
        require(op != b"\x48\xf7\xfe", "unreachable signed division", self.tick)
        for width, encoded in enumerate((b"\xf7\xf6", b"\x48\xf7\xf6")):
            if op == encoded:
                require(pc == (DIV32, DIV64)[width], "different D2 division address")
                self.d_divisions[width] += 1
                self.d_history.append((pc, width, reader.snapshot(vm)))


def iterations(n):
    """All component squares together are strictly below 2^35."""
    require(1 <= n < 1 << 35, "outside D's full decoded input bound")
    if n == 1:
        return []
    result = []
    y = n//2
    while True:
        result.append(y)
        z = (y+n//y)//2
        if z >= y:
            return result
        y = z


def cost(n, steps):
    if n == 1:
        return 3, 3
    if n < 1 << 32:
        return 5+16*steps, 6+10*steps
    require(steps >= 2, "unexpected wide exit")
    return 5+15*steps, (30 if d.LO <= n < d.STOP else 13+9*steps)


def check_division(original, trial, n, divisor, flags):
    wide = int(n >= 1 << 32)
    left, right = [], []
    for row, pcs, states in ((original, (OLD32, OLD64), left), (trial, (DIV32, DIV64), right)):
        pc, width, (registers, xmm, mxcsr) = row
        regs = dict(zip(blocks.REG, registers, strict=True))
        require(pc == pcs[wide] and width == wide and regs.pop("rip") == blocks.B+pc and
                regs["rsi"] == divisor and regs["rax"] == regs["rdi"] == n and regs["rdx"] == 0,
                "unexpected dividend, divisor, width or PC")
        states.extend((regs, xmm, mxcsr))
    # The old wide arm reaches IDIV after SHR; the new reaches DIV after XOR.
    # The six arithmetic bits are not inputs to either operation.
    old_flags, new_flags = (x[0].pop("eflags") for x in (left, right))
    require(left == right and not ((old_flags ^ new_flags) & ~roots.STATUS),
            "different live state before division")
    flags[f"{32 << wide} {old_flags & roots.STATUS:#x}/{new_flags & roots.STATUS:#x}"] += 1


def group(engines, name, samples, previous, *, staged=False):
    original, ra, second, combined = engines.values()
    observed = sha256()
    cases, flags = [], Counter()
    per_case = []
    totals = {kind: Counter() for kind in ("small", "narrow", "bounded", "wide")}
    result = []
    for i, value in enumerate(samples):
        item, site, pair = value if staged else (value, None, None)
        expected = original.execute(item, site, pair)
        helpers = sum(e[0] == "wave" for e in original.events)
        seq = [(key, n) for key, n, _, _ in original.events_five]
        observed.update(repr(original.snapshots).encode("ascii"))
        observed.update(repr(original.events).encode("ascii"))
        result.append((item["tick"], seq, expected["output"]))
        if staged:
            reads = [(e[1], int.from_bytes(e[4], "little", signed=True))
                     for e in original.events if e[0] == "read" and e[1] in d.angles.INPUT]
            require(len(reads) in (2, 4) and [r[0] for r in reads] == list(d.angles.INPUT)*(len(reads)//2),
                    "angle helper order")
            cases.append((item | dict(output=expected["output"], route=expected["route"]),
                          tuple(r[1] for r in reads)))
        for role, trial in tuple(engines.items())[1:]:
            got = trial.execute(item, site, pair)
            diff = parent.first_difference(original.events, trial.events)
            require(expected == got and diff is None and original.snapshots == trial.snapshots and
                    seq == [(k, n) for k, n, _, _ in trial.events_five] and
                    trial.ops == original.ops - 21*helpers*(role == "W"), "D2 observations", name, i, role, diff)
        require(ra.d_history == original.d_history and second.d_history == combined.d_history and
                second.events_five == combined.events_five and
                [x for x in ra.events_five if x[0] != "d"] == [x for x in second.events_five if x[0] != "d"],
                "unexpected division differences", name, i)
        if not any(k == "d" for k, _ in seq):
            require(not any(e.d_ops for e in engines.values()), "unentered D2")
            continue
        require(len(seq) == 1 and seq[0][0] == "d", "overlapping D2 route")
        n = seq[0][1]
        divisors = iterations(n)
        steps = len(divisors)
        baseline, revised = cost(n, steps)
        require(original.d_ops == ra.d_ops == baseline and second.d_ops == combined.d_ops == revised and
                (revised < baseline if n >= 2 else revised == baseline), "changed D2 cost", name, i, n)
        bounded = d.LO <= n < d.STOP
        if bounded:
            require(len(original.d_history) == steps and not second.d_history, "division-free band", n)
        else:
            for a, b, q in zip(original.d_history, second.d_history, divisors, strict=True):
                check_division(a, b, n, q, flags)
        kind = "small" if n == 1 else "bounded" if bounded else "narrow" if n < 1 << 32 else "wide"
        totals[kind].update(calls=1, original=baseline, second=revised, steps=steps)
        per_case.append((i, n, divisors, baseline, revised))
    require(previous["state"] == observed.hexdigest() and previous["ordered"] == parent.fingerprint(result)
            and previous["inputs"] == parent.fingerprint(samples), "earlier Motion evidence", name)
    return dict(calls=len(samples), costs=totals, flags=flags, d_inputs=parent.fingerprint(per_case),
                observed=observed.hexdigest()), cases


def verify(images, block, inputs, staged, evidence):
    engines = {role: (D2 if role in ("D", "W") else old.Complete)(images[k], role, block)
               for role, k in IMAGES.items()}
    prior = evidence["groups"]
    stats = {}
    pairs = {}
    for key, series in inputs.items():
        stats[key], _ = group(engines, key, series, prior[key])
    distinct = [(inputs["legacy"][0], "d", pair) for pair in d.pairs(evidence["edges"])]
    for key, series in (("interleaved", staged), ("independent_d", distinct)):
        stats[key], pairs[key] = group(engines, key, series, prior[key], staged=True)
    return stats, pairs
