"""Compare Motion's ordered data accesses and register states in two linked images.

Replay the original and candidate instructions with identical private objects,
stack, database slots and configuration. The fixture can replace each angle read
independently, revoke access before a selected instruction, or flip a register.
Use the original root entry and exit addresses for every candidate.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from math import isqrt
from pathlib import Path

import unicorn as uc
from unicorn import x86_const as x86

from benchmarks import band_motion, band_trig, band_trig_check, trig_routes
from patcher import ORIGINAL
from . import blocks, motion_parent, motion_replay, movement
from .root_flow import require


REG_NAMES = (*blocks.REG, *(f"xmm{i}" for i in range(16)), "mxcsr")
REG_IDS = (*blocks.REG.values(), *motion_replay.XMM, x86.UC_X86_REG_MXCSR)
RIP = REG_NAMES.index("rip")
READ, REREAD = band_trig_check.INPUT
POP = 0x349230e
GATES = {pc: k.upper() for k, pc in band_trig_check.GATES.items()} | {0x1c2b8e0: "D"}
ENTER = {row[1]: key for key, row in trig_routes.SITES.items()}
LEAVE = {row[-1]: key for key, row in trig_routes.SITES.items()}
ROOT_PCS = {hex(pc) for pc in (*ENTER, *LEAVE)}
PATHS = ("eAxy", "eAxya", "Dxy", "Dxyd", "BxyCxy", "BxyCxyc", "BxybCxy", "BxybCxyc")
MASK = (1 << 64) - 1
ANGLES = {
    "bypass": (0, -157080), "small": (0, -157079), "two": (1, -157079),
    "nine": (3, -157080), "hot": (0, 0), "maximum": (157059, -21),
    # Inputs on either side of 21*n >> 22 becoming nonzero.
    "below_seed": (220, -156691), "first_seed": (240, -156703), "next_seed": (59, -156637),
    # The last representable low word and first representable high word.
    "narrow": (69424, -142845), "wide": (0, -85617),
    # The original final CMP tests r+1 against r for n=(r+1)^2-1.
    "last_plus_one": (5384, -9804),
    "wrap": (band_trig.FIRST_WRAP - 1, band_trig.FIRST_WRAP),
    "limits": (-(1 << 63), (1 << 63) - 1),
}


def wave_divisions(old_multiplier, new_multiplier):
    """Relate the two actual high-half products and shifts to integer division.

    The stock square uses unsigned MUL after dropping five low bits. Wave
    uses signed IMUL on the whole square. Both operands of the latter fit
    signed 64 bits. Negative cubes require the explicit sign correction.
    """
    from .fixed_predicates import Solver

    limit, scale, word = 0xb504f333, 100000, 1 << 64
    threshold = 0x11436ad99387f
    inner = isqrt(threshold)
    require(limit**2 < word//2 and 0 < new_multiplier < word//2 and
            0 < old_multiplier < word and inner*limit < word//2, "Wave width")
    # For x in [0,Q], all later unscaled products fit. EBX, EAX and EDI
    # can receive the truncated results without losing a high word.
    term = band_trig.QUARTER
    for _ in range(4):
        product = term * band_trig.QUARTER
        term = product // scale
        require(product < word//2 and term <= limit and limit + term < 1 << 32,
                "Wave positive range")

    def check(label, lo, hi, actual, target):
        query = f"""(reset)(set-option :timeout 2000)(set-logic QF_LIA)
        (declare-const n Int)
        (assert (and (<= {lo} n {hi}) (distinct {actual} {target})))
        (check-sat)"""
        answer = solver.run(solver.ctx, query.encode()).decode().strip()
        require(answer == "unsat", "Wave quotient", label, answer)

    solver = Solver()
    try:
        # Split on the intermediate quotient, to avoid nonlinear reasoning
        # over x*x or an expensive simultaneous elimination of both products.
        check("stock high half", 0, limit**2 >> 5,
              f"(div (div (* n {old_multiplier}) {word}) 128)", "(div n 3125)")
        check("stock shift", 0, limit**2, "(div (div n 32) 3125)", f"(div n {scale})")
        high = f"(div (* n {new_multiplier}) {word})"
        check("trial high half", 0, limit**2, f"(div {high} 16384)", f"(div n {scale})")
        check("branch", 0, limit**2, f"(> n {threshold})", f"(> (div n {scale}) {limit})")
        check("signed scale", -inner*limit, inner*limit,
              f"(+ (div {high} 16384) (ite (< {high} 0) 1 0))",
              f"(ite (< n 0) (- (div (- n) {scale})) (div n {scale}))")
    finally:
        solver.close()


def check_wave_aliases(ops):
    """The historical liveness check names RAX, RCX and RDX as whole registers.

    Confirm that no instruction anywhere in the shared suffix accesses only
    part of those values, including an implicit read or a false conditional move.
    """
    aliases = {reg for c in "acd" for reg in (c+"l",c+"h",c+"x","e"+c+"x")}
    for op in ops:
        names = {op.reg_name(reg) for group in op.regs_access() for reg in group}
        require(aliases.isdisjoint(names), "Wave partial register", hex(op.address),
                sorted(aliases & names))


def wave_relation(stock, trial):
    """Check the operand templates that supply the constants to wave_divisions."""
    from benchmarks import trig_proof, trig_wave

    start, stop = trig_wave.START, trig_wave.STOP
    require(stock[trig_wave.ENTRY:start] == trial[trig_wave.ENTRY:start] and
            stock[stop:trig_wave.END] == trial[stop:trig_wave.END], "changed Wave prefix or suffix")
    check_wave_aliases(trig_proof.code_at(stock,(trig_wave.SECOND,POP)).values())
    band_trig_check.wave(stock)
    if stock[start:stop] != trial[start:stop]:
        trig_proof.shape(trial[start:stop])
        wave_divisions(band_trig.SQUARE, band_trig.PRODUCT)


def first_difference(left, right):
    """Describe the first different request, response or machine register."""
    for i, (a, b) in enumerate(zip(left, right)):
        if a != b:
            return dict(index=i, stock=hex(a[1]), trial=hex(b[1]), request=a[:4] != b[:4],
                        response=a[4] != b[4],
                        registers=[k for k, x, y in zip(REG_NAMES, a[5], b[5], strict=True) if x != y])
    if len(left) != len(right):
        return dict(index=min(len(left), len(right)), lengths=[len(left), len(right)])
    return None


class Reader(motion_replay.Replay):
    """Use the existing input reconstruction, with independent observation hooks."""
    def __init__(self, image):
        super().__init__(image)
        self.vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self._access)
        self.vm.hook_add(uc.UC_HOOK_MEM_READ_PROT | uc.UC_HOOK_MEM_WRITE_PROT, self._fault)
        for pc in (*GATES, *ENTER, *LEAVE, READ, READ+3, REREAD, REREAD+3, POP):
            self.vm.hook_add(uc.UC_HOOK_CODE, self._cut, begin=blocks.B+pc, end=blocks.B+pc)

    def _access(self, vm, kind, address, size, value, _):
        if self.denied is not None:
            return  # Some Unicorn versions also emit an ordinary hook before #PF.
        state = vm.reg_read_batch(REG_IDS)
        pc = state[RIP] - blocks.B
        require(self.inside is None, "access inside arithmetic", self.inside, hex(pc))
        if kind == uc.UC_MEM_WRITE:
            require(size <= 8, "unavailable high write bytes", hex(pc), size)
            data = (value % (1 << (8*size))).to_bytes(size, "little")
            op = "write"
        else:
            data = bytes(vm.mem_read(address, size))
            op = "read"
        self.log.append((op, pc, address, size, data, state))
        self.timeline.append(self.log[-1])

    def _revoke(self, vm, address, size, target):
        i, event = target
        if len(self.log) != i:
            return
        page = event[2] & -4096
        require(event[2]+event[3] <= page+4096, "cross-page control")
        prot, = (p for lo, hi, p in vm.mem_regions() if lo <= page <= hi)
        require(not (prot & uc.UC_PROT_EXEC), "control targets code")
        self.denied = (page, prot)
        vm.mem_protect(page, 4096, uc.UC_PROT_NONE)

    def _fault(self, vm, kind, address, size, value, _):
        state = vm.reg_read_batch(REG_IDS)
        require(self.denied and self.failure is None, "unexpected fault")
        op = "write" if kind == uc.UC_MEM_WRITE_PROT else "read"
        self.failure = (op, state[RIP] - blocks.B, address, size, None, state)
        return False

    def _cut(self, vm, address, size, _):
        pc = address - blocks.B
        if pc in GATES:
            self.path += GATES[pc]
        if pc in ENTER or pc in LEAVE:
            key = ENTER.get(pc) or LEAVE[pc]
            state = vm.reg_read_batch(REG_IDS)
            if pc in ENTER:
                require(self.inside is None, "overlapping root")
                self.inside = key
                self.path += key
                name = trig_routes.SITES[key][0]
                n = state[REG_NAMES.index(name)]
                if key != "e":
                    require(0 < n <= 2 * 100453**2, "unreachable root", key, n)
                self.arguments.append((key, n))
            else:
                require(self.inside == key, "wrong root join")
                self.inside = None
                self.after[key] = len(self.log)
            self.cuts.append((key, pc, 0, 0, None, state))
            self.timeline.append(self.cuts[-1])
        if pc in (READ, REREAD):
            require(self.load % 2 == int(pc == REREAD) and size == 3, "angle order")
            self.path += "x" if pc == READ else "y"
            if self.words:
                ptr = vm.reg_read(blocks.REG["rdi"])
                self.restore = (ptr, bytes(vm.mem_read(ptr, 8)))
                vm.mem_write(ptr, blocks.q(self.words[self.load] & MASK))
            self.load += 1
        if pc in (READ+3, REREAD+3) and self.words:
            vm.mem_write(*self.restore)
            self.restore = None
        if pc == POP and self.flip:
            key, mask = self.flip
            reg = blocks.REG[key]
            vm.reg_write(reg, vm.reg_read(reg) ^ mask)
            self.flip = None

    def run(self, item, words=(), *, deny=None, flip=None):
        self.words, self.flip = words, flip
        self.denied = self.failure = self.restore = self.inside = None
        self.after = {}
        self.log, self.arguments, self.cuts = [], [], []
        self.timeline = []
        self.path, self.load = "", 0
        if deny:
            address = blocks.B + deny[1][1]
            hook = self.vm.hook_add(uc.UC_HOOK_CODE, self._revoke, deny, begin=address, end=address)
        try:
            # Check captured results separately so a wrong trial return cannot
            # hide an earlier difference in the access and register history.
            result = self.replay_one(item, check=False)
        except RuntimeError as err:
            cause = err.__cause__
            if not (deny and self.failure and isinstance(cause, uc.UcError) and
                    cause.errno in (uc.UC_ERR_READ_PROT, uc.UC_ERR_WRITE_PROT)):
                raise
            self.log.append(self.failure)
            self.timeline.append(self.failure)
            return None
        finally:
            if deny:
                self.vm.hook_del(hook)
            if self.denied is not None:
                page, prot = self.denied
                self.vm.mem_protect(page, 4096, prot)
        require(deny is None and self.restore is None and self.flip is None and self.inside is None,
                "missing control or join")
        require(self.path in PATHS and (not words or self.load == len(words)), "wrong path", self.path)
        return (result, self.vm.reg_read_batch(REG_IDS), bytes(self.vm.mem_read(movement.OBJECT, 0x4000)),
                bytes(self.vm.mem_read(blocks.STACK-0x4000, 0x4000)))


def compare(left, right, item, words=()):
    a, b = left.run(item, words), right.run(item, words)
    diff = first_difference(left.timeline, right.timeline)
    if diff:
        label = "cuts" if diff.get("stock") in ROOT_PCS else "log"
        raise ValueError("Motion difference", label, item["tick"], words, diff)
    require(a == b and left.path == right.path, "different Motion return", item["tick"], words)
    if words:
        pairs = list(zip(words[::2], words[1::2], strict=True))
        sites = [k.lower() for k in left.path if k.isupper()]
        expected = [(k, band_trig.pair(*v)) for k, v in zip(sites, pairs, strict=True)]
        actual = [(k, n) for k, n in left.arguments if k != "e"]
        require(actual == [(k, n) for k, n in expected if n], "different angle input", words)
    else:
        for name in ("angle", "factor"):
            require((item["input"][name] is not None) == (left.first.get(name) == "read"),
                    "different first access", name, item["tick"])
        require(a[0]["route"] == item["route"] and a[0]["output"] == item["output"],
                "different stock capture", item["tick"])
    return left.path


def controls(left, right, item):
    # The first POP reloads RBX and the following CMP redefines AF. Both
    # changes are silent on normal return, but visible at that stack access.
    ordinary = left.run(item)
    original = left.log
    result = {}
    for name, mask in (("rbx", 1), ("eflags", 16)):
        returned = right.run(item, flip=(name, mask))
        diff = first_difference(original, right.log)
        require(returned == ordinary and diff and diff["stock"] == hex(POP)
                and diff["registers"] == [name], "missed pre-POP change", name, diff)
        result[name] = diff
    return result


def faults(left, right, item, path):
    """Revoke access before each component load, each first POP and next root access."""
    compare(left, right, item)
    require(left.path == path, "fault template", path, left.path)
    original = left.log
    targets = {i: "after_"+key for key, i in left.after.items() if key != "e"}
    targets.update({i: "angle" if row[1] != POP else "restore"
                    for i, row in enumerate(original) if row[1] in (READ, POP, REREAD)})
    result = []
    for i, reason in sorted(targets.items()):
        event = original[i]
        pc = hex(event[1])
        control = original[:i] + [(*original[i][:4], None, original[i][5])]
        for engine in (left, right):
            require(engine.run(item, deny=(i, event)) is None, "denied access completed", pc)
            diff = first_difference(control, engine.log)
            require(diff is None, "unexpected fault context", path, pc, diff)
        result.append(dict(reason=reason, op=event[0], pc=pc, index=i))
    return result


def audit(stock: bytes, candidate: bytes, *, real: bool = False) -> dict:
    """Return a small JSON-compatible report or raise on the first disagreement."""
    require(__debug__ and sha256(stock).hexdigest() == ORIGINAL, "stock identity")
    wave_relation(stock, candidate)
    left, right = Reader(stock), Reader(candidate)
    templates = motion_parent.legacy(stock, 6, 9281)
    routes = {"a": (templates[5], "eAxya"), "d": (templates[0], "Dxyd"),
              "bc": (templates[1], "BxybCxyc")}
    paths, accesses, cuts = Counter(), 0, 0
    for key, (item, _) in routes.items():
        vectors = [(v if key != "bc" else v+v) for v in ANGLES.values()]
        if key == "bc":
            vectors.extend((ANGLES["bypass"]+ANGLES["nine"], ANGLES["two"]+ANGLES["bypass"]))
        for words in vectors:
            paths[compare(left, right, item, words)] += 1
            accesses += len(left.log)
            cuts += len(left.cuts)
    require(set(paths) == set(PATHS), "uncovered Motion path", paths)
    report = dict(stock=ORIGINAL, candidate=sha256(candidate).hexdigest(),
                  paths=dict(paths), accesses=accesses, root_states=cuts,
                  controls=controls(left, right, templates[5]),
                  faults={k: faults(left, right, *v) for k, v in routes.items()})
    if real:
        windows = band_motion.recorded_windows(band_motion.registered("live"))
        report["windows"] = []
        for ((meta, calls), (_, roots)) in windows:
            events, states, seen = 0, 0, []
            for item in calls:
                compare(left, right, item)
                events += len(left.log)
                states += len(left.cuts)
                seen.extend(dict(site=k, n=n, tick=item["tick"], kind="root")
                            for k, n in left.arguments if k in "abc")
            require(seen == roots[:len(seen)], "different stock root capture", meta["first"])
            report["windows"].append(dict(first=meta["first"], calls=len(calls), accesses=events,
                                          root_states=states, paired_roots=len(seen)))
    return report


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--real", action="store_true", help="include all three local capture windows")
    args = parser.parse_args()
    print(json.dumps(audit(args.stock.read_bytes(), args.candidate.read_bytes(), real=args.real),
                     sort_keys=True, indent=2))
