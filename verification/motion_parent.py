"""Exercise the unmodified Motion input generator and compare complete calls."""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
from unittest.mock import patch

import unicorn as uc

from verification import blocks
from verification import movement as motion
from verification import motion_replay as replay


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def legacy(image, count=512, seed=9281):
    """Use the exact original generator, including its initialization of qb10.

    Capture one member of the old raw/raw pair. No input to the new reader is
    produced by an optimized image. The old checker still sees both full runs.
    """
    items = []
    instances = []
    output_addrs = (motion.ANGLE, motion.VECTOR, motion.VECTOR + 8, motion.FACTOR)
    guards = {0x1c2c6fd: "a", 0x1c2bb5e: "b", 0x1c2cc5b: "c"}

    class Collect(motion.Motion):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            instances.append(self)
            if self is not instances[0]:
                return
            self.first_access = {}
            self.roots_seen = []
            self.system_ids = []
            vm = self.guest.uc
            vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.visit_output,
                        begin=motion.ANGLE, end=motion.FACTOR + 7)
            for rva in (*guards, 0x13bd0ba):
                vm.hook_add(uc.UC_HOOK_CODE, self.visit_guard,
                            begin=blocks.B + rva, end=blocks.B + rva)

        def visit_output(self, vm, kind, address, size, value, data):
            for addr in output_addrs:
                if address < addr + 8 and addr < address + size:
                    self.first_access.setdefault(addr, kind)

        def visit_guard(self, vm, pc, size, data):
            rva = pc - blocks.B
            if rva in guards:
                self.roots_seen.append({"site": guards[rva]})
            else:
                obj = vm.reg_read(blocks.REG["rax"])
                self.system_ids.append(int.from_bytes(vm.mem_read(obj + 8, 4), "little"))

        def run(self, initial, state, enabled, period):
            if self is not instances[0]:
                return super().run(initial, state, enabled, period)
            self.first_access.clear()
            self.roots_seen.clear()
            self.system_ids.clear()
            before = bytes(initial)
            result = super().run(initial, state, enabled, period)
            if any(self.first_access.get(addr) != uc.UC_MEM_WRITE
                   for addr in (motion.VECTOR, motion.VECTOR + 8)):
                raise AssertionError("legacy vector was not initialized by Motion")

            def qword(offset):
                return struct.unpack_from("<q", before, offset)[0]

            def optional(addr):
                if self.first_access[addr] == uc.UC_MEM_READ:
                    return qword(addr - motion.OBJECT)
                return None

            point = list(replay.POINT.unpack_from(before, motion.POINT + 8 - motion.OBJECT))
            db = None
            if self.system_ids:
                if len(set(self.system_ids)) != 1:
                    raise AssertionError("legacy lookup changed within one call")
                bounds = bool(point[3] & 0xffffff)
                db = {"state": "bounds" if bounds else "found", "length": 1,
                      "slot": None if bounds else 0, "selected": self.system_ids[0]}
            fields = {"origin": list(replay.POINT.unpack_from(before, 0xab0)), "point": point,
                      "coeff": [qword(offset) for offset in replay.COEFF], "angle": optional(motion.ANGLE),
                      "factor": optional(motion.FACTOR), "enabled": int(enabled), "period": int(period),
                      "db": db}
            items.append({"tick": len(items), "kind": "call", "route": replay.route(self.roots_seen),
                          "overlap": 0, "input": fields, "output": replay.output_value(result[0])})
            return result

    with patch.object(motion, "Motion", Collect):
        motion.replay(image, image, count, seed)
    if len(items) != count:
        raise AssertionError("the legacy entry point did not replay every input")
    return items


def captured_windows(calls, roots):
    """Apply the recording side's schema and keep all three windows distinct."""
    directory = Path(__file__).resolve().parents[2] / "static-recompile/verification"
    with patch.object(sys, "path", [str(directory), *sys.path]):
        import motion_records
    if Path(motion_records.__file__).resolve().parent != directory:
        raise ValueError("unexpected window reader")

    def read(path, kind):
        with Path(path).open(encoding="utf-8") as f:
            return motion_records.windows((json.loads(line) for line in f), kind)

    return list(zip(read(calls, "call"), read(roots, "root"), strict=True))


def damage(image, samples):
    """Inject one incorrect root at a time, after its last internal instruction."""
    failed_at = {}
    for at, site in replay.ENDS.items():
        reader = replay.Replay(image)

        def change(vm, pc, size, data):
            reg = blocks.REG["rsi"]
            vm.reg_write(reg, (vm.reg_read(reg) + 1000) & replay.MASK)

        reader.vm.hook_add(uc.UC_HOOK_CODE, change, begin=blocks.B+at, end=blocks.B+at)
        for i, case in enumerate(samples):
            result = reader.replay_one(case, check=False)
            if result["output"] != case["output"]:
                if site not in {event["site"] for event in result["roots"]}:
                    raise AssertionError("incorrect control site")
                failed_at[site] = i
                break
        else:
            raise AssertionError(f"undetected damaged root {site}")
    return failed_at


def first_difference(left, right):
    for i, (lhs, rhs) in enumerate(zip(left, right)):
        if lhs != rhs:
            return i
    return None if len(left) == len(right) else min(len(left), len(right))


def check_stream(observed, captured, complete_calls):
    """Keep both ordered streams. A call cap may truncate the predicted stream.

    There is no order search, tick adjustment, row skipping or truncation of a
    mismatching suffix. The two captures are independent processes.
    """
    i = first_difference(observed, captured)
    common = len(observed) if i is None else i
    status = "different"
    if not complete_calls:
        status = "excluded_calls"
    elif not observed or not captured:
        status = "empty"
    elif i is None:
        status = "equal"
    elif common == len(observed):
        status = "observed_prefix"
    elif common == len(captured):
        status = "captured_prefix"
    return {"status": status, "matched_prefix": common, "observed": len(observed),
            "captured": len(captured), "first_difference": i,
            "observed_sha256": fingerprint(observed), "captured_sha256": fingerprint(captured)}


def validate(images, items, detailed=True):
    """Fail on the first mismatch against independent recorded outputs and O."""
    if "stock" not in images or len(images) < 2 or not items:
        raise ValueError("expected nonempty calls, stock, and at least one candidate")
    readers = {k: replay.Replay(image, detailed=detailed) for k, image in images.items()}
    roots = []
    routes = Counter()
    db = Counter()
    first = Counter()
    events = 0
    for i, item in enumerate(items):
        reference = readers["stock"]
        try:
            truth = reference.replay_one(item)
        except Exception as exc:
            raise AssertionError(f"stock input {i} disagrees with capture") from exc
        routes[truth["route"]] += 1
        db[(item["input"]["db"] or {"state": "unused"})["state"]] += 1
        first[(truth["route"], item["input"]["angle"] is not None,
               item["input"]["factor"] is not None)] += 1
        roots.extend(truth["roots"])
        if detailed:
            events += len(reference.events)
        for name, reader in readers.items():
            if reader is reference:
                continue
            try:
                value = reader.replay_one(item)
            except Exception as exc:
                raise AssertionError(f"{name} input {i} disagrees with capture") from exc
            if value != truth:
                raise AssertionError(f"{name} parent input {i} changed the root stream or output")
            if detailed:
                diff = first_difference(reference.events, reader.events)
                if diff is not None:
                    raise AssertionError(f"{name} parent input {i} changed event {diff}")
    return ({"calls": len(items), "input_output_sha256": fingerprint(items), "routes": dict(routes),
             "roots": dict(Counter(event["site"] for event in roots)),
             "ordered_roots_sha256": fingerprint(roots), "db": dict(db),
             "first_reads": [{"route": r, "angle": a, "factor": f, "count": count}
                             for (r, a, f), count in sorted(first.items())],
             "events_per_image": events, "detailed": detailed, "images": list(images)}, roots)


def full_legacy(stock, compact, count=8192, seed=20261222):
    """Preserve every initialized byte and argument in the legacy generator.

    Some patched instructions span the old hook location. Use the common
    root entry instruction in both images and keep a separate old-hit count.
    """
    old_hits = {key: Counter(dict.fromkeys(motion.ROOTS, 0)) for key in ("stock", "compact_ra")}
    results = hashlib.sha256()
    boundaries = Counter()

    class Guarded(motion.Motion):
        def __init__(self, image, perturb=None):
            super().__init__(image, perturb)
            self.original = image is stock
            for pc, label in replay.STARTS.items():
                self.guest.uc.hook_add(uc.UC_HOOK_CODE, self.guard, "root_" + label,
                                       begin=blocks.B + pc, end=blocks.B + pc)

        def visit(self, vm, address, size, name):
            old_hits["stock" if self.original else "compact_ra"][name] += 1

        def guard(self, vm, address, size, name):
            self.hits[name] += 1
            if self.original:
                reg = replay.LOOPS[name][0]
                n = vm.reg_read(blocks.REG[reg])
                if n < 2:
                    boundaries[name, n] += 1

        def run(self, *args):
            output, mxcsr = super().run(*args)
            vm = self.guest.uc
            snap = replay.snapshot(vm)
            stack = bytes(vm.mem_read(blocks.STACK - 0x4000, 0x4000))
            if self.original:
                results.update(output)
                results.update(stack)
                results.update(repr(snap).encode("ascii"))
            return output, mxcsr, snap, stack, dict(self.hits)

    with patch.object(motion, "Motion", Guarded):
        totals = motion.replay(stock, compact, count, seed)
    for name, total in totals.items():
        if total != old_hits["stock"][name] + boundaries[name, 0] + boundaries[name, 1]:
            raise AssertionError(f"inconsistent entry count {name}")
    return {"seed": seed, "calls": count, "old_hits": old_hits, "shared_guard_hits": totals,
            "old_rvas": {name: hex(blocks.patch.SITES[name][1]) for name in totals},
            "guard_rvas": {name: hex(replay.LOOPS[name][1]) for name in totals},
            "zero_or_one": {name: [boundaries[name, 0], boundaries[name, 1]] for name in totals},
            "state_sha256": results.hexdigest(), "original": hashlib.sha256(stock).hexdigest(),
            "candidate": hashlib.sha256(compact).hexdigest()}


def main():
    from patcher.packed_roots import RA
    from benchmarks.signed_all import WIDTH_IMAGES

    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stock", type=Path)
    cli.add_argument("compact", type=Path)
    cli.add_argument("--check", type=Path)
    args = cli.parse_args()
    result = full_legacy(args.stock.read_bytes(), args.compact.read_bytes())
    if result["original"] != WIDTH_IMAGES["stock"] or result["candidate"] != RA.product:
        raise ValueError("unexpected Motion source image")
    if args.check and result != json.loads(args.check.read_bytes()):
        raise AssertionError("motion receipt mismatch")
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
