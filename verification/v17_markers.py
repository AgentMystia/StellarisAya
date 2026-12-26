"""Replay delayed publication across the actual merge, clear and text calls.

Each prefix adds hidden, nonmatching destination rows. The source has one
row. The existing-key control finds it at the end of the destination.
The other cases append it. Two publication orders are modeled explicitly.
No claim about the reachability or frequency of these schedules in play.
"""
from hashlib import sha256
import json

import unicorn as uc

from patcher import ORIGINAL, RELEASE, V17, V18, V19, build
from . import marker_visibility as marker, ordered_delta, search, serial_vectors

PREFIXES = (0, 7, 8, 9, 15, 16, 17)
MERGES = {100000: "combine", 200000: "scale"}


def block_entries(stock, new):
    """Identify the first wide load of each decoded eight-key block."""
    dis = serial_vectors.dis
    for scale, name in MERGES.items():
        site = build.SITES[name]
        assert search.verify(dis, stock, new, site, precise=True).simd
        entry = search.Reader(dis, new, site[1]).target("jmp")
        load = next(i for i in dis.disasm(new[entry:entry+128], entry) if i.mnemonic == "movdqu")
        assert load.op_str.startswith("xmm1, ")
        yield scale, marker.obs.BASE + load.address


def verify(stock, v9, new):
    images = (stock, v9, new)
    assert list(map(build.digest, images[:2])) == [ORIGINAL, RELEASE]
    candidate = build.digest(new)
    assert candidate in (V17, V18, V19)
    ordered_delta.markers(*images)
    machines = [marker.Schedule(image) for image in images]
    visited = []

    def visit(vm, pc, size, scale):
        visited.append(scale)

    for scale, pc in block_entries(stock, new):
        machines[-1].u.hook_add(uc.UC_HOOK_CODE, visit, scale, begin=pc, end=pc)

    rows = []
    for prefix in PREFIXES:
        for machine in machines:
            machine.prefix = prefix
        for scale, (pc, _) in marker.SITES.items():
            mask = marker.marker_mask(stock, pc)
            traces = []
            blocks = differences = 0
            for index in marker.obs.ROWS:
                for mode in ("pending", *marker.GUARDS):
                    visited.clear()
                    ref, old, actual = (m.pair(index, scale, mode, mask) for m in machines)
                    marker.validate(ref, old, mode)
                    assert actual == ref, (prefix, scale, index, mode)
                    count = prefix + int(mode == "existing_key")
                    blocks_expected = max(0, count - int(candidate != V17)) // 8
                    assert visited == [scale] * blocks_expected, (prefix, scale, mode, visited)
                    blocks += len(visited)
                    differences += old["late"]["text"] != ref["late"]["text"]
                    traces.append((index, mode, ref, old, actual))
            rows.append(dict(prefix=prefix, scale=scale, pairs=len(traces), blocks=blocks,
                             v9_text_differences=differences,
                             trace_sha256=sha256(json.dumps(traces, sort_keys=True).encode()).hexdigest()))

    # Also reach the flag by way of its two original callers and the script
    # consumer. Keep the historical short-receiver difference as a control.
    ref = ordered_delta.observe(stock, False, True)
    old = ordered_delta.observe(v9, True, False)
    actual = ordered_delta.observe(new, True, True)
    assert actual == ref and all(old[k] != ref[k] for k in ref)
    return dict(cases=rows, callers=ref, scope=__doc__.strip())
