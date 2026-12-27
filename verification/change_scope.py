"""Fast, conservative invalidation for offline Linux 27144646 proof iterations.

This module cannot authorize a candidate. It reports which work must be redone.
All offsets are file offsets. Ranges are half-open and have a single owner.
"""
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL_FAMILIES = ("kernel", "roots", "country", "wave")
JOINT = ("entry graph", "ELF and unwind", "references", "linked controls", "whole image")
SCOPE = "conditional local proofs and static closure only"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return sha256(raw).hexdigest()


def family(name):
    if name.startswith("root_"):
        return "roots"
    if name.startswith("flag_"):
        return "country"
    if name.startswith("insert_") or name == "word_update":
        return "kernel"
    if name == "wave":
        return "wave"
    return "whole"


def owners(regions, length):
    pos = 0
    for name, (left, right) in sorted(regions.items(), key=lambda item: item[1]):
        require(type(left) is type(right) is int and pos <= left < right <= length,
                "overlapping or out-of-image domain")
        if pos < left:
            yield "other", pos, left
        yield name, left, right
        pos = right
    if pos < length:
        yield "other", pos, length


def changed(a, b, first, last, chunk=65536):
    """Avoid a Python loop over every byte of a largely unchanged image."""
    hits = count = 0
    left = right = None
    for lo in range(first, last, chunk):
        stop = min(last, lo+chunk)
        if a[lo:stop] == b[lo:stop]:
            continue
        hits += 1
        for k in range(lo, stop):
            if a[k] != b[k]:
                if not count:
                    left = k
                right = k
                count += 1
    return dict(first=left, last=right, bytes=count, blocks=hits)


def impact(baseline, candidate, regions, *, gaps=()):
    """Inspect every changed byte, even after the first unclassified edit."""
    limit = min(len(baseline), len(candidate))
    ranges = list(owners(regions, len(baseline)))
    rows = []
    for name, lo, stop in ranges:
        if lo >= limit:
            break
        diff = changed(baseline, candidate, lo, min(limit, stop))
        if diff["bytes"]:
            rows.append(dict(region=name, **diff))
    if len(baseline) != len(candidate):
        last = max(len(baseline), len(candidate))-1
        rows.append(dict(region="size", first=limit, last=last, bytes=last-limit+1))
    touched = {family(r["region"]) for r in rows}
    for lo, hi in gaps:
        require(0 <= lo < hi <= len(baseline), "invalid padding")
        if baseline[lo:hi] != candidate[lo:hi]:
            touched.add("whole")
    full = "whole" in touched
    return dict(changes=rows, bytes=sum(r["bytes"] for r in rows),
                same_image=not rows, unknown_or_layout=full,
                local=list(ORIGINAL_FAMILIES) if full else sorted(touched),
                joint=list(JOINT) if rows else [],
                can_inherit_complete_receipt=False)


def read_bound(raw, trusted, identities, environment):
    """The expected SHA is an independent input from the reviewed checkout."""
    require(type(trusted) is str and len(trusted)==64 and sha(raw)==trusted, "unbound receipt")
    receipt = json.loads(raw)
    require(receipt["schema"] == 1 and receipt["scope"] == SCOPE and
            receipt["images"] == identities, "wrong image identities")
    expected = receipt["environment"]
    if expected != environment:
        changed_keys = [k for k in sorted(set(expected)|set(environment))
                        if expected.get(k) != environment.get(k)]
        raise ValueError("changed proof dependencies", changed_keys)
    require(set(receipt["local"]) == set(ORIGINAL_FAMILIES) and receipt["controls"]
            and receipt["entries"] and receipt["references"] and receipt["frames"]
            and receipt["layout"]["changed"] > 0, "incomplete receipt")
    return receipt
