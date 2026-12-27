"""Complete four-way Motion input sequences and the exact attainable D band edges."""
from bisect import bisect_left
from collections import Counter
from itertools import accumulate
import json
from math import isqrt

from verification import motion_parent as parent
from verification.root_flow import require
from . import band_trig as math, band_trig_check as angles, trig_compatibility as compat
from . import trig_oracle as originals, trig_routes as routes, trig_routes_check as five


LO, STOP = 99950**2, 100550**2
START_D, END_D = routes.SITES["d"][1], routes.SITES["d"][-1]
SITE, LIMIT = START_D+16, routes.SITES["d"][3]
HELPER, END_HELPER = 0x3829aa0, 0x3829af3
ROLES = ("O", "R", "D", "W")
IMAGES = dict(zip(ROLES, (*compat.ROLES, "v27d"), strict=True))
PROOF = compat.PROOF.with_name("trig_fourth_proof.json")
ROUNDING = ((0, -7958), (1, -7958), (6222, -9814), (5806, -9524), (3781, -8614),
            (8039, -10927), (5384, -9804))


def attainable():
    """Prefix weights count all ordered pairs of 64-bit loads. Include n=0 explicitly."""
    weights = Counter()
    inputs = {}
    for phase in range(math.PERIOD):
        square = math.first(phase)**2
        inputs.setdefault(square, phase)
        weights[square] += math.multiplicity(phase, math.MOD)
    ordered = sorted(weights)
    prefix = list(accumulate((weights[x] for x in ordered), initial=0))
    expected = json.loads(angles.MATH.read_bytes())["independent"]
    require(len(ordered) == expected["component_count"] and prefix[-1] == math.MOD,
            "unexpected component support")

    def bracket(threshold):
        below, above = (-1, 0, 0), (math.MOD, 0, 0)
        count = 0
        for s in ordered:
            j = bisect_left(ordered, threshold-s)
            count += weights[s]*prefix[j]
            if j:
                below = max(below, (s+ordered[j-1], s, ordered[j-1]))
            if j != len(ordered):
                above = min(above, (s+ordered[j], s, ordered[j]))
        def witness(row):
            n, left, right = row
            x, y = inputs[left], inputs[right]-math.QUARTER
            require(math.pair(x, y) == n, "unattainable witness")
            return dict(n=n, x=x, y=y)
        require(0 < below[0] < threshold <= above[0] < math.MOD, "invalid bracket")
        return dict(threshold=threshold, count_below=count, below=witness(below), above=witness(above))

    lo, hi = bracket(LO), bracket(STOP)
    zero = weights[0]**2
    one = 2*weights[0]*weights[1]
    masses = dict(zero_bypass=zero, one_bypass=one, below=lo["count_below"]-zero-one,
                  bounded=hi["count_below"]-lo["count_below"], above=math.MOD**2-hi["count_below"])
    require(zero == expected["bypass_pairs"] and one == expected["one_pairs"] and
            all(v > 0 for v in masses.values()) and sum(masses.values()) == 1 << 128,
            "missing independent pair")
    return dict(low=lo, high=hi, domain=masses)


def pairs(evidence):
    result = set(angles.examples(json.loads(angles.MATH.read_bytes())))
    for part in ("low", "high"):
        for side in ("below", "above"):
            sample = evidence[part][side]
            u, v = sample["x"], sample["y"]
            for k in range(-4, 5):
                result.update(((u+k, v), (u, v+k)))
            # Swap the two actual component phases.
            result.add((v+math.QUARTER, u-math.QUARTER))
    result.update((i, j-math.QUARTER) for i in range(5) for j in range(5))
    for i, v in enumerate(ROUNDING):
        n = math.pair(*v)
        r = isqrt(n)
        require(LO <= n < STOP and n-r*r == (0, 1, r-1, r, r+1, 2*r-1, 2*r)[i],
                "different quotient threshold")
        result.add(v)
    return sorted(result)


def special_angles():
    edge = {k*routes.D_PERIOD+v+i for k in (-3, -1, 0, 1, 3)
            for v in (-routes.D_HALF, 0, routes.D_HALF) for i in range(-2, 3)}
    edge.update(sign*(v+i) for v in (77749, 314138, math.PERIOD, math.QUARTER, math.HALF)
                for sign in (-1, 1) for i in range(-2, 3))
    # Spread observations over complete reduced cycles, in a fixed order.
    edge.update((i*10007)%routes.D_PERIOD-routes.D_HALF for i in range(128))
    return sorted(edge)


def ordinary(raw):
    inputs, staged = originals.ordinary(raw)
    inputs.update(five.controls(raw))
    old = five.Five(raw, detailed=True)
    extra = []
    for angle in special_angles():
        item = routes.d_case(angle)
        outcome = old.run(item, reference=True)
        require([row[:2] for row in old.events_five] == [("d", routes.d_argument(angle))] and
                LO <= old.events_five[0][1] < STOP and old.first["angle"] == old.first["factor"] == "write",
                "D special-case argument", angle)
        require(item["input"]["angle"] is None and item["input"]["factor"] is None, "D pure outputs")
        extra.append(item | dict(route=outcome["route"], output=outcome["output"]))
    require(parent.fingerprint(inputs["legacy"]) ==
            angles.common.registered("legacy")["proof"]["input_output_sha256"], "legacy inputs")
    return inputs | {"special_d": extra}, staged["interleaved"]


def timing_groups(inputs):
    motion = angles.common.native
    live = {}
    for key in ("tick31", "tick1801", "tick3451"):
        live.update(motion.make_groups(inputs[key], key))
    ordinary = motion.make_groups(inputs["legacy"], "legacy")
    extra = inputs["special_d"]
    dedicated = dict(special_d=extra,
                     d_direct=[s for s in extra if abs(s["input"]["coeff"][3]) <= routes.D_HALF],
                     d_normalized=[s for s in extra if abs(s["input"]["coeff"][3]) > routes.D_HALF],
                     previous_d=inputs["synthetic_d"], previous_e=inputs["synthetic_e"])
    b10 = dict(b10_all=inputs["stable"])
    for flag, key in ((False, "b10_ordinary"), (True, "b10_wrap")):
        b10[key] = [i for i in inputs["stable"] if (i["input"]["coeff"][2] >= math.FIRST_WRAP) == flag]
    return dict(live=live, legacy=ordinary, b10=b10, dedicated=dedicated)
