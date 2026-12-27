"""Motion argument constructors and the five original integer-root boundaries."""
from copy import deepcopy
from functools import lru_cache
from math import isqrt

from verification import motion_parent as original, motion_replay as reader
from verification.root_flow import LOOPS, require
from . import band_motion as common, band_trig as angles


# Each tuple identifies (input, arrival, small path, wide setup, loop entry, join).
SITES = {key[-1]: row for key, row in LOOPS.items()}
SITES.update(d=("rdi", 0x1c2b9fa, 0x1c2ba98, 0x1c2ba10, 0x1c2ba2d, 0x1c2ba9b),
             e=("rdi", 0x1c2ba44, 0x1c2bbb8, 0x1c2ba60, 0x1c2ba81, 0x1c2bbbb))
LIMIT = 10000**2
D_HALF = 314200
D_PERIOD = 628400


def normalize_d(value):
    """Same signed, closed interval as the two repeated coordinate loops."""
    value = angles.signed(value)
    if value > D_HALF:
        return (value+D_HALF-1) % D_PERIOD - D_HALF + 1
    if value < -D_HALF:
        return (value+D_HALF) % D_PERIOD - D_HALF
    return value


def d_argument(value):
    x = normalize_d(value)
    return angles.pair(x, x)


def e_allowed(n):
    """Exact representability after wrapped 64-bit squares and the E gate."""
    if type(n) is not int or not 0 <= n <= LIMIT:
        return False
    return n == 0 or (n//(n & -n)) % 4 == 1


def e_count():
    # For n=2^k*(4t+1) up to the threshold. Zero is counted separately.
    return 1 + sum(((LIMIT >> k)+3)//4 for k in range(LIMIT.bit_length()))


def e_xy(n):
    """One pair of signed 64-bit coordinate differences for the specified E input."""
    require(e_allowed(n), "unreachable squared distance", n)
    root = isqrt(n)
    if root*root == n:
        return root, 0
    shift = (n & -n).bit_length()-1
    odd = n >> shift
    x, y = 1, (2 if odd % 8 == 5 else 0)
    # For odd x, adding 2^(k-1) toggles bit k of x*x with lower bits intact.
    for k in range(3, 64-shift):
        if (x*x+y*y-odd) & (1 << k):
            x += 1 << (k-1)
    if shift & 1:
        x, y = x+y, x-y
    dx, dy = (angles.signed(z << (shift//2)) for z in (x, y))
    require((dx*dx+dy*dy) % angles.MOD == n, "coordinate construction", n)
    return dx, dy


@lru_cache(maxsize=1)
def _templates():
    raw = common.SOURCES["stock"].read_bytes()
    require(common.native.sha(raw) == common.IMAGES["stock"], "different 27144646 source")
    items = original.legacy(raw, 64, 9281)
    require(items[0]["route"] == "other" and items[5]["route"] == "a", "changed templates")
    return items[0], items[5]


def d_case(angle):
    """Copy template 0 and change +B20. Generate a fresh expectation on the original."""
    reader.number(angle, signed=True)
    item = deepcopy(_templates()[0])
    require(reader.COEFF[3] == 0xb20, "changed B20")
    item["input"]["coeff"][3] = angle
    return {k: v for k, v in item.items() if k not in ("output", "route")}


def xy_case(dx, dy):
    """Copy template 5, assigning the point to realize these coordinate differences."""
    item = deepcopy(_templates()[1])
    fields = item["input"]
    for i, delta in enumerate((dx, dy)):
        fields["point"][i] = angles.signed(fields["origin"][i]-reader.number(delta, signed=True))
    # The exact threshold (r=10000) uses an additional height lookup.
    system = fields["point"][3]
    fields["db"] = dict(state="found", length=(system & 0xffffff)+1, slot=system, selected=system)
    return {k: v for k, v in item.items() if k not in ("output", "route")}


def e_case(n):
    return xy_case(*e_xy(n))


def recorded(raw):
    """Complete calls from the three separately verified local windows and legacy generator."""
    frames = common.recorded_windows(common.registered("live"))
    items = {f'tick{header["first"]}': values for ((header, values), _) in frames}
    require(list(items) == ["tick31", "tick1801", "tick3451"], "window count")
    return items | {"legacy": original.legacy(raw, 512, 9281)}
