"""Match the first adoption in existing July saves to private draw windows.

Only the country counters were recorded per tick. The minister call site is
inferred under the supplied score table and a common day and relative offset.
The 24 original labels and eq33wL were seen while constructing the model.
The other 25 predictions were saved before checking their July labels.
"""
from collections import Counter
from hashlib import file_digest, sha256
import json
import re
import sys
from zipfile import ZipFile

from patcher import ORIGINAL
from patcher.motion_local import PRODUCT
from verification.motion_history import PROFILE
from verification.root_flow import require
from verification.tradition_pick import COUNTRY, COUNTERS, NAMES, PARENT, draw, pick


START = "9635d174d5cf7e0821067fb30cc0cdc5407b806ade3a3cdd5458eef2f7aa4fe6"
PREDICTIONS = "f14ab5b5ce1ba911f7e9660155dc41c3fd4d25f00f4fc33333250e1a17169817"
# Pin membership so later campaigns cannot join the original validation set.
ORIGINALS = ("boundworkersOpenB boundworkersOpenO eq04wA1 eq04wA2 eq07wA1 eq07wA2 "
             "eq08wA1 eq08wA2 eq13wA1 eq13wA2 eq29wA1 eq29wA2 registryOpen1O "
             "registryOpen2O registryOpenO writerOpenO0 writerOpenO1 writerOpenO2 "
             "writerOpenO3 writerOpenO4 writerOpenO5 writerOpenO6 wt25opena wt25openb").split()
OTHERS = ("boundworkersOpenS boundworkersOpenT boundworkersOpenV eq04wP1 eq04wP2 "
          "eq07wT1 eq07wT2 eq08wT1 eq08wT2 eq13wT1 eq13wT2 eq29wM1 eq29wM2 "
          "poolworkersOpenS poolworkersOpenT registryOpen1V registryOpen2V registryOpenV "
          "writerOpenV0 writerOpenV1 writerOpenV2 writerOpenV3 writerOpenV4 writerOpenV5 writerOpenV6").split()
CANDIDATE = "eq33wL"
POINT = 834
# The controller first appears at tick 4. Start with the next complete day.
TICKS = range(14, 1800, 10)


def saved_country(lab, name):
    path, = (lab / PROFILE / "save games").glob(f"*/{name}.sav")
    with ZipFile(path) as z:
        data = z.read("gamestate").replace(b"\r\n", b"\n")
    start = data.index(f"\n\t{COUNTRY}=\n\t{{".encode(), data.index(b"\ncountry=\n{"))
    return data[start:data.index(b"\n\t}\n", start)]


def adoption(lab):
    data = saved_country(lab, "autosave_2200.07.01")
    last, = re.findall(rb'\n\t\tlast_picked_tradition="(\w+)"', data)
    only, = re.findall(rb'\n\t\ttraditions=\s*\{\s*"(\w+)"\s*\}', data)
    require(last == only, "different owned tradition", lab.name)
    return last.decode()


def windows(lab, expected, pair, decode):
    identity = json.loads((lab / "identity.json").read_bytes())
    options = json.loads((lab / "options00.json").read_bytes())
    require(identity["date"] == "2200.01.01" and identity["save"] == START and
            (identity["image"] == expected if expected else identity["image"] not in (ORIGINAL, PRODUCT))
            and options == {"ai": 1, "workers": 1} and (lab / "complete.json").is_file(),
            "opening identity", lab.name)
    start, = (lab / PROFILE / "save games").glob("*/2200.01.01.sav")
    with start.open("rb") as f:
        require(file_digest(f, "sha256").hexdigest() == START, "opening save", lab.name)
    ticks = list(pair.trace(lab, pair.checkpoint(lab, 0), 1, workers=1))
    require(len(ticks) == 3600 and ticks[0][:2] == (792000, 0), "opening time")
    result = {}
    for k in TICKS:
        a, b = (decode(ticks[j])[COUNTRY] for j in (k-1, k))
        require(a[1] == b[1] == COUNTRY and a[0] <= b[0], "private stream", lab.name, k)
        if k == POINT:
            require((a[3], b[3]) == (1, 30) and b[0]-1 in COUNTERS, "month reset", lab.name)
        result[k] = a[0], b[0]
    return result


def locate(rows):
    """Search both index conventions without crediting draws outside a window."""
    tested, forward, backward = 0, [], []
    for k in TICKS:
        ranges = [(w[k][0], w[k][1], label) for w, label in rows]
        length = min(b-a for a, b, _ in ranges)
        tested += length
        for offset in range(length):
            if all(NAMES[pick(draw(a+offset))] == label for a, _, label in ranges):
                forward.append((k, offset))
            if all(NAMES[pick(draw(b-1-offset))] == label for _, b, label in ranges):
                backward.append((k, offset))
    return dict(tested_per_direction=tested, forward=forward, backward=backward)


def compare(live):
    folder = str(PARENT / "static-recompile" / "verification")
    previous = sys.path[:]
    sys.path.insert(0, folder)
    try:
        import paired_candidate as pair
        from country_traces import decode
    finally:
        sys.path[:] = previous
    initial = saved_country(live / ORIGINALS[0], "2200.01.01")
    require(all(key in initial for key in (b'authority="auth_hive_mind"', b'origin="origin_default"',
                                          b'"civic_void_hive"', b'"civic_hive_world_forgers"',
                                          b'"ethic_gestalt_consciousness"'))
            and b"\n\t\ttraditions=" not in initial and b"last_picked_tradition=" not in initial,
            "opening hive")
    samples, predictions = {}, {}
    for tag in [*ORIGINALS, CANDIDATE, *OTHERS]:
        expected = ORIGINAL if tag in ORIGINALS else PRODUCT if tag == CANDIDATE else None
        samples[tag] = windows(live / tag, expected, pair, decode)
        a, b = samples[tag][POINT]
        predictions[tag] = [a, b, NAMES[pick(draw(b-1))]]
    frozen = json.dumps({key: predictions[key] for key in OTHERS}, indent=2) + "\n"
    require(sha256(frozen.encode()).hexdigest() == PREDICTIONS, "changed prior predictions")
    labels = {tag: adoption(live / tag) for tag in samples}
    for tag, label in labels.items():
        require(predictions[tag][-1] == label, "adoption", tag, predictions[tag], label)
    result = dict(opening=START, prior_predictions_sha256=PREDICTIONS, days_tested=len(TICKS),
                  v30d=dict(cases=1, labels={labels[CANDIDATE]: 1}))
    for kind, tags in (("stock", ORIGINALS), ("other_candidates", OTHERS), ("combined", samples)):
        search = locate([(samples[tag], labels[tag]) for tag in tags])
        require(search["backward"] == [(POINT, 0)] and
                search["forward"] == ([(POINT, 45)] if kind == "stock" else []), "offsets", search)
        result[kind] = dict(cases=len(tags), labels=Counter(labels[tag] for tag in tags), **search)
    result["examples"] = {key: predictions[key] for key in
                          ("eq13wA2", CANDIDATE, "eq29wA1", "eq29wA2", "eq08wT1", "writerOpenV5")}
    return result
