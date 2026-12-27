"""Compare complete caller histories at both linked images against raw live values."""
from collections import Counter
from hashlib import sha256
from pathlib import Path

from benchmarks import motion_parent as native, trig_fourth2_trace as trace
from benchmarks import trig_fourth_native, trig_fourth
from . import motion_replay as guest, motion_parent
from .root_flow import require


class Replay:
    def __init__(self, raw, other):
        self.inputs = guest.Replay(raw)
        self.original = trace.old.Complete(raw, "O", None)
        # The product already contains Wave. Do not install a replacement block.
        self.trial = trace.D2(other, "W", None)

    def project(self, row):
        require(row["kind"] == "motion" and "error" not in row and row["overlap"] == 0,
                "incomplete or overlapping live record")
        require(row["before"] == row["after"], "movement counter drift")
        item = dict(tick=row["tick"], kind="call", overlap=0,
                    input=row["input"].copy(), output=row["output"])
        prediction = self.inputs.replay_one(item, check=False)
        require(prediction["output"] == row["output"], "stock did not predict live output", row["tick"])
        for field in ("angle", "factor"):
            if self.inputs.first.get(field) != "read":
                item["input"][field] = None
        if self.inputs.lookups == 0:
            item["input"]["db"] = None
        item["route"] = prediction["route"]
        return item

    def check(self, row, history):
        item = self.project(row)
        a, j = self.original, self.trial
        outcome = a.execute(item)
        actual = j.execute(item)
        points = [(key, n) for key, n, _, _ in a.events_five]
        require(actual == outcome and outcome["output"] == row["output"] and
                a.snapshots == j.snapshots and len(a.snapshots) == 2*len(points) and
                points == [(key, n) for key, n, _, _ in j.events_five],
                "movement boundary", row["tick"], row["ordinal"])
        different = motion_parent.first_difference(a.events, j.events)
        require(different is None, "movement history", row["tick"], row["ordinal"], different)
        history.update(repr(a.events).encode("ascii"))
        return item, Counter(key for key, n in points), len(a.events)


def linked(folder, images, groups):
    corpus = native.corpus(groups, 1)
    totals = {k: len(v) for k, v in groups.items()}
    report = {}
    for label, path in images.items():
        pieces = {} if label == "A" else trig_fourth_native.additions("R") | {
            trig_fourth.HELPER: trace.STOP-trig_fourth.HELPER}
        directory = Path(folder)/label
        program = native.compile_fixture(directory, path, pieces)
        actual = native.run_one(directory/"motion", corpus)
        require({k: v["calls"] for k, v in actual.items()} == totals
                and not any(v["ns"] for v in actual.values()), "native coverage")
        report[label] = dict(elf=program["image_sha256"], fixture=program["binary_sha256"], checks=actual)
    require(report["A"]["checks"] == report["J"]["checks"], "native complete results")
    return dict(calls=sum(totals.values()), payload=sha256(corpus.payload).hexdigest(),
                outputs=sha256(corpus.outputs).hexdigest(), programs=report)
