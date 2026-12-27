from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import unittest

from benchmarks import motion_parent as native
from verification import motion_parent as parent
from verification import motion_replay as replay


def synthetic():
    p = [0, -(1 << 63), (1 << 63) - 1, 255, 0, 0]
    return {"tick": 11, "kind": "call", "route": "other", "overlap": 0,
            "input": {"origin": list(p), "point": list(p), "coeff": [0] * 5,
                      "angle": None, "factor": None, "enabled": 0,
                      "period": replay.MASK, "db": None},
            "output": {"point": list(p), "angle": -1, "vector": [0, -1], "factor": 2}}


class Codec(unittest.TestCase):
    def test_words(self):
        item = synthetic()
        row = replay.decode(item)
        self.assertEqual(len(row), 25)
        self.assertEqual(row[1], 1 << 63)
        self.assertEqual(row[20], replay.MASK)
        self.assertEqual(replay.output_words(item["output"])[6], replay.MASK)

    def test_malformed(self):
        for name, value in [("period", 1 << 64), ("enabled", 256), ("enabled", -1),
                            ("angle", -(1 << 63) - 1), ("coeff", [0] * 4),
                            ("origin", [0, 0, 0, 1 << 32, 0, 0])]:
            item = synthetic()
            item["input"][name] = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                replay.decode(item)
        item = synthetic()
        item["overlap"] = 1
        with self.assertRaises(ValueError):
            replay.decode(item)

    def test_independent_prefix(self):
        roots = [{"tick": t, "kind": "root", "site": r, "n": i}
                 for i, (t, r) in enumerate([(1, "a"), (1, "b"), (1, "c"), (2, "a")])]
        self.assertEqual(parent.check_stream(roots, roots, True)["status"], "equal")
        self.assertEqual(parent.check_stream(roots[:3], roots, True)["status"], "observed_prefix")
        self.assertEqual(parent.check_stream(roots, roots[:3], True)["status"], "captured_prefix")
        self.assertEqual(parent.check_stream(roots, roots, False)["status"], "excluded_calls")
        for field, value in [("tick", 2), ("site", "c"), ("n", 2)]:
            changed = deepcopy(roots)
            changed[1][field] = value
            result = parent.check_stream(roots, changed, True)
            self.assertEqual(result["status"], "different")
            self.assertEqual(result["first_difference"], 1)

    def test_binary(self):
        groups = {"all": [synthetic(), synthetic()], "other": [synthetic()]}
        corpus = native.corpus(groups, 3)
        self.assertEqual(corpus, native.unpack(corpus.payload, corpus.names))
        self.assertEqual(corpus.summaries[0][0], 4)
        self.assertEqual(corpus.summaries[1][0], 3)
        summaries = b"".join(native.SUMMARY.pack(i, *corpus.verify_summaries[i], 0) for i in (1, 0))
        corpus.check(corpus.outputs + summaries, 1, False)
        with self.assertRaises(AssertionError):
            corpus.check(corpus.outputs + summaries, 0, False)
        with self.assertRaises(AssertionError):
            corpus.check(summaries, 1, True)
        with self.assertRaises(AssertionError):
            corrupt = bytearray(corpus.outputs)
            corrupt[-1] ^= 1
            corpus.check(corrupt + summaries, 1, False)

    def test_schedule(self):
        order = native.schedule()
        self.assertEqual(len(order), 8)
        for row in order:
            self.assertEqual(set(row), set(native.VARIANTS))
        manifest = {"order": order, "groups": ["x"], "summary": [[1, 0]]}
        raw = [{"pair": pair, "position": position, "variant": arm,
                "groups": {"x": {"ns": 96 if arm == "ra" else 100,
                                 "calls": 1, "check": 0, "turn": 0}}}
               for pair, row in enumerate(order) for position, arm in enumerate(row)]
        self.assertEqual(native.summarize(manifest, raw)["x"]["ra"]["stock"]["clear"], "faster")
        raw[-1]["position"] = 1
        with self.assertRaises(AssertionError):
            native.summarize(manifest, raw)


@unittest.skipUnless(Path("../../bootstrap/stellaris").is_file(), "local stock image unavailable")
class Original(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = Path("../../bootstrap/stellaris").read_bytes()
        cls.items = parent.legacy(cls.image, count=64)
        cls.reader = replay.Replay(cls.image, detailed=True)

    def test_fresh_and_reused(self):
        case = next(x for x in self.items if x["route"] == "bc")
        a = self.reader.replay_one(case)
        before = list(self.reader.events)
        self.reader.replay_one(self.items[-1])
        self.assertEqual(a, self.reader.replay_one(case))
        self.assertEqual(before, self.reader.events)
        self.assertEqual(a, replay.replay_one(self.image, case))

    def test_initial_read(self):
        for role, field in (("a", "angle"), ("bc", "factor")):
            bad = deepcopy(next(x for x in self.items if x["route"] == role))
            bad["input"][field] = None
            with self.assertRaises((ValueError, AssertionError)):
                self.reader.replay_one(bad)

    def test_observable_mutation(self):
        for route in ("a", "bc", "other"):
            case = next(x for x in self.items if x["route"] == route)
            self.reader.replay_one(case)
            bad = deepcopy(case)
            bad["output"]["vector"][0] ^= 1
            with self.assertRaises(ValueError):
                self.reader.replay_one(bad)

    def test_selected_system(self):
        base = next(x for x in self.items if x["route"] == "bc" and
                    x["input"]["db"]["state"] == "found")
        rows = [("absent", None, 0), ("bounds", None, 0), ("empty", None, 1),
                ("stale", 0x1000000, 1), ("found", 0, 1)]
        for state, slot, length in rows:
            with self.subTest(state=state):
                case = deepcopy(base)
                selected = 0 if state == "found" else 0xffffffff
                case["input"]["db"].update(state=state, slot=slot, length=length, selected=selected)
                self.reader.replay_one(case, check=False)
                self.assertEqual(self.reader.selected, [selected])

    def test_height_guard(self):
        case = deepcopy(next(x for x in self.items if x["route"] == "bc"))
        case["input"]["point"][5] = 1
        with self.assertRaisesRegex(ValueError, "height calculation"):
            self.reader.replay_one(case, check=False)
        case["input"]["point"][2] = 1
        self.reader.replay_one(case, check=False)

    def test_changed_root(self):
        self.assertEqual(parent.damage(self.image, self.items), {"a": 5, "b": 19, "c": 1})


if __name__ == "__main__":
    unittest.main()
