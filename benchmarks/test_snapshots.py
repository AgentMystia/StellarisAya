"""Synthetic saves cover content changes without requiring any game files."""
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from .snapshots import indexed, read_save
from verification.save_flags import encode


class Saves(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.path = self.folder / "2200.01.01.sav"

    def save(self, meta, state=None):
        def header(names):
            lines = ['version="Corona Borealis v4.6.2"', 'date="2200.01.01"']
            if names:
                lines += ["required_dlcs=", "{", *(f'\t"{k}"' for k in names), "}"]
            return "\n".join(lines) + "\n"

        with ZipFile(self.path, "w") as z:
            z.writestr("meta", header(meta))
            z.writestr("gamestate", header(meta if state is None else state) +
                       "tick=6\ngalaxy=\n{\n\ttemplate=medium\n}\nflags=\n{\n"
                       "\tsecond=33\n\tfirst=\n\t{\n\t\tflag_days=123\n\t}\n"
                       "\tsecond=90\n}\nrandom_count=8801\n")
        return read_save(self.path)

    def test_content_is_a_set_but_keys_are_ordered(self):
        for names in ([], ["a"], ["a", "b"]):
            snapshot = self.save(names, names[::-1])
            self.assertEqual(snapshot.dlcs, tuple(names))
            self.assertEqual(snapshot.tick, 6)
            self.assertEqual(snapshot.rng, 8801)
            self.assertEqual(snapshot.flags, (b"second", b"first", b"second"))
            tables, queries = encode([snapshot])
            self.assertEqual(tables, [(2, 1, 2)])
            self.assertEqual(list(queries), [0, 1, 2])
            self.assertNotIn("second", json.dumps(snapshot.summary()))

    def test_missing_or_changed_content(self):
        for left, right in ((["a"], []), ([], ["b"]), (["a"], ["b"])):
            with self.assertRaisesRegex(ValueError, "headers disagree"):
                self.save(left, right)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.save(["a", "a"])

    def test_replace_an_indexed_save(self):
        original = self.save(["a"])
        data = [dict(date=original.date, sha256=original.image)]
        (self.folder / "index.json").write_text(json.dumps(data))
        self.assertEqual(list(indexed(self.folder)), [original])
        self.save(["b"])
        with self.assertRaisesRegex(ValueError, "differs from index"):
            list(indexed(self.folder))
