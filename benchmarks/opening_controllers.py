"""Separate serialized AI owners from physical observations on the 2200 fixture.

No inferred row is allowed into a raw comparison. The optional projection drops
a payload only after checking *all* seven words against an independently fixed
pattern, the two country rosters and the exact four-tick lifetime.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re

from . import calendar_stream as calendar
from .controlled_history import check_save, digest, require, validate

INPUT = "dea4abaea20db2f0bfbace3807d43d367f66f7d8d01fb0b506a210612c389cb1"
INITIAL = "262962a01a4cf27a82d7f217dcac0e6752ada8f84fcb834021881da7d7464d1e"
SLOTS = "05dc29b016830a814148cbcb258432483c23725c91b960d10e56ef5e0570f8ac"
MARKER = (1, 1, 1, 1, 1, 2812979654, 4294967295)
ROW = MARKER[:2] + MARKER[5:]


def roster(raw):
    """Only the versioned, tab-indented text-save representation."""
    key = b"\ncountry=\n{\n"
    require(raw.count(key) == 1, "ambiguous country section")
    start = raw.index(key)
    section = raw[start:raw.index(b"\n}", start)]
    matches = list(re.finditer(rb"\n\t(\d+)=\n\t\{\n", section))
    require(matches and len(matches) == section.count(b"\n\t{\n"), "country records")
    rows = []
    for i, match in enumerate(matches):
        country = int(match[1])
        body = section[match.start():matches[i+1].start() if i+1 < len(matches) else None]
        require(body.endswith(b"\n\t}"), "incomplete country")
        marker = b"\n\t\tai="
        if marker not in body:
            rows.append((country, None))
            continue
        require(body.count(marker) == body.count(marker+b"\n\t\t{\n") == 1, "ambiguous AI")
        begin = body.index(marker)
        ai = body[begin:body.index(b"\n\t\t}", begin)]
        pairs = []
        for prefix in (b"", b"synced_"):
            for name in (b"count", b"seed"):
                found = re.findall(rb"\n\t\t\t" + prefix + b"random_" + name + rb"=(\d+)(?=\n|$)", ai)
                require(len(found) == 1, "missing or duplicate AI value")
                pairs.append(int(found[0]))
        rows.append((country, tuple(pairs)))
    return rows


@dataclass(frozen=True)
class Opening:
    rows: tuple

    @classmethod
    def from_archives(cls, original, paused):
        require(sha256(original).hexdigest() == INPUT and sha256(paused).hexdigest() == INITIAL,
                "unrecognized opening files")
        a, b = map(roster, (original, paused))
        require([(k, v is None) for k,v in a] == [(k, v is None) for k,v in b]
                and digest([k for k,_ in b]) == SLOTS
                and [k for k,v in b if v is not None] == list(range(54, 61)),
                "changed opening roster")
        return cls(tuple(b))

    def check_initial(self, snap, save):
        state = validate(snap)
        require((state["day"], state["tick"]) == (792000, 0)
                and snap["controllers"] == [[k, *(v if v is not None else ROW)] for k,v in self.rows],
                "opening AI payload")
        check_save(self.serialized(snap), save)

    def physical_checkpoint(self, save):
        """Derive the expected raw order from the archive and a fixed marker for absent AI."""
        rows = [v if v is not None else ROW for _,v in self.rows]
        def pairs(j):
            return digest([[row[j+1], row[j]] for row in rows])
        return dict(save, private=len(rows), controllers=len(rows),
                    private_sha256=pairs(0), synced_sha256=pairs(2))

    def serialized(self, snap):
        state = validate(snap)
        if (state["day"], state["tick"]) >= (792000, 4):
            return snap
        controllers = []
        require(state["day"] == 792000, "wrong opening day")
        for (cid, value), row in zip(self.rows, snap["controllers"], strict=True):
            require(cid == row[0] and (tuple(row[1:]) == ROW) == (value is None),
                    "opening identity or sentinel")
            controllers.append(row if value is not None else [cid, None, None, None, None])
        return dict(snap, controllers=controllers)

    def lines(self, rows):
        for i, row in enumerate(rows):
            yield json.dumps(self.serialized(json.loads(row))).encode()+b"\n" if i < 4 else row

    def projection(self, raw, lines, save):
        """Raw and projected hashes are both required. Never search for a matching encoding."""
        physical = calendar.audit(raw, iter(lines), save)
        require(len(lines) == 3600 and physical["unattached"] == 0, "incomplete raw opening")
        self.check_initial(json.loads(lines[0]), save)
        unused = [cid for cid,value in self.rows if value is None]
        require(len(unused) == 54, "missing marker owners")
        prefix = []
        size = 0
        for i, (_, live, missing) in enumerate(calendar.frames(raw)):
            markers = [row[0] for row in live if row[1:] == MARKER]
            require(not missing and markers == (unused if i < 4 else []), "marker payload or duration")
            if i < 4:
                snap = self.serialized(json.loads(lines[i]))
                observed = {r[0]:r[3:6] for r in live if r[0] not in unused}
                prefix.append(calendar.encode(snap, observed))
                size += calendar.HEADER.size + len(live)*calendar.COUNTRY.size
        derived = b"".join(prefix) + raw[size:]
        check = calendar.audit(derived, self.lines(lines), save)
        require(check["controllers"] == 221504 and check["unattached"] == 216
                and physical["controllers"] == 221720, "unexpected controller coverage")
        return dict(physical, serialized=check, copy_from_raw=size, absent_ids_sha256=digest(unused))
