"""Inspect local 4.6.2 saves without exporting names, flags or game data.

Read the game's unindented top-level fields. The serialized DLC requirement
is a compatibility check, not a list of every installed or active package.
"""
from dataclasses import dataclass
from hashlib import sha256
import io
import json
from pathlib import Path
import re
from zipfile import ZipFile


def digest(data):
    return sha256(data).hexdigest()


def block(data, field):
    prefix = b"\n" + field + b"=\n{"
    start = data.index(prefix) + len(prefix)
    end = data.index(b"\n}\n", start)
    return data[start:end]


def scalar(data, field):
    prefix = b"\n" + field + b"="
    start = data.index(prefix) + len(prefix)
    return data[start:data.index(b"\n", start)].strip(b'"')


def header(data):
    if not data.startswith(b'version="Corona Borealis v4.6.2"\n'):
        raise ValueError("unexpected save version")
    date = scalar(data, b"date").decode("ascii")
    field = b"required_dlcs"
    if b"\nrequired_dlcs=" not in data:
        return date, ()
    lines = block(data, field).splitlines()
    names = []
    for line in lines:
        if not line.strip():
            continue
        name = re.fullmatch(rb'\s*"([^"]+)"\s*', line)
        if not name:
            raise ValueError("unrecognized DLC entry")
        names.append(name[1].decode("utf-8"))
    if len(set(names)) != len(names):
        raise ValueError("duplicate DLC requirement")
    return date, tuple(sorted(names))


@dataclass(frozen=True)
class Snapshot:
    image: str
    state: str
    galaxy: str
    date: str
    tick: int
    rng: int
    dlcs: tuple[str, ...]
    flags: tuple[bytes, ...]

    def summary(self):
        return dict(save=self.image, gamestate=self.state, galaxy=self.galaxy,
                    date=self.date, tick=self.tick, random_count=self.rng,
                    required_dlcs=list(self.dlcs), flag_count=len(self.flags))


def read_save(path):
    raw = path.read_bytes()
    with ZipFile(io.BytesIO(raw)) as z:
        meta = z.read("meta").replace(b"\r\n", b"\n")
        state = z.read("gamestate")
    data = state.replace(b"\r\n", b"\n")
    date, required = header(meta)
    if header(data) != (date, required):
        raise ValueError("save headers disagree on date or DLC")
    flags = block(data, b"flags")
    keys = tuple(re.findall(rb"^\t([^\s=][^=\n]*)=", flags, re.M))
    return Snapshot(digest(raw), digest(state), digest(block(data, b"galaxy")),
                    date, int(scalar(data, b"tick")), int(scalar(data, b"random_count")),
                    required, keys)


def indexed(folder):
    for row in json.loads((folder / "index.json").read_text()):
        snapshot = read_save(folder / (row["date"] + ".sav"))
        if (snapshot.image, snapshot.date) != (row["sha256"], row["date"]):
            raise ValueError(f"input differs from index at {row['date']}")
        yield snapshot


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="An indexed save directory or a single save")
    source = parser.parse_args().source
    rows = indexed(source) if source.is_dir() else [read_save(source)]
    print(json.dumps([row.summary() for row in rows], indent=2))
