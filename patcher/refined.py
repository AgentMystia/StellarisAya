"""Separately switchable research builds, never used by the installer."""
import argparse
import json
from pathlib import Path

from . import build

# Keep the name, validity, membership and cleanup loops entirely in place.
LENGTH = ("name_length", 0x107620F, 0x1076213, 0x1076213, 0x10761F7)
GROUPS = {
    "scans": build.PRECISE_SCANS,
    "roots": {k: v for k, v in build.SITES.items() if v[0] == "roots"},
    "release": {"release_hint": build.SITES["release_hint"]},
    "visibility": {"visibility": build.SITES["visibility"]},
    "length": {"rarity": LENGTH},
}
OPTIONS = {
    "scans": {"precise_reads", "ordered_flag", "quad_scans", "exact_cursor"},
    "visibility": {"guard_hint", "precise_reads", "exact_visibility"},
    "release": {"current_rows", "exact_release"},
}


def selection(groups):
    if not groups or set(groups) - GROUPS.keys():
        raise ValueError("unknown or empty group selection")
    sites = {}
    options = set()
    for name, entries in GROUPS.items():
        if name in groups:
            sites.update(entries)
            options.update(OPTIONS.get(name, ()))
    return sites, {site[0] for site in sites.values()}, options


def make(folder, raw, groups=tuple(GROUPS)):
    if build.digest(raw) != build.SHA:
        raise ValueError("Unsupported original SHA-256")
    sites, active, options = selection(groups)
    if "scans" in groups:
        build._emit(folder, raw, sites, active, options, 8192)
        return
    if set(groups) != {"length"}:
        raise ValueError("select scans for an out-of-line build")
    # The in-place branch does not introduce a frame.
    (folder / "frames.inc").touch(exist_ok=False)
    chunks, _ = build.compile_code(folder, active, sites, options)
    a, b = LENGTH[1:3]
    address, code = chunks.pop(".site_rarity")
    if (address, code, chunks) != (a, bytes.fromhex("75e66690"), {}):
        raise ValueError("unexpected in-place name test", address, code, chunks)
    data = raw[:a] + code + raw[b:]
    manifest = dict(original=build.SHA, sha256=build.digest(data),
                    features=["name_length"], regions=[dict(name="rarity", start=a, end=b,
                    old_sha=build.digest(raw[a:b]), new_sha=build.digest(code))])
    with (folder / "manifest.json").open("x") as stream:
        json.dump(manifest, stream, indent=2)
        stream.write("\n")
    path = folder / "stellaris"
    with path.open("xb") as stream:
        stream.write(data)
    path.chmod(0o500)
    print("Built in-place length check", manifest["sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("output", type=Path, help="new private output directory")
    parser.add_argument("--groups", nargs="+", default=list(GROUPS), choices=GROUPS)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True)
    make(args.output, args.original.read_bytes(), args.groups)
