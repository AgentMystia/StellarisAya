"""Three register-only positive root paths in the last original RX page."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from . import ORIGINAL, V24E, V24K, build, composed, inplace, piecewise, unwind


EXPECTED = "db0d0c8c158e2cfb89ac3c1d9bf6e5511fc45c3c4e1cf27411ef6072876ca427"
SITES = {
    "root_a": ("bridge", 0x1c2c737, 0x1c2c744, 0x1c2c74c, 0x1c2c74c),
    "root_b": ("bridge", 0x1c2bb70, 0x1c2bb80, 0x1c2bce9, 0x1c2bce9),
    "root_c": ("bridge", 0x1c2cc70, 0x1c2cc80, 0x1c2ccc4, 0x1c2ccc4),
}


def assemble(raw, base, folder, *, sites=SITES, source_name="bridge_roots.S", expected=EXPECTED):
    if not __debug__ or build.digest(raw) != ORIGINAL or build.digest(base) != V24K:
        raise ValueError("expected 27144646 and v24k")
    roots = inplace.compile_blocks(folder, ("linear",), definitions=composed.DEFS)
    linear, _ = inplace.replace(base, roots)
    if build.digest(linear) != V24E:
        raise ValueError("expected v24e")
    original = ELFFile(BytesIO(raw))
    frames = unwind.directives(original, sites, folder/"frames.inc")
    source = build.PATCHES.resolve()/source_name
    (folder/"loops.S").write_text(f'#include "frames.inc"\n#include "{source}"\n')
    with patch.object(build, "PATCHES", folder):
        chunks, linked = build.compile_code(folder, set(), sites)
    gates = {}
    for name, (_, a, b, _, _) in sites.items():
        pc, body = gates[name] = chunks.pop(".site_"+name)
        if (pc, pc+len(body)) != (a, b):
            raise ValueError("gate does not fit", name)
    code, body = chunks.pop(".extra")
    stop = code+len(body)
    if (chunks or code != build.CODE or not code < stop <= build.LIMIT
            or any(raw[build.RX_END:build.LIMIT])):
        raise ValueError("unexpected executable layout")
    fixed, regions = inplace.replace(linear, gates)
    image = bytearray(fixed)
    image[code:stop] = body
    size = stop-build.RX_START
    pack_into("<QQ", image, original["e_phoff"]+3*original["e_phentsize"]+32, size, size)
    index = unwind.add(image, original, linked, frames, code, len(body))
    if build.digest(image) != expected:
        raise ValueError("unexpected bridge digest", build.digest(image))
    result = dict(original=ORIGINAL, base=V24K, linear=V24E, sha256=build.digest(image),
                  gates=regions, code=code, size=len(body), unwind=index)
    return bytes(image), result


def make(raw, base, folder):
    folder.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        image, record = assemble(raw, base, Path(tmp).resolve())
    path = folder/"stellaris"
    with path.open("xb") as stream:
        stream.write(image)
    path.chmod(0o500)
    with (folder/"manifest.json").open("x") as stream:
        json.dump(record, stream, indent=1, sort_keys=True)
        stream.write("\n")
    print("bridge", record["sha256"], record["size"], "bytes inside original RX page")
    return image, record


def build_from_stock(raw, folder):
    """Create K and E in temporary storage. Leave only H in a fresh folder."""
    if folder.exists():
        raise FileExistsError(folder)
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        base = composed.make(Path(tmp), raw, "v24k")
        return make(raw, base, folder)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--stock", type=Path, default=piecewise.STOCK)
    parser.add_argument("--base", type=Path, help="optional existing checked v24k")
    args = parser.parse_args()
    if args.base:
        make(args.stock.read_bytes(), args.base.read_bytes(), args.folder.resolve())
    else:
        build_from_stock(args.stock.read_bytes(), args.folder.resolve())
