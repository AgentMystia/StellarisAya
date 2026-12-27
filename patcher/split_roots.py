"""A split-width integer-root trial with two upper-band tangents."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from . import bridge_roots, composed, piecewise


SITES = bridge_roots.SITES | {
    "root_a": ("split", 0x1c2c70e, 0x1c2c74c, 0x1c2c74c, 0x1c2c74c),
}
EXPECTED = "37da20ceb3d96c9f7ef306a3cc7c3059c3f55de36a38a396b05d9657e1152a32"


def build_from_stock(raw, folder, *, sites=SITES, source_name="split_roots.S", expected=EXPECTED):
    folder.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        base = composed.make(Path(tmp), raw, "v24k")
        image, manifest = bridge_roots.assemble(raw, base, Path(tmp).resolve(), sites=sites,
                                                 source_name=source_name, expected=expected)
    path = folder/"stellaris"
    with path.open("xb") as stream:
        stream.write(image)
    path.chmod(0o500)
    with (folder/"manifest.json").open("x") as stream:
        json.dump(manifest, stream, indent=1, sort_keys=True)
        stream.write("\n")
    print(source_name, manifest["sha256"], "bytes", manifest["size"])
    return image, manifest


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--stock", type=Path, default=piecewise.STOCK)
    args = parser.parse_args()
    build_from_stock(args.stock.read_bytes(), args.folder.resolve())
