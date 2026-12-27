"""Reassemble only the two registered C-position choices over the G source."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from . import bridge_roots, build, composed, guarded_roots as g, piecewise


EXPECTED = dict(base=g.EXPECTED,
                gate="68302a3c7fbc5e69fe6c4afdce6d67de494e3c1ab559befd046476157432453c",
                move="34be83e8a89d2bd39d8864d3bd4e5fd99893a52794cb4c56e5f7ef6041e990f1",
                both="9cd05ac54a83a2eda949ad4888e4aab3cdc9a5929dc930169b1cd3c27171578e")


def factors(label):
    if label not in EXPECTED:
        raise ValueError(label)
    return label in ("gate","both"), 32 if label in ("move","both") else 0


def source(label):
    """Pin each edited source fragment. Leave the default G file untouched."""
    gate, pad = factors(label)
    path = build.PATCHES.resolve()
    text = (path/"guarded_roots.S").read_text()

    def replace(old, new):
        nonlocal text
        if text.count(old) != 1:
            raise ValueError("G source mismatch", old)
        text = text.replace(old, new)

    replace('#include "inline_small_roots.S"', f'#include "{path}/inline_small_roots.S"')
    if gate:
        old = r"""    cmp rcx,8
    jae lookup_\site
    lea eax,[rcx+rcx*2+24]
    jmp .Ltiny_\site"""
        new = r""".ifc \site,root_c
    .byte 0x48,0x81,0xf9
    .long 8
    jae lookup_\site
    jmp .Ltiny_\site
    nop
.else
"""
        replace(old, new+old+"\n.endif")
        replace(".Ltiny_\\site:\n", r""".Ltiny_\site:
.ifc \site,root_c
    lea eax,[rcx+rcx*2+24]
.endif
""")
        replace("    .fill 4,1,0x90", ".ifnc \\site,root_c\n    .fill 4,1,0x90\n.endif")
    if pad:
        replace(".p2align 5\n", ".p2align 5\n.ifc \\site,root_c\n    .fill 32,1,0x90\n.endif\n")
    return text


def assemble(raw, base, folder, label):
    script = folder/"experiment.S"
    script.write_text(source(label))
    return bridge_roots.assemble(raw, base, folder, sites=g.SITES, source_name=script.resolve(),
                                 expected=EXPECTED[label])


def make(raw, folder):
    folder.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=folder) as tmp:
        base = composed.make(Path(tmp),raw,"v24k")
    for key in EXPECTED:
        target = folder/key
        target.mkdir(mode=0o700)
        with TemporaryDirectory(dir=target) as tmp:
            image, record = assemble(raw, base, Path(tmp),key)
        path = target/"stellaris"
        with path.open("xb") as out:
            out.write(image)
        path.chmod(0o500)
        with (target/"manifest.json").open("x") as out:
            json.dump(record,out,sort_keys=True,indent=1)
            out.write("\n")
        print(key,record["sha256"],record["size"])


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path,default=piecewise.STOCK)
    args = cli.parse_args()
    make(args.stock.read_bytes(),args.folder.resolve())
