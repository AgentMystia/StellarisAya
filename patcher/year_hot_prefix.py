"""Retain a short scalar prefix and only redirect longer modifier queries."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import ORIGINAL, angle_product, build, fourth_cost, year_hot
from .page_roots import require


SOURCE = build.PATCHES/"year_hot_prefix.S"
WIDTH = 8
SITES = {k:year_hot.SITES[k] for k in ("combine","ship_a","ship_b")}
TARGETS = {k:year_hot.TARGETS[k] for k in SITES}
CHANGES = {
    "combine":("modifier",0xa37dbe,0xa37de3,0xa37de3,0xa37d20),
    "ship_a":("modifier",0x1ca2aef,0x1ca2b15,0x1ca2b15,0x1ca2b53),
    "relation":("modifier",0x1ca2bcb,0x1ca2be9,0x1ca2c2d,0x1ca2be9),
    "ship_b":("modifier",0x1ca2c05,0x1ca2c10,0x1ca2c3f,0x1ca2c74),
    "empty":("modifier",0x1ca2c37,0x1ca2c3c,0x1ca2c3c,0x1ca2c3c),
}


def grouped():
    text = year_hot.SOURCE.read_text()
    shared = text[text.index(".macro hit "):text.index("\nsearch ship_a,")]
    gate = r""".section .site_\name,"ax",@progbits
    jmp lookup_\name
"""
    require(shared.count(gate)==shared.count("    .cfi_endproc")==1,"guard template")
    shared = shared.replace(gate,"")
    before = r"""    original_frame \name
    .ifnc \name,combine
        jle .Lzero_\name
    .endif"""
    after = r"""    .ifc \name,ship_a
.Lzero_\name:
        xor r8d,r8d
        jmp ship_a_miss
    .endif
    .ifc \name,ship_b
.Lzero_\name:
        xor eax,eax
        add rax,r8
        jmp 0x1ca2c3c
    .endif
    .cfi_endproc"""
    return shared.replace(r"    original_frame \name",before).replace("    .cfi_endproc",after)


def unchanged(m,image):
    require(build.digest(m)==angle_product.PRODUCT,"unexpected M")
    pos = build.RX_START
    for _,first,end,_,_ in CHANGES.values():
        require(pos<first<end and m[pos:first]==image[pos:first],"other changed code",hex(first))
        pos = end
    end = build.CODE+fourth_cost.PLAN.width
    require(m[pos:end]==image[pos:end],"changed M implementation")


def construct(raw,m,folder,prefix):
    require(__debug__ and build.digest(raw)==ORIGINAL and prefix in (8,16),"original and threshold")
    folder = folder.resolve()
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as work:
        here = Path(work)
        (here/"loops.S").write_bytes(SOURCE.read_bytes())
        (here/"motion.inc").write_text(year_hot.motion_include(m))
        (here/"grouped.inc").write_text(grouped())
        with patch.object(build,"PATCHES",here):
            build._emit(here,raw,CHANGES|year_hot.MOTION,{"year_hot_prefix"},
                        {f"PREFIX={prefix}",f"WIDTH={WIDTH}"},2048)
        trial = (here/"stellaris").read_bytes()
        unchanged(m,trial)
        note = json.loads((here/"manifest.json").read_bytes())
        note.update(parent=build.digest(m),source=build.digest(SOURCE.read_bytes()),
                    grouped=build.digest(grouped().encode()),width=WIDTH,prefix=prefix)
        require(note["sha256"]==build.digest(trial),"wrong manifest")
        with (folder/"manifest.json").open("x") as file:
            print(json.dumps(note,sort_keys=True,indent=1),file=file)
        (here/"stellaris").rename(folder/"stellaris")
    return trial
