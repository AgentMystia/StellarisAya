"""Build two long-vector ship specializations from the verified M layout."""
import json
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory
from unittest.mock import patch

from capstone import CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
from . import ORIGINAL,angle_product,build,unwind,year_hot
from .page_roots import require


SOURCE = build.PATCHES/"year_hot_ship.S"
FAST = unwind.FAST
FIRST,HEAD,SECOND,STOP = 0x1ca2ae0,0x1ca2b00,0x1ca2c00,0x1ca2c85
DELTA = FAST+32-HEAD
EDIT = (0x1ca2aef,0x1ca2b15)
MIDDLE = ((HEAD+0x15,SECOND),(SECOND+0x10,SECOND+0x37))
GROUPS = {"ship_a":FAST+512,"ship_b":FAST+896}
VERSIONS = ("L63","T63")
SITES = dict(ship_a=("modifier",*EDIT,HEAD+0x15,HEAD+0x53))


def unchanged(m,trial):
    a,b = EDIT
    require(build.digest(m)==angle_product.PRODUCT and
            trial[build.RX_START:a]==m[build.RX_START:a] and
            trial[b:build.LIMIT]==m[b:build.LIMIT],"different M executable outside ship site")


def relocate(raw,start,end):
    """In-frame relative jumps keep their encodings. Rebase data references only."""
    from verification.register_machine import DIS
    data = bytearray(raw[start:end])
    decoded = list(DIS.disasm(bytes(data),start))
    require(decoded and decoded[-1].address+decoded[-1].size==end,"unexpected middle extent")
    for ins in decoded:
        require(not ins.group(CS_GRP_CALL),"unexpected call in ship query")
        if ins.group(CS_GRP_JUMP):
            arg = ins.operands[0]
            require(arg.type==X86_OP_IMM and (HEAD<=arg.imm<=SECOND+0x37 or
                    arg.imm in (SECOND+0x3f,SECOND+0x74)),"outside continuation")
        for arg in ins.operands:
            if arg.type==X86_OP_MEM and arg.mem.base==X86_REG_RIP:
                require(ins.disp_size==4,"unexpected data reference")
                pack_into("<i",data,ins.address-start+ins.disp_offset,arg.mem.disp-DELTA)
    return bytes(data)


def grouped():
    """Use the checked page-guarded Y8 body in one shared unwinding region."""
    text = year_hot.SOURCE.read_text()
    text = text[text.index(".macro hit "):text.index("\nsearch ship_a,")]
    for old in (r""".section .site_\name,"ax",@progbits
    jmp lookup_\name
""",r"    original_frame \name","    .cfi_endproc"):
        require(text.count(old)==1,"changed Y8 template")
        text = text.replace(old,"")
    return text.replace(r"lookup_\name:",r".Lbody_\name:")


def construct(raw,m,folder,kind):
    require(__debug__ and kind in VERSIONS and build.digest(raw)==ORIGINAL
            and build.digest(m)==angle_product.PRODUCT and raw[FIRST:STOP]==m[FIRST:STOP],
            "invalid ship controls")
    folder = folder.resolve()
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as work:
        here = Path(work)
        (here/"loops.S").write_bytes(SOURCE.read_bytes())
        (here/"motion.inc").write_text(year_hot.motion_include(m))
        (here/"grouped.inc").write_text(grouped())
        fragments = dict(middle=relocate(raw,*MIDDLE[0]),collision=relocate(raw,*MIDDLE[1]),
                         anchor_a=raw[HEAD:HEAD+9],anchor_b=raw[SECOND:SECOND+9],
                         scalar=raw[HEAD:HEAD+16])
        for key,content in fragments.items():
            (here/f"{key}.inc").write_text(".byte "+",".join(map(str,content))+"\n")
        options = {"WIDTH=8"}|({"SHORT_AL"} if kind=="T63" else set())
        with patch.object(build,"PATCHES",here):
            build._emit(here,raw,SITES|year_hot.MOTION,{"year_hot_ship"},options,1536)
        trial = (here/"stellaris").read_bytes()
        unchanged(m,trial)
        note = json.loads((here/"manifest.json").read_bytes())
        note.update(parent=angle_product.PRODUCT,kind=kind,source=build.digest(SOURCE.read_bytes()),
                    grouped=build.digest(grouped().encode()),threshold=63)
        require(note["sha256"]==build.digest(trial),"wrong ship manifest")
        with (folder/"manifest.json").open("x") as f:
            print(json.dumps(note,sort_keys=True,indent=1),file=f)
        (here/"stellaris").rename(folder/"stellaris")
    return trial
