"""D8 and D2. Preserve the full first-read fault state with a signed low-byte loop."""
import json
from unittest.mock import patch

from . import build,year_hot_prefix as prior
from .page_roots import require


SOURCE = build.PATCHES/"year_hot_low.S"
CHANGES = dict(prior.CHANGES)
CHANGES.update(combine=("modifier",0xa37dd9,0xa37de3,0xa37de3,0xa37d20),
               ship_b=("modifier",0x1ca2c09,0x1ca2c10,0x1ca2c3f,0x1ca2c74),
               count=("modifier",0x1ca2ae9,0x1ca2aeb,0x1ca2b10,0x1ca2aeb))
CHANGES = dict(sorted(CHANGES.items(),key=lambda item:item[1][1]))
GROUPED = prior.grouped


def grouped(second):
    text = GROUPED()
    old = r"    jne \head"
    require(text.count(old)==1 and text.count("    .cfi_endproc")==1,"changed Y8 page guard")
    # The original read may begin a run of up to 64 low-byte comparisons.
    # Consequently it must be reached at the actual crossing, not up to
    # seven words before it. Keep the old group and end-of-list checks.
    text = text.replace(old,r"""    .byte 0x0f,0x85
    .long .Lpage_\name-.-4""")
    footer = r""".Lpage_\name:
    lea \cur,[\base+\cur+3]
    test \low,4092
    jz .Lcross_\name
    sub \cur,\base
    sub \cur,3
    cmp dword ptr [\base+\cur],\key
    je \name\()_hit
    add \cur,4
    cmp \end,\cur
    jne .Lpage_\name
    jmp \name\()_miss
.Lcross_\name:
    sub \cur,\base
    sub \cur,3
    cmp \end,\cur
    jmp \head
    .cfi_endproc"""
    text = text.replace("    .cfi_endproc",footer)
    if second:
        pos = r"    cmp \end,\cur"+"\n"+r"    je \name\()_miss"+"\n"+r"    sub \end,\cur"
        require(text.count(pos)==1,"wrong group beginning")
        text = text.replace(pos,r"""    .ifc \name,ship_b
        cmp edi,4
        je .Lsecond
    .endif
"""+pos)
        text = text.replace(r".Lpage_\name:",r"""    .ifc \name,ship_b
.Lsecond:
        cmp r11,rdi
        jmp 0x1ca2c00
    .endif
.Lpage_\name:""")
    return text


def construct(raw,m,folder,kind):
    require(kind in ("D8","D2"),"wrong modifier experiment")
    with patch.object(prior,"SOURCE",SOURCE),patch.object(prior,"CHANGES",CHANGES),\
            patch.object(prior,"grouped",lambda:grouped(kind=="D2")):
        trial = prior.construct(raw,m,folder,8)
    # Do not describe a signed condition as a fixed eight-element prefix.
    record = folder/"manifest.json"
    manifest = json.loads(record.read_bytes())
    del manifest["prefix"]
    manifest.update(condition="signed low byte",version=kind,features=["year_hot_low"])
    record.write_text(json.dumps(manifest,sort_keys=True,indent=1)+"\n")
    return trial
