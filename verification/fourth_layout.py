"""Compare both D layouts with the proven Ra product and validate the added entry."""
from io import BytesIO
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
from patcher import build,unwind,V25RA,ORIGINAL,composed,packed_roots as packed
from . import fourth_paths as d,bridge_layout,inplace_closure,signed_all,page_roots
from .register_machine import code_at
from .root_flow import require,START as COORD


ORIGINAL_PROOF=Path(__file__).resolve().parents[1]/"evidence/proof-v25ra.json"


def incoming(image,config,details):
    plan=config.PLAN
    end=build.CODE+plan.width
    inherited=build.CODE+packed.RA.width
    targets={}
    for name,row in details.items():
        targets.update(signed_all.Profile.gates(image,name,row["positions"]))
    constants=signed_all.Profile.embedded(image,end,details)
    gate=d.HOOK
    require(not targets.keys()&constants.keys() and gate not in targets|constants,"overlap")
    targets[gate]=d.ENTRY
    bridge_layout.tail_entries(image,end,targets|constants)
    gap=code_at(image,(inherited,d.ENTRY))
    require(all(op.mnemonic=="nop" for op in gap.values()),"non-padding before the fourth body")
    anchor=code_at(image,(d.HOOK,d.WIDE))[d.HOOK]
    require(anchor.mnemonic in ("jmp","jno") and anchor.operands[0].imm==d.ENTRY,"unbound entry")
    regions=composed.sites("v24e")|{"root_d":("fourth",d.START,d.WIDE,d.EXIT,d.RETRY)}
    old=signed_all.Profile.incoming(image,{},other=inplace_closure.guarded(regions))
    edges=inplace_closure.frames(image,regions)
    references=inplace_closure.data_references(image,regions|{"tail":("tail",build.RX_END,end,0,0)})
    return dict(old=old,frames=edges,data=references,
                direct={hex(a):hex(b) for a,b in targets.items()},
                embedded={hex(a):hex(b) for a,b in constants.items()})


def check(raw,ra,trial,bridge,config):
    """No new bytes outside the cut, extension, two length fields and one auxiliary FDE extent."""
    plan=config.PLAN
    require(build.digest(raw)==ORIGINAL and build.digest(ra)==V25RA and
            build.digest(trial)==plan.product and build.digest(bridge)==plan.parent,"product identity")
    layout=page_roots.image_layout(raw,trial,bridge,plan)
    index=page_roots.frames(raw,trial,plan)
    stock,image=[ELFFile(BytesIO(blob)) for blob in (raw,trial)]
    table=unwind.index(image)
    frame0=dict(table)[COORD]
    addr,info=unwind._info(image)
    frame=info._parse_entry_at(frame0-addr)
    rule=unwind._state(frame,d.START)
    require(rule==(index["cfa"],index["slots"]) and
            all(unwind._state(frame,i)==rule for i in range(d.START,d.EXIT+1)),
            "different stack state at D")
    require(raw[d.START:d.EXIT]==ra[d.START:d.EXIT],"changed baseline")
    a,b=config.SITES["root_d"][1:3]
    prev=build.CODE+packed.RA.width
    end=build.CODE+plan.width
    at=stock["e_phoff"]+stock["e_phentsize"]*3+32
    width=int(index["shared"],16)+12
    require(index["shared"]==hex(0x425a580),"auxiliary FDE location")
    allowed=[(at,at+16),(a,b),(prev,end),(width,width+4)]
    cursor=0
    for left,right in allowed:
        require(cursor<=left<right and trial[cursor:left]==ra[cursor:left],"other edit",hex(left))
        cursor=right
    require(trial[cursor:]==ra[cursor:] and not any(ra[prev:end]),"different tail or overlap")
    recorded=json.loads(ORIGINAL_PROOF.read_bytes())
    require(recorded["candidate"]==V25RA and recorded["version"]=="v25ra","parent certificate")
    details=recorded["paths"]["roots"]
    flows=incoming(trial,config,details)
    return dict(layout=layout,index=index,relative_to=V25RA,prior=build.digest(ORIGINAL_PROOF.read_bytes()),
                exposure=[dict(start=hex(a),stop=hex(b),different=sum(x!=y for x,y in zip(ra[a:b],trial[a:b])))
                          for a,b in allowed],edges=flows)
