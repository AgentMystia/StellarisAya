"""Rebuild six ordered searches from independent verified intervals over the M product."""
from argparse import ArgumentParser
from bisect import bisect_right
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from capstone import CS_GRP_JUMP
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,angle_product,build,fourth_cost,unwind,year_hot as annual
from . import economy_dual as economy,scan_refinement as scan
from .root_flow import require


def compare_code(image,motion,year,parts):
    """Do not trust the generated manifest when checking the old executable range."""
    pos=build.RX_START
    controls={a:year[a:b] for _,a,b,_,_ in annual.BRANCHES.values()}
    for piece in parts.values():
        require(set(piece.changes).isdisjoint(controls),"duplicate address")
        controls.update(piece.changes)
    ranges={}
    for a,data in sorted(controls.items()):
        b=a+len(data)
        require(pos<=a<b<=build.RX_END,"overlapping site",hex(a))
        require(motion[pos:a]==image[pos:a],"different adjacent instruction",hex(pos),hex(a))
        require(image[a:b]==data,"wrong in-place section",hex(a))
        ranges[hex(a)]=dict(bytes=len(data),identity=build.digest(data))
        pos=b
    require(image[pos:build.RX_END]==motion[pos:build.RX_END],"different final instructions")
    pos=build.CODE+fourth_cost.PLAN.width
    require(image[build.RX_END:pos]==motion[build.RX_END:pos]==year[build.RX_END:pos],"wrong M interval")
    for p in sorted(parts.values(),key=lambda r:r.start):
        require(pos<=p.start<p.stop<=build.LIMIT and image[pos:p.start]==b"\x90"*(p.start-pos),"gap")
        require(image[p.start:p.stop]==p.body,"wrong linked helper",p.name)
        pos=p.stop
    require(not any(image[pos:build.LIMIT]),"unexpected trailing code")
    fast=ELFFile(BytesIO(year)).get_section_by_name(".text.aya")
    require(fast["sh_addr"]==fast["sh_offset"]==unwind.FAST and
            fast.data()==image[unwind.FAST:unwind.FAST+fast.data_size],"changed modifier helpers")
    changed=sum(a!=b for pc,data in controls.items()
                for a,b in zip(data,motion[pc:pc+len(data)],strict=True))
    return dict(regions=ranges,modified_bytes=changed,fast=build.digest(fast.data()))


def controls(image,motion,year,parts):
    item=next(iter(parts.values()))
    examples={item.head+9:"wrong in-place section",item.head+8:"different adjacent instruction",
              item.start+1:"wrong linked helper",build.CODE+1:"wrong M interval",unwind.FAST+1:"changed modifier helpers"}
    output={}
    changed=bytearray(image)
    for index,text in examples.items():
        changed[index]^=1
        try:
            compare_code(changed,motion,year,parts)
        except ValueError as e:
            require(e.args[0]==text,"mutation detected elsewhere",text,e)
            output[hex(index)]=text
        else:
            raise ValueError("missed negative",hex(index))
        finally:
            changed[index]^=1
    return output


def frames(stock,motion,year,image,parts):
    raw,prior,alone,joint=(ELFFile(BytesIO(v)) for v in (stock,motion,year,image))
    known=unwind.index(raw)
    other=scan.extensions(alone)
    current=scan.extensions(joint)
    require(unwind.index(joint)[:len(known)]==known and
            len(unwind.index(joint))==len(known)+len(current)==len(known)+7,"wrong unwind index")
    require(set(other)=={build.CODE,*annual.TARGETS.values()} and
            set(current)==set(other)|set(economy.AT.values()),"unexpected new frame")
    require(raw.get_section_by_name(".eh_frame").data()==joint.get_section_by_name(".eh_frame").data(),
            "original records")
    base,reader=unwind._info(raw)
    mbase,old=unwind._info(prior)
    helper=old._parse_entry_at(dict(unwind.index(prior))[build.CODE]-mbase)
    covered={}
    for address,moved in current.items():
        end=address+moved["address_range"]
        require(scan.covered(joint,address,end) and moved["initial_location"]==address,"range",hex(address))
        if address in other:
            original=other[address]
            require(original["address_range"]==end-address and
                    year[address:end]==image[address:end] and
                    all(unwind._state(moved,p)==unwind._state(original,p) for p in range(address,end)),
                    "modifier or M rule",hex(address))
            if address==build.CODE:
                require(end-address==helper["address_range"]==fourth_cost.PLAN.width and
                        all(unwind._state(helper,p)==unwind._state(moved,p) for p in range(address,end)),
                        "M recovery rules")
        else:
            item,=[o for o in parts.values() if o.start==address]
            frame_pc=known[bisect_right(known,(item.head,1<<62))-1][1]
            parent=reader._parse_entry_at(frame_pc-base)
            state=unwind._state(parent,item.head)
            require(item.stop==end and all(unwind._state(moved,p)==state for p in range(address,end)),
                    "economy recovery rules")
        covered[hex(address)]=dict(bytes=end-address,cfa=unwind._state(moved,address)[0])
    return dict(original=len(known),added=covered,positions=sum(v["bytes"] for v in covered.values()))


def bridges(stock,image,parts):
    """Reject any branch into a moved search from another site's code or data."""
    old=ELFFile(BytesIO(stock))
    new=ELFFile(BytesIO(image))
    extensions=scan.extensions(new)
    entries=unwind.index(old)
    base,reader=unwind._info(old)
    owners={}
    code={}
    allowed=set()
    roles=dict(annual.TARGETS)|economy.AT
    for name,helper in roles.items():
        h=build.SITES[name][1]
        low,idx=entries[bisect_right(entries,(h,1<<62))-1]
        high=low+reader._parse_entry_at(idx-base)["address_range"]
        caller=scan.instructions(image,low,high)
        stops={x.address for x in caller if x.mnemonic=="jmp" and scan.immediate(x)==helper}
        expect=parts[name].relay if name in parts else annual.BRANCHES[name][1]
        require(stops=={expect},"wrong helper edge",name,stops)
        allowed.add(expect)
        code.update((x.address,x) for x in caller)
        end=helper+extensions[helper]["address_range"]
        for op in scan.instructions(image,helper,end):
            require(op.address not in code,"overlapping instruction",hex(op.address))
            owners[op.address]=name
            code[op.address]=op
            if op.group(CS_GRP_JUMP):
                target=scan.immediate(op)
                require(helper<=target<end or low<=target<high,"wrong continuation",name,hex(target))
                allowed.add(op.address)
    for pc in allowed:
        target=scan.immediate(code[pc])
        require(target in code,"non-instruction target",hex(pc),hex(target))
    # Include the preceding M code in decoding. An E9 byte of SHR ECX,1
    # and a displacement byte in an unrelated stock MOV look like rel32
    # transfers when disassembled from the middle of their instructions.
    embedded={}
    for pc,form in ((0x38299d4,"shr"),(0x2829f92,"mov")):
        if pc>=build.CODE:
            start,stop=build.CODE,build.CODE+fourth_cost.PLAN.width
        else:
            start,addr=entries[bisect_right(entries,(pc,1<<62))-1]
            stop=start+reader._parse_entry_at(addr-base)["address_range"]
            require(image[start:stop]==stock[start:stop],"other caller changed")
        fragment=scan.instructions(image,start,stop)
        containing,=[op for op in fragment if op.address<pc<op.address+op.size]
        require(containing.mnemonic==form and pc not in code,"unexpected overlapping edge",hex(pc))
        embedded[hex(pc)]=dict(begin=hex(containing.address),opcode=form)
        code.update((op.address,op) for op in fragment)
    result=scan.direct(image,new,code,set(owners),allowed)
    require(result["guarded_bytes"]==sum(extensions[k]["address_range"] for k in roles.values()),
            "missing helper bytes")
    return result|dict(decoded=embedded)


def check(stock,motion,year,parts,image,width):
    require(__debug__ and build.digest(stock)==ORIGINAL and build.digest(motion)==angle_product.PRODUCT,
            "unexpected control")
    annual.unchanged(motion,year)
    code=compare_code(image,motion,year,parts)
    recovery=frames(stock,motion,year,image,parts)
    wrong=controls(image,motion,year,parts)
    return dict(original=ORIGINAL,motion=angle_product.PRODUCT,modifier=build.digest(year),economy=economy.manifest(parts),
                width=width,code=code,frames=recovery,edges=bridges(stock,image,parts),
                rejected=wrong,product=build.digest(image))


def run(stock,motion,folder,width):
    require(width in (8,16) and not folder.exists(),"use fresh output")
    folder.mkdir(mode=0o700,parents=True)
    with TemporaryDirectory(dir=folder) as inner:
        path=Path(inner)
        year=annual.construct(stock,path/"annual",width,motion=motion)
        parts=economy.assemble(path/"economy",stock,"B"+str(width))
        trial=annual.construct(stock,path/"joint",width,motion=motion,
                               economy=annual.economy_parts(stock,"B"+str(width)))
        result=check(stock,motion,year,parts,trial,width)
        (path/"joint"/"stellaris").rename(folder/"stellaris")
    report=json.dumps(result,sort_keys=True,indent=1)+"\n"
    (folder/"receipt.json").write_text(report)
    print(result["width"],result["product"],result["frames"]["positions"],flush=True)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("motion",type=Path)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--width",type=int,choices=(8,16),default=16)
    a=cli.parse_args()
    run(a.stock.read_bytes(),a.motion.read_bytes(),a.folder.resolve(),a.width)
