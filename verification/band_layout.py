"""Project the new high-word branch onto a separately verified Ra stream."""
from io import BytesIO
from struct import unpack_from

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
from elftools.dwarf.callframe import CallFrameInfo,CIE,FDE,ZERO
from elftools.elf.elffile import ELFFile

from patcher import band_roots as band,build,composed,signed_all,unwind
from . import band_math as math,band_paths,bridge_layout,bridge_roots,inplace_closure,signed_all as ra
from .register_machine import code_at
from .root_flow import START,END,LOOPS,require,take


WIDTH=1323
PREVIOUS=1051
DIS=bridge_layout.DIS
HELPERS=dict(root_a=0x3829aa0,root_b=0x3829b00,root_c=0x3829b60)


def padding(image,lo,hi):
    require(hi-lo in (5,21),"unplanned inter-block gap")
    ops=list(DIS.disasm(image[lo:hi],lo))
    require(sum(x.size for x in ops)==hi-lo and all(x.mnemonic=="nop" for x in ops),
            "unrecognized alignment",hex(lo),[o.mnemonic for o in ops])


def exact(image,site,info):
    """Check both destinations, every operand and the two distinct outgoing jumps."""
    low="edi" if site=="root_a" else "ecx"
    block=info["band"]
    tangent,middle,cached,div,_=band_paths.specification(site,info)
    at=take(DIS,image,tangent,f"lea eax, [rdx - {math.DELTA:#x}]",f"cmp eax, {math.WIDTH:#x}",
            f"jmp {block:#x}","nop")
    require(at==middle,"branch length")
    outside=block+53
    at=take(DIS,image,block,f"jae {outside:#x}",f"imul rsi, rdx, {math.MULTIPLIER:#x}",
            "shr rsi, 0x2d",f"add esi, {math.BIAS:#x}","mov edx, esi","imul edx, esi",
            "lea eax, [rdx + rsi]",f"cmp {low}, eax","lea eax, [rsi + rsi + 1]",
            "sbb eax, 0",f"cmp {low}, edx","sbb esi, 0","dec edx",f"cmp {low}, edx",
            "sbb eax, 0",f"jmp {div+5:#x}")
    require(at==outside,"correction extent")
    at=take(DIS,image,outside,"imul rdx, rdx, 0xa7c5ac5","shr rdx, 0x2d",
            "add edx, 0xc350",f"jmp {middle:#x}")
    require(at==block+75 and take(DIS,image,div,"div esi","add rax, rsi")==div+5,
            "outside continuation")
    take(DIS,image,div+5,"mov rdx, rax","shr rdx, 1","cmp rdx, rsi",f"jl {cached:#x}")
    return {tangent+11:block,block+48:div+5,outside+17:middle}


def projection(baseline,image,prior):
    """Independently identify the allowed changes, including fall-throughs."""
    require(build.digest(baseline)==signed_all.EXPECTED and prior["size"]==PREVIOUS,
            "base layout")
    start=build.CODE
    stop=start+WIDTH
    additions={}
    cursor=start+PREVIOUS
    for site in LOOPS:
        row=dict(prior["roots"][site])
        row.update(band=HELPERS[site],outside=HELPERS[site]+53)
        padding(image,cursor,row["band"])
        cursor=row["band"]+75
        additions[site]=row
    require(cursor==stop,"end of extension")
    # The additional instructions and their padding live under C's
    # frame. A and B have exactly the same unwind rows as C.
    additions["root_c"]["size"]+=WIDTH-PREVIOUS
    redirects={}
    previous=build.RX_START
    edges={key:[] for key in LOOPS}
    for site,info in additions.items():
        t=info["positions"]["tangent"]
        low=info["start"]
        code=code_at(image,(low,low+info["size"]))
        info["instructions"]=len(code)
        require(previous<=t and baseline[previous:t]==image[previous:t],"changed Ra path",site)
        original=baseline[t:t+17]
        u=info["outside"]
        require(original==image[u:u+17],"changed tangent formula")
        previous=t+17
        maps=ra.Profile.gates(image,site,info["positions"])
        for pc,dst in (maps|exact(image,site,info)).items():
            require(pc not in redirects,"duplicate transfer")
            redirects[pc]=dst
        for i in code.values():
            if i.group(CS_GRP_JUMP):
                require(i.operands[0].type==X86_OP_IMM,"indirect helper edge")
                trg=i.operands[0].imm
                for key,row in additions.items():
                    gate=row["positions"]["tangent"]
                    if gate<=trg<gate+17:
                        require(trg==gate and i.mnemonic=="je","branch into changed guard")
                        edges[key].append(i.address)
            elif i.mnemonic not in ("nop","lea"):
                require(all(x.type!=X86_OP_MEM for x in i.operands),"unplanned data operand")
    require(baseline[previous:start+PREVIOUS]==image[previous:start+PREVIOUS] and
            not any(baseline[start+PREVIOUS:stop]),"unlisted tail change")
    # No direct branch in the old function or in the additions routes
    # around the high-word test. The unique JE must follow CMP ESI,2.
    for site,slot in edges.items():
        positions=additions[site]["positions"]
        next_pc=take(DIS,image,positions["other"],"cmp esi, 2")
        require(slot==[next_pc],"unexpected tangent predecessor",site,slot)
    extra=ra.Profile.embedded(image,stop,additions)
    require(redirects.keys().isdisjoint(extra),"masked transfer")
    bridge_layout.tail_entries(image,stop,redirects|extra)
    return additions,dict(real={hex(p):hex(t) for p,t in redirects.items()},
                          embedded={hex(p):hex(t) for p,t in extra.items()},
                          tangent_entries={k:hex(v[0]) for k,v in edges.items()})


def frames(raw,baseline,image,roots):
    stock,product,section,stop,size=bridge_layout.headers(
        raw,bridge_roots.linear_image(raw),image,sites=band.SITES)
    old=ELFFile(BytesIO(baseline))
    index=unwind.index(product)
    require(index==unwind.index(old) and index[:-3]==unwind.index(stock) and
            stop==build.CODE+WIDTH and len(index)==147534,"index or code length")
    require(product.get_section_by_name(".eh_frame_hdr").data()==
            old.get_section_by_name(".eh_frame_hdr").data(),"frame header change")
    a,b=unwind._info(stock)
    parent=b._parse_entry_at(dict(index)[START]-a)
    require(parent["initial_location"]==START and START+parent["address_range"]==END,
            "coordinate function")
    cfi=CallFrameInfo(BytesIO(section.data()),section.data_size,unwind.META,
                      product.get_dwarf_info().structs,for_eh_frame=True)
    cie,*fdes,zero=cfi.get_entries()
    require(isinstance(cie,CIE) and cie["augmentation"]==b"zR" and isinstance(zero,ZERO)
            and len(fdes)==3 and zero.offset+4==section.data_size,"unexpected frame sequence")
    before=old.get_section_by_name(".eh_frame.sre").data()
    after=section.data()
    # In a zR CIE with the known 32-bit encoding, only C's range grows.
    off=fdes[-1].offset+12
    require(before[:off]==after[:off] and before[off+4:]==after[off+4:] and
            unpack_from("<I",before,off)==(411,) and unpack_from("<I",after,off)==(683,),
            "changed unwind instruction")
    state=unwind._state(parent,LOOPS["root_a"][1])
    for site,fde,(pc,slot) in zip(LOOPS,fdes,index[-3:],strict=True):
        info=roots[site]
        require(isinstance(fde,FDE) and pc==info["start"]==fde["initial_location"] and
                info["size"]==fde["address_range"] and slot==unwind.META+fde.offset and
                fde.lsda_pointer is None,"frame dimensions")
        require(unwind._state(parent,LOOPS[site][1])==unwind._state(parent,LOOPS[site][-1])==state
                and all(unwind._state(fde,p)==state for p in range(pc,pc+info["size"])),
                "changed frame rule")
    return dict(roots=roots,old_frames=len(index)-3,new_frames=len(index),code=build.CODE,
                metadata=size,size=WIDTH)


def check(raw,baseline,image,shape):
    require(build.digest(image)==band.EXPECTED,"different band code")
    details,edges=projection(baseline,image,shape)
    layout=frames(raw,baseline,image,details)
    sites=composed.sites("v24e")
    require(inplace_closure.frames(image,sites)==shape["edges"],"different initial entries")
    transfers=ra.Profile.incoming(image,{},other=inplace_closure.guarded(sites))
    require(transfers==shape["incoming"]["bridge"],"external edge")
    ranges=sites|{"tail":("tail",build.RX_END,build.CODE+WIDTH,0,0)}
    return layout,dict(edges=edges,incoming=transfers,
                       references=inplace_closure.data_references(image,ranges))
