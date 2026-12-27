"""Verify inherited and repacked x86-64 code with distinct image identities."""
from argparse import ArgumentParser
import json
from pathlib import Path
from struct import unpack_from
from tempfile import TemporaryDirectory

from patcher import ORIGINAL, build, composed, inplace, page_roots as page, packed_roots as packed
from . import (bridge_layout, direct_root as rd, frame_interpretation, guarded_layout, guarded_roots,
               guarded_seed, inline_small_layout,
               inline_small_roots, inline_small_seed, inplace_closure, page_roots,
               insert_exact, insert_events, piecewise_native, piecewise_roots, quadratic_roots as q, register_paths,
               root_dispatch, root_dispatch_c, root_dispatch_cb as cb, signed_all as ra, signed_retry as rb,
               split_layout, split_paths, split_roots, split_seed, tiny_exit as rt, word_update)
from .root_flow import LOOPS, require

SIGNED_RETRY={packed.RB:rb,packed.RD:rd,packed.RT:rt,packed.RA:ra}


def c_delta(raw,image,details):
    """Compare with compact G, retaining its frame records, helpers and A/B."""
    with TemporaryDirectory() as tmp:
        parent,_=packed.PAIRS["v25g"][1].build_from_stock(raw,Path(tmp)/"g")
    baseline=page.encode(raw,parent,packed.G)
    _,start,stop,*_=root_dispatch_c.Profile.SITES["root_c"]
    div=LOOPS["root_c"][3]
    tail=stop-13
    require(div-start==18 and baseline[:start]==image[:start] and baseline[div:tail]==image[div:tail]
            and baseline[stop:]==image[stop:],"change beyond C")
    changes=[hex(i) for a,b in ((start,div),(tail,stop)) for i in range(a,b) if baseline[i]!=image[i]]
    require(changes and len(changes)<=31,"C delta")
    return dict(parent=build.digest(baseline),intervals=[[hex(start),hex(div)],[hex(tail),hex(stop)]],
                differences=changes,dispatch=root_dispatch.observe(image,details,changed=("root_c",)))


def b_delta(raw,image,details):
    with TemporaryDirectory() as tmp:
        parent,_=packed.PAIRS["v25jc"][1].build_from_stock(raw,Path(tmp)/"jc")
    baseline=page.encode(raw,parent,packed.JC)
    edges=cb.projection(baseline,image,details)
    bit=details[cb.SITE]["start"]+6
    ranges=[(cb.GATE,cb.WIDE),(cb.TAIL,cb.STOP),(bit,bit+1)]
    changed=[hex(i) for a,b in ranges for i in range(a,b) if baseline[i]!=image[i]]
    require((baseline[bit],image[bit])==(31,32) and len(changed)<=35,"B initial shift")
    return dict(parent=build.digest(baseline),intervals=[[hex(a),hex(b)] for a,b in ranges],
                differences=changed,edges=edges,entry=cb.observe(raw,image,details),
                mutations=cb.controls(image,details),dispatch=root_dispatch.observe(
                    image,details,changed=("root_c",)))


def q_fields(baseline,image):
    """Outside the decoded helpers only three lengths and three displacements change."""
    extra=packed.Q.width-packed.JCB.width
    require(extra==5 and len(baseline)==len(image),"Q file sizes")
    location=64+3*56+32
    end=build.CODE+packed.Q.width
    fields={location:"<Q",location+8:"<Q",page.ADDED+12:"<I"}
    for site,(_,entry,*_) in LOOPS.items():
        stop=packed.quadratic_roots.SITES[site][2]
        jump,=(i for i in bridge_layout.DIS.disasm(baseline[entry:stop],entry) if i.mnemonic=="jle")
        require(jump.imm_size==4 and jump.imm_offset==2,"cold edge width",site)
        fields[jump.address+jump.imm_offset]="<i"
    require(len(fields)==6,"overlapping Q fields")
    return changed_fields(baseline,image,extra,fields,{build.CODE:end})


def changed_fields(baseline,image,extra,fields,code):
    require(len(baseline)==len(image) and fields.keys().isdisjoint(code),"changed file shape")
    spans={a:a+(8 if kind=="<Q" else 4) for a,kind in fields.items()}|code
    cursor=0
    counts={}
    for a,b in sorted(spans.items()):
        require(cursor<=a<b<=len(image) and baseline[cursor:a]==image[cursor:a],
                "unrelated change",hex(cursor))
        if a in fields:
            src=unpack_from(fields[a],baseline,a)[0]
            dst=unpack_from(fields[a],image,a)[0]
            require(src+extra==dst,"field delta",hex(a))
        counts[hex(a)]=sum(x!=y for x,y in zip(baseline[a:b],image[a:b],strict=True))
        cursor=b
    require(baseline[cursor:]==image[cursor:],"changed trailing data")
    return counts


def q_delta(raw,image,details):
    with TemporaryDirectory() as tmp:
        parent,_=packed.PAIRS["v25jcb"][1].build_from_stock(raw,Path(tmp)/"jcb")
    baseline=page.encode(raw,parent,packed.JCB)
    return dict(parent=build.digest(baseline),fields=q_fields(baseline,image),
                entry=cb.observe(raw,image,details,arithmetic=q.Arithmetic),
                mutations=cb.controls(image,details),boundaries=q.boundaries(image,details),
                projected=q.signed_projection(baseline,image,details),
                direct=q.direct(raw,baseline,image,details),
                dispatch=root_dispatch.observe(image,details,changed=("root_c",)))


def rb_delta(raw,image,details):
    with TemporaryDirectory() as tmp:
        parent,_=packed.PAIRS["v25q"][1].build_from_stock(raw,Path(tmp)/"q")
    baseline=page.encode(raw,parent,packed.Q)
    require(packed.RB.width-packed.Q.width==rb.LENGTH and rb.RETRY==build.CODE+packed.Q.width,
            "retry interval")
    fields=changed_fields(baseline,image,rb.LENGTH,{0x108:"<Q",0x110:"<Q",page.ADDED+12:"<I"},
                          {rb.HOT:rb.HOT+5,rb.RETRY:rb.RETRY+rb.LENGTH})
    return dict(parent=build.digest(baseline),fields=fields,
                entry=cb.observe(raw,image,details,arithmetic=rb.Arithmetic),
                mutations=cb.controls(image,details),boundaries=q.boundaries(image,details),
                projection=rb.projection(raw,baseline,image,details),
                damage=rb.controls(image,details),retry=rb.inspect_signed(raw,baseline,image,details),
                dispatch=root_dispatch.observe(image,details,changed=("root_c",)))


def direct_delta(raw,image,details,plan):
    previous={packed.RD:packed.RB,packed.RT:packed.RD,packed.RA:packed.RD}[plan]
    with TemporaryDirectory() as tmp:
        parent,_=packed.PAIRS[previous.version][1].build_from_stock(raw,Path(tmp)/"base")
    baseline=page.encode(raw,parent,previous)
    extra=plan.width-previous.width
    if plan==packed.RA:
        require(extra==64 and ra.APPEND==build.CODE+previous.width,"A and C retry coverage")
        allowed={ra.ORIGIN[k]:ra.ORIGIN[k]+5 for k in ra.NEW}
        fields=changed_fields(baseline,image,extra,{0x108:"<Q",0x110:"<Q",page.ADDED+12:"<I"},
                              allowed|{ra.APPEND:ra.APPEND+extra})
        return dict(parent=build.digest(baseline),fields=fields,entry=ra.observe(raw,baseline,image),
                    mutations=rd.controls(image,details),boundaries=q.boundaries(image,details),
                    projection=ra.projection(raw,baseline,image,details),damage=ra.controls(image,details),
                    retry=ra.inspect_signed(raw,baseline,image,details),
                    dispatch=root_dispatch.observe(image,details,changed=("root_c",)))
    if plan==packed.RD:
        require(extra==0,"relocated helper")
        fields=changed_fields(baseline,image,extra,{},{rd.GATE:rd.WIDE})
        mutations=rd.controls(image,details)
        projection=rd.projection(baseline,image,details)
        options={}
    else:
        require(extra==rt.LENGTH and rt.TINY==build.CODE+previous.width,"new terminal interval")
        fields=changed_fields(baseline,image,extra,{0x108:"<Q",0x110:"<Q",page.ADDED+12:"<I"},
                              {rt.JUMP:rt.JUMP+5,rt.TAIL:rt.STOP,rt.TINY:rt.TINY+extra})
        mutations=rt.controls(raw,image,details)
        projection=rt.projection(raw,baseline,image,details)
        options=dict(entry_change=0)
    return dict(parent=build.digest(baseline),fields=fields,
                entry=SIGNED_RETRY[plan].observe(raw,baseline,image,details),mutations=mutations,
                boundaries=q.boundaries(image,details),projection=projection,
                damage=rb.controls(image,details),
                retry=rb.inspect_signed(raw,baseline,image,details,prior_retry=True,**options),
                dispatch=root_dispatch.observe(image,details,changed=("root_c",)))


def code_proof(raw, image, plan, shape):
    """Decode the actual intervals, including redirects and in-block constants."""
    inline=plan==packed.F
    direct=plan==packed.Q or plan in SIGNED_RETRY
    whole=direct or plan==packed.JCB
    guarded=whole or plan in (packed.G,packed.JC)
    profile,arithmetic={packed.S:(split_layout,split_seed),packed.F:(inline_small_layout,inline_small_seed),
                        packed.G:(guarded_layout,guarded_seed),packed.JC:(root_dispatch_c.Profile,guarded_seed),
                        packed.JCB:(cb.Profile,cb.Arithmetic),packed.Q:(q.Profile,q.Arithmetic),
                        **{p:(m.Profile,m.Arithmetic) for p,m in SIGNED_RETRY.items()}}[plan]
    details=shape["roots"]
    cursor=build.CODE
    require(shape["code"]==cursor and shape["size"]==plan.width and
            set(details)==set(LOOPS),"parent shape")
    redirects={}
    for key in LOOPS:
        item=details[key]
        start,length=item["start"],item["size"]
        require(start==(cursor+31)&-32 and length>0,"misaligned helper",key)
        gap=list(bridge_layout.DIS.disasm(image[cursor:start],cursor))
        require(sum(i.size for i in gap)==start-cursor and all(i.mnemonic=="nop" for i in gap),
                "non-padding before helper",key)
        positions,body=piecewise_roots.decode(image,key,None,start,length,
                                             expected=profile.specification(key))
        cuts=profile.cuts(body)
        require(positions==item["positions"] and len(body)==item["instructions"] and
                all(item[name]==pc for name,pc in cuts.items()),"decoded coverage",key)
        gates=profile.gates(image,key,positions)
        require(redirects.keys().isdisjoint(gates),"repeated redirect")
        redirects.update(gates)
        cursor=start+length
    require(cursor==build.CODE+plan.width,"incomplete packing")
    constants=profile.embedded(image,cursor,details)
    require(redirects.keys().isdisjoint(constants),"masked real branch")
    bridge_layout.tail_entries(image,cursor,redirects|constants)
    sites=composed.sites("v24e")
    edges=inplace_closure.frames(image,sites)
    incoming=profile.incoming(image,{},other=inplace_closure.guarded(sites))
    require(edges==shape["edges"] and incoming==shape["incoming"]["bridge"],"different entries")
    sites=sites|{"tail":("tail",build.RX_END,cursor,0,0)}
    samples=split_roots.samples()
    if plan==packed.JC:
        samples.add(3<<34)
    if whole:
        samples.update(cb.EXTRAS)
    if direct:
        samples.update(range(32))
    options=dict(profile=profile) if whole else {}
    vectors,_=split_roots.compare(raw,image,details,sorted(samples),arithmetic=arithmetic,
                                  guarded=guarded)
    result=dict(roots=details,registers=split_paths.verify(raw,image,details,uniform=inline,guarded=guarded,
                                                         full_inputs=cb.WHOLE if whole else (),
                                                         exact_small=direct),
                proof=arithmetic.proof(),vectors=vectors,edges=edges,incoming=incoming,
                references=inplace_closure.data_references(image,sites),
                controls=(guarded_roots.controls(raw,image,details,**options) if guarded else
                          split_roots.controls(raw,image,details,profile=profile)),
                traces=split_roots.trace(raw,image,arithmetic=arithmetic))
    if inline:
        result.update(small=inline_small_roots.small_and_signed(raw,image),
                      primary=inline_small_layout.local_edges(image,True))
    if guarded:
        if plan in SIGNED_RETRY:
            options["sites"]=("root_a","root_c")
        if plan!=packed.RA:
            result["signed"]=guarded_roots.check_signed(raw,image,details,**options)
        if plan==packed.JC:
            result["delta"]=c_delta(raw,image,details)
        elif plan==packed.JCB:
            result["delta"]=b_delta(raw,image,details)
        elif plan==packed.Q:
            result["delta"]=q_delta(raw,image,details)
        elif plan==packed.RB:
            result["delta"]=rb_delta(raw,image,details)
        elif plan in SIGNED_RETRY:
            result["delta"]=direct_delta(raw,image,details,plan)
        else:
            result["primary"]=guarded_layout.edges(image,details)
    return result


def kernel(raw,image,baseline):
    """For the moved FDEs compare decoded states and actual execution separately."""
    insert_exact.local_contract(raw,image)
    guard=inplace_closure.guarded(inplace.INSERT)
    frames=insert_exact.frame_rules(image,guard)
    require(frames==insert_exact.frame_rules(raw,guard),"changed insert recovery")
    final={k:register_paths.insert(image,k) for k in inplace.INSERT}
    final["word_update"]=register_paths.update(image)
    require(final==baseline["paths"]["proofs"]["final"],"changed inherited arithmetic")
    direct=dict(publications=insert_events.publications(image),
                differential=insert_events.verify(raw,image),
                negative=insert_exact.damage(raw,image),
                arithmetic_controls=insert_exact.arithmetic_controls(raw,image))
    require(all(baseline["insert"][k]==v for k,v in direct.items()),"different insertion")
    words=word_update.verify(raw,image,"R",combined=True)
    require(words==baseline["words"],"changed state update")
    return dict(regions=final,insert=direct,frames=frames,words=words)


def verify(raw, image, bridge, plan):
    require(build.digest(image)==plan.product and packed.PAIRS[plan.version][0]==plan,"page identity")
    layout=page_roots.image_layout(raw,image,bridge,plan)
    recovery=page_roots.frames(raw,image,plan)
    source={packed.S:split_roots,packed.F:inline_small_roots,packed.G:guarded_roots,
            packed.JC:root_dispatch_c,packed.JCB:cb,packed.Q:q,**SIGNED_RETRY}[plan]
    # Verify the actual parent. No saved trace or JSON participates in construction.
    before=source.verify(raw,bridge,full=True)
    result=code_proof(raw,image,plan,before["layout"])
    for key in ("registers","proof","controls","references","traces","small","signed"):
        if key in before:
            require(result[key]==before[key],"changed machine proof",key)
    if plan==packed.G:
        require(result["primary"]==before["edges"],"changed signed predecessor")
    if plan==packed.JC:
        require(result["delta"]["dispatch"]==before["dispatch"],"changed C dispatch")
    if plan==packed.JCB:
        require(all(result["delta"][k]==before[k] for k in ("edges","entry","mutations","dispatch")),
                "changed B proof")
    if plan==packed.Q:
        require(all(result["delta"][k]==before[k] for k in
                    ("entry","mutations","boundaries","projected","direct","dispatch")),
                "changed Q proof")
    if plan in SIGNED_RETRY:
        require(all(result["delta"][k]==before[k] for k in
                    ("entry","mutations","boundaries","projection","retry","damage","dispatch")),
                "changed signed retry proof")
    if plan==packed.F:
        require(result["primary"]==before["predecessors"]["F"]["paths"],"changed inline predecessor")
    return dict(original=ORIGINAL,version=plan.version,build=27144646,parent=plan.parent,
                candidate=plan.product,layout=layout,index=recovery,paths=result,
                kernel=kernel(raw,image,before["kernel"]),controls=page_roots.controls(raw,image,bridge,plan))


def checked_build(source,folder,version):
    raw=source.read_bytes()
    plan,assembler=packed.PAIRS[version]
    with TemporaryDirectory() as tmp:
        work=Path(tmp).resolve()
        bridge,manifest=assembler.build_from_stock(raw,work/"parent")
        require(manifest["size"]==plan.width and manifest["sha256"]==plan.parent,"parent manifest")
        image=page.write(raw,bridge,folder,plan)
        product=folder/"stellaris"
        require(product.read_bytes()==image,"different product")
        report=verify(raw,image,bridge,plan)
        report["native"]=page_roots.native(work/"frames",image,report["index"])
        paths={"stock":source.resolve(),"packed":product.resolve()}
        report["faults"]=piecewise_native.contexts(work,paths,{"packed":report["paths"]["roots"]})
        if plan in SIGNED_RETRY:
            folder2=work/"cut"
            folder2.mkdir()
            cuts=ra.native_cuts if plan==packed.RA else rb.native_cuts
            report["forced_native"]=cuts(folder2,dict(stock=source.resolve(),retry=product.resolve()),
                                         report["paths"]["roots"],identity=plan.product)
        report["reader"]=frame_interpretation.check(source,product,identity=plan.product,width=plan.width)
        require(product.read_bytes()==image,"changed product")
        data=(json.dumps(report,sort_keys=True,indent=1)+"\n").encode()
        with (folder/"proof.json").open("xb") as f:
            f.write(data)
    return report,data


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("version",choices=packed.PAIRS)
    cli.add_argument("output",type=Path)
    args=cli.parse_args()
    report,data=checked_build(args.original,args.output,args.version)
    print(report["version"],report["candidate"],report["native"],build.digest(data))
