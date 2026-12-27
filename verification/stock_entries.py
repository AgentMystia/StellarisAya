"""Inspect actual v29cb and stock entries as one set, including guard prefixes."""
from bisect import bisect_right
from collections import Counter
from io import BytesIO
from struct import iter_unpack, unpack_from
import re

from capstone import CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

from patcher import build, composed, unwind
from . import inplace_closure as cfg, scan_refinement as dis
from .root_flow import require
from .stock_layout import CORE, ROOT, FLAGS, GAP, ROOT_ALIGNMENT, PADDING


SITES = composed.sites("v24e") | {
    "word_update": ("steps",0x34AA330,0x34AA363,0,0),
    "root_d": ("fourth",0x1C2B9FA,0x1C2BA10,0,0),
    "wave": ("angle",0x34920D8,0x3492137,0,0),
    "country": ("flag",0x2D7F2E0,0x2D7F301,0,0)}
REFERENCE = SITES | {
    "wave": ("angle",0x34920B0,0x3492137,0,0),
    "country": ("flag",0x2D7F2E0,0x2D7F320,0,0),
    "extension": ("padding",build.RX_END,build.LIMIT,0,0)}
PROTECTED = {name:(lo,hi) for name,(_,lo,hi,*_) in cfg.guarded(REFERENCE).items()}
PROTECTED.pop("extension")
OWNER = {pc:name for name,(lo,hi) in PROTECTED.items() for pc in range(lo,hi)}
OWNER.update({pc:"padding" for pc in range(build.RX_END,build.LIMIT)})
OWNER.update({pc:"root_helper" for pc in range(*ROOT)})
OWNER.update({pc:"flag_helper" for pc in range(*FLAGS)})
OWNER.update({pc:"padding" for region in PADDING for pc in range(*region)})
ORIGINS = {lo for lo,_ in PROTECTED.values()}
FAMILIES = {key:"roots" if key.startswith("root_") else
            "country" if key=="flag_helper" else key for key in set(OWNER.values())}
LONG = re.compile(rb"(?=[\xe8\xe9]|\x0f[\x80-\x8f]|\xc7\xf8)")


def direct_at(data, lo, hi):
    """Include overlapping opcode patterns and short loop opcodes. Linux x86-64."""
    for match in LONG.finditer(data,lo,hi):
        pc = match.start()
        end = pc+(5 if data[pc] in (0xe8,0xe9) else 6)
        if end<=hi:
            dest = end+unpack_from("<i",data,end-4)[0]
            if dest in OWNER:
                yield pc,dest
        if data[pc]==0xc7 and pc>lo and data[pc-1]==0x66 and pc+4<=hi:
            dest = pc+4+unpack_from("<h",data,pc+2)[0]
            if dest in OWNER:
                yield pc,dest
    cursor = lo
    for target in sorted(OWNER):
        # -128 <= target - (pc + 2) <= 127.
        stop = min(target+127,hi-1)
        for pc in range(max(target-129,cursor),stop):
            byte = data[pc]
            if byte==0xeb or 0x70<=byte<=0x7f or 0xe0<=byte<=0xe3:
                dest = pc+2+unpack_from("b",data,pc+1)[0]
                if dest in OWNER:
                    yield pc,dest
        cursor = max(cursor,stop)


def target(ins):
    if ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP) or ins.mnemonic in (
            "loop","loope","loopne","xbegin","jrcxz","jecxz"):
        x = ins.operands[0]
        if x.type == X86_OP_IMM:
            return x.imm
    return None


def check_edge(pc, dest, starts):
    """Reject computed mid-block entries, including cross-family shortcuts."""
    name = OWNER.get(dest)
    require(dest in starts and name != "padding", "target not instruction",hex(pc),hex(dest))
    origin = OWNER.get(pc)
    if origin is not None and FAMILIES[origin] == FAMILIES[name]:
        return "same" if origin == name else "linked"
    require(dest in ORIGINS, "bypassed guard",hex(pc),hex(dest))
    return "entry"


def slots(data, elf):
    # The whole tail was zero in stock. Only explicitly bound internal jumps
    # may enter it. Resolve relocation addends as well as relocation writes.
    values = [sym["st_value"] for sym in elf.get_section_by_name(".dynsym").iter_symbols()]
    denied = set(OWNER)-ORIGINS
    require(not denied.intersection(values) and elf["e_entry"] not in denied, "alternate entry")
    writes = {x for k in OWNER for x in range(k-7,k+1)}
    counts = {}
    for section in (".rela.dyn",".rela.plt"):
        count = 0
        for at,info,offset in iter_unpack("<QQq",elf.get_section_by_name(section).data()):
            require(at not in writes and values[info>>32]+offset not in denied, "relocation into edit")
            count += 1
        counts[section] = count
    return dict(symbols=len(values),relocations=counts)


def inspect(data, trial):
    existing = cfg.frames(data, SITES)
    elf = ELFFile(BytesIO(data))
    lo,hi = (build.RX_START,FLAGS[1] if trial else build.RX_END)
    index = unwind.index(elf)
    base,reader = unwind._info(elf)
    slot = dict(index)
    instructions, inside, decoded = {},{},set()
    def decode(start,end):
        for ins in dis.instructions(data,start,end):
            addr = ins.address
            require(addr not in instructions and addr not in inside,"decoded overlap")
            instructions[addr] = ins
            for k in range(addr+1,addr+ins.size):
                require(k not in instructions and k not in inside, "overlapping operands")
                inside[k] = addr
    def frame(p):
        pos = bisect_right(index,(p,1<<48))-1
        require(pos>=0,"no parent FDE")
        ip,off = index[pos]
        f = reader._parse_entry_at(off-base)
        stop = ip + f["address_range"]
        require(ip<=p<stop and ip==f["initial_location"],"undecodable direct source",hex(p))
        if ip not in decoded:
            decode(ip,stop)
            decoded.add(ip)
        return f
    calls = []
    landings = []
    for addr in existing["frames"]:
        pc = int(addr,16)
        obj = frame(pc)
        require(slot[pc]>=base,"bad parent frame")
        landings.extend(cfg.landings(data,obj))
    if trial:
        decode(ROOT[0],ROOT_ALIGNMENT[0])
        decode(ROOT_ALIGNMENT[1],ROOT[1])
        decode(FLAGS[0],GAP[0])
        decode(GAP[1],FLAGS[1])
    require(ORIGINS.issubset(instructions) and
            all(start in instructions and stop in instructions for name,(start,stop) in CORE.items()
                if not name.startswith("flag_")), "changed site alignment")
    require(all(addr not in OWNER or addr in ORIGINS for addr,_ in landings),"exception into block")
    require(all(pc not in OWNER or pc in ORIGINS or pc in (ROOT[0],FLAGS[0]) for pc,_ in index),
            "interior frame start")
    parents = set(instructions)
    external, ends, outgoing = [], [], []
    observed = set()
    for pc,ins in instructions.items():
        next_pc = pc + ins.size
        if ins.group(CS_GRP_CALL):
            require(pc not in OWNER and (next_pc not in OWNER or next_pc in ORIGINS),
                    "call or return inside proof domain",hex(pc))
            calls.append([hex(pc),hex(next_pc),bytes(ins.bytes).hex()])
        if pc in OWNER and (ins.group(CS_GRP_JUMP) or ins.mnemonic.startswith("loop")):
            dest = target(ins)
            require(dest is not None and dest in instructions, "unbound local branch",hex(pc))
            if dest not in OWNER:
                outgoing.append([hex(pc),hex(dest)])
            else:
                observed.add((pc,dest))
        if ins.mnemonic == "jmp" or ins.group(CS_GRP_RET):
            continue
        if next_pc in OWNER:
            require(next_pc in instructions,"fallthrough to hole",hex(pc))
            if OWNER.get(pc)!=OWNER[next_pc]:
                require(next_pc in ORIGINS, "fallthrough guard bypass",hex(pc))
                external.append([hex(pc),hex(next_pc),"return" if ins.group(CS_GRP_CALL) else "fallthrough"])
        elif pc in OWNER:
            require(next_pc in instructions,"unknown fallthrough",hex(pc))
            ends.append([hex(pc),hex(next_pc)])
    accepted,embedded,linked = set(),[],[]
    for pc,dest in direct_at(data,lo,hi):
        if pc not in instructions and pc not in inside:
            require(not (trial and any(a<=pc<b for a,b in PADDING)), "padding branch")
            frame(pc)
        first = inside.get(pc,pc)
        ins = instructions[first]
        if first != pc and target(ins) != dest:
            embedded.append([hex(pc),hex(first),hex(dest)])
            continue
        require(target(ins)==dest, "invalid direct opcode",hex(pc))
        kind = check_edge(first,dest,parents)
        if kind == "entry":
            external.append([hex(first),hex(dest),ins.mnemonic])
        elif kind == "linked":
            linked.append([hex(first),hex(dest)])
        accepted.add((first,dest))
    require(observed.issubset(accepted),"missed direct transfer",observed-accepted)
    return dict(checked=existing, relocations=slots(data,elf), incoming=sorted(external),
                embedded=sorted(embedded),linked=sorted(linked),in_bounds=len(accepted),
                exits=sorted(outgoing+ends), calls=sorted(calls),landings=sorted(landings),
                enclosing_instructions=len(parents))


def compare(left,right):
    for key in ("calls","incoming","landings","relocations"):
        require(left[key]==right[key], "different "+key)
    require(not left["linked"] and right["linked"], "no auxiliary links")
    return dict(stock=left,final=right)


def controls(stock,image,ranges):
    """Each damaged byte must fail its own check before the final file digest."""
    from . import stock_layout as layout
    from struct import pack
    elf = ELFFile(BytesIO(image))
    first = dict(unwind.index(elf))[0xA2B210]
    text = elf.get_section_by_name(".rodata")["sh_offset"]
    code = bytearray(image)
    found = {}
    def attempt(label,at,change,checker,*errors):
        previous = bytes(code[at:at+len(change)])
        require(change!=previous and len(change)==len(previous),"ineffective negative",label)
        code[at:at+len(change)] = change
        try:
            checker(bytes(code))
        except ValueError as e:
            require(e.args[0] in errors,"rejected for unrelated reason",label,e.args)
            found[label] = dict(at=hex(at),reason=e.args[0])
        else:
            raise ValueError("negative accepted",label)
        finally:
            code[at:at+len(change)] = previous
    def flip(at):
        return bytes([image[at]^1])
    def outer(data):
        layout.partition(stock,data,ranges)
    def graph(data):
        inspect(data,True)
    def frames(data):
        layout.frame_directory(stock,data)
    for label,at in [("neighbor",0x34920D7),("data",text),("padding",ROOT[1]+1)]:
        attempt(label,at,flip(at),outer,"unregistered byte")
    at = elf["e_phoff"]+elf["e_phentsize"]*3+4
    attempt("permissions",at,bytes([7]),lambda b:layout.regions(stock,b),"ELF header or mapped pages")
    at = 0x349239A
    require(image[at]==0xE8,"missing Wave call")
    attempt("external_call",at+1,pack("<i",0x34920D8-(at+5)),graph,"bypassed guard")
    # Redirect a guard into the middle of an instruction on each side.
    for key,ip,changed in (("root_helper",0x3829687,0x382973D),("flag_helper",0x3829D7C,0x2D7F2F1)):
        ins = next(dis.DIS.disasm(image[ip:ip+16],ip))
        require(ins.imm_size==4 and target(ins)==changed-1,"damaged edge source")
        attempt(key,ip+ins.imm_offset,pack("<i",changed-(ip+ins.size)),graph,
                "unbound local branch","guard bypass","misaligned branch","target not instruction")
    # This five-byte alignment begins on a valid NOP instruction boundary.
    # Even an instruction-aligned transfer into it must not be admitted.
    at = ROOT_ALIGNMENT[0]-5
    require(image[at]==0xe9,"missing root jump")
    attempt("padding_target",at+1,pack("<i",0),graph,"unbound local branch")
    attempt("directory",layout.page.INDEX+12,flip(layout.page.INDEX+12),frames,"changed frame start")
    attempt("extent",first+12,flip(first+12),frames,"changed CIE or span")
    attempt("recovery",first+17,flip(first+17),frames,"changed original recovery","personality or LSDA movement")
    # Damage the word comparison by changing the borrow relation to JA.
    # The symbolic control in stock_proofs independently produces a SAT witness.
    at = 0x2D7F2FF
    require(image[at]==0x72,"unexpected borrow location")
    from .flag_threshold import prefix
    def semantic(data):
        value = prefix(data,"LC",True)["queries"]["visible"]
        if value["status"]=="sat":
            raise ValueError("borrow counterexample")
    attempt("conditional",at,b"\x77",semantic,"borrow counterexample")
    require(bytes(code)==image,"mutated input")
    return found
