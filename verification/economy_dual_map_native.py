"""Native guard at the first unavailable key. Preserve raw and mapped hashes."""
from collections import Counter
import subprocess

from patcher import build
from . import economy_dual as d,economy_dual_map as m
from . import economy_dual_zero_check as checks,page_scan_native as native
from .root_flow import require


READABLE=(*range(69),108,126,127,128,210,211,212,213,337,1025)
BOUNDS=(1,17,129,1<<30,0x7fffffff)
FLAGS=(0x202,0xad7)


def cpp():
    # Use the old Linux capture handler and record layout unchanged.
    source=native.SOURCE.read_text()
    prefix,sep,_=source.partition("static void exercise(")
    require(sep and source.count(sep)==1,"original guard handler")
    def array(values):
        return "{"+",".join(map(str,values))+"}"
    return prefix+"""
static void exercise(Query test,Word n,Word count,Word tail,Word flags) {
    if (!sigsetjmp(next,1)) {
        active=1;
        const Word base=reinterpret_cast<Word>(table+8192)-4*count-tail;
        test(base,0,n,flags);
        _exit(5);
    }
    if (active) _exit(6);
    Word record[22];
    for (unsigned i=0;i<22;++i) record[i]=fields[i];
    if (std::fwrite(record,sizeof record,1,stdout)!=1) _exit(7);
}

int main() {
    struct sigaction sa{};
    sa.sa_flags=SA_SIGINFO;
    sa.sa_sigaction=capture;
    sigemptyset(&sa.sa_mask);
    if (sysconf(_SC_PAGESIZE)!=4096 || sigaction(SIGSEGV,&sa,nullptr) ||
        mprotect(table,8192,PROT_READ) || mprotect(table+8192,4096,PROT_NONE)) return 1;
    constexpr Query tests[]={econ_category,econ_resource};
    constexpr Word readable[]="""+array(READABLE)+""";
    constexpr Word bounds[]="""+array(BOUNDS)+""";
    constexpr Word flags[]="""+array(FLAGS)+""";
    for (auto test:tests)
        for (auto count:readable)
            for (auto bound:bounds)
                for (Word tail=0;tail<4;++tail)
                    for (Word bits:flags)
                        exercise(test,bound>=0x40000000?bound:count+bound,count,tail,bits);
    return std::fflush(stdout)!=0;
}
"""


def workload():
    for name in d.SITES:
        for count in READABLE:
            for bound in BOUNDS:
                for tail in range(4):
                    for flags in FLAGS:
                        yield name,count,bound if bound>=1<<30 else count+bound,tail,flags


def probes(folder,raw,parts):
    folder.mkdir(mode=0o700)
    (folder/"guard.cpp").write_text(cpp())
    flags=["-Wl,--section-start=.test_table=0x6110000"]
    asm=[".intel_syntax noprefix",".text"]
    for name,(_,head,*_) in d.SITES.items():
        asm.extend([f".globl {name}",name+":","mov [rip+expected_rsp],rsp","push rcx","popfq",
                    "mov rcx,rdx","mov rsi,rdi","mov eax,11","mov ebx,12","mov edx,14","mov edi,15",
                    "mov ebp,0xb471fad3",*(f"mov r{i}d,{i+11}" for i in range(8,16)),
                    f"jmp start_{name}"])
    for name,(_,head,*_) in d.SITES.items():
        a,b=checks.extent(name,parts)
        payload=parts[name].projection(raw,a,b) if parts else raw[a:b]
        (folder/(name+".bin")).write_bytes(payload)
        page=head&-4096
        flags.append(f"-Wl,--section-start=.query_{name}={page:#x}")
        asm.extend([f'.section .query_{name},"ax",@progbits',f".org {a-page},0xcc",
                    f".set start_{name}, .+{m.PREF[name]-a}",f'.incbin "{name}.bin"'])
    if parts:
        asm.append(d.extra_asm(folder,parts))
        flags.append(f"-Wl,--section-start=.dual={d.AT['econ_category']&-4096:#x}")
    asm.append('.section .note.GNU-stack,"",@progbits')
    (folder/"signals.S").write_text("\n".join(asm)+"\n")
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-no-pie",
                    "-Wl,--build-id=none",*flags,"guard.cpp","signals.S","-o","check"],
                   cwd=folder,check=True)
    program=folder/"check"
    digest=checks.compare_binary(program,raw,parts)
    data=subprocess.check_output([program],timeout=20)
    mapped=bytearray()
    totals={name:Counter() for name in d.SITES}
    for row,(name,count,n,tail,_) in zip(native.RECORD.iter_unpack(data),workload(),strict=True):
        h=d.SITES[name][1]
        pc=parts[name].key_pc(n) if parts else h
        cursor=3 if name=="econ_category" else 5
        require(row[0]==0 and row[2]==4*n and row[cursor]==count*4 and
                row[4]==native.END-4*count-tail and row[15]==pc and row[18]==14 and
                row[20:]==(native.END,2),"wrong fault",name,n,count)
        totals[name][hex(pc)]+=1
        mapped.extend(native.RECORD.pack(*row[:15],h,*row[16:]))
    return bytes(mapped),dict(program=digest,raw=build.digest(data),mapped=build.digest(mapped),counts=totals)
