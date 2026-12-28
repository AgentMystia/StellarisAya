"""Recompute one witnessed diplomatic comparison with the game's integer rules.

The two intervening high-level calls are represented by their observed
divisor and choice of threshold. Test those inputs against the observed
remainder instead of predicting them from a different country or date.
"""
from hashlib import sha256
from struct import pack,unpack

import unicorn as uc

from patcher import ORIGINAL,V23S,V24E,angle_product,motion_local
from . import random_contract,random_event_fixture
from .blocks import B,REG,SP,HEAP
from .root_flow import require

BEGIN=0x1959ade
CLOCK=0x1959af2
RETURN=0x1959af7
AFTER=0x1959b0b
CHOICE=0x1959bd8
GATE=0x1959bf6
SKIP=0x1959ac0
AVAILABILITY=0x195b402
NEXT=0x195b3db
SCORED=0x195b418
WORLD=16777223
OTHER=167772230
STREAM=0x5ea6ba9f
MASK=(1<<32)-1


def calculate(seconds,source,target,modulus,threshold):
    require(0<modulus<1<<31 and threshold in (20,100),"unobserved decision fields")
    value=(seconds*source*target)&MASK
    start=random_event_fixture.word(value,STREAM)
    draw=random_event_fixture.word(start,0)&0x7fffffff
    remainder=draw%modulus
    return dict(counter=start,draw=draw,remainder=remainder,passed=remainder<threshold,
                next_count=(start+1)&MASK)


class Decision:
    def __init__(self,image):
        self.identity=sha256(image).hexdigest()
        require(self.identity in (ORIGINAL,V24E,V23S,angle_product.PRODUCT,motion_local.PRODUCT),
                "unplanned trade product")
        expect=random_contract.expect
        require(expect(image,BEGIN,"lea rbx, [rsp + 0x78]","mov rdi, rbx","mov esi, 1",
                       "call 0x348d110","xor edi, edi")==CLOCK,"clock context")
        require(expect(image,CLOCK,"call 0x8024f0")==RETURN,"time return")
        require(expect(image,RETURN,"imul eax, dword ptr [r15 + 0x20]",
                       "imul eax, dword ptr [r13 + 0x20]","mov rdi, rbx","mov esi, eax",
                       "call 0x348d140")==AFTER,"country pair")
        require(expect(image,CHOICE,"test rax, rax","mov eax, 0x14","mov ebx, 0x64",
                       "cmovg ebx, eax","lea rdi, [rsp + 0x78]","call 0x348d1c0",
                       "cdq","idiv r12d")==GATE,"gate calculation")
        self.take=expect(image,GATE,"cmp edx, ebx","jge 0x1959ac0")
        expect(image,0x348d1c0,"jmp 0x3497a90")
        require(expect(image,0x195b3ff,"call qword ptr [rax + 0x60]")==AVAILABILITY,
                "action dispatch")
        require(expect(image,AVAILABILITY,"test al, al","je 0x195b3db",
                       "mov rdi, qword ptr [rsp + 8]","mov eax, 0x32c","add rdi, rax",
                       "call 0x3497a90")==SCORED,"private count consumption")
        self.formulas=[random_contract.derive_word(image,pc,True,short)
                       for pc,short in ((0x3497a10,False),(0x3497a90,True))]
        vm=self.vm=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        for pc in (0x1959000,0x195b000,0x348d000,0x3497000):
            vm.mem_map(B+pc,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
            vm.mem_write(B+pc,image[pc:pc+4096])
        vm.mem_map(SP&-4096,4096)
        vm.mem_map(HEAP,4096,uc.UC_PROT_READ)
        vm.mem_map(HEAP+4096,4096)
        self.clean=vm.context_save()

    def observe(self,seconds,source,target,modulus,threshold):
        expected=calculate(seconds,source,target,modulus,threshold)
        vm=self.vm
        vm.context_restore(self.clean)
        vm.mem_write(SP-256,bytes([0xa5])*512)
        for reg,offset,number in (("r15",0,source),("r13",512,target)):
            vm.mem_write(HEAP+offset+32,pack("<I",number))
            vm.reg_write(REG[reg],HEAP+offset)
        vm.reg_write(REG["rsp"],SP)
        def selected(start,end):
            vm.emu_start(B+start,B+end,count=400)
            require(vm.reg_read(REG["rip"])==B+end and vm.reg_read(REG["rsp"])==SP,"wrong join")
        selected(BEGIN,CLOCK)
        require(vm.reg_read(REG["rdi"])==0,"clock output pointer")
        vm.reg_write(REG["rax"],seconds)
        selected(RETURN,AFTER)
        start,stream=unpack("<II",vm.mem_read(SP+0x78,8))
        require((start,stream)==(expected["counter"],0),"initialized local state")
        # TEST and CMOVG only distinguish the sign and zero of the input.
        vm.reg_write(REG["rax"],int(threshold==20))
        vm.reg_write(REG["r12"],modulus)
        selected(CHOICE,GATE)
        count,stream=unpack("<II",vm.mem_read(SP+0x78,8))
        remainder=vm.reg_read(REG["rdx"])&MASK
        quotient=vm.reg_read(REG["rax"])&MASK
        require(vm.reg_read(REG["rbx"])==threshold and not stream,"threshold or stream")
        vm.emu_start(B+GATE,0,count=2)
        dest=vm.reg_read(REG["rip"])-B
        require(dest in (self.take,SKIP),"gate successor")
        actual=dict(counter=start,draw=quotient*modulus+remainder,remainder=remainder,
                    passed=dest==self.take,next_count=count)
        require(actual==expected,"different arithmetic",self.identity)
        return actual

    def action(self,byte,count,seed):
        """Only the post-availability slice. No assumptions about earlier draws."""
        require(0<=byte<=255 and 0<=count<=MASK and 0<=seed<=MASK,"action inputs")
        vm=self.vm
        vm.context_restore(self.clean)
        controller=HEAP+4096
        vm.mem_write(controller+0x32c,pack("<II",count,seed))
        vm.mem_write(SP+8,pack("<Q",controller))
        vm.reg_write(REG["rsp"],SP)
        vm.reg_write(REG["rax"],0xffffffffffffff00|byte)
        target=SCORED if byte else NEXT
        vm.emu_start(B+AVAILABILITY,B+target,count=80)
        actual,stream=unpack("<II",vm.mem_read(controller+0x32c,8))
        require(vm.reg_read(REG["rip"])==B+target and vm.reg_read(REG["rsp"])==SP,"after action")
        if byte:
            draw=random_event_fixture.word(count,seed)&0x7fffffff
            require(vm.reg_read(REG["rax"])==draw,"private draw result")
        require(stream==seed and actual==(count+int(bool(byte)))&MASK,"wrong private state")
        return (actual-count)&MASK

    def action_domain(self):
        samples=(0,1,0x7fffffff,MASK)
        changed=[self.action(b,c,WORLD) for c in samples for b in range(256)]
        return dict(executions=len(changed),advance=sum(changed),no_advance=changed.count(0),
                    initialization_word=self.formulas[0],private_word=self.formulas[1])
