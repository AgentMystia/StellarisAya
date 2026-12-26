"""Test-only checks on inputs from one live simulation.

Check exactly one production path per invocation. Pure getters and Newton
iterations can be replayed. Calls with ownership or allocation effects run
on the game object only once. A mismatch reaches the site's UD2 trap.
"""
import struct

SYMBOLS = {
    'insert_link': 0xA2B560, 'construct_record': 0xA381C0,
    'getter_visible': 0x1E9BD00, 'ordinary_check': 0x1249A50,
    'identity_name': 0xA28530,
    'trigger_entry': 0x1248F30, 'perf_switch': 0x551B2C0,
    'keep_static': 0xA35020, 'drop_static': 0xA35030, 'null_name': 0x47C75F0,
}


def recorded(name, hit=True):
    jump = 'yes_' if hit else 'no_'
    off = 0 if hit else 8
    return f"""
    lock inc qword ptr [rip+count_{name}+{off}]
    jmp {jump}{name}
"""


def filter_check():
    # Verify the entire committed prefix. Count one loop per invocation.
    # On a side exit, the original scalar code will process the next row.
    return f"""
    movq xmm12, r12
    movd xmm13, [rbp+0x1c]
    movd xmm14, [rbp+0x44]
    jmp kernel_filter
hit_filter:
    cmp r13, r12
    jne fail_filter
    jmp 1f
miss_filter:
    cmp r13, r12
    jae fail_filter
1:
    movq rcx, xmm12
    shl rcx, 4
    cmp rcx, r12
    jne fail_filter
    test r13b, 15
    jnz fail_filter
    mov rcx, r13
    shr rcx, 4
    movd edx, xmm13
    add edx, ecx
    cmp edx, [rbp+0x1c]
    jne fail_filter
    movd edx, xmm14
    add edx, ecx
    cmp edx, [rbp+0x44]
    jne fail_filter
    test r13, r13
    jz 3f
    movd edx, xmm14
    movd esi, xmm13
    or edx, esi
    jnz fail_filter
    cmp ecx, [rbp+0x18]
    ja fail_filter
    cmp ecx, [rbp+0x40]
    ja fail_filter
    mov rdi, [r14+0x38]
    mov r8, [rbp+0x10]
    mov r9, [rbp+0x38]
    xor r10d, r10d
    .p2align 4
2:
    movsxd rdx, dword ptr [rdi+8]
    imul rsi, rdx, 0xb0
    mov esi, [rax+rsi+0x9c]
    test esi, r15d
    je fail_filter
    test esi, ebx
    jne fail_filter
    cmp edx, [r8+r10*4]
    jne fail_filter
    mov rdx, [rdi]
    cmp rdx, [r9]
    jne fail_filter
    mov rdx, [rdi+8]
    cmp rdx, [r9+8]
    jne fail_filter
    add rdi, 16
    add r9, 16
    inc r10
    cmp r10, rcx
    jb 2b
    cmp r12, r13
    jne 3f
    {recorded('filter')}
3:
    {recorded('filter',False)}
"""


def link_check():
    # Invoke the actual in-capacity native insertion on a single scratch
    # slot at the real index. Retention has already happened in the caller.
    return f"""
    mov esi, [r13+0x14]
    cmp esi, [r13+0x10]
    jae 1f
    sub rsp, 0x80
    mov [rsp+0x10], rax
    mov rdx, rax
    mov rcx, [rsp+0x90]
    mov [rsp+0x18], rcx
    mov rcx, [r13+0x10]
    mov [rsp+0x30], rcx
    mov r11, rsi
    shl r11, 5
    mov r10, [r13+8]
    movdqu xmm0, [r10+r11+16]
    movaps [rsp+0x50], xmm0
    lea rdi, [rsp+0x40]
    sub rdi, r11
    mov [rsp+0x28], rdi
    lea rax, [rsp+0x8f]
    mov [rsp], rax
    lea rdi, [rsp+0x20]
    lea rcx, [rsp+0xb0]
    lea r8, [rsp+0x9c]
    lea r9, [rsp+0x18]
    call insert_link
    movaps xmm10, [rsp+0x40]
    movaps xmm11, [rsp+0x50]
    movd xmm12, [rsp+0x34]
    movq xmm13, [rsp+0x18]
    mov rax, [rsp+0x10]
    add rsp, 0x80
    jmp kernel_link
1:
    pxor xmm12, xmm12
    jmp kernel_link
hit_link:
    movd r10d, xmm12
    test r10d, r10d
    jz fail_link
    cmp r10d, [r13+0x14]
    jne fail_link
    movq rdi, xmm13
    cmp rdi, [rsp+0x10]
    jne fail_link
    shl r10, 5
    add r10, [r13+8]
    movdqu xmm0, [r10-32]
    movdqu xmm1, [r10-16]
    pcmpeqb xmm0, xmm10
    pcmpeqb xmm1, xmm11
    pand xmm0, xmm1
    pmovmskb edi, xmm0
    cmp edi, 65535
    jne fail_link
    {recorded('link')}
miss_link:
    movd r10d, xmm12
    test r10d, r10d
    jnz fail_link
    cmp esi, [r13+0x14]
    jne fail_link
    lea r10, [rsp+0xf]
    cmp rcx, r10
    jne fail_link
    {recorded('link',False)}
"""


def mark_check(name, raw):
    assert raw[0xA37D66:0xA37D71].hex() == '818c08a800000000000020'
    # Compare all flag bits, performing the reference OR on stack storage.
    # No second write to the shared definition. Other users may have set
    # the same bit before reaching either half of this test.
    return f"""
    push rdx
    mov edx, [rax+rcx+0xa8]
    push rdx
    or dword ptr [rsp], 0x20000000
    jmp kernel_{name}
hit_{name}:
    pop rdx
    cmp edx, [rax+rcx+0xa8]
    jne fail_{name}
    pop rdx
    {recorded(name)}
miss_{name}:
    pop rdx
    cmp edx, [rax+rcx+0xa8]
    jne fail_{name}
    pop rdx
    {recorded(name,False)}
"""


def hint_check(name):
    return f"""
    mov r10, rbx
    jmp kernel_{name}
hit_{name}:
    lea r11, [rbx+32]
    cmp r11,r13
    jne fail_{name}
    jmp 1f
miss_{name}:
    mov r11, rbx
    cmp r11,r13
    jae fail_{name}
1:
    cmp rdi, [r12+rbx]
    jne fail_{name}
    cmp rax, [rdi]
    jne fail_{name}
    cmp r10, r11
    ja fail_{name}
    mov r8, rsi
    mov r9, rdi
    lea rcx, [rip+drop_static]
2:
    cmp r10,r11
    je 3f
    ja fail_{name}
    mov rdi,[r12+r10]
    mov rax,[rdi]
    cmp [rax+0x60],rcx
    jne fail_{name}
    mov rsi, r15
    call qword ptr [rax+0x60]
    add r10,32
    jmp 2b
3:
    mov rdi,r9
    mov rax,[rdi]
    mov rsi,r8
    cmp r11,rbx
    je 4f
    cmp rsi,r15
    jne fail_{name}
    {recorded(name)}
4:
    {recorded(name,False)}
"""


def visibility_check():
    return f"""
    jmp kernel_visibility
hit_visibility:
    cmp [rsp+0x10], rdi
    jne fail_visibility
    mov rdx, rax
    mov rax, [rdi]
    lea rcx, [rip+getter_visible]
    cmp [rax+0x80], rcx
    jne fail_visibility
    call qword ptr [rax+0x80]
    cmp rax, rdx
    jne fail_visibility
    {recorded('visibility')}
miss_visibility:
    cmp [rsp+0x10], rdi
    jne fail_visibility
    {recorded('visibility',False)}
"""


def root_check(name, raw):
    # Use two copies of the original iteration bytes. Only redirect the
    # final JGE to the local comparison. The signed division, 32-bit
    # shortcut, rounding and all loop backedges stay as in the input.
    start, begin, test, head, end, done, operand = {
        'root_a': (0x1C2C703,0x1C2C710,0x1C2C72B,0x1C2C72D,0x1C2C744,0x1C2C74C,'rdi'),
        'root_b': (0x1C2BB68,0x1C2BB80,0x1C2BB9B,0x1C2BBA1,0x1C2BBB8,0x1C2BCE9,'rcx'),
        'root_c': (0x1C2CC61,0x1C2CC80,0x1C2CC9B,0x1C2CC9D,0x1C2CCB4,0x1C2CCC4,'rcx'),
    }[name]
    loop = bytearray(raw[begin:end])
    width = head-test
    assert raw[test:head] == (b'\x7d'+bytes([done-head]) if width == 2
                              else b'\x0f\x8d'+struct.pack('<i', done-head))
    loop[head-begin-(1 if width==2 else 4)] = end-head
    if width == 6:
        loop[head-begin-3:head-begin] = bytes(3)
    def emit(data):
        return '.byte '+','.join(map(str,data))
    def iterate():
        return f"""
    cmp {operand}, 2
    jl 2f
    jmp 1f
    {emit(loop[:head-begin])}
1:  {emit(loop[head-begin:])}
    jmp 3f
2:  mov rsi, rdx
3:
"""
    return f"""
    push rax
    push rsi
    {emit(raw[start:start+6])}
    {iterate()}
    push rsi
    mov rsi, [rsp+8]
    mov rax, [rsp+16]
    jmp kernel_{name}
hit_{name}:
    push rdx
    {iterate()}
    cmp rsi, [rsp+8]
    jne fail_{name}
    pop rdx
    add rsp, 8
    pop rsi
    pop rax
    {recorded(name)}
"""


def check_site(name, raw):
    if name in ('and_child','or_head','or_next'):
        return logic_check(name, raw)
    if name == 'update_hint':
        return update_check(raw)
    if name.startswith('root_'):
        return root_check(name, raw)
    if name.startswith('mark_'):
        return mark_check(name, raw)
    if name.endswith('_hint'):
        return hint_check(name)
    return {'retain':retain_check, 'validate':validate_check, 'merge_append':merge_check,
            'visibility': visibility_check, 'filter': filter_check, 'link': link_check}[name]()


def update_check(raw):
    # The CMP in the original sets the complete set of arithmetic condition
    # codes. Repeat it after updating counters, keeping both original exits.
    assert raw[0x360da39:0x360da41].hex() == '4b8b1c2f807b0800'
    return """
    jmp kernel_update_hint
hit_update_hint:
    cmp rbx, [r15+r13]
    jne fail_update_hint
    lock inc qword ptr [rip+count_update_hint]
    cmp byte ptr [rbx+8],0
    je fail_update_hint
    jmp yes_update_hint
miss_update_hint:
    cmp rbx, [r15+r13]
    jne fail_update_hint
    lock inc qword ptr [rip+count_update_hint+8]
    cmp byte ptr [rbx+8],0
    jne fail_update_hint
    jmp no_update_hint
"""


def merge_check():
    # Recreate the native pair of inserts at the real indices, with temporary
    # destination slots. The game's global definition flag is updated only
    # after rejoining the caller.
    return f"""
    cmp esi, [r12+0x18]
    jae 1f
    mov edx, [r12+0x44]
    cmp edx, [r12+0x40]
    jae 1f
    sub rsp, 0x80
    mov rax, [r12+0x18]
    mov [rsp+0x10], rax
    lea rax, [rsi*4]
    neg rax
    lea rax, [rsp+rax+0x40]
    mov [rsp+8], rax
    mov rdi, rsp
    lea rdx, [rsp+0x98]
    call insert_key
    mov esi, [r12+0x44]
    mov rax, [r12+0x40]
    mov [rsp+0x30], rax
    mov rax, rsi
    shl rax, 4
    neg rax
    lea rax, [rsp+rax+0x50]
    mov [rsp+0x28], rax
    lea rdi, [rsp+0x20]
    lea rdx, [rsp+0x98]
    mov rcx, r14
    call construct_record
    movd xmm10, [rsp+0x14]
    movd xmm11, [rsp+0x34]
    movd xmm12, [rsp+0x40]
    movdqu xmm13, [rsp+0x50]
    add rsp, 0x80
    mov esi, [r12+0x1c]
    jmp kernel_merge_append
1:  pxor xmm10, xmm10
    jmp kernel_merge_append
hit_merge_append:
    movd r10d, xmm10
    test r10d, r10d
    jz fail_merge_append
    cmp r10d, [r12+0x1c]
    jne fail_merge_append
    mov r11, [r12+0x10]
    movd eax, xmm12
    cmp eax, [r11+r10*4-4]
    jne fail_merge_append
    movd r10d, xmm11
    cmp r10d, [r12+0x44]
    jne fail_merge_append
    mov r11, [r12+0x38]
    shl r10, 4
    movdqu xmm0, [r11+r10-16]
    pcmpeqb xmm0, xmm13
    pmovmskb eax, xmm0
    cmp eax, 65535
    jne fail_merge_append
    {recorded('merge_append')}
miss_merge_append:
    movd r10d, xmm10
    test r10d, r10d
    jnz fail_merge_append
    cmp rdi, [rsp+0x50]
    jne fail_merge_append
    {recorded('merge_append',False)}
"""


def validate_check():
    # Re-execute only the ordinary, side-effect-free, zero-mask case.
    # All other validators and profiling hooks are called once as before.
    return f"""
    jmp kernel_validate
hit_validate:
    cmp rax, [rbx]
    jne fail_validate
    cmp rdi, rbx
    jne fail_validate
    cmp qword ptr [rsp], 0
    jne fail_validate
    test r15, r15
    jne fail_validate
    mov rax, [rbx]
    lea rdx, [rip+ordinary_check]
    cmp rdx, [rax+0xc0]
    jne fail_validate
    mov rdx, [rax+0x78]
    cmp word ptr [rdx], 0xc031
    jne fail_validate
    cmp byte ptr [rdx+2], 0xc3
    jne fail_validate
    mov rdi, rbx
    mov rsi, r14
    call qword ptr [rax+0xc0]
    test al, al
    jz fail_validate
    mov rax, [rbx]
    mov rdi, rbx
    {recorded('validate')}
miss_validate:
    cmp rax, [rbx]
    jne fail_validate
    cmp rbx, rdi
    jne fail_validate
    {recorded('validate',False)}
"""


def retain_check():
    # Re-run only two leaf methods known to return their argument. A slow
    # callback has not run yet. Check every committed row before it.
    return f"""
    movq xmm11, r15
    movd xmm10, [r13+0x14]
    jmp kernel_retain
hit_retain:
    lea rdx, [rip+null_name]
    cmp rdx, rax
    jne fail_retain
    cmp rdx, rdi
    jne fail_retain
    lea r11, [r15+32]
    cmp r11,r14
    jne fail_retain
    jmp 1f
miss_retain:
    cmp rdi, [r15+0x10]
    jne fail_retain
    mov r11, r15
    cmp r11,r14
    jae fail_retain
1:
    cmp rbx, [r15]
    jne fail_retain
    cmp r12, [r15+8]
    jne fail_retain
    cmp ebp, [r15+0x18]
    jne fail_retain
    movq r10,xmm11
    movd ecx,xmm10
    cmp r10,r11
    je 3f
    lea rdx,[rip+null_name]
    cmp rdx, [rsp+0x10]
    jne fail_retain
    mov r9,rcx
    shl r9,5
    add r9,[r13+8]
2:
    cmp r10,r11
    ja fail_retain
    cmp ecx,[r13+0x10]
    jae fail_retain
    mov rdi,[r10+0x10]
    mov rax,[rdi]
    lea rdx,[rip+identity_name]
    cmp [rax+8],rdx
    jne fail_retain
    call qword ptr [rax+8]
    cmp [r9+16],rax
    jne fail_retain
    mov rdi,[r10]
    mov rdx,[rdi]
    lea rax,[rip+keep_static]
    cmp [rdx+0x58],rax
    jne fail_retain
    mov rsi,[rsp+0x28]
    call qword ptr [rdx+0x58]
    cmp [r9],rax
    jne fail_retain
    mov rdx,[r10+8]
    cmp [r9+8],rdx
    jne fail_retain
    mov edx,[r10+0x18]
    cmp [r9+0x18],edx
    jne fail_retain
    mov dl,[r10+0x1c]
    cmp [r9+0x1c],dl
    jne fail_retain
    add r10,32
    add r9,32
    inc ecx
    cmp r10,r11
    jne 2b
3:
    cmp ecx,[r13+0x14]
    jne fail_retain
    mov rdi,[r15+0x10]
    cmp r11,r15
    je 4f
    mov rax,[rsp+0x10]
    mov rdi,rax
    {recorded('retain')}
4:
    {recorded('retain',False)}
"""


def logic_check(name, raw):
    lo, hi, scope = {
        'and_child': (0x124ae87,0x124ae90,'r15'),
        'or_head': (0x2d753da,0x2d753e4,'r14'),
        'or_next': (0x2d75408,0x2d75417,'r14'),
    }[name]
    # Run the original argument setup (no calls or relative addresses)
    # and remember its object and scope. The helper never touches r10/r11.
    emit = lambda code: '.byte '+','.join(map(str,code))
    scope_check = '' if name=='or_next' else f'cmp rsi,r10\n    jne fail_{name}'
    verify_miss = f'cmp rsi,r10\n    jne fail_{name}' if name=='or_head' else ''
    return f"""
    mov r9, rdi
    {emit(raw[lo:hi])}
    mov r11, rdi
    mov r10, rsi
    mov rdi, r9
    jmp kernel_{name}
hit_{name}:
    cmp rdi, r11
    jne fail_{name}
    cmp r10, {scope}
    jne fail_{name}
    {scope_check}
    cmp byte ptr [rip+perf_switch], 0
    jne fail_{name}
    mov rdx, [rdi]
    lea rcx, [rdx+16]
    cmp rax, rcx
    jne fail_{name}
    lea rcx, [rip+trigger_entry]
    cmp [rdx+0x10], rcx
    jne fail_{name}
    lea rcx, [rip+ordinary_check]
    cmp [rdx+0xc0], rcx
    jne fail_{name}
    mov rcx, [rdx+0x78]
    cmp word ptr [rcx], 0xc031
    jne fail_{name}
    cmp byte ptr [rcx+2], 0xc3
    jne fail_{name}
    push rax
    push rdi
    mov rsi,r10
    call [rdx+0xc0]
    test al, al
    jz fail_{name}
    pop rdi
    pop rax
    mov rsi,{scope}
    {recorded(name)}
miss_{name}:
    cmp rdi,r11
    jne fail_{name}
    cmp rax,[rdi]
    jne fail_{name}
    {verify_miss}
    {recorded(name,False)}
"""
