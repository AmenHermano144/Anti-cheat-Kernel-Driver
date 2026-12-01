; stack-switching trampoline and small asm primitives.
; breaks stack walkers across the call boundary and gives us a place to run
; short cpu-only mixers off the caller's stack.
;
; windows x64 abi - args in rcx, rdx, r8, r9; return in rax.

EXTERN g_AcImports:BYTE
EXTERN g_AcImportSecret:QWORD

.CODE

; ULONG64 AcResolveImportA(ULONG idx)
;   rcx = idx, returns the decoded api pointer in rax.
;
;   row = &g_AcImports[idx]                (24-byte stride: idx*3*8)
;   key = splitmix64(row.salt ^ secret ^ row)
;   ret = row.encoded ^ key
;
;   the key never exists in memory, only in rax for a few instructions.
;   ImportRowKey() in imports_hash.c is the c mirror used at install time.
PUBLIC AcResolveImportA
AcResolveImportA PROC
    mov     ecx, ecx                    ; idx is a ULONG, upper half of rcx is undefined
    lea     r10, [g_AcImports]
    lea     r11, [rcx + rcx*2]
    lea     r10, [r10 + r11*8]
    mov     rax, qword ptr [r10 + 8]
    xor     rax, qword ptr [g_AcImportSecret]
    xor     rax, r10
    mov     r11, rax
    shr     r11, 30
    xor     rax, r11
    mov     r11, 0bf58476d1ce4e5b9h
    imul    rax, r11
    mov     r11, rax
    shr     r11, 27
    xor     rax, r11
    mov     r11, 094d049bb133111ebh
    imul    rax, r11
    mov     r11, rax
    shr     r11, 31
    xor     rax, r11
    xor     rax, qword ptr [r10]
    ret
AcResolveImportA ENDP

; ULONG64 AcStackSwitchCall(PVOID target, PVOID newStackTop, PVOID a0, PVOID a1)
;   rcx = target        -> moved to r10 (volatile)
;   rdx = newStackTop   -> becomes new rsp
;   r8  = a0            -> forwarded as callee rcx
;   r9  = a1            -> forwarded as callee rdx
;
; caller stack is restored exactly on return. no non-volatile reg touched
; except rdi (saved/restored). no unwind data on purpose.
PUBLIC AcStackSwitchCall
AcStackSwitchCall PROC
    push    rdi
    mov     rdi, rsp
    mov     r10, rcx
    mov     rsp, rdx
    sub     rsp, 20h            ; shadow space for callee
    and     rsp, -16            ; 16-byte align
    mov     rcx, r8
    mov     rdx, r9
    call    r10
    mov     rsp, rdi
    pop     rdi
    ret
AcStackSwitchCall ENDP

; ULONG64 AcSplitMix64(ULONG64 x)
;   splitmix64 finalizer. runs no mem reads, no branches.
PUBLIC AcSplitMix64
AcSplitMix64 PROC
    mov     rax, rcx
    mov     r10, rax
    shr     r10, 30
    xor     rax, r10
    mov     r10, 0bf58476d1ce4e5b9h
    imul    rax, r10
    mov     r10, rax
    shr     r10, 27
    xor     rax, r10
    mov     r10, 094d049bb133111ebh
    imul    rax, r10
    mov     r10, rax
    shr     r10, 31
    xor     rax, r10
    ret
AcSplitMix64 ENDP

; ULONG64 AcRdtscSerialized(VOID)
;   serialized tsc read with lfence pre/post. no cpuid trap, no hv-visible exit.
PUBLIC AcRdtscSerialized
AcRdtscSerialized PROC
    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    lfence
    ret
AcRdtscSerialized ENDP

; ULONG64 AcRdtscpAux(ULONG *outAux)
;   rdtscp read, writes aux (processor id / tsc_aux) to *outAux if non-null.
PUBLIC AcRdtscpAux
AcRdtscpAux PROC
    mov     r10, rcx
    rdtscp
    test    r10, r10
    jz      no_aux
    mov     dword ptr [r10], ecx
no_aux:
    shl     rdx, 32
    or      rax, rdx
    ret
AcRdtscpAux ENDP

; VOID AcCpuidTimed(ULONG leaf, ULONG subleaf, ULONG regs[4], ULONG64 *deltaOut)
;   wraps cpuid in lfence-serialized rdtsc pair, writes (eax, ebx, ecx, edx) and
;   the elapsed tsc delta. useful to detect hv exit latency without adding more
;   conditional branches in c.
;   rcx = leaf, rdx = subleaf, r8 = regs ptr, r9 = deltaOut
PUBLIC AcCpuidTimed
AcCpuidTimed PROC
    push    rbx
    push    rsi
    push    rdi
    mov     rsi, r8
    mov     rdi, r9

    mov     r10d, ecx           ; leaf
    mov     r11d, edx           ; subleaf

    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     r8, rax             ; t0

    mov     eax, r10d
    mov     ecx, r11d
    cpuid
    mov     [rsi + 0],  eax
    mov     [rsi + 4],  ebx
    mov     [rsi + 8],  ecx
    mov     [rsi + 12], edx

    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    sub     rax, r8

    test    rdi, rdi
    jz      done
    mov     [rdi], rax
done:
    pop     rdi
    pop     rsi
    pop     rbx
    ret
AcCpuidTimed ENDP

; VOID AcTfCpuidProbe(VOID)
;   arms EFLAGS.TF and runs cpuid. on bare metal, and under a hypervisor that
;   emulates the exit correctly, the single-step #DB lands exactly on
;   AcTfCpuidExpected. a vmm that forgets to fold the pending debug
;   exception back in after emulating cpuid either drops the trap (it shows
;   up one instruction late, on AcTfCpuidLate) or delivers it on the wrong
;   rip. the caller wraps this in __try with a filter that records the
;   ExceptionAddress, clears TF in the context and resumes.
;
;   FRAME + .pushreg so RtlDispatchException can walk out of here: cpuid
;   clobbers rbx, so this is not a leaf. the pushfq/popfq pairs are
;   balanced at every instruction boundary a trap can land on.
PUBLIC AcTfCpuidProbe
PUBLIC AcTfCpuidExpected
PUBLIC AcTfCpuidLate
AcTfCpuidProbe PROC FRAME
    push    rbx
    .pushreg rbx
    .endprolog
    xor     eax, eax
    xor     ecx, ecx
    pushfq
    or      qword ptr [rsp], 100h
    popfq
    cpuid
AcTfCpuidExpected LABEL BYTE
    nop
AcTfCpuidLate LABEL BYTE
    nop
    nop
    pushfq
    and     qword ptr [rsp], -101h
    popfq
    pop     rbx
    ret
AcTfCpuidProbe ENDP

; ULONG64 AcCr3ReloadTimed(VOID)
;   tsc delta of a same-value cr3 reload with interrupts masked. windows'
;   own hypervisor runs with ept and never intercepts cr3 loads, so on a
;   clean box this is a tlb flush and nothing more. a vmm that turns on
;   cr3-load exiting (common for per-process tracking in cheat hypervisors)
;   pays a full vm round trip here, which puts it in cpuid territory.
;   bit 63 always reads back as 0, so the write flushes the current pcid.
PUBLIC AcCr3ReloadTimed
AcCr3ReloadTimed PROC
    pushfq
    cli
    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     r8, rax
    mov     rcx, cr3
    mov     cr3, rcx
    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    sub     rax, r8
    popfq
    ret
AcCr3ReloadTimed ENDP

END
