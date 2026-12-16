#include "hv_deep.h"
#include "ac_asm.h"
#include "channels.h"
#include "events.h"
#include "handler_gate.h"
#include "wire_records.h"
#include "anti_tamper.h"
#include "hvci_require.h"
#include "vbs_require.h"

#define HVD_EFLAGS_TF               0x100u
#define HVD_CR4_OSXSAVE             (1ULL << 18)
#define HVD_LEAF1_ECX_OSXSAVE       (1u << 27)
#define HVD_LEAF1_ECX_HV            (1u << 31)

#define HVD_TF_RUNS                 3
#define HVD_TIMING_SAMPLES          16

// cr3 reload cost on bare metal or under an ept-only vmm sits in the low
// hundreds of cycles. past this it is paying for a vm exit.
#define HVD_CR3_ABS_SLOW_TSC        1500ULL
#define HVD_CPUID_EXITING_TSC       800ULL
#define HVD_CR3_DRIFT_RATIO         4ULL

typedef struct _HVD_CPU_SIG
{
    ULONG Leaf1Ecx;
    ULONG Leaf1Edx;
    ULONG Leaf7Ebx;
    ULONG Leaf7Ecx;
    ULONG Leaf7Edx;
    ULONG Ext1Ecx;
    ULONG Ext1Edx;
    ULONG HvVendor[3];
} HVD_CPU_SIG, *PHVD_CPU_SIG;

typedef struct _HVD_TF_CTX
{
    ULONG64 FirstRip;
    ULONG   Count;
} HVD_TF_CTX;

static ULONG64       g_Cr3Baseline = 0;
static ULONG         g_LastFlags = 0;
static volatile LONG g_Ready = 0;

NTSTATUS HvDeepInit(VOID)
{
    g_Cr3Baseline = 0;
    g_LastFlags = 0;
    InterlockedExchange(&g_Ready, 1);
    return STATUS_SUCCESS;
}

VOID HvDeepShutdown(VOID)
{
    InterlockedExchange(&g_Ready, 0);
}

static VOID Cpuid(ULONG leaf, ULONG subleaf, ULONG regs[4])
{
    int r[4];
    __cpuidex(r, (int)leaf, (int)subleaf);
    regs[0] = (ULONG)r[0];
    regs[1] = (ULONG)r[1];
    regs[2] = (ULONG)r[2];
    regs[3] = (ULONG)r[3];
}

static VOID CollectCpuSig(PHVD_CPU_SIG sig, ULONG maxBasic, ULONG maxExt)
{
    ULONG r[4];
    RtlZeroMemory(sig, sizeof(*sig));

    Cpuid(1, 0, r);
    sig->Leaf1Ecx = r[2];
    sig->Leaf1Edx = r[3];

    if (maxBasic >= 7)
    {
        Cpuid(7, 0, r);
        sig->Leaf7Ebx = r[1];
        sig->Leaf7Ecx = r[2];
        sig->Leaf7Edx = r[3];
    }
    if (maxExt >= 0x80000001)
    {
        Cpuid(0x80000001, 0, r);
        sig->Ext1Ecx = r[2];
        sig->Ext1Edx = r[3];
    }
    if (sig->Leaf1Ecx & HVD_LEAF1_ECX_HV)
    {
        Cpuid(0x40000000, 0, r);
        sig->HvVendor[0] = r[1];
        sig->HvVendor[1] = r[2];
        sig->HvVendor[2] = r[3];
    }
}

static ULONG CompareCpuSig(const HVD_CPU_SIG *a, const HVD_CPU_SIG *b)
{
    // apic ids, cache topology and hybrid core type (leaves 1.ebx, 4, 0xb,
    // 0x1a, 0x1f) legitimately differ per core and are not compared. the
    // isa feature words have to match on every core, p and e included.
    ULONG mask = 0;
    if (a->Leaf1Ecx != b->Leaf1Ecx || a->Leaf1Edx != b->Leaf1Edx) mask |= HVD_MISMATCH_LEAF1;
    if (a->Leaf7Ebx != b->Leaf7Ebx || a->Leaf7Ecx != b->Leaf7Ecx || a->Leaf7Edx != b->Leaf7Edx) mask |= HVD_MISMATCH_LEAF7;
    if (a->Ext1Ecx != b->Ext1Ecx || a->Ext1Edx != b->Ext1Edx) mask |= HVD_MISMATCH_EXT1;
    if (RtlCompareMemory(a->HvVendor, b->HvVendor, sizeof(a->HvVendor)) != sizeof(a->HvVendor)) mask |= HVD_MISMATCH_HV;
    return mask;
}

// a cheat vmm that spoofs cpuid on the core it was tested on but forgets
// the rest, or that only virtualizes a subset of processors, shows up here.
static VOID CrossCpuSweep(PWIRE_HV_DEEP rep, const HVD_CPU_SIG *reference, ULONG maxBasic, ULONG maxExt)
{
    ULONG count = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    rep->CpuCount = count;
    rep->FirstMismatchCpu = (ULONG)-1;

    for (ULONG i = 0; i < count; i++)
    {
        PROCESSOR_NUMBER pn;
        if (!NT_SUCCESS(KeGetProcessorNumberFromIndex(i, &pn))) continue;

        GROUP_AFFINITY affinity;
        GROUP_AFFINITY previous;
        RtlZeroMemory(&affinity, sizeof(affinity));
        affinity.Group = pn.Group;
        affinity.Mask  = (KAFFINITY)1 << pn.Number;
        KeSetSystemGroupAffinityThread(&affinity, &previous);

        HVD_CPU_SIG sig;
        CollectCpuSig(&sig, maxBasic, maxExt);

        KeRevertToUserGroupAffinityThread(&previous);

        ULONG mask = CompareCpuSig(reference, &sig);
        if (mask)
        {
            if (rep->MismatchCount == 0) rep->FirstMismatchCpu = i;
            rep->MismatchCount++;
            rep->MismatchLeafMask |= mask;
        }
    }

    if (rep->MismatchCount) rep->Flags |= HVD_FLAG_CPU_MISMATCH;
}

static VOID CheckXsaveCoherence(PWIRE_HV_DEEP rep, ULONG maxBasic)
{
    rep->Cr4 = __readcr4();

    BOOLEAN cpuidOsxsave = (rep->Leaf1Ecx & HVD_LEAF1_ECX_OSXSAVE) != 0;
    BOOLEAN cr4Osxsave   = (rep->Cr4 & HVD_CR4_OSXSAVE) != 0;

    // real silicon derives CPUID.1:ECX.OSXSAVE from CR4 on every query. a
    // vmm returning a canned leaf 1 gets this wrong.
    if (cpuidOsxsave != cr4Osxsave) rep->Flags |= HVD_FLAG_OSXSAVE_MISMATCH;

    if (!cr4Osxsave || maxBasic < 0xD) return;

    rep->Xcr0 = _xgetbv(0);

    ULONG r[4];
    Cpuid(0xD, 0, r);
    rep->LeafDEax = r[0];
    rep->LeafDEdx = r[3];

    // xsetbv #GPs on any bit the cpu doesn't enumerate in leaf 0xd, so an
    // enabled-but-unsupported component means leaf 0xd is being rewritten
    // (typically to hide avx-512) while the real xcr0 was left alone.
    ULONG64 supported = ((ULONG64)rep->LeafDEdx << 32) | rep->LeafDEax;
    if (rep->Xcr0 & ~supported) rep->Flags |= HVD_FLAG_XCR0_UNSUPPORTED;
}

static VOID CheckHiddenHvLeaf(PWIRE_HV_DEEP rep, ULONG maxBasic)
{
    ULONG hv[4];
    Cpuid(0x40000000, 0, hv);
    RtlCopyMemory(rep->HvLeafRegs, hv, sizeof(hv));

    if (rep->Leaf1Ecx & HVD_LEAF1_ECX_HV) return;

    // with no hypervisor, intel answers an out-of-range leaf with the
    // highest basic leaf and amd answers zeros. a populated 0x40000000
    // range that is neither, with a plausible max-leaf in eax, is a vmm
    // that cleared the hv bit and forgot its own vendor leaves.
    ULONG top[4];
    Cpuid(maxBasic, 0, top);

    BOOLEAN allZero  = (hv[0] | hv[1] | hv[2] | hv[3]) == 0;
    BOOLEAN echoesTop = RtlCompareMemory(hv, top, sizeof(hv)) == sizeof(hv);
    BOOLEAN plausible = hv[0] >= 0x40000001 && hv[0] <= 0x400000FF;

    if (!allZero && !echoesTop && plausible) rep->Flags |= HVD_FLAG_HIDDEN_HV_LEAF;
}

static LONG TfFilter(PEXCEPTION_POINTERS ep, volatile HVD_TF_CTX *ctx)
{
    // TF is cleared unconditionally: whatever happens next must not run
    // with single-step still armed.
    ep->ContextRecord->EFlags &= ~HVD_EFLAGS_TF;

    if (ep->ExceptionRecord->ExceptionCode != STATUS_SINGLE_STEP) return EXCEPTION_EXECUTE_HANDLER;

    if (ctx->Count++ == 0) ctx->FirstRip = (ULONG64)(ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static VOID RunTfProbe(PWIRE_HV_DEEP rep)
{
    const ULONG64 expected = (ULONG64)(ULONG_PTR)AcTfCpuidExpected;
    const ULONG64 late     = (ULONG64)(ULONG_PTR)AcTfCpuidLate;

    for (ULONG run = 0; run < HVD_TF_RUNS; run++)
    {
        volatile HVD_TF_CTX ctx = { 0, 0 };

        __try
        {
            AcTfCpuidProbe();
        }
        __except (TfFilter(GetExceptionInformation(), &ctx))
        {
            rep->Flags |= HVD_FLAG_TF_FAULTED;
        }

        if (run == 0)
        {
            rep->TfTrapCount     = ctx.Count;
            rep->TfFirstRipDelta = (LONG64)(ctx.FirstRip - expected);
        }

        if (ctx.Count == 0)            rep->Flags |= HVD_FLAG_TF_MISSING;
        else if (ctx.Count > 1)        rep->Flags |= HVD_FLAG_TF_MULTI;

        if (ctx.Count && ctx.FirstRip != expected)
        {
            if (ctx.FirstRip >= late && ctx.FirstRip < late + 4) rep->Flags |= HVD_FLAG_TF_LATE;
            else                                                  rep->Flags |= HVD_FLAG_TF_MISPLACED;
        }
    }
}

static VOID RunCr3Timing(PWIRE_HV_DEEP rep)
{
    ULONG64 cr3Min = (ULONG64)-1;
    ULONG64 cpuidMin = (ULONG64)-1;

    for (ULONG i = 0; i < HVD_TIMING_SAMPLES; i++)
    {
        ULONG64 d = AcCr3ReloadTimed();
        if (d < cr3Min) cr3Min = d;

        ULONG regs[4];
        ULONG64 c = 0;
        AcCpuidTimed(0, 0, regs, &c);
        if (c < cpuidMin) cpuidMin = c;
    }

    rep->Cr3MinTsc   = cr3Min;
    rep->CpuidMinTsc = cpuidMin;

    if (g_Cr3Baseline == 0) g_Cr3Baseline = cr3Min;
    rep->Cr3BaselineTsc = g_Cr3Baseline;

    BOOLEAN hvVisible = (rep->Leaf1Ecx & HVD_LEAF1_ECX_HV) != 0;

    // cpuid only exits when a vmm is underneath, so the ratio against it
    // only means something then. bare metal falls back to the absolute bar.
    if (cr3Min >= HVD_CR3_ABS_SLOW_TSC ||
        (hvVisible && cpuidMin >= HVD_CPUID_EXITING_TSC && cr3Min * 2 >= cpuidMin))
    {
        rep->Flags |= HVD_FLAG_CR3_SLOW;
    }

    if (g_Cr3Baseline && cr3Min > g_Cr3Baseline * HVD_CR3_DRIFT_RATIO)
        rep->Flags |= HVD_FLAG_CR3_DRIFT;
}

#define HVD_MSR_LSTAR               0xC0000082
#define HVD_MSR_DEBUGCTL            0x000001D9
#define HVD_MSR_UMWAIT_CONTROL      0x000000E1
#define HVD_DEBUGCTL_LBR            0x1ULL
#define HVD_DEBUGCTL_BTF            0x2ULL
#define HVD_LEAF7_ECX_WAITPKG       (1u << 5)
#define HVD_LEAF7_EDX_ARCH_LBR      (1u << 19)

// with vbs the secure kernel's hyperguard owns lstar and bugchecks on a
// write, and under any visible hypervisor these msrs are legitimately
// virtualized. the probes only mean something on a box that claims to be
// bare metal, which is exactly where a hidden cheat vmm would sit.
static BOOLEAN MsrProbesSafe(const WIRE_HV_DEEP *rep)
{
    if (rep->Leaf1Ecx & HVD_LEAF1_ECX_HV) return FALSE;

    VBS_REQUIRE_REPORT vbs;
    if (!NT_SUCCESS(VbsRequireCopyReport(&vbs)) || vbs.SecureKernelRunning) return FALSE;

    HVCI_REQUIRE_REPORT hvci;
    if (!NT_SUCCESS(HvciRequireCopyReport(&hvci)) || hvci.HvciKmciEnabled) return FALSE;

    return TRUE;
}

// write a known value, read it back, put the original back, all at
// HIGH_LEVEL so nothing on this cpu can syscall or branch-trace in between.
// a vmm that drops or shadows guest writes to hide its own syscall hook or
// to keep lbr/btf for itself returns something other than what was written.
static ULONG ProbeMsrsOnCpu(ULONG cpu, ULONG64 debugMask, PWIRE_HV_DEEP rep)
{
    ULONG flags = 0;
    const ULONG64 probe = (ULONG64)(ULONG_PTR)&MsrProbesSafe;

    KIRQL old;
    KeRaiseIrql(HIGH_LEVEL, &old);
    AcTamperMsrProbeEnter(cpu);

    ULONG64 lstar = __readmsr(HVD_MSR_LSTAR);
    __writemsr(HVD_MSR_LSTAR, probe);
    ULONG64 lstarRb = __readmsr(HVD_MSR_LSTAR);
    __writemsr(HVD_MSR_LSTAR, lstar);
    if (__readmsr(HVD_MSR_LSTAR) != lstar)
    {
        __writemsr(HVD_MSR_LSTAR, lstar);
        flags |= HVD_FLAG_LSTAR_RESTORE;
    }
    if (lstarRb != probe) flags |= HVD_FLAG_LSTAR_SHADOW;

    ULONG64 dbgRb = 0;
    __try
    {
        ULONG64 dbg = __readmsr(HVD_MSR_DEBUGCTL);
        __writemsr(HVD_MSR_DEBUGCTL, dbg ^ debugMask);
        dbgRb = __readmsr(HVD_MSR_DEBUGCTL);
        __writemsr(HVD_MSR_DEBUGCTL, dbg);
        if ((dbgRb ^ dbg) != debugMask) flags |= HVD_FLAG_DEBUGCTL_IGNORED;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        flags |= HVD_FLAG_DEBUGCTL_FAULTED;
    }

    AcTamperMsrProbeLeave(cpu);
    KeLowerIrql(old);

    if (flags && rep->MsrProbeCpu == (ULONG)-1)
    {
        rep->MsrProbeCpu = cpu;
        rep->LstarReadback = lstarRb;
        rep->DebugCtlReadback = dbgRb;
    }
    return flags;
}

// UMWAIT_CONTROL exists exactly when cpuid enumerates waitpkg. a lazy vmm
// answers unknown msrs with zero instead of #gp, or #gps a real one it
// never wired up; either way the msr and cpuid stop agreeing. read only,
// and at passive, since the #gp is the expected path on most parts.
static ULONG ProbeUmwaitOnCpu(BOOLEAN waitpkg)
{
    BOOLEAN faulted = FALSE;
    __try
    {
        (VOID)__readmsr(HVD_MSR_UMWAIT_CONTROL);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        faulted = TRUE;
    }
    return (waitpkg == faulted) ? HVD_FLAG_UMWAIT_MISMATCH : 0;
}

static VOID RunMsrProbes(PWIRE_HV_DEEP rep)
{
    rep->MsrProbeCpu = (ULONG)-1;
    if (!MsrProbesSafe(rep))
    {
        rep->Flags |= HVD_FLAG_MSR_SKIPPED;
        return;
    }

    // with architectural lbr the legacy debugctl.lbr bit is reserved, so only
    // btf gets toggled there
    BOOLEAN archLbr = rep->MaxBasicLeaf >= 7 && (rep->Leaf7Edx & HVD_LEAF7_EDX_ARCH_LBR);
    BOOLEAN waitpkg = rep->MaxBasicLeaf >= 7 && (rep->Leaf7Ecx & HVD_LEAF7_ECX_WAITPKG);
    ULONG64 debugMask = archLbr ? HVD_DEBUGCTL_BTF : (HVD_DEBUGCTL_LBR | HVD_DEBUGCTL_BTF);

    ULONG count = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    for (ULONG i = 0; i < count; i++)
    {
        PROCESSOR_NUMBER pn;
        if (!NT_SUCCESS(KeGetProcessorNumberFromIndex(i, &pn))) continue;

        GROUP_AFFINITY affinity;
        GROUP_AFFINITY previous;
        RtlZeroMemory(&affinity, sizeof(affinity));
        affinity.Group = pn.Group;
        affinity.Mask  = (KAFFINITY)1 << pn.Number;
        KeSetSystemGroupAffinityThread(&affinity, &previous);

        ULONG cpu = KeGetCurrentProcessorNumberEx(NULL);
        rep->Flags |= ProbeMsrsOnCpu(cpu, debugMask, rep);
        rep->Flags |= ProbeUmwaitOnCpu(waitpkg);

        KeRevertToUserGroupAffinityThread(&previous);
    }
}

static VOID EmitNewSignals(ULONG flags)
{
    ULONG fresh = flags & ~g_LastFlags;
    g_LastFlags = flags;
    if (!fresh) return;

    static const struct { ULONG Flag; ULONG Severity; ULONG Confidence; } kMap[] =
    {
        { HVD_FLAG_TF_MISSING,        TRUST_SEVERITY_HIGH,   TRUST_CONFIDENCE_HIGH   },
        { HVD_FLAG_TF_LATE,           TRUST_SEVERITY_HIGH,   TRUST_CONFIDENCE_HIGH   },
        { HVD_FLAG_TF_MISPLACED,      TRUST_SEVERITY_HIGH,   TRUST_CONFIDENCE_HIGH   },
        { HVD_FLAG_TF_MULTI,          TRUST_SEVERITY_MEDIUM, TRUST_CONFIDENCE_MEDIUM },
        { HVD_FLAG_XCR0_UNSUPPORTED,  TRUST_SEVERITY_HIGH,   TRUST_CONFIDENCE_HIGH   },
        { HVD_FLAG_OSXSAVE_MISMATCH,  TRUST_SEVERITY_HIGH,   TRUST_CONFIDENCE_HIGH   },
        { HVD_FLAG_HIDDEN_HV_LEAF,    TRUST_SEVERITY_MEDIUM, TRUST_CONFIDENCE_MEDIUM },
        { HVD_FLAG_CPU_MISMATCH,      TRUST_SEVERITY_MEDIUM, TRUST_CONFIDENCE_MEDIUM },
        { HVD_FLAG_CR3_SLOW,          TRUST_SEVERITY_LOW,    TRUST_CONFIDENCE_LOW    },
        { HVD_FLAG_CR3_DRIFT,         TRUST_SEVERITY_LOW,    TRUST_CONFIDENCE_LOW    },
        { HVD_FLAG_LSTAR_SHADOW,      TRUST_SEVERITY_HIGH,   TRUST_CONFIDENCE_HIGH   },
        { HVD_FLAG_LSTAR_RESTORE,     TRUST_SEVERITY_HIGH,   TRUST_CONFIDENCE_HIGH   },
        { HVD_FLAG_DEBUGCTL_IGNORED,  TRUST_SEVERITY_MEDIUM, TRUST_CONFIDENCE_MEDIUM },
        { HVD_FLAG_DEBUGCTL_FAULTED,  TRUST_SEVERITY_MEDIUM, TRUST_CONFIDENCE_LOW    },
        { HVD_FLAG_UMWAIT_MISMATCH,   TRUST_SEVERITY_HIGH,   TRUST_CONFIDENCE_MEDIUM },
    };

    for (ULONG i = 0; i < ARRAYSIZE(kMap); i++)
    {
        if (fresh & kMap[i].Flag)
        {
            (VOID)EventsEmitTrustSignal(AC_H_HVDEEP, TRUST_SIGNAL_KIND_ENV,
                                        kMap[i].Severity, kMap[i].Confidence,
                                        kMap[i].Flag, flags);
        }
    }
}

NTSTATUS HvDeepVerify(VOID)
{
    if (!InterlockedCompareExchange(&g_Ready, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;

    WIRE_HV_DEEP rep;
    RtlZeroMemory(&rep, sizeof(rep));
    rep.BootCookie = CoreBootCookie();
    rep.Epoch      = HandlerGateEpoch();
    rep.MsrProbeCpu = (ULONG)-1;

    ULONG r[4];
    Cpuid(0, 0, r);
    ULONG maxBasic = r[0];
    Cpuid(0x80000000, 0, r);
    ULONG maxExt = r[0];
    rep.MaxBasicLeaf = maxBasic;

    HVD_CPU_SIG self;
    CollectCpuSig(&self, maxBasic, maxExt);
    rep.Leaf1Ecx = self.Leaf1Ecx;
    rep.Leaf1Edx = self.Leaf1Edx;
    rep.Leaf7Ebx = self.Leaf7Ebx;
    rep.Leaf7Ecx = self.Leaf7Ecx;
    rep.Leaf7Edx = self.Leaf7Edx;

    CheckXsaveCoherence(&rep, maxBasic);
    CheckHiddenHvLeaf(&rep, maxBasic);
    CrossCpuSweep(&rep, &self, maxBasic, maxExt);

    // the trap and cr3 probes execute privileged sequences that have to be
    // canaried per os build before they go wide, so they sit behind their
    // own gate bit which ships off (see HandlerGateInit).
    if (HandlerGateAllowed(AC_H_HVTRAP))
    {
        RunTfProbe(&rep);
        RunCr3Timing(&rep);
    }
    else
    {
        rep.Flags |= HVD_FLAG_TRAP_SKIPPED;
    }

    // msr write probes are their own gate: they change architectural state
    // for a few instructions and want a per-build canary before going wide
    if (HandlerGateAllowed(AC_H_HVMSR)) RunMsrProbes(&rep);
    else                                rep.Flags |= HVD_FLAG_MSR_SKIPPED;

    EmitNewSignals(rep.Flags & ~(HVD_FLAG_TRAP_SKIPPED | HVD_FLAG_MSR_SKIPPED));
    return ChannelEnqueueRecord(WIRE_REC_HV_DEEP, &rep, sizeof(rep));
}
