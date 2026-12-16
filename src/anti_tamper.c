#include "anti_tamper.h"
#include "events.h"
#include "ac_asm.h"
#include <bcrypt.h>

#define IA32_LSTAR_MSR          0xC0000082
#define IA32_DEBUGCTL_MSR       0x000001D9
#define IA32_DEBUGCTL_LBR_BIT   (1ULL << 0)
#define IA32_DEBUGCTL_BTF_BIT   (1ULL << 1)
#define IA32_DEBUGCTL_WATCH     (IA32_DEBUGCTL_LBR_BIT | IA32_DEBUGCTL_BTF_BIT)
#define IA32_RTIT_CTL_MSR       0x00000570
#define IA32_RTIT_CTL_TRACEEN   (1ULL << 0)
#define CPUID7_EBX_INTEL_PT     (1u << 25)

#define LATCH_LSTAR             0x01u
#define LATCH_STACK             0x02u
#define LATCH_SELF_TEXT         0x04u
#define LATCH_SELF_IAT          0x08u

static ULONG64 g_StackCookieRef[2];
static volatile LONG g_Armed = 0;
static volatile LONG g_PtReadable = 0;
static volatile LONG g_Latch = 0;

static volatile LONG   g_NmiFlagsPending = 0;
static volatile LONG   g_NmiReason = 0;
static volatile LONG64 g_NmiObserved = 0;

// hv_deep briefly writes lstar/debugctl on purpose; an nmi landing on that
// cpu inside the window must not read it as tamper or "restore" over it
static volatile LONG64 g_MsrProbeMask = 0;

VOID AcTamperMsrProbeEnter(ULONG cpu)
{
    if (cpu < 64) InterlockedOr64(&g_MsrProbeMask, (LONG64)(1ULL << cpu));
}

VOID AcTamperMsrProbeLeave(ULONG cpu)
{
    if (cpu < 64) InterlockedAnd64(&g_MsrProbeMask, ~(LONG64)(1ULL << cpu));
}

static BOOLEAN MsrProbeActiveHere(VOID)
{
    ULONG cpu = KeGetCurrentProcessorNumberEx(NULL);
    return cpu < 64 && ((ULONG64)g_MsrProbeMask >> cpu) & 1;
}

VOID AcTamperInitBootCookie(VOID)
{
    LARGE_INTEGER perf;
    perf = KeQueryPerformanceCounter(NULL);
    g_Core.BootPerfCounter = perf;

    ULONG64 tsc = __rdtsc();

    // the pair is stored as { mask, mask ^ cookie }, so the two halves have to
    // be independent. seed / ~seed made CoreBootCookie() a constant.
    ULONG64 rnd[2];
    if (!NT_SUCCESS(BCryptGenRandom(NULL, (PUCHAR)rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
    {
        rnd[0] = AcSplitMix64(perf.QuadPart ^ tsc ^ ((ULONG64)PsGetCurrentProcessId() << 17));
        rnd[1] = AcSplitMix64(rnd[0] ^ AcRdtscSerialized() ^ (ULONG64)(ULONG_PTR)&g_Core);
    }

    g_Core.BootCookie[0] = rnd[1];
    g_Core.BootCookie[1] = rnd[1] ^ rnd[0];
    RtlSecureZeroMemory(rnd, sizeof(rnd));

    g_StackCookieRef[0] = tsc ^ 0xA5A5A5A5A5A5A5A5ULL;
    g_StackCookieRef[1] = ~g_StackCookieRef[0];

    // readiness flag starts zero/XOR-paired so AcTamperIsInitComplete() returns FALSE
    // until CoreDeferredInit() decides every baseline module is armed.
    g_Core.InitReadyFlag[0] = 0;
    g_Core.InitReadyFlag[1] = 0;
}

VOID AcTamperSetInitComplete(VOID)
{
    // the XOR pair must satisfy a ^ b == AC_INIT_READY_MAGIC. mix in the boot
    // cookie so a static scanner that spots AC_INIT_READY_MAGIC still cannot
    // pattern the stored halves without knowing the per-boot cookie.
    ULONG64 magic = 0xD15EA5EDBADC0FFEULL ^ CoreBootCookie();
    ULONG64 lo    = __rdtsc() ^ 0x5A17C001B16DEADULL;
    g_Core.InitReadyFlag[0] = lo;
    g_Core.InitReadyFlag[1] = lo ^ magic;
}

VOID AcTamperClearInitComplete(VOID)
{
    g_Core.InitReadyFlag[0] = 0;
    g_Core.InitReadyFlag[1] = 0;
}

BOOLEAN AcTamperIsInitComplete(VOID)
{
    ULONG64 magic = 0xD15EA5EDBADC0FFEULL ^ CoreBootCookie();
    ULONG64 xored = g_Core.InitReadyFlag[0] ^ g_Core.InitReadyFlag[1];
    return (xored == magic) ? TRUE : FALSE;
}

// the nmi path has no seh, so rtit_ctl is only read there once this probe
// proved it does not #gp. hypervisors that hide pt from the root partition
// can leave the cpuid bit set and still fault the msr.
static VOID ProbePtReadable(VOID)
{
    int r[4] = { 0 };
    __cpuid(r, 0);
    if ((ULONG)r[0] < 7) return;

    __cpuidex(r, 7, 0);
    if (!((ULONG)r[1] & CPUID7_EBX_INTEL_PT)) return;

    __try
    {
        (VOID)__readmsr(IA32_RTIT_CTL_MSR);
        InterlockedExchange(&g_PtReadable, 1);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        InterlockedExchange(&g_PtReadable, 0);
    }
}

NTSTATUS AcTamperArm(VOID)
{
    ULONG64 lstar = __readmsr(IA32_LSTAR_MSR);
    g_Core.LstarReference[0] = lstar;
    g_Core.LstarReference[1] = ~lstar;
    ProbePtReadable();
    InterlockedExchange(&g_Armed, 1);
    return STATUS_SUCCESS;
}

VOID AcTamperDisarm(VOID)
{
    InterlockedExchange(&g_Armed, 0);
    g_Core.LstarReference[0] = 0;
    g_Core.LstarReference[1] = 0;
}

BOOLEAN AcTamperCheckLstar(VOID)
{
    if (!InterlockedCompareExchange(&g_Armed, 0, 0)) return TRUE;

    ULONG64 cur = __readmsr(IA32_LSTAR_MSR);
    if (cur != g_Core.LstarReference[0])
    {
        AcTamperOnViolation(AC_TAMPER_REASON_LSTAR, (PVOID)cur);
        __writemsr(IA32_LSTAR_MSR, g_Core.LstarReference[0]);
        return FALSE;
    }
    return TRUE;
}

BOOLEAN AcTamperCheckLstarFromNmi(VOID)
{
    if (!InterlockedCompareExchange(&g_Armed, 0, 0)) return TRUE;
    if (MsrProbeActiveHere()) return TRUE;

    ULONG64 cur = __readmsr(IA32_LSTAR_MSR);
    if (cur != g_Core.LstarReference[0])
    {
        AcTamperOnViolationFromNmi(AC_TAMPER_REASON_LSTAR, cur);
        __writemsr(IA32_LSTAR_MSR, g_Core.LstarReference[0]);
        return FALSE;
    }
    return TRUE;
}

// btf turns single-step into branch-step, which is how tracers walk a driver
// without paying a #db per instruction. pt does the same in hardware.
BOOLEAN AcTamperCheckDebugCtlFromNmi(VOID)
{
    BOOLEAN clean = TRUE;
    if (MsrProbeActiveHere()) return clean;

    ULONG64 dbg = __readmsr(IA32_DEBUGCTL_MSR);
    if (dbg & IA32_DEBUGCTL_WATCH)
    {
        AcTamperOnViolationFromNmi(AC_TAMPER_REASON_DEBUGCTL, dbg);
        clean = FALSE;
    }

    if (InterlockedCompareExchange(&g_PtReadable, 0, 0))
    {
        ULONG64 rtit = __readmsr(IA32_RTIT_CTL_MSR);
        if (rtit & IA32_RTIT_CTL_TRACEEN)
        {
            AcTamperOnViolationFromNmi(AC_TAMPER_REASON_PT_TRACE, rtit);
            clean = FALSE;
        }
    }
    return clean;
}

BOOLEAN AcTamperCheckStackCookie(VOID)
{
    ULONG64 cookie = g_StackCookieRef[0] ^ g_StackCookieRef[1];
    if (cookie != 0xFFFFFFFFFFFFFFFFULL)
    {
        AcTamperOnViolation(AC_TAMPER_REASON_STACK, (PVOID)cookie);
        return FALSE;
    }
    return TRUE;
}

BOOLEAN AcTamperCheckDebugCtl(VOID)
{
    BOOLEAN clean = TRUE;

    ULONG64 dbg = __readmsr(IA32_DEBUGCTL_MSR);
    if (dbg & IA32_DEBUGCTL_WATCH)
    {
        AcTamperOnViolation(AC_TAMPER_REASON_DEBUGCTL, (PVOID)dbg);
        clean = FALSE;
    }

    if (InterlockedCompareExchange(&g_PtReadable, 0, 0))
    {
        ULONG64 rtit = __readmsr(IA32_RTIT_CTL_MSR);
        if (rtit & IA32_RTIT_CTL_TRACEEN)
        {
            AcTamperOnViolation(AC_TAMPER_REASON_PT_TRACE, (PVOID)rtit);
            clean = FALSE;
        }
    }
    return clean;
}

// only reasons that mean "someone is inside the ac" latch. handle strips,
// remote threads, lbr and friends fire on legit software and stay report-only.
static ULONG LatchBitFor(ULONG reasonCode)
{
    switch (reasonCode)
    {
    case AC_TAMPER_REASON_LSTAR:     return LATCH_LSTAR;
    case AC_TAMPER_REASON_STACK:     return LATCH_STACK;
    case AC_TAMPER_REASON_SELF_TEXT: return LATCH_SELF_TEXT;
    case AC_TAMPER_REASON_SELF_IAT:  return LATCH_SELF_IAT;
    default:                         return 0;
    }
}

ULONG AcTamperLatchValue(VOID)
{
    return (ULONG)InterlockedCompareExchange(&g_Latch, 0, 0);
}

BOOLEAN AcTamperLatchHas(ULONG reasonCode)
{
    ULONG bit = LatchBitFor(reasonCode);
    return bit != 0 && (AcTamperLatchValue() & bit) != 0;
}

VOID AcTamperOnViolation(ULONG reasonCode, PVOID extra)
{
    ULONG bit = LatchBitFor(reasonCode);
    if (bit) InterlockedOr(&g_Latch, (LONG)bit);
    (VOID)EventsReportTamper(reasonCode, extra);
}

VOID AcTamperOnViolationFromNmi(ULONG reasonCode, ULONG64 extra)
{
    ULONG bit = LatchBitFor(reasonCode);
    if (bit) InterlockedOr(&g_Latch, (LONG)bit);
    InterlockedExchange(&g_NmiReason, (LONG)reasonCode);
    InterlockedExchange64(&g_NmiObserved, (LONG64)extra);
    InterlockedExchange(&g_NmiFlagsPending, 1);
}

BOOLEAN AcTamperDrainNmiFlags(ULONG *outReason, ULONG64 *outObserved)
{
    if (!InterlockedCompareExchange(&g_NmiFlagsPending, 0, 1)) return FALSE;
    if (outReason)   *outReason   = (ULONG)InterlockedCompareExchange(&g_NmiReason, 0, 0);
    if (outObserved) *outObserved = (ULONG64)InterlockedCompareExchange64(&g_NmiObserved, 0, 0);
    return TRUE;
}
