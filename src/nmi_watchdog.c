#include "nmi_watchdog.h"
#include "anti_tamper.h"
#include "imports.h"
#include "events.h"
#include "wire_records.h"

NTKERNELAPI PVOID NTAPI KeRegisterNmiCallback(PNMI_CALLBACK CallbackRoutine, PVOID Context);
NTKERNELAPI NTSTATUS NTAPI KeDeregisterNmiCallback(PVOID Handle);
NTKERNELAPI VOID NTAPI HalSendNMI(KAFFINITY ProcessorMask);

#define NMI_MAX_CPUS              64
#define NMI_KPCR_TSS_BASE         0x08
#define NMI_TSS_IST_BASE          0x24
#define NMI_IDT_VECTOR            2
#define NMI_KERNEL_CS             0x10
#define NMI_KERNEL_VA_FLOOR       0xFFFF800000000000ULL
#define NMI_FIRST_BYTES           64
#define NMI_MAX_REPORTS_PER_DRAIN 4

#pragma pack(push, 1)
typedef struct _NMI_IDTR
{
    USHORT  Limit;
    ULONG64 Base;
} NMI_IDTR;
#pragma pack(pop)

// what the cpu pushes on the ist stack before the handler runs
typedef struct _NMI_MACHINE_FRAME
{
    ULONG64 Rip;
    ULONG64 SegCs;
    ULONG64 EFlags;
    ULONG64 Rsp;
    ULONG64 SegSs;
} NMI_MACHINE_FRAME;

typedef struct _NMI_SAMPLE
{
    volatile LONG Valid;
    ULONG64       Rip;
    ULONG64       Rsp;
    ULONG64       SegCs;
} NMI_SAMPLE;

static BOOLEAN NmiCallback(PVOID Context, BOOLEAN Handled);

static volatile LONG g_InSweep = 0;
static NMI_SAMPLE    g_Samples[NMI_MAX_CPUS];

NTSTATUS NmiWatchdogRegister(VOID)
{
    if (g_Core.NmiCallbackHandle) return STATUS_ALREADY_REGISTERED;

    RtlZeroMemory(g_Samples, sizeof(g_Samples));

    PVOID h = KeRegisterNmiCallback(NmiCallback, NULL);
    if (!h) return STATUS_INSUFFICIENT_RESOURCES;

    g_Core.NmiCallbackHandle = h;
    return STATUS_SUCCESS;
}

VOID NmiWatchdogUnregister(VOID)
{
    if (!g_Core.NmiCallbackHandle) return;
    (VOID)KeDeregisterNmiCallback(g_Core.NmiCallbackHandle);
    g_Core.NmiCallbackHandle = NULL;
}

VOID NmiWatchdogRequestCrossCpuSweep(VOID)
{
    if (InterlockedCompareExchange(&g_InSweep, 1, 0) != 0) return;

    KAFFINITY active = KeQueryActiveProcessors();
    KAFFINITY self = (KAFFINITY)1ULL << KeGetCurrentProcessorNumberEx(NULL);
    KAFFINITY target = active & ~self;

    if (target != 0) HalSendNMI(target);

    InterlockedExchange(&g_InSweep, 0);
}

// the nmi gate's ist slot comes from the idt itself rather than assuming
// the usual index, then the interrupted frame sits right under the ist top.
// nothing here may take a lock or touch pageable memory.
static VOID CaptureInterruptedFrame(VOID)
{
    ULONG cpu = KeGetCurrentProcessorNumberEx(NULL);
    if (cpu >= NMI_MAX_CPUS) return;

    NMI_IDTR idtr;
    __sidt(&idtr);
    if (!idtr.Base || idtr.Limit < (NMI_IDT_VECTOR + 1) * 16 - 1) return;

    UCHAR ist = *(volatile UCHAR *)(idtr.Base + NMI_IDT_VECTOR * 16 + 4) & 7;
    if (ist == 0) return;

    ULONG64 tss = __readgsqword(NMI_KPCR_TSS_BASE);
    if (tss < NMI_KERNEL_VA_FLOOR) return;

    ULONG64 istTop = *(volatile ULONG64 UNALIGNED *)(tss + NMI_TSS_IST_BASE + (ULONG64)ist * sizeof(ULONG64));
    if (istTop < NMI_KERNEL_VA_FLOOR) return;

    const NMI_MACHINE_FRAME *mf = (const NMI_MACHINE_FRAME *)(istTop - sizeof(NMI_MACHINE_FRAME));
    NMI_SAMPLE *s = &g_Samples[cpu];
    s->Rip = mf->Rip;
    s->Rsp = mf->Rsp;
    s->SegCs = mf->SegCs;
    InterlockedExchange(&s->Valid, 1);
}

static BOOLEAN NmiCallback(PVOID Context, BOOLEAN Handled)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Handled);

    (VOID)AcTamperCheckLstarFromNmi();
    (VOID)AcTamperCheckDebugCtlFromNmi();
    CaptureInterruptedFrame();

    return FALSE;
}

// a cpu caught executing kernel code that no loaded image owns is running a
// manually mapped driver. one sample per cpu per sweep is cheap, and a cheat
// thread that spins (aim loop, esp read loop) gets caught statistically.
// patchguard also runs briefly out of pool, so a single hit is a lead and
// the backend should want repeats on the same page range.
NTSTATUS NmiWatchdogDrainSamples(VOID)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_LEVEL;

    ULONG reported = 0;
    for (ULONG cpu = 0; cpu < NMI_MAX_CPUS; cpu++)
    {
        NMI_SAMPLE *s = &g_Samples[cpu];
        if (!InterlockedExchange(&s->Valid, 0)) continue;

        ULONG64 rip = s->Rip;
        if (s->SegCs != NMI_KERNEL_CS || rip < NMI_KERNEL_VA_FLOOR) continue;

        PVOID owner = NULL;
        if (RtlPcToFileHeader((PVOID)rip, &owner)) continue;
        if (reported++ >= NMI_MAX_REPORTS_PER_DRAIN) continue;

        UCHAR bytes[NMI_FIRST_BYTES];
        ULONG got = 0;
        RtlZeroMemory(bytes, sizeof(bytes));
        if (AcMmCopyMemory)
        {
            MM_COPY_ADDRESS src;
            src.VirtualAddress = (PVOID)rip;
            SIZE_T copied = 0;
            if (NT_SUCCESS(AcMmCopyMemory(bytes, src, sizeof(bytes), MM_COPY_MEMORY_VIRTUAL, &copied)))
                got = (ULONG)copied;
        }

        (VOID)EventsReportUnbackedExec(rip, s->Rsp, cpu, UNBACKED_FLAG_NMI_RIP, bytes, got);
        (VOID)EventsReportTamper(AC_TAMPER_REASON_NMI_UNBACKED, (PVOID)(ULONG_PTR)rip);
    }
    return STATUS_SUCCESS;
}
