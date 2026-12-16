#include "ioctl_trace.h"
#include "imports.h"
#include "events.h"
#include "anti_tamper.h"
#include "handler_gate.h"
#include "channels.h"
#include "game_integrity.h"
#include "wire_records.h"

// a vulnerable driver sitting loaded is a lead; somebody actually sending it
// ioctls is the exploit. once byovd_scanner names a live vulnerable device we
// sit in front of its IRP_MJ_DEVICE_CONTROL and log who calls it, with what
// code, and whether the caller was kernel code no image owns (a mapped driver
// reusing the primitive). the original routine always runs; nothing is denied.

#define IT_MAX_HOOKS          16
#define IT_SEEN_SLOTS         128
#define IT_REPORT_EVERY       256
#define IT_STACK_FRAMES       24
#define IT_KERNEL_VA_FLOOR    0xFFFF800000000000ULL

typedef struct _IT_HOOK
{
    PDRIVER_OBJECT   Driver;
    PDRIVER_DISPATCH Original;
} IT_HOOK;

typedef struct _IT_SEEN
{
    ULONG64 Key;
    ULONG   Count;
} IT_SEEN;

static IT_HOOK         g_Hooks[IT_MAX_HOOKS];
static volatile LONG   g_HookCount = 0;
static FAST_MUTEX      g_AttachLock;
static EX_RUNDOWN_REF  g_Rundown;
static IT_SEEN         g_Seen[IT_SEEN_SLOTS];
static ULONG           g_SeenNext = 0;
static KSPIN_LOCK      g_SeenLock;
static volatile LONG   g_Ready = 0;

NTSTATUS IoctlTraceInit(VOID)
{
    RtlZeroMemory(g_Hooks, sizeof(g_Hooks));
    RtlZeroMemory(g_Seen, sizeof(g_Seen));
    g_HookCount = 0;
    g_SeenNext = 0;
    ExInitializeFastMutex(&g_AttachLock);
    ExInitializeRundownProtection(&g_Rundown);
    KeInitializeSpinLock(&g_SeenLock);
    InterlockedExchange(&g_Ready, 1);
    return STATUS_SUCCESS;
}

static PDRIVER_DISPATCH LookupOriginal(PDRIVER_OBJECT drv)
{
    LONG n = InterlockedCompareExchange(&g_HookCount, 0, 0);
    for (LONG i = 0; i < n; i++)
        if (g_Hooks[i].Driver == drv) return g_Hooks[i].Original;
    return NULL;
}

static ULONG64 FindUnbackedKernelFrame(VOID)
{
    PVOID frames[IT_STACK_FRAMES];
    USHORT n = RtlCaptureStackBackTrace(1, IT_STACK_FRAMES, frames, NULL);
    for (USHORT i = 0; i < n; i++)
    {
        ULONG64 pc = (ULONG64)(ULONG_PTR)frames[i];
        if (pc < IT_KERNEL_VA_FLOOR) break;

        PVOID owner = NULL;
        if (!RtlPcToFileHeader(frames[i], &owner)) return pc;
    }
    return 0;
}

// first sighting of (process, code, driver) is reported, then every Nth, so
// an exploit loop is visible without one tool flooding the ring
static ULONG CountHit(ULONG64 key)
{
    ULONG count = 0;
    KIRQL irql;
    KeAcquireSpinLock(&g_SeenLock, &irql);
    for (ULONG i = 0; i < IT_SEEN_SLOTS; i++)
    {
        if (g_Seen[i].Key == key)
        {
            count = ++g_Seen[i].Count;
            break;
        }
    }
    if (!count)
    {
        g_Seen[g_SeenNext].Key = key;
        g_Seen[g_SeenNext].Count = count = 1;
        g_SeenNext = (g_SeenNext + 1) % IT_SEEN_SLOTS;
    }
    KeReleaseSpinLock(&g_SeenLock, irql);
    return count;
}

static VOID RecordCall(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(irp);
    if (sl->MajorFunction != IRP_MJ_DEVICE_CONTROL) return;

    HANDLE pid = PsGetCurrentProcessId();
    ULONG code = sl->Parameters.DeviceIoControl.IoControlCode;
    ULONG flags = 0;
    ULONG64 unbacked = 0;

    if (irp->RequestorMode == KernelMode)
    {
        flags |= IOCTL_TRACE_FLAG_KERNEL_CALLER;
        if (KeGetCurrentIrql() <= DISPATCH_LEVEL) unbacked = FindUnbackedKernelFrame();
        if (unbacked) flags |= IOCTL_TRACE_FLAG_UNBACKED_CALLER;
    }
    if (GameIntegrityIsProtectedPid(pid)) flags |= IOCTL_TRACE_FLAG_PROTECTED_GAME;

    ULONG64 key = ((ULONG64)(ULONG_PTR)pid << 32) ^ ((ULONG64)code * 0x9E3779B97F4A7C15ULL) ^
                  (ULONG64)(ULONG_PTR)dev->DriverObject;
    ULONG hits = CountHit(key);
    if (!unbacked && hits != 1 && (hits % IT_REPORT_EVERY) != 0) return;

    WIRE_IOCTL_TRACE rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ProcessId = (ULONG64)(ULONG_PTR)pid;
    rec.ThreadId = (ULONG64)(ULONG_PTR)PsGetCurrentThreadId();
    rec.IoControlCode = code;
    rec.InputLength = sl->Parameters.DeviceIoControl.InputBufferLength;
    rec.OutputLength = sl->Parameters.DeviceIoControl.OutputBufferLength;
    rec.Flags = flags;
    rec.HitCount = hits;
    rec.DeviceObject = (ULONG64)dev;
    rec.UnbackedFrame = unbacked;

    const CHAR *img = PsGetProcessImageFileName(PsGetCurrentProcess());
    if (img)
        for (ULONG i = 0; i < sizeof(rec.ProcessImageName) - 1 && img[i]; i++)
            rec.ProcessImageName[i] = (UCHAR)img[i];

    PCUNICODE_STRING dn = &dev->DriverObject->DriverName;
    USHORT nb = dn->Length;
    if (nb > sizeof(rec.DriverName)) nb = sizeof(rec.DriverName);
    RtlCopyMemory(rec.DriverName, dn->Buffer, nb);
    rec.DriverNameLen = nb;

    (VOID)ChannelEnqueueRecord(WIRE_REC_IOCTL_TRACE, &rec, sizeof(rec));

    if (unbacked)
        (VOID)EventsReportTamper(AC_TAMPER_REASON_BYOVD_IOCTL, (PVOID)unbacked);
    else if (hits == 1)
        (VOID)EventsEmitTrustSignal(AC_H_IOCTLTRACE, TRUST_SIGNAL_KIND_HEURISTIC,
                                    (flags & IOCTL_TRACE_FLAG_PROTECTED_GAME) ? TRUST_SEVERITY_HIGH : TRUST_SEVERITY_MEDIUM,
                                    TRUST_CONFIDENCE_MEDIUM, code, rec.ProcessId);
}

// the rundown spans the original call too: unload has to wait until no
// thread can still return into this function
static NTSTATUS IoctlTraceDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    BOOLEAN held = ExAcquireRundownProtection(&g_Rundown);
    PDRIVER_DISPATCH orig = LookupOriginal(DeviceObject->DriverObject);
    if (!orig)
    {
        if (held) ExReleaseRundownProtection(&g_Rundown);
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    if (!held) return orig(DeviceObject, Irp);

    __try
    {
        RecordCall(DeviceObject, Irp);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }

    NTSTATUS s = orig(DeviceObject, Irp);
    ExReleaseRundownProtection(&g_Rundown);
    return s;
}

NTSTATUS IoctlTraceAttach(PDRIVER_OBJECT Driver)
{
    if (!InterlockedCompareExchange(&g_Ready, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!Driver || KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_PARAMETER;
    if (!HandlerGateAllowed(AC_H_IOCTLTRACE)) return STATUS_SUCCESS;

    NTSTATUS status = STATUS_SUCCESS;
    ExAcquireFastMutex(&g_AttachLock);

    LONG n = g_HookCount;
    PDRIVER_DISPATCH orig = Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL];
    if (LookupOriginal(Driver) || orig == IoctlTraceDispatch)
    {
        status = STATUS_ALREADY_REGISTERED;
    }
    else if (n >= IT_MAX_HOOKS || !orig)
    {
        status = STATUS_INSUFFICIENT_RESOURCES;
    }
    else
    {
        // the object reference keeps the slot writable for the restore even
        // if the vulnerable driver unloads first
        ObReferenceObject(Driver);
        g_Hooks[n].Driver = Driver;
        g_Hooks[n].Original = orig;
        InterlockedExchange(&g_HookCount, n + 1);

        if (InterlockedCompareExchangePointer((PVOID *)&Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL],
                                              (PVOID)IoctlTraceDispatch, (PVOID)orig) != (PVOID)orig)
        {
            status = STATUS_UNSUCCESSFUL;
        }
    }

    ExReleaseFastMutex(&g_AttachLock);
    return status;
}

VOID IoctlTraceShutdown(VOID)
{
    if (!InterlockedExchange(&g_Ready, 0)) return;

    ExAcquireFastMutex(&g_AttachLock);
    LONG n = g_HookCount;
    for (LONG i = 0; i < n; i++)
    {
        (VOID)InterlockedCompareExchangePointer((PVOID *)&g_Hooks[i].Driver->MajorFunction[IRP_MJ_DEVICE_CONTROL],
                                                (PVOID)g_Hooks[i].Original, (PVOID)IoctlTraceDispatch);
    }
    ExReleaseFastMutex(&g_AttachLock);

    ExWaitForRundownProtectionRelease(&g_Rundown);

    // a thread that read the slot just before the restore can still be in
    // the first few instructions of IoctlTraceDispatch without holding the
    // rundown yet; give it time to leave before the image goes away
    LARGE_INTEGER grace;
    grace.QuadPart = -50LL * 10000LL;
    KeDelayExecutionThread(KernelMode, FALSE, &grace);

    for (LONG i = 0; i < n; i++)
    {
        ObDereferenceObject(g_Hooks[i].Driver);
        g_Hooks[i].Driver = NULL;
        g_Hooks[i].Original = NULL;
    }
    InterlockedExchange(&g_HookCount, 0);
}
