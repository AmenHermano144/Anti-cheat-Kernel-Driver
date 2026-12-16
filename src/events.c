#include "events.h"
#include "channels.h"
#include "wire_records.h"
#include "handler_gate.h"
#include "ac_asm.h"

static volatile LONG g_EventsReady = 0;

NTSTATUS EventsInit(VOID)
{
    InterlockedExchange(&g_EventsReady, 1);
    return STATUS_SUCCESS;
}

VOID EventsShutdown(VOID)
{
    InterlockedExchange(&g_EventsReady, 0);
}

NTSTATUS EventsEmitHeartbeat(VOID)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    WIRE_HEARTBEAT hb;
    hb.BootCookie = CoreBootCookie();
    hb.InitState = (ULONG)InterlockedCompareExchange(&g_Core.InitState, 0, 0);
    hb.Reserved = 0;
    return ChannelEnqueueRecord(WIRE_REC_HEARTBEAT, &hb, sizeof(hb));
}

NTSTATUS EventsEmitModuleHeartbeat(ULONG HandlerId, ULONG Phase, ULONG Flags)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    WIRE_MODULE_HEARTBEAT hb;
    hb.HandlerId  = HandlerId;
    hb.Phase      = Phase;
    hb.TscTick    = AcRdtscSerialized();
    hb.GateEpoch  = HandlerGateEpoch();
    hb.Flags      = Flags;
    hb.BootCookie = CoreBootCookie();
    return ChannelEnqueueRecord(WIRE_REC_MODULE_HB, &hb, sizeof(hb));
}

NTSTATUS EventsEmitTrustSignal(ULONG HandlerId, ULONG Kind, ULONG Severity,
                               ULONG Confidence, ULONG64 NumericValue, ULONG64 ContextPtr)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    WIRE_TRUST_SIGNAL sig;
    sig.HandlerId    = HandlerId;
    sig.Kind         = Kind;
    sig.Severity     = Severity;
    sig.Confidence   = Confidence;
    sig.NumericValue = NumericValue;
    sig.ContextPtr   = ContextPtr;
    sig.BootCookie   = CoreBootCookie();
    sig.GateEpoch    = HandlerGateEpoch();
    sig.Reserved     = 0;
    return ChannelEnqueueRecord(WIRE_REC_TRUST_SIGNAL, &sig, sizeof(sig));
}

NTSTATUS EventsEmitAllModuleHeartbeats(VOID)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    static const AC_HANDLER_ID kTracked[] =
    {
        AC_H_HWID, AC_H_DMA, AC_H_PML4, AC_H_KLDR, AC_H_BYOVD,
        AC_H_EXECREGION, AC_H_INPUTINTG, AC_H_ROOTKIT, AC_H_HOOKAUDIT,
        AC_H_OVERLAY, AC_H_IMAGEBACK, AC_H_WIN32K, AC_H_MOUSEPOLL,
        AC_H_SECUREBOOT, AC_H_HVCI, AC_H_OSVERSION, AC_H_VBS,
        AC_H_IOMMU, AC_H_TPM, AC_H_SUSTHREADS, AC_H_VHD,
        AC_H_PAGEWALK, AC_H_GAMEINT, AC_H_TAMPER, AC_H_ENV,
        AC_H_SIGNATURES, AC_H_SSDT, AC_H_DXGK, AC_H_HVDEEP,
        AC_H_HVTRAP, AC_H_IMGVERIFY, AC_H_SELFINTG, AC_H_FSFILTER,
        AC_H_FORENSIC, AC_H_SELFPROTECT, AC_H_HOSTINTG, AC_H_NTDLLDIFF,
        AC_H_PERIPH, AC_H_HANDLESWEEP, AC_H_RETROSTRIP, AC_H_HALDISPATCH,
        AC_H_NMISAMPLE, AC_H_HVMSR, AC_H_DISPATCHGUARD, AC_H_IOCTLTRACE,
    };

    for (ULONG i = 0; i < ARRAYSIZE(kTracked); i++)
    {
        AC_HANDLER_ID id = kTracked[i];
        ULONG phase = HandlerGateAllowed(id) ? WIRE_MOD_HB_PHASE_ARMED
                                             : WIRE_MOD_HB_PHASE_IDLE;
        (VOID)EventsEmitModuleHeartbeat((ULONG)id, phase, 0);
    }
    return STATUS_SUCCESS;
}

NTSTATUS EventsReportProcessAttach(HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!CreateInfo) return STATUS_INVALID_PARAMETER;

    WIRE_PROCESS_ATTACH rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ProcessId = (ULONG64)(ULONG_PTR)ProcessId;
    rec.ParentProcessId = (ULONG64)(ULONG_PTR)CreateInfo->ParentProcessId;

    if (CreateInfo->ImageFileName && CreateInfo->ImageFileName->Buffer)
    {
        USHORT nb = CreateInfo->ImageFileName->Length;
        if (nb > sizeof(rec.ImagePath)) nb = sizeof(rec.ImagePath);
        rec.ImagePathLen = nb;
        RtlCopyMemory(rec.ImagePath, CreateInfo->ImageFileName->Buffer, nb);
    }
    return ChannelEnqueueRecord(WIRE_REC_PROCESS_ATTACH, &rec, sizeof(rec));
}

NTSTATUS EventsReportProcessExit(HANDLE ProcessId)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    ULONG64 pid = (ULONG64)(ULONG_PTR)ProcessId;
    return ChannelEnqueueRecord(WIRE_REC_PROCESS_EXIT, &pid, sizeof(pid));
}

NTSTATUS EventsReportTamper(ULONG reasonCode, PVOID extra)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    WIRE_TAMPER t;
    t.Reason = reasonCode;
    t.CpuIndex = KeGetCurrentProcessorNumberEx(NULL);
    t.Observed = (ULONG64)(ULONG_PTR)extra;
    t.Expected = 0;
    return ChannelEnqueueRecord(WIRE_REC_TAMPER, &t, sizeof(t));
}

NTSTATUS EventsReportTeardown(VOID)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    UCHAR z = 0;
    return ChannelEnqueueRecord(WIRE_REC_TEARDOWN, &z, 1);
}

NTSTATUS EventsReportUnbackedExec(ULONG64 address, ULONG64 size, ULONG tag, ULONG flags, const UCHAR *firstBytes, ULONG firstBytesLen)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    WIRE_UNBACKED_EXEC rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.Address = address;
    rec.SizeInBytes = size;
    rec.PoolTag = tag;
    rec.Flags = flags;
    if (firstBytes && firstBytesLen > 0)
    {
        if (firstBytesLen > sizeof(rec.FirstBytes)) firstBytesLen = sizeof(rec.FirstBytes);
        RtlCopyMemory(rec.FirstBytes, firstBytes, firstBytesLen);
    }
    return ChannelEnqueueRecord(WIRE_REC_UNBACKED_EXEC, &rec, sizeof(rec));
}

NTSTATUS EventsReportInputHijack(const WIRE_INPUT_HIJACK *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_INPUT_HIJACK, rec, sizeof(*rec));
}

NTSTATUS EventsReportPiddbTamper(ULONG64 tablePtr, ULONG expectedCount, ULONG observedCount, ULONG64 expectedFnv, ULONG64 observedFnv)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    WIRE_PIDDB_TAMPER rec;
    rec.TablePointer = tablePtr;
    rec.ExpectedCount = expectedCount;
    rec.ObservedCount = observedCount;
    rec.ExpectedFnv = expectedFnv;
    rec.ObservedFnv = observedFnv;
    return ChannelEnqueueRecord(WIRE_REC_PIDDB_TAMPER, &rec, sizeof(rec));
}

NTSTATUS EventsReportMmUnloadedTamper(ULONG64 tablePtr, ULONG64 expectedFnv, ULONG64 observedFnv)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    WIRE_MMUNLOADED_TAMPER rec;
    rec.TablePointer = tablePtr;
    rec.ExpectedFnv = expectedFnv;
    rec.ObservedFnv = observedFnv;
    return ChannelEnqueueRecord(WIRE_REC_MMUNLOADED_TAMPER, &rec, sizeof(rec));
}

NTSTATUS EventsReportSignatureReject(HANDLE processId, ULONG64 imageBase, NTSTATUS ntstatus, const WCHAR *path, USHORT pathBytes)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    WIRE_SIG_REJECT rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ProcessId = (ULONG64)(ULONG_PTR)processId;
    rec.ImageBase = imageBase;
    rec.NtStatus = (ULONG)ntstatus;
    if (path && pathBytes > 0)
    {
        if (pathBytes > sizeof(rec.ImagePath)) pathBytes = sizeof(rec.ImagePath);
        rec.ImagePathLen = pathBytes;
        RtlCopyMemory(rec.ImagePath, path, pathBytes);
    }
    return ChannelEnqueueRecord(WIRE_REC_SIG_REJECT, &rec, sizeof(rec));
}

NTSTATUS EventsReportHookAudit(const WIRE_HOOK_AUDIT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_HOOK_AUDIT, rec, sizeof(*rec));
}

NTSTATUS EventsReportHandleAudit(const WIRE_HANDLE_AUDIT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_HANDLE_AUDIT, rec, sizeof(*rec));
}

NTSTATUS EventsReportOverlay(const WIRE_OVERLAY_DETECT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_OVERLAY_DETECT, rec, sizeof(*rec));
}

NTSTATUS EventsReportDma(const WIRE_DMA_HIT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_DMA_HIT, rec, sizeof(*rec));
}

NTSTATUS EventsReportPageWalkAnomaly(const WIRE_PAGE_WALK_ANOMALY *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_PAGE_WALK_ANOMALY, rec, sizeof(*rec));
}

NTSTATUS EventsReportWin32kHook(const WIRE_WIN32K_HOOK *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_WIN32K_HOOK, rec, sizeof(*rec));
}

NTSTATUS EventsReportMousePolling(const WIRE_MOUSE_POLLING *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_MOUSE_POLLING, rec, sizeof(*rec));
}

NTSTATUS EventsReportSecureBootReport(const WIRE_SECUREBOOT_REPORT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_SECUREBOOT_REPORT, rec, sizeof(*rec));
}

NTSTATUS EventsReportHvciReport(const WIRE_HVCI_REPORT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_HVCI_REPORT, rec, sizeof(*rec));
}

NTSTATUS EventsReportOsVersionReport(const WIRE_OS_VERSION_REPORT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_OS_VERSION, rec, sizeof(*rec));
}

NTSTATUS EventsReportVbsReport(const WIRE_VBS_REPORT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_VBS_REPORT, rec, sizeof(*rec));
}

NTSTATUS EventsReportIommuReport(const WIRE_IOMMU_REPORT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_IOMMU_REPORT, rec, sizeof(*rec));
}

NTSTATUS EventsReportTpmAttest(const WIRE_TPM_ATTEST_REPORT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_TPM_ATTEST, rec, sizeof(*rec));
}

NTSTATUS EventsReportSusThread(const WIRE_SUS_THREAD *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_SUS_THREAD, rec, sizeof(*rec));
}

NTSTATUS EventsReportVhdMount(const WIRE_VHD_MOUNT *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_VHD_MOUNT, rec, sizeof(*rec));
}

NTSTATUS EventsReportSsdtHook(const WIRE_SSDT_HOOK *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_SSDT_HOOK, rec, sizeof(*rec));
}

NTSTATUS EventsReportDxgkHook(const WIRE_DXGK_HOOK *rec)
{
    if (!InterlockedCompareExchange(&g_EventsReady, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!rec) return STATUS_INVALID_PARAMETER;
    return ChannelEnqueueRecord(WIRE_REC_DXGK_HOOK, rec, sizeof(*rec));
}
