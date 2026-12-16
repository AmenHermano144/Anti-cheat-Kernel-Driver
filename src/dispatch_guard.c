#include "dispatch_guard.h"
#include "imports.h"
#include "events.h"
#include "anti_tamper.h"
#include "handler_gate.h"
#include "channels.h"
#include "wire_records.h"
#include "strings.h"

// hwid spoofers rarely patch code anymore; they swap a MajorFunction slot on
// the driver that answers the serial query (disk/storport for drive serials,
// tpm for the ek, ntfs for the volume id, mssmbios for the smbios blob) and
// filter the reply. a slot has to land in the driver itself, in nt, or in
// the framework that owns its dispatch (classpnp, storport, ataport, wdf).

#define DG_HASH_CLASSPNP     0x223EB686AF79FC0CULL
#define DG_HASH_STORPORT     0x99AF4D398D446A17ULL
#define DG_HASH_WDF01000     0x4DAE25222CA1D1DEULL
#define DG_HASH_ATAPORT      0x86E31364363F756BULL

#define DG_KERNEL_VA_FLOOR   0xFFFF800000000000ULL
#define DG_SLOT_COUNT        (IRP_MJ_MAXIMUM_FUNCTION + 1)

typedef struct _DG_HELPER
{
    ULONG64 Hash;
    ULONG64 Base;
    ULONG64 End;
} DG_HELPER;

typedef struct _DG_TARGET
{
    const WCHAR    *Name;
    PDRIVER_OBJECT  Driver;
    ULONG_PTR       Baseline[DG_SLOT_COUNT];
} DG_TARGET;

static DG_HELPER g_Helpers[] =
{
    { DG_HASH_CLASSPNP }, { DG_HASH_STORPORT }, { DG_HASH_WDF01000 }, { DG_HASH_ATAPORT },
};

static DG_TARGET g_Targets[] =
{
    { L"\\Driver\\TPM" },
    { L"\\Driver\\disk" },
    { L"\\Driver\\partmgr" },
    { L"\\Driver\\storahci" },
    { L"\\Driver\\stornvme" },
    { L"\\Driver\\mssmbios" },
    { L"\\FileSystem\\Ntfs" },
};

static volatile LONG g_Ready = 0;

static BOOLEAN InRange(ULONG64 p, ULONG64 base, ULONG64 end)
{
    return base && p >= base && p < end;
}

static ULONG ClassifySlot(PDRIVER_OBJECT drv, ULONG_PTR p, ULONG64 *outModule)
{
    *outModule = 0;
    if (!p) return 0;

    PVOID owner = NULL;
    if (!RtlPcToFileHeader((PVOID)p, &owner) || !owner) return DG_FLAG_UNBACKED;
    *outModule = (ULONG64)owner;

    ULONG64 self = (ULONG64)drv->DriverStart;
    if (InRange(p, self, self + drv->DriverSize)) return 0;

    ULONG64 nt = (ULONG64)AcImportsGetNtBase();
    if (InRange(p, nt, nt + AcImportsGetNtSize())) return 0;

    for (ULONG i = 0; i < ARRAYSIZE(g_Helpers); i++)
        if (InRange(p, g_Helpers[i].Base, g_Helpers[i].End)) return 0;

    return DG_FLAG_FOREIGN_MODULE;
}

static VOID Report(const DG_TARGET *t, ULONG major, ULONG_PTR baseline, ULONG_PTR observed,
                   ULONG flags, ULONG64 module)
{
    WIRE_DISPATCH_HOOK rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.MajorFunction = major;
    rec.Flags = flags;
    rec.DriverStart = (ULONG64)t->Driver->DriverStart;
    rec.DriverSize = t->Driver->DriverSize;
    rec.Baseline = baseline;
    rec.Observed = observed;
    rec.ObservedModuleBase = module;

    SIZE_T n = CoreStrLenW(t->Name);
    if (n > ARRAYSIZE(rec.DriverName)) n = ARRAYSIZE(rec.DriverName);
    RtlCopyMemory(rec.DriverName, t->Name, n * sizeof(WCHAR));
    rec.DriverNameLen = (USHORT)(n * sizeof(WCHAR));

    if (observed >= DG_KERNEL_VA_FLOOR && AcMmCopyMemory)
    {
        MM_COPY_ADDRESS src;
        src.VirtualAddress = (PVOID)observed;
        SIZE_T copied = 0;
        (VOID)AcMmCopyMemory(rec.ObservedFirstBytes, src, sizeof(rec.ObservedFirstBytes),
                             MM_COPY_MEMORY_VIRTUAL, &copied);
    }

    (VOID)ChannelEnqueueRecord(WIRE_REC_DISPATCH_HOOK, &rec, sizeof(rec));

    BOOLEAN severe = (flags & (DG_FLAG_DRIFT | DG_FLAG_UNBACKED)) != 0;
    (VOID)EventsEmitTrustSignal(AC_H_DISPATCHGUARD, TRUST_SIGNAL_KIND_INTEGRITY,
                                severe ? TRUST_SEVERITY_HIGH : TRUST_SEVERITY_LOW,
                                (flags & DG_FLAG_UNBACKED) ? TRUST_CONFIDENCE_HIGH : TRUST_CONFIDENCE_MEDIUM,
                                major, observed);
    if (severe) (VOID)EventsReportTamper(AC_TAMPER_REASON_DISPATCH_HOOK, (PVOID)observed);
}

NTSTATUS DispatchGuardBaseline(VOID)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_LEVEL;

    for (ULONG i = 0; i < ARRAYSIZE(g_Helpers); i++)
    {
        PVOID base = NULL;
        ULONG size = 0;
        if (NT_SUCCESS(AcImportsFindModule(g_Helpers[i].Hash, &base, &size)) && base)
        {
            g_Helpers[i].Base = (ULONG64)base;
            g_Helpers[i].End = (ULONG64)base + size;
        }
    }

    for (ULONG t = 0; t < ARRAYSIZE(g_Targets); t++)
    {
        DG_TARGET *tgt = &g_Targets[t];
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, tgt->Name);

        // the reference is held for the driver's lifetime so the object can't
        // be freed under a later verify; these drivers never unload anyway
        PDRIVER_OBJECT drv = NULL;
        if (!NT_SUCCESS(ObReferenceObjectByName(&name, OBJ_CASE_INSENSITIVE, NULL, 0,
                                                *IoDriverObjectType, KernelMode, NULL, (PVOID *)&drv)) || !drv)
            continue;
        tgt->Driver = drv;

        for (ULONG m = 0; m < DG_SLOT_COUNT; m++)
        {
            ULONG_PTR p = (ULONG_PTR)drv->MajorFunction[m];
            tgt->Baseline[m] = p;

            ULONG64 module = 0;
            ULONG flags = ClassifySlot(drv, p, &module);
            if (flags) Report(tgt, m, p, p, flags | DG_FLAG_BASELINE, module);
        }
    }

    InterlockedExchange(&g_Ready, 1);
    return STATUS_SUCCESS;
}

NTSTATUS DispatchGuardVerify(VOID)
{
    if (!InterlockedCompareExchange(&g_Ready, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_LEVEL;

    for (ULONG t = 0; t < ARRAYSIZE(g_Targets); t++)
    {
        DG_TARGET *tgt = &g_Targets[t];
        if (!tgt->Driver) continue;

        for (ULONG m = 0; m < DG_SLOT_COUNT; m++)
        {
            ULONG_PTR p = *(volatile ULONG_PTR *)&tgt->Driver->MajorFunction[m];
            if (p == tgt->Baseline[m]) continue;

            ULONG64 module = 0;
            ULONG flags = DG_FLAG_DRIFT | ClassifySlot(tgt->Driver, p, &module);
            Report(tgt, m, tgt->Baseline[m], p, flags, module);
            tgt->Baseline[m] = p;
        }
    }
    return STATUS_SUCCESS;
}

VOID DispatchGuardShutdown(VOID)
{
    InterlockedExchange(&g_Ready, 0);
    for (ULONG t = 0; t < ARRAYSIZE(g_Targets); t++)
    {
        if (g_Targets[t].Driver)
        {
            ObDereferenceObject(g_Targets[t].Driver);
            g_Targets[t].Driver = NULL;
        }
    }
}
