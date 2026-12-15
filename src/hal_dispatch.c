#include "hal_dispatch.h"
#include "imports.h"
#include "events.h"
#include "anti_tamper.h"
#include "handler_gate.h"
#include "wire_records.h"
#include "channels.h"

// HalPrivateDispatchTable is where the post-1909 infinityhook variants live
// (HalCollectPmcCounters, the timer query hooks) once GetCpuClock stopped
// being a pointer. HalDispatchTable is the old xHalQuerySystemInformation
// lane exploits still use. both are plain exported arrays of pointers after
// a version dword, so every slot should land inside a loaded image.

#define HD_HASH_HalPrivateDispatchTable  0x6281BB379B1DB2B1ULL
#define HD_HASH_HalDispatchTable         0x19A65CE864C233E8ULL

#define HD_MAX_SLOTS          0x80
#define HD_FIRST_SLOT         1
#define HD_KERNEL_VA_FLOOR    0xFFFF800000000000ULL
#define HD_FIRST_BYTES        32

typedef struct _HD_TABLE
{
    ULONG      Id;
    ULONG64    NameHash;
    PULONG_PTR Base;
    ULONG      Count;
    ULONG_PTR  Baseline[HD_MAX_SLOTS];
} HD_TABLE;

static HD_TABLE g_Tables[] =
{
    { HAL_DISPATCH_TABLE_PRIVATE, HD_HASH_HalPrivateDispatchTable },
    { HAL_DISPATCH_TABLE_PUBLIC,  HD_HASH_HalDispatchTable },
};

static volatile LONG g_Ready = 0;

static BOOLEAN IsBacked(ULONG_PTR p)
{
    PVOID owner = NULL;
    return RtlPcToFileHeader((PVOID)p, &owner) != NULL;
}

static VOID Report(const HD_TABLE *t, ULONG index, ULONG_PTR baseline, ULONG_PTR observed, ULONG flags)
{
    WIRE_HAL_DISPATCH rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.TableId = t->Id;
    rec.Index = index;
    rec.Flags = flags;
    rec.TableVa = (ULONG64)t->Base;
    rec.Baseline = baseline;
    rec.Observed = observed;

    if (observed >= HD_KERNEL_VA_FLOOR && AcMmCopyMemory)
    {
        MM_COPY_ADDRESS src;
        src.VirtualAddress = (PVOID)observed;
        SIZE_T copied = 0;
        (VOID)AcMmCopyMemory(rec.ObservedFirstBytes, src, sizeof(rec.ObservedFirstBytes),
                             MM_COPY_MEMORY_VIRTUAL, &copied);
    }

    (VOID)ChannelEnqueueRecord(WIRE_REC_HAL_DISPATCH, &rec, sizeof(rec));

    // an unbacked slot at load time is already somebody else's hook, but the
    // table bound is a heuristic, so baseline findings stay low until the
    // fleet shows which slots are noise
    BOOLEAN live = (flags & HD_FLAG_DRIFT) != 0;
    (VOID)EventsEmitTrustSignal(AC_H_HALDISPATCH, TRUST_SIGNAL_KIND_INTEGRITY,
                                live ? TRUST_SEVERITY_HIGH : TRUST_SEVERITY_MEDIUM,
                                (flags & HD_FLAG_UNBACKED) ? TRUST_CONFIDENCE_HIGH : TRUST_CONFIDENCE_MEDIUM,
                                ((ULONG64)t->Id << 32) | index, observed);
    if (live) (VOID)EventsReportTamper(AC_TAMPER_REASON_HAL_DISPATCH, (PVOID)observed);
}

// no struct size is exported, so the walk stops at the first value that
// can't be a kernel code pointer; what follows in .data is somebody else's
static ULONG MeasureTable(PULONG_PTR base)
{
    ULONG n = HD_FIRST_SLOT;
    __try
    {
        for (; n < HD_MAX_SLOTS; n++)
        {
            ULONG_PTR v = base[n];
            if (v != 0 && v < HD_KERNEL_VA_FLOOR) break;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }
    return n;
}

NTSTATUS HalDispatchGuardBaseline(VOID)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_LEVEL;

    for (ULONG t = 0; t < ARRAYSIZE(g_Tables); t++)
    {
        HD_TABLE *tab = &g_Tables[t];
        tab->Base = (PULONG_PTR)AcImportsResolveNtExportByHash(tab->NameHash);
        tab->Count = 0;
        if (!tab->Base) continue;

        tab->Count = MeasureTable(tab->Base);
        for (ULONG i = HD_FIRST_SLOT; i < tab->Count; i++)
        {
            ULONG_PTR v = tab->Base[i];
            tab->Baseline[i] = v;
            if (v && !IsBacked(v))
                Report(tab, i, v, v, HD_FLAG_BASELINE | HD_FLAG_UNBACKED);
        }
    }

    InterlockedExchange(&g_Ready, 1);
    return STATUS_SUCCESS;
}

NTSTATUS HalDispatchGuardVerify(VOID)
{
    if (!InterlockedCompareExchange(&g_Ready, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_LEVEL;

    for (ULONG t = 0; t < ARRAYSIZE(g_Tables); t++)
    {
        HD_TABLE *tab = &g_Tables[t];
        if (!tab->Base) continue;

        for (ULONG i = HD_FIRST_SLOT; i < tab->Count; i++)
        {
            ULONG_PTR v = *(volatile ULONG_PTR *)&tab->Base[i];
            if (v == tab->Baseline[i]) continue;

            ULONG flags = HD_FLAG_DRIFT;
            if (v && !IsBacked(v)) flags |= HD_FLAG_UNBACKED;
            Report(tab, i, tab->Baseline[i], v, flags);

            // re-arm on the new value so one swap is one report, and a
            // restore shows up as its own drift back
            tab->Baseline[i] = v;
        }
    }
    return STATUS_SUCCESS;
}
