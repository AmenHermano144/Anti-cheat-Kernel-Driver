#include "tamper_rootkit.h"
#include "imports.h"
#include "env_checks.h"
#include "strings.h"
#include "events.h"
#include "anti_tamper.h"

#define TR_HASH_KeCapturePersistentThreadState  0x95231375872EFC89ULL

#define TR_DUMP_BLOCK_SIZE          0x40000
#define TR_KDDEBUGGER_DATA_OFFSET   0x2080
#define TR_KDBG_OWNER_TAG           0x4742444B
#define TR_KDBG_OFF_OWNERTAG        0x10
#define TR_KDBG_OFF_KERNBASE        0x18
#define TR_KDBG_OFF_MMUNLOADED      0x220
#define TR_KDBG_OFF_MMLASTUNLOADED  0x228

#define TR_MI_UNLOADED_DRIVERS      50
#define TR_MAX_NAME_BYTES           512
#define TR_KERNEL_VA_FLOOR          0xFFFF800000000000ULL

typedef VOID (NTAPI *PFN_KeCapturePersistentThreadState)(
    PCONTEXT  Context,
    PKTHREAD  Thread,
    ULONG     BugCheckCode,
    ULONG_PTR BugCheckParameter1,
    ULONG_PTR BugCheckParameter2,
    ULONG_PTR BugCheckParameter3,
    ULONG_PTR BugCheckParameter4,
    PVOID     VirtualAddress);

typedef struct _TR_UNLOADED_DRIVER
{
    UNICODE_STRING Name;
    PVOID          StartAddress;
    PVOID          EndAddress;
    LARGE_INTEGER  CurrentTime;
} TR_UNLOADED_DRIVER, *PTR_UNLOADED_DRIVER;

typedef struct _TR_UNLOADED_VIEW
{
    PVOID   Table;
    ULONG   Last;
    ULONG   ValidCount;
    BOOLEAN Malformed;
    ULONG64 Prints[TR_MI_UNLOADED_DRIVERS];
    ULONG64 SetFnv;
} TR_UNLOADED_VIEW, *PTR_UNLOADED_VIEW;

static PVOID   g_PiDDBCacheTable = NULL;
static ULONG   g_PiDDBExpectedCount = 0;
static ULONG   g_PiDDBExpectedDeletes = 0;
static ULONG64 g_PiDDBExpectedFnv = 0;

static PVOID           *g_MmUnloadedDrivers = NULL;
static PULONG           g_MmLastUnloadedDriver = NULL;
static TR_UNLOADED_VIEW g_UnloadedBaseline;
static BOOLEAN          g_UnloadedBaselineValid = FALSE;
static BOOLEAN          g_UnloadedStrike = FALSE;
static BOOLEAN          g_UnloadedBootReport = FALSE;

static volatile LONG g_Initialized = 0;

static ULONG64 TrFnvBytes(ULONG64 h, const VOID *data, SIZE_T len)
{
    const UCHAR *p = (const UCHAR *)data;
    for (SIZE_T i = 0; i < len; i++)
    {
        h ^= p[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

static BOOLEAN TrInNtImage(ULONG_PTR va, SIZE_T len)
{
    ULONG_PTR base = (ULONG_PTR)AcImportsGetNtBase();
    ULONG size = AcImportsGetNtSize();
    if (!base || !size) return FALSE;
    return va >= base && va + len <= base + size;
}

static PVOID FindSection(PVOID imageBase, const CHAR name[IMAGE_SIZEOF_SHORT_NAME], PULONG outSize)
{
    *outSize = 0;
    __try
    {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)imageBase;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
        PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)imageBase + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;

        PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
        for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; i++)
        {
            if (RtlCompareMemory(sec[i].Name, name, IMAGE_SIZEOF_SHORT_NAME) == IMAGE_SIZEOF_SHORT_NAME)
            {
                *outSize = sec[i].Misc.VirtualSize;
                return (PUCHAR)imageBase + sec[i].VirtualAddress;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }
    return NULL;
}

static BOOLEAN PatternMatch(const UCHAR *base, const UCHAR *pattern, const CHAR *mask)
{
    for (SIZE_T i = 0; mask[i]; i++)
    {
        if (mask[i] == 'x' && base[i] != pattern[i]) return FALSE;
    }
    return TRUE;
}

static PVOID PatternScan(PVOID start, ULONG size, const UCHAR *pattern, const CHAR *mask)
{
    if (!start || size == 0) return NULL;
    SIZE_T mlen = CoreStrLenA(mask);
    if (size < mlen) return NULL;

    const UCHAR *base = (const UCHAR *)start;
    ULONG limit = size - (ULONG)mlen;
    __try
    {
        for (ULONG i = 0; i <= limit; i++)
        {
            if (PatternMatch(base + i, pattern, mask)) return (PVOID)(base + i);
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }
    return NULL;
}

static VOID ComputePiddbSnapshot(PVOID table, PULONG outCount, PULONG outDeletes, PULONG64 outFnv)
{
    *outCount = 0;
    *outDeletes = 0;
    *outFnv = 0;
    if (!table) return;

    __try
    {
        PRTL_AVL_TABLE avl = (PRTL_AVL_TABLE)table;
        *outCount = avl->NumberGenericTableElements;
        *outDeletes = avl->DeleteCount;
        *outFnv = (ULONG64)avl->NumberGenericTableElements * 0x100000001B3ULL ^
                  ((ULONG64)avl->DeleteCount << 17);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        *outCount = 0;
        *outDeletes = 0;
        *outFnv = 0;
    }
}

static BOOLEAN LooksLikeAvlTable(PVOID candidate)
{
    if (!TrInNtImage((ULONG_PTR)candidate, sizeof(RTL_AVL_TABLE))) return FALSE;
    __try
    {
        // RtlInitializeGenericTableAvl points the sentinel root at itself
        PRTL_AVL_TABLE avl = (PRTL_AVL_TABLE)candidate;
        return avl->BalancedRoot.Parent == &avl->BalancedRoot;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return FALSE;
    }
}

static PVOID ResolvePiDDBCacheTable(VOID)
{
    PVOID ntBase = AcImportsGetNtBase();
    if (!ntBase) return NULL;

    static const CHAR kPage[IMAGE_SIZEOF_SHORT_NAME] = { 'P', 'A', 'G', 'E', 0, 0, 0, 0 };
    static const CHAR kText[IMAGE_SIZEOF_SHORT_NAME] = { '.', 't', 'e', 'x', 't', 0, 0, 0 };

    // PiLookupInDDBCache: add dx,dx ; lea rcx,[PiDDBCacheTable]
    static const UCHAR p1[] = { 0x66, 0x03, 0xD2, 0x48, 0x8D, 0x0D };
    static const CHAR  m1[] = "xxxxxx";
    // older layout: mov rdi,rcx ; xor eax,eax ; lea rcx,[PiDDBCacheTable]
    static const UCHAR p2[] = { 0x48, 0x8B, 0xF9, 0x33, 0xC0, 0x48, 0x8D, 0x0D };
    static const CHAR  m2[] = "xxxxxxxx";

    const struct { const UCHAR *pat; const CHAR *mask; ULONG leaOffset; } sigs[] = {
        { p1, m1, 3 },
        { p2, m2, 5 },
    };
    const CHAR *sections[] = { kPage, kText };

    for (ULONG s = 0; s < RTL_NUMBER_OF(sections); s++)
    {
        ULONG secSize = 0;
        PVOID sec = FindSection(ntBase, sections[s], &secSize);
        if (!sec || !secSize) continue;

        for (ULONG i = 0; i < RTL_NUMBER_OF(sigs); i++)
        {
            PUCHAR hit = (PUCHAR)PatternScan(sec, secSize, sigs[i].pat, sigs[i].mask);
            if (!hit) continue;

            PVOID target = NULL;
            __try
            {
                PUCHAR lea = hit + sigs[i].leaOffset;
                target = lea + 7 + *(PLONG)(lea + 3);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                target = NULL;
            }

            if (target && LooksLikeAvlTable(target)) return target;
        }
    }
    return NULL;
}

// KeCapturePersistentThreadState drops a decoded copy of KdDebuggerDataBlock
// into the dump header, which gives us MmUnloadedDrivers and
// MmLastUnloadedDriver without any per-build signature.
static BOOLEAN ResolveUnloadedDriverGlobals(VOID)
{
    PFN_KeCapturePersistentThreadState capture =
        (PFN_KeCapturePersistentThreadState)AcImportsResolveNtExportByHash(TR_HASH_KeCapturePersistentThreadState);
    if (!capture) return FALSE;

    PUCHAR dump = (PUCHAR)CoreAlloc(TR_DUMP_BLOCK_SIZE, CORE_AC_POOL_TAG_SCAN);
    if (!dump) return FALSE;
    PCONTEXT ctx = (PCONTEXT)CoreAlloc(sizeof(CONTEXT), CORE_AC_POOL_TAG_SCAN);
    if (!ctx)
    {
        CoreFree(dump, CORE_AC_POOL_TAG_SCAN);
        return FALSE;
    }

    RtlZeroMemory(dump, TR_DUMP_BLOCK_SIZE);
    RtlZeroMemory(ctx, sizeof(CONTEXT));
    RtlCaptureContext(ctx);

    BOOLEAN ok = FALSE;
    __try
    {
        capture(ctx, NULL, 0, 0, 0, 0, 0, dump);

        PUCHAR kd = dump + TR_KDDEBUGGER_DATA_OFFSET;
        ULONG   tag      = *(PULONG)(kd + TR_KDBG_OFF_OWNERTAG);
        ULONG64 kernBase = *(PULONG64)(kd + TR_KDBG_OFF_KERNBASE);
        ULONG64 unloaded = *(PULONG64)(kd + TR_KDBG_OFF_MMUNLOADED);
        ULONG64 last     = *(PULONG64)(kd + TR_KDBG_OFF_MMLASTUNLOADED);

        if (tag == TR_KDBG_OWNER_TAG &&
            kernBase == (ULONG64)(ULONG_PTR)AcImportsGetNtBase() &&
            TrInNtImage((ULONG_PTR)unloaded, sizeof(PVOID)) &&
            TrInNtImage((ULONG_PTR)last, sizeof(ULONG)))
        {
            g_MmUnloadedDrivers = (PVOID *)(ULONG_PTR)unloaded;
            g_MmLastUnloadedDriver = (PULONG)(ULONG_PTR)last;
            ok = TRUE;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        ok = FALSE;
    }

    CoreFree(ctx, CORE_AC_POOL_TAG_SCAN);
    CoreFree(dump, CORE_AC_POOL_TAG_SCAN);
    return ok;
}

static BOOLEAN EntryIsPopulated(const TR_UNLOADED_DRIVER *e)
{
    return e->Name.Buffer != NULL && e->Name.Length != 0;
}

static BOOLEAN EntryIsSane(const TR_UNLOADED_DRIVER *e)
{
    if ((ULONG_PTR)e->Name.Buffer < TR_KERNEL_VA_FLOOR) return FALSE;
    if (e->Name.Length > e->Name.MaximumLength || (e->Name.Length & 1)) return FALSE;
    if ((ULONG_PTR)e->StartAddress < TR_KERNEL_VA_FLOOR) return FALSE;
    if ((ULONG_PTR)e->EndAddress <= (ULONG_PTR)e->StartAddress) return FALSE;
    if (e->CurrentTime.QuadPart == 0) return FALSE;
    return TRUE;
}

static ULONG64 EntryFingerprint(const TR_UNLOADED_DRIVER *e)
{
    ULONG64 h = 0xCBF29CE484222325ULL;
    USHORT nameBytes = e->Name.Length > TR_MAX_NAME_BYTES ? TR_MAX_NAME_BYTES : e->Name.Length;
    h = TrFnvBytes(h, e->Name.Buffer, nameBytes);
    h = TrFnvBytes(h, &e->StartAddress, sizeof(e->StartAddress));
    h = TrFnvBytes(h, &e->EndAddress, sizeof(e->EndAddress));
    h = TrFnvBytes(h, &e->CurrentTime, sizeof(e->CurrentTime));
    return h;
}

static BOOLEAN CaptureUnloadedView(PTR_UNLOADED_VIEW v)
{
    RtlZeroMemory(v, sizeof(*v));
    if (!g_MmUnloadedDrivers || !g_MmLastUnloadedDriver) return FALSE;

    __try
    {
        v->Table = *g_MmUnloadedDrivers;
        v->Last = *g_MmLastUnloadedDriver;
        if (v->Last > TR_MI_UNLOADED_DRIVERS) v->Malformed = TRUE;

        // the ring is allocated on first unload and never freed
        if (!v->Table) return TRUE;
        if ((ULONG_PTR)v->Table < TR_KERNEL_VA_FLOOR)
        {
            v->Malformed = TRUE;
            return TRUE;
        }

        const TR_UNLOADED_DRIVER *ring = (const TR_UNLOADED_DRIVER *)v->Table;
        BOOLEAN sawHole = FALSE;
        for (ULONG i = 0; i < TR_MI_UNLOADED_DRIVERS; i++)
        {
            const TR_UNLOADED_DRIVER *e = &ring[i];
            if (!EntryIsPopulated(e))
            {
                // the ring fills from slot 0 and wraps or shifts, so an empty
                // slot below the cursor or before a live slot means a wipe
                if (i < v->Last) v->Malformed = TRUE;
                sawHole = TRUE;
                continue;
            }

            if (sawHole || !EntryIsSane(e)) v->Malformed = TRUE;
            if (!EntryIsSane(e)) continue;

            ULONG64 fp = EntryFingerprint(e);
            v->Prints[v->ValidCount++] = fp;
            v->SetFnv ^= fp;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return FALSE;
    }
    return TRUE;
}

static BOOLEAN ViewContains(const TR_UNLOADED_VIEW *v, ULONG64 fp)
{
    for (ULONG i = 0; i < v->ValidCount; i++)
    {
        if (v->Prints[i] == fp) return TRUE;
    }
    return FALSE;
}

// old entries can only disappear by eviction once the ring is full, and
// never faster than new unloads push them out.
static BOOLEAN UnloadedTransitionIsLegit(const TR_UNLOADED_VIEW *before, const TR_UNLOADED_VIEW *after)
{
    // a malformed ring we already reported stays malformed; only new damage counts
    if (after->Malformed && !before->Malformed) return FALSE;
    if (before->Table && after->Table != before->Table) return FALSE;

    ULONG missing = 0;
    ULONG added = 0;
    for (ULONG i = 0; i < before->ValidCount; i++)
    {
        if (!ViewContains(after, before->Prints[i])) missing++;
    }
    for (ULONG i = 0; i < after->ValidCount; i++)
    {
        if (!ViewContains(before, after->Prints[i])) added++;
    }

    LONG evictable = (LONG)before->ValidCount + (LONG)added - TR_MI_UNLOADED_DRIVERS;
    if (evictable < 0) evictable = 0;
    return missing <= (ULONG)evictable;
}

static VOID VerifyUnloadedDrivers(VOID)
{
    if (!g_UnloadedBaselineValid) return;

    if (g_UnloadedBootReport)
    {
        // snapshot runs before the channel is up, so the boot finding goes out here
        if (NT_SUCCESS(EventsReportMmUnloadedTamper((ULONG64)(ULONG_PTR)g_MmUnloadedDrivers, 0,
                                                    g_UnloadedBaseline.SetFnv)))
        {
            (VOID)EventsReportTamper(AC_TAMPER_REASON_MMUNLOADED, g_UnloadedBaseline.Table);
            g_UnloadedBootReport = FALSE;
        }
    }

    TR_UNLOADED_VIEW now;
    if (!CaptureUnloadedView(&now)) return;

    if (UnloadedTransitionIsLegit(&g_UnloadedBaseline, &now))
    {
        g_UnloadedBaseline = now;
        g_UnloadedStrike = FALSE;
        return;
    }

    // there is no lock we can take around the ring, so a mismatch has to
    // survive one more poll before it counts. a real wipe doesn't heal.
    if (!g_UnloadedStrike)
    {
        g_UnloadedStrike = TRUE;
        return;
    }

    (VOID)EventsReportMmUnloadedTamper((ULONG64)(ULONG_PTR)g_MmUnloadedDrivers,
                                       g_UnloadedBaseline.SetFnv, now.SetFnv);
    (VOID)EventsReportTamper(AC_TAMPER_REASON_MMUNLOADED, now.Table);

    g_UnloadedBaseline = now;
    g_UnloadedStrike = FALSE;
}

static VOID VerifyPiddb(VOID)
{
    if (!g_PiDDBCacheTable) return;

    ULONG count = 0;
    ULONG deletes = 0;
    ULONG64 fnv = 0;
    ComputePiddbSnapshot(g_PiDDBCacheTable, &count, &deletes, &fnv);

    // the cache only grows during normal operation. growth bumps the fnv too,
    // so the fnv alone can't be the tamper signal.
    if (count < g_PiDDBExpectedCount || deletes != g_PiDDBExpectedDeletes)
    {
        (VOID)EventsReportPiddbTamper((ULONG64)(ULONG_PTR)g_PiDDBCacheTable,
                                      g_PiDDBExpectedCount, count,
                                      g_PiDDBExpectedFnv, fnv);
        (VOID)EventsReportTamper(AC_TAMPER_REASON_PIDDB, g_PiDDBCacheTable);
    }

    g_PiDDBExpectedCount = count;
    g_PiDDBExpectedDeletes = deletes;
    g_PiDDBExpectedFnv = fnv;
}

NTSTATUS TamperRootkitInit(VOID)
{
    if (InterlockedCompareExchange(&g_Initialized, 1, 0) != 0) return STATUS_SUCCESS;
    g_PiDDBCacheTable = NULL;
    g_PiDDBExpectedCount = 0;
    g_PiDDBExpectedDeletes = 0;
    g_PiDDBExpectedFnv = 0;
    g_MmUnloadedDrivers = NULL;
    g_MmLastUnloadedDriver = NULL;
    g_UnloadedBaselineValid = FALSE;
    g_UnloadedStrike = FALSE;
    g_UnloadedBootReport = FALSE;
    return STATUS_SUCCESS;
}

VOID TamperRootkitShutdown(VOID)
{
    if (!InterlockedCompareExchange(&g_Initialized, 0, 0)) return;
    InterlockedExchange(&g_Initialized, 0);
}

NTSTATUS TamperRootkitSnapshot(VOID)
{
    if (!InterlockedCompareExchange(&g_Initialized, 0, 0)) return STATUS_DEVICE_NOT_READY;

    if (!g_PiDDBCacheTable) g_PiDDBCacheTable = ResolvePiDDBCacheTable();
    if (g_PiDDBCacheTable)
    {
        ComputePiddbSnapshot(g_PiDDBCacheTable, &g_PiDDBExpectedCount,
                             &g_PiDDBExpectedDeletes, &g_PiDDBExpectedFnv);
    }

    if (!g_MmUnloadedDrivers) (VOID)ResolveUnloadedDriverGlobals();
    if (g_MmUnloadedDrivers)
    {
        g_UnloadedBaselineValid = CaptureUnloadedView(&g_UnloadedBaseline);
        g_UnloadedBootReport = g_UnloadedBaselineValid && g_UnloadedBaseline.Malformed;
        g_UnloadedStrike = FALSE;
    }
    return STATUS_SUCCESS;
}

NTSTATUS TamperRootkitVerify(VOID)
{
    if (!InterlockedCompareExchange(&g_Initialized, 0, 0)) return STATUS_DEVICE_NOT_READY;

    VerifyPiddb();
    VerifyUnloadedDrivers();
    return STATUS_SUCCESS;
}
