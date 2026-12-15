#include "handle_sweep.h"
#include "imports.h"
#include "events.h"
#include "anti_tamper.h"
#include "handler_gate.h"
#include "game_integrity.h"
#include "hook_audit.h"
#include "wire_records.h"
#include "strings.h"

// ObRegisterCallbacks only sees handles opened after it was armed and after
// the game pid was registered. the handle CreateProcess hands the parent is
// created before the game image notify fires, and anything opened before the
// driver loaded never went through us at all. this walks every handle table
// for process/thread objects pointing at the game or the ac client.

#define HS_SPI_INITIAL_BYTES      0x40000
#define HS_SPI_MAX_TRIES          4

// _HANDLE_TABLE has kept this prefix since 8.1
#define HS_HT_QUOTA_PROCESS       0x10
#define HS_HT_UNIQUE_PID          0x28
#define HS_HT_CONTENTION_EVENT    0x30

#define HS_OBJECT_HEADER_BODY     0x30
#define HS_ACCESS_BITS            0x01FFFFFFu

#define HS_EPROCESS_SCAN_START    0x300
#define HS_EPROCESS_SCAN_END      0xA00
#define HS_KERNEL_VA_FLOOR        0xFFFF800000000000ULL

#define HS_MAX_HITS_PER_OWNER     32
#define HS_SEEN_SLOTS             128

typedef BOOLEAN (NTAPI *HS_ENUM_ROUTINE)(PVOID HandleTable, PVOID Entry, HANDLE Handle, PVOID Context);

NTKERNELAPI BOOLEAN NTAPI ExEnumHandleTable(PVOID HandleTable, HS_ENUM_ROUTINE Routine, PVOID Context, PHANDLE Handle);
NTKERNELAPI VOID FASTCALL ExfUnblockPushLock(PEX_PUSH_LOCK PushLock, PVOID WaitBlock);
NTKERNELAPI NTSTATUS NTAPI PsAcquireProcessExitSynchronization(PEPROCESS Process);
NTKERNELAPI VOID NTAPI PsReleaseProcessExitSynchronization(PEPROCESS Process);
NTKERNELAPI POBJECT_TYPE NTAPI ObGetObjectType(PVOID Object);
NTKERNELAPI BOOLEAN NTAPI PsIsProtectedProcess(PEPROCESS Process);
NTKERNELAPI BOOLEAN NTAPI PsIsProtectedProcessLight(PEPROCESS Process);

typedef struct _HS_HIT
{
    HANDLE  Handle;
    HANDLE  TargetPid;
    ULONG   Access;
    ULONG   Stripped;
    ULONG   Flags;
} HS_HIT;

typedef struct _HS_ENUM_CTX
{
    PEPROCESS Owner;
    BOOLEAN   Enforce;
    ULONG     HitCount;
    HS_HIT    Hits[HS_MAX_HITS_PER_OWNER];
} HS_ENUM_CTX;

static volatile LONG g_Ready = 0;
static ULONG         g_ObjectTableOffset = 0;
static BOOLEAN       g_LayoutBroken = FALSE;
static ULONG64       g_Seen[HS_SEEN_SLOTS];
static ULONG         g_SeenNext = 0;

NTSTATUS HandleSweepInit(VOID)
{
    g_ObjectTableOffset = 0;
    g_LayoutBroken = FALSE;
    RtlZeroMemory(g_Seen, sizeof(g_Seen));
    g_SeenNext = 0;
    InterlockedExchange(&g_Ready, 1);
    return STATUS_SUCCESS;
}

static BOOLEAN IsKernelPtr(ULONG_PTR p)
{
    return p >= HS_KERNEL_VA_FLOOR && (p & 7) == 0;
}

static BOOLEAN TableBelongsTo(PVOID table, PEPROCESS proc, HANDLE pid)
{
    PUCHAR t = (PUCHAR)table;
    if (!IsKernelPtr((ULONG_PTR)t)) return FALSE;
    if (!MmIsAddressValid(t) || !MmIsAddressValid(t + HS_HT_UNIQUE_PID)) return FALSE;
    return *(PEPROCESS *)(t + HS_HT_QUOTA_PROCESS) == proc &&
           *(ULONG *)(t + HS_HT_UNIQUE_PID) == (ULONG)(ULONG_PTR)pid;
}

// EPROCESS.ObjectTable moves between builds. the table points back at its
// owner and carries the pid, so the field identifies itself.
static ULONG LocateObjectTableOffset(PEPROCESS proc, HANDLE pid)
{
    PUCHAR base = (PUCHAR)proc;
    for (ULONG off = HS_EPROCESS_SCAN_START; off < HS_EPROCESS_SCAN_END; off += sizeof(PVOID))
    {
        if (!MmIsAddressValid(base + off)) continue;
        PVOID candidate = *(PVOID *)(base + off);
        if (TableBelongsTo(candidate, proc, pid)) return off;
    }
    return 0;
}

static BOOLEAN IsAcClientPid(HANDLE pid)
{
    if (!InterlockedCompareExchange(&g_Core.SessionActive, 0, 0)) return FALSE;
    ULONG clientPid = g_Core.SessionPid;
    return clientPid != 0 && (ULONG)(ULONG_PTR)pid == clientPid;
}

static BOOLEAN OwnerIsTrusted(PEPROCESS owner)
{
    if (owner == PsInitialSystemProcess) return TRUE;
    return PsIsProtectedProcess(owner) || PsIsProtectedProcessLight(owner);
}

// runs with the entry locked. since 8 the callback owns the unlock: bump the
// lock bit back and wake anyone parked on the table's contention event.
static BOOLEAN NTAPI HsEnumCallback(PVOID HandleTable, PVOID Entry, HANDLE Handle, PVOID Context)
{
    HS_ENUM_CTX *ctx = (HS_ENUM_CTX *)Context;
    volatile LONG64 *low = (volatile LONG64 *)Entry;
    volatile LONG *high = (volatile LONG *)((PUCHAR)Entry + sizeof(LONG64));

    PUCHAR header = (PUCHAR)(ULONG_PTR)((*low >> 16) & ~0xFLL);
    if (ctx->HitCount < HS_MAX_HITS_PER_OWNER && IsKernelPtr((ULONG_PTR)header) &&
        MmIsAddressValid(header) && MmIsAddressValid(header + HS_OBJECT_HEADER_BODY))
    {
        PVOID body = header + HS_OBJECT_HEADER_BODY;
        POBJECT_TYPE type = ObGetObjectType(body);

        PEPROCESS target = NULL;
        BOOLEAN isThread = FALSE;
        if (type == *PsProcessType)
        {
            target = (PEPROCESS)body;
        }
        else if (type == *PsThreadType)
        {
            target = IoThreadToProcess((PETHREAD)body);
            isThread = TRUE;
        }

        if (target && target != ctx->Owner)
        {
            HANDLE tpid = PsGetProcessId(target);
            BOOLEAN game = GameIntegrityIsProtectedPid(tpid);
            BOOLEAN client = !game && IsAcClientPid(tpid) && HandlerGateAllowed(AC_H_SELFPROTECT);

            if (game || client)
            {
                ULONG mask;
                if (client) mask = isThread ? HOOK_CLIENT_THREAD_STRIP_MASK : HOOK_CLIENT_PROCESS_STRIP_MASK;
                else        mask = isThread ? HOOK_THREAD_STRIP_MASK : HOOK_PROCESS_STRIP_MASK;

                ULONG access = (ULONG)*high & HS_ACCESS_BITS;
                ULONG hit = access & mask;
                if (hit)
                {
                    HS_HIT *h = &ctx->Hits[ctx->HitCount++];
                    h->Handle = Handle;
                    h->TargetPid = tpid;
                    h->Access = access;
                    h->Stripped = hit;
                    h->Flags = WIRE_HANDLE_FLAG_RETRO |
                               (isThread ? WIRE_HANDLE_FLAG_THREAD : 0) |
                               (client ? WIRE_HANDLE_FLAG_AC_CLIENT : 0);

                    if (ctx->Enforce)
                    {
                        InterlockedAnd(high, ~(LONG)hit);
                        h->Flags |= WIRE_HANDLE_FLAG_ENFORCED;
                    }
                }
            }
        }
    }

    InterlockedExchangeAdd8((volatile CHAR *)low, 1);
    PEX_PUSH_LOCK contention = (PEX_PUSH_LOCK)((PUCHAR)HandleTable + HS_HT_CONTENTION_EVENT);
    if (*(volatile ULONG_PTR *)contention) ExfUnblockPushLock(contention, NULL);
    return FALSE;
}

static BOOLEAN AlreadyReported(HANDLE ownerPid, const HS_HIT *h)
{
    ULONG64 parts[4] = { (ULONG64)(ULONG_PTR)ownerPid, (ULONG64)(ULONG_PTR)h->Handle,
                         (ULONG64)(ULONG_PTR)h->TargetPid, h->Access };
    ULONG64 key = CoreFnv1a64(parts, sizeof(parts));

    for (ULONG i = 0; i < HS_SEEN_SLOTS; i++)
        if (g_Seen[i] == key) return TRUE;

    g_Seen[g_SeenNext] = key;
    g_SeenNext = (g_SeenNext + 1) % HS_SEEN_SLOTS;
    return FALSE;
}

static HANDLE ParentOf(const UCHAR *spi, HANDLE pid)
{
    const CORE_SYSTEM_PROCESS_INFORMATION *p = (const CORE_SYSTEM_PROCESS_INFORMATION *)spi;
    for (;;)
    {
        if (p->UniqueProcessId == pid) return p->InheritedFromUniqueProcessId;
        if (!p->NextEntryOffset) return NULL;
        p = (const CORE_SYSTEM_PROCESS_INFORMATION *)((const UCHAR *)p + p->NextEntryOffset);
    }
}

static VOID ReportHits(PEPROCESS owner, HANDLE ownerPid, const HS_ENUM_CTX *ctx, const UCHAR *spi)
{
    for (ULONG i = 0; i < ctx->HitCount; i++)
    {
        const HS_HIT *h = &ctx->Hits[i];
        if (AlreadyReported(ownerPid, h)) continue;

        WIRE_HANDLE_AUDIT rec;
        RtlZeroMemory(&rec, sizeof(rec));
        rec.CallerProcessId = (ULONG64)(ULONG_PTR)ownerPid;
        rec.TargetProcessId = (ULONG64)(ULONG_PTR)h->TargetPid;
        rec.OriginalAccess = h->Access;
        rec.StrippedAccess = h->Stripped;
        rec.Flags = h->Flags;
        rec.HandleValue = (ULONG)(ULONG_PTR)h->Handle;

        BOOLEAN parent = ParentOf(spi, h->TargetPid) == ownerPid;
        if (parent) rec.Flags |= WIRE_HANDLE_FLAG_PARENT;

        PUNICODE_STRING name = NULL;
        if (NT_SUCCESS(SeLocateProcessImageName(owner, &name)) && name && name->Buffer)
        {
            USHORT nb = name->Length;
            if (nb > sizeof(rec.CallerImagePath)) nb = sizeof(rec.CallerImagePath);
            rec.CallerImagePathLen = nb;
            RtlCopyMemory(rec.CallerImagePath, name->Buffer, nb);
        }
        if (name) ExFreePool(name);

        (VOID)EventsReportHandleAudit(&rec);

        // every launcher holds the CreateProcess handle; that alone is not
        // worth a tamper event, the audit record carries it for the backend
        if (!parent)
            (VOID)EventsReportTamper(AC_TAMPER_REASON_HANDLE_STRIP, (PVOID)(ULONG_PTR)ownerPid);
    }
}

static PUCHAR QueryProcessList(VOID)
{
    ULONG size = HS_SPI_INITIAL_BYTES;
    for (ULONG attempt = 0; attempt < HS_SPI_MAX_TRIES; attempt++)
    {
        PUCHAR buf = (PUCHAR)CoreAlloc(size, CORE_AC_POOL_TAG_SCAN);
        if (!buf) return NULL;

        ULONG ret = 0;
        NTSTATUS s = ZwQuerySystemInformation(CORE_SysProcessInformation, buf, size, &ret);
        if (NT_SUCCESS(s)) return buf;

        CoreFree(buf, CORE_AC_POOL_TAG_SCAN);
        if (s != STATUS_INFO_LENGTH_MISMATCH) return NULL;
        size = ret + 0x10000;
    }
    return NULL;
}

static VOID SweepOwner(PEPROCESS proc, HANDLE pid, BOOLEAN enforce, const UCHAR *spi)
{
    if (!NT_SUCCESS(PsAcquireProcessExitSynchronization(proc))) return;

    PVOID table = *(PVOID *)((PUCHAR)proc + g_ObjectTableOffset);
    if (table && TableBelongsTo(table, proc, pid))
    {
        HS_ENUM_CTX ctx;
        RtlZeroMemory(&ctx, sizeof(ctx));
        ctx.Owner = proc;
        ctx.Enforce = enforce;
        (VOID)ExEnumHandleTable(table, HsEnumCallback, &ctx, NULL);

        PsReleaseProcessExitSynchronization(proc);
        ReportHits(proc, pid, &ctx, spi);
        return;
    }

    PsReleaseProcessExitSynchronization(proc);
}

NTSTATUS HandleSweepVerify(VOID)
{
    if (!InterlockedCompareExchange(&g_Ready, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_LEVEL;
    if (g_LayoutBroken) return STATUS_NOT_SUPPORTED;

    BOOLEAN haveClient = InterlockedCompareExchange(&g_Core.SessionActive, 0, 0) && g_Core.SessionPid;
    if (!GameIntegrityHasProtected() && !haveClient) return STATUS_SUCCESS;

    PUCHAR spi = QueryProcessList();
    if (!spi) return STATUS_INSUFFICIENT_RESOURCES;

    BOOLEAN enforce = HandlerGateAllowed(AC_H_RETROSTRIP);
    ULONG agreed = 0;

    const CORE_SYSTEM_PROCESS_INFORMATION *p = (const CORE_SYSTEM_PROCESS_INFORMATION *)spi;
    for (;;)
    {
        HANDLE pid = p->UniqueProcessId;
        PEPROCESS proc = NULL;
        if (pid && NT_SUCCESS(PsLookupProcessByProcessId(pid, &proc)) && proc)
        {
            if (!g_ObjectTableOffset)
            {
                // two independent processes have to land on the same offset
                // before we trust it enough to walk foreign tables with it
                ULONG off = LocateObjectTableOffset(proc, pid);
                if (off && (agreed == 0 || agreed == off))
                {
                    if (agreed == off) g_ObjectTableOffset = off;
                    else agreed = off;
                }
                else if (off && agreed && off != agreed)
                {
                    g_LayoutBroken = TRUE;
                }
            }
            else if (!OwnerIsTrusted(proc) && !GameIntegrityIsProtectedPid(pid))
            {
                SweepOwner(proc, pid, enforce, spi);
            }
            ObDereferenceObject(proc);
        }

        if (g_LayoutBroken || !p->NextEntryOffset) break;
        p = (const CORE_SYSTEM_PROCESS_INFORMATION *)((const UCHAR *)p + p->NextEntryOffset);
    }

    if (g_LayoutBroken) CORE_LOG("handle sweep: EPROCESS.ObjectTable offset ambiguous, sweep disabled");

    CoreFree(spi, CORE_AC_POOL_TAG_SCAN);
    return STATUS_SUCCESS;
}
