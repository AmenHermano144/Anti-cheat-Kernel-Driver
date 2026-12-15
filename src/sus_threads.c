#include "sus_threads.h"
#include "imports.h"
#include "events.h"
#include "anti_tamper.h"
#include "strings.h"
#include "game_integrity.h"
#include "usermod.h"
#include "wire_records.h"

#define ST_TRACK_SLOTS          256
#define ST_MOD_RANGES_MAX       1024
#define ST_STUCK_STREAK_THRESH  3

typedef struct _ST_TID_SLOT
{
    ULONG64 ProcessId;
    ULONG64 ThreadId;
    ULONG   SuspendStreak;
    ULONG   LastTick;
} ST_TID_SLOT, *PST_TID_SLOT;

typedef struct _ST_MOD_RANGE
{
    ULONG_PTR Base;
    ULONG_PTR End;
} ST_MOD_RANGE, *PST_MOD_RANGE;

typedef struct _ST_MOD_CTX
{
    PST_MOD_RANGE Ranges;
    ULONG         Count;
    BOOLEAN       Truncated;
} ST_MOD_CTX, *PST_MOD_CTX;

static ST_TID_SLOT      g_Slots[ST_TRACK_SLOTS];
static KSPIN_LOCK       g_SlotLock;
static volatile LONG    g_Initialized = 0;
static volatile LONG    g_Tick = 0;
static volatile LONG    g_Flag = 0;

NTSTATUS SusThreadsInit(VOID)
{
    if (InterlockedCompareExchange(&g_Initialized, 1, 0) != 0) return STATUS_SUCCESS;
    RtlZeroMemory(g_Slots, sizeof(g_Slots));
    KeInitializeSpinLock(&g_SlotLock);
    g_Tick = 0;
    g_Flag = 0;
    return STATUS_SUCCESS;
}

VOID SusThreadsShutdown(VOID)
{
    if (InterlockedExchange(&g_Initialized, 0) == 0) return;
    KIRQL irql;
    KeAcquireSpinLock(&g_SlotLock, &irql);
    RtlZeroMemory(g_Slots, sizeof(g_Slots));
    KeReleaseSpinLock(&g_SlotLock, irql);
}

ULONG SusThreadsGetFlag(VOID)
{
    return (ULONG)InterlockedCompareExchange(&g_Flag, 0, 0);
}

VOID SusThreadsClearFlag(VOID)
{
    InterlockedExchange(&g_Flag, 0);
}

static BOOLEAN ModIterCb(PUSERMOD_ITER_CB_CTX ctx, PVOID userCtx)
{
    PST_MOD_CTX m = (PST_MOD_CTX)userCtx;
    if (!m) return FALSE;
    if (!ctx->OpaqueBase || ctx->Size == 0) return TRUE;
    if (m->Count >= ST_MOD_RANGES_MAX)
    {
        m->Truncated = TRUE;
        return FALSE;
    }

    m->Ranges[m->Count].Base = (ULONG_PTR)ctx->OpaqueBase;
    m->Ranges[m->Count].End  = (ULONG_PTR)ctx->OpaqueBase + ctx->Size;
    m->Count++;
    return TRUE;
}

static BOOLEAN AddressBackedByModule(const ST_MOD_CTX *m, ULONG_PTR addr)
{
    if (!m || addr == 0) return FALSE;
    for (ULONG i = 0; i < m->Count; i++)
    {
        if (addr >= m->Ranges[i].Base && addr < m->Ranges[i].End) return TRUE;
    }
    return FALSE;
}

static VOID CopyImageName(PEPROCESS proc, UCHAR *dst, SIZE_T cap)
{
    const CHAR *src = PsGetProcessImageFileName(proc);
    if (!src || cap == 0) return;
    SIZE_T i = 0;
    while (i < cap - 1 && src[i] != 0)
    {
        dst[i] = (UCHAR)src[i];
        i++;
    }
    dst[i] = 0;
}

static ULONG TrackSuspend(ULONG64 pid, ULONG64 tid, ULONG tick)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_SlotLock, &irql);

    LONG freeIdx = -1;
    for (LONG i = 0; i < ST_TRACK_SLOTS; i++)
    {
        if (g_Slots[i].ThreadId == tid && g_Slots[i].ProcessId == pid)
        {
            g_Slots[i].SuspendStreak++;
            g_Slots[i].LastTick = tick;
            ULONG streak = g_Slots[i].SuspendStreak;
            KeReleaseSpinLock(&g_SlotLock, irql);
            return streak;
        }
        if (freeIdx < 0 && g_Slots[i].ThreadId == 0) freeIdx = i;
    }

    if (freeIdx < 0)
    {
        ULONG oldestTick = 0xFFFFFFFF;
        for (LONG i = 0; i < ST_TRACK_SLOTS; i++)
        {
            if (g_Slots[i].LastTick < oldestTick)
            {
                oldestTick = g_Slots[i].LastTick;
                freeIdx = i;
            }
        }
    }

    g_Slots[freeIdx].ProcessId     = pid;
    g_Slots[freeIdx].ThreadId      = tid;
    g_Slots[freeIdx].SuspendStreak = 1;
    g_Slots[freeIdx].LastTick      = tick;

    KeReleaseSpinLock(&g_SlotLock, irql);
    return 1;
}

static VOID ReapSlots(ULONG tick)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_SlotLock, &irql);
    for (LONG i = 0; i < ST_TRACK_SLOTS; i++)
    {
        if (g_Slots[i].ThreadId != 0 && g_Slots[i].LastTick != tick)
        {
            g_Slots[i].ThreadId      = 0;
            g_Slots[i].ProcessId     = 0;
            g_Slots[i].SuspendStreak = 0;
            g_Slots[i].LastTick      = 0;
        }
    }
    KeReleaseSpinLock(&g_SlotLock, irql);
}

static NTSTATUS QueryExtProcessInfo(PVOID *outBuf, PULONG outSize)
{
    *outBuf = NULL;
    *outSize = 0;

    ULONG needed = 0;
    NTSTATUS s = ZwQuerySystemInformation(CORE_SysExtendedProcessInformation, NULL, 0, &needed);
    if (s != STATUS_INFO_LENGTH_MISMATCH || needed == 0)
    {
        if (!NT_SUCCESS(s)) return s;
        needed = 0x10000;
    }

    ULONG cap = needed + 0x8000;
    PVOID buf = CoreAlloc(cap, CORE_AC_POOL_TAG_SCAN);
    if (!buf) return STATUS_INSUFFICIENT_RESOURCES;

    ULONG got = 0;
    s = ZwQuerySystemInformation(CORE_SysExtendedProcessInformation, buf, cap, &got);
    if (!NT_SUCCESS(s))
    {
        CoreFree(buf, CORE_AC_POOL_TAG_SCAN);
        return s;
    }

    *outBuf = buf;
    *outSize = cap;
    return STATUS_SUCCESS;
}

static VOID EvaluateProcess(PCORE_SYSTEM_PROCESS_INFORMATION proc, ULONG tick)
{
    HANDLE pid = proc->UniqueProcessId;
    if (!pid) return;
    if (!GameIntegrityIsProtectedPid(pid)) return;

    ST_MOD_CTX mods;
    RtlZeroMemory(&mods, sizeof(mods));
    BOOLEAN modsUsable = FALSE;

    mods.Ranges = (PST_MOD_RANGE)CoreAlloc(sizeof(ST_MOD_RANGE) * ST_MOD_RANGES_MAX, CORE_AC_POOL_TAG_SCAN);
    if (mods.Ranges)
    {
        // a partial list would flag every thread that starts in a module we
        // never reached, so the unbacked check only runs on a complete walk.
        NTSTATUS ws = UsermodWalkProcessModules(pid, ModIterCb, &mods);
        modsUsable = NT_SUCCESS(ws) && !mods.Truncated && mods.Count > 0;
    }

    PEPROCESS peproc = NULL;
    (VOID)PsLookupProcessByProcessId(pid, &peproc);
    UCHAR imageName[16];
    RtlZeroMemory(imageName, sizeof(imageName));
    if (peproc) CopyImageName(peproc, imageName, sizeof(imageName));

    PCORE_SYSTEM_EXTENDED_THREAD_INFORMATION threads =
        (PCORE_SYSTEM_EXTENDED_THREAD_INFORMATION)(proc + 1);

    for (ULONG i = 0; i < proc->NumberOfThreads; i++)
    {
        PCORE_SYSTEM_EXTENDED_THREAD_INFORMATION t = &threads[i];
        ULONG64 tid = (ULONG64)(ULONG_PTR)t->ThreadInfo.ClientId.UniqueThread;
        if (!tid) continue;

        ULONG64 startAddr      = (ULONG64)(ULONG_PTR)t->ThreadInfo.StartAddress;
        ULONG64 win32StartAddr = (ULONG64)(ULONG_PTR)t->Win32StartAddress;
        ULONG   waitReason     = t->ThreadInfo.WaitReason;
        ULONG   threadState    = t->ThreadInfo.ThreadState;

        ULONG flags = 0;
        ULONG streak = 0;

        if (waitReason == CORE_WAIT_REASON_SUSPENDED)
        {
            flags |= ST_FLAG_SUSPENDED;
            streak = TrackSuspend((ULONG64)(ULONG_PTR)pid, tid, tick);
            if (streak >= ST_STUCK_STREAK_THRESH) flags |= ST_FLAG_STUCK_SUSPENDED;
        }

        if (modsUsable)
        {
            ULONG_PTR check = (ULONG_PTR)(win32StartAddr ? win32StartAddr : startAddr);
            if (check != 0 && !AddressBackedByModule(&mods, check))
            {
                flags |= (win32StartAddr ? ST_FLAG_UNBACKED_WIN32 : ST_FLAG_UNBACKED_START);
            }
        }

        BOOLEAN suspicious = FALSE;
        if (flags & ST_FLAG_STUCK_SUSPENDED) suspicious = TRUE;
        if (flags & (ST_FLAG_UNBACKED_WIN32 | ST_FLAG_UNBACKED_START)) suspicious = TRUE;

        if (!suspicious) continue;

        flags |= ST_FLAG_SUSPICIOUS;

        WIRE_SUS_THREAD rec;
        RtlZeroMemory(&rec, sizeof(rec));
        rec.ProcessId         = (ULONG64)(ULONG_PTR)pid;
        rec.ThreadId          = tid;
        rec.StartAddress      = startAddr;
        rec.Win32StartAddress = win32StartAddr;
        rec.CreateTime        = (ULONG64)t->ThreadInfo.CreateTime.QuadPart;
        rec.WaitReason        = waitReason;
        rec.ThreadState       = threadState;
        rec.SuspendStreak     = streak;
        rec.Flags             = flags;
        RtlCopyMemory(rec.ImageName, imageName, sizeof(rec.ImageName));

        (VOID)EventsReportSusThread(&rec);
        (VOID)EventsReportTamper(AC_TAMPER_REASON_SUS_THREAD, (PVOID)(ULONG_PTR)tid);

        InterlockedOr(&g_Flag, (LONG)flags);
    }

    if (peproc) ObDereferenceObject(peproc);
    CoreFree(mods.Ranges, CORE_AC_POOL_TAG_SCAN);
}

#define ST_SYSTEM_PID           ((HANDLE)4)
#define ST_KERNEL_VA_FLOOR      0xFFFF800000000000ULL
#define ST_SYS_SEEN_SLOTS       128
#define ST_PROLOGUE_BYTES       16

static ULONG64 g_SysSeen[ST_SYS_SEEN_SLOTS];
static ULONG   g_SysSeenNext = 0;

static BOOLEAN KernelAddrBacked(ULONG64 addr)
{
    PVOID owner = NULL;
    return RtlPcToFileHeader((PVOID)addr, &owner) != NULL;
}

static BOOLEAN ReadKernel(ULONG64 addr, PVOID out, SIZE_T len)
{
    if (!AcMmCopyMemory) return FALSE;
    MM_COPY_ADDRESS src;
    src.VirtualAddress = (PVOID)addr;
    SIZE_T copied = 0;
    return NT_SUCCESS(AcMmCopyMemory(out, src, len, MM_COPY_MEMORY_VIRTUAL, &copied)) && copied == len;
}

// mappers that want a backed start address point PsCreateSystemThread at a
// jmp gadget inside a signed driver. the start passes RtlPcToFileHeader but
// the first instruction hands control straight to pool.
static BOOLEAN StartIsTrampoline(ULONG64 start)
{
    UCHAR b[ST_PROLOGUE_BYTES];
    if (!ReadKernel(start, b, sizeof(b))) return FALSE;

    if (b[0] == 0xFF && b[1] >= 0xE0 && b[1] <= 0xE7) return TRUE;
    if (b[0] == 0x41 && b[1] == 0xFF && b[2] >= 0xE0 && b[2] <= 0xE7) return TRUE;

    // mov r64, imm64 ; jmp r64
    if ((b[0] == 0x48 || b[0] == 0x49) && b[1] >= 0xB8 && b[1] <= 0xBF)
    {
        UCHAR j = (b[10] == 0x41) ? 11 : 10;
        if (b[j] == 0xFF && b[j + 1] >= 0xE0 && b[j + 1] <= 0xE7) return TRUE;
    }

    if (b[0] == 0xE9)
    {
        LONG rel = *(LONG UNALIGNED *)&b[1];
        return !KernelAddrBacked(start + 5 + (LONG64)rel);
    }

    if (b[0] == 0xFF && b[1] == 0x25)
    {
        LONG disp = *(LONG UNALIGNED *)&b[2];
        ULONG64 slot = start + 6 + (LONG64)disp;
        ULONG64 target = 0;
        return ReadKernel(slot, &target, sizeof(target)) && target && !KernelAddrBacked(target);
    }
    return FALSE;
}

static BOOLEAN SysThreadAlreadyReported(ULONG64 tid, ULONG64 start)
{
    ULONG64 key = (tid << 32) ^ start;
    for (ULONG i = 0; i < ST_SYS_SEEN_SLOTS; i++)
        if (g_SysSeen[i] == key) return TRUE;

    g_SysSeen[g_SysSeenNext] = key;
    g_SysSeenNext = (g_SysSeenNext + 1) % ST_SYS_SEEN_SLOTS;
    return FALSE;
}

static ULONG ClassifyKernelStart(ULONG64 addr, ULONG unbackedFlag)
{
    if (addr < ST_KERNEL_VA_FLOOR) return 0;
    if (!KernelAddrBacked(addr)) return unbackedFlag;
    return StartIsTrampoline(addr) ? ST_FLAG_TRAMPOLINE : 0;
}

// a system thread living outside every loaded image is the textbook shape of
// a manually mapped driver. which of the two start fields carries the real
// routine differs by how the thread was created, so both are checked.
static VOID EvaluateSystemProcess(PCORE_SYSTEM_PROCESS_INFORMATION proc)
{
    PCORE_SYSTEM_EXTENDED_THREAD_INFORMATION threads =
        (PCORE_SYSTEM_EXTENDED_THREAD_INFORMATION)(proc + 1);

    for (ULONG i = 0; i < proc->NumberOfThreads; i++)
    {
        PCORE_SYSTEM_EXTENDED_THREAD_INFORMATION t = &threads[i];
        ULONG64 tid = (ULONG64)(ULONG_PTR)t->ThreadInfo.ClientId.UniqueThread;
        if (!tid) continue;

        ULONG64 startAddr      = (ULONG64)(ULONG_PTR)t->ThreadInfo.StartAddress;
        ULONG64 win32StartAddr = (ULONG64)(ULONG_PTR)t->Win32StartAddress;

        ULONG flags = ClassifyKernelStart(startAddr, ST_FLAG_UNBACKED_START) |
                      ClassifyKernelStart(win32StartAddr, ST_FLAG_UNBACKED_WIN32);
        if (!flags) continue;
        if (SysThreadAlreadyReported(tid, startAddr ^ win32StartAddr)) continue;

        flags |= ST_FLAG_SYSTEM_THREAD | ST_FLAG_SUSPICIOUS;

        WIRE_SUS_THREAD rec;
        RtlZeroMemory(&rec, sizeof(rec));
        rec.ProcessId         = (ULONG64)(ULONG_PTR)ST_SYSTEM_PID;
        rec.ThreadId          = tid;
        rec.StartAddress      = startAddr;
        rec.Win32StartAddress = win32StartAddr;
        rec.CreateTime        = (ULONG64)t->ThreadInfo.CreateTime.QuadPart;
        rec.WaitReason        = t->ThreadInfo.WaitReason;
        rec.ThreadState       = t->ThreadInfo.ThreadState;
        rec.Flags             = flags;
        RtlCopyMemory(rec.ImageName, "System", sizeof("System"));

        (VOID)EventsReportSusThread(&rec);
        (VOID)EventsReportTamper(AC_TAMPER_REASON_SYSTEM_THREAD, (PVOID)(ULONG_PTR)tid);
        InterlockedOr(&g_Flag, (LONG)flags);
    }
}

NTSTATUS SusThreadsVerify(VOID)
{
    if (!InterlockedCompareExchange(&g_Initialized, 0, 0)) return STATUS_DEVICE_NOT_READY;

    PVOID buf = NULL;
    ULONG bufSize = 0;
    NTSTATUS s = QueryExtProcessInfo(&buf, &bufSize);
    if (!NT_SUCCESS(s) || !buf) return s;

    ULONG tick = (ULONG)InterlockedIncrement(&g_Tick);

    PUCHAR cursor = (PUCHAR)buf;
    ULONG guard = 0;
    while (guard++ < 65536)
    {
        PCORE_SYSTEM_PROCESS_INFORMATION proc = (PCORE_SYSTEM_PROCESS_INFORMATION)cursor;
        if (proc->UniqueProcessId == ST_SYSTEM_PID) EvaluateSystemProcess(proc);
        else EvaluateProcess(proc, tick);

        if (proc->NextEntryOffset == 0) break;
        cursor += proc->NextEntryOffset;
    }

    CoreFree(buf, CORE_AC_POOL_TAG_SCAN);
    ReapSlots(tick);
    return STATUS_SUCCESS;
}
