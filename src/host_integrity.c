#include "host_integrity.h"
#include "imports.h"
#include "strings.h"
#include "events.h"
#include "handler_gate.h"
#include "wire_records.h"
#include "game_integrity.h"
#include "usermod.h"

// "notepad.exe"
static const UCHAR kEncHostNotepad[] = {
    0x38, 0x4A, 0xF1, 0xC9, 0x68, 0x00, 0x4D, 0x9B, 0x9F, 0x12, 0x21
};
#define kSeedHostNotepad 0xA1845AF4FE3B3E31ULL

// "cmd.exe"
static const UCHAR kEncHostCmd[] = {
    0x76, 0x49, 0x99, 0x4E, 0xE5, 0x7D, 0xD4
};
#define kSeedHostCmd 0x143B775971A67936ULL

// "conhost.exe"
static const UCHAR kEncHostConhost[] = {
    0x50, 0x72, 0x7B, 0x47, 0x42, 0x23, 0x7C, 0x3B, 0x02, 0xC5, 0x11
};
#define kSeedHostConhost 0x5B7B098E25D31C13ULL

// "taskhostw.exe"
static const UCHAR kEncHostTaskhostw[] = {
    0x65, 0xE5, 0x28, 0x82, 0x51, 0xC0, 0x39, 0xFA, 0x1D, 0xE8, 0x14, 0xE5,
    0x0E
};
#define kSeedHostTaskhostw 0xE8728BF462D26544ULL

// "calc.exe"
static const UCHAR kEncHostCalc[] = {
    0x03, 0x27, 0x2D, 0x46, 0xA4, 0x69, 0xA7, 0x6A
};
#define kSeedHostCalc 0xAA8B8526511F4F0CULL

// "mspaint.exe"
static const UCHAR kEncHostMspaint[] = {
    0xD1, 0x70, 0x5C, 0xA1, 0xF3, 0x20, 0x7F, 0xB2, 0xB8, 0x18, 0xD5
};
#define kSeedHostMspaint 0x6CA687706EE6592AULL

// "snippingtool.ex"
static const UCHAR kEncHostSnipping[] = {
    0x29, 0x7B, 0x92, 0x45, 0xD6, 0xB3, 0x3E, 0x72, 0x0A, 0x9D, 0x30, 0xE9,
    0xD1, 0x15, 0xBC
};
#define kSeedHostSnipping 0x1EB1E5A162CD3D16ULL

// "regsvr32.exe"
static const UCHAR kEncHostRegsvr32[] = {
    0xDD, 0x9F, 0xB1, 0x86, 0x06, 0x3E, 0xC2, 0xB3, 0x57, 0xEE, 0x32, 0x2E
};
#define kSeedHostRegsvr32 0x4A926453D9FEF0A5ULL

// "rundll32.exe"
static const UCHAR kEncHostRundll32[] = {
    0xF7, 0xDE, 0x72, 0x35, 0x8D, 0x4C, 0x28, 0x45, 0xA6, 0x80, 0xA7, 0xB9
};
#define kSeedHostRundll32 0x77410F3A42FAD92DULL

// "werfault.exe"
static const UCHAR kEncHostWerfault[] = {
    0xAB, 0x75, 0xE4, 0x80, 0x3E, 0x33, 0x81, 0x79, 0x61, 0x08, 0x0A, 0xFF
};
#define kSeedHostWerfault 0xB7E2251EF23BE13FULL

// "osk.exe"
static const UCHAR kEncHostOsk[] = {
    0x6A, 0x95, 0x1A, 0x61, 0xAA, 0x86, 0xBA
};
#define kSeedHostOsk 0xACC27D0767477CAAULL

// "explorer.exe"
static const UCHAR kEncProcExplorer[] = {
    0x74, 0x31, 0x0D, 0x55, 0xDC, 0x07, 0xCA, 0x29, 0x8A, 0xD2, 0xCF, 0x62
};
#define kSeedProcExplorer 0x0C26A41DCD9A98E6ULL

// "svchost.exe"
static const UCHAR kEncProcSvchost[] = {
    0xCC, 0x33, 0x9C, 0x7F, 0x90, 0x49, 0xBA, 0x06, 0x7D, 0x46, 0x6F
};
#define kSeedProcSvchost 0xFC89D9DCE42558A5ULL

// "\d3dx9_43.dll"
static const UCHAR kEncModD3dx9[] = {
    0xE5, 0x32, 0xF1, 0x5F, 0x3C, 0x21, 0x89, 0xD9, 0x4F, 0x36, 0x65, 0x89,
    0x5E
};
#define kSeedModD3dx9 0xA94B4936377A0434ULL

// "\d3dx10_43.dll"
static const UCHAR kEncModD3dx10[] = {
    0x33, 0xDE, 0x5F, 0x22, 0xC7, 0x20, 0x69, 0x58, 0xC7, 0xC5, 0xF4, 0xF8,
    0x38, 0x31
};
#define kSeedModD3dx10 0xC74B5C9276FB417CULL

// "\d3dx11_43.dll"
static const UCHAR kEncModD3dx11[] = {
    0xD0, 0xA3, 0x6A, 0x39, 0x08, 0x7A, 0x0F, 0x24, 0xE9, 0xCC, 0x3A, 0xA4,
    0xDC, 0x73
};
#define kSeedModD3dx11 0xF0E258AFE8455F4AULL

// "\d3dcompiler_43.dll"
static const UCHAR kEncModD3dc43[] = {
    0xD7, 0x33, 0xD9, 0x9E, 0xF1, 0x6D, 0x22, 0xCB, 0x73, 0x90, 0xA7, 0x4E,
    0xCE, 0xBC, 0xCD, 0x44, 0xBA, 0x72, 0x4D
};
#define kSeedModD3dc43 0xDCD29418B7DBC9DDULL

// "\d3dcompiler_47.dll"
static const UCHAR kEncModD3dc47[] = {
    0xE3, 0xF2, 0x71, 0x18, 0x51, 0xC3, 0xDF, 0x9B, 0x27, 0x4C, 0xF3, 0xE2,
    0x20, 0xD5, 0xCF, 0x9D, 0x7D, 0xBF, 0x56
};
#define kSeedModD3dc47 0x64F3F1AA6352413AULL

// "\system32\ntdll.dll"
static const UCHAR kEncNtdllNative[] = {
    0x4D, 0x86, 0xD8, 0xA4, 0xDC, 0x11, 0xA1, 0x54, 0x09, 0x47, 0xA3, 0x5E,
    0xFB, 0xE3, 0x6D, 0xD7, 0xCA, 0x10, 0x06
};
#define kSeedNtdllNative 0xA7740DA5AE376074ULL

// "\SystemRoot\System32\ntdll.dll"
static const UCHAR kEncNtdllFile[] = {
    0x01, 0x4B, 0x7B, 0xB9, 0x4A, 0x42, 0x1B, 0x69, 0x39, 0xCA, 0xF5, 0x67,
    0x82, 0x70, 0x54, 0xC9, 0xDF, 0x6E, 0xB1, 0xBA, 0x51, 0x87, 0x7B, 0xE9,
    0xE9, 0xB4, 0x15, 0x4A, 0x56, 0x3A
};
#define kSeedNtdllFile 0xA2986308A2F19D93ULL

#define HI_DEDUPE_SLOTS          64
#define HI_DEDUPE_WINDOW_100NS   (30ULL * 10000000ULL)
#define HI_STUB_BYTES            24
#define HI_MAX_STUBS             768
#define HI_NAME_BYTES            48
#define HI_SVCHOST_PER_POLL      8
#define HI_NTDLL_MAX_FILE        (16u * 1024u * 1024u)
#define HI_REPORTED_PIDS         128

#ifndef THREAD_QUERY_INFORMATION
#define THREAD_QUERY_INFORMATION  0x0040
#endif
#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION 0x0400
#endif
#ifndef MEM_IMAGE
#define MEM_IMAGE                 0x1000000
#endif

NTKERNELAPI NTSTATUS NTAPI PsGetProcessExitStatus(PEPROCESS Process);

NTSYSAPI NTSTATUS NTAPI ZwQueryInformationThread(
    HANDLE          ThreadHandle,
    THREADINFOCLASS ThreadInformationClass,
    PVOID           ThreadInformation,
    ULONG           ThreadInformationLength,
    PULONG          ReturnLength);

typedef enum _HI_HOST_TIER
{
    HI_HOST_LOOSE = 0,
    HI_HOST_STRICT,
} HI_HOST_TIER;

typedef struct _HI_ENC_DEF
{
    const UCHAR *Enc;
    SIZE_T       Len;
    ULONG64      Seed;
    ULONG        Tier;
} HI_ENC_DEF;

#define HI_ENC(n, tier) { kEnc##n, sizeof(kEnc##n), kSeed##n, tier }

// processes with no business compiling shaders. the strict tier is the set
// where even the modern d3dcompiler_47 is out of place.
static const HI_ENC_DEF kHosts[] =
{
    HI_ENC(HostNotepad,   HI_HOST_STRICT),
    HI_ENC(HostCmd,       HI_HOST_STRICT),
    HI_ENC(HostConhost,   HI_HOST_STRICT),
    HI_ENC(HostTaskhostw, HI_HOST_STRICT),
    HI_ENC(HostCalc,      HI_HOST_STRICT),
    HI_ENC(HostRegsvr32,  HI_HOST_STRICT),
    HI_ENC(HostWerfault,  HI_HOST_STRICT),
    HI_ENC(HostOsk,       HI_HOST_STRICT),
    HI_ENC(HostMspaint,   HI_HOST_LOOSE),
    HI_ENC(HostSnipping,  HI_HOST_LOOSE),
    HI_ENC(HostRundll32,  HI_HOST_LOOSE),
};

#define HI_MOD_LEGACY  1
#define HI_MOD_MODERN  2

// the june 2010 d3dx redist is what external imgui/dx9-dx11 overlays still
// pull in; nothing in a stock windows host loads it
static const HI_ENC_DEF kMods[] =
{
    HI_ENC(ModD3dx9,  HI_MOD_LEGACY),
    HI_ENC(ModD3dx10, HI_MOD_LEGACY),
    HI_ENC(ModD3dx11, HI_MOD_LEGACY),
    HI_ENC(ModD3dc43, HI_MOD_LEGACY),
    HI_ENC(ModD3dc47, HI_MOD_MODERN),
};

typedef struct _HI_STUB
{
    ULONG Rva;
    UCHAR Bytes[HI_STUB_BYTES];
    CHAR  Name[HI_NAME_BYTES];
} HI_STUB;

typedef struct _HI_DEDUPE_SLOT
{
    ULONG   Kind;
    HANDLE  TargetPid;
    HANDLE  CallerPid;
    ULONG64 LastReport;
} HI_DEDUPE_SLOT;

static CHAR    g_HostNames[ARRAYSIZE(kHosts)][16];
static WCHAR   g_ModNames[ARRAYSIZE(kMods)][24];
static CHAR    g_ExplorerName[16];
static CHAR    g_SvchostName[16];
static WCHAR   g_NtdllNative[24];
static WCHAR   g_NtdllFile[40];

static volatile LONG   g_Ready = 0;
static PVOID volatile  g_NtdllBase = NULL;

static HI_STUB        *g_Stubs = NULL;
static ULONG           g_StubCount = 0;
static BOOLEAN         g_StubsTried = FALSE;
static ULONG           g_SvchostCursor = 0;
static HANDLE          g_ReportedPids[HI_REPORTED_PIDS];
static ULONG           g_ReportedCursor = 0;

static HI_DEDUPE_SLOT  g_Dedupe[HI_DEDUPE_SLOTS];
static KSPIN_LOCK      g_DedupeLock;

static BOOLEAN HiDedupeHit(ULONG kind, HANDLE target, HANDLE caller)
{
    ULONG64 now = KeQueryInterruptTime();
    BOOLEAN hit = FALSE;

    KIRQL irql;
    KeAcquireSpinLock(&g_DedupeLock, &irql);

    HI_DEDUPE_SLOT *oldest = &g_Dedupe[0];
    HI_DEDUPE_SLOT *slot = NULL;
    for (ULONG i = 0; i < HI_DEDUPE_SLOTS; i++)
    {
        HI_DEDUPE_SLOT *s = &g_Dedupe[i];
        if (s->Kind == kind && s->TargetPid == target && s->CallerPid == caller)
        {
            slot = s;
            break;
        }
        if (s->LastReport < oldest->LastReport) oldest = s;
    }

    if (slot && (now - slot->LastReport) < HI_DEDUPE_WINDOW_100NS)
    {
        hit = TRUE;
    }
    else
    {
        if (!slot) slot = oldest;
        slot->Kind = kind;
        slot->TargetPid = target;
        slot->CallerPid = caller;
        slot->LastReport = now;
    }

    KeReleaseSpinLock(&g_DedupeLock, irql);
    return hit;
}

static VOID HiLowerImageName(PEPROCESS proc, CHAR out[16])
{
    RtlZeroMemory(out, 16);
    PCHAR name = proc ? PsGetProcessImageFileName(proc) : NULL;
    if (!name) return;
    CoreStrCopyA(out, 16, name);
    CoreLowercaseA(out);
}

static LONG HiHostIndex(const CHAR lowerName[16])
{
    for (ULONG i = 0; i < ARRAYSIZE(kHosts); i++)
    {
        if (CoreStrCmpA(lowerName, g_HostNames[i]) == 0) return (LONG)i;
    }
    return -1;
}

static BOOLEAN HiEndsWithI(PCUNICODE_STRING s, const WCHAR *suffix)
{
    SIZE_T n = s->Length / sizeof(WCHAR);
    SIZE_T m = CoreStrLenW(suffix);
    if (!s->Buffer || m == 0 || n < m) return FALSE;

    UNICODE_STRING a, b;
    a.Buffer = s->Buffer + (n - m);
    a.Length = a.MaximumLength = (USHORT)(m * sizeof(WCHAR));
    RtlInitUnicodeString(&b, suffix);
    return RtlEqualUnicodeString(&a, &b, TRUE);
}

static VOID HiFillCaller(WIRE_HOOK_AUDIT *rec)
{
    PUNICODE_STRING name = NULL;
    if (NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &name)) && name && name->Buffer)
    {
        USHORT nb = min(name->Length, (USHORT)sizeof(rec->CallerImagePath));
        rec->CallerImagePathLen = nb;
        RtlCopyMemory(rec->CallerImagePath, name->Buffer, nb);
    }
    if (name) ExFreePool(name);
}

static VOID HiFillTargetName(WIRE_HOOK_AUDIT *rec, const CHAR lowerName[16])
{
    RtlCopyMemory(rec->TargetImageName, lowerName, min(CoreStrLenA(lowerName), sizeof(rec->TargetImageName) - 1));
}

static ULONG64 HiSystemTime(VOID)
{
    LARGE_INTEGER t;
    KeQuerySystemTimePrecise(&t);
    return (ULONG64)t.QuadPart;
}

// ---- thread start in non-image memory ------------------------------------

static NTSTATUS HiQueryThreadStart(PETHREAD thread, PVOID *outStart)
{
    *outStart = NULL;
    HANDLE h = NULL;
    NTSTATUS s = ObOpenObjectByPointer(thread, OBJ_KERNEL_HANDLE, NULL, THREAD_QUERY_INFORMATION,
                                       *PsThreadType, KernelMode, &h);
    if (!NT_SUCCESS(s)) return s;

    s = ZwQueryInformationThread(h, ThreadQuerySetWin32StartAddress, outStart, sizeof(*outStart), NULL);
    ZwClose(h);
    return s;
}

static NTSTATUS HiQueryRegion(PEPROCESS proc, PVOID address, PMEMORY_BASIC_INFORMATION mbi)
{
    HANDLE h = NULL;
    NTSTATUS s = ObOpenObjectByPointer(proc, OBJ_KERNEL_HANDLE, NULL, PROCESS_QUERY_INFORMATION,
                                       *PsProcessType, KernelMode, &h);
    if (!NT_SUCCESS(s)) return s;

    s = ZwQueryVirtualMemory(h, address, MemoryBasicInformation, mbi, sizeof(*mbi), NULL);
    ZwClose(h);
    return s;
}

static BOOLEAN HiIsExecutable(ULONG protect)
{
    return (protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

VOID HostIntegrityOnThreadCreate(HANDLE ProcessId, HANDLE ThreadId)
{
    if (!InterlockedCompareExchange(&g_Ready, 0, 0)) return;
    if (!HandlerGateAllowed(AC_H_HOSTINTG)) return;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;

    PEPROCESS proc = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &proc))) return;

    CHAR name[16];
    HiLowerImageName(proc, name);
    BOOLEAN isGame = GameIntegrityIsProtectedPid(ProcessId);
    BOOLEAN isExplorer = CoreStrCmpA(name, g_ExplorerName) == 0;
    if (!isGame && !isExplorer)
    {
        ObDereferenceObject(proc);
        return;
    }

    PETHREAD thread = NULL;
    PVOID start = NULL;
    MEMORY_BASIC_INFORMATION mbi;
    RtlZeroMemory(&mbi, sizeof(mbi));

    BOOLEAN suspect = FALSE;
    if (NT_SUCCESS(PsLookupThreadByThreadId(ThreadId, &thread)))
    {
        // the first thread of a process starts in the exe and is never the
        // interesting one; this only fires once the image is mapped anyway
        if (NT_SUCCESS(HiQueryThreadStart(thread, &start)) && start &&
            (ULONG_PTR)start < (ULONG_PTR)MmHighestUserAddress &&
            NT_SUCCESS(HiQueryRegion(proc, start, &mbi)))
        {
            suspect = mbi.State == MEM_COMMIT && mbi.Type != MEM_IMAGE && HiIsExecutable(mbi.Protect);
        }
        ObDereferenceObject(thread);
    }

    if (suspect)
    {
        HANDLE callerPid = PsGetCurrentProcessId();
        if (!HiDedupeHit(WIRE_HOOK_OP_PRIVATE_THREAD, ProcessId, callerPid))
        {
            WIRE_HOOK_AUDIT rec;
            RtlZeroMemory(&rec, sizeof(rec));
            rec.Operation = WIRE_HOOK_OP_PRIVATE_THREAD;
            rec.DecisionFlags = mbi.Type == MEM_PRIVATE ? WIRE_HOOK_FLAG_PRIVATE_EXEC : WIRE_HOOK_FLAG_MAPPED_EXEC;
            if (callerPid != ProcessId) rec.DecisionFlags |= WIRE_HOOK_FLAG_CROSS_PROC;
            rec.TargetProcessId = (ULONG64)(ULONG_PTR)ProcessId;
            rec.CallerProcessId = (ULONG64)(ULONG_PTR)callerPid;
            rec.CallerThreadId  = (ULONG64)(ULONG_PTR)ThreadId;
            rec.SuspectAddress  = (ULONG64)(ULONG_PTR)start;
            rec.SystemTime      = HiSystemTime();
            HiFillCaller(&rec);
            HiFillTargetName(&rec, name);

            (VOID)EventsReportHookAudit(&rec);
            (VOID)EventsEmitTrustSignal(AC_H_HOSTINTG, TRUST_SIGNAL_KIND_INTEGRITY,
                                        TRUST_SEVERITY_HIGH, TRUST_CONFIDENCE_HIGH,
                                        (ULONG64)(ULONG_PTR)start, rec.TargetProcessId);
        }
    }

    ObDereferenceObject(proc);
}

// ---- d3d stack inside a host process -------------------------------------

VOID HostIntegrityOnUserImageLoad(HANDLE ProcessId, PUNICODE_STRING FullImageName, PIMAGE_INFO ImageInfo)
{
    if (!InterlockedCompareExchange(&g_Ready, 0, 0)) return;
    if (!FullImageName || !FullImageName->Buffer || !ImageInfo) return;

    // native ntdll maps at the same base in every process for the whole boot
    if (!g_NtdllBase && HiEndsWithI(FullImageName, g_NtdllNative))
        InterlockedCompareExchangePointer(&g_NtdllBase, ImageInfo->ImageBase, NULL);

    if (!HandlerGateAllowed(AC_H_HOSTINTG)) return;

    LONG modIdx = -1;
    for (ULONG i = 0; i < ARRAYSIZE(kMods); i++)
    {
        if (HiEndsWithI(FullImageName, g_ModNames[i]))
        {
            modIdx = (LONG)i;
            break;
        }
    }
    if (modIdx < 0) return;

    PEPROCESS proc = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &proc))) return;

    CHAR name[16];
    HiLowerImageName(proc, name);
    ObDereferenceObject(proc);

    LONG hostIdx = HiHostIndex(name);
    if (hostIdx < 0) return;

    BOOLEAN legacy = kMods[modIdx].Tier == HI_MOD_LEGACY;
    if (!legacy && kHosts[hostIdx].Tier != HI_HOST_STRICT) return;
    if (HiDedupeHit(WIRE_HOOK_OP_HOST_D3D, ProcessId, (HANDLE)(ULONG_PTR)modIdx)) return;

    WIRE_HOOK_AUDIT rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.Operation = WIRE_HOOK_OP_HOST_D3D;
    rec.DecisionFlags = legacy ? WIRE_HOOK_FLAG_D3D_LEGACY : WIRE_HOOK_FLAG_D3D_MODERN;
    rec.TargetProcessId = (ULONG64)(ULONG_PTR)ProcessId;
    rec.CallerProcessId = (ULONG64)(ULONG_PTR)PsGetCurrentProcessId();
    rec.SuspectAddress  = (ULONG64)(ULONG_PTR)ImageInfo->ImageBase;
    rec.SystemTime      = HiSystemTime();
    HiFillCaller(&rec);
    HiFillTargetName(&rec, name);

    USHORT nb = min(FullImageName->Length, (USHORT)sizeof(rec.TargetImagePath));
    rec.TargetImagePathLen = nb;
    RtlCopyMemory(rec.TargetImagePath, FullImageName->Buffer, nb);

    (VOID)EventsReportHookAudit(&rec);
    (VOID)EventsEmitTrustSignal(AC_H_HOSTINTG, TRUST_SIGNAL_KIND_HEURISTIC,
                                legacy ? TRUST_SEVERITY_HIGH : TRUST_SEVERITY_MEDIUM,
                                legacy ? TRUST_CONFIDENCE_MEDIUM : TRUST_CONFIDENCE_LOW,
                                (ULONG64)modIdx, rec.TargetProcessId);
}

// ---- ntdll syscall stubs vs the file on disk ----------------------------

static ULONG HiRvaToOffset(PIMAGE_NT_HEADERS64 nt, ULONG rva, ULONG fileSize)
{
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; i++)
    {
        ULONG va = sec[i].VirtualAddress;
        ULONG sz = max(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
        if (rva >= va && rva < va + sz)
        {
            ULONG off = sec[i].PointerToRawData + (rva - va);
            return off < fileSize ? off : 0;
        }
    }
    return 0;
}

static BOOLEAN HiLooksLikeSyscallStub(const UCHAR *p)
{
    // mov r10, rcx ; mov eax, imm32
    return p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8;
}

static NTSTATUS HiReadFile(const WCHAR *path, PUCHAR *outBuf, ULONG *outSize)
{
    *outBuf = NULL;
    *outSize = 0;

    UNICODE_STRING us;
    RtlInitUnicodeString(&us, path);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE h = NULL;
    IO_STATUS_BLOCK iosb;
    NTSTATUS s = ZwCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                              FILE_SHARE_READ, FILE_OPEN,
                              FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(s)) return s;

    FILE_STANDARD_INFORMATION fsi;
    s = ZwQueryInformationFile(h, &iosb, &fsi, sizeof(fsi), FileStandardInformation);
    if (NT_SUCCESS(s) && (fsi.EndOfFile.QuadPart <= 0 || fsi.EndOfFile.QuadPart > HI_NTDLL_MAX_FILE))
        s = STATUS_FILE_TOO_LARGE;

    PUCHAR buf = NULL;
    ULONG size = NT_SUCCESS(s) ? (ULONG)fsi.EndOfFile.QuadPart : 0;
    if (NT_SUCCESS(s))
    {
        buf = (PUCHAR)ExAllocatePool2(POOL_FLAG_PAGED, size, CORE_AC_POOL_TAG_SCAN);
        if (!buf) s = STATUS_INSUFFICIENT_RESOURCES;
    }
    if (NT_SUCCESS(s))
    {
        LARGE_INTEGER off;
        off.QuadPart = 0;
        s = ZwReadFile(h, NULL, NULL, NULL, &iosb, buf, size, &off, NULL);
        if (NT_SUCCESS(s) && iosb.Information != size) s = STATUS_END_OF_FILE;
    }

    ZwClose(h);
    if (!NT_SUCCESS(s))
    {
        if (buf) ExFreePoolWithTag(buf, CORE_AC_POOL_TAG_SCAN);
        return s;
    }

    *outBuf = buf;
    *outSize = size;
    return STATUS_SUCCESS;
}

static NTSTATUS HiBuildStubTable(VOID)
{
    PUCHAR file = NULL;
    ULONG size = 0;
    NTSTATUS s = HiReadFile(g_NtdllFile, &file, &size);
    if (!NT_SUCCESS(s)) return s;

    HI_STUB *stubs = (HI_STUB *)CoreAlloc(sizeof(HI_STUB) * HI_MAX_STUBS, CORE_AC_POOL_TAG_SCAN);
    if (!stubs)
    {
        ExFreePoolWithTag(file, CORE_AC_POOL_TAG_SCAN);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(stubs, sizeof(HI_STUB) * HI_MAX_STUBS);

    ULONG count = 0;
    s = STATUS_INVALID_IMAGE_FORMAT;
    __try
    {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)file;
        if (size < sizeof(*dos) || dos->e_magic != IMAGE_DOS_SIGNATURE) __leave;
        if ((ULONG)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > size) __leave;
        PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(file + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) __leave;

        IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        ULONG expOff = HiRvaToOffset(nt, dir.VirtualAddress, size);
        if (!expOff || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > size) __leave;

        PIMAGE_EXPORT_DIRECTORY exp = (PIMAGE_EXPORT_DIRECTORY)(file + expOff);
        ULONG namesOff = HiRvaToOffset(nt, exp->AddressOfNames, size);
        ULONG ordsOff  = HiRvaToOffset(nt, exp->AddressOfNameOrdinals, size);
        ULONG funcsOff = HiRvaToOffset(nt, exp->AddressOfFunctions, size);
        if (!namesOff || !ordsOff || !funcsOff) __leave;
        if (namesOff + exp->NumberOfNames * sizeof(ULONG) > size ||
            ordsOff + exp->NumberOfNames * sizeof(USHORT) > size ||
            funcsOff + exp->NumberOfFunctions * sizeof(ULONG) > size) __leave;

        PULONG  names = (PULONG)(file + namesOff);
        PUSHORT ords  = (PUSHORT)(file + ordsOff);
        PULONG  funcs = (PULONG)(file + funcsOff);

        for (ULONG i = 0; i < exp->NumberOfNames && count < HI_MAX_STUBS; i++)
        {
            ULONG nameOff = HiRvaToOffset(nt, names[i], size);
            if (!nameOff || nameOff + 3 > size) continue;
            const CHAR *nm = (const CHAR *)(file + nameOff);
            // Zw* are the same stubs under a second name
            if (nm[0] != 'N' || nm[1] != 't') continue;

            USHORT ord = ords[i];
            if (ord >= exp->NumberOfFunctions) continue;
            ULONG rva = funcs[ord];
            ULONG codeOff = HiRvaToOffset(nt, rva, size);
            if (!codeOff || codeOff + HI_STUB_BYTES > size) continue;
            if (!HiLooksLikeSyscallStub(file + codeOff)) continue;

            stubs[count].Rva = rva;
            RtlCopyMemory(stubs[count].Bytes, file + codeOff, HI_STUB_BYTES);
            SIZE_T maxName = min((SIZE_T)(size - nameOff), (SIZE_T)HI_NAME_BYTES);
            CoreStrCopyA(stubs[count].Name, maxName, nm);
            count++;
        }
        s = count ? STATUS_SUCCESS : STATUS_NOT_FOUND;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        s = GetExceptionCode();
    }

    ExFreePoolWithTag(file, CORE_AC_POOL_TAG_SCAN);
    if (!NT_SUCCESS(s))
    {
        CoreFree(stubs, CORE_AC_POOL_TAG_SCAN);
        return s;
    }

    g_Stubs = stubs;
    g_StubCount = count;
    return STATUS_SUCCESS;
}

static BOOLEAN HiAlreadyReported(HANDLE pid)
{
    for (ULONG i = 0; i < HI_REPORTED_PIDS; i++)
        if (g_ReportedPids[i] == pid) return TRUE;
    g_ReportedPids[g_ReportedCursor++ % HI_REPORTED_PIDS] = pid;
    return FALSE;
}

static VOID HiCheckProcessStubs(HANDLE pid)
{
    PUCHAR base = (PUCHAR)g_NtdllBase;
    if (!base || !g_StubCount) return;

    PEPROCESS proc = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(pid, &proc))) return;
    // a wow64 process still carries the native ntdll at the shared base, but
    // a process mid-teardown may not; the __try covers both
    if (PsGetProcessExitStatus(proc) != STATUS_PENDING)
    {
        ObDereferenceObject(proc);
        return;
    }

    ULONG mismatches = 0;
    LONG firstIdx = -1;
    UCHAR firstBytes[HI_STUB_BYTES] = { 0 };

    KAPC_STATE apc;
    KeStackAttachProcess(proc, &apc);
    __try
    {
        for (ULONG i = 0; i < g_StubCount; i++)
        {
            UCHAR live[HI_STUB_BYTES];
            PUCHAR at = base + g_Stubs[i].Rva;
            ProbeForRead(at, HI_STUB_BYTES, 1);
            RtlCopyMemory(live, at, HI_STUB_BYTES);
            if (RtlCompareMemory(live, g_Stubs[i].Bytes, HI_STUB_BYTES) == HI_STUB_BYTES) continue;

            if (firstIdx < 0)
            {
                firstIdx = (LONG)i;
                RtlCopyMemory(firstBytes, live, HI_STUB_BYTES);
            }
            mismatches++;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        mismatches = 0;
    }
    KeUnstackDetachProcess(&apc);

    CHAR name[16];
    HiLowerImageName(proc, name);
    ObDereferenceObject(proc);

    if (!mismatches || firstIdx < 0) return;
    if (HiAlreadyReported(pid)) return;

    WIRE_HOOK_AUDIT rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.Operation = WIRE_HOOK_OP_NTDLL_STUB;
    rec.DecisionFlags = mismatches << 16;
    rec.TargetProcessId = (ULONG64)(ULONG_PTR)pid;
    rec.SuspectAddress = (ULONG64)(ULONG_PTR)(base + g_Stubs[firstIdx].Rva);
    rec.SystemTime = HiSystemTime();
    HiFillTargetName(&rec, name);

    // TargetImagePath carries the first patched export name, then its live bytes
    SIZE_T nameLen = CoreStrLenA(g_Stubs[firstIdx].Name);
    RtlCopyMemory(rec.TargetImagePath, g_Stubs[firstIdx].Name, nameLen);
    RtlCopyMemory(rec.TargetImagePath + nameLen + 1, firstBytes, HI_STUB_BYTES);
    rec.TargetImagePathLen = (USHORT)(nameLen + 1 + HI_STUB_BYTES);

    (VOID)EventsReportHookAudit(&rec);
    (VOID)EventsEmitTrustSignal(AC_H_NTDLLDIFF, TRUST_SIGNAL_KIND_INTEGRITY,
                                TRUST_SEVERITY_HIGH, TRUST_CONFIDENCE_MEDIUM,
                                mismatches, rec.TargetProcessId);
}

static VOID HiScanServiceHosts(VOID)
{
    ULONG size = 0x40000;
    PVOID buf = NULL;
    NTSTATUS s;
    for (ULONG attempt = 0; attempt < 4; attempt++)
    {
        buf = CoreAlloc(size, CORE_AC_POOL_TAG_SCAN);
        if (!buf) return;
        ULONG need = 0;
        s = ZwQuerySystemInformation(CORE_SysProcessInformation, buf, size, &need);
        if (NT_SUCCESS(s)) break;
        CoreFree(buf, CORE_AC_POOL_TAG_SCAN);
        buf = NULL;
        if (s != STATUS_INFO_LENGTH_MISMATCH) return;
        size = max(need + 0x4000, size * 2);
    }
    if (!buf) return;

    HANDLE pids[HI_SVCHOST_PER_POLL];
    ULONG picked = 0;
    ULONG seen = 0;
    WCHAR svchostW[16];
    for (ULONG i = 0; i < 16; i++) svchostW[i] = (WCHAR)(UCHAR)g_SvchostName[i];

    UNICODE_STRING target;
    RtlInitUnicodeString(&target, svchostW);

    // round-robin through the svchost instances so every one gets a turn
    // without paying for ~80 attaches on a single poll
    PCORE_SYSTEM_PROCESS_INFORMATION p = (PCORE_SYSTEM_PROCESS_INFORMATION)buf;
    for (;;)
    {
        if (p->ImageName.Buffer && RtlEqualUnicodeString(&p->ImageName, &target, TRUE))
        {
            if (seen >= g_SvchostCursor && picked < HI_SVCHOST_PER_POLL)
                pids[picked++] = p->UniqueProcessId;
            seen++;
        }
        if (!p->NextEntryOffset) break;
        p = (PCORE_SYSTEM_PROCESS_INFORMATION)((PUCHAR)p + p->NextEntryOffset);
    }
    CoreFree(buf, CORE_AC_POOL_TAG_SCAN);

    g_SvchostCursor = (picked < HI_SVCHOST_PER_POLL || g_SvchostCursor + picked >= seen) ? 0 : g_SvchostCursor + picked;

    for (ULONG i = 0; i < picked; i++) HiCheckProcessStubs(pids[i]);
}

static BOOLEAN HiFindNtdllCb(PUSERMOD_ITER_CB_CTX ctx, PVOID userCtx)
{
    // runs attached, under the walker's __try
    WCHAR name[16];
    USHORT chars = ctx->NameLen / sizeof(WCHAR);
    if (!ctx->NamePtr || chars == 0 || chars >= ARRAYSIZE(name)) return TRUE;
    ProbeForRead(ctx->NamePtr, ctx->NameLen, sizeof(WCHAR));
    RtlCopyMemory(name, ctx->NamePtr, ctx->NameLen);
    name[chars] = L'\0';

    // g_NtdllNative is "\system32\ntdll.dll"; the base name is its last component
    const WCHAR *leaf = g_NtdllNative + 10;
    if (CoreStrCmpiW(name, leaf) != 0) return TRUE;

    *(PVOID *)userCtx = ctx->OpaqueBase;
    return FALSE;
}

NTSTATUS HostIntegrityVerify(VOID)
{
    if (!InterlockedCompareExchange(&g_Ready, 0, 0)) return STATUS_DEVICE_NOT_READY;
    if (!HandlerGateAllowed(AC_H_NTDLLDIFF)) return STATUS_SUCCESS;

    BOOLEAN haveClient = InterlockedCompareExchange(&g_Core.SessionActive, 0, 0) && g_Core.SessionPid;
    if (!g_NtdllBase && haveClient)
    {
        // nothing has started since we loaded, so learn the base from the client
        PVOID base = NULL;
        if (NT_SUCCESS(UsermodWalkProcessModules((HANDLE)(ULONG_PTR)g_Core.SessionPid, HiFindNtdllCb, &base)) && base)
            InterlockedCompareExchangePointer(&g_NtdllBase, base, NULL);
    }
    if (!g_NtdllBase) return STATUS_SUCCESS;

    if (!g_Stubs && !g_StubsTried)
    {
        g_StubsTried = TRUE;
        NTSTATUS s = HiBuildStubTable();
        if (!NT_SUCCESS(s)) CORE_LOG("ntdll stub table failed: 0x%08X", s);
    }
    if (!g_Stubs) return STATUS_SUCCESS;

    if (haveClient)
        HiCheckProcessStubs((HANDLE)(ULONG_PTR)g_Core.SessionPid);

    HiScanServiceHosts();
    return STATUS_SUCCESS;
}

NTSTATUS HostIntegrityInit(VOID)
{
    if (InterlockedCompareExchange(&g_Ready, 0, 0)) return STATUS_SUCCESS;

    for (ULONG i = 0; i < ARRAYSIZE(kHosts); i++)
        CoreStrDecodeA(kHosts[i].Enc, kHosts[i].Len, kHosts[i].Seed, g_HostNames[i], ARRAYSIZE(g_HostNames[i]));
    for (ULONG i = 0; i < ARRAYSIZE(kMods); i++)
        CoreStrDecodeW(kMods[i].Enc, kMods[i].Len, kMods[i].Seed, g_ModNames[i], ARRAYSIZE(g_ModNames[i]));

    CoreStrDecodeA(kEncProcExplorer, sizeof(kEncProcExplorer), kSeedProcExplorer, g_ExplorerName, ARRAYSIZE(g_ExplorerName));
    CoreStrDecodeA(kEncProcSvchost, sizeof(kEncProcSvchost), kSeedProcSvchost, g_SvchostName, ARRAYSIZE(g_SvchostName));
    CoreStrDecodeW(kEncNtdllNative, sizeof(kEncNtdllNative), kSeedNtdllNative, g_NtdllNative, ARRAYSIZE(g_NtdllNative));
    CoreStrDecodeW(kEncNtdllFile, sizeof(kEncNtdllFile), kSeedNtdllFile, g_NtdllFile, ARRAYSIZE(g_NtdllFile));

    KeInitializeSpinLock(&g_DedupeLock);
    RtlZeroMemory(g_Dedupe, sizeof(g_Dedupe));
    RtlZeroMemory(g_ReportedPids, sizeof(g_ReportedPids));
    g_ReportedCursor = 0;
    g_SvchostCursor = 0;
    g_StubsTried = FALSE;

    InterlockedExchange(&g_Ready, 1);
    return STATUS_SUCCESS;
}

VOID HostIntegrityShutdown(VOID)
{
    InterlockedExchange(&g_Ready, 0);
    if (g_Stubs)
    {
        CoreFree(g_Stubs, CORE_AC_POOL_TAG_SCAN);
        g_Stubs = NULL;
        g_StubCount = 0;
    }
}
