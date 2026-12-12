#include "self_integrity.h"
#include "crypto.h"
#include "env_checks.h"
#include "events.h"
#include "anti_tamper.h"
#include "channels.h"
#include "wire_records.h"
#include "imports.h"

#define SI_MAX_SECTIONS     16
#define SI_MAX_RELOCS       4096
#define SI_MAX_HOLES        4

#pragma pack(push, 1)
typedef struct _SI_SECTION_ENTRY
{
    ULONG Rva;
    ULONG Size;
    UCHAR Digest[SELF_INTG_DIGEST_LEN];
} SI_SECTION_ENTRY;

typedef struct _SI_IMAGE_MSG
{
    UCHAR            Label[16];
    SI_SECTION_ENTRY Sections[SI_MAX_SECTIONS];
} SI_IMAGE_MSG;

typedef struct _SI_ATTEST_MSG
{
    UCHAR Label[16];
    UCHAR ImageHash[SELF_INTG_DIGEST_LEN];
    ULONG SafeBootMode;
    UCHAR KdAttached;
    UCHAR Reserved[3];
    ULONG TamperLatch;
} SI_ATTEST_MSG;
#pragma pack(pop)

typedef struct _SI_SECTION
{
    ULONG  Rva;
    ULONG  Size;
    PUCHAR Baseline;
    UCHAR  BaselineDigest[SELF_INTG_DIGEST_LEN];
} SI_SECTION;

typedef struct _SI_HOLE
{
    ULONG Rva;
    ULONG Size;
} SI_HOLE;

static const UCHAR g_ImageLabel[16]  = { 'c','o','r','e','a','c','-','s','e','l','f','-','v','1',0,0 };
static const UCHAR g_AttestLabel[16] = { 'c','o','r','e','a','c','-','a','t','t','e','s','t','-','v','1' };

static SI_SECTION    g_Sections[SI_MAX_SECTIONS];
static ULONG         g_SectionCount = 0;
static PULONG        g_Relocs = NULL;
static ULONG         g_RelocCount = 0;
static ULONG_PTR     g_ImageBase = 0;
static ULONG         g_LayoutFlags = 0;
static SI_HOLE       g_Holes[SI_MAX_HOLES];
static ULONG         g_HoleCount = 0;
static PULONG64      g_IatBaseline = NULL;
static ULONG         g_IatRva = 0;
static ULONG         g_IatEntries = 0;
static UCHAR         g_BaselineHash[SELF_INTG_DIGEST_LEN];
static UCHAR         g_LastReportedHash[SELF_INTG_DIGEST_LEN];
static BOOLEAN       g_BaselineValid = FALSE;
static FAST_MUTEX    g_Lock;
static volatile LONG g_LayoutReady = 0;

static BOOLEAN RangeIsMapped(const VOID *p, SIZE_T len)
{
    ULONG_PTR cur = (ULONG_PTR)PAGE_ALIGN(p);
    ULONG_PTR end = (ULONG_PTR)p + len;
    for (; cur < end; cur += PAGE_SIZE)
        if (!MmIsAddressValid((PVOID)cur)) return FALSE;
    return TRUE;
}

static LONG SectionForRva(ULONG rva, ULONG width)
{
    for (ULONG i = 0; i < g_SectionCount; i++)
    {
        if (rva >= g_Sections[i].Rva && (ULONG64)rva + width <= (ULONG64)g_Sections[i].Rva + g_Sections[i].Size)
            return (LONG)i;
    }
    return -1;
}

// collects every DIR64 fixup that lands in a hashed section. x64 code is
// almost entirely rip-relative so this is usually empty, but a single
// absolute address in .text would otherwise make the hash base-dependent
// and unverifiable against the build.
static VOID CaptureRelocs(PUCHAR base, PIMAGE_NT_HEADERS nt)
{
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (dir.VirtualAddress == 0 || dir.Size == 0)
    {
        g_LayoutFlags |= SELF_INTG_FLAG_NO_RELOC_DIR;
        return;
    }

    PUCHAR start = base + dir.VirtualAddress;
    if (!RangeIsMapped(start, dir.Size))
    {
        g_LayoutFlags |= SELF_INTG_FLAG_NO_RELOC_DIR;
        return;
    }

    PULONG relocs = (PULONG)CoreAlloc(SI_MAX_RELOCS * sizeof(ULONG), CORE_AC_POOL_TAG_INTG);
    if (!relocs)
    {
        g_LayoutFlags |= SELF_INTG_FLAG_LAYOUT_FAILED;
        return;
    }

    ULONG count = 0;
    PUCHAR cur = start;
    PUCHAR end = start + dir.Size;

    while (cur + sizeof(IMAGE_BASE_RELOCATION) <= end)
    {
        PIMAGE_BASE_RELOCATION block = (PIMAGE_BASE_RELOCATION)cur;
        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || cur + block->SizeOfBlock > end) break;

        ULONG   entries = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(USHORT);
        PUSHORT e = (PUSHORT)(block + 1);

        for (ULONG i = 0; i < entries; i++)
        {
            USHORT type = (USHORT)(e[i] >> 12);
            ULONG  rva  = block->VirtualAddress + (e[i] & 0xFFF);

            if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
            if (SectionForRva(rva, 1) < 0) continue;

            if (type != IMAGE_REL_BASED_DIR64)
            {
                g_LayoutFlags |= SELF_INTG_FLAG_ODD_RELOC;
                continue;
            }
            if (count >= SI_MAX_RELOCS)
            {
                g_LayoutFlags |= SELF_INTG_FLAG_RELOC_OVERFLOW;
                continue;
            }
            relocs[count++] = rva;
        }

        cur += block->SizeOfBlock;
    }

    g_Relocs = relocs;
    g_RelocCount = count;
}

static VOID AddHole(ULONG rva, ULONG size)
{
    if (size == 0) return;
    if (g_HoleCount >= SI_MAX_HOLES)
    {
        g_LayoutFlags |= SELF_INTG_FLAG_LAYOUT_FAILED;
        return;
    }
    g_Holes[g_HoleCount].Rva  = rva;
    g_Holes[g_HoleCount].Size = size;
    g_HoleCount++;
}

// the loader writes into .rdata after mapping: the iat gets resolved imports
// and the cfg check/dispatch slots get the kernel's guard routines. none of
// that is knowable from the file, so those bytes are zeroed in the snapshot
// and the iat is held against its own load-time copy instead.
static VOID CaptureHoles(PUCHAR base, PIMAGE_NT_HEADERS nt)
{
    g_HoleCount = 0;

    IMAGE_DATA_DIRECTORY iat = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    if (iat.VirtualAddress && iat.Size)
    {
        AddHole(iat.VirtualAddress, iat.Size);
        g_IatRva = iat.VirtualAddress;
        g_IatEntries = iat.Size / sizeof(ULONG64);
    }

    IMAGE_DATA_DIRECTORY lc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (lc.VirtualAddress == 0 || lc.Size < sizeof(ULONG)) return;

    PIMAGE_LOAD_CONFIG_DIRECTORY64 cfg = (PIMAGE_LOAD_CONFIG_DIRECTORY64)(base + lc.VirtualAddress);
    if (!RangeIsMapped(cfg, sizeof(ULONG))) return;

    ULONG need = FIELD_OFFSET(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFDispatchFunctionPointer) + sizeof(ULONG64);
    if (cfg->Size < need || !RangeIsMapped(cfg, need)) return;

    ULONG64 slots[2] = { cfg->GuardCFCheckFunctionPointer, cfg->GuardCFDispatchFunctionPointer };
    for (ULONG i = 0; i < ARRAYSIZE(slots); i++)
    {
        if (slots[i] < (ULONG64)base) continue;
        ULONG64 rva = slots[i] - (ULONG64)base;
        if (rva >= nt->OptionalHeader.SizeOfImage) continue;
        AddHole((ULONG)rva, sizeof(ULONG64));
    }
}

static VOID CaptureIat(PUCHAR base)
{
    if (g_IatEntries == 0) return;

    PULONG64 live = (PULONG64)(base + g_IatRva);
    if (!RangeIsMapped(live, g_IatEntries * sizeof(ULONG64)))
    {
        g_IatEntries = 0;
        return;
    }

    g_IatBaseline = (PULONG64)CoreAlloc(g_IatEntries * sizeof(ULONG64), CORE_AC_POOL_TAG_INTG);
    if (!g_IatBaseline)
    {
        g_IatEntries = 0;
        g_LayoutFlags |= SELF_INTG_FLAG_LAYOUT_FAILED;
        return;
    }
    RtlCopyMemory(g_IatBaseline, live, g_IatEntries * sizeof(ULONG64));
}

// first iat slot that moved since load, or (ULONG)-1. a slot that still
// matches but points outside every loaded image counts too: it means the
// baseline was taken after someone got there first.
static ULONG FindIatDrift(PULONG64 observedOut)
{
    if (!g_IatBaseline) return (ULONG)-1;

    volatile ULONG64 *live = (volatile ULONG64 *)(g_ImageBase + g_IatRva);
    for (ULONG i = 0; i < g_IatEntries; i++)
    {
        ULONG64 v = live[i];
        PVOID owner = NULL;
        if (v != g_IatBaseline[i] || (v && !RtlPcToFileHeader((PVOID)v, &owner)))
        {
            *observedOut = v;
            return i;
        }
    }
    return (ULONG)-1;
}

NTSTATUS SelfIntegrityCaptureLayout(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    ExInitializeFastMutex(&g_Lock);
    RtlZeroMemory(g_Sections, sizeof(g_Sections));
    g_SectionCount = 0;
    g_LayoutFlags = 0;

    g_ImageBase = g_Core.DriverStart;
    PUCHAR base = (PUCHAR)g_ImageBase;
    if (!base)
    {
        g_LayoutFlags |= SELF_INTG_FLAG_LAYOUT_FAILED;
        return STATUS_NOT_FOUND;
    }

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) goto bad;

    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) goto bad;

    // read-only data goes in too: the backend pubkey, the encoded strings,
    // the import hash tables and the byovd blob all live in .rdata, and one
    // dma write there flips a verdict without touching a byte of code.
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections && g_SectionCount < SI_MAX_SECTIONS; i++)
    {
        ULONG ch = sec[i].Characteristics;
        BOOLEAN code   = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
        BOOLEAN roData = (ch & IMAGE_SCN_MEM_READ) && !(ch & IMAGE_SCN_MEM_WRITE);
        if (!code && !roData) continue;
        // INIT and friends are freed after DriverEntry
        if (ch & IMAGE_SCN_MEM_DISCARDABLE) continue;
        if (sec[i].Misc.VirtualSize == 0) continue;

        g_Sections[g_SectionCount].Rva  = sec[i].VirtualAddress;
        g_Sections[g_SectionCount].Size = sec[i].Misc.VirtualSize;
        g_SectionCount++;
    }
    if (g_SectionCount == 0) goto bad;

    CaptureRelocs(base, nt);
    CaptureHoles(base, nt);
    CaptureIat(base);

    InterlockedExchange(&g_LayoutReady, 1);
    return STATUS_SUCCESS;

bad:
    g_LayoutFlags |= SELF_INTG_FLAG_LAYOUT_FAILED;
    return STATUS_INVALID_IMAGE_FORMAT;
}

// copies the section and rewrites every fixup back to an rva, which is what
// tools/self_hash.py produces from the file (value - preferred base). the
// result is independent of where the loader put us.
static VOID SnapshotSection(ULONG idx, PUCHAR outBuf)
{
    const SI_SECTION *s = &g_Sections[idx];
    RtlCopyMemory(outBuf, (PUCHAR)g_ImageBase + s->Rva, s->Size);

    for (ULONG r = 0; r < g_RelocCount; r++)
    {
        ULONG rva = g_Relocs[r];
        if (rva < s->Rva || (ULONG64)rva + sizeof(ULONG64) > (ULONG64)s->Rva + s->Size) continue;

        PULONG64 slot = (PULONG64)(outBuf + (rva - s->Rva));
        *slot -= (ULONG64)g_ImageBase;
    }

    for (ULONG h = 0; h < g_HoleCount; h++)
    {
        ULONG64 lo = max((ULONG64)g_Holes[h].Rva, (ULONG64)s->Rva);
        ULONG64 hi = min((ULONG64)g_Holes[h].Rva + g_Holes[h].Size, (ULONG64)s->Rva + s->Size);
        if (lo < hi) RtlZeroMemory(outBuf + (lo - s->Rva), (SIZE_T)(hi - lo));
    }
}

// hashes every tracked section. when baselineCompare is set it also finds
// the first drifted section/offset against the stored baseline copy.
static NTSTATUS HashImage(UCHAR outHash[SELF_INTG_DIGEST_LEN], PWIRE_SELF_INTEGRITY driftOut, BOOLEAN captureBaseline)
{
    SI_IMAGE_MSG msg;
    RtlZeroMemory(&msg, sizeof(msg));
    RtlCopyMemory(msg.Label, g_ImageLabel, sizeof(msg.Label));

    NTSTATUS status = STATUS_SUCCESS;

    for (ULONG i = 0; i < g_SectionCount; i++)
    {
        SI_SECTION *s = &g_Sections[i];

        PUCHAR buf = (PUCHAR)CoreAlloc(s->Size, CORE_AC_POOL_TAG_INTG);
        if (!buf) return STATUS_INSUFFICIENT_RESOURCES;

        SnapshotSection(i, buf);

        msg.Sections[i].Rva  = s->Rva;
        msg.Sections[i].Size = s->Size;
        status = CryptoSha256(buf, s->Size, msg.Sections[i].Digest);
        if (!NT_SUCCESS(status))
        {
            CoreFree(buf, CORE_AC_POOL_TAG_INTG);
            return status;
        }

        if (captureBaseline)
        {
            RtlCopyMemory(s->BaselineDigest, msg.Sections[i].Digest, SELF_INTG_DIGEST_LEN);
            if (s->Baseline) CoreFree(s->Baseline, CORE_AC_POOL_TAG_INTG);
            s->Baseline = buf;
            continue;
        }

        if (driftOut && !(driftOut->Flags & SELF_INTG_FLAG_DRIFT) && s->Baseline &&
            RtlCompareMemory(s->BaselineDigest, msg.Sections[i].Digest, SELF_INTG_DIGEST_LEN) != SELF_INTG_DIGEST_LEN)
        {
            SIZE_T same = RtlCompareMemory(s->Baseline, buf, s->Size);
            ULONG  take = (ULONG)min((SIZE_T)sizeof(driftOut->DriftBytes), s->Size - same);

            driftOut->Flags       |= SELF_INTG_FLAG_DRIFT;
            driftOut->DriftSection = i;
            driftOut->DriftOffset  = (ULONG)same;
            RtlCopyMemory(driftOut->DriftBytes, buf + same, take);
        }

        CoreFree(buf, CORE_AC_POOL_TAG_INTG);
    }

    return CryptoSha256(&msg, (ULONG)(FIELD_OFFSET(SI_IMAGE_MSG, Sections) + g_SectionCount * sizeof(SI_SECTION_ENTRY)), outHash);
}

NTSTATUS SelfIntegrityBaseline(VOID)
{
    if (!InterlockedCompareExchange(&g_LayoutReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    ExAcquireFastMutex(&g_Lock);
    NTSTATUS s = HashImage(g_BaselineHash, NULL, TRUE);
    g_BaselineValid = NT_SUCCESS(s);
    if (g_BaselineValid) RtlCopyMemory(g_LastReportedHash, g_BaselineHash, SELF_INTG_DIGEST_LEN);
    ExReleaseFastMutex(&g_Lock);
    return s;
}

static VOID BuildAttest(const UCHAR imageHash[SELF_INTG_DIGEST_LEN], UCHAR outDigest[SELF_INTG_DIGEST_LEN])
{
    SI_ATTEST_MSG msg;
    RtlZeroMemory(&msg, sizeof(msg));
    RtlCopyMemory(msg.Label, g_AttestLabel, sizeof(msg.Label));
    RtlCopyMemory(msg.ImageHash, imageHash, SELF_INTG_DIGEST_LEN);

    // no branches on any of these. the raw readings go into the digest and
    // the backend holds the only copy of what "clean" hashes to. ~0 for an
    // unresolvable safe-boot export keeps that case from ever matching.
    PULONG safeBoot = EnvSafeBootModePtr();
    msg.SafeBootMode = safeBoot ? *safeBoot : 0xFFFFFFFFu;
    msg.KdAttached   = (UCHAR)((*KdDebuggerEnabled & 1) & ((*KdDebuggerNotPresent & 1) ^ 1));
    msg.TamperLatch  = AcTamperLatchValue();

    if (!NT_SUCCESS(CryptoSha256(&msg, sizeof(msg), outDigest)))
        RtlZeroMemory(outDigest, SELF_INTG_DIGEST_LEN);
}

VOID SelfIntegrityComputeAttest(UCHAR outDigest[SELF_INTG_DIGEST_LEN])
{
    RtlZeroMemory(outDigest, SELF_INTG_DIGEST_LEN);
    if (!InterlockedCompareExchange(&g_LayoutReady, 0, 0)) return;

    UCHAR imageHash[SELF_INTG_DIGEST_LEN];
    RtlZeroMemory(imageHash, sizeof(imageHash));

    ExAcquireFastMutex(&g_Lock);
    (VOID)HashImage(imageHash, NULL, FALSE);
    ExReleaseFastMutex(&g_Lock);

    BuildAttest(imageHash, outDigest);
}

NTSTATUS SelfIntegrityVerify(VOID)
{
    if (!InterlockedCompareExchange(&g_LayoutReady, 0, 0)) return STATUS_DEVICE_NOT_READY;

    WIRE_SELF_INTEGRITY rep;
    RtlZeroMemory(&rep, sizeof(rep));
    rep.Flags        = g_LayoutFlags;
    rep.SectionCount = g_SectionCount;
    rep.RelocCount   = g_RelocCount;
    rep.DriftSection = (ULONG)-1;

    BOOLEAN freshDrift  = FALSE;
    ULONG64 iatObserved = 0;

    ExAcquireFastMutex(&g_Lock);
    NTSTATUS s = HashImage(rep.ImageHash, &rep, FALSE);
    if (NT_SUCCESS(s) && g_BaselineValid)
    {
        RtlCopyMemory(rep.BaselineHash, g_BaselineHash, SELF_INTG_DIGEST_LEN);

        if ((rep.Flags & SELF_INTG_FLAG_DRIFT) &&
            RtlCompareMemory(g_LastReportedHash, rep.ImageHash, SELF_INTG_DIGEST_LEN) != SELF_INTG_DIGEST_LEN)
        {
            RtlCopyMemory(g_LastReportedHash, rep.ImageHash, SELF_INTG_DIGEST_LEN);
            freshDrift = TRUE;
        }
    }
    rep.IatDriftEntry = FindIatDrift(&iatObserved);
    ExReleaseFastMutex(&g_Lock);

    if (rep.IatDriftEntry != (ULONG)-1) rep.Flags |= SELF_INTG_FLAG_IAT_DRIFT;

    if (!NT_SUCCESS(s)) return s;

    BuildAttest(rep.ImageHash, rep.AttestDigest);

    if (freshDrift)
    {
        AcTamperOnViolation(AC_TAMPER_REASON_SELF_TEXT,
                            (PVOID)(g_ImageBase + g_Sections[rep.DriftSection].Rva + rep.DriftOffset));
    }
    if ((rep.Flags & SELF_INTG_FLAG_IAT_DRIFT) && !AcTamperLatchHas(AC_TAMPER_REASON_SELF_IAT))
    {
        AcTamperOnViolation(AC_TAMPER_REASON_SELF_IAT, (PVOID)iatObserved);
    }

    return ChannelEnqueueRecord(WIRE_REC_SELF_INTEGRITY, &rep, sizeof(rep));
}

VOID SelfIntegrityShutdown(VOID)
{
    InterlockedExchange(&g_LayoutReady, 0);

    ExAcquireFastMutex(&g_Lock);
    for (ULONG i = 0; i < g_SectionCount; i++)
    {
        if (g_Sections[i].Baseline)
        {
            CoreFree(g_Sections[i].Baseline, CORE_AC_POOL_TAG_INTG);
            g_Sections[i].Baseline = NULL;
        }
    }
    if (g_Relocs)
    {
        CoreFree(g_Relocs, CORE_AC_POOL_TAG_INTG);
        g_Relocs = NULL;
    }
    if (g_IatBaseline)
    {
        CoreFree(g_IatBaseline, CORE_AC_POOL_TAG_INTG);
        g_IatBaseline = NULL;
    }
    g_IatEntries = 0;
    g_RelocCount = 0;
    g_BaselineValid = FALSE;
    ExReleaseFastMutex(&g_Lock);
}
