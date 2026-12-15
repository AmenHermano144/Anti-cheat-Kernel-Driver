#include "game_integrity.h"
#include "crypto.h"
#include "channels.h"
#include "wire_records.h"
#include "strings.h"
#include "events.h"
#include "pml4_scan.h"
#include "imports.h"

#define GI_HASH_CI_DLL                  0xAB211B84B9B4185BULL
#define GI_HASH_CiValidateFileObject    0x8FA8FE46F647D23EULL
#define GI_HASH_CiFreePolicyInfo        0xC25962B70EEEDED9ULL

#define GI_CI_DIGEST_BYTES              64

typedef struct _CI_POLICY_INFO
{
    ULONG         StructSize;
    NTSTATUS      VerificationStatus;
    ULONG         Flags;
    PVOID         CertChainInfo;
    LARGE_INTEGER RevocationTime;
    LARGE_INTEGER NotBeforeTime;
    LARGE_INTEGER NotAfterTime;
} CI_POLICY_INFO, *PCI_POLICY_INFO;

// ci.dll layout since 1803: two policy infos (signer, timestamp authority),
// the signing time and an out digest the caller has to provide room for
typedef NTSTATUS (NTAPI *CI_VALIDATE_FILE_OBJECT_FN)(
    PFILE_OBJECT    FileObject,
    LONG            Reserved1,
    LONG            Reserved2,
    PCI_POLICY_INFO SignerPolicy,
    PCI_POLICY_INFO TimestampPolicy,
    PLARGE_INTEGER  SigningTime,
    PUCHAR          DigestBuffer,
    PLONG           DigestSize,
    PLONG           DigestAlgorithm);

typedef PVOID (NTAPI *CI_FREE_POLICY_INFO_FN)(PCI_POLICY_INFO PolicyInfo);

typedef struct _CI_VALIDATE_FILE_OBJECT_SIG
{
    CI_VALIDATE_FILE_OBJECT_FN CiValidateFileObject;
    CI_FREE_POLICY_INFO_FN     CiFreePolicyInfo;
} CI_VALIDATE_FILE_OBJECT_SIG, *PCI_VALIDATE_FILE_OBJECT_SIG;

typedef struct _GAME_PROTECTED_ENTRY
{
    volatile LONG   InUse;
    HANDLE          Pid;
    USHORT          DirLen;
    WCHAR           ImageDir[GAME_INTG_PATH_WCHARS];
} GAME_PROTECTED_ENTRY, *PGAME_PROTECTED_ENTRY;

static CI_VALIDATE_FILE_OBJECT_SIG g_CiShim;
static GAME_PROTECTED_ENTRY        g_Protected[GAME_INTG_MAX_PROTECTED];
static KSPIN_LOCK                  g_ProtectedLock;
static volatile LONG               g_ProtectedInit = 0;

static VOID EnsureProtectedInit(VOID)
{
    if (InterlockedCompareExchange(&g_ProtectedInit, 1, 0) == 0)
    {
        KeInitializeSpinLock(&g_ProtectedLock);
        RtlZeroMemory(g_Protected, sizeof(g_Protected));
    }
}

NTSTATUS GameIntegrityInit(VOID)
{
    EnsureProtectedInit();
    RtlZeroMemory(&g_CiShim, sizeof(g_CiShim));

    // MmGetSystemRoutineAddress only searches nt and hal, so the ci exports
    // have to come straight out of ci.dll's export table
    PVOID ciBase = NULL;
    if (!NT_SUCCESS(AcImportsFindModule(GI_HASH_CI_DLL, &ciBase, NULL)) || !ciBase)
        return STATUS_SUCCESS;

    PVOID validate = AcImportsResolveExportByHash(ciBase, GI_HASH_CiValidateFileObject);
    PVOID freeInfo = AcImportsResolveExportByHash(ciBase, GI_HASH_CiFreePolicyInfo);
    if (!validate || !freeInfo)
    {
        CORE_LOG("ci exports missing: validate=%p free=%p", validate, freeInfo);
        return STATUS_SUCCESS;
    }

    g_CiShim.CiFreePolicyInfo = (CI_FREE_POLICY_INFO_FN)freeInfo;
    g_CiShim.CiValidateFileObject = (CI_VALIDATE_FILE_OBJECT_FN)validate;
    return STATUS_SUCCESS;
}

// catalog-signed os binaries carry no embedded signature and always fail
// CiValidateFileObject, so only images outside the windows tree are checked
static BOOLEAN PathUnderWindowsDir(PUNICODE_STRING path)
{
    static const WCHAR kWin[] = L"\\windows\\";
    const SIZE_T nLen = ARRAYSIZE(kWin) - 1;
    SIZE_T wlen = path->Length / sizeof(WCHAR);
    if (wlen < nLen) return FALSE;

    for (SIZE_T i = 0; i + nLen <= wlen; i++)
    {
        SIZE_T j = 0;
        for (; j < nLen; j++)
        {
            WCHAR c = path->Buffer[i + j];
            if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + 32);
            if (c != kWin[j]) break;
        }
        if (j == nLen) return TRUE;
    }
    return FALSE;
}

static NTSTATUS ValidateImageSignature(PFILE_OBJECT fileObject)
{
    CI_POLICY_INFO signer;
    CI_POLICY_INFO timestamp;
    LARGE_INTEGER  signingTime;
    UCHAR          digest[GI_CI_DIGEST_BYTES];
    LONG           digestSize = sizeof(digest);
    LONG           digestAlg = 0;

    RtlZeroMemory(&signer, sizeof(signer));
    RtlZeroMemory(&timestamp, sizeof(timestamp));
    signingTime.QuadPart = 0;

    NTSTATUS vs;
    __try
    {
        vs = g_CiShim.CiValidateFileObject(fileObject, 0, 0, &signer, &timestamp,
                                           &signingTime, digest, &digestSize, &digestAlg);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        vs = GetExceptionCode();
    }

    __try
    {
        g_CiShim.CiFreePolicyInfo(&signer);
        g_CiShim.CiFreePolicyInfo(&timestamp);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }

    return vs;
}

VOID GameIntegrityShutdown(VOID)
{
    if (!InterlockedCompareExchange(&g_ProtectedInit, 0, 0)) return;

    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedLock, &irql);
    RtlZeroMemory(g_Protected, sizeof(g_Protected));
    KeReleaseSpinLock(&g_ProtectedLock, irql);
}

BOOLEAN GameIntegrityVerifyPeHeader(const UCHAR *imageBase, SIZE_T imageSize)
{
    if (!imageBase || imageSize < 0x400) return FALSE;

    __try
    {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)imageBase;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
        LONG off = dos->e_lfanew;
        if (off < 0 || (SIZE_T)off + sizeof(IMAGE_NT_HEADERS64) > imageSize) return FALSE;

        PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(imageBase + off);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
        if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 &&
            nt->FileHeader.Machine != IMAGE_FILE_MACHINE_I386) return FALSE;

        return TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return FALSE;
    }
}

static BOOLEAN PathMatchesWatchedProcess(PUNICODE_STRING fullImageName)
{
    if (!fullImageName || !fullImageName->Buffer) return FALSE;
    SIZE_T wlen = fullImageName->Length / sizeof(WCHAR);
    return ChannelBlobEqualsW(CHANNEL_BLOB_PROCESS, fullImageName->Buffer, wlen);
}

static USHORT ExtractImageDirectory(PUNICODE_STRING fullImageName,
                                    WCHAR *outDir, SIZE_T outCapWchars)
{
    if (!fullImageName || !fullImageName->Buffer || outCapWchars == 0) return 0;

    SIZE_T wlen = fullImageName->Length / sizeof(WCHAR);
    const WCHAR *buf = fullImageName->Buffer;
    SIZE_T lastSep = 0;
    BOOLEAN found = FALSE;
    for (SIZE_T i = 0; i < wlen; i++)
    {
        if (buf[i] == L'\\' || buf[i] == L'/')
        {
            lastSep = i;
            found = TRUE;
        }
    }
    if (!found) return 0;

    SIZE_T copyLen = lastSep + 1;
    if (copyLen > outCapWchars - 1) copyLen = outCapWchars - 1;
    for (SIZE_T i = 0; i < copyLen; i++) outDir[i] = buf[i];
    outDir[copyLen] = 0;
    return (USHORT)copyLen;
}

static VOID RegisterProtectedPid(HANDLE pid, PUNICODE_STRING fullImageName)
{
    EnsureProtectedInit();

    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedLock, &irql);

    LONG slot = -1;
    for (ULONG i = 0; i < GAME_INTG_MAX_PROTECTED; i++)
    {
        if (g_Protected[i].InUse && g_Protected[i].Pid == pid) { slot = (LONG)i; break; }
    }
    if (slot < 0)
    {
        for (ULONG i = 0; i < GAME_INTG_MAX_PROTECTED; i++)
        {
            if (!g_Protected[i].InUse) { slot = (LONG)i; break; }
        }
    }
    if (slot < 0)
    {
        KeReleaseSpinLock(&g_ProtectedLock, irql);
        return;
    }

    PGAME_PROTECTED_ENTRY e = &g_Protected[slot];
    RtlZeroMemory(e, sizeof(*e));
    e->Pid = pid;
    e->DirLen = ExtractImageDirectory(fullImageName, e->ImageDir, GAME_INTG_PATH_WCHARS);
    InterlockedExchange(&e->InUse, 1);

    KeReleaseSpinLock(&g_ProtectedLock, irql);
}

BOOLEAN GameIntegrityIsProtectedPid(HANDLE pid)
{
    if (!pid) return FALSE;
    if (!InterlockedCompareExchange(&g_ProtectedInit, 0, 0)) return FALSE;

    BOOLEAN hit = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedLock, &irql);
    for (ULONG i = 0; i < GAME_INTG_MAX_PROTECTED; i++)
    {
        if (g_Protected[i].InUse && g_Protected[i].Pid == pid) { hit = TRUE; break; }
    }
    KeReleaseSpinLock(&g_ProtectedLock, irql);
    return hit;
}

BOOLEAN GameIntegrityHasProtected(VOID)
{
    if (!InterlockedCompareExchange(&g_ProtectedInit, 0, 0)) return FALSE;

    BOOLEAN any = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedLock, &irql);
    for (ULONG i = 0; i < GAME_INTG_MAX_PROTECTED; i++)
    {
        if (g_Protected[i].InUse) { any = TRUE; break; }
    }
    KeReleaseSpinLock(&g_ProtectedLock, irql);
    return any;
}

VOID GameIntegrityOnProcessExit(HANDLE pid)
{
    if (!pid) return;
    if (!InterlockedCompareExchange(&g_ProtectedInit, 0, 0)) return;

    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedLock, &irql);
    for (ULONG i = 0; i < GAME_INTG_MAX_PROTECTED; i++)
    {
        if (g_Protected[i].InUse && g_Protected[i].Pid == pid)
        {
            RtlZeroMemory(&g_Protected[i], sizeof(g_Protected[i]));
            break;
        }
    }
    KeReleaseSpinLock(&g_ProtectedLock, irql);
}

BOOLEAN GameIntegrityGetProtectedImageDir(HANDLE pid, WCHAR *outDir, SIZE_T outCapWchars)
{
    if (!pid || !outDir || outCapWchars == 0) return FALSE;
    if (!InterlockedCompareExchange(&g_ProtectedInit, 0, 0)) return FALSE;

    BOOLEAN hit = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_ProtectedLock, &irql);
    for (ULONG i = 0; i < GAME_INTG_MAX_PROTECTED; i++)
    {
        if (g_Protected[i].InUse && g_Protected[i].Pid == pid)
        {
            USHORT dl = g_Protected[i].DirLen;
            if (dl > outCapWchars - 1) dl = (USHORT)(outCapWchars - 1);
            for (USHORT j = 0; j < dl; j++) outDir[j] = g_Protected[i].ImageDir[j];
            outDir[dl] = 0;
            hit = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_ProtectedLock, irql);
    return hit;
}

NTSTATUS GameIntegrityOnUserImageLoad(HANDLE ProcessId, PUNICODE_STRING FullImageName, PIMAGE_INFO ImageInfo)
{
    if (!FullImageName || !ImageInfo) return STATUS_SUCCESS;

    WIRE_IMAGE_LOAD rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ProcessId = (ULONG64)(ULONG_PTR)ProcessId;
    rec.ImageBase = (ULONG64)ImageInfo->ImageBase;
    rec.ImageSize = (ULONG)ImageInfo->ImageSize;
    rec.SystemImage = (UCHAR)(ImageInfo->SystemModeImage ? 1 : 0);

    USHORT nb = FullImageName->Length;
    if (nb > sizeof(rec.ImagePath)) nb = sizeof(rec.ImagePath);
    rec.ImagePathLen = nb;
    RtlCopyMemory(rec.ImagePath, FullImageName->Buffer, nb);
    (VOID)ChannelEnqueueRecord(WIRE_REC_IMAGE_LOAD, &rec, sizeof(rec));

    // hashing every dll of every process system-wide would stall image loads
    // for nothing; only the protected game's own images are worth the cost
    BOOLEAN isGameImage = PathMatchesWatchedProcess(FullImageName);
    BOOLEAN inGame = isGameImage || GameIntegrityIsProtectedPid(ProcessId);

    if (inGame && ImageInfo->ExtendedInfoPresent && g_CiShim.CiValidateFileObject &&
        !PathUnderWindowsDir(FullImageName))
    {
        PIMAGE_INFO_EX ex = CONTAINING_RECORD(ImageInfo, IMAGE_INFO_EX, ImageInfo);
        if (ex->FileObject)
        {
            NTSTATUS vs = ValidateImageSignature(ex->FileObject);
            if (!NT_SUCCESS(vs))
            {
                (VOID)EventsReportSignatureReject(ProcessId, (ULONG64)ImageInfo->ImageBase,
                                                  vs, FullImageName->Buffer, nb);
            }
        }
    }

    if (isGameImage)
    {
        RegisterProtectedPid(ProcessId, FullImageName);
        (VOID)Pml4RegisterGameProcessByPid(ProcessId);
    }

    return STATUS_SUCCESS;
}
