#include "byovd_scanner.h"
#include "strings.h"
#include "events.h"
#include "channels.h"
#include "wire_records.h"
#include "crypto.h"
#include "imports.h"
#include "ioctl_trace.h"

// hand-curated substrings. these are drivers we've seen in the wild or wanted
// to track locally; keeping them separate from the loldrivers feed means a
// bad entry upstream never evicts a local addition and vice versa.
static const CHAR *g_ByovdManualSubstrings[] =
{
    "gvcidrv64",
    "bs_hwmio",
    "bs_rcio",
    "winring0",
    "alsysio",
    "ntiolib",
    "cpuz",
    "msio",
    "msio64",
    "winio",
    "phymem",
    "iqvw64",
    "iqvw64e",
    "amifldrv64",
    "etdrv",
    "rtcore64",
    "dbutil_2_3",
    "dbutildrv2",
    "capcom",
    "piddrv",
    "lha",
    "ldrvio",
    "rwdrv",
    "giveiospci",
    "atsmcdrv",
    "mhyprot2",
    "mhyprot3",
    "gdrv",
    "echo_drv",
    "truesight",
    "throttlestop",
    "ene",
    "enemsia",
    "enepci",
    "glckio2",
    "nvflash",
    "procexp152",
    "procmon23",
    "pcdsrvc",
    "driver7",
    "corsairllaccess64",
    "irisgaming",
    "ddpci",
    "amdpowerprofiler",
    "wnbios",
    "winflash64",
    "atillk64",
    "aswarpot",
    "asmmap",
    "asusnbfnctrl",
    "cmdrv",
    "cmdhlp",
    "amdryzenmasterdriver",
    "zemana",
    "intelephysicaldriver",
    "nal",
    "cpuzsdk",
    "elbycdio",
    "etdctrl",
    "cmdrv_x64",
    "amdepusb",
    "amdepuip",
    "amdepusbdbg",
    "sysinternalsldr",
    "rskernelengine",
    "asusgio",
    "asupdateio",
    "genericdrv",
    "mapmem",
    "driveragent",
};

// device and dos-link names the vulnerable drivers create. a renamed .sys
// still registers the same device, so this catches what the file-name match
// misses. a trailing '*' means prefix match (RTCore64, WinRing0_1_2_0, ...).
static const UCHAR kEncByovdDevices[] = {
    0x44, 0x10, 0xB5, 0xD4, 0x38, 0xD4, 0xBB, 0xB5, 0xEB, 0x57, 0x05, 0xE4,
    0x20, 0xD8, 0xC9, 0xA5, 0x39, 0x5C, 0x07, 0x2F, 0xFB, 0x10, 0x4D, 0xCF,
    0x50, 0xF8, 0x2F, 0x47, 0x4F, 0x6B, 0x7F, 0x58, 0x15, 0xDC, 0xA5, 0xD8,
    0x98, 0x63, 0x96, 0xFA, 0xBB, 0xDD, 0x88, 0xA8, 0xDA, 0x20, 0x73, 0x82,
    0xDA, 0xFF, 0x68, 0xE0, 0xBE, 0x61, 0x70, 0xAF, 0x17, 0xBA, 0xF5, 0x63,
    0xF5, 0x8E, 0xDA, 0x19, 0x6F, 0x58, 0xD6, 0x19, 0xAD, 0xF1, 0xBB, 0x9B,
    0x77, 0x00, 0x12, 0x0B, 0xEB, 0xF0, 0xEF, 0x58, 0xA1, 0x93, 0x41, 0x43,
    0xF7, 0x6D, 0xBA, 0xC2, 0xF5, 0x13, 0xE7, 0x38, 0x00, 0xEA, 0x9D, 0xCC,
    0x5B, 0xC5, 0xD6, 0xD1, 0x01, 0x6A, 0x3B, 0xB6, 0x39, 0x6B, 0x59, 0x43,
    0x31, 0x41, 0x71, 0xC8, 0x4E, 0x3E, 0x9E, 0x65, 0x39, 0x04, 0x3E, 0xDB,
    0x0F, 0x9C, 0x90, 0x80, 0x48, 0xCA, 0x9D, 0x33, 0x5E, 0x36, 0xF5, 0x7B,
    0x19, 0xD1, 0x47, 0xDE, 0xEC, 0x3F, 0x36, 0xEA, 0xFD, 0x27, 0x46, 0xA9,
    0xA9, 0xBB, 0xBF, 0x6B, 0x9F, 0xCC, 0x1F, 0xA4, 0xB3, 0x04, 0x0A, 0xB6,
    0x29, 0xE2, 0x17, 0x9B, 0x64, 0xB4, 0x37, 0x21, 0x5C, 0xCE, 0x44, 0x34,
    0x5D, 0xAE, 0xFF, 0x81, 0xA4, 0x75, 0x6A, 0x57, 0xAD, 0x92, 0x79, 0x29,
    0xE0, 0xF5, 0xF0, 0xA2, 0x80, 0xCA, 0x1F, 0xBD, 0xB1, 0x1A, 0x79, 0x5D,
    0x9D, 0x78, 0xBF, 0xF2, 0xC6, 0xAC, 0xC8, 0x23, 0x82, 0x1A, 0x9C, 0xF8,
    0xDC, 0x28, 0x91, 0x74, 0xB5, 0x9A, 0x42, 0xB1, 0x58, 0x52, 0x2F, 0xD7,
    0x9E, 0x42, 0x86, 0x39, 0x32, 0x55, 0xC5, 0xFB, 0x64, 0x28, 0x30, 0xAF,
    0xBD, 0x75, 0xC2, 0xD6, 0xBE, 0x30, 0x70, 0x83, 0x3F, 0x53, 0x1B, 0xC7,
    0x81, 0x7D, 0xFF, 0xEA, 0xDE, 0x3D, 0xC0, 0x88, 0x1B, 0xC8, 0x8D, 0x6F,
    0x28, 0x28, 0xE7, 0x83, 0x42, 0x59, 0xF1, 0x48, 0xE4, 0x7B, 0x4B, 0x39,
    0x6F, 0xB7, 0xDF, 0x03, 0x17, 0xE8, 0x99, 0xB2, 0xF1, 0x5C, 0xEE, 0xD3,
    0xA4, 0x3E, 0x83, 0xB3, 0x53, 0xD3, 0x4C, 0xE9, 0x1D, 0x90, 0x2F, 0x45,
    0x33, 0xEB, 0x29
};
#define kSeedByovdDevices 0x5015CC74AA5712E1ULL

// loldrivers-derived substrings + SHA-256 fingerprints. the blob is generated
// by tools/gen_byovd_list.py from the live loldrivers.io dataset; a placeholder
// with zero entries ships in-tree so the driver builds without the generator
// having run yet.
#include "byovd_blob.inc"

#define BYOVD_MANUAL_COUNT (sizeof(g_ByovdManualSubstrings) / sizeof(g_ByovdManualSubstrings[0]))

static ULONG64 g_ByovdManualFnv[BYOVD_MANUAL_COUNT];

#define BYOVD_DEV_LIST_CAP      512
#define BYOVD_DEV_MAX_PATTERNS  48
#define BYOVD_DEV_NAME_CAP      32
#define BYOVD_DIR_BUF_BYTES     0x4000
#define BYOVD_DIR_MAX_ROUNDS    256
#define BYOVD_DEV_SEEN_SLOTS    64
#define BYOVD_DEV_PATH_WCHARS   160
#define BYOVD_DEV_ENUM_CAP      32
#define BYOVD_NAME_INFO_BYTES   (sizeof(OBJECT_NAME_INFORMATION) + BYOVD_DEV_PATH_WCHARS * sizeof(WCHAR))

typedef struct _BYOVD_DEV_PATTERN
{
    CHAR    Name[BYOVD_DEV_NAME_CAP];
    USHORT  Len;
    BOOLEAN Prefix;
} BYOVD_DEV_PATTERN;

static BYOVD_DEV_PATTERN g_DevPatterns[BYOVD_DEV_MAX_PATTERNS];
static ULONG             g_DevPatternCount = 0;
static ULONG64           g_DevSeen[BYOVD_DEV_SEEN_SLOTS];
static ULONG             g_DevSeenCount = 0;

static VOID ByovdDecodeDevicePatterns(VOID)
{
    CHAR list[BYOVD_DEV_LIST_CAP];
    CoreStrDecodeA(kEncByovdDevices, sizeof(kEncByovdDevices), kSeedByovdDevices, list, sizeof(list));

    g_DevPatternCount = 0;
    SIZE_T start = 0;
    SIZE_T total = CoreStrLenA(list);
    for (SIZE_T i = 0; i <= total && g_DevPatternCount < BYOVD_DEV_MAX_PATTERNS; i++)
    {
        if (i < total && list[i] != '|') continue;

        SIZE_T len = i - start;
        BOOLEAN prefix = len > 0 && list[start + len - 1] == '*';
        if (prefix) len--;

        if (len > 0 && len < BYOVD_DEV_NAME_CAP)
        {
            BYOVD_DEV_PATTERN *p = &g_DevPatterns[g_DevPatternCount++];
            RtlCopyMemory(p->Name, list + start, len);
            p->Name[len] = 0;
            p->Len = (USHORT)len;
            p->Prefix = prefix;
        }
        start = i + 1;
    }
    RtlSecureZeroMemory(list, sizeof(list));
}

NTSTATUS ByovdScannerInit(VOID)
{
    for (SIZE_T i = 0; i < BYOVD_MANUAL_COUNT; i++)
    {
        g_ByovdManualFnv[i] = CoreFnv1a64(g_ByovdManualSubstrings[i],
                                          CoreStrLenA(g_ByovdManualSubstrings[i]));
    }
    ByovdDecodeDevicePatterns();
    RtlZeroMemory(g_DevSeen, sizeof(g_DevSeen));
    g_DevSeenCount = 0;
    return STATUS_SUCCESS;
}

static BOOLEAN WideContainsAnsiLower(const WCHAR *haystack, SIZE_T hLen, const CHAR *needle)
{
    SIZE_T nLen = CoreStrLenA(needle);
    if (nLen == 0 || nLen > hLen) return FALSE;

    for (SIZE_T i = 0; i + nLen <= hLen; i++)
    {
        SIZE_T j = 0;
        while (j < nLen)
        {
            WCHAR c = haystack[i + j];
            if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + 32);
            if ((CHAR)c != needle[j]) break;
            j++;
        }
        if (j == nLen) return TRUE;
    }
    return FALSE;
}

static BOOLEAN WideEqualsAnsiLower(const WCHAR *s, SIZE_T sLen, const CHAR *needle)
{
    SIZE_T nLen = CoreStrLenA(needle);
    if (nLen != sLen) return FALSE;
    for (SIZE_T i = 0; i < nLen; i++)
    {
        WCHAR c = s[i];
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + 32);
        if ((CHAR)c != needle[i]) return FALSE;
    }
    return TRUE;
}

// matching against the whole path let "nal" or "ene" fire on any directory
// or file containing them (internal, generic, ...). scope to the file name,
// and require an exact base-name hit for the very short entries.
static VOID SplitFileName(const WCHAR *buf, SIZE_T wlen, const WCHAR **outName, SIZE_T *outNameLen, SIZE_T *outBaseLen)
{
    SIZE_T start = 0;
    for (SIZE_T i = 0; i < wlen; i++)
    {
        if (buf[i] == L'\\' || buf[i] == L'/') start = i + 1;
    }

    SIZE_T nameLen = wlen - start;
    SIZE_T baseLen = nameLen;
    for (SIZE_T i = nameLen; i > 0; i--)
    {
        if (buf[start + i - 1] == L'.')
        {
            baseLen = i - 1;
            break;
        }
    }

    *outName = buf + start;
    *outNameLen = nameLen;
    *outBaseLen = baseLen;
}

#define BYOVD_EXACT_MATCH_MAX_LEN 4

static BOOLEAN MatchesDriverName(const WCHAR *name, SIZE_T nameLen, SIZE_T baseLen, const CHAR *needle)
{
    if (CoreStrLenA(needle) <= BYOVD_EXACT_MATCH_MAX_LEN)
        return WideEqualsAnsiLower(name, baseLen, needle);
    return WideContainsAnsiLower(name, nameLen, needle);
}

static BOOLEAN FindManualSubstring(const WCHAR *buf, SIZE_T wlen, const CHAR **outMatch)
{
    const WCHAR *name = NULL;
    SIZE_T nameLen = 0, baseLen = 0;
    SplitFileName(buf, wlen, &name, &nameLen, &baseLen);

    for (SIZE_T i = 0; i < BYOVD_MANUAL_COUNT; i++)
    {
        if (MatchesDriverName(name, nameLen, baseLen, g_ByovdManualSubstrings[i]))
        {
            if (outMatch) *outMatch = g_ByovdManualSubstrings[i];
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN FindLolSubstring(const WCHAR *buf, SIZE_T wlen, const CHAR **outMatch)
{
#if BYOVD_LOL_SUBSTR_COUNT > 0
    const WCHAR *name = NULL;
    SIZE_T nameLen = 0, baseLen = 0;
    SplitFileName(buf, wlen, &name, &nameLen, &baseLen);

    for (ULONG i = 0; i < BYOVD_LOL_SUBSTR_COUNT; i++)
    {
        if (MatchesDriverName(name, nameLen, baseLen, g_ByovdLolSubstrings[i]))
        {
            if (outMatch) *outMatch = g_ByovdLolSubstrings[i];
            return TRUE;
        }
    }
#else
    UNREFERENCED_PARAMETER(buf);
    UNREFERENCED_PARAMETER(wlen);
    UNREFERENCED_PARAMETER(outMatch);
#endif
    return FALSE;
}

static BOOLEAN FindLolSha256(const UCHAR digest[32])
{
#if BYOVD_LOL_SHA256_COUNT > 0
    for (ULONG i = 0; i < BYOVD_LOL_SHA256_COUNT; i++)
    {
        if (RtlCompareMemory(digest, g_ByovdLolSha256[i], 32) == 32) return TRUE;
    }
#else
    UNREFERENCED_PARAMETER(digest);
#endif
    return FALSE;
}

BOOLEAN ByovdPathIsBlacklisted(const UNICODE_STRING *fullPath)
{
    if (!fullPath || !fullPath->Buffer) return FALSE;
    SIZE_T wlen = fullPath->Length / sizeof(WCHAR);

    if (FindManualSubstring(fullPath->Buffer, wlen, NULL)) return TRUE;
    if (FindLolSubstring   (fullPath->Buffer, wlen, NULL)) return TRUE;
    return FALSE;
}

BOOLEAN ByovdFnvIsBlacklisted(ULONG64 fnv1a64)
{
    for (SIZE_T i = 0; i < BYOVD_MANUAL_COUNT; i++)
        if (g_ByovdManualFnv[i] == fnv1a64) return TRUE;
    return FALSE;
}

NTSTATUS ByovdScannerOnImageLoad(PUNICODE_STRING FullImageName, PIMAGE_INFO ImageInfo)
{
    if (!FullImageName || !ImageInfo || !ImageInfo->SystemModeImage) return STATUS_SUCCESS;

    SIZE_T wlen = FullImageName->Length / sizeof(WCHAR);
    ULONG flags = 0;
    const CHAR *matchedSubstr = NULL;

    if (FindManualSubstring(FullImageName->Buffer, wlen, &matchedSubstr))
        flags |= BYOVD_MATCH_SUBSTRING_MANUAL;
    if (FindLolSubstring(FullImageName->Buffer, wlen,
                         matchedSubstr ? NULL : &matchedSubstr))
        flags |= BYOVD_MATCH_SUBSTRING_LOL;

    // SHA-256 pass. we hash the on-disk file rather than the mapped image —
    // loldrivers records are keyed by on-disk SHA-256, and the mapped image
    // differs after the loader applies relocations. CryptoSha256File opens
    // the FullImageName kernel path directly.
    UCHAR digest[32] = { 0 };
    BOOLEAN digestValid = FALSE;
    if (BYOVD_LOL_SHA256_COUNT > 0)
    {
        NTSTATUS hs = CryptoSha256File(FullImageName, digest);
        if (NT_SUCCESS(hs))
        {
            digestValid = TRUE;
            if (FindLolSha256(digest)) flags |= BYOVD_MATCH_SHA256_LOL;
        }
        else
        {
            flags |= BYOVD_MATCH_FILE_HASH_FAILED;
        }
    }

    if (flags == 0 || flags == BYOVD_MATCH_FILE_HASH_FAILED) return STATUS_SUCCESS;

    WIRE_BYOVD_HIT hit;
    RtlZeroMemory(&hit, sizeof(hit));
    hit.ImageBase  = (ULONG64)ImageInfo->ImageBase;
    hit.ImageSize  = (ULONG)ImageInfo->ImageSize;
    hit.MatchFlags = flags;

    const WCHAR *src = FullImageName->Buffer;
    USHORT srcBytes = FullImageName->Length;
    if (srcBytes > sizeof(hit.ImagePath)) srcBytes = sizeof(hit.ImagePath);
    hit.ImagePathLen = srcBytes;
    RtlCopyMemory(hit.ImagePath, src, srcBytes);

    if (matchedSubstr)
    {
        SIZE_T nLen = CoreStrLenA(matchedSubstr);
        if (nLen > sizeof(hit.MatchedPath)) nLen = sizeof(hit.MatchedPath);
        hit.MatchedPathLen = (USHORT)nLen;
        RtlCopyMemory(hit.MatchedPath, matchedSubstr, nLen);
    }

    if (digestValid) RtlCopyMemory(hit.ImageSha256, digest, 32);

    hit.Fnv1a64 = CoreFnv1a64(src, srcBytes);
    return ChannelEnqueueRecord(WIRE_REC_BYOVD_HIT, &hit, sizeof(hit));
}

typedef struct _BYOVD_OBJDIR_INFO
{
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
} BYOVD_OBJDIR_INFO, *PBYOVD_OBJDIR_INFO;

NTSYSAPI NTSTATUS NTAPI ZwQueryDirectoryObject(
    HANDLE  DirectoryHandle,
    PVOID   Buffer,
    ULONG   Length,
    BOOLEAN ReturnSingleEntry,
    BOOLEAN RestartScan,
    PULONG  Context,
    PULONG  ReturnLength);

typedef struct _BYOVD_LDR_ENTRY
{
    LIST_ENTRY     InLoadOrderLinks;
    PVOID          ExceptionTable;
    ULONG          ExceptionTableSize;
    PVOID          GpValue;
    PVOID          NonPagedDebugInfo;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} BYOVD_LDR_ENTRY, *PBYOVD_LDR_ENTRY;

// return TRUE to stop the walk
typedef BOOLEAN (*BYOVD_DIR_VISIT)(PCUNICODE_STRING dirPath, PCUNICODE_STRING name, PVOID ctx);

typedef struct _BYOVD_OWNER
{
    PCUNICODE_STRING DevicePath;
    PDRIVER_OBJECT   Driver;
    POBJECT_NAME_INFORMATION NameInfo;
} BYOVD_OWNER;

static BOOLEAN UnicodeEqualsI(PCUNICODE_STRING a, PCUNICODE_STRING b)
{
    return RtlEqualUnicodeString(a, b, TRUE);
}

static BOOLEAN TypeIs(PCUNICODE_STRING type, const WCHAR *expected)
{
    UNICODE_STRING e;
    RtlInitUnicodeString(&e, expected);
    return RtlEqualUnicodeString(type, &e, FALSE);
}

static VOID ByovdWalkDirectory(const WCHAR *dirPath, const WCHAR *typeFilter, BYOVD_DIR_VISIT visit, PVOID ctx)
{
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, dirPath);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE dir = NULL;
    if (!NT_SUCCESS(ZwOpenDirectoryObject(&dir, DIRECTORY_QUERY, &oa))) return;

    PUCHAR buf = (PUCHAR)CoreAlloc(BYOVD_DIR_BUF_BYTES, CORE_AC_POOL_TAG_SCAN);
    if (!buf)
    {
        ZwClose(dir);
        return;
    }

    ULONG context = 0;
    BOOLEAN restart = TRUE;
    BOOLEAN stop = FALSE;
    for (ULONG round = 0; round < BYOVD_DIR_MAX_ROUNDS && !stop; round++)
    {
        RtlZeroMemory(buf, BYOVD_DIR_BUF_BYTES);
        ULONG ret = 0;
        NTSTATUS s = ZwQueryDirectoryObject(dir, buf, BYOVD_DIR_BUF_BYTES, FALSE, restart, &context, &ret);
        restart = FALSE;
        if (s != STATUS_SUCCESS && s != STATUS_MORE_ENTRIES) break;

        for (PBYOVD_OBJDIR_INFO e = (PBYOVD_OBJDIR_INFO)buf;
             (PUCHAR)(e + 1) <= buf + BYOVD_DIR_BUF_BYTES && e->Name.Buffer;
             e++)
        {
            if (typeFilter && !TypeIs(&e->TypeName, typeFilter)) continue;
            if (visit(&us, &e->Name, ctx))
            {
                stop = TRUE;
                break;
            }
        }
    }

    CoreFree(buf, CORE_AC_POOL_TAG_SCAN);
    ZwClose(dir);
}

static BOOLEAN DeviceNameMatches(PCUNICODE_STRING name)
{
    SIZE_T wlen = name->Length / sizeof(WCHAR);
    for (ULONG i = 0; i < g_DevPatternCount; i++)
    {
        const BYOVD_DEV_PATTERN *p = &g_DevPatterns[i];
        if (wlen < p->Len) continue;
        if (!p->Prefix && wlen != p->Len) continue;

        SIZE_T j = 0;
        for (; j < p->Len; j++)
        {
            WCHAR c = name->Buffer[j];
            if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + 32);
            if (c != (WCHAR)(UCHAR)p->Name[j]) break;
        }
        if (j == p->Len) return TRUE;
    }
    return FALSE;
}

static BOOLEAN BuildChildPath(PCUNICODE_STRING dir, PCUNICODE_STRING name, WCHAR *out, SIZE_T capWchars, UNICODE_STRING *outUs)
{
    SIZE_T dl = dir->Length / sizeof(WCHAR);
    SIZE_T nl = name->Length / sizeof(WCHAR);
    if (dl + 1 + nl + 1 > capWchars) return FALSE;

    RtlCopyMemory(out, dir->Buffer, dl * sizeof(WCHAR));
    out[dl] = L'\\';
    RtlCopyMemory(out + dl + 1, name->Buffer, nl * sizeof(WCHAR));
    out[dl + 1 + nl] = 0;

    outUs->Buffer = out;
    outUs->Length = (USHORT)((dl + 1 + nl) * sizeof(WCHAR));
    outUs->MaximumLength = (USHORT)(capWchars * sizeof(WCHAR));
    return TRUE;
}

// device objects have a parse routine, so referencing one by name would send
// IRP_MJ_CREATE into the vulnerable driver. walk the driver objects instead
// and compare each device's name.
static BOOLEAN VisitDriverForDevice(PCUNICODE_STRING dirPath, PCUNICODE_STRING name, PVOID ctx)
{
    BYOVD_OWNER *own = (BYOVD_OWNER *)ctx;

    WCHAR pathBuf[BYOVD_DEV_PATH_WCHARS];
    UNICODE_STRING path;
    if (!BuildChildPath(dirPath, name, pathBuf, ARRAYSIZE(pathBuf), &path)) return FALSE;

    PDRIVER_OBJECT drv = NULL;
    if (!NT_SUCCESS(ObReferenceObjectByName(&path, OBJ_CASE_INSENSITIVE, NULL, 0,
                                            *IoDriverObjectType, KernelMode, NULL, (PVOID *)&drv)) || !drv)
        return FALSE;

    PDEVICE_OBJECT devs[BYOVD_DEV_ENUM_CAP];
    ULONG count = 0;
    // on STATUS_BUFFER_TOO_SMALL nothing is referenced; vulnerable io drivers
    // expose one or two devices, so the big stacks can be skipped
    if (!NT_SUCCESS(IoEnumerateDeviceObjectList(drv, devs, sizeof(devs), &count))) count = 0;
    if (count > BYOVD_DEV_ENUM_CAP) count = BYOVD_DEV_ENUM_CAP;

    BOOLEAN found = FALSE;
    for (ULONG i = 0; i < count; i++)
    {
        if (!found)
        {
            ULONG ret = 0;
            if (NT_SUCCESS(ObQueryNameString(devs[i], own->NameInfo, BYOVD_NAME_INFO_BYTES, &ret)) &&
                own->NameInfo->Name.Buffer &&
                UnicodeEqualsI(&own->NameInfo->Name, own->DevicePath))
            {
                found = TRUE;
            }
        }
        ObDereferenceObject(devs[i]);
    }

    if (found)
    {
        own->Driver = drv;
        return TRUE;
    }
    ObDereferenceObject(drv);
    return FALSE;
}

static PDRIVER_OBJECT ByovdFindDeviceOwner(PCUNICODE_STRING devicePath)
{
    BYOVD_OWNER own;
    RtlZeroMemory(&own, sizeof(own));
    own.DevicePath = devicePath;
    own.NameInfo = (POBJECT_NAME_INFORMATION)CoreAlloc(BYOVD_NAME_INFO_BYTES, CORE_AC_POOL_TAG_SCAN);
    if (!own.NameInfo) return NULL;

    ByovdWalkDirectory(L"\\Driver", L"Driver", VisitDriverForDevice, &own);
    if (!own.Driver)
        ByovdWalkDirectory(L"\\FileSystem", L"Driver", VisitDriverForDevice, &own);

    CoreFree(own.NameInfo, CORE_AC_POOL_TAG_SCAN);
    return own.Driver;
}

static BOOLEAN ResolveLinkTarget(PCUNICODE_STRING linkPath, WCHAR *out, SIZE_T capWchars, UNICODE_STRING *outUs)
{
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, (PUNICODE_STRING)linkPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE link = NULL;
    if (!NT_SUCCESS(ZwOpenSymbolicLinkObject(&link, SYMBOLIC_LINK_QUERY, &oa))) return FALSE;

    outUs->Buffer = out;
    outUs->Length = 0;
    outUs->MaximumLength = (USHORT)((capWchars - 1) * sizeof(WCHAR));
    NTSTATUS s = ZwQuerySymbolicLinkObject(link, outUs, NULL);
    ZwClose(link);
    return NT_SUCCESS(s) && outUs->Length > 0;
}

static BOOLEAN DeviceAlreadySeen(ULONG64 key)
{
    for (ULONG i = 0; i < g_DevSeenCount; i++)
        if (g_DevSeen[i] == key) return TRUE;

    if (g_DevSeenCount < BYOVD_DEV_SEEN_SLOTS) g_DevSeen[g_DevSeenCount++] = key;
    return FALSE;
}

static ULONG64 FnvUnicodeLower(PCUNICODE_STRING s)
{
    ULONG64 h = 0xCBF29CE484222325ULL;
    for (USHORT i = 0; i < s->Length / sizeof(WCHAR); i++)
    {
        WCHAR c = s->Buffer[i];
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c + 32);
        h ^= (UCHAR)c;
        h *= 0x100000001B3ULL;
        h ^= (UCHAR)(c >> 8);
        h *= 0x100000001B3ULL;
    }
    return h;
}

static VOID ByovdReportDevice(PCUNICODE_STRING entryPath, PCUNICODE_STRING devicePath)
{
    WIRE_BYOVD_HIT hit;
    RtlZeroMemory(&hit, sizeof(hit));
    hit.MatchFlags = BYOVD_MATCH_DEVICE_NAME;
    hit.Fnv1a64 = FnvUnicodeLower(entryPath);

    SIZE_T n = entryPath->Length / sizeof(WCHAR);
    if (n > sizeof(hit.MatchedPath)) n = sizeof(hit.MatchedPath);
    for (SIZE_T i = 0; i < n; i++) hit.MatchedPath[i] = (UCHAR)entryPath->Buffer[i];
    hit.MatchedPathLen = (USHORT)n;

    PDRIVER_OBJECT drv = ByovdFindDeviceOwner(devicePath);
    if (!drv)
    {
        // either the driver object was unlinked from \Driver to hide it, or a
        // dos link outlived its device. both are worth a look backend-side
        hit.MatchFlags |= BYOVD_MATCH_DEVICE_NO_OWNER;
    }
    else
    {
        hit.ImageBase = (ULONG64)drv->DriverStart;
        hit.ImageSize = drv->DriverSize;

        PCUNICODE_STRING path = &drv->DriverName;
        PBYOVD_LDR_ENTRY ldr = (PBYOVD_LDR_ENTRY)drv->DriverSection;
        __try
        {
            if (ldr && ldr->FullDllName.Buffer && ldr->FullDllName.Length) path = &ldr->FullDllName;

            USHORT nb = path->Length;
            if (nb > sizeof(hit.ImagePath)) nb = sizeof(hit.ImagePath);
            RtlCopyMemory(hit.ImagePath, path->Buffer, nb);
            hit.ImagePathLen = nb;

            if (path != &drv->DriverName && !ByovdPathIsBlacklisted(path))
                hit.MatchFlags |= BYOVD_MATCH_DEVICE_RENAMED;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            hit.ImagePathLen = 0;
        }
        (VOID)IoctlTraceAttach(drv);
        ObDereferenceObject(drv);
    }

    (VOID)ChannelEnqueueRecord(WIRE_REC_BYOVD_HIT, &hit, sizeof(hit));
}

static BOOLEAN VisitDeviceEntry(PCUNICODE_STRING dirPath, PCUNICODE_STRING name, PVOID ctx)
{
    BOOLEAN isLinkDir = ctx != NULL;
    if (!DeviceNameMatches(name)) return FALSE;

    WCHAR entryBuf[BYOVD_DEV_PATH_WCHARS];
    UNICODE_STRING entry;
    if (!BuildChildPath(dirPath, name, entryBuf, ARRAYSIZE(entryBuf), &entry)) return FALSE;
    if (DeviceAlreadySeen(FnvUnicodeLower(&entry))) return FALSE;

    WCHAR targetBuf[BYOVD_DEV_PATH_WCHARS];
    UNICODE_STRING target = entry;
    if (isLinkDir && !ResolveLinkTarget(&entry, targetBuf, ARRAYSIZE(targetBuf), &target))
        return FALSE;

    ByovdReportDevice(&entry, &target);
    return FALSE;
}

NTSTATUS ByovdScannerVerify(VOID)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_LEVEL;
    if (g_DevPatternCount == 0) return STATUS_SUCCESS;

    ByovdWalkDirectory(L"\\Device", L"Device", VisitDeviceEntry, NULL);
    ByovdWalkDirectory(L"\\GLOBAL??", L"SymbolicLink", VisitDeviceEntry, (PVOID)1);
    return STATUS_SUCCESS;
}
