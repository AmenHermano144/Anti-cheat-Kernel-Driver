#include <fltKernel.h>
#include "fs_filter.h"
#include "imports.h"
#include "imports_hash.h"
#include "strings.h"
#include "events.h"
#include "handler_gate.h"
#include "channels.h"
#include "wire_records.h"

#define FS_DEDUPE_SLOTS   64

// "Instances"
static const UCHAR kEncFltInstances[] = {
    0x42, 0x43, 0x94, 0x9E, 0x51, 0xC2, 0x0F, 0xAB, 0xC9
};
#define kSeedFltInstances 0xA9CD08A0A2201075ULL

// "DefaultInstance"
static const UCHAR kEncFltDefaultInstance[] = {
    0xE6, 0xEE, 0xDD, 0xEB, 0xC1, 0xC3, 0x46, 0x7B, 0x77, 0x61, 0x5B, 0x86,
    0x3D, 0x71, 0x20
};
#define kSeedFltDefaultInstance 0xD309890D5820DED2ULL

// "Core_ac Instance"
static const UCHAR kEncFltInstanceName[] = {
    0x49, 0x8D, 0x2C, 0xC5, 0x41, 0xE0, 0x5D, 0xD5, 0x75, 0xFE, 0x4E, 0xE1,
    0x2A, 0xA1, 0xC1, 0xF2
};
#define kSeedFltInstanceName 0xDC38CA8C770EA549ULL

// "Altitude"
static const UCHAR kEncFltAltitude[] = {
    0xC5, 0x92, 0xAE, 0x36, 0xA0, 0xB9, 0xBA, 0xD2
};
#define kSeedFltAltitude 0xC7E81CC7C7BB8284ULL

// "Flags"
static const UCHAR kEncFltFlags[] = {
    0xF0, 0x71, 0x32, 0x7A, 0x76
};
#define kSeedFltFlags 0xC024E4DD9E451312ULL

// "385201" - FSFilter Activity Monitor band (360000-389999). a production
// build needs an altitude allocated by microsoft; this one is unassigned.
static const UCHAR kEncFltAltitudeValue[] = {
    0x41, 0x48, 0xB6, 0xB9, 0xD0, 0x34
};
#define kSeedFltAltitudeValue 0xBF1B56EC7100DBBCULL

// "\Windows\System32\drivers\"
static const UCHAR kEncDriversDir[] = {
    0x11, 0x25, 0x21, 0xB2, 0x1B, 0x1D, 0x70, 0x8E, 0xA7, 0x24, 0x5A, 0x4A,
    0x23, 0xC4, 0x83, 0x6D, 0x51, 0x8D, 0x75, 0x80, 0x1F, 0x25, 0x72, 0x05,
    0x99, 0x1B
};
#define kSeedDriversDir 0x7313E4F1B9444E9FULL

// ".sys"
static const UCHAR kEncSysExt[] = {
    0x4F, 0xD7, 0x9C, 0xBD
};
#define kSeedSysExt 0xFCEBEBE1B286BD15ULL

// "\windows\prefetch"
static const UCHAR kEncPrefetchDir[] = {
    0xD8, 0x59, 0x49, 0x19, 0x6D, 0x24, 0x9F, 0x1A, 0x43, 0xAD, 0xBB, 0xB7,
    0x13, 0xA6, 0x27, 0xBE, 0x3D
};
#define kSeedPrefetchDir 0xADF154E706105694ULL

// "\windows\system32\winevt\logs"
static const UCHAR kEncEvtxDir[] = {
    0x0D, 0x61, 0xA0, 0x6B, 0x27, 0xB3, 0x40, 0x5B, 0xAD, 0x5A, 0x2C, 0x32,
    0x85, 0xCB, 0x86, 0x9B, 0x64, 0xA8, 0x46, 0x18, 0x8C, 0x53, 0xAE, 0xA2,
    0x6B, 0xAE, 0x22, 0x5B, 0x37
};
#define kSeedEvtxDir 0x04C6887DE0819272ULL

// "\windows\resources\svchost.exe"
static const UCHAR kEncHvDropSvchost[] = {
    0x60, 0x48, 0x86, 0x94, 0x65, 0x53, 0xF9, 0x04, 0x6D, 0xED, 0x6C, 0x61,
    0x6A, 0x19, 0xE6, 0x33, 0xA0, 0xE2, 0xBD, 0xB1, 0x79, 0xE8, 0x12, 0xF3,
    0x5E, 0x0C, 0x28, 0x27, 0x6F, 0x31
};
#define kSeedHvDropSvchost 0xFA20E3B142FBE8B2ULL

// "\windows\resources\spoolsv.exe"
static const UCHAR kEncHvDropSpoolsv[] = {
    0xCA, 0x95, 0xCA, 0xC8, 0x3F, 0x4B, 0x02, 0xE9, 0x51, 0x97, 0x51, 0xB3,
    0xD6, 0x7A, 0x5D, 0x4C, 0xB4, 0x54, 0x45, 0x6A, 0x85, 0x1D, 0x3F, 0xA2,
    0xE6, 0x9A, 0xE1, 0xFB, 0x95, 0x43
};
#define kSeedHvDropSpoolsv 0x85B7B0F9ABB4EDFEULL

// "\windows\resources\themes\explorer.exe"
static const UCHAR kEncHvDropExplorer[] = {
    0x2F, 0x0F, 0xC1, 0xDB, 0x3E, 0x73, 0xDA, 0xC3, 0x82, 0x6D, 0x08, 0x20,
    0xE0, 0xA7, 0x3E, 0xCC, 0x12, 0x17, 0x7C, 0xD8, 0xC5, 0xAD, 0x69, 0xD9,
    0xEF, 0xE4, 0xF6, 0x82, 0xDF, 0x18, 0x8C, 0x2C, 0xCD, 0x61, 0xAD, 0xD2,
    0x0C, 0x5A
};
#define kSeedHvDropExplorer 0xA68D54031B0D5275ULL

// ".pf"
static const UCHAR kEncPfExt[] = {
    0x3C, 0x5C, 0xFA
};
#define kSeedPfExt 0x4EDF2F8E2F2A96B7ULL

// ".evtx"
static const UCHAR kEncEvtxExt[] = {
    0x21, 0x7A, 0x18, 0xF5, 0x5C
};
#define kSeedEvtxExt 0xAEDBC7D4780B91E4ULL

// "svchost.exe"
static const UCHAR kEncSvchostLeaf[] = {
    0x74, 0x78, 0xF7, 0xE4, 0x5B, 0x55, 0x68, 0x56, 0x03, 0xF8, 0xEE
};
#define kSeedSvchostLeaf 0x6FD6368DA5C6F654ULL

// "spoolsv.exe"
static const UCHAR kEncSpoolsvLeaf[] = {
    0x00, 0x7B, 0xD4, 0x37, 0xBB, 0x65, 0x66, 0x09, 0x2F, 0xAB, 0x5A
};
#define kSeedSpoolsvLeaf 0x2FB67AF19039D5CFULL

// "explorer.exe"
static const UCHAR kEncExplorerLeaf[] = {
    0x84, 0x49, 0x2C, 0xE3, 0xD2, 0x94, 0x4B, 0x57, 0x84, 0x36, 0x96, 0xA3
};
#define kSeedExplorerLeaf 0xDF7BAE372FC564E5ULL

// "\windows\system32\svchost.exe"
static const UCHAR kEncSvchostPath[] = {
    0xC3, 0xB6, 0x99, 0x65, 0x2F, 0x11, 0x36, 0x67, 0x38, 0xC8, 0x3D, 0x11,
    0x4D, 0x3A, 0x10, 0x7A, 0x50, 0xAC, 0xCA, 0x59, 0x83, 0xCA, 0xAB, 0x47,
    0x16, 0x19, 0x88, 0xD7, 0x8F
};
#define kSeedSvchostPath 0x198C72BBF73ADB2BULL

// "searchindexer"
static const UCHAR kEncSearchIndexer[] = {
    0x17, 0xF1, 0xED, 0x80, 0xCC, 0xC7, 0x1B, 0x25, 0x78, 0x99, 0xA2, 0xE1,
    0xE2
};
#define kSeedSearchIndexer 0xBCB2BDF2C26400A1ULL

static PFLT_FILTER   g_Filter = NULL;
static WCHAR         g_SysExt[8];
static WCHAR         g_DriversDir[32];
static ULONG64       g_Dedupe[FS_DEDUPE_SLOTS];
static volatile LONG g_DedupeCursor = 0;
static WCHAR         g_PrefetchDir[24];
static WCHAR         g_EvtxDir[40];
static WCHAR         g_HvDropPaths[3][48];
static WCHAR         g_PfExt[8];
static WCHAR         g_EvtxExt[8];
static WCHAR         g_SvchostLeaf[16];
static WCHAR         g_SpoolsvLeaf[16];
static WCHAR         g_ExplorerLeaf[16];
static WCHAR         g_SvchostPath[40];
static CHAR          g_SearchIndexer[16];

NTKERNELAPI BOOLEAN NTAPI PsIsProtectedProcess(PEPROCESS Process);
NTKERNELAPI BOOLEAN NTAPI PsIsProtectedProcessLight(PEPROCESS Process);

static NTSTATUS SetValueSz(HANDLE key, const UCHAR *enc, SIZE_T encLen, ULONG64 seed, const WCHAR *data)
{
    WCHAR name[32];
    CoreStrDecodeW(enc, encLen, seed, name, ARRAYSIZE(name));
    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, name);
    return AcZwSetValueKey(key, &vn, 0, REG_SZ, (PVOID)data, (ULONG)((CoreStrLenW(data) + 1) * sizeof(WCHAR)));
}

static NTSTATUS CreateSubkey(HANDLE parent, const WCHAR *name, PHANDLE outKey)
{
    UNICODE_STRING un;
    RtlInitUnicodeString(&un, name);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &un, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, parent, NULL);
    ULONG disp = 0;
    return AcZwCreateKey(outKey, KEY_ALL_ACCESS, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, &disp);
}

NTSTATUS FsFilterPrepare(PUNICODE_STRING RegistryPath)
{
    if (!RegistryPath || !RegistryPath->Buffer) return STATUS_INVALID_PARAMETER;
    if (!AcZwOpenKey || !AcZwCreateKey || !AcZwSetValueKey) return STATUS_NOT_FOUND;

    WCHAR instances[16], instanceName[24], altitude[8];
    CoreStrDecodeW(kEncFltInstances, sizeof(kEncFltInstances), kSeedFltInstances, instances, ARRAYSIZE(instances));
    CoreStrDecodeW(kEncFltInstanceName, sizeof(kEncFltInstanceName), kSeedFltInstanceName, instanceName, ARRAYSIZE(instanceName));
    CoreStrDecodeW(kEncFltAltitudeValue, sizeof(kEncFltAltitudeValue), kSeedFltAltitudeValue, altitude, ARRAYSIZE(altitude));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, RegistryPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE service = NULL, inst = NULL, named = NULL;
    NTSTATUS s = AcZwOpenKey(&service, KEY_ALL_ACCESS, &oa);
    if (!NT_SUCCESS(s)) return s;

    s = CreateSubkey(service, instances, &inst);
    if (!NT_SUCCESS(s)) goto done;

    s = SetValueSz(inst, kEncFltDefaultInstance, sizeof(kEncFltDefaultInstance), kSeedFltDefaultInstance, instanceName);
    if (!NT_SUCCESS(s)) goto done;

    s = CreateSubkey(inst, instanceName, &named);
    if (!NT_SUCCESS(s)) goto done;

    s = SetValueSz(named, kEncFltAltitude, sizeof(kEncFltAltitude), kSeedFltAltitude, altitude);
    if (!NT_SUCCESS(s)) goto done;

    {
        WCHAR flagsName[8];
        CoreStrDecodeW(kEncFltFlags, sizeof(kEncFltFlags), kSeedFltFlags, flagsName, ARRAYSIZE(flagsName));
        UNICODE_STRING vn;
        RtlInitUnicodeString(&vn, flagsName);
        ULONG flags = 0;
        s = AcZwSetValueKey(named, &vn, 0, REG_DWORD, &flags, sizeof(flags));
    }

done:
    if (named)   ZwClose(named);
    if (inst)    ZwClose(inst);
    if (service) ZwClose(service);
    return s;
}

static BOOLEAN EndsWithI(const WCHAR *buf, USHORT bytes, const WCHAR *suffix)
{
    SIZE_T n = bytes / sizeof(WCHAR);
    SIZE_T m = CoreStrLenW(suffix);
    if (!buf || n < m || m == 0) return FALSE;

    UNICODE_STRING a, b;
    a.Buffer = (PWCH)(buf + (n - m));
    a.Length = a.MaximumLength = (USHORT)(m * sizeof(WCHAR));
    RtlInitUnicodeString(&b, suffix);
    return RtlEqualUnicodeString(&a, &b, TRUE);
}

static BOOLEAN EqualsI(const UNICODE_STRING *s, const WCHAR *other)
{
    UNICODE_STRING b;
    RtlInitUnicodeString(&b, other);
    return RtlEqualUnicodeString(s, &b, TRUE);
}

// "dir" itself or anything below it, without also matching "dirXYZ"
static BOOLEAN InDirI(const UNICODE_STRING *s, const WCHAR *dir)
{
    SIZE_T n = s->Length / sizeof(WCHAR);
    SIZE_T m = CoreStrLenW(dir);
    if (m == 0 || n < m) return FALSE;

    UNICODE_STRING head, b;
    head.Buffer = s->Buffer;
    head.Length = head.MaximumLength = (USHORT)(m * sizeof(WCHAR));
    RtlInitUnicodeString(&b, dir);
    if (!RtlEqualUnicodeString(&head, &b, TRUE)) return FALSE;
    return n == m || s->Buffer[m] == L'\\';
}

static BOOLEAN DedupeHitKey(ULONG64 h)
{
    for (ULONG i = 0; i < FS_DEDUPE_SLOTS; i++)
        if (g_Dedupe[i] == h) return TRUE;

    LONG slot = InterlockedIncrement(&g_DedupeCursor) & (FS_DEDUPE_SLOTS - 1);
    g_Dedupe[slot] = h;
    return FALSE;
}

static BOOLEAN DedupeHit(const UNICODE_STRING *path, ULONG op)
{
    return DedupeHitKey(CoreFnv1a64(path->Buffer, path->Length) ^ op);
}

static USHORT CopyPath(WCHAR *dst, SIZE_T dstChars, const UNICODE_STRING *src)
{
    if (!src || !src->Buffer) return 0;
    SIZE_T chars = min((SIZE_T)(src->Length / sizeof(WCHAR)), dstChars);
    RtlCopyMemory(dst, src->Buffer, chars * sizeof(WCHAR));
    return (USHORT)(chars * sizeof(WCHAR));
}

static VOID EmitZoneSignal(ULONG op, ULONG flags, ULONG64 pid)
{
    if (flags & FILE_EVT_FLAG_HV_DROP)
    {
        // known drop names of a hypervisor cheat loader; nothing legit writes there
        (VOID)EventsEmitTrustSignal(AC_H_FSFILTER, TRUST_SIGNAL_KIND_HEURISTIC,
                                    TRUST_SEVERITY_HIGH, TRUST_CONFIDENCE_HIGH, flags, pid);
        return;
    }

    if (op == FILE_EVT_OP_USN_DELETE)
    {
        (VOID)EventsEmitTrustSignal(AC_H_FSFILTER, TRUST_SIGNAL_KIND_ANOMALY,
                                    TRUST_SEVERITY_HIGH, TRUST_CONFIDENCE_HIGH, flags, pid);
        return;
    }

    if (!(flags & (FILE_EVT_FLAG_PREFETCH | FILE_EVT_FLAG_EVTX))) return;

    switch (op)
    {
    case FILE_EVT_OP_DELETE:
    case FILE_EVT_OP_RENAME_FROM:
    case FILE_EVT_OP_TRUNCATE:
    case FILE_EVT_OP_SET_SECURITY:
    case FILE_EVT_OP_TIMESTOMP:
        (VOID)EventsEmitTrustSignal(AC_H_FSFILTER, TRUST_SIGNAL_KIND_ANOMALY,
                                    TRUST_SEVERITY_MEDIUM, TRUST_CONFIDENCE_MEDIUM, flags, pid);
        break;
    default:
        break;
    }
}

static VOID Emit(PFLT_CALLBACK_DATA Data, ULONG op, ULONG flags,
                 const UNICODE_STRING *path, const UNICODE_STRING *source,
                 const UNICODE_STRING *parentDir)
{
    WIRE_FILE_EVENT rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ProcessId = (ULONG64)(ULONG_PTR)PsGetCurrentProcessId();
    rec.ThreadId  = (ULONG64)(ULONG_PTR)PsGetCurrentThreadId();
    rec.Operation = op;
    rec.Flags     = flags;

    if (Data->Iopb->MajorFunction == IRP_MJ_CREATE)
    {
        rec.CreateDisposition = Data->Iopb->Parameters.Create.Options >> 24;
        if (Data->Iopb->Parameters.Create.SecurityContext)
            rec.DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    if (parentDir)
    {
        UNICODE_STRING drivers;
        RtlInitUnicodeString(&drivers, g_DriversDir);
        // parentDir has no volume prefix, so an exact compare is enough
        if (RtlEqualUnicodeString(parentDir, &drivers, TRUE)) rec.Flags |= FILE_EVT_FLAG_DRIVERS_DIR;
    }

    rec.PathLen       = CopyPath(rec.Path, ARRAYSIZE(rec.Path), path);
    rec.SourcePathLen = CopyPath(rec.SourcePath, ARRAYSIZE(rec.SourcePath), source);

    PEPROCESS proc = FltGetRequestorProcess(Data);
    if (proc && AcPsGetProcessImageFileName)
    {
        PCHAR name = AcPsGetProcessImageFileName(proc);
        if (name) RtlCopyMemory(rec.ProcessImageName, name, min(CoreStrLenA(name), sizeof(rec.ProcessImageName) - 1));
    }

    (VOID)ChannelEnqueueRecord(WIRE_REC_FILE_EVENT, &rec, sizeof(rec));

    // user mode dropping a driver straight into the drivers directory is
    // the staging step of nearly every byovd loader (and of legit installers
    // too, which is why this is a signal and not a verdict).
    if (rec.Flags & FILE_EVT_FLAG_DRIVERS_DIR)
    {
        (VOID)EventsEmitTrustSignal(AC_H_FSFILTER, TRUST_SIGNAL_KIND_HEURISTIC,
                                    TRUST_SEVERITY_MEDIUM, TRUST_CONFIDENCE_LOW,
                                    rec.Flags, rec.ProcessId);
        return;
    }

    EmitZoneSignal(op, rec.Flags, rec.ProcessId);
}

static VOID Report(PFLT_CALLBACK_DATA Data, ULONG op, ULONG flags,
                   const UNICODE_STRING *path, const UNICODE_STRING *source,
                   const UNICODE_STRING *parentDir)
{
    if (DedupeHit(path, op)) return;
    Emit(Data, op, flags, path, source, parentDir);
}

// a cleaner wiping prefetch touches hundreds of files: one record per
// zone/op/process keeps the ring for everything else
static VOID ReportZone(PFLT_CALLBACK_DATA Data, ULONG op, ULONG zone,
                       const UNICODE_STRING *path, const UNICODE_STRING *source)
{
    ULONG64 key = ((ULONG64)(ULONG_PTR)PsGetCurrentProcessId() << 24) ^ ((ULONG64)zone << 8) ^ op ^
                  0x5A6F6E6500000000ULL;
    if (DedupeHitKey(key)) return;
    Emit(Data, op, zone, path, source, NULL);
}

static ULONG ClassifyZone(const UNICODE_STRING *pathNoVolume)
{
    if (InDirI(pathNoVolume, g_PrefetchDir)) return FILE_EVT_FLAG_PREFETCH;
    if (InDirI(pathNoVolume, g_EvtxDir))     return FILE_EVT_FLAG_EVTX;
    for (ULONG i = 0; i < ARRAYSIZE(g_HvDropPaths); i++)
    {
        if (EqualsI(pathNoVolume, g_HvDropPaths[i])) return FILE_EVT_FLAG_HV_DROP;
    }
    return 0;
}

static BOOLEAN PathAfterVolume(PFLT_FILE_NAME_INFORMATION info, UNICODE_STRING *out)
{
    if (info->Name.Length < info->Volume.Length) return FALSE;
    out->Buffer = info->Name.Buffer + info->Volume.Length / sizeof(WCHAR);
    out->Length = out->MaximumLength = (USHORT)(info->Name.Length - info->Volume.Length);
    return TRUE;
}

static ULONG ClassifyNameInfo(PFLT_FILE_NAME_INFORMATION info)
{
    UNICODE_STRING rel;
    return PathAfterVolume(info, &rel) ? ClassifyZone(&rel) : 0;
}

// cheap pre-filter on a raw (possibly relative) open name, so the normalized
// name lookup only happens for files that can land in a zone
static BOOLEAN RawNameMayBeZoned(const WCHAR *buf, USHORT bytes)
{
    if (!buf || !bytes) return FALSE;
    return EndsWithI(buf, bytes, g_PfExt) || EndsWithI(buf, bytes, g_EvtxExt) ||
           EndsWithI(buf, bytes, g_SvchostLeaf) || EndsWithI(buf, bytes, g_SpoolsvLeaf) ||
           EndsWithI(buf, bytes, g_ExplorerLeaf);
}

static BOOLEAN ProcessIsServiceHost(PEPROCESS proc)
{
    if (!proc) return FALSE;
    PUNICODE_STRING name = NULL;
    BOOLEAN hit = FALSE;
    if (NT_SUCCESS(SeLocateProcessImageName(proc, &name)) && name && name->Buffer)
        hit = EndsWithI(name->Buffer, name->Length, g_SvchostPath);
    if (name) ExFreePool(name);
    return hit;
}

// SysMain owns prefetch and EventLog owns the .evtx files; both live in
// svchost. ppl callers are the av engines and windows servicing.
static BOOLEAN ZoneRequestorExempt(PFLT_CALLBACK_DATA Data, ULONG zone)
{
    if (zone & FILE_EVT_FLAG_HV_DROP) return FALSE;

    PEPROCESS proc = FltGetRequestorProcess(Data);
    if (!proc) return FALSE;
    if (PsIsProtectedProcess(proc) || PsIsProtectedProcessLight(proc)) return TRUE;
    return ProcessIsServiceHost(proc);
}

static BOOLEAN CreateHasWriteIntent(PFLT_CALLBACK_DATA Data)
{
    ULONG disposition = Data->Iopb->Parameters.Create.Options >> 24;
    ACCESS_MASK access = Data->Iopb->Parameters.Create.SecurityContext
                       ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0;

    if (access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL)) return TRUE;
    return disposition == FILE_SUPERSEDE || disposition == FILE_CREATE ||
           disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF;
}

static BOOLEAN CreateDeletesOnClose(PFLT_CALLBACK_DATA Data)
{
    return (Data->Iopb->Parameters.Create.Options & FILE_DELETE_ON_CLOSE) != 0;
}

#define FS_CREATE_CTX_DRIVER  ((PVOID)(ULONG_PTR)1)
#define FS_CREATE_CTX_ZONE    ((PVOID)(ULONG_PTR)2)

static FLT_PREOP_CALLBACK_STATUS FLTAPI FsPreCreate(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *Ctx)
{
    UNREFERENCED_PARAMETER(FltObjects);
    *Ctx = NULL;

    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!HandlerGateAllowed(AC_H_FSFILTER)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (Data->Iopb->Parameters.Create.Options & FILE_DIRECTORY_FILE) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    BOOLEAN write = CreateHasWriteIntent(Data);
    if (!write && !CreateDeletesOnClose(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    // cheap reject on the raw open name before paying for name normalization
    PFILE_OBJECT fo = Data->Iopb->TargetFileObject;
    if (!fo) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (write && EndsWithI(fo->FileName.Buffer, fo->FileName.Length, g_SysExt))
    {
        *Ctx = FS_CREATE_CTX_DRIVER;
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }
    if (RawNameMayBeZoned(fo->FileName.Buffer, fo->FileName.Length))
    {
        *Ctx = FS_CREATE_CTX_ZONE;
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI FsPostCreate(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                      PVOID Ctx, FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);

    if (Flags & FLTFL_POST_OPERATION_DRAINING) return FLT_POSTOP_FINISHED_PROCESSING;
    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE) return FLT_POSTOP_FINISHED_PROCESSING;

    PFLT_FILE_NAME_INFORMATION info = NULL;
    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info)))
        return FLT_POSTOP_FINISHED_PROCESSING;

    if (NT_SUCCESS(FltParseFileNameInformation(info)))
    {
        ULONG flags = 0;
        ULONG_PTR how = Data->IoStatus.Information;
        if (how == FILE_CREATED)                              flags |= FILE_EVT_FLAG_NEW_FILE;
        if (how == FILE_OVERWRITTEN || how == FILE_SUPERSEDED) flags |= FILE_EVT_FLAG_OVERWRITE;

        if (Ctx == FS_CREATE_CTX_DRIVER)
        {
            Report(Data, FILE_EVT_OP_CREATE_WRITE, flags | FILE_EVT_FLAG_DRIVER_EXT, &info->Name, NULL, &info->ParentDir);
        }
        else
        {
            ULONG zone = ClassifyNameInfo(info);
            if (zone && !ZoneRequestorExempt(Data, zone))
            {
                ULONG op = CreateDeletesOnClose(Data) ? FILE_EVT_OP_DELETE : FILE_EVT_OP_CREATE_WRITE;
                if (op == FILE_EVT_OP_CREATE_WRITE && (flags & FILE_EVT_FLAG_OVERWRITE) && !(zone & FILE_EVT_FLAG_HV_DROP))
                    op = FILE_EVT_OP_TRUNCATE;
                ReportZone(Data, op, zone | flags, &info->Name, NULL);
            }
        }
    }

    FltReleaseFileNameInformation(info);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static VOID CheckZoneRename(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                            PFILE_RENAME_INFORMATION ren, BOOLEAN srcMaybe, BOOLEAN dstMaybe)
{
    PFLT_FILE_NAME_INFORMATION dest = NULL;
    PFLT_FILE_NAME_INFORMATION src = NULL;

    if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &src)))
        (VOID)FltParseFileNameInformation(src);
    if (NT_SUCCESS(FltGetDestinationFileNameInformation(FltObjects->Instance, FltObjects->FileObject,
                                                         ren->RootDirectory, ren->FileName, ren->FileNameLength,
                                                         FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &dest)))
        (VOID)FltParseFileNameInformation(dest);

    ULONG srcZone = (srcMaybe && src) ? ClassifyNameInfo(src) : 0;
    ULONG dstZone = (dstMaybe && dest) ? ClassifyNameInfo(dest) : 0;

    // for RENAME_FROM the record's SourcePath carries the new name
    if (srcZone && !ZoneRequestorExempt(Data, srcZone))
        ReportZone(Data, FILE_EVT_OP_RENAME_FROM, srcZone, &src->Name, dest ? &dest->Name : NULL);
    if (dstZone && !ZoneRequestorExempt(Data, dstZone))
        ReportZone(Data, FILE_EVT_OP_RENAME_TO, dstZone, &dest->Name, src ? &src->Name : NULL);

    if (src)  FltReleaseFileNameInformation(src);
    if (dest) FltReleaseFileNameInformation(dest);
}

static VOID CheckDriverRename(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PFILE_RENAME_INFORMATION ren)
{
    PFLT_FILE_NAME_INFORMATION dest = NULL;
    PFLT_FILE_NAME_INFORMATION src = NULL;

    if (NT_SUCCESS(FltGetDestinationFileNameInformation(FltObjects->Instance, FltObjects->FileObject,
                                                         ren->RootDirectory, ren->FileName, ren->FileNameLength,
                                                         FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &dest)) &&
        NT_SUCCESS(FltParseFileNameInformation(dest)))
    {
        if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &src)))
            (VOID)FltParseFileNameInformation(src);

        Report(Data, FILE_EVT_OP_RENAME_TO, FILE_EVT_FLAG_DRIVER_EXT,
               &dest->Name, src ? &src->Name : NULL, &dest->ParentDir);
    }

    if (src)  FltReleaseFileNameInformation(src);
    if (dest) FltReleaseFileNameInformation(dest);
}

static VOID CheckZoneMutation(PFLT_CALLBACK_DATA Data, ULONG op)
{
    PFLT_FILE_NAME_INFORMATION info = NULL;
    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info)))
        return;

    if (NT_SUCCESS(FltParseFileNameInformation(info)))
    {
        ULONG zone = ClassifyNameInfo(info);
        if (zone && !ZoneRequestorExempt(Data, zone))
            ReportZone(Data, op, zone, &info->Name, NULL);
    }
    FltReleaseFileNameInformation(info);
}

static ULONG SetInfoZoneOp(PFLT_CALLBACK_DATA Data)
{
    PVOID buf = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    ULONG len = Data->Iopb->Parameters.SetFileInformation.Length;
    if (!buf) return 0;

    switch (Data->Iopb->Parameters.SetFileInformation.FileInformationClass)
    {
    case FileDispositionInformation:
        if (len >= sizeof(FILE_DISPOSITION_INFORMATION) && ((PFILE_DISPOSITION_INFORMATION)buf)->DeleteFile)
            return FILE_EVT_OP_DELETE;
        return 0;
    case FileDispositionInformationEx:
        if (len >= sizeof(FILE_DISPOSITION_INFORMATION_EX) &&
            (((PFILE_DISPOSITION_INFORMATION_EX)buf)->Flags & FILE_DISPOSITION_DELETE))
            return FILE_EVT_OP_DELETE;
        return 0;
    case FileEndOfFileInformation:
        // the "zero bytes" trick keeps the file but empties it
        if (len >= sizeof(FILE_END_OF_FILE_INFORMATION) &&
            ((PFILE_END_OF_FILE_INFORMATION)buf)->EndOfFile.QuadPart == 0)
            return FILE_EVT_OP_TRUNCATE;
        return 0;
    case FileBasicInformation:
    {
        if (len < sizeof(FILE_BASIC_INFORMATION)) return 0;
        PFILE_BASIC_INFORMATION b = (PFILE_BASIC_INFORMATION)buf;
        // 0 means "leave alone" and -1 / -2 only toggle auto-updates
        BOOLEAN sets = b->CreationTime.QuadPart > 0 || b->LastWriteTime.QuadPart > 0 ||
                       b->ChangeTime.QuadPart > 0;
        return sets ? FILE_EVT_OP_TIMESTOMP : 0;
    }
    default:
        return 0;
    }
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI FsPreSetInfo(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *Ctx)
{
    *Ctx = NULL;

    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!HandlerGateAllowed(AC_H_FSFILTER)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    PFILE_OBJECT fo = FltObjects->FileObject;
    BOOLEAN srcMaybe = fo && RawNameMayBeZoned(fo->FileName.Buffer, fo->FileName.Length);

    FILE_INFORMATION_CLASS cls = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (cls == FileRenameInformation || cls == FileRenameInformationEx)
    {
        PFILE_RENAME_INFORMATION ren = (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
        ULONG len = Data->Iopb->Parameters.SetFileInformation.Length;
        const ULONG nameOff = (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
        if (!ren || len < nameOff || ren->FileNameLength > len - nameOff || ren->FileNameLength > MAXUSHORT)
            return FLT_PREOP_SUCCESS_NO_CALLBACK;

        // installers and loaders that write "x.tmp" / "x.dll_e" and rename it
        // to .sys never trip the create path, so renames get their own look
        if (EndsWithI(ren->FileName, (USHORT)ren->FileNameLength, g_SysExt))
            CheckDriverRename(Data, FltObjects, ren);

        BOOLEAN dstMaybe = RawNameMayBeZoned(ren->FileName, (USHORT)ren->FileNameLength);
        if (srcMaybe || dstMaybe)
            CheckZoneRename(Data, FltObjects, ren, srcMaybe, dstMaybe);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!srcMaybe) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG op = SetInfoZoneOp(Data);
    if (op) CheckZoneMutation(Data, op);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

// icacls deny-write on the prefetch folder is the classic way to stop SysMain
// producing new .pf files without touching the service
static FLT_PREOP_CALLBACK_STATUS FLTAPI FsPreSetSecurity(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *Ctx)
{
    UNREFERENCED_PARAMETER(FltObjects);
    *Ctx = NULL;

    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!HandlerGateAllowed(AC_H_FSFILTER)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    SECURITY_INFORMATION si = Data->Iopb->Parameters.SetSecurity.SecurityInformation;
    if (!(si & (DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION))) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    CheckZoneMutation(Data, FILE_EVT_OP_SET_SECURITY);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI FsPreFsControl(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *Ctx)
{
    *Ctx = NULL;

    UCHAR minor = Data->Iopb->MinorFunction;
    if (minor != IRP_MN_USER_FS_REQUEST && minor != IRP_MN_KERNEL_CALL) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG code = Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
    if (code != FSCTL_DELETE_USN_JOURNAL && code != FSCTL_CREATE_USN_JOURNAL) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!HandlerGateAllowed(AC_H_FSFILTER)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG op = FILE_EVT_OP_USN_CREATE;
    if (code == FSCTL_DELETE_USN_JOURNAL)
    {
        // USN_DELETE_FLAG_NOTIFY alone just waits on a pending delete
        ULONG delFlags = 0;
        PVOID in = Data->Iopb->Parameters.FileSystemControl.Buffered.SystemBuffer;
        if (in && Data->Iopb->Parameters.FileSystemControl.Buffered.InputBufferLength >= sizeof(DELETE_USN_JOURNAL_DATA))
        {
            __try
            {
                delFlags = ((PDELETE_USN_JOURNAL_DATA)in)->DeleteFlags;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                delFlags = 0;
            }
        }
        if (!(delFlags & USN_DELETE_FLAG_DELETE)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
        op = FILE_EVT_OP_USN_DELETE;
    }
    else
    {
        // search indexer and the service hosts (re)create journals routinely
        PEPROCESS proc = FltGetRequestorProcess(Data);
        if (proc && AcPsGetProcessImageFileName)
        {
            PCHAR img = AcPsGetProcessImageFileName(proc);
            CHAR lower[16] = { 0 };
            if (img) CoreStrCopyA(lower, sizeof(lower), img);
            CoreLowercaseA(lower);
            if (CoreMemFind(lower, CoreStrLenA(lower), g_SearchIndexer, CoreStrLenA(g_SearchIndexer)) == lower)
                return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        if (ProcessIsServiceHost(proc)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    WCHAR volBuf[128];
    UNICODE_STRING vol;
    vol.Buffer = volBuf;
    vol.Length = 0;
    vol.MaximumLength = sizeof(volBuf);
    ULONG needed = 0;
    if (!FltObjects->Volume || !NT_SUCCESS(FltGetVolumeName(FltObjects->Volume, &vol, &needed)))
        vol.Length = 0;

    ReportZone(Data, op, FILE_EVT_FLAG_USN, &vol, NULL);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION kOperations[] =
{
    { IRP_MJ_CREATE,              0, FsPreCreate,      FsPostCreate },
    { IRP_MJ_SET_INFORMATION,     0, FsPreSetInfo,     NULL },
    { IRP_MJ_SET_SECURITY,        0, FsPreSetSecurity, NULL },
    { IRP_MJ_FILE_SYSTEM_CONTROL, 0, FsPreFsControl,   NULL },
    { IRP_MJ_OPERATION_END }
};

// no FilterUnloadCallback: fltmc can't detach us. teardown only happens
// through our own DriverUnload, which calls FsFilterStop.
static const FLT_REGISTRATION kRegistration =
{
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    kOperations,
    NULL,
};

#define FS_DECODE(name, buf) CoreStrDecodeW(kEnc##name, sizeof(kEnc##name), kSeed##name, buf, ARRAYSIZE(buf))

NTSTATUS FsFilterStart(PDRIVER_OBJECT DriverObject)
{
    if (g_Filter) return STATUS_SUCCESS;

    FS_DECODE(SysExt, g_SysExt);
    FS_DECODE(DriversDir, g_DriversDir);
    FS_DECODE(PrefetchDir, g_PrefetchDir);
    FS_DECODE(EvtxDir, g_EvtxDir);
    FS_DECODE(HvDropSvchost, g_HvDropPaths[0]);
    FS_DECODE(HvDropSpoolsv, g_HvDropPaths[1]);
    FS_DECODE(HvDropExplorer, g_HvDropPaths[2]);
    FS_DECODE(PfExt, g_PfExt);
    FS_DECODE(EvtxExt, g_EvtxExt);
    FS_DECODE(SvchostLeaf, g_SvchostLeaf);
    FS_DECODE(SpoolsvLeaf, g_SpoolsvLeaf);
    FS_DECODE(ExplorerLeaf, g_ExplorerLeaf);
    FS_DECODE(SvchostPath, g_SvchostPath);
    CoreStrDecodeA(kEncSearchIndexer, sizeof(kEncSearchIndexer), kSeedSearchIndexer, g_SearchIndexer, ARRAYSIZE(g_SearchIndexer));
    RtlZeroMemory(g_Dedupe, sizeof(g_Dedupe));

    PFLT_FILTER filter = NULL;
    NTSTATUS s = FltRegisterFilter(DriverObject, &kRegistration, &filter);
    if (!NT_SUCCESS(s)) return s;

    s = FltStartFiltering(filter);
    if (!NT_SUCCESS(s))
    {
        FltUnregisterFilter(filter);
        return s;
    }

    g_Filter = filter;
    return STATUS_SUCCESS;
}

VOID FsFilterStop(VOID)
{
    if (!g_Filter) return;
    FltUnregisterFilter(g_Filter);
    g_Filter = NULL;
}
