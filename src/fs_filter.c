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

static PFLT_FILTER   g_Filter = NULL;
static WCHAR         g_SysExt[8];
static WCHAR         g_DriversDir[32];
static ULONG64       g_Dedupe[FS_DEDUPE_SLOTS];
static volatile LONG g_DedupeCursor = 0;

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

static BOOLEAN DedupeHit(const UNICODE_STRING *path, ULONG op)
{
    ULONG64 h = CoreFnv1a64(path->Buffer, path->Length) ^ op;
    for (ULONG i = 0; i < FS_DEDUPE_SLOTS; i++)
        if (g_Dedupe[i] == h) return TRUE;

    LONG slot = InterlockedIncrement(&g_DedupeCursor) & (FS_DEDUPE_SLOTS - 1);
    g_Dedupe[slot] = h;
    return FALSE;
}

static USHORT CopyPath(WCHAR *dst, SIZE_T dstChars, const UNICODE_STRING *src)
{
    if (!src || !src->Buffer) return 0;
    SIZE_T chars = min((SIZE_T)(src->Length / sizeof(WCHAR)), dstChars);
    RtlCopyMemory(dst, src->Buffer, chars * sizeof(WCHAR));
    return (USHORT)(chars * sizeof(WCHAR));
}

static VOID Report(PFLT_CALLBACK_DATA Data, ULONG op, ULONG flags,
                   const UNICODE_STRING *path, const UNICODE_STRING *source,
                   const UNICODE_STRING *parentDir)
{
    if (DedupeHit(path, op)) return;

    WIRE_FILE_EVENT rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ProcessId = (ULONG64)(ULONG_PTR)PsGetCurrentProcessId();
    rec.ThreadId  = (ULONG64)(ULONG_PTR)PsGetCurrentThreadId();
    rec.Operation = op;
    rec.Flags     = flags;

    if (op == FILE_EVT_OP_CREATE_WRITE)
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
    }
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

static FLT_PREOP_CALLBACK_STATUS FLTAPI FsPreCreate(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *Ctx)
{
    UNREFERENCED_PARAMETER(FltObjects);
    *Ctx = NULL;

    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!HandlerGateAllowed(AC_H_FSFILTER)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (Data->Iopb->Parameters.Create.Options & FILE_DIRECTORY_FILE) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!CreateHasWriteIntent(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    // cheap reject on the raw open name before paying for name normalization
    PFILE_OBJECT fo = Data->Iopb->TargetFileObject;
    if (!fo || !EndsWithI(fo->FileName.Buffer, fo->FileName.Length, g_SysExt)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI FsPostCreate(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                      PVOID Ctx, FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Ctx);

    if (Flags & FLTFL_POST_OPERATION_DRAINING) return FLT_POSTOP_FINISHED_PROCESSING;
    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE) return FLT_POSTOP_FINISHED_PROCESSING;

    PFLT_FILE_NAME_INFORMATION info = NULL;
    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &info)))
        return FLT_POSTOP_FINISHED_PROCESSING;

    if (NT_SUCCESS(FltParseFileNameInformation(info)))
    {
        ULONG flags = FILE_EVT_FLAG_DRIVER_EXT;
        ULONG_PTR how = Data->IoStatus.Information;
        if (how == FILE_CREATED)                              flags |= FILE_EVT_FLAG_NEW_FILE;
        if (how == FILE_OVERWRITTEN || how == FILE_SUPERSEDED) flags |= FILE_EVT_FLAG_OVERWRITE;

        Report(Data, FILE_EVT_OP_CREATE_WRITE, flags, &info->Name, NULL, &info->ParentDir);
    }

    FltReleaseFileNameInformation(info);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

// installers and loaders that write "x.tmp" / "x.dll_e" and rename it to
// .sys never trip the create path, so renames get their own look.
static FLT_PREOP_CALLBACK_STATUS FLTAPI FsPreSetInfo(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *Ctx)
{
    *Ctx = NULL;

    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!HandlerGateAllowed(AC_H_FSFILTER)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    FILE_INFORMATION_CLASS cls = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (cls != FileRenameInformation && cls != FileRenameInformationEx) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    PFILE_RENAME_INFORMATION ren = (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    ULONG len = Data->Iopb->Parameters.SetFileInformation.Length;
    const ULONG nameOff = (ULONG)FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    if (!ren || len < nameOff || ren->FileNameLength > len - nameOff || ren->FileNameLength > MAXUSHORT)
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (!EndsWithI(ren->FileName, (USHORT)ren->FileNameLength, g_SysExt)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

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
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION kOperations[] =
{
    { IRP_MJ_CREATE,          0, FsPreCreate,  FsPostCreate },
    { IRP_MJ_SET_INFORMATION, 0, FsPreSetInfo, NULL },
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

NTSTATUS FsFilterStart(PDRIVER_OBJECT DriverObject)
{
    if (g_Filter) return STATUS_SUCCESS;

    CoreStrDecodeW(kEncSysExt, sizeof(kEncSysExt), kSeedSysExt, g_SysExt, ARRAYSIZE(g_SysExt));
    CoreStrDecodeW(kEncDriversDir, sizeof(kEncDriversDir), kSeedDriversDir, g_DriversDir, ARRAYSIZE(g_DriversDir));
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
