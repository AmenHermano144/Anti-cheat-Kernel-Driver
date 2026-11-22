#include "usermod.h"
#include "imports.h"

#define USERMOD_MAX_MODULES 1024

typedef struct _CORE_LDR_DATA_TABLE_ENTRY
{
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} CORE_LDR_DATA_TABLE_ENTRY, *PCORE_LDR_DATA_TABLE_ENTRY;

typedef struct _CORE_PEB_LDR_DATA
{
    ULONG      Length;
    UCHAR      Initialized;
    PVOID      SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} CORE_PEB_LDR_DATA, *PCORE_PEB_LDR_DATA;

typedef struct _CORE_PEB
{
    UCHAR  InheritedAddressSpace;
    UCHAR  ReadImageFileExecOptions;
    UCHAR  BeingDebugged;
    UCHAR  BitField;
    PVOID  Mutant;
    PVOID  ImageBaseAddress;
    PCORE_PEB_LDR_DATA Ldr;
} CORE_PEB, *PCORE_PEB;

// these mirror the native x64 layouts, so they must keep natural alignment.
C_ASSERT(FIELD_OFFSET(CORE_PEB, Ldr) == 0x18);
C_ASSERT(FIELD_OFFSET(CORE_PEB_LDR_DATA, InLoadOrderModuleList) == 0x10);
C_ASSERT(FIELD_OFFSET(CORE_LDR_DATA_TABLE_ENTRY, DllBase) == 0x30);
C_ASSERT(FIELD_OFFSET(CORE_LDR_DATA_TABLE_ENTRY, SizeOfImage) == 0x40);
C_ASSERT(FIELD_OFFSET(CORE_LDR_DATA_TABLE_ENTRY, BaseDllName) == 0x58);

// everything behind the peb belongs to the target process. probe so a pointer
// swapped for a kernel address gets rejected, and copy out before looking at
// it so the contents can't change between the check and the use. raises, so
// only call it under __try.
static VOID ReadUser(PVOID dst, const VOID *src, SIZE_T len)
{
    ProbeForRead((PVOID)src, len, 1);
    RtlCopyMemory(dst, src, len);
}

NTSTATUS UsermodWalkProcessModules(HANDLE ProcessId, USERMOD_ITER_CB cb, PVOID userCtx)
{
    if (!cb) return STATUS_INVALID_PARAMETER;

    PEPROCESS proc = NULL;
    NTSTATUS s = PsLookupProcessByProcessId(ProcessId, &proc);
    if (!NT_SUCCESS(s)) return s;

    KAPC_STATE apc;
    KeStackAttachProcess(proc, &apc);

    PCORE_PEB peb = (PCORE_PEB)PsGetProcessPeb(proc);
    if (!peb)
    {
        KeUnstackDetachProcess(&apc);
        ObDereferenceObject(proc);
        return STATUS_NOT_FOUND;
    }

    s = STATUS_SUCCESS;
    __try
    {
        CORE_PEB pebCopy;
        ReadUser(&pebCopy, peb, sizeof(pebCopy));

        if (!pebCopy.Ldr)
        {
            s = STATUS_NOT_FOUND;
        }
        else
        {
            PLIST_ENTRY head = &pebCopy.Ldr->InLoadOrderModuleList;
            LIST_ENTRY headCopy;
            ReadUser(&headCopy, head, sizeof(headCopy));

            PLIST_ENTRY node = headCopy.Flink;
            for (ULONG guard = 0; node && node != head && guard < USERMOD_MAX_MODULES; guard++)
            {
                CORE_LDR_DATA_TABLE_ENTRY e;
                ReadUser(&e, CONTAINING_RECORD(node, CORE_LDR_DATA_TABLE_ENTRY, InLoadOrderLinks), sizeof(e));

                USERMOD_ITER_CB_CTX ctx;
                ctx.OpaqueBase = e.DllBase;
                ctx.Size = e.SizeOfImage;
                ctx.NamePtr = e.BaseDllName.Buffer;
                ctx.NameLen = e.BaseDllName.Length;

                if (!cb(&ctx, userCtx)) break;

                node = e.InLoadOrderLinks.Flink;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        s = GetExceptionCode();
    }

    KeUnstackDetachProcess(&apc);
    ObDereferenceObject(proc);
    return s;
}
