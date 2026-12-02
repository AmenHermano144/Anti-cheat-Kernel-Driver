#pragma once

#include "core.h"

NTSTATUS HostIntegrityInit(VOID);
VOID     HostIntegrityShutdown(VOID);

VOID     HostIntegrityOnThreadCreate(HANDLE ProcessId, HANDLE ThreadId);
VOID     HostIntegrityOnUserImageLoad(HANDLE ProcessId, PUNICODE_STRING FullImageName, PIMAGE_INFO ImageInfo);

NTSTATUS HostIntegrityVerify(VOID);
