#pragma once

#include "core.h"

#define HOOK_PROCESS_STRIP_MASK   (0x0001u | 0x0002u | 0x0008u | 0x0010u | 0x0020u | 0x0040u | 0x0200u | 0x0800u)
#define HOOK_THREAD_STRIP_MASK    (0x0001u | 0x0002u | 0x0010u | 0x0020u | 0x0080u | 0x0100u | 0x0200u)

// the ac client keeps PROCESS_TERMINATE / THREAD_TERMINATE: the launcher and
// the user must still be able to close it, and a dead client already shows up
// as a dropped session. suspend, memory access and injection are what a
// "stopped bypass" needs, and those go.
#define HOOK_CLIENT_PROCESS_STRIP_MASK  (HOOK_PROCESS_STRIP_MASK & ~0x0001u)
#define HOOK_CLIENT_THREAD_STRIP_MASK   (HOOK_THREAD_STRIP_MASK & ~0x0001u)

NTSTATUS HookAuditInit(VOID);
VOID     HookAuditShutdown(VOID);

NTSTATUS HookAuditRegisterCallbacks(VOID);
VOID     HookAuditUnregisterCallbacks(VOID);

NTSTATUS HookAuditOnUserImageLoad(HANDLE ProcessId, PUNICODE_STRING FullImageName, PIMAGE_INFO ImageInfo);
