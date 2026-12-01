#pragma once

#include "core.h"

// writes the Instances/altitude keys under our service key. has to run from
// DriverEntry while RegistryPath is still valid; FltRegisterFilter fails
// with STATUS_OBJECT_NAME_NOT_FOUND without them.
NTSTATUS FsFilterPrepare(PUNICODE_STRING RegistryPath);

NTSTATUS FsFilterStart(PDRIVER_OBJECT DriverObject);
VOID     FsFilterStop(VOID);
