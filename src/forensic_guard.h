#pragma once

#include "core.h"

NTSTATUS ForensicGuardPrepare(PCUNICODE_STRING RegistryPath);
NTSTATUS ForensicGuardStart(PDRIVER_OBJECT DriverObject);
VOID     ForensicGuardStop(VOID);

NTSTATUS ForensicGuardVerify(VOID);
