#pragma once

#include "core.h"

NTSTATUS PeriphGuardStart(PDRIVER_OBJECT DriverObject);
VOID     PeriphGuardStop(VOID);
