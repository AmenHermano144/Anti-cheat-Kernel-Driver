#pragma once

#include "core.h"

NTSTATUS DispatchGuardBaseline(VOID);
NTSTATUS DispatchGuardVerify(VOID);
VOID     DispatchGuardShutdown(VOID);
