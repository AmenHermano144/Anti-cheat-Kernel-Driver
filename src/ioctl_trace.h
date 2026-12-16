#pragma once

#include "core.h"

NTSTATUS IoctlTraceInit(VOID);
VOID     IoctlTraceShutdown(VOID);
NTSTATUS IoctlTraceAttach(PDRIVER_OBJECT Driver);
