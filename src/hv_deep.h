#pragma once

#include "core.h"

NTSTATUS HvDeepInit(VOID);
VOID     HvDeepShutdown(VOID);
NTSTATUS HvDeepVerify(VOID);
