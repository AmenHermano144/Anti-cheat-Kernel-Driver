#pragma once

#include "core.h"

#define SELF_INTG_DIGEST_LEN  32

// must run inside DriverEntry: the reloc directory is discardable and goes
// away once DriverEntry returns.
NTSTATUS SelfIntegrityCaptureLayout(PDRIVER_OBJECT DriverObject);

NTSTATUS SelfIntegrityBaseline(VOID);
NTSTATUS SelfIntegrityVerify(VOID);
VOID     SelfIntegrityShutdown(VOID);

// branchless environment digest folded into the session kdf. the backend
// knows the clean value per build (tools/self_hash.py), so any patch that
// flips a local verdict or touches our code yields a session key nobody
// can talk to.
VOID     SelfIntegrityComputeAttest(UCHAR outDigest[SELF_INTG_DIGEST_LEN]);
