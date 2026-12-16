#include "handler_gate.h"
#include "crypto.h"

typedef struct _AC_GATE_STATE
{
    KSPIN_LOCK  Lock;
    UCHAR       Flags[AC_GATE_FLAG_BYTES];
    ULONG       Epoch;
    volatile LONG Ready;
} AC_GATE_STATE, *PAC_GATE_STATE;

#pragma pack(push, 1)
typedef struct _AC_GATE_SIGNED_MSG
{
    UCHAR Label[14];
    UCHAR Binding[CRYPTO_BINDING_LEN];
    UCHAR Body[FIELD_OFFSET(AC_GATE_PUSH, Signature)];
} AC_GATE_SIGNED_MSG;
#pragma pack(pop)

static const UCHAR g_GateLabel[14] = { 'c','o','r','e','a','c','-','g','a','t','e','-','v','1' };

static AC_GATE_STATE g_Gate;

// handlers that run privileged sequences which have to be canaried per os
// build first. they stay dark until a signed push turns them on. ntdll diff
// also trips on av/edr products that hook user-mode ntdll, so it needs a
// per-fleet allowlist before it can ship on.
// retro strip writes GrantedAccessBits straight into foreign handle tables
// through an undocumented entry layout; the sweep reports either way, the
// write waits for a signed push once the layout is confirmed per build.
// hv msr probes write lstar/debugctl for a few instructions; same treatment.
// the ioctl tap swaps a foreign driver's dispatch slot and has to stay in
// front of it until unload.
static const AC_HANDLER_ID kDefaultOff[] = { AC_H_HVTRAP, AC_H_NTDLLDIFF, AC_H_RETROSTRIP, AC_H_HVMSR,
                                             AC_H_IOCTLTRACE };

static VOID HandlerGateSetDefaults(UCHAR flags[AC_GATE_FLAG_BYTES])
{
    for (ULONG i = 0; i < AC_GATE_FLAG_BYTES; i++) flags[i] = 0xFF;

    for (ULONG i = 0; i < ARRAYSIZE(kDefaultOff); i++)
    {
        UCHAR bit = AC_GATE_BIT_INDEX(kDefaultOff[i]);
        flags[bit >> 3] &= (UCHAR)~(1u << (bit & 7));
    }
}

NTSTATUS HandlerGateInit(VOID)
{
    RtlZeroMemory(&g_Gate, sizeof(g_Gate));
    KeInitializeSpinLock(&g_Gate.Lock);
    HandlerGateSetDefaults(g_Gate.Flags);
    g_Gate.Epoch = 1;
    InterlockedExchange(&g_Gate.Ready, 1);
    return STATUS_SUCCESS;
}

VOID HandlerGateShutdown(VOID)
{
    InterlockedExchange(&g_Gate.Ready, 0);
}

BOOLEAN HandlerGateAllowed(AC_HANDLER_ID id)
{
    // the gate tunes noisy modules, it is not an off switch: these are how
    // the backend knows the driver is still alive and unpatched.
    if (id == AC_H_TAMPER || id == AC_H_HEARTBEAT || id == AC_H_SELFINTG) return TRUE;

    if (!InterlockedCompareExchange(&g_Gate.Ready, 0, 0))
    {
        for (ULONG i = 0; i < ARRAYSIZE(kDefaultOff); i++)
            if (kDefaultOff[i] == id) return FALSE;
        return TRUE;
    }
    if ((ULONG)id >= AC_HANDLER_COUNT) return TRUE;

    UCHAR bit = AC_GATE_BIT_INDEX(id);
    UCHAR b   = g_Gate.Flags[bit >> 3];
    return ((b >> (bit & 7)) & 1) != 0;
}

ULONG HandlerGateEpoch(VOID)
{
    return (ULONG)InterlockedCompareExchange((volatile LONG *)&g_Gate.Epoch, 0, 0);
}

// the push has to be signed by the backend over the current session binding,
// so holding a session is not enough to change the gate and a push captured
// in one session is dead in the next.
static NTSTATUS HandlerGateVerifyPush(const AC_GATE_PUSH *p)
{
    AC_GATE_SIGNED_MSG msg;
    RtlCopyMemory(msg.Label, g_GateLabel, sizeof(msg.Label));

    NTSTATUS s = CryptoGetSessionBinding(msg.Binding);
    if (!NT_SUCCESS(s)) return s;

    RtlCopyMemory(msg.Body, p, sizeof(msg.Body));
    return CryptoVerifyBackendSignature(&msg, sizeof(msg), p->Signature);
}

NTSTATUS HandlerGateApply(const UCHAR *blob, ULONG len)
{
    if (!blob || len < sizeof(AC_GATE_PUSH)) return STATUS_INVALID_PARAMETER;

    AC_GATE_PUSH push;
    RtlCopyMemory(&push, blob, sizeof(push));

    if (push.Magic != AC_GATE_PUSH_MAGIC) return STATUS_INVALID_PARAMETER;
    if (!NT_SUCCESS(HandlerGateVerifyPush(&push))) return STATUS_INVALID_PARAMETER;

    KIRQL irql;
    KeAcquireSpinLock(&g_Gate.Lock, &irql);

    if (push.Epoch <= g_Gate.Epoch)
    {
        KeReleaseSpinLock(&g_Gate.Lock, irql);
        return STATUS_INVALID_PARAMETER;
    }

    RtlCopyMemory(g_Gate.Flags, push.Flags, AC_GATE_FLAG_BYTES);
    g_Gate.Epoch = push.Epoch;

    KeReleaseSpinLock(&g_Gate.Lock, irql);
    return STATUS_SUCCESS;
}

VOID HandlerGateSnapshot(UCHAR flagsOut[AC_GATE_FLAG_BYTES], ULONG *epochOut)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_Gate.Lock, &irql);
    if (flagsOut) RtlCopyMemory(flagsOut, g_Gate.Flags, AC_GATE_FLAG_BYTES);
    if (epochOut) *epochOut = g_Gate.Epoch;
    KeReleaseSpinLock(&g_Gate.Lock, irql);
}
