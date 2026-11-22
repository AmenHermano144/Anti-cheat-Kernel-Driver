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

static VOID HandlerGateSetAllOn(UCHAR flags[AC_GATE_FLAG_BYTES])
{
    for (ULONG i = 0; i < AC_GATE_FLAG_BYTES; i++) flags[i] = 0xFF;
}

NTSTATUS HandlerGateInit(VOID)
{
    RtlZeroMemory(&g_Gate, sizeof(g_Gate));
    KeInitializeSpinLock(&g_Gate.Lock);
    HandlerGateSetAllOn(g_Gate.Flags);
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
    // the gate tunes noisy modules, it is not an off switch: these two are how
    // the backend knows the driver is still alive and unpatched.
    if (id == AC_H_TAMPER || id == AC_H_HEARTBEAT) return TRUE;

    if (!InterlockedCompareExchange(&g_Gate.Ready, 0, 0)) return TRUE;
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
