#pragma once

#include "core.h"

VOID     AcTamperInitBootCookie(VOID);
NTSTATUS AcTamperArm(VOID);
VOID     AcTamperDisarm(VOID);

VOID     AcTamperSetInitComplete(VOID);
VOID     AcTamperClearInitComplete(VOID);
BOOLEAN  AcTamperIsInitComplete(VOID);

BOOLEAN  AcTamperCheckLstar(VOID);
BOOLEAN  AcTamperCheckLstarFromNmi(VOID);
BOOLEAN  AcTamperCheckStackCookie(VOID);
BOOLEAN  AcTamperCheckDebugCtl(VOID);
BOOLEAN  AcTamperCheckDebugCtlFromNmi(VOID);

VOID     AcTamperOnViolation(ULONG reasonCode, PVOID extra);
VOID     AcTamperOnViolationFromNmi(ULONG reasonCode, ULONG64 extra);
BOOLEAN  AcTamperDrainNmiFlags(ULONG *outReason, ULONG64 *outObserved);

VOID     AcTamperMsrProbeEnter(ULONG cpu);
VOID     AcTamperMsrProbeLeave(ULONG cpu);

// sticky bitmask of self-defense violations (our code, our iat, lstar, the
// stack cookie). folded into the attest digest, so once set no new session
// key can match the backend's clean value.
ULONG    AcTamperLatchValue(VOID);
BOOLEAN  AcTamperLatchHas(ULONG reasonCode);

#define AC_TAMPER_REASON_LSTAR          0x1001
#define AC_TAMPER_REASON_STACK          0x1002
#define AC_TAMPER_REASON_DEBUGCTL       0x1003
#define AC_TAMPER_REASON_NMI_SKEW       0x1004
#define AC_TAMPER_REASON_PIDDB          0x1005
#define AC_TAMPER_REASON_MMUNLOADED     0x1006
#define AC_TAMPER_REASON_INPUT          0x1007
#define AC_TAMPER_REASON_REMOTE_THREAD  0x1008
#define AC_TAMPER_REASON_HOOK_INJECT    0x1009
#define AC_TAMPER_REASON_HANDLE_STRIP   0x100A
#define AC_TAMPER_REASON_OVERLAY        0x100B
#define AC_TAMPER_REASON_DMA            0x100C
#define AC_TAMPER_REASON_W32K_SYNTHMOUSE 0x100D
#define AC_TAMPER_REASON_W32K_APC_INJECT 0x100E
#define AC_TAMPER_REASON_MOUSE_POLLING   0x100F
#define AC_TAMPER_REASON_SECUREBOOT      0x1010
#define AC_TAMPER_REASON_HVCI            0x1011
#define AC_TAMPER_REASON_VBS             0x1012
#define AC_TAMPER_REASON_IOMMU           0x1013
#define AC_TAMPER_REASON_TPM_ATTEST      0x1014
#define AC_TAMPER_REASON_SUS_THREAD      0x1015
#define AC_TAMPER_REASON_VHD_MOUNT       0x1016
#define AC_TAMPER_REASON_SSDT            0x1017
#define AC_TAMPER_REASON_ANCHOR          0x1018
#define AC_TAMPER_REASON_READINESS       0x1019
#define AC_TAMPER_REASON_DXGK            0x101A
#define AC_TAMPER_REASON_SELF_TEXT       0x101B
#define AC_TAMPER_REASON_SELF_IAT        0x101C
#define AC_TAMPER_REASON_UNBACKED_CALLER 0x101D
#define AC_TAMPER_REASON_PT_TRACE        0x101E
#define AC_TAMPER_REASON_NMI_UNBACKED    0x101F
#define AC_TAMPER_REASON_HAL_DISPATCH    0x1020
#define AC_TAMPER_REASON_INPUT_FILTER    0x1021
#define AC_TAMPER_REASON_SYSTEM_THREAD   0x1022
#define AC_TAMPER_REASON_DISPATCH_HOOK   0x1023
#define AC_TAMPER_REASON_BYOVD_IOCTL     0x1024
