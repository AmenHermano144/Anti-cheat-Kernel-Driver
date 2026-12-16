#pragma once

#include "core.h"

#define WIRE_RECORD_MAGIC_BASE  0x43416352u
#define WIRE_RECORD_MAGIC_MIX   0x9E3779B1u
#define WIRE_RECORD_VERSION     0x01

#define WIRE_MAGIC_FOR(type)    (WIRE_RECORD_MAGIC_BASE ^ ((ULONG)(UCHAR)(type) * WIRE_RECORD_MAGIC_MIX))

#define WIRE_REC_HEARTBEAT      0x24
#define WIRE_REC_MODULE_HB      0x25
#define WIRE_REC_PROCESS_ATTACH 0x1E
#define WIRE_REC_PROCESS_EXIT   0x1F
#define WIRE_REC_IMAGE_LOAD     0x26
#define WIRE_REC_BYOVD_HIT      0x29
#define WIRE_REC_MODULE_VERIFY  0x2B
#define WIRE_REC_PML4_ANOMALY   0x12
#define WIRE_REC_TAMPER         0x30
#define WIRE_REC_HWID_HELLO     0x40
#define WIRE_REC_HWID_DISK      0x41
#define WIRE_REC_HWID_MEMORY    0x42
#define WIRE_REC_HWID_EXTENDED  0x43
#define WIRE_REC_UNBACKED_EXEC  0x50
#define WIRE_REC_INPUT_HIJACK   0x51
#define WIRE_REC_PIDDB_TAMPER   0x52
#define WIRE_REC_MMUNLOADED_TAMPER 0x53
#define WIRE_REC_SIG_REJECT     0x55
#define WIRE_REC_HOOK_AUDIT     0x56
#define WIRE_REC_HANDLE_AUDIT   0x57
#define WIRE_REC_OVERLAY_DETECT 0x58
#define WIRE_REC_DMA_HIT        0x59
#define WIRE_REC_PAGE_WALK_ANOMALY 0x5A
#define WIRE_REC_WIN32K_HOOK    0x5B
#define WIRE_REC_MOUSE_POLLING  0x5C
#define WIRE_REC_SECUREBOOT_REPORT 0x5D
#define WIRE_REC_HVCI_REPORT    0x5E
#define WIRE_REC_OS_VERSION     0x5F
#define WIRE_REC_VBS_REPORT     0x60
#define WIRE_REC_IOMMU_REPORT   0x61
#define WIRE_REC_TPM_ATTEST     0x62
#define WIRE_REC_SUS_THREAD     0x63
#define WIRE_REC_VHD_MOUNT      0x64
#define WIRE_REC_HV_TIMING      0x65
#define WIRE_REC_HWID_HISTORY   0x66
#define WIRE_REC_TRUST_SIGNAL   0x67
#define WIRE_REC_SSDT_HOOK      0x68
#define WIRE_REC_DXGK_HOOK      0x69
#define WIRE_REC_HV_DEEP        0x6A
#define WIRE_REC_SELF_INTEGRITY 0x6B
#define WIRE_REC_IMAGE_VERIFY   0x6C
#define WIRE_REC_FILE_EVENT     0x6D
#define WIRE_REC_REG_EVENT      0x6E
#define WIRE_REC_TIME_SHIFT     0x6F
#define WIRE_REC_PERIPHERAL     0x70
#define WIRE_REC_HAL_DISPATCH   0x71
#define WIRE_REC_INPUT_FILTER   0x72
#define WIRE_REC_DISPATCH_HOOK  0x73
#define WIRE_REC_IOCTL_TRACE    0x74
#define WIRE_REC_TEARDOWN       0x02

#define MP_VERDICT_WAITING      0
#define MP_VERDICT_NATURAL      1
#define MP_VERDICT_SUSPICIOUS   2
#define MP_VERDICT_INJECTION    3

#define MP_FLAG_LOW_STDDEV            0x00000001
#define MP_FLAG_HIGH_BURST            0x00000002
#define MP_FLAG_SUPER_HIGH_HZ         0x00000004
#define MP_FLAG_MONSTER_BURST         0x00000008
#define MP_FLAG_QUEUE_LAYOUT_BAD      0x00000010
#define MP_FLAG_PACKET_COUNT_VAR      0x00000020

#define W32K_FN_SYNTH_MOUSE       1
#define W32K_FN_SYNTH_KEYBOARD    2

#define W32K_HOOK_FLAG_HASH_DRIFT       0x0001
#define W32K_HOOK_FLAG_JMP_PROLOGUE     0x0002
#define W32K_HOOK_FLAG_RESOLVE_FAILED   0x0004
#define W32K_HOOK_FLAG_MODULE_SHIFTED   0x0008
#define W32K_HOOK_FLAG_READ_FAILED      0x0010

#define PW_ANOM_PARSE_FAIL        0x00000001
#define PW_ANOM_RWX               0x00000002
#define PW_ANOM_WRITABLE_TEXT     0x00000004
#define PW_ANOM_NX_CLEARED_TEXT   0x00000008
#define PW_ANOM_HASH_DRIFT        0x00000010
#define PW_ANOM_TEXT_MISSING      0x00000020
#define PW_ANOM_LARGE_PAGE        0x00000040
#define PW_ANOM_HOLE_RATIO_HIGH   0x00000080
#define PW_ANOM_SECTION_SHRUNK    0x00000100
#define PW_ANOM_RACE_OR_UNMAPPED  0x00000200
#define PW_ANOM_NEW_MODULE        0x00000400

#define WIRE_HOOK_OP_REMOTE_THREAD   1
#define WIRE_HOOK_OP_PARASITE_DLL    2
#define WIRE_HOOK_OP_HANDLE_STRIP    3
#define WIRE_HOOK_OP_PRIVATE_THREAD  4
#define WIRE_HOOK_OP_HOST_D3D        5
#define WIRE_HOOK_OP_NTDLL_STUB      6
#define WIRE_HOOK_OP_UNBACKED_CALLER 7

#define WIRE_HOOK_FLAG_ALLOWED       0x0001
#define WIRE_HOOK_FLAG_STRIPPED      0x0002
#define WIRE_HOOK_FLAG_UNSIGNED      0x0004
#define WIRE_HOOK_FLAG_FOREIGN_DIR   0x0008
#define WIRE_HOOK_FLAG_NAME_MATCH    0x0010
#define WIRE_HOOK_FLAG_CROSS_PROC    0x0020
#define WIRE_HOOK_FLAG_PRIVATE_EXEC  0x0040
#define WIRE_HOOK_FLAG_MAPPED_EXEC   0x0080
#define WIRE_HOOK_FLAG_D3D_LEGACY    0x0100
#define WIRE_HOOK_FLAG_D3D_MODERN    0x0200
#define WIRE_HOOK_FLAG_UNBACKED_FRAME 0x0400
#define WIRE_HOOK_FLAG_KERNEL_HANDLE 0x0800

#define WIRE_HANDLE_FLAG_THREAD      0x0001
#define WIRE_HANDLE_FLAG_DUP         0x0002
#define WIRE_HANDLE_FLAG_AC_CLIENT   0x0004
#define WIRE_HANDLE_FLAG_RETRO       0x0008
#define WIRE_HANDLE_FLAG_PARENT      0x0010
#define WIRE_HANDLE_FLAG_ENFORCED    0x0020

#define TRUST_SIGNAL_KIND_HEURISTIC   1
#define TRUST_SIGNAL_KIND_INTEGRITY   2
#define TRUST_SIGNAL_KIND_ANOMALY     3
#define TRUST_SIGNAL_KIND_ENV         4
#define TRUST_SIGNAL_KIND_HARDWARE    5

#define TRUST_CONFIDENCE_LOW          25
#define TRUST_CONFIDENCE_MEDIUM       50
#define TRUST_CONFIDENCE_HIGH         75
#define TRUST_CONFIDENCE_CERTAIN     100

#define TRUST_SEVERITY_LOW            1
#define TRUST_SEVERITY_MEDIUM         2
#define TRUST_SEVERITY_HIGH           3

#pragma pack(push, 1)
typedef struct _WIRE_TRUST_SIGNAL
{
    ULONG   HandlerId;
    ULONG   Kind;
    ULONG   Severity;
    ULONG   Confidence;
    ULONG64 NumericValue;
    ULONG64 ContextPtr;
    ULONG64 BootCookie;
    ULONG   GateEpoch;
    ULONG   Reserved;
} WIRE_TRUST_SIGNAL, *PWIRE_TRUST_SIGNAL;

typedef struct _WIRE_RECORD_HEADER
{
    ULONG   Magic;
    UCHAR   Version;
    UCHAR   Type;
    USHORT  Flags;
    ULONG   Length;
    ULONG64 Sequence;
    ULONG64 Timestamp;
    UCHAR   Payload[1];
} WIRE_RECORD_HEADER, *PWIRE_RECORD_HEADER;

typedef struct _WIRE_HEARTBEAT
{
    ULONG64 BootCookie;
    ULONG   InitState;
    ULONG   Reserved;
} WIRE_HEARTBEAT, *PWIRE_HEARTBEAT;

#define WIRE_MOD_HB_PHASE_ARMED      1
#define WIRE_MOD_HB_PHASE_WORKING    2
#define WIRE_MOD_HB_PHASE_IDLE       3

typedef struct _WIRE_MODULE_HEARTBEAT
{
    ULONG   HandlerId;
    ULONG   Phase;
    ULONG64 TscTick;
    ULONG   GateEpoch;
    ULONG   Flags;
    ULONG64 BootCookie;
} WIRE_MODULE_HEARTBEAT, *PWIRE_MODULE_HEARTBEAT;

typedef struct _WIRE_PROCESS_ATTACH
{
    ULONG64 ProcessId;
    ULONG64 ParentProcessId;
    USHORT  ImagePathLen;
    UCHAR   ImagePath[520];
} WIRE_PROCESS_ATTACH, *PWIRE_PROCESS_ATTACH;

typedef struct _WIRE_IMAGE_LOAD
{
    ULONG64 ProcessId;
    ULONG64 ImageBase;
    ULONG   ImageSize;
    UCHAR   SystemImage;
    UCHAR   Reserved[3];
    USHORT  ImagePathLen;
    UCHAR   ImagePath[520];
} WIRE_IMAGE_LOAD, *PWIRE_IMAGE_LOAD;

#define BYOVD_MATCH_SUBSTRING_MANUAL    0x00000001
#define BYOVD_MATCH_SUBSTRING_LOL       0x00000002
#define BYOVD_MATCH_SHA256_LOL          0x00000004
#define BYOVD_MATCH_DEVICE_NAME         0x00000008
#define BYOVD_MATCH_DEVICE_NO_OWNER     0x00000010
#define BYOVD_MATCH_DEVICE_RENAMED      0x00000020
#define BYOVD_MATCH_FILE_HASH_FAILED    0x00000100

typedef struct _WIRE_BYOVD_HIT
{
    ULONG64 ImageBase;
    ULONG   ImageSize;
    ULONG   MatchFlags;
    ULONG64 Fnv1a64;
    UCHAR   ImageSha256[32];
    USHORT  MatchedPathLen;
    UCHAR   MatchedPath[260];
    USHORT  ImagePathLen;
    UCHAR   ImagePath[520];
} WIRE_BYOVD_HIT, *PWIRE_BYOVD_HIT;

typedef struct _WIRE_PML4_ANOMALY
{
    ULONG   Index;
    ULONG64 Observed;
    ULONG64 Expected;
    ULONG64 PhysicalBase;
} WIRE_PML4_ANOMALY, *PWIRE_PML4_ANOMALY;

typedef struct _WIRE_TAMPER
{
    ULONG   Reason;
    ULONG   CpuIndex;
    ULONG64 Observed;
    ULONG64 Expected;
} WIRE_TAMPER, *PWIRE_TAMPER;

typedef struct _WIRE_HWID_HELLO
{
    UCHAR   BiosVendor[64];
    UCHAR   SystemManufacturer[64];
    UCHAR   SystemProductName[64];
    UCHAR   BaseboardSerial[64];
    UCHAR   SystemUuid[16];
    ULONG   RamModuleCount;
} WIRE_HWID_HELLO, *PWIRE_HWID_HELLO;

// for nmi samples: Address = interrupted rip, SizeInBytes = interrupted rsp,
// PoolTag = cpu index
#define UNBACKED_FLAG_ODD_TAG         0x00000001
#define UNBACKED_FLAG_NMI_RIP         0x00000100

typedef struct _WIRE_UNBACKED_EXEC
{
    ULONG64 Address;
    ULONG64 SizeInBytes;
    ULONG   PoolTag;
    ULONG   Flags;
    UCHAR   FirstBytes[64];
} WIRE_UNBACKED_EXEC, *PWIRE_UNBACKED_EXEC;

typedef struct _WIRE_INPUT_HIJACK
{
    ULONG64 DeviceObject;
    ULONG64 SlotAddress;
    ULONG64 ExpectedCallback;
    ULONG64 ObservedCallback;
    ULONG64 ObservedCallbackModuleBase;
    UCHAR   DeviceClass;
    UCHAR   Reserved[7];
} WIRE_INPUT_HIJACK, *PWIRE_INPUT_HIJACK;

typedef struct _WIRE_PIDDB_TAMPER
{
    ULONG64 TablePointer;
    ULONG   ExpectedCount;
    ULONG   ObservedCount;
    ULONG64 ExpectedFnv;
    ULONG64 ObservedFnv;
} WIRE_PIDDB_TAMPER, *PWIRE_PIDDB_TAMPER;

typedef struct _WIRE_MMUNLOADED_TAMPER
{
    ULONG64 TablePointer;
    ULONG64 ExpectedFnv;
    ULONG64 ObservedFnv;
} WIRE_MMUNLOADED_TAMPER, *PWIRE_MMUNLOADED_TAMPER;

typedef struct _WIRE_SIG_REJECT
{
    ULONG64 ProcessId;
    ULONG64 ImageBase;
    ULONG   NtStatus;
    USHORT  ImagePathLen;
    UCHAR   ImagePath[520];
} WIRE_SIG_REJECT, *PWIRE_SIG_REJECT;

typedef struct _WIRE_HOOK_AUDIT
{
    ULONG   Operation;
    ULONG   DecisionFlags;
    ULONG64 TargetProcessId;
    ULONG64 CallerProcessId;
    ULONG64 CallerThreadId;
    ULONG64 SuspectAddress;
    ULONG64 SystemTime;
    USHORT  CallerImagePathLen;
    UCHAR   CallerImagePath[520];
    USHORT  TargetImagePathLen;
    UCHAR   TargetImagePath[520];
    UCHAR   TargetImageName[16];
} WIRE_HOOK_AUDIT, *PWIRE_HOOK_AUDIT;

typedef struct _WIRE_HANDLE_AUDIT
{
    ULONG64 CallerProcessId;
    ULONG64 TargetProcessId;
    ULONG   OriginalAccess;
    ULONG   StrippedAccess;
    ULONG   Flags;
    ULONG   HandleValue;
    USHORT  CallerImagePathLen;
    UCHAR   CallerImagePath[520];
} WIRE_HANDLE_AUDIT, *PWIRE_HANDLE_AUDIT;

typedef struct _WIRE_OVERLAY_DETECT
{
    ULONG64 ProcessId;
    ULONG64 ParentProcessId;
    ULONG64 WindowHandle;
    ULONG   Style;
    ULONG   ExStyle;
    ULONG   DetectFlags;
    ULONG   DisplayAffinity;
    USHORT  ClassNameLen;
    USHORT  TitleLen;
    WCHAR   ClassName[64];
    WCHAR   Title[128];
} WIRE_OVERLAY_DETECT, *PWIRE_OVERLAY_DETECT;

typedef struct _WIRE_DMA_HIT
{
    UCHAR   Bus;
    UCHAR   Device;
    UCHAR   Function;
    UCHAR   HeaderType;
    USHORT  VendorId;
    USHORT  DeviceId;
    USHORT  SubsysVendorId;
    USHORT  SubsysDeviceId;
    USHORT  Command;
    USHORT  Status;
    UCHAR   ClassCode;
    UCHAR   SubClass;
    UCHAR   ProgIf;
    UCHAR   RevisionId;
    ULONG   Bar[6];
    ULONG   DetectFlags;
    ULONG   Reserved;
    ULONG64 SerialNumber;
} WIRE_DMA_HIT, *PWIRE_DMA_HIT;

typedef struct _WIRE_PAGE_WALK_ANOMALY
{
    ULONG64 ImageBase;
    ULONG64 ImageSize;
    ULONG64 DirectoryTableBase;
    ULONG64 Fnv1a64Path;
    ULONG   Flags;
    ULONG   Granules;
    ULONG   Present4k;
    ULONG   Present2m;
    ULONG   Present1g;
    ULONG   NotPresent;
    ULONG   Unreadable;
    ULONG   CopyFailed;
    ULONG   RwxPages;
    ULONG   WritableTextPages;
    ULONG   NxClearedTextPages;
    ULONG   MissingTextPages;
    UCHAR   TextHashBaseline[32];
    UCHAR   TextHashObserved[32];
    USHORT  ImagePathLen;
    UCHAR   ImagePath[520];
} WIRE_PAGE_WALK_ANOMALY, *PWIRE_PAGE_WALK_ANOMALY;

typedef struct _WIRE_WIN32K_HOOK
{
    ULONG64 FunctionAddress;
    ULONG64 Win32kBase;
    ULONG   Win32kSize;
    ULONG   FunctionId;
    ULONG   Flags;
    ULONG   Reserved;
    UCHAR   BaselineHash[32];
    UCHAR   ObservedHash[32];
    UCHAR   ObservedFirstBytes[32];
} WIRE_WIN32K_HOOK, *PWIRE_WIN32K_HOOK;

typedef struct _WIRE_MOUSE_POLLING
{
    ULONG64 DeviceObject;
    ULONG64 TotalPackets;
    ULONG64 TotalBursts;
    ULONG   InstantHz;
    ULONG   WindowAvgMicros;
    ULONG   WindowStdDevMicros;
    ULONG   WindowBurstRateBp;
    ULONG   WindowMaxPacketsPerTick;
    ULONG   FilledSamples;
    ULONG   Verdict;
    ULONG   Flags;
    ULONG   Reserved;
} WIRE_MOUSE_POLLING, *PWIRE_MOUSE_POLLING;

typedef struct _WIRE_SECUREBOOT_REPORT
{
    ULONG   Flags;
    ULONG   State;
    UCHAR   EfiReadable;
    UCHAR   EfiEnabled;
    UCHAR   SetupMode;
    UCHAR   SysinfoReadable;
    UCHAR   SysinfoEnabled;
    UCHAR   SysinfoCapable;
    UCHAR   RegistryEnabled;
    UCHAR   TpmPresent;
    UCHAR   Pcr0Valid;
    UCHAR   Pcr7Valid;
    UCHAR   Pcr14Valid;
    UCHAR   Pcr7AllZero;
    UCHAR   Pcr7Drift;
    UCHAR   KuserEnabled;
    UCHAR   PolicyReadable;
    UCHAR   Reserved;
    UCHAR   Pcr0Sha256[32];
    UCHAR   Pcr7Sha256[32];
    UCHAR   Pcr14Sha256[32];
    UCHAR   Pcr7Baseline[32];
    ULONG   PolicyVersion;
    ULONG   PolicyOptions;
    GUID    PolicyPublisher;
} WIRE_SECUREBOOT_REPORT, *PWIRE_SECUREBOOT_REPORT;

typedef struct _WIRE_HVCI_REPORT
{
    ULONG   Flags;
    ULONG   State;
    ULONG   CodeIntegrityOptions;
    ULONG   HypervisorVendorHash;
    UCHAR   CiReadable;
    UCHAR   CiEnabled;
    UCHAR   HvciKmciEnabled;
    UCHAR   HvciStrictMode;
    UCHAR   HvciAuditMode;
    UCHAR   HypervisorPresent;
    UCHAR   HypervisorIsMicrosoft;
    UCHAR   RegVbsEnabled;
    UCHAR   RegHvciEnabled;
    UCHAR   TestSigning;
    UCHAR   DebugMode;
    UCHAR   RequiredNotMet;
    CHAR    HypervisorVendor[16];
    UCHAR   BcdReadable;
    UCHAR   BcdTestSigning;
    UCHAR   BcdNoIntegrityChecks;
    UCHAR   BcdObjectCount;
} WIRE_HVCI_REPORT, *PWIRE_HVCI_REPORT;

typedef struct _WIRE_OS_VERSION_REPORT
{
    ULONG   Flags;
    ULONG   State;
    ULONG   MajorVersion;
    ULONG   MinorVersion;
    ULONG   BuildNumber;
    ULONG   Ubr;
    ULONG   PlatformId;
    USHORT  ServicePackMajor;
    USHORT  ServicePackMinor;
    USHORT  ProductType;
    USHORT  SuiteMask;
    ULONG   MinimumBuildRequired;
    CHAR    CsdVersion[64];
} WIRE_OS_VERSION_REPORT, *PWIRE_OS_VERSION_REPORT;

typedef struct _WIRE_VBS_REPORT
{
    ULONG   Flags;
    ULONG   State;
    ULONG   IumFirstByte;
    ULONG   HypervisorVendorHash;
    UCHAR   CpuidHvPresent;
    UCHAR   HypervisorIsMicrosoft;
    UCHAR   IumReadable;
    UCHAR   SecureKernelRunning;
    UCHAR   HvciEnabled;
    UCHAR   HvciStrictMode;
    UCHAR   IumDebugEnabled;
    UCHAR   FwPageProtection;
    UCHAR   EncryptionKeyAvailable;
    UCHAR   RegVbsEnabled;
    UCHAR   RegVbsRequired;
    UCHAR   RegLsaCfgEnabled;
    UCHAR   RequiredNotMet;
    CHAR    HypervisorVendor[16];
} WIRE_VBS_REPORT, *PWIRE_VBS_REPORT;

typedef struct _WIRE_IOMMU_REPORT
{
    ULONG   Flags;
    ULONG   State;
    UCHAR   DmaInfoReadable;
    UCHAR   DmaProtectionsAvailable;
    UCHAR   DmaProtectionsInUse;
    UCHAR   RegKdpEnabled;
    UCHAR   RegBootDmaBlock;
    UCHAR   DmarTablePresent;
    UCHAR   IvrsTablePresent;
    UCHAR   RequiredNotMet;
} WIRE_IOMMU_REPORT, *PWIRE_IOMMU_REPORT;

#define ST_FLAG_NONE              0x00000000
#define ST_FLAG_SUSPENDED         0x00000001
#define ST_FLAG_STUCK_SUSPENDED   0x00000002
#define ST_FLAG_UNBACKED_START    0x00000004
#define ST_FLAG_UNBACKED_WIN32    0x00000008
#define ST_FLAG_FOREIGN_START     0x00000010
#define ST_FLAG_NEW_THREAD        0x00000020
#define ST_FLAG_SYSTEM_THREAD     0x00000040
#define ST_FLAG_TRAMPOLINE        0x00000080
#define ST_FLAG_SUSPICIOUS        0x00001000

typedef struct _WIRE_SUS_THREAD
{
    ULONG64 ProcessId;
    ULONG64 ThreadId;
    ULONG64 StartAddress;
    ULONG64 Win32StartAddress;
    ULONG64 CreateTime;
    ULONG   WaitReason;
    ULONG   ThreadState;
    ULONG   SuspendStreak;
    ULONG   Flags;
    UCHAR   ImageName[16];
} WIRE_SUS_THREAD, *PWIRE_SUS_THREAD;

#define VHD_FLAG_NONE             0x00000000
#define VHD_FLAG_PRESENT_AT_BOOT  0x00000001
#define VHD_FLAG_HOTPLUG_MOUNT    0x00000002
#define VHD_FLAG_MISSING_DOSNAME  0x00000004
#define VHD_FLAG_SUSPICIOUS       0x00001000

typedef struct _WIRE_VHD_MOUNT
{
    ULONG64 DeviceObject;
    ULONG64 LowerDevice;
    ULONG   Flags;
    ULONG   Reserved;
    USHORT  DriverNameLen;
    USHORT  VolumePathLen;
    WCHAR   DriverName[64];
    WCHAR   VolumePath[260];
} WIRE_VHD_MOUNT, *PWIRE_VHD_MOUNT;

typedef struct _WIRE_TPM_ATTEST_REPORT
{
    ULONG   Flags;
    ULONG   State;
    ULONG   Manufacturer;
    ULONG   FirmwareVersion1;
    ULONG   FirmwareVersion2;
    USHORT  EkNameLen;
    USHORT  Reserved0;
    UCHAR   EkName[68];
    UCHAR   EkPublicSha256[32];
    UCHAR   Nonce[32];
    UCHAR   Pcr0Sha256[32];
    UCHAR   Pcr7Sha256[32];
    UCHAR   Pcr14Sha256[32];
    UCHAR   BundleSha256[32];
    CHAR    VendorString[8];
    USHORT  MmioVendorId;
    USHORT  MmioDeviceId;
    UCHAR   MmioStartMethod;
    UCHAR   MmioInterfaceType;
    USHORT  Reserved1;
} WIRE_TPM_ATTEST_REPORT, *PWIRE_TPM_ATTEST_REPORT;

#define SSDT_HOOK_FLAG_SYSCALL_DRIFT        0x00000001
#define SSDT_HOOK_FLAG_EXPORT_DRIFT         0x00000002
#define SSDT_HOOK_FLAG_READ_FAILED          0x00000004
#define SSDT_HOOK_FLAG_LSTAR_SHIFTED        0x00000008
#define SSDT_HOOK_FLAG_JMP_PROLOGUE         0x00000010
#define SSDT_HOOK_FLAG_UNBACKED_TARGET      0x00000020
#define SSDT_HOOK_FLAG_KSDT_DRIFT           0x00000040
#define SSDT_HOOK_FLAG_SERVICETABLE_DRIFT   0x00000080
#define SSDT_HOOK_FLAG_KSDT_NOT_FOUND       0x00000100
#define SSDT_HOOK_FLAG_SERVICETABLE_UNSANE  0x00000200

#define SSDT_TARGET_LSTAR               0
#define SSDT_TARGET_NT_EXPORT           1

#define SSDT_HOOK_MAX_EXPORTS           10
#define SSDT_HOOK_PROLOGUE_BYTES        128
#define SSDT_HOOK_LSTAR_BYTES           512

typedef struct _WIRE_SSDT_EXPORT_ENTRY
{
    ULONG64 ApiVa;
    ULONG64 NameHash;
    ULONG   Flags;
    ULONG   Reserved;
    UCHAR   BaselineHash[32];
    UCHAR   ObservedHash[32];
    UCHAR   ObservedFirstBytes[32];
} WIRE_SSDT_EXPORT_ENTRY, *PWIRE_SSDT_EXPORT_ENTRY;

typedef struct _WIRE_SSDT_HOOK
{
    ULONG64 KiSystemCall64Va;
    ULONG64 LstarValue;
    ULONG64 NtoskrnlBase;
    ULONG   Flags;
    ULONG   ExportCount;
    UCHAR   LstarBaselineHash[32];
    UCHAR   LstarObservedHash[32];
    UCHAR   LstarObservedFirstBytes[32];
    ULONG64 KeServiceDescriptorTableVa;
    ULONG64 ServiceTableVa;
    ULONG   ServiceTableSize;
    ULONG   Reserved1;
    UCHAR   KsdtBaselineHash[32];
    UCHAR   KsdtObservedHash[32];
    UCHAR   SvcTableBaselineHash[32];
    UCHAR   SvcTableObservedHash[32];
    WIRE_SSDT_EXPORT_ENTRY Exports[SSDT_HOOK_MAX_EXPORTS];
} WIRE_SSDT_HOOK, *PWIRE_SSDT_HOOK;

#define DXGK_HOOK_FLAG_BULK_DRIFT       0x00000001
#define DXGK_HOOK_FLAG_READ_FAILED      0x00000002
#define DXGK_HOOK_FLAG_NOT_LOADED       0x00000004
#define DXGK_HOOK_FLAG_RWX_PRESENT      0x00000008
#define DXGK_HOOK_FLAG_JMP_ENTRY        0x00000010
#define DXGK_HOOK_FLAG_MODULE_SHIFTED   0x00000020

#define DXGK_BULK_HASH_BYTES            0x8000

typedef struct _WIRE_DXGK_HOOK
{
    ULONG64 DxgkBase;
    ULONG   DxgkSize;
    ULONG   Flags;
    ULONG64 EntryPointVa;
    UCHAR   BulkBaselineHash[32];
    UCHAR   BulkObservedHash[32];
    UCHAR   EntryObservedBytes[32];
} WIRE_DXGK_HOOK, *PWIRE_DXGK_HOOK;

#define HVD_FLAG_TF_MISSING           0x00000001
#define HVD_FLAG_TF_LATE              0x00000002
#define HVD_FLAG_TF_MISPLACED         0x00000004
#define HVD_FLAG_TF_MULTI             0x00000008
#define HVD_FLAG_TF_FAULTED           0x00000010
#define HVD_FLAG_CR3_SLOW             0x00000020
#define HVD_FLAG_CR3_DRIFT            0x00000040
#define HVD_FLAG_OSXSAVE_MISMATCH     0x00000080
#define HVD_FLAG_XCR0_UNSUPPORTED     0x00000100
#define HVD_FLAG_HIDDEN_HV_LEAF       0x00000200
#define HVD_FLAG_CPU_MISMATCH         0x00000400
#define HVD_FLAG_LSTAR_SHADOW         0x00000800
#define HVD_FLAG_LSTAR_RESTORE        0x00001000
#define HVD_FLAG_DEBUGCTL_IGNORED     0x00002000
#define HVD_FLAG_DEBUGCTL_FAULTED     0x00004000
#define HVD_FLAG_UMWAIT_MISMATCH      0x00008000
#define HVD_FLAG_TRAP_SKIPPED         0x00010000
#define HVD_FLAG_MSR_SKIPPED          0x00020000

#define HVD_MISMATCH_LEAF1            0x00000001
#define HVD_MISMATCH_LEAF7            0x00000002
#define HVD_MISMATCH_EXT1             0x00000004
#define HVD_MISMATCH_HV               0x00000008

typedef struct _WIRE_HV_DEEP
{
    ULONG   Flags;
    ULONG   Epoch;
    ULONG64 BootCookie;

    ULONG   TfTrapCount;
    ULONG   Reserved0;
    LONG64  TfFirstRipDelta;

    ULONG64 Cr3MinTsc;
    ULONG64 Cr3BaselineTsc;
    ULONG64 CpuidMinTsc;

    ULONG   MaxBasicLeaf;
    ULONG   Leaf1Ecx;
    ULONG   Leaf1Edx;
    ULONG   Leaf7Ebx;
    ULONG   Leaf7Ecx;
    ULONG   Leaf7Edx;
    ULONG   LeafDEax;
    ULONG   LeafDEdx;
    ULONG64 Cr4;
    ULONG64 Xcr0;
    ULONG   HvLeafRegs[4];

    ULONG   CpuCount;
    ULONG   MismatchCount;
    ULONG   FirstMismatchCpu;
    ULONG   MismatchLeafMask;

    ULONG   MsrProbeCpu;
    ULONG   Reserved1;
    ULONG64 LstarReadback;
    ULONG64 DebugCtlReadback;
} WIRE_HV_DEEP, *PWIRE_HV_DEEP;

#define SELF_INTG_FLAG_DRIFT          0x00000001
#define SELF_INTG_FLAG_LAYOUT_FAILED  0x00000002
#define SELF_INTG_FLAG_NO_RELOC_DIR   0x00000004
#define SELF_INTG_FLAG_ODD_RELOC      0x00000008
#define SELF_INTG_FLAG_RELOC_OVERFLOW 0x00000010
#define SELF_INTG_FLAG_IAT_DRIFT      0x00000020

typedef struct _WIRE_SELF_INTEGRITY
{
    ULONG   Flags;
    ULONG   SectionCount;
    ULONG   RelocCount;
    ULONG   DriftSection;
    ULONG   DriftOffset;
    ULONG   IatDriftEntry;
    UCHAR   ImageHash[32];
    UCHAR   BaselineHash[32];
    UCHAR   AttestDigest[32];
    UCHAR   DriftBytes[32];
} WIRE_SELF_INTEGRITY, *PWIRE_SELF_INTEGRITY;

#define IMGV_FLAG_FAILED_CI           0x00000001
#define IMGV_FLAG_UNSIGNED            0x00000002
#define IMGV_FLAG_KNOWN_BAD           0x00000004
#define IMGV_FLAG_TRUNCATED           0x00000008

typedef struct _WIRE_IMAGE_VERIFY
{
    ULONG   ImageType;
    ULONG   Classification;
    ULONG   ImageFlags;
    ULONG   Flags;
    ULONG   ImageHashAlgorithm;
    ULONG   ThumbprintHashAlgorithm;
    USHORT  ImageHashLen;
    USHORT  ThumbprintLen;
    USHORT  ImageNameLen;
    USHORT  PublisherLen;
    USHORT  IssuerLen;
    USHORT  Reserved;
    UCHAR   ImageHash[64];
    UCHAR   Thumbprint[64];
    WCHAR   ImageName[260];
    WCHAR   Publisher[128];
    WCHAR   Issuer[128];
} WIRE_IMAGE_VERIFY, *PWIRE_IMAGE_VERIFY;

#define FILE_EVT_OP_CREATE_WRITE      1
#define FILE_EVT_OP_RENAME_TO         2
#define FILE_EVT_OP_DELETE            3
#define FILE_EVT_OP_RENAME_FROM       4
#define FILE_EVT_OP_TRUNCATE          5
#define FILE_EVT_OP_SET_SECURITY      6
#define FILE_EVT_OP_USN_DELETE        7
#define FILE_EVT_OP_USN_CREATE        8
#define FILE_EVT_OP_TIMESTOMP         9

#define FILE_EVT_FLAG_DRIVER_EXT      0x00000001
#define FILE_EVT_FLAG_DRIVERS_DIR     0x00000002
#define FILE_EVT_FLAG_NEW_FILE        0x00000004
#define FILE_EVT_FLAG_OVERWRITE       0x00000008
#define FILE_EVT_FLAG_PREFETCH        0x00000010
#define FILE_EVT_FLAG_EVTX            0x00000020
#define FILE_EVT_FLAG_HV_DROP         0x00000040
#define FILE_EVT_FLAG_USN             0x00000080

typedef struct _WIRE_FILE_EVENT
{
    ULONG64 ProcessId;
    ULONG64 ThreadId;
    ULONG   Operation;
    ULONG   Flags;
    ULONG   CreateDisposition;
    ULONG   DesiredAccess;
    USHORT  PathLen;
    USHORT  SourcePathLen;
    WCHAR   Path[260];
    WCHAR   SourcePath[260];
    UCHAR   ProcessImageName[16];
} WIRE_FILE_EVENT, *PWIRE_FILE_EVENT;

#define REG_EVT_RULE_SVC_SYSMAIN      1
#define REG_EVT_RULE_SVC_EVENTLOG     2
#define REG_EVT_RULE_SVC_PCASVC       3
#define REG_EVT_RULE_SVC_DPS          4
#define REG_EVT_RULE_SVC_BAM          5
#define REG_EVT_RULE_BAM_STATE        6
#define REG_EVT_RULE_CI_BLOCKLIST     7
#define REG_EVT_RULE_PREFETCHER       8
#define REG_EVT_RULE_HVCI             9
#define REG_EVT_RULE_PCA_POLICY       10
#define REG_EVT_RULE_PSSUSPEND        11
#define REG_EVT_RULE_EVT_CHANNEL      12
#define REG_EVT_RULE_SCRIPTBLOCK      13
#define REG_EVT_RULE_OWN_SERVICE      14
#define REG_EVT_RULE_SXS_MANIFEST     15

#define REG_EVT_OP_SET_VALUE          0x00000001
#define REG_EVT_OP_DELETE_VALUE       0x00000002
#define REG_EVT_OP_DELETE_KEY         0x00000004
#define REG_EVT_OP_SET_SECURITY       0x00000008
#define REG_EVT_OP_RENAME_KEY         0x00000010

#define REG_EVT_FLAG_DWORD_VALID      0x00000001
#define REG_EVT_FLAG_DISABLING        0x00000002
#define REG_EVT_FLAG_KEY_TAMPER       0x00000004
#define REG_EVT_FLAG_PRESENT_AT_BOOT  0x00000008

typedef struct _WIRE_REG_EVENT
{
    ULONG64 ProcessId;
    ULONG64 ThreadId;
    ULONG   Rule;
    ULONG   Operation;
    ULONG   Flags;
    ULONG   ValueType;
    ULONG   DataDword;
    USHORT  KeyPathLen;
    USHORT  ValueNameLen;
    WCHAR   KeyPath[200];
    WCHAR   ValueName[64];
    UCHAR   ProcessImageName[16];
} WIRE_REG_EVENT, *PWIRE_REG_EVENT;

#define TIME_SHIFT_FLAG_OBSERVED      0x00000001
#define TIME_SHIFT_FLAG_UNOBSERVED    0x00000002

typedef struct _WIRE_TIME_SHIFT
{
    ULONG64 ProcessId;
    LONG64  DeltaSeconds;
    ULONG   Count;
    ULONG   Flags;
    UCHAR   ProcessImageName[16];
} WIRE_TIME_SHIFT, *PWIRE_TIME_SHIFT;

#define PERIPH_KIND_USB_SERIAL            1
#define PERIPH_KIND_HID_MOUSE             2
#define PERIPH_KIND_MONITOR               3

#define PERIPH_FLAG_ARRIVAL               0x00000001
#define PERIPH_FLAG_CONTAINER_VALID       0x00000002
#define PERIPH_FLAG_SERIAL_BRIDGE         0x00000004
#define PERIPH_FLAG_MCU_MOUSE             0x00000008
#define PERIPH_FLAG_BRIDGE_VID_MOUSE      0x00000010
#define PERIPH_FLAG_CONTAINER_PAIR        0x00000020
#define PERIPH_FLAG_FUSER_EDID            0x00000040
#define PERIPH_FLAG_EDID_BAD_HEADER       0x00000080
#define PERIPH_FLAG_EDID_BAD_CHECKSUM     0x00000100
#define PERIPH_FLAG_EDID_MISSING          0x00000200
#define PERIPH_FLAG_EDID_ID_MISMATCH      0x00000400

typedef struct _WIRE_PERIPHERAL
{
    ULONG   Kind;
    ULONG   Flags;
    USHORT  VendorId;
    USHORT  ProductId;
    USHORT  PairVendorId;
    USHORT  PairProductId;
    UCHAR   ContainerId[16];
    CHAR    HardwareId[16];
    UCHAR   EdidSha256[32];
    USHORT  InstancePathLen;
    WCHAR   InstancePath[160];
} WIRE_PERIPHERAL, *PWIRE_PERIPHERAL;

#define HAL_DISPATCH_TABLE_PRIVATE        1
#define HAL_DISPATCH_TABLE_PUBLIC         2

#define HD_FLAG_DRIFT                     0x00000001
#define HD_FLAG_UNBACKED                  0x00000002
#define HD_FLAG_BASELINE                  0x00000004

typedef struct _WIRE_HAL_DISPATCH
{
    ULONG   TableId;
    ULONG   Index;
    ULONG   Flags;
    ULONG   Reserved;
    ULONG64 TableVa;
    ULONG64 Baseline;
    ULONG64 Observed;
    UCHAR   ObservedFirstBytes[32];
} WIRE_HAL_DISPATCH, *PWIRE_HAL_DISPATCH;

#define INPUT_FILTER_FLAG_BASELINE        0x00000001
#define INPUT_FILTER_FLAG_NEW             0x00000002
#define INPUT_FILTER_FLAG_UNBACKED        0x00000004
#define INPUT_FILTER_FLAG_ABOVE_CLASS     0x00000008
#define INPUT_FILTER_FLAG_BELOW_CLASS     0x00000010

typedef struct _WIRE_INPUT_FILTER
{
    ULONG64 ClassDevice;
    ULONG64 FilterDevice;
    ULONG64 DriverStart;
    ULONG   DriverSize;
    ULONG   Flags;
    UCHAR   DeviceClass;
    UCHAR   Depth;
    USHORT  DriverNameLen;
    USHORT  ImagePathLen;
    USHORT  Reserved;
    WCHAR   DriverName[64];
    WCHAR   ImagePath[160];
} WIRE_INPUT_FILTER, *PWIRE_INPUT_FILTER;

#define DG_FLAG_DRIFT                     0x00000001
#define DG_FLAG_UNBACKED                  0x00000002
#define DG_FLAG_FOREIGN_MODULE            0x00000004
#define DG_FLAG_BASELINE                  0x00000008

typedef struct _WIRE_DISPATCH_HOOK
{
    ULONG   MajorFunction;
    ULONG   Flags;
    ULONG64 DriverStart;
    ULONG   DriverSize;
    USHORT  DriverNameLen;
    USHORT  Reserved;
    ULONG64 Baseline;
    ULONG64 Observed;
    ULONG64 ObservedModuleBase;
    WCHAR   DriverName[32];
    UCHAR   ObservedFirstBytes[32];
} WIRE_DISPATCH_HOOK, *PWIRE_DISPATCH_HOOK;

#define IOCTL_TRACE_FLAG_KERNEL_CALLER    0x00000001
#define IOCTL_TRACE_FLAG_UNBACKED_CALLER  0x00000002
#define IOCTL_TRACE_FLAG_PROTECTED_GAME   0x00000004

typedef struct _WIRE_IOCTL_TRACE
{
    ULONG64 ProcessId;
    ULONG64 ThreadId;
    ULONG   IoControlCode;
    ULONG   InputLength;
    ULONG   OutputLength;
    ULONG   Flags;
    ULONG   HitCount;
    ULONG   Reserved;
    ULONG64 DeviceObject;
    ULONG64 UnbackedFrame;
    UCHAR   ProcessImageName[16];
    USHORT  DriverNameLen;
    USHORT  Reserved1;
    WCHAR   DriverName[64];
} WIRE_IOCTL_TRACE, *PWIRE_IOCTL_TRACE;
#pragma pack(pop)
