#include "forensic_guard.h"
#include "imports.h"
#include "strings.h"
#include "events.h"
#include "handler_gate.h"
#include "channels.h"
#include "wire_records.h"

// "\services\sysmain"
static const UCHAR kEncKeySysMain[] = {
    0x59, 0xC2, 0x9B, 0x56, 0xEC, 0x6B, 0x57, 0x35, 0x62, 0xAC, 0x9C, 0x5E,
    0xA6, 0x98, 0x3C, 0xAB, 0x87
};
#define kSeedKeySysMain 0x102E694CB88DB639ULL

// "\services\eventlog"
static const UCHAR kEncKeyEventLog[] = {
    0x4E, 0x96, 0xC7, 0x3E, 0x7C, 0xB5, 0xA9, 0xEC, 0xB6, 0x49, 0xF2, 0xA6,
    0xEA, 0xA3, 0xF1, 0x82, 0xB8, 0x74
};
#define kSeedKeyEventLog 0x027FEAAD6A474B61ULL

// "\services\pcasvc"
static const UCHAR kEncKeyPcaSvc[] = {
    0xD5, 0xDF, 0xDB, 0x78, 0xB9, 0x7F, 0xD6, 0x3E, 0x40, 0x0A, 0x2F, 0xED,
    0x84, 0x52, 0x70, 0xE2
};
#define kSeedKeyPcaSvc 0x1F8D6132CD58C7F4ULL

// "\services\dps"
static const UCHAR kEncKeyDps[] = {
    0x4D, 0xA1, 0x65, 0x0E, 0xC2, 0xA9, 0x96, 0xA4, 0x11, 0x6D, 0x0F, 0x39,
    0xFD
};
#define kSeedKeyDps 0xEB5BEF5F62B32E3FULL

// "\services\bam"
static const UCHAR kEncKeyBam[] = {
    0x3A, 0x75, 0x58, 0x9C, 0xC2, 0x31, 0xDE, 0x26, 0x12, 0x73, 0xB0, 0x0A,
    0xAD
};
#define kSeedKeyBam 0xE5DF2FB61360BD63ULL

// "\services\bam\state\usersettings"
static const UCHAR kEncKeyBamUsers[] = {
    0x5F, 0x07, 0x89, 0x09, 0xB5, 0x16, 0xA1, 0x8B, 0xAC, 0x26, 0x05, 0x59,
    0x55, 0x0F, 0xB9, 0x06, 0x3C, 0xDC, 0x72, 0xB9, 0x98, 0x5F, 0xE4, 0xEF,
    0x8F, 0x93, 0x26, 0xB8, 0x81, 0x6E, 0x33, 0x1A
};
#define kSeedKeyBamUsers 0xC0F01C551FCD0473ULL

// "\control\ci\config"
static const UCHAR kEncKeyCiConfig[] = {
    0xC1, 0x44, 0xC2, 0x63, 0x86, 0x89, 0xB7, 0x18, 0x25, 0x89, 0x44, 0x64,
    0x37, 0xCB, 0xC6, 0x37, 0xC9, 0x15
};
#define kSeedKeyCiConfig 0xE819D36023124D6DULL

// "\memory management\prefetchparameters"
static const UCHAR kEncKeyPrefetch[] = {
    0x4A, 0x04, 0x97, 0xA2, 0x2C, 0xB2, 0x62, 0x40, 0x53, 0x3F, 0x34, 0x33,
    0x9A, 0xD2, 0xFB, 0xF4, 0xBC, 0x0D, 0x50, 0x03, 0x8D, 0x9A, 0x60, 0xE9,
    0x53, 0xC4, 0x48, 0x44, 0x9B, 0x99, 0x89, 0x10, 0x4D, 0x00, 0x06, 0x4C,
    0x2B
};
#define kSeedKeyPrefetch 0xB5DB902E38658CE1ULL

// "\scenarios\hypervisorenforcedcodeintegrity"
static const UCHAR kEncKeyHvci[] = {
    0x99, 0x93, 0xFE, 0x32, 0x40, 0x6A, 0xAC, 0xD9, 0x41, 0xD0, 0x78, 0xDD,
    0x09, 0x11, 0x5E, 0x56, 0xBB, 0x4C, 0xEB, 0x16, 0xFE, 0xE1, 0x32, 0x47,
    0xA8, 0xBC, 0x37, 0x9B, 0x8B, 0x3B, 0x8D, 0x72, 0xAB, 0x0A, 0x2F, 0xC7,
    0xB3, 0x0F, 0xD9, 0x66, 0x20, 0x79
};
#define kSeedKeyHvci 0x1A9EED82016E5C62ULL

// "\policies\microsoft\windows\appcompat"
static const UCHAR kEncKeyAppCompat[] = {
    0x6E, 0x76, 0x52, 0x03, 0xF1, 0x91, 0xB1, 0x24, 0xCA, 0x22, 0x05, 0xEC,
    0xB8, 0xEC, 0x6A, 0xE1, 0x8C, 0x92, 0xF7, 0x02, 0x45, 0x8E, 0xC2, 0xE7,
    0xF1, 0x23, 0x76, 0x07, 0x6F, 0x98, 0xB1, 0x24, 0xCD, 0x2E, 0xAC, 0x70,
    0x61
};
#define kSeedKeyAppCompat 0x7820C7B453332662ULL

// "\software\sysinternals\pssuspend"
static const UCHAR kEncKeyPsSuspend[] = {
    0x3E, 0xD5, 0xB1, 0x32, 0xDD, 0x37, 0x5D, 0xDE, 0x36, 0xF1, 0x46, 0x74,
    0xF8, 0x9B, 0x19, 0xD6, 0xE6, 0x01, 0xB0, 0x65, 0xF0, 0xFA, 0x5D, 0x30,
    0x1A, 0x18, 0x34, 0xE7, 0xD0, 0xEC, 0xFD, 0x9E
};
#define kSeedKeyPsSuspend 0xAC26089CC8D51658ULL

// "\winevt\channels\"
static const UCHAR kEncKeyWinevt[] = {
    0x5E, 0xB0, 0x86, 0xD7, 0xCA, 0x0E, 0xFF, 0xBC, 0x34, 0x01, 0xCA, 0xEB,
    0x77, 0xA8, 0x3A, 0x87, 0x7F
};
#define kSeedKeyWinevt 0xBE408325C0B88693ULL

// "\powershell\scriptblocklogging"
static const UCHAR kEncKeySbl[] = {
    0xBF, 0x40, 0x02, 0xDC, 0x2D, 0x4E, 0x18, 0x9D, 0x13, 0x0C, 0xDB, 0x57,
    0x03, 0xA5, 0x28, 0x3C, 0x21, 0x7F, 0x14, 0xE4, 0x7F, 0x65, 0x2E, 0x7F,
    0x9C, 0xD3, 0x71, 0x7E, 0x16, 0x86
};
#define kSeedKeySbl 0xA00C03D3CE382079ULL

// "\microsoft\windows\currentversion\sidebyside"
static const UCHAR kEncKeySxs[] = {
    0x57, 0x9D, 0xD2, 0x25, 0x03, 0x24, 0x5D, 0xBD, 0x43, 0x61, 0x0E, 0x01,
    0x79, 0x9E, 0x98, 0x78, 0xEC, 0xA7, 0x2A, 0x08, 0xB6, 0xF2, 0xFC, 0x59,
    0x32, 0x81, 0xA9, 0x7E, 0x08, 0xF5, 0x9E, 0x3F, 0x92, 0x8F, 0x63, 0xA4,
    0xCE, 0x39, 0xFF, 0xF1, 0xE5, 0x13, 0xDF, 0x54
};
#define kSeedKeySxs 0xC8A1CFF79403CC61ULL

// "\services\"
static const UCHAR kEncKeyServices[] = {
    0x2E, 0x5F, 0xDA, 0x47, 0x0C, 0xD0, 0xD0, 0x31, 0x7D, 0x45
};
#define kSeedKeyServices 0x495949207F13A235ULL

// "start"
static const UCHAR kEncValStart[] = {
    0xB8, 0x35, 0x49, 0xCD, 0x90
};
#define kSeedValStart 0x876DE670784751B3ULL

// "vulnerabledriverblocklistenable"
static const UCHAR kEncValBlocklist[] = {
    0x90, 0xFA, 0x02, 0x20, 0x37, 0x14, 0x2D, 0xF0, 0xC9, 0x49, 0x28, 0xA6,
    0xC9, 0xAD, 0x30, 0x24, 0x66, 0x60, 0x92, 0xDA, 0x02, 0x1B, 0x3C, 0x1B,
    0x2B, 0x84, 0x79, 0xC2, 0x52, 0x20, 0x78
};
#define kSeedValBlocklist 0xB940FDA6AC63EA14ULL

// "enableprefetcher"
static const UCHAR kEncValPrefetch[] = {
    0x06, 0x1B, 0xDB, 0xC5, 0x56, 0x31, 0x9F, 0x22, 0xBE, 0x39, 0xC4, 0xAB,
    0x8C, 0xB6, 0xC5, 0x87
};
#define kSeedValPrefetch 0x0C3113081DE88C75ULL

// "enabled"
static const UCHAR kEncValEnabled[] = {
    0x9E, 0x1F, 0x0F, 0x3B, 0x7B, 0x56, 0xCA
};
#define kSeedValEnabled 0xA9EADA9B863881E3ULL

// "disablepca"
static const UCHAR kEncValDisablePca[] = {
    0x54, 0x69, 0x0A, 0x4B, 0xCF, 0xD3, 0xE6, 0x7F, 0x76, 0xEA
};
#define kSeedValDisablePca 0xBA467DE56765D853ULL

// "enablescriptblocklogging"
static const UCHAR kEncValSbl[] = {
    0xD8, 0xBD, 0x8A, 0x93, 0x24, 0xBB, 0x8A, 0xE3, 0x4C, 0x74, 0x45, 0x98,
    0xDE, 0x79, 0xE8, 0x6A, 0x6F, 0x91, 0x7D, 0x6D, 0x9D, 0xA2, 0x54, 0x0F
};
#define kSeedValSbl 0xA57C9B4DB76567E2ULL

// "preferexternalmanifest"
static const UCHAR kEncValSxsManifest[] = {
    0x59, 0xFF, 0xB5, 0xE7, 0x85, 0xA5, 0x1A, 0x60, 0xC7, 0x35, 0x5D, 0x12,
    0xF2, 0x7F, 0xCA, 0x04, 0xD5, 0xF5, 0x43, 0xD3, 0xC7, 0x1A
};
#define kSeedValSxsManifest 0x000B104E81E4F54CULL

// "\Callback\SetSystemTime"
static const UCHAR kEncSetSystemTime[] = {
    0x01, 0x50, 0x28, 0x69, 0x3B, 0x53, 0x37, 0x3B, 0xE7, 0xD7, 0x2D, 0x90,
    0xE0, 0x92, 0x7F, 0x8B, 0x21, 0xC6, 0xB3, 0xA8, 0x70, 0xEA, 0x5D
};
#define kSeedSetSystemTime 0xB6ADA13F86917BF2ULL

#define FG_DEDUPE_SLOTS          64
#define FG_DEDUPE_WINDOW_100NS   (30ULL * 10000000ULL)
#define FG_TIME_JUMP_100NS       (120LL * 10000000LL)
#define FG_KEY_FRAG_CAP          48
#define FG_VALUE_CAP             40
#define FG_SERVICE_NAME_CAP      64

#define FG_OPS_VALUE      (REG_EVT_OP_SET_VALUE | REG_EVT_OP_DELETE_VALUE)
#define FG_OPS_SERVICE    (FG_OPS_VALUE | REG_EVT_OP_DELETE_KEY | REG_EVT_OP_RENAME_KEY)
#define FG_OPS_ALL        (FG_OPS_SERVICE | REG_EVT_OP_SET_SECURITY)

typedef enum _FG_MATCH
{
    FG_MATCH_SUFFIX = 0,
    FG_MATCH_SUBTREE,
} FG_MATCH;

typedef enum _FG_DISABLE
{
    FG_DIS_NONE = 0,
    FG_DIS_START_DISABLED,
    FG_DIS_ZERO,
    FG_DIS_NONZERO,
    FG_DIS_ANY,
} FG_DISABLE;

typedef struct _FG_RULE_DEF
{
    ULONG        Rule;
    const UCHAR *KeyEnc;
    SIZE_T       KeyLen;
    ULONG64      KeySeed;
    const UCHAR *ValEnc;
    SIZE_T       ValLen;
    ULONG64      ValSeed;
    FG_MATCH     Match;
    ULONG        Ops;
    FG_DISABLE   Disable;
} FG_RULE_DEF;

#define FG_ENC(n) kEnc##n, sizeof(kEnc##n), kSeed##n
#define FG_NOVAL  NULL, 0, 0

static const FG_RULE_DEF kRules[] =
{
    { REG_EVT_RULE_SVC_SYSMAIN,  FG_ENC(KeySysMain),    FG_ENC(ValStart),       FG_MATCH_SUFFIX,  FG_OPS_SERVICE,           FG_DIS_START_DISABLED },
    { REG_EVT_RULE_SVC_EVENTLOG, FG_ENC(KeyEventLog),   FG_ENC(ValStart),       FG_MATCH_SUFFIX,  FG_OPS_SERVICE,           FG_DIS_START_DISABLED },
    { REG_EVT_RULE_SVC_PCASVC,   FG_ENC(KeyPcaSvc),     FG_ENC(ValStart),       FG_MATCH_SUFFIX,  FG_OPS_SERVICE,           FG_DIS_START_DISABLED },
    { REG_EVT_RULE_SVC_DPS,      FG_ENC(KeyDps),        FG_ENC(ValStart),       FG_MATCH_SUFFIX,  FG_OPS_SERVICE,           FG_DIS_START_DISABLED },
    { REG_EVT_RULE_SVC_BAM,      FG_ENC(KeyBam),        FG_ENC(ValStart),       FG_MATCH_SUFFIX,  FG_OPS_SERVICE,           FG_DIS_START_DISABLED },
    { REG_EVT_RULE_BAM_STATE,    FG_ENC(KeyBamUsers),   FG_NOVAL,               FG_MATCH_SUBTREE, FG_OPS_ALL,               FG_DIS_ANY },
    { REG_EVT_RULE_CI_BLOCKLIST, FG_ENC(KeyCiConfig),   FG_ENC(ValBlocklist),   FG_MATCH_SUFFIX,  FG_OPS_VALUE,             FG_DIS_ZERO },
    { REG_EVT_RULE_PREFETCHER,   FG_ENC(KeyPrefetch),   FG_ENC(ValPrefetch),    FG_MATCH_SUFFIX,  FG_OPS_VALUE,             FG_DIS_ZERO },
    { REG_EVT_RULE_HVCI,         FG_ENC(KeyHvci),       FG_ENC(ValEnabled),     FG_MATCH_SUFFIX,  FG_OPS_VALUE,             FG_DIS_ZERO },
    { REG_EVT_RULE_PCA_POLICY,   FG_ENC(KeyAppCompat),  FG_ENC(ValDisablePca),  FG_MATCH_SUFFIX,  REG_EVT_OP_SET_VALUE,     FG_DIS_NONZERO },
    { REG_EVT_RULE_PSSUSPEND,    FG_ENC(KeyPsSuspend),  FG_NOVAL,               FG_MATCH_SUBTREE, REG_EVT_OP_SET_VALUE,     FG_DIS_ANY },
    { REG_EVT_RULE_EVT_CHANNEL,  FG_ENC(KeyWinevt),     FG_ENC(ValEnabled),     FG_MATCH_SUBTREE, REG_EVT_OP_SET_VALUE,     FG_DIS_ZERO },
    { REG_EVT_RULE_SCRIPTBLOCK,  FG_ENC(KeySbl),        FG_ENC(ValSbl),         FG_MATCH_SUFFIX,  FG_OPS_VALUE,             FG_DIS_ZERO },
    // makes the loader prefer foo.exe.manifest on disk over the embedded one:
    // a dll redirection lane into the game that needs no injection at all.
    // the suffix match also covers the wow6432node view
    { REG_EVT_RULE_SXS_MANIFEST, FG_ENC(KeySxs),        FG_ENC(ValSxsManifest), FG_MATCH_SUFFIX,  REG_EVT_OP_SET_VALUE,     FG_DIS_NONZERO },
};

#define FG_SXS_RULE_INDEX (ARRAYSIZE(kRules) - 1)

#define FG_RULE_COUNT ARRAYSIZE(kRules)

typedef struct _FG_DEDUPE_SLOT
{
    ULONG   Rule;
    ULONG   Operation;
    HANDLE  ProcessId;
    ULONG64 LastReport;
} FG_DEDUPE_SLOT;

static WCHAR          g_RuleKey[FG_RULE_COUNT][FG_KEY_FRAG_CAP];
static WCHAR          g_RuleValue[FG_RULE_COUNT][FG_VALUE_CAP];
static WCHAR          g_OwnServiceKey[FG_KEY_FRAG_CAP + FG_SERVICE_NAME_CAP];
static BOOLEAN        g_OwnServiceValid = FALSE;

static LARGE_INTEGER  g_CmCookie;
static volatile LONG  g_CmArmed = 0;

static PCALLBACK_OBJECT g_TimeCbObject = NULL;
static PVOID          g_TimeCbHandle = NULL;
static volatile LONG64 g_TimeBias = 0;
static volatile LONG64 g_PendingDelta = 0;
static volatile LONG64 g_PendingPid = 0;
static volatile LONG  g_PendingCount = 0;
static UCHAR          g_PendingImage[16];

static FG_DEDUPE_SLOT g_Dedupe[FG_DEDUPE_SLOTS];
static KSPIN_LOCK     g_DedupeLock;

static WCHAR FgLower(WCHAR c)
{
    return (c >= L'A' && c <= L'Z') ? (WCHAR)(c + 32) : c;
}

static BOOLEAN FgSpanEqualsI(const WCHAR *s, const WCHAR *lowerNeedle, SIZE_T n)
{
    for (SIZE_T i = 0; i < n; i++)
    {
        if (FgLower(s[i]) != lowerNeedle[i]) return FALSE;
    }
    return TRUE;
}

static BOOLEAN FgEndsWithI(PCUNICODE_STRING s, const WCHAR *lowerNeedle)
{
    SIZE_T hLen = s->Length / sizeof(WCHAR);
    SIZE_T nLen = CoreStrLenW(lowerNeedle);
    if (nLen == 0 || nLen > hLen) return FALSE;
    return FgSpanEqualsI(s->Buffer + hLen - nLen, lowerNeedle, nLen);
}

// a subtree fragment has to land on a component boundary so
// "\services\bam" does not also cover "\services\bamxyz"
static BOOLEAN FgInSubtreeI(PCUNICODE_STRING s, const WCHAR *lowerNeedle)
{
    SIZE_T hLen = s->Length / sizeof(WCHAR);
    SIZE_T nLen = CoreStrLenW(lowerNeedle);
    if (nLen == 0 || nLen > hLen) return FALSE;

    BOOLEAN trailingSep = lowerNeedle[nLen - 1] == L'\\';
    for (SIZE_T i = 0; i + nLen <= hLen; i++)
    {
        if (!FgSpanEqualsI(s->Buffer + i, lowerNeedle, nLen)) continue;
        SIZE_T end = i + nLen;
        if (trailingSep || end == hLen || s->Buffer[end] == L'\\') return TRUE;
    }
    return FALSE;
}

static BOOLEAN FgEqualsI(PCUNICODE_STRING s, const WCHAR *lowerNeedle)
{
    SIZE_T hLen = s->Length / sizeof(WCHAR);
    if (hLen != CoreStrLenW(lowerNeedle)) return FALSE;
    return FgSpanEqualsI(s->Buffer, lowerNeedle, hLen);
}

static BOOLEAN FgDedupeHit(ULONG rule, ULONG op, HANDLE pid)
{
    ULONG64 now = KeQueryInterruptTime();
    BOOLEAN hit = FALSE;

    KIRQL irql;
    KeAcquireSpinLock(&g_DedupeLock, &irql);

    FG_DEDUPE_SLOT *oldest = &g_Dedupe[0];
    FG_DEDUPE_SLOT *slot = NULL;
    for (ULONG i = 0; i < FG_DEDUPE_SLOTS; i++)
    {
        FG_DEDUPE_SLOT *s = &g_Dedupe[i];
        if (s->Rule == rule && s->Operation == op && s->ProcessId == pid)
        {
            slot = s;
            break;
        }
        if (s->LastReport < oldest->LastReport) oldest = s;
    }

    if (slot && (now - slot->LastReport) < FG_DEDUPE_WINDOW_100NS)
    {
        hit = TRUE;
    }
    else
    {
        if (!slot) slot = oldest;
        slot->Rule = rule;
        slot->Operation = op;
        slot->ProcessId = pid;
        slot->LastReport = now;
    }

    KeReleaseSpinLock(&g_DedupeLock, irql);
    return hit;
}

static BOOLEAN FgIsDisabling(FG_DISABLE kind, ULONG op, BOOLEAN dwordValid, ULONG dword)
{
    if (op != REG_EVT_OP_SET_VALUE) return op == REG_EVT_OP_DELETE_VALUE && kind != FG_DIS_NONE;
    if (kind == FG_DIS_ANY) return TRUE;
    if (!dwordValid) return FALSE;

    switch (kind)
    {
    case FG_DIS_START_DISABLED: return dword == SERVICE_DISABLED;
    case FG_DIS_ZERO:           return dword == 0;
    case FG_DIS_NONZERO:        return dword != 0;
    default:                    return FALSE;
    }
}

static VOID FgCopyImageName(UCHAR out[16])
{
    RtlZeroMemory(out, 16);
    if (!AcPsGetProcessImageFileName) return;
    PCHAR name = AcPsGetProcessImageFileName(PsGetCurrentProcess());
    if (name) RtlCopyMemory(out, name, min(CoreStrLenA(name), 15));
}

static VOID FgReport(ULONG rule, ULONG op, ULONG flags, PCUNICODE_STRING keyName,
                     PCUNICODE_STRING valueName, ULONG type, ULONG dword)
{
    HANDLE pid = PsGetCurrentProcessId();
    if (FgDedupeHit(rule, op, pid)) return;

    WIRE_REG_EVENT rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ProcessId = (ULONG64)(ULONG_PTR)pid;
    rec.ThreadId  = (ULONG64)(ULONG_PTR)PsGetCurrentThreadId();
    rec.Rule      = rule;
    rec.Operation = op;
    rec.Flags     = flags;
    rec.ValueType = type;
    rec.DataDword = dword;

    // keep the tail: the hive prefix is the same for every rule
    SIZE_T keyChars = keyName->Length / sizeof(WCHAR);
    SIZE_T keyCopy = min(keyChars, ARRAYSIZE(rec.KeyPath));
    RtlCopyMemory(rec.KeyPath, keyName->Buffer + keyChars - keyCopy, keyCopy * sizeof(WCHAR));
    rec.KeyPathLen = (USHORT)(keyCopy * sizeof(WCHAR));

    if (valueName && valueName->Buffer)
    {
        __try
        {
            SIZE_T valChars = min(valueName->Length / sizeof(WCHAR), ARRAYSIZE(rec.ValueName));
            RtlCopyMemory(rec.ValueName, valueName->Buffer, valChars * sizeof(WCHAR));
            rec.ValueNameLen = (USHORT)(valChars * sizeof(WCHAR));
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            rec.ValueNameLen = 0;
        }
    }

    FgCopyImageName(rec.ProcessImageName);
    (VOID)ChannelEnqueueRecord(WIRE_REC_REG_EVENT, &rec, sizeof(rec));

    if (!(flags & (REG_EVT_FLAG_DISABLING | REG_EVT_FLAG_KEY_TAMPER))) return;

    // user mode touching our own service key or the bam state is never
    // routine; flipping a forensic source off is a strong but not final signal
    BOOLEAN severe = rule == REG_EVT_RULE_OWN_SERVICE || rule == REG_EVT_RULE_BAM_STATE;
    (VOID)EventsEmitTrustSignal(AC_H_FORENSIC, TRUST_SIGNAL_KIND_ANOMALY,
                                severe ? TRUST_SEVERITY_HIGH : TRUST_SEVERITY_MEDIUM,
                                severe ? TRUST_CONFIDENCE_HIGH : TRUST_CONFIDENCE_MEDIUM,
                                ((ULONG64)rule << 32) | op, rec.ProcessId);
}

static VOID FgEvaluate(PCUNICODE_STRING keyName, PCUNICODE_STRING valueName, ULONG op,
                       ULONG type, BOOLEAN dwordValid, ULONG dword)
{
    ULONG baseFlags = dwordValid ? REG_EVT_FLAG_DWORD_VALID : 0;
    BOOLEAN keyLevel = op == REG_EVT_OP_DELETE_KEY || op == REG_EVT_OP_SET_SECURITY ||
                       op == REG_EVT_OP_RENAME_KEY;
    if (keyLevel) baseFlags |= REG_EVT_FLAG_KEY_TAMPER;

    if (g_OwnServiceValid && FgInSubtreeI(keyName, g_OwnServiceKey))
    {
        FgReport(REG_EVT_RULE_OWN_SERVICE, op, baseFlags | REG_EVT_FLAG_KEY_TAMPER,
                 keyName, valueName, type, dword);
        return;
    }

    for (ULONG i = 0; i < FG_RULE_COUNT; i++)
    {
        const FG_RULE_DEF *r = &kRules[i];
        if (!(r->Ops & op)) continue;

        BOOLEAN keyHit = r->Match == FG_MATCH_SUFFIX ? FgEndsWithI(keyName, g_RuleKey[i])
                                                     : FgInSubtreeI(keyName, g_RuleKey[i]);
        if (!keyHit) continue;

        if (r->ValEnc && !keyLevel)
        {
            if (!valueName || !valueName->Buffer) continue;
            BOOLEAN valHit = FALSE;
            __try
            {
                valHit = FgEqualsI(valueName, g_RuleValue[i]);
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                valHit = FALSE;
            }
            if (!valHit) continue;
        }

        ULONG flags = baseFlags;
        if (FgIsDisabling(r->Disable, op, dwordValid, dword)) flags |= REG_EVT_FLAG_DISABLING;
        FgReport(r->Rule, op, flags, keyName, valueName, type, dword);
        return;
    }
}

static NTSTATUS FgRegistryCallback(PVOID CallbackContext, PVOID Argument1, PVOID Argument2)
{
    UNREFERENCED_PARAMETER(CallbackContext);

    if (!Argument2) return STATUS_SUCCESS;
    // our own hwid writes and every kernel component come through here as
    // kernel mode; the anti-forensic tooling we care about is user mode
    if (ExGetPreviousMode() == KernelMode) return STATUS_SUCCESS;
    if (!HandlerGateAllowed(AC_H_FORENSIC)) return STATUS_SUCCESS;

    HANDLE pid = PsGetCurrentProcessId();
    if (InterlockedCompareExchange(&g_Core.SessionActive, 0, 0) &&
        (ULONG)(ULONG_PTR)pid == g_Core.SessionPid)
    {
        return STATUS_SUCCESS;
    }

    PVOID object = NULL;
    PCUNICODE_STRING valueName = NULL;
    ULONG op = 0;
    ULONG type = 0;
    ULONG dword = 0;
    BOOLEAN dwordValid = FALSE;

    switch ((REG_NOTIFY_CLASS)(ULONG_PTR)Argument1)
    {
    case RegNtPreSetValueKey:
    {
        PREG_SET_VALUE_KEY_INFORMATION info = (PREG_SET_VALUE_KEY_INFORMATION)Argument2;
        object = info->Object;
        valueName = info->ValueName;
        op = REG_EVT_OP_SET_VALUE;
        type = info->Type;
        if (type == REG_DWORD && info->Data && info->DataSize >= sizeof(ULONG))
        {
            __try
            {
                dword = *(volatile ULONG *)info->Data;
                dwordValid = TRUE;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                dwordValid = FALSE;
            }
        }
        break;
    }
    case RegNtPreDeleteValueKey:
    {
        PREG_DELETE_VALUE_KEY_INFORMATION info = (PREG_DELETE_VALUE_KEY_INFORMATION)Argument2;
        object = info->Object;
        valueName = info->ValueName;
        op = REG_EVT_OP_DELETE_VALUE;
        break;
    }
    case RegNtPreDeleteKey:
        object = ((PREG_DELETE_KEY_INFORMATION)Argument2)->Object;
        op = REG_EVT_OP_DELETE_KEY;
        break;
    case RegNtPreSetKeySecurity:
        object = ((PREG_SET_KEY_SECURITY_INFORMATION)Argument2)->Object;
        op = REG_EVT_OP_SET_SECURITY;
        break;
    case RegNtPreRenameKey:
        object = ((PREG_RENAME_KEY_INFORMATION)Argument2)->Object;
        op = REG_EVT_OP_RENAME_KEY;
        break;
    default:
        return STATUS_SUCCESS;
    }

    if (!object) return STATUS_SUCCESS;

    PCUNICODE_STRING keyName = NULL;
    if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&g_CmCookie, object, NULL, &keyName, 0)) || !keyName)
        return STATUS_SUCCESS;

    if (keyName->Buffer && keyName->Length)
        FgEvaluate(keyName, valueName, op, type, dwordValid, dword);

    CmCallbackReleaseKeyObjectIDEx(keyName);
    return STATUS_SUCCESS;
}

static LONG64 FgCurrentBias(VOID)
{
    LARGE_INTEGER st;
    KeQuerySystemTime(&st);
    return st.QuadPart - (LONG64)KeQueryInterruptTime();
}

static LONG64 FgAbs(LONG64 v) { return v < 0 ? -v : v; }

// interrupt time keeps counting through a clock change, so system minus
// interrupt only moves when someone sets the time. the callback can run at
// raised irql: record and let the poll worker report.
static VOID FgTimeCallback(PVOID CallbackContext, PVOID Argument1, PVOID Argument2)
{
    UNREFERENCED_PARAMETER(CallbackContext);
    UNREFERENCED_PARAMETER(Argument1);
    UNREFERENCED_PARAMETER(Argument2);

    LONG64 now = FgCurrentBias();
    LONG64 prev = InterlockedExchange64(&g_TimeBias, now);
    LONG64 delta = now - prev;
    if (FgAbs(delta) < FG_TIME_JUMP_100NS) return;

    if (FgAbs(delta) > FgAbs(g_PendingDelta))
    {
        InterlockedExchange64(&g_PendingDelta, delta);
        InterlockedExchange64(&g_PendingPid, (LONG64)(ULONG_PTR)PsGetCurrentProcessId());
        FgCopyImageName(g_PendingImage);
    }
    InterlockedIncrement(&g_PendingCount);
}

static VOID FgEmitTimeShift(LONG64 delta, ULONG64 pid, ULONG count, ULONG flags, const UCHAR image[16])
{
    WIRE_TIME_SHIFT rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.ProcessId = pid;
    rec.DeltaSeconds = delta / 10000000LL;
    rec.Count = count;
    rec.Flags = flags;
    if (image) RtlCopyMemory(rec.ProcessImageName, image, sizeof(rec.ProcessImageName));
    (VOID)ChannelEnqueueRecord(WIRE_REC_TIME_SHIFT, &rec, sizeof(rec));

    // a jump nobody announced means the time was set behind the callback
    BOOLEAN unobserved = (flags & TIME_SHIFT_FLAG_UNOBSERVED) != 0;
    (VOID)EventsEmitTrustSignal(AC_H_FORENSIC, TRUST_SIGNAL_KIND_ANOMALY,
                                unobserved ? TRUST_SEVERITY_HIGH : TRUST_SEVERITY_MEDIUM,
                                unobserved ? TRUST_CONFIDENCE_MEDIUM : TRUST_CONFIDENCE_LOW,
                                (ULONG64)rec.DeltaSeconds, pid);
}

static VOID FgVerifyTime(VOID)
{
    LONG count = InterlockedExchange(&g_PendingCount, 0);
    if (count > 0)
    {
        UCHAR image[16];
        RtlCopyMemory(image, g_PendingImage, sizeof(image));
        LONG64 delta = InterlockedExchange64(&g_PendingDelta, 0);
        ULONG64 pid = (ULONG64)InterlockedExchange64(&g_PendingPid, 0);
        FgEmitTimeShift(delta, pid, (ULONG)count, TIME_SHIFT_FLAG_OBSERVED, image);
    }

    if (!g_TimeCbHandle) return;

    LONG64 now = FgCurrentBias();
    LONG64 prev = InterlockedExchange64(&g_TimeBias, now);
    LONG64 drift = now - prev;
    if (FgAbs(drift) >= FG_TIME_JUMP_100NS && count == 0)
        FgEmitTimeShift(drift, 0, 0, TIME_SHIFT_FLAG_UNOBSERVED, NULL);
}

NTSTATUS ForensicGuardPrepare(PCUNICODE_STRING RegistryPath)
{
    g_OwnServiceValid = FALSE;
    if (!RegistryPath || !RegistryPath->Buffer || !RegistryPath->Length) return STATUS_INVALID_PARAMETER;

    SIZE_T len = RegistryPath->Length / sizeof(WCHAR);
    SIZE_T start = 0;
    for (SIZE_T i = 0; i < len; i++)
    {
        if (RegistryPath->Buffer[i] == L'\\') start = i + 1;
    }
    SIZE_T nameLen = len - start;
    if (nameLen == 0 || nameLen >= FG_SERVICE_NAME_CAP) return STATUS_NAME_TOO_LONG;

    WCHAR prefix[FG_KEY_FRAG_CAP];
    CoreStrDecodeW(kEncKeyServices, sizeof(kEncKeyServices), kSeedKeyServices, prefix, ARRAYSIZE(prefix));
    SIZE_T prefixLen = CoreStrLenW(prefix);

    RtlCopyMemory(g_OwnServiceKey, prefix, prefixLen * sizeof(WCHAR));
    for (SIZE_T i = 0; i < nameLen; i++)
        g_OwnServiceKey[prefixLen + i] = FgLower(RegistryPath->Buffer[start + i]);
    g_OwnServiceKey[prefixLen + nameLen] = L'\0';

    g_OwnServiceValid = TRUE;
    return STATUS_SUCCESS;
}

static NTSTATUS FgStartTimeWatch(VOID)
{
    WCHAR name[32];
    CoreStrDecodeW(kEncSetSystemTime, sizeof(kEncSetSystemTime), kSeedSetSystemTime, name, ARRAYSIZE(name));

    UNICODE_STRING us;
    RtlInitUnicodeString(&us, name);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    PCALLBACK_OBJECT obj = NULL;
    NTSTATUS s = ExCreateCallback(&obj, &oa, FALSE, TRUE);
    if (!NT_SUCCESS(s)) return s;

    InterlockedExchange64(&g_TimeBias, FgCurrentBias());
    PVOID handle = ExRegisterCallback(obj, FgTimeCallback, NULL);
    if (!handle)
    {
        ObDereferenceObject(obj);
        return STATUS_UNSUCCESSFUL;
    }

    g_TimeCbObject = obj;
    g_TimeCbHandle = handle;
    return STATUS_SUCCESS;
}

// the callback only sees writes made after we loaded; a manifest redirect
// planted earlier would otherwise never show up
static VOID FgCheckSxsAtStart(const WCHAR *hivePrefix)
{
    WCHAR path[128];
    SIZE_T pl = CoreStrLenW(hivePrefix);
    SIZE_T kl = CoreStrLenW(g_RuleKey[FG_SXS_RULE_INDEX]);
    if (pl + kl + 1 > ARRAYSIZE(path)) return;
    RtlCopyMemory(path, hivePrefix, pl * sizeof(WCHAR));
    RtlCopyMemory(path + pl, g_RuleKey[FG_SXS_RULE_INDEX], kl * sizeof(WCHAR));
    path[pl + kl] = L'\0';

    UNICODE_STRING keyName;
    RtlInitUnicodeString(&keyName, path);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE key = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_READ, &oa))) return;

    UNICODE_STRING valueName;
    RtlInitUnicodeString(&valueName, g_RuleValue[FG_SXS_RULE_INDEX]);
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    ULONG ret = 0;
    NTSTATUS s = ZwQueryValueKey(key, &valueName, KeyValuePartialInformation, buf, sizeof(buf), &ret);
    ZwClose(key);
    if (!NT_SUCCESS(s)) return;

    PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
    if (info->Type != REG_DWORD || info->DataLength < sizeof(ULONG)) return;

    ULONG dword = 0;
    RtlCopyMemory(&dword, info->Data, sizeof(dword));
    if (dword == 0) return;

    FgReport(REG_EVT_RULE_SXS_MANIFEST, REG_EVT_OP_SET_VALUE,
             REG_EVT_FLAG_DWORD_VALID | REG_EVT_FLAG_DISABLING | REG_EVT_FLAG_PRESENT_AT_BOOT,
             &keyName, &valueName, REG_DWORD, dword);
}

NTSTATUS ForensicGuardStart(PDRIVER_OBJECT DriverObject)
{
    if (InterlockedCompareExchange(&g_CmArmed, 0, 0) || g_TimeCbHandle) return STATUS_SUCCESS;

    KeInitializeSpinLock(&g_DedupeLock);
    RtlZeroMemory(g_Dedupe, sizeof(g_Dedupe));
    RtlZeroMemory(g_PendingImage, sizeof(g_PendingImage));
    g_PendingCount = 0;
    g_PendingDelta = 0;
    g_PendingPid = 0;

    for (ULONG i = 0; i < FG_RULE_COUNT; i++)
    {
        CoreStrDecodeW(kRules[i].KeyEnc, kRules[i].KeyLen, kRules[i].KeySeed, g_RuleKey[i], FG_KEY_FRAG_CAP);
        g_RuleValue[i][0] = L'\0';
        if (kRules[i].ValEnc)
            CoreStrDecodeW(kRules[i].ValEnc, kRules[i].ValLen, kRules[i].ValSeed, g_RuleValue[i], FG_VALUE_CAP);
    }

    FgCheckSxsAtStart(L"\\Registry\\Machine\\SOFTWARE");
    FgCheckSxsAtStart(L"\\Registry\\Machine\\SOFTWARE\\WOW6432Node");

    UNICODE_STRING altitude;
    RtlInitUnicodeString(&altitude, L"320801.4210");
    NTSTATUS cms = CmRegisterCallbackEx(FgRegistryCallback, &altitude, DriverObject, NULL, &g_CmCookie, NULL);
    if (NT_SUCCESS(cms)) InterlockedExchange(&g_CmArmed, 1);
    else CORE_LOG("CmRegisterCallbackEx failed: 0x%08X", cms);

    NTSTATUS ts = FgStartTimeWatch();
    if (!NT_SUCCESS(ts)) CORE_LOG("SetSystemTime callback failed: 0x%08X", ts);

    return (NT_SUCCESS(cms) || NT_SUCCESS(ts)) ? STATUS_SUCCESS : cms;
}

VOID ForensicGuardStop(VOID)
{
    if (InterlockedExchange(&g_CmArmed, 0))
        (VOID)CmUnRegisterCallback(g_CmCookie);

    if (g_TimeCbHandle)
    {
        ExUnregisterCallback(g_TimeCbHandle);
        g_TimeCbHandle = NULL;
    }
    if (g_TimeCbObject)
    {
        ObDereferenceObject(g_TimeCbObject);
        g_TimeCbObject = NULL;
    }
}

NTSTATUS ForensicGuardVerify(VOID)
{
    FgVerifyTime();
    return STATUS_SUCCESS;
}
