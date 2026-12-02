#include "periph_guard.h"
#include "strings.h"
#include "crypto.h"
#include "events.h"
#include "handler_gate.h"
#include "channels.h"
#include "wire_records.h"

// "\Registry\Machine\SYSTEM\CurrentControlSet\Enum\"
static const UCHAR kEncEnumRoot[] = {
    0x37, 0xF3, 0x2F, 0x6A, 0x4F, 0xF8, 0xC1, 0x12, 0xC1, 0xFC, 0xAE, 0x4E,
    0x3F, 0x05, 0x07, 0x62, 0x26, 0x70, 0x53, 0xA4, 0xAC, 0x8B, 0x1A, 0x4F,
    0x1B, 0x00, 0x20, 0x50, 0xDD, 0x5F, 0x6E, 0x1E, 0x3B, 0x8A, 0xC1, 0x0C,
    0x1F, 0x99, 0x9C, 0x4F, 0x58, 0x58, 0xC3, 0x91, 0x48, 0x71, 0x9E, 0xFA
};
#define kSeedEnumRoot 0x852C035D88890970ULL

// "ContainerID"
static const UCHAR kEncContainerId[] = {
    0xF3, 0x51, 0x9D, 0x71, 0x98, 0x66, 0xE1, 0xE1, 0x9B, 0x60, 0x0D
};
#define kSeedContainerId 0x4D66B79BBCBA1011ULL

// "Device Parameters"
static const UCHAR kEncDevParams[] = {
    0x49, 0xF3, 0xA5, 0x7D, 0x29, 0x03, 0xF4, 0xC9, 0x4B, 0xD7, 0x47, 0xD1,
    0x82, 0xA9, 0x72, 0x1A, 0xC5
};
#define kSeedDevParams 0x48D098797B3FA845ULL

// "EDID"
static const UCHAR kEncEdid[] = {
    0x41, 0x70, 0xBF, 0x03
};
#define kSeedEdid 0x521A31AEA3E9734EULL

static const GUID kGuidIfaceArrival = { 0xCB3A4004, 0x46F0, 0x11D0, { 0xB0, 0x8F, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3F } };
static const GUID kGuidIfaceRemoval = { 0xCB3A4005, 0x46F0, 0x11D0, { 0xB0, 0x8F, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3F } };
static const GUID kGuidUsbDevice    = { 0xA5DCBF10, 0x6530, 0x11D2, { 0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED } };
static const GUID kGuidMouse        = { 0x378DE44C, 0x56EF, 0x11D1, { 0xBC, 0x8C, 0x00, 0xA0, 0xC9, 0x14, 0x05, 0xDD } };
static const GUID kGuidMonitor      = { 0xE6F07B5F, 0xEE97, 0x4A90, { 0xB0, 0x76, 0x33, 0xF5, 0x7B, 0xF4, 0xEA, 0xA7 } };
// everything built into the pc shares this container, so it says nothing
static const GUID kGuidLocalContainer = { 0x00000000, 0x0000, 0x0000, { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF } };

#define PG_ANY_PID        0xFFFF
#define PG_VID_WCH        0x1A86
#define PG_MAX_ENTRIES    64
#define PG_INSTANCE_CAP   160
#define PG_KEY_CAP        (PG_INSTANCE_CAP + 64)
#define PG_EDID_BASE      128
#define PG_EDID_READ_CAP  1024

typedef struct _PG_USB_ID
{
    USHORT Vid;
    USHORT Pid;
} PG_USB_ID;

// usb-uart bridges: the command channel of kmbox-style boxes and arduino
// host-shield rigs. on their own they are everyday hardware.
static const PG_USB_ID kSerialBridges[] =
{
    { 0x1A86, 0x7523 }, { 0x1A86, 0x7522 }, { 0x1A86, 0x5523 }, { 0x1A86, 0x5512 },
    { 0x1A86, 0x55D3 }, { 0x1A86, 0x55D4 }, { 0x1A86, 0x55DD }, { 0x1A86, 0xCA24 },
    { 0x10C4, 0xEA60 }, { 0x0403, 0x6001 }, { 0x0403, 0x6015 },
};

// hobby mcu boards that can enumerate as a hid mouse
static const PG_USB_ID kMcuMice[] =
{
    { 0x2341, PG_ANY_PID }, { 0x2A03, PG_ANY_PID }, { 0x1B4F, PG_ANY_PID },
    { 0x239A, PG_ANY_PID }, { 0x2E8A, PG_ANY_PID }, { 0x1209, PG_ANY_PID },
    { 0x16C0, 0x0482 }, { 0x16C0, 0x0483 }, { 0x16C0, 0x0484 }, { 0x16C0, 0x0485 },
    { 0x16C0, 0x0486 }, { 0x16C0, 0x0487 }, { 0x16C0, 0x0488 }, { 0x16C0, 0x27DA },
    { 0x0483, 0x5710 },
};

// edid identities fusers ship with. real panels with these ids exist, so
// this is only a lead unless the edid is also malformed.
static const CHAR *kFuserMonitorIds[] =
{
    "SAC2942", "AOC2703", "AOC3403", "HKC2520", "AUS2704", "MSI5CA9",
};

typedef struct _PG_DEVICE
{
    WCHAR        Instance[PG_INSTANCE_CAP];
    SIZE_T       InstanceLen;
    const WCHAR *HwId;
    SIZE_T       HwIdLen;
    USHORT       Vid;
    USHORT       Pid;
    BOOLEAN      ContainerValid;
    GUID         Container;
    ULONG64      InstanceHash;
} PG_DEVICE;

typedef struct _PG_ENTRY
{
    BOOLEAN Used;
    BOOLEAN PairReported;
    UCHAR   Kind;
    BOOLEAN ContainerValid;
    USHORT  Vid;
    USHORT  Pid;
    GUID    Container;
    ULONG64 InstanceHash;
} PG_ENTRY;

static PG_ENTRY       g_Entries[PG_MAX_ENTRIES];
static ULONG          g_NextEvict = 0;
static FAST_MUTEX     g_Lock;
static PVOID          g_NotifyUsb = NULL;
static PVOID          g_NotifyMouse = NULL;
static PVOID          g_NotifyMonitor = NULL;
static volatile LONG  g_Armed = 0;

static WCHAR g_EnumRoot[64];
static WCHAR g_ValContainer[16];
static WCHAR g_KeyDevParams[24];
static WCHAR g_ValEdid[8];

static WCHAR PgLowerW(WCHAR c)
{
    return (c >= L'A' && c <= L'Z') ? (WCHAR)(c + 32) : c;
}

static CHAR PgUpperA(CHAR c)
{
    return (c >= 'a' && c <= 'z') ? (CHAR)(c - 32) : c;
}

static BOOLEAN PgHexDigit(WCHAR c, USHORT *out)
{
    if (c >= L'0' && c <= L'9') { *out = (USHORT)(c - L'0'); return TRUE; }
    c = PgLowerW(c);
    if (c >= L'a' && c <= L'f') { *out = (USHORT)(c - L'a' + 10); return TRUE; }
    return FALSE;
}

// tag is lowercase, e.g. "vid_"; picks up the four hex digits after it
static BOOLEAN PgFindHexTag(const WCHAR *s, SIZE_T n, const WCHAR *tag, USHORT *out)
{
    SIZE_T tagLen = CoreStrLenW(tag);
    for (SIZE_T i = 0; i + tagLen + 4 <= n; i++)
    {
        SIZE_T j = 0;
        while (j < tagLen && PgLowerW(s[i + j]) == tag[j]) j++;
        if (j != tagLen) continue;

        USHORT v = 0;
        BOOLEAN ok = TRUE;
        for (SIZE_T k = 0; k < 4 && ok; k++)
        {
            USHORT d;
            ok = PgHexDigit(s[i + tagLen + k], &d);
            v = (USHORT)((v << 4) | d);
        }
        if (!ok) continue;
        *out = v;
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN PgIdListed(const PG_USB_ID *list, SIZE_T count, USHORT vid, USHORT pid)
{
    for (SIZE_T i = 0; i < count; i++)
    {
        if (list[i].Vid == vid && (list[i].Pid == PG_ANY_PID || list[i].Pid == pid)) return TRUE;
    }
    return FALSE;
}

static ULONG64 PgHashInstance(const WCHAR *s, SIZE_T n)
{
    WCHAR lower[PG_INSTANCE_CAP];
    if (n > PG_INSTANCE_CAP) n = PG_INSTANCE_CAP;
    for (SIZE_T i = 0; i < n; i++) lower[i] = PgLowerW(s[i]);
    return CoreFnv1a64(lower, n * sizeof(WCHAR));
}

// \??\USB#VID_1A86&PID_7523#5&2b9a&0&3#{a5dcbf10-...} -> USB\VID_1A86&PID_7523\5&2b9a&0&3
static BOOLEAN PgParseSymlink(PCUNICODE_STRING link, PG_DEVICE *dev)
{
    const WCHAR *s = link->Buffer;
    SIZE_T n = link->Length / sizeof(WCHAR);
    if (n < 8) return FALSE;

    if (s[0] == L'\\' && (s[1] == L'?' || s[1] == L'\\') && s[2] == L'?' && s[3] == L'\\')
    {
        s += 4;
        n -= 4;
    }

    SIZE_T end = n;
    for (SIZE_T i = n; i > 0; i--)
    {
        if (s[i - 1] == L'#')
        {
            end = i - 1;
            break;
        }
    }
    if (end == n || end == 0 || end >= PG_INSTANCE_CAP) return FALSE;

    ULONG seps = 0;
    SIZE_T hwStart = 0, hwEnd = 0;
    for (SIZE_T i = 0; i < end; i++)
    {
        WCHAR c = s[i];
        if (c == L'#')
        {
            c = L'\\';
            seps++;
            if (seps == 1) hwStart = i + 1;
            else if (seps == 2) hwEnd = i;
        }
        dev->Instance[i] = c;
    }
    dev->Instance[end] = L'\0';
    dev->InstanceLen = end;
    if (seps != 2 || hwEnd <= hwStart) return FALSE;

    dev->HwId = dev->Instance + hwStart;
    dev->HwIdLen = hwEnd - hwStart;
    dev->InstanceHash = PgHashInstance(dev->Instance, dev->InstanceLen);
    return TRUE;
}

static HANDLE PgOpenKey(HANDLE root, const WCHAR *path)
{
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, path);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, root, NULL);

    HANDLE key = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&key, KEY_READ, &oa))) return NULL;
    return key;
}

static HANDLE PgOpenInstanceKey(const PG_DEVICE *dev)
{
    WCHAR path[PG_KEY_CAP];
    SIZE_T rootLen = CoreStrLenW(g_EnumRoot);
    if (rootLen + dev->InstanceLen >= PG_KEY_CAP) return NULL;

    RtlCopyMemory(path, g_EnumRoot, rootLen * sizeof(WCHAR));
    RtlCopyMemory(path + rootLen, dev->Instance, dev->InstanceLen * sizeof(WCHAR));
    path[rootLen + dev->InstanceLen] = L'\0';
    return PgOpenKey(NULL, path);
}

static BOOLEAN PgReadContainer(HANDLE instKey, GUID *out)
{
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, g_ValContainer);

    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 96];
    ULONG got = 0;
    if (!NT_SUCCESS(ZwQueryValueKey(instKey, &name, KeyValuePartialInformation, buf, sizeof(buf), &got)))
        return FALSE;

    PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
    const USHORT guidChars = 38;
    if (info->Type != REG_SZ || info->DataLength < guidChars * sizeof(WCHAR)) return FALSE;

    UNICODE_STRING str;
    str.Buffer = (PWCH)info->Data;
    str.Length = guidChars * sizeof(WCHAR);
    str.MaximumLength = str.Length;
    if (!NT_SUCCESS(RtlGUIDFromString(&str, out))) return FALSE;

    static const GUID zero = { 0 };
    if (RtlEqualMemory(out, &zero, sizeof(GUID))) return FALSE;
    if (RtlEqualMemory(out, &kGuidLocalContainer, sizeof(GUID))) return FALSE;
    return TRUE;
}

static BOOLEAN PgReadEdid(HANDLE instKey, UCHAR edid[PG_EDID_BASE])
{
    HANDLE params = PgOpenKey(instKey, g_KeyDevParams);
    if (!params) return FALSE;

    ULONG cap = sizeof(KEY_VALUE_PARTIAL_INFORMATION) + PG_EDID_READ_CAP;
    PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)CoreAlloc(cap, CORE_AC_POOL_TAG_HWID);
    if (!info)
    {
        ZwClose(params);
        return FALSE;
    }

    UNICODE_STRING name;
    RtlInitUnicodeString(&name, g_ValEdid);
    ULONG got = 0;
    NTSTATUS s = ZwQueryValueKey(params, &name, KeyValuePartialInformation, info, cap, &got);
    ZwClose(params);

    BOOLEAN ok = NT_SUCCESS(s) && info->Type == REG_BINARY && info->DataLength >= PG_EDID_BASE;
    if (ok) RtlCopyMemory(edid, info->Data, PG_EDID_BASE);
    CoreFree(info, CORE_AC_POOL_TAG_HWID);
    return ok;
}

// manufacturer is three 5-bit letters, product code is little endian
static BOOLEAN PgEdidMonitorId(const UCHAR *e, CHAR out[8])
{
    static const CHAR hex[] = "0123456789ABCDEF";
    USHORT mfg = (USHORT)((e[8] << 8) | e[9]);
    for (ULONG i = 0; i < 3; i++)
    {
        UCHAR letter = (UCHAR)((mfg >> (10 - 5 * i)) & 0x1F);
        if (letter < 1 || letter > 26) return FALSE;
        out[i] = (CHAR)('A' + letter - 1);
    }

    USHORT product = (USHORT)(e[10] | (e[11] << 8));
    out[3] = hex[(product >> 12) & 0xF];
    out[4] = hex[(product >> 8) & 0xF];
    out[5] = hex[(product >> 4) & 0xF];
    out[6] = hex[product & 0xF];
    out[7] = '\0';
    return TRUE;
}

static BOOLEAN PgMonitorIdEqual(const CHAR *a, const WCHAR *w, SIZE_T wLen)
{
    SIZE_T aLen = CoreStrLenA(a);
    if (aLen != wLen) return FALSE;
    for (SIZE_T i = 0; i < aLen; i++)
    {
        if (w[i] > 0x7F || PgUpperA((CHAR)w[i]) != PgUpperA(a[i])) return FALSE;
    }
    return TRUE;
}

static BOOLEAN PgIsFuserId(const CHAR *id)
{
    for (SIZE_T i = 0; i < ARRAYSIZE(kFuserMonitorIds); i++)
    {
        const CHAR *f = kFuserMonitorIds[i];
        SIZE_T j = 0;
        while (f[j] && id[j] && PgUpperA(id[j]) == f[j]) j++;
        if (!f[j] && !id[j]) return TRUE;
    }
    return FALSE;
}

static VOID PgCopyHwId(const PG_DEVICE *dev, CHAR out[16])
{
    SIZE_T n = min(dev->HwIdLen, 15);
    for (SIZE_T i = 0; i < n; i++)
    {
        WCHAR c = dev->HwId[i];
        out[i] = (c >= 0x20 && c < 0x7F) ? (CHAR)c : '?';
    }
    out[n] = '\0';
}

static VOID PgEvaluateMonitor(const PG_DEVICE *dev, HANDLE instKey, PWIRE_PERIPHERAL rec)
{
    UCHAR edid[PG_EDID_BASE];
    if (!instKey || !PgReadEdid(instKey, edid))
    {
        rec->Flags |= PERIPH_FLAG_EDID_MISSING;
        PgCopyHwId(dev, rec->HardwareId);
        if (PgIsFuserId(rec->HardwareId)) rec->Flags |= PERIPH_FLAG_FUSER_EDID;
        return;
    }

    (VOID)CryptoSha256(edid, PG_EDID_BASE, rec->EdidSha256);

    static const UCHAR header[8] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 };
    if (!RtlEqualMemory(edid, header, sizeof(header))) rec->Flags |= PERIPH_FLAG_EDID_BAD_HEADER;

    UCHAR sum = 0;
    for (ULONG i = 0; i < PG_EDID_BASE; i++) sum = (UCHAR)(sum + edid[i]);
    if (sum != 0) rec->Flags |= PERIPH_FLAG_EDID_BAD_CHECKSUM;

    CHAR id[8];
    if (PgEdidMonitorId(edid, id))
    {
        RtlCopyMemory(rec->HardwareId, id, sizeof(id));
        // pnp derives the display id from the edid; disagreement means the
        // edid was overridden after enumeration
        if (!PgMonitorIdEqual(id, dev->HwId, dev->HwIdLen)) rec->Flags |= PERIPH_FLAG_EDID_ID_MISMATCH;
    }
    else
    {
        PgCopyHwId(dev, rec->HardwareId);
    }

    CHAR pnpId[16];
    PgCopyHwId(dev, pnpId);
    if (PgIsFuserId(rec->HardwareId) || PgIsFuserId(pnpId)) rec->Flags |= PERIPH_FLAG_FUSER_EDID;
}

// remembers usb serial bridges and mice by container so a box exposing both
// behind one internal hub shows up as a pair. returns true the first time a
// pair involving this device is seen.
static BOOLEAN PgTrackAndPair(const PG_DEVICE *dev, UCHAR kind, PWIRE_PERIPHERAL rec)
{
    BOOLEAN firstPair = FALSE;

    ExAcquireFastMutex(&g_Lock);

    PG_ENTRY *slot = NULL;
    PG_ENTRY *freeSlot = NULL;
    for (ULONG i = 0; i < PG_MAX_ENTRIES; i++)
    {
        PG_ENTRY *e = &g_Entries[i];
        if (e->Used && e->InstanceHash == dev->InstanceHash)
        {
            slot = e;
            break;
        }
        if (!e->Used && !freeSlot) freeSlot = e;
    }

    if (!slot)
    {
        slot = freeSlot ? freeSlot : &g_Entries[g_NextEvict++ % PG_MAX_ENTRIES];
        RtlZeroMemory(slot, sizeof(*slot));
    }

    slot->Used = TRUE;
    slot->Kind = kind;
    slot->Vid = dev->Vid;
    slot->Pid = dev->Pid;
    slot->ContainerValid = dev->ContainerValid;
    slot->Container = dev->Container;
    slot->InstanceHash = dev->InstanceHash;

    if (dev->ContainerValid)
    {
        for (ULONG i = 0; i < PG_MAX_ENTRIES; i++)
        {
            PG_ENTRY *e = &g_Entries[i];
            if (e == slot || !e->Used || !e->ContainerValid || e->Kind == kind) continue;
            if (!RtlEqualMemory(&e->Container, &dev->Container, sizeof(GUID))) continue;

            rec->Flags |= PERIPH_FLAG_CONTAINER_PAIR;
            rec->PairVendorId = e->Vid;
            rec->PairProductId = e->Pid;
            if (!slot->PairReported || !e->PairReported) firstPair = TRUE;
            slot->PairReported = TRUE;
            e->PairReported = TRUE;
            break;
        }
    }

    ExReleaseFastMutex(&g_Lock);
    return firstPair;
}

static VOID PgForget(const PG_DEVICE *dev)
{
    ExAcquireFastMutex(&g_Lock);
    for (ULONG i = 0; i < PG_MAX_ENTRIES; i++)
    {
        if (g_Entries[i].Used && g_Entries[i].InstanceHash == dev->InstanceHash)
            RtlZeroMemory(&g_Entries[i], sizeof(g_Entries[i]));
    }
    ExReleaseFastMutex(&g_Lock);
}

static VOID PgEmitSignal(const WIRE_PERIPHERAL *rec, BOOLEAN firstPair)
{
    ULONG severity = 0;
    ULONG confidence = 0;
    ULONG f = rec->Flags;

    if (firstPair)
    {
        severity = TRUST_SEVERITY_HIGH;
        confidence = TRUST_CONFIDENCE_HIGH;
    }
    else if (f & PERIPH_FLAG_BRIDGE_VID_MOUSE)
    {
        severity = TRUST_SEVERITY_HIGH;
        confidence = TRUST_CONFIDENCE_MEDIUM;
    }
    else if (f & PERIPH_FLAG_MCU_MOUSE)
    {
        severity = TRUST_SEVERITY_MEDIUM;
        confidence = TRUST_CONFIDENCE_LOW;
    }
    else if (f & PERIPH_FLAG_FUSER_EDID)
    {
        BOOLEAN malformed = (f & (PERIPH_FLAG_EDID_BAD_HEADER | PERIPH_FLAG_EDID_BAD_CHECKSUM |
                                  PERIPH_FLAG_EDID_ID_MISMATCH)) != 0;
        severity = malformed ? TRUST_SEVERITY_HIGH : TRUST_SEVERITY_MEDIUM;
        confidence = malformed ? TRUST_CONFIDENCE_MEDIUM : TRUST_CONFIDENCE_LOW;
    }
    else if (f & (PERIPH_FLAG_EDID_BAD_HEADER | PERIPH_FLAG_EDID_BAD_CHECKSUM | PERIPH_FLAG_EDID_ID_MISMATCH))
    {
        severity = TRUST_SEVERITY_LOW;
        confidence = TRUST_CONFIDENCE_LOW;
    }

    if (!severity) return;

    ULONG64 value = ((ULONG64)rec->Kind << 32) | ((ULONG64)rec->VendorId << 16) | rec->ProductId;
    (VOID)EventsEmitTrustSignal(AC_H_PERIPH, TRUST_SIGNAL_KIND_HARDWARE, severity, confidence, value, f);
}

static VOID PgOnArrival(UCHAR kind, PCUNICODE_STRING link)
{
    PG_DEVICE dev;
    RtlZeroMemory(&dev, sizeof(dev));
    if (!PgParseSymlink(link, &dev)) return;

    WIRE_PERIPHERAL rec;
    RtlZeroMemory(&rec, sizeof(rec));
    rec.Kind = kind;
    rec.Flags = PERIPH_FLAG_ARRIVAL;

    if (kind != PERIPH_KIND_MONITOR)
    {
        // bluetooth and i2c hid carry no usb ids; nothing to match there
        if (!PgFindHexTag(dev.HwId, dev.HwIdLen, L"vid_", &dev.Vid) ||
            !PgFindHexTag(dev.HwId, dev.HwIdLen, L"pid_", &dev.Pid))
            return;

        if (kind == PERIPH_KIND_USB_SERIAL)
        {
            if (!PgIdListed(kSerialBridges, ARRAYSIZE(kSerialBridges), dev.Vid, dev.Pid)) return;
            rec.Flags |= PERIPH_FLAG_SERIAL_BRIDGE;
        }
        else if (dev.Vid == PG_VID_WCH)
        {
            rec.Flags |= PERIPH_FLAG_BRIDGE_VID_MOUSE;
        }
        else if (PgIdListed(kMcuMice, ARRAYSIZE(kMcuMice), dev.Vid, dev.Pid))
        {
            rec.Flags |= PERIPH_FLAG_MCU_MOUSE;
        }

        rec.VendorId = dev.Vid;
        rec.ProductId = dev.Pid;
        PgCopyHwId(&dev, rec.HardwareId);
    }

    HANDLE instKey = PgOpenInstanceKey(&dev);
    BOOLEAN firstPair = FALSE;

    if (kind == PERIPH_KIND_MONITOR)
    {
        PgEvaluateMonitor(&dev, instKey, &rec);
    }
    else
    {
        if (instKey && PgReadContainer(instKey, &dev.Container))
        {
            dev.ContainerValid = TRUE;
            rec.Flags |= PERIPH_FLAG_CONTAINER_VALID;
            RtlCopyMemory(rec.ContainerId, &dev.Container, sizeof(rec.ContainerId));
        }
        firstPair = PgTrackAndPair(&dev, kind, &rec);
    }

    if (instKey) ZwClose(instKey);

    rec.InstancePathLen = (USHORT)(dev.InstanceLen * sizeof(WCHAR));
    RtlCopyMemory(rec.InstancePath, dev.Instance, rec.InstancePathLen);

    if (!HandlerGateAllowed(AC_H_PERIPH)) return;
    (VOID)ChannelEnqueueRecord(WIRE_REC_PERIPHERAL, &rec, sizeof(rec));
    PgEmitSignal(&rec, firstPair);
}

static NTSTATUS PgInterfaceCallback(PVOID NotificationStructure, PVOID Context)
{
    PDEVICE_INTERFACE_CHANGE_NOTIFICATION n = (PDEVICE_INTERFACE_CHANGE_NOTIFICATION)NotificationStructure;
    if (!n || !n->SymbolicLinkName || !n->SymbolicLinkName->Buffer) return STATUS_SUCCESS;
    if (!InterlockedCompareExchange(&g_Armed, 0, 0)) return STATUS_SUCCESS;

    UCHAR kind = (UCHAR)(ULONG_PTR)Context;
    if (RtlEqualMemory(&n->Event, &kGuidIfaceArrival, sizeof(GUID)))
    {
        PgOnArrival(kind, n->SymbolicLinkName);
    }
    else if (RtlEqualMemory(&n->Event, &kGuidIfaceRemoval, sizeof(GUID)) && kind != PERIPH_KIND_MONITOR)
    {
        PG_DEVICE dev;
        RtlZeroMemory(&dev, sizeof(dev));
        if (PgParseSymlink(n->SymbolicLinkName, &dev)) PgForget(&dev);
    }
    return STATUS_SUCCESS;
}

static PVOID PgRegister(PDRIVER_OBJECT DriverObject, const GUID *iface, UCHAR kind)
{
    PVOID entry = NULL;
    NTSTATUS s = IoRegisterPlugPlayNotification(EventCategoryDeviceInterfaceChange,
                                                PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
                                                (PVOID)iface, DriverObject,
                                                PgInterfaceCallback, (PVOID)(ULONG_PTR)kind, &entry);
    if (!NT_SUCCESS(s))
    {
        CORE_LOG("IoRegisterPlugPlayNotification(%u) failed: 0x%08X", kind, s);
        return NULL;
    }
    return entry;
}

NTSTATUS PeriphGuardStart(PDRIVER_OBJECT DriverObject)
{
    if (InterlockedCompareExchange(&g_Armed, 0, 0)) return STATUS_SUCCESS;

    ExInitializeFastMutex(&g_Lock);
    RtlZeroMemory(g_Entries, sizeof(g_Entries));
    g_NextEvict = 0;

    CoreStrDecodeW(kEncEnumRoot,    sizeof(kEncEnumRoot),    kSeedEnumRoot,    g_EnumRoot,    ARRAYSIZE(g_EnumRoot));
    CoreStrDecodeW(kEncContainerId, sizeof(kEncContainerId), kSeedContainerId, g_ValContainer, ARRAYSIZE(g_ValContainer));
    CoreStrDecodeW(kEncDevParams,   sizeof(kEncDevParams),   kSeedDevParams,   g_KeyDevParams, ARRAYSIZE(g_KeyDevParams));
    CoreStrDecodeW(kEncEdid,        sizeof(kEncEdid),        kSeedEdid,        g_ValEdid,      ARRAYSIZE(g_ValEdid));

    // existing interfaces are replayed during registration, so arm first
    InterlockedExchange(&g_Armed, 1);

    g_NotifyUsb     = PgRegister(DriverObject, &kGuidUsbDevice, PERIPH_KIND_USB_SERIAL);
    g_NotifyMouse   = PgRegister(DriverObject, &kGuidMouse,     PERIPH_KIND_HID_MOUSE);
    g_NotifyMonitor = PgRegister(DriverObject, &kGuidMonitor,   PERIPH_KIND_MONITOR);

    if (!g_NotifyUsb && !g_NotifyMouse && !g_NotifyMonitor)
    {
        InterlockedExchange(&g_Armed, 0);
        return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

VOID PeriphGuardStop(VOID)
{
    InterlockedExchange(&g_Armed, 0);

    // the Ex variant waits out callbacks that are already running
    if (g_NotifyUsb)     { (VOID)IoUnregisterPlugPlayNotificationEx(g_NotifyUsb);     g_NotifyUsb = NULL; }
    if (g_NotifyMouse)   { (VOID)IoUnregisterPlugPlayNotificationEx(g_NotifyMouse);   g_NotifyMouse = NULL; }
    if (g_NotifyMonitor) { (VOID)IoUnregisterPlugPlayNotificationEx(g_NotifyMonitor); g_NotifyMonitor = NULL; }
}
