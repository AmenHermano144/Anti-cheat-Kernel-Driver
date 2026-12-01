#include "hwid_history.h"
#include "imports.h"
#include "imports_hash.h"
#include "strings.h"

typedef struct _HIST_ENC_NAME
{
    const UCHAR *Data;
    SIZE_T       Len;
    ULONG64      Seed;
} HIST_ENC_NAME;

// \Registry\Machine\SYSTEM\CurrentControlSet\Services\Core_ac\Hwid
static const UCHAR kEncRegPath[] = {
    0xDB, 0xD4, 0x29, 0x9D, 0x20, 0x01, 0xEF, 0x1E, 0xEC, 0xB8, 0x8D, 0x78,
    0x5B, 0xCF, 0x2D, 0x59, 0xB8, 0x74, 0x24, 0xB3, 0xAB, 0x9F, 0x11, 0x0B,
    0x9B, 0xD2, 0xC4, 0xE1, 0xD8, 0x0E, 0xD7, 0xC3, 0x10, 0xFA, 0x69, 0x21,
    0x01, 0x8D, 0x04, 0xB0, 0x43, 0x1F, 0x63, 0xB4, 0x4C, 0x05, 0x57, 0x0A,
    0xDE, 0x11, 0x50, 0xAE, 0x2D, 0x65, 0xA9, 0xC1, 0x69, 0x37, 0x22, 0x46,
    0xBB, 0x3C, 0x1F, 0xA8
};
#define kSeedRegPath 0x666A077C91D759A3ULL

// SmbiosPrior
static const UCHAR kEncPrior[] = {
    0x93, 0x74, 0x3B, 0x5D, 0xD3, 0xEA, 0xA6, 0xE7, 0x54, 0x65, 0xA5
};
// SmbiosEpoch
static const UCHAR kEncEpoch[] = {
    0x6D, 0xA1, 0x66, 0x83, 0xE5, 0x69, 0x8E, 0xA6, 0xB1, 0x70, 0xF0
};
// SmbiosBoots
static const UCHAR kEncBoots[] = {
    0x3D, 0xA3, 0xB0, 0x4A, 0x83, 0x52, 0x86, 0x48, 0x36, 0xE5, 0x83
};

static const HIST_ENC_NAME kNamePrior = { kEncPrior, sizeof(kEncPrior), 0x5684E3B43450212BULL };
static const HIST_ENC_NAME kNameEpoch = { kEncEpoch, sizeof(kEncEpoch), 0xD66A22B874A166EFULL };
static const HIST_ENC_NAME kNameBoots = { kEncBoots, sizeof(kEncBoots), 0x01506D8F3EEF8F7AULL };

static ULONG64 HwidFingerprint(const SMBIOS_PARSED *p)
{
    if (!p) return 0;

    UCHAR buf[sizeof(SMBIOS_PARSED)];
    RtlCopyMemory(buf, p, sizeof(buf));

    return CoreFnv1a64(buf, sizeof(buf));
}

static NTSTATUS OpenOrCreate(PHANDLE outKey)
{
    if (!AcZwOpenKey || !AcZwCreateKey) return STATUS_NOT_FOUND;

    WCHAR pathBuf[96];
    CoreStrDecodeW(kEncRegPath, sizeof(kEncRegPath), kSeedRegPath, pathBuf, ARRAYSIZE(pathBuf));

    UNICODE_STRING path;
    RtlInitUnicodeString(&path, pathBuf);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &path,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);

    NTSTATUS s = AcZwOpenKey(outKey, KEY_READ | KEY_WRITE, &oa);
    if (NT_SUCCESS(s)) return s;

    ULONG disp = 0;
    return AcZwCreateKey(outKey, KEY_READ | KEY_WRITE, &oa, 0, NULL,
                         REG_OPTION_NON_VOLATILE, &disp);
}

static NTSTATUS ReadQword(HANDLE key, const HIST_ENC_NAME *enc, ULONG64 *out)
{
    if (!AcZwQueryValueKey) return STATUS_NOT_FOUND;

    WCHAR name[32];
    CoreStrDecodeW(enc->Data, enc->Len, enc->Seed, name, ARRAYSIZE(name));

    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, name);

    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG64)];
    ULONG got = 0;

    NTSTATUS s = AcZwQueryValueKey(key, &vn, KeyValuePartialInformation,
                                   buf, sizeof(buf), &got);
    if (!NT_SUCCESS(s)) return s;

    PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
    if (kv->Type != REG_QWORD || kv->DataLength < sizeof(ULONG64)) return STATUS_OBJECT_TYPE_MISMATCH;

    *out = *(ULONG64 *)kv->Data;
    return STATUS_SUCCESS;
}

static NTSTATUS ReadDword(HANDLE key, const HIST_ENC_NAME *enc, ULONG *out)
{
    if (!AcZwQueryValueKey) return STATUS_NOT_FOUND;

    WCHAR name[32];
    CoreStrDecodeW(enc->Data, enc->Len, enc->Seed, name, ARRAYSIZE(name));

    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, name);

    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    ULONG got = 0;

    NTSTATUS s = AcZwQueryValueKey(key, &vn, KeyValuePartialInformation,
                                   buf, sizeof(buf), &got);
    if (!NT_SUCCESS(s)) return s;

    PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
    if (kv->Type != REG_DWORD || kv->DataLength < sizeof(ULONG)) return STATUS_OBJECT_TYPE_MISMATCH;

    *out = *(ULONG *)kv->Data;
    return STATUS_SUCCESS;
}

static NTSTATUS WriteQword(HANDLE key, const HIST_ENC_NAME *enc, ULONG64 v)
{
    if (!AcZwSetValueKey) return STATUS_NOT_FOUND;

    WCHAR name[32];
    CoreStrDecodeW(enc->Data, enc->Len, enc->Seed, name, ARRAYSIZE(name));

    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, name);
    return AcZwSetValueKey(key, &vn, 0, REG_QWORD, &v, sizeof(v));
}

static NTSTATUS WriteDword(HANDLE key, const HIST_ENC_NAME *enc, ULONG v)
{
    if (!AcZwSetValueKey) return STATUS_NOT_FOUND;

    WCHAR name[32];
    CoreStrDecodeW(enc->Data, enc->Len, enc->Seed, name, ARRAYSIZE(name));

    UNICODE_STRING vn;
    RtlInitUnicodeString(&vn, name);
    return AcZwSetValueKey(key, &vn, 0, REG_DWORD, &v, sizeof(v));
}

NTSTATUS HwidHistoryEvaluate(const SMBIOS_PARSED *parsed, PWIRE_HWID_HISTORY out)
{
    if (!parsed || !out) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(out, sizeof(*out));

    out->CurrentFingerprint = HwidFingerprint(parsed);
    out->BootCookie         = CoreBootCookie();

    HANDLE key = NULL;
    NTSTATUS s = OpenOrCreate(&key);
    if (!NT_SUCCESS(s))
    {
        out->Flags |= HWID_HISTORY_FLAG_REG_FAIL;
        return s;
    }

    ULONG64 prior = 0;
    ULONG   boots = 0;
    ULONG   epoch = 0;

    NTSTATUS sp = ReadQword(key, &kNamePrior, &prior);
    (VOID)ReadDword(key, &kNameBoots, &boots);
    (VOID)ReadDword(key, &kNameEpoch, &epoch);

    if (!NT_SUCCESS(sp))
    {
        out->Flags |= HWID_HISTORY_FLAG_FIRST_SEEN;
        out->PriorFingerprint = 0;
        out->BootsSinceChange = 0;
        out->PriorSeenEpoch   = 0;

        (VOID)WriteQword(key, &kNamePrior, out->CurrentFingerprint);
        (VOID)WriteDword(key, &kNameBoots, 1);
        (VOID)WriteDword(key, &kNameEpoch, 1);
    }
    else
    {
        out->PriorFingerprint = prior;
        out->PriorSeenEpoch   = epoch;

        if (prior != out->CurrentFingerprint)
        {
            out->Flags |= HWID_HISTORY_FLAG_CHANGED;
            out->BootsSinceChange = 0;

            (VOID)WriteQword(key, &kNamePrior, out->CurrentFingerprint);
            (VOID)WriteDword(key, &kNameBoots, 1);
            (VOID)WriteDword(key, &kNameEpoch, epoch + 1);
        }
        else
        {
            out->BootsSinceChange = boots + 1;
            (VOID)WriteDword(key, &kNameBoots, boots + 1);
        }
    }

    ZwClose(key);
    return STATUS_SUCCESS;
}
