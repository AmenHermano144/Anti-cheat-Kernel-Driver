#include "image_verify.h"
#include "imports_hash.h"
#include "events.h"
#include "handler_gate.h"
#include "channels.h"
#include "wire_records.h"

#define IV_HASH_SeRegisterImageVerificationCallback    0xE25ECD71E5514299ULL
#define IV_HASH_SeUnregisterImageVerificationCallback  0xB5DD27A6AB4B0A9CULL

typedef NTSTATUS (NTAPI *PFN_SeRegisterImageVerificationCallback)(
    SE_IMAGE_TYPE                         ImageType,
    SE_IMAGE_VERIFICATION_CALLBACK_TYPE   CallbackType,
    PSE_IMAGE_VERIFICATION_CALLBACK_FUNCTION CallbackFunction,
    PVOID                                 CallbackContext,
    SE_IMAGE_VERIFICATION_CALLBACK_TOKEN  Token,
    PVOID                                *CallbackHandle);

typedef VOID (NTAPI *PFN_SeUnregisterImageVerificationCallback)(PVOID CallbackHandle);

static PVOID                                     g_Handle = NULL;
static PFN_SeUnregisterImageVerificationCallback g_Unregister = NULL;

static USHORT CopyUnicode(WCHAR *dst, SIZE_T dstChars, const UNICODE_STRING *src, ULONG *flags)
{
    if (!src || !src->Buffer || src->Length == 0) return 0;

    SIZE_T chars = src->Length / sizeof(WCHAR);
    if (chars > dstChars)
    {
        chars = dstChars;
        *flags |= IMGV_FLAG_TRUNCATED;
    }
    RtlCopyMemory(dst, src->Buffer, chars * sizeof(WCHAR));
    return (USHORT)(chars * sizeof(WCHAR));
}

static USHORT CopyBlob(UCHAR *dst, SIZE_T dstLen, const VOID *src, ULONG srcLen, ULONG *flags)
{
    if (!src || srcLen == 0) return 0;

    SIZE_T n = srcLen;
    if (n > dstLen)
    {
        n = dstLen;
        *flags |= IMGV_FLAG_TRUNCATED;
    }
    RtlCopyMemory(dst, src, n);
    return (USHORT)n;
}

// code integrity calls this for every driver image it validates, before the
// image is initialized, with the authenticode image hash and the signer's
// cert thumbprint. PsSetLoadImageNotifyRoutine only gives us a path and a
// base after the fact. thumbprints are what lets the backend block a
// vulnerable driver family by signer even after it has been re-signed or
// rebuilt, which a file-hash list like the byovd blob can't do.
static VOID ImageVerifyCallback(PVOID CallbackContext, SE_IMAGE_TYPE ImageType, PBDCB_IMAGE_INFORMATION Info)
{
    UNREFERENCED_PARAMETER(CallbackContext);
    if (!Info) return;
    if (!HandlerGateAllowed(AC_H_IMGVERIFY)) return;

    WIRE_IMAGE_VERIFY rec;
    RtlZeroMemory(&rec, sizeof(rec));

    rec.ImageType               = (ULONG)ImageType;
    rec.Classification          = (ULONG)Info->Classification;
    rec.ImageFlags              = Info->ImageFlags;
    rec.ImageHashAlgorithm      = Info->ImageHashAlgorithm;
    rec.ThumbprintHashAlgorithm = Info->ThumbprintHashAlgorithm;

    if (Info->ImageFlags & BDCB_IMAGEFLAGS_FAILED_CODE_INTEGRITY) rec.Flags |= IMGV_FLAG_FAILED_CI;
    if (Info->Classification == BdCbClassificationKnownBadImage ||
        Info->Classification == BdCbClassificationKnownBadImageBootCritical)
        rec.Flags |= IMGV_FLAG_KNOWN_BAD;
    if (!Info->CertificateThumbprint || Info->CertificateThumbprintLength == 0)
        rec.Flags |= IMGV_FLAG_UNSIGNED;

    rec.ImageHashLen  = CopyBlob(rec.ImageHash, sizeof(rec.ImageHash), Info->ImageHash, Info->ImageHashLength, &rec.Flags);
    rec.ThumbprintLen = CopyBlob(rec.Thumbprint, sizeof(rec.Thumbprint), Info->CertificateThumbprint, Info->CertificateThumbprintLength, &rec.Flags);
    rec.ImageNameLen  = CopyUnicode(rec.ImageName, ARRAYSIZE(rec.ImageName), &Info->ImageName, &rec.Flags);
    rec.PublisherLen  = CopyUnicode(rec.Publisher, ARRAYSIZE(rec.Publisher), &Info->CertificatePublisher, &rec.Flags);
    rec.IssuerLen     = CopyUnicode(rec.Issuer, ARRAYSIZE(rec.Issuer), &Info->CertificateIssuer, &rec.Flags);

    (VOID)ChannelEnqueueRecord(WIRE_REC_IMAGE_VERIFY, &rec, sizeof(rec));

    if (rec.Flags & (IMGV_FLAG_FAILED_CI | IMGV_FLAG_KNOWN_BAD))
    {
        (VOID)EventsEmitTrustSignal(AC_H_IMGVERIFY, TRUST_SIGNAL_KIND_INTEGRITY,
                                    TRUST_SEVERITY_HIGH, TRUST_CONFIDENCE_HIGH,
                                    rec.Flags, rec.Classification);
    }
}

NTSTATUS ImageVerifyInit(VOID)
{
    if (g_Handle) return STATUS_SUCCESS;

    // resolved by hash so a build without the export still loads, and the
    // name never appears in our import table.
    PFN_SeRegisterImageVerificationCallback reg =
        (PFN_SeRegisterImageVerificationCallback)AcImportsResolveNtExportByHash(IV_HASH_SeRegisterImageVerificationCallback);
    g_Unregister =
        (PFN_SeUnregisterImageVerificationCallback)AcImportsResolveNtExportByHash(IV_HASH_SeUnregisterImageVerificationCallback);

    if (!reg || !g_Unregister) return STATUS_NOT_SUPPORTED;

    PVOID handle = NULL;
    NTSTATUS s = reg(SeImageTypeDriver, SeImageVerificationCallbackInformational,
                     ImageVerifyCallback, NULL, NULL, &handle);
    if (!NT_SUCCESS(s)) return s;

    g_Handle = handle;
    return STATUS_SUCCESS;
}

VOID ImageVerifyShutdown(VOID)
{
    if (g_Handle && g_Unregister)
    {
        g_Unregister(g_Handle);
    }
    g_Handle = NULL;
}
