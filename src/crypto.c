#include "crypto.h"
#include "backend_pubkey.h"
#include "self_integrity.h"
#include <bcrypt.h>

#define ECC_COORD_LEN 32

#pragma pack(push, 1)
typedef struct _CRYPTO_ECC_PUB_BLOB
{
    BCRYPT_ECCKEY_BLOB Header;
    UCHAR              Xy[CRYPTO_ECC_PUB_LEN];
} CRYPTO_ECC_PUB_BLOB;

typedef struct _CRYPTO_TICKET_MSG
{
    UCHAR Label[12];
    UCHAR Challenge[CRYPTO_CHALLENGE_LEN];
    UCHAR ClientPub[CRYPTO_ECC_PUB_LEN];
} CRYPTO_TICKET_MSG;

typedef struct _CRYPTO_KDF_TAIL
{
    UCHAR ClientPub[CRYPTO_ECC_PUB_LEN];
    UCHAR ServerPub[CRYPTO_ECC_PUB_LEN];
    ULONG Pid;
    UCHAR Attest[SELF_INTG_DIGEST_LEN];
} CRYPTO_KDF_TAIL;
#pragma pack(pop)

typedef struct _CRYPTO_SESSION
{
    KSPIN_LOCK Lock;
    BOOLEAN    ChallengeValid;
    UCHAR      Challenge[CRYPTO_CHALLENGE_LEN];
    BOOLEAN    Active;
    ULONG      Pid;
    ULONG64    Generation;
    ULONG64    LastRequestSeq;
    UCHAR      Key[32];
    UCHAR      Binding[CRYPTO_BINDING_LEN];
} CRYPTO_SESSION;

static const UCHAR g_TicketLabel[12]  = { 'c','o','r','e','a','c','-','k','x','-','v','1' };
static UCHAR       g_SessionLabel[]   = "coreac-session-v2";

static BCRYPT_ALG_HANDLE g_HashAlg = NULL;
static BCRYPT_ALG_HANDLE g_AesAlg = NULL;
static BCRYPT_ALG_HANDLE g_EcdhAlg = NULL;
static BCRYPT_ALG_HANDLE g_EcdsaAlg = NULL;
static BCRYPT_ALG_HANDLE g_RngAlg = NULL;
static BCRYPT_KEY_HANDLE g_BackendKey = NULL;

// zero is a valid unlocked spinlock, and the ioctl surface can reach the
// session before CryptoInit has run, so the lock is never re-initialized.
static CRYPTO_SESSION g_Session;

static NTSTATUS ImportEccPublic(BCRYPT_ALG_HANDLE alg, ULONG magic,
                                const UCHAR xy[CRYPTO_ECC_PUB_LEN], BCRYPT_KEY_HANDLE *outKey)
{
    CRYPTO_ECC_PUB_BLOB blob;
    blob.Header.dwMagic = magic;
    blob.Header.cbKey = ECC_COORD_LEN;
    RtlCopyMemory(blob.Xy, xy, sizeof(blob.Xy));

    return BCryptImportKeyPair(alg, NULL, BCRYPT_ECCPUBLIC_BLOB, outKey,
                               (PUCHAR)&blob, sizeof(blob), 0);
}

static VOID SessionClearLocked(VOID)
{
    InterlockedExchange(&g_Core.SessionActive, 0);
    g_Core.SessionPid = 0;
    g_Session.Active = FALSE;
    g_Session.Pid = 0;
    g_Session.Generation++;
    g_Session.LastRequestSeq = 0;
    RtlSecureZeroMemory(g_Session.Key, sizeof(g_Session.Key));
    RtlSecureZeroMemory(g_Session.Binding, sizeof(g_Session.Binding));
}

NTSTATUS CryptoInit(VOID)
{
    NTSTATUS s;

    s = BCryptOpenAlgorithmProvider(&g_HashAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(s)) return s;

    s = BCryptOpenAlgorithmProvider(&g_AesAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(s)) goto fail;

    s = BCryptSetProperty(g_AesAlg, BCRYPT_CHAINING_MODE,
                          (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (!NT_SUCCESS(s)) goto fail;

    s = BCryptOpenAlgorithmProvider(&g_EcdhAlg, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(s)) goto fail;

    s = BCryptOpenAlgorithmProvider(&g_RngAlg, BCRYPT_RNG_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(s)) goto fail;

    s = BCryptOpenAlgorithmProvider(&g_EcdsaAlg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(s)) goto fail;

    s = ImportEccPublic(g_EcdsaAlg, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, g_BackendPubKey, &g_BackendKey);
    if (!NT_SUCCESS(s)) goto fail;

    return STATUS_SUCCESS;

fail:
    CryptoShutdown();
    return s;
}

VOID CryptoShutdown(VOID)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_Session.Lock, &irql);
    SessionClearLocked();
    g_Session.ChallengeValid = FALSE;
    RtlSecureZeroMemory(g_Session.Challenge, sizeof(g_Session.Challenge));
    KeReleaseSpinLock(&g_Session.Lock, irql);

    if (g_BackendKey)  { BCryptDestroyKey(g_BackendKey); g_BackendKey = NULL; }
    if (g_HashAlg)     { BCryptCloseAlgorithmProvider(g_HashAlg, 0); g_HashAlg = NULL; }
    if (g_AesAlg)      { BCryptCloseAlgorithmProvider(g_AesAlg, 0); g_AesAlg = NULL; }
    if (g_EcdhAlg)     { BCryptCloseAlgorithmProvider(g_EcdhAlg, 0); g_EcdhAlg = NULL; }
    if (g_EcdsaAlg)    { BCryptCloseAlgorithmProvider(g_EcdsaAlg, 0); g_EcdsaAlg = NULL; }
    if (g_RngAlg)      { BCryptCloseAlgorithmProvider(g_RngAlg, 0); g_RngAlg = NULL; }
}

NTSTATUS CryptoRandomBytes(PVOID buf, ULONG len)
{
    if (!g_RngAlg || !buf || len == 0) return STATUS_INVALID_PARAMETER;
    return BCryptGenRandom(g_RngAlg, (PUCHAR)buf, len, 0);
}

NTSTATUS CryptoSha256(const VOID *data, ULONG len, UCHAR outDigest[32])
{
    if (!g_HashAlg || !data || !outDigest) return STATUS_INVALID_PARAMETER;

    BCRYPT_HASH_HANDLE h = NULL;
    NTSTATUS s = BCryptCreateHash(g_HashAlg, &h, NULL, 0, NULL, 0, 0);
    if (!NT_SUCCESS(s)) return s;

    s = BCryptHashData(h, (PUCHAR)data, len, 0);
    if (NT_SUCCESS(s)) s = BCryptFinishHash(h, outDigest, 32, 0);

    BCryptDestroyHash(h);
    return s;
}

NTSTATUS CryptoSha256File(const UNICODE_STRING *filePath, UCHAR outDigest[32])
{
    if (!filePath || !outDigest) return STATUS_INVALID_PARAMETER;

    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE fh = NULL;

    InitializeObjectAttributes(&oa, (PUNICODE_STRING)filePath,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    NTSTATUS s = ZwOpenFile(&fh, GENERIC_READ | SYNCHRONIZE, &oa, &iosb,
                            FILE_SHARE_READ, FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(s)) return s;

    BCRYPT_HASH_HANDLE h = NULL;
    s = BCryptCreateHash(g_HashAlg, &h, NULL, 0, NULL, 0, 0);
    if (!NT_SUCCESS(s)) { ZwClose(fh); return s; }

    const ULONG CHUNK = 0x8000;
    PUCHAR chunk = (PUCHAR)CoreAlloc(CHUNK, CORE_AC_POOL_TAG_CRYPTO);
    if (!chunk) { BCryptDestroyHash(h); ZwClose(fh); return STATUS_INSUFFICIENT_RESOURCES; }

    LARGE_INTEGER offset = { 0 };
    for (;;)
    {
        s = ZwReadFile(fh, NULL, NULL, NULL, &iosb, chunk, CHUNK, &offset, NULL);
        if (!NT_SUCCESS(s))
        {
            if (s == STATUS_END_OF_FILE) { s = STATUS_SUCCESS; break; }
            break;
        }
        ULONG got = (ULONG)iosb.Information;
        if (got == 0) break;

        s = BCryptHashData(h, chunk, got, 0);
        if (!NT_SUCCESS(s)) break;

        offset.QuadPart += got;
    }

    if (NT_SUCCESS(s)) s = BCryptFinishHash(h, outDigest, 32, 0);

    CoreFree(chunk, CORE_AC_POOL_TAG_CRYPTO);
    BCryptDestroyHash(h);
    ZwClose(fh);
    return s;
}

NTSTATUS CryptoVerifyBackendSignature(const VOID *msg, ULONG len,
                                      const UCHAR sig[CRYPTO_ECC_SIG_LEN])
{
    if (!msg || len == 0 || !sig) return STATUS_INVALID_PARAMETER;
    if (!g_BackendKey) return STATUS_INVALID_DEVICE_STATE;

    UCHAR digest[32];
    NTSTATUS s = CryptoSha256(msg, len, digest);
    if (!NT_SUCCESS(s)) return s;

    return BCryptVerifySignature(g_BackendKey, NULL, digest, sizeof(digest),
                                 (PUCHAR)sig, CRYPTO_ECC_SIG_LEN, 0);
}

NTSTATUS CryptoIssueChallenge(UCHAR outChallenge[CRYPTO_CHALLENGE_LEN])
{
    if (!outChallenge) return STATUS_INVALID_PARAMETER;

    UCHAR fresh[CRYPTO_CHALLENGE_LEN];
    NTSTATUS s = CryptoRandomBytes(fresh, sizeof(fresh));
    if (!NT_SUCCESS(s)) return s;

    KIRQL irql;
    KeAcquireSpinLock(&g_Session.Lock, &irql);
    RtlCopyMemory(g_Session.Challenge, fresh, sizeof(fresh));
    g_Session.ChallengeValid = TRUE;
    KeReleaseSpinLock(&g_Session.Lock, irql);

    RtlCopyMemory(outChallenge, fresh, sizeof(fresh));
    return STATUS_SUCCESS;
}

static NTSTATUS DeriveSessionKey(BCRYPT_SECRET_HANDLE secret, const CRYPTO_KDF_TAIL *tail, UCHAR outKey[32])
{
    // K = SHA-256(label || Z || clientPub || serverPub || pid || attest)
    BCryptBuffer params[3];
    params[0].BufferType = KDF_HASH_ALGORITHM;
    params[0].cbBuffer   = sizeof(BCRYPT_SHA256_ALGORITHM);
    params[0].pvBuffer   = (PVOID)BCRYPT_SHA256_ALGORITHM;
    params[1].BufferType = KDF_SECRET_PREPEND;
    params[1].cbBuffer   = sizeof(g_SessionLabel) - 1;
    params[1].pvBuffer   = g_SessionLabel;
    params[2].BufferType = KDF_SECRET_APPEND;
    params[2].cbBuffer   = sizeof(*tail);
    params[2].pvBuffer   = (PVOID)tail;

    BCryptBufferDesc desc;
    desc.ulVersion = BCRYPTBUFFER_VERSION;
    desc.cBuffers  = ARRAYSIZE(params);
    desc.pBuffers  = params;

    ULONG produced = 0;
    NTSTATUS s = BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &desc, outKey, 32, &produced, 0);
    if (NT_SUCCESS(s) && produced != 32) s = STATUS_INTERNAL_ERROR;
    return s;
}

NTSTATUS CryptoHandshake(const UCHAR clientPub[CRYPTO_ECC_PUB_LEN],
                         const UCHAR ticketSig[CRYPTO_ECC_SIG_LEN],
                         UCHAR outServerPub[CRYPTO_ECC_PUB_LEN],
                         ULONG clientPid)
{
    if (!clientPub || !ticketSig || !outServerPub) return STATUS_INVALID_PARAMETER;
    if (!g_EcdhAlg || !g_BackendKey) return STATUS_INVALID_DEVICE_STATE;

    CRYPTO_TICKET_MSG ticket;
    RtlCopyMemory(ticket.Label, g_TicketLabel, sizeof(ticket.Label));
    RtlCopyMemory(ticket.ClientPub, clientPub, sizeof(ticket.ClientPub));

    // the challenge is single use whether or not the ticket checks out, so a
    // caller cannot grind signatures against one value.
    KIRQL irql;
    KeAcquireSpinLock(&g_Session.Lock, &irql);
    BOOLEAN haveChallenge = g_Session.ChallengeValid;
    RtlCopyMemory(ticket.Challenge, g_Session.Challenge, sizeof(ticket.Challenge));
    g_Session.ChallengeValid = FALSE;
    RtlSecureZeroMemory(g_Session.Challenge, sizeof(g_Session.Challenge));
    KeReleaseSpinLock(&g_Session.Lock, irql);

    if (!haveChallenge) return CORE_AC_STATUS_BAD_HANDSHAKE;

    NTSTATUS s = CryptoVerifyBackendSignature(&ticket, sizeof(ticket), ticketSig);
    if (!NT_SUCCESS(s)) return CORE_AC_STATUS_BAD_HANDSHAKE;

    BCRYPT_KEY_HANDLE    peer = NULL;
    BCRYPT_KEY_HANDLE    ephemeral = NULL;
    BCRYPT_SECRET_HANDLE secret = NULL;
    CRYPTO_ECC_PUB_BLOB  serverBlob;
    CRYPTO_KDF_TAIL      tail;
    UCHAR                key[32];
    UCHAR                binding[CRYPTO_BINDING_LEN];
    ULONG                exported = 0;

    // the import also rejects points that are not on the curve
    s = ImportEccPublic(g_EcdhAlg, BCRYPT_ECDH_PUBLIC_P256_MAGIC, clientPub, &peer);
    if (!NT_SUCCESS(s)) { s = CORE_AC_STATUS_BAD_HANDSHAKE; goto done; }

    s = BCryptGenerateKeyPair(g_EcdhAlg, &ephemeral, 256, 0);
    if (!NT_SUCCESS(s)) goto done;

    s = BCryptFinalizeKeyPair(ephemeral, 0);
    if (!NT_SUCCESS(s)) goto done;

    s = BCryptExportKey(ephemeral, NULL, BCRYPT_ECCPUBLIC_BLOB,
                        (PUCHAR)&serverBlob, sizeof(serverBlob), &exported, 0);
    if (!NT_SUCCESS(s)) goto done;
    if (exported != sizeof(serverBlob)) { s = STATUS_INTERNAL_ERROR; goto done; }

    s = BCryptSecretAgreement(ephemeral, peer, &secret, 0);
    if (!NT_SUCCESS(s)) goto done;

    RtlCopyMemory(tail.ClientPub, clientPub, sizeof(tail.ClientPub));
    RtlCopyMemory(tail.ServerPub, serverBlob.Xy, sizeof(tail.ServerPub));
    tail.Pid = clientPid;

    // the companion folds in the clean digest the backend published for this
    // build. a patched verdict, a debugger or a touched .text changes ours,
    // so the keys silently disagree and the session never produces a record
    // the backend can open. there is no local branch here to nop.
    SelfIntegrityComputeAttest(tail.Attest);

    s = DeriveSessionKey(secret, &tail, key);
    if (!NT_SUCCESS(s)) goto done;

    s = CryptoSha256(&tail, FIELD_OFFSET(CRYPTO_KDF_TAIL, Pid), binding);
    if (!NT_SUCCESS(s)) goto done;

    KeAcquireSpinLock(&g_Session.Lock, &irql);
    RtlCopyMemory(g_Session.Key, key, sizeof(key));
    RtlCopyMemory(g_Session.Binding, binding, sizeof(binding));
    g_Session.Pid = clientPid;
    g_Session.Generation++;
    g_Session.LastRequestSeq = 0;
    g_Session.Active = TRUE;
    g_Core.SessionPid = clientPid;
    InterlockedExchange(&g_Core.SessionActive, 1);
    KeReleaseSpinLock(&g_Session.Lock, irql);

    RtlCopyMemory(outServerPub, serverBlob.Xy, CRYPTO_ECC_PUB_LEN);

done:
    RtlSecureZeroMemory(key, sizeof(key));
    RtlSecureZeroMemory(&tail, sizeof(tail));
    if (secret)    BCryptDestroySecret(secret);
    if (ephemeral) BCryptDestroyKey(ephemeral);
    if (peer)      BCryptDestroyKey(peer);
    return s;
}

NTSTATUS CryptoGetSessionKey(ULONG pid, UCHAR outKey[32], PULONG64 outGeneration)
{
    if (!outKey || !outGeneration) return STATUS_INVALID_PARAMETER;

    NTSTATUS s = STATUS_SUCCESS;
    KIRQL irql;
    KeAcquireSpinLock(&g_Session.Lock, &irql);

    if (!g_Session.Active)
    {
        s = CORE_AC_STATUS_NO_SESSION;
    }
    else if (g_Session.Pid != pid)
    {
        // same status a forged record gets, so a foreign caller learns nothing
        // about whose session this is.
        s = STATUS_AUTH_TAG_MISMATCH;
    }
    else
    {
        RtlCopyMemory(outKey, g_Session.Key, sizeof(g_Session.Key));
        *outGeneration = g_Session.Generation;
    }

    KeReleaseSpinLock(&g_Session.Lock, irql);
    return s;
}

// call only after the record authenticated, so a forged counter cannot move
// the window. the generation pins the check to the session the key came from:
// a handshake that lands mid-dispatch must not have its counter advanced by a
// record sealed under the previous key.
NTSTATUS CryptoSessionAcceptSequence(ULONG64 generation, ULONG64 sequence)
{
    NTSTATUS s = STATUS_AUTH_TAG_MISMATCH;
    KIRQL irql;
    KeAcquireSpinLock(&g_Session.Lock, &irql);
    if (g_Session.Active && g_Session.Generation == generation && sequence > g_Session.LastRequestSeq)
    {
        g_Session.LastRequestSeq = sequence;
        s = STATUS_SUCCESS;
    }
    KeReleaseSpinLock(&g_Session.Lock, irql);
    return s;
}

NTSTATUS CryptoGetSessionBinding(UCHAR outBinding[CRYPTO_BINDING_LEN])
{
    if (!outBinding) return STATUS_INVALID_PARAMETER;

    NTSTATUS s = CORE_AC_STATUS_NO_SESSION;
    KIRQL irql;
    KeAcquireSpinLock(&g_Session.Lock, &irql);
    if (g_Session.Active)
    {
        RtlCopyMemory(outBinding, g_Session.Binding, sizeof(g_Session.Binding));
        s = STATUS_SUCCESS;
    }
    KeReleaseSpinLock(&g_Session.Lock, irql);
    return s;
}

VOID CryptoSessionEndForPid(ULONG pid)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_Session.Lock, &irql);
    if (g_Session.Active && g_Session.Pid == pid) SessionClearLocked();
    KeReleaseSpinLock(&g_Session.Lock, irql);
}

// the nonce is the caller's to pick and must never repeat under one key. the
// mux builds it from a direction word and the request counter.
NTSTATUS CryptoSealRecord(const UCHAR sessionKey[32],
                          const UCHAR nonce[12],
                          const UCHAR *aad, ULONG aadLen,
                          const UCHAR *plaintext, ULONG ptLen,
                          UCHAR *ciphertext, ULONG ctCap, PULONG ctWritten)
{
    if (!sessionKey || !nonce || !ciphertext || !ctWritten) return STATUS_INVALID_PARAMETER;
    if (ptLen && !plaintext) return STATUS_INVALID_PARAMETER;
    *ctWritten = 0;
    if (ctCap < ptLen + 16) return CORE_AC_STATUS_BUFFER_TOO_SMALL;

    BCRYPT_KEY_HANDLE key = NULL;
    NTSTATUS s = BCryptGenerateSymmetricKey(g_AesAlg, &key, NULL, 0,
                                            (PUCHAR)sessionKey, 32, 0);
    if (!NT_SUCCESS(s)) return s;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce;
    info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad;
    info.cbAuthData = aadLen;
    UCHAR tag[16];
    info.pbTag = tag;
    info.cbTag = sizeof(tag);

    ULONG written = 0;
    s = BCryptEncrypt(key,
                      (PUCHAR)plaintext, ptLen,
                      &info,
                      NULL, 0,
                      ciphertext, ptLen,
                      &written, 0);
    BCryptDestroyKey(key);
    if (!NT_SUCCESS(s)) return s;

    RtlCopyMemory(ciphertext + written, tag, sizeof(tag));
    *ctWritten = written + sizeof(tag);
    return STATUS_SUCCESS;
}

NTSTATUS CryptoOpenRecord(const UCHAR sessionKey[32],
                          const UCHAR nonce[12],
                          const UCHAR *aad, ULONG aadLen,
                          const UCHAR *ciphertext, ULONG ctLen,
                          UCHAR *plaintext, ULONG ptCap, PULONG ptWritten)
{
    if (!sessionKey || !ciphertext || !plaintext || !ptWritten || !nonce || ctLen < 16) return STATUS_INVALID_PARAMETER;
    *ptWritten = 0;

    ULONG dataLen = ctLen - 16;
    if (ptCap < dataLen) return CORE_AC_STATUS_BUFFER_TOO_SMALL;

    BCRYPT_KEY_HANDLE key = NULL;
    NTSTATUS s = BCryptGenerateSymmetricKey(g_AesAlg, &key, NULL, 0,
                                            (PUCHAR)sessionKey, 32, 0);
    if (!NT_SUCCESS(s)) return s;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce;
    info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad;
    info.cbAuthData = aadLen;
    info.pbTag = (PUCHAR)(ciphertext + dataLen);
    info.cbTag = 16;

    ULONG written = 0;
    s = BCryptDecrypt(key,
                      (PUCHAR)ciphertext, dataLen,
                      &info,
                      NULL, 0,
                      plaintext, dataLen,
                      &written, 0);
    BCryptDestroyKey(key);
    if (!NT_SUCCESS(s)) return s;

    *ptWritten = written;
    return STATUS_SUCCESS;
}
