#pragma once

#include "core.h"

#define CRYPTO_ECC_PUB_LEN      64
#define CRYPTO_ECC_SIG_LEN      64
#define CRYPTO_CHALLENGE_LEN    32
#define CRYPTO_BINDING_LEN      32

NTSTATUS CryptoInit(VOID);
VOID     CryptoShutdown(VOID);

NTSTATUS CryptoRandomBytes(PVOID buf, ULONG len);

NTSTATUS CryptoSha256(const VOID *data, ULONG len, UCHAR outDigest[32]);
NTSTATUS CryptoSha256File(const UNICODE_STRING *filePath, UCHAR outDigest[32]);

NTSTATUS CryptoVerifyBackendSignature(const VOID *msg, ULONG len,
                                      const UCHAR sig[CRYPTO_ECC_SIG_LEN]);

NTSTATUS CryptoIssueChallenge(UCHAR outChallenge[CRYPTO_CHALLENGE_LEN]);

NTSTATUS CryptoHandshake(const UCHAR clientPub[CRYPTO_ECC_PUB_LEN],
                         const UCHAR ticketSig[CRYPTO_ECC_SIG_LEN],
                         UCHAR outServerPub[CRYPTO_ECC_PUB_LEN],
                         ULONG clientPid);

NTSTATUS CryptoGetSessionKey(ULONG pid, UCHAR outKey[32], PULONG64 outGeneration);
NTSTATUS CryptoSessionAcceptSequence(ULONG64 generation, ULONG64 sequence);
NTSTATUS CryptoGetSessionBinding(UCHAR outBinding[CRYPTO_BINDING_LEN]);
VOID     CryptoSessionEndForPid(ULONG pid);

NTSTATUS CryptoSealRecord(const UCHAR sessionKey[32],
                          const UCHAR nonce[12],
                          const UCHAR *aad, ULONG aadLen,
                          const UCHAR *plaintext, ULONG ptLen,
                          UCHAR *ciphertext, ULONG ctCap, PULONG ctWritten);
NTSTATUS CryptoOpenRecord(const UCHAR sessionKey[32],
                          const UCHAR nonce[12],
                          const UCHAR *aad, ULONG aadLen,
                          const UCHAR *ciphertext, ULONG ctLen,
                          UCHAR *plaintext, ULONG ptCap, PULONG ptWritten);
