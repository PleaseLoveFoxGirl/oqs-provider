// SPDX-License-Identifier: Apache-2.0 AND MIT
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif
#include "test_common.h"

#define TEST_THREADS 4
#define TEST_ROUNDS 16

static const char *modulename;
static const char *configfile;
#ifdef OQS_PROVIDER_STATIC
extern OSSL_provider_init_fn oqs_provider_init;
#endif

static int registration_roundtrip(void) {
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *base = NULL, *oqs = NULL;
    EVP_KEM *kem = NULL;
    EVP_PKEY_CTX *keygen = NULL, *enc = NULL, *dec = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *ct = NULL, *ss_enc = NULL, *ss_dec = NULL;
    size_t ct_len = 0, ss_enc_len = 0, ss_dec_len = 0;
    int ok = 0;

    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL)
        goto end;
#ifdef OQS_PROVIDER_STATIC
    if (!OSSL_PROVIDER_add_builtin(libctx, modulename, oqs_provider_init))
        goto end;
#else
    if (!OSSL_LIB_CTX_load_config(libctx, configfile))
        goto end;
#endif
    base = OSSL_PROVIDER_load(libctx, "default");
    oqs = OSSL_PROVIDER_load(libctx, modulename);
    kem = EVP_KEM_fetch(libctx, "p256_mlkem512", OQSPROV_PROPQ);
    keygen = EVP_PKEY_CTX_new_from_name(libctx, "p256_mlkem512", OQSPROV_PROPQ);
    if (base == NULL || oqs == NULL || kem == NULL || keygen == NULL
        || EVP_PKEY_keygen_init(keygen) <= 0
        || EVP_PKEY_generate(keygen, &key) <= 0)
        goto end;
    enc = EVP_PKEY_CTX_new_from_pkey(libctx, key, OQSPROV_PROPQ);
    dec = EVP_PKEY_CTX_new_from_pkey(libctx, key, OQSPROV_PROPQ);
    if (enc == NULL || dec == NULL || EVP_PKEY_encapsulate_init(enc, NULL) <= 0
        || EVP_PKEY_encapsulate(enc, NULL, &ct_len, NULL, &ss_enc_len) <= 0
        || ss_enc_len == 0)
        goto end;
    ct = OPENSSL_malloc(ct_len);
    ss_enc = OPENSSL_malloc(ss_enc_len);
    ss_dec = OPENSSL_malloc(ss_enc_len);
    if (ct == NULL || ss_enc == NULL || ss_dec == NULL
        || EVP_PKEY_encapsulate(enc, ct, &ct_len, ss_enc, &ss_enc_len) <= 0
        || EVP_PKEY_decapsulate_init(dec, NULL) <= 0)
        goto end;
    ss_dec_len = ss_enc_len;
    if (EVP_PKEY_decapsulate(dec, ss_dec, &ss_dec_len, ct, ct_len) <= 0)
        goto end;
    ok = ss_dec_len == ss_enc_len
        && CRYPTO_memcmp(ss_enc, ss_dec, ss_enc_len) == 0;
end:
    if (!ok)
        ERR_print_errors_fp(stderr);
    OPENSSL_clear_free(ct, ct_len);
    OPENSSL_clear_free(ss_enc, ss_enc_len);
    OPENSSL_clear_free(ss_dec, ss_enc_len);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(keygen);
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_CTX_free(dec);
    EVP_KEM_free(kem);
    if (oqs != NULL && !OSSL_PROVIDER_unload(oqs))
        ok = 0;
    if (base != NULL && !OSSL_PROVIDER_unload(base))
        ok = 0;
    OSSL_LIB_CTX_free(libctx);
    return ok;
}

static int native_pqc_coexistence(void) {
#if OPENSSL_VERSION_PREREQ(3, 5)
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *base = NULL, *oqs = NULL;
    EVP_KEM *native_kem = NULL, *oqs_kem = NULL;
    EVP_SIGNATURE *native_sig = NULL, *oqs_sig = NULL;
    int ok = 0;

    libctx = OSSL_LIB_CTX_new();
    if (libctx == NULL)
        goto end;
#ifdef OQS_PROVIDER_STATIC
    if (!OSSL_PROVIDER_add_builtin(libctx, modulename, oqs_provider_init))
        goto end;
#else
    if (!OSSL_LIB_CTX_load_config(libctx, configfile))
        goto end;
#endif
    base = OSSL_PROVIDER_load(libctx, "default");
    oqs = OSSL_PROVIDER_load(libctx, modulename);
    if (base == NULL || oqs == NULL)
        goto end;

    native_kem = EVP_KEM_fetch(libctx, "ML-KEM-768", "provider=default");
    native_sig =
        EVP_SIGNATURE_fetch(libctx, "ML-DSA-44", "provider=default");
    if (native_kem == NULL || native_sig == NULL) {
        fprintf(stderr, "Default provider did not expose native ML-KEM/ML-DSA\n");
        goto end;
    }

    oqs_kem = EVP_KEM_fetch(libctx, "mlkem768", OQSPROV_PROPQ);
    if (oqs_kem != NULL) {
        fprintf(stderr, "oqsprovider unexpectedly exposed native ML-KEM-768\n");
        goto end;
    }
    ERR_clear_error();
    oqs_sig = EVP_SIGNATURE_fetch(libctx, "mldsa44", OQSPROV_PROPQ);
    if (oqs_sig != NULL) {
        fprintf(stderr, "oqsprovider unexpectedly exposed native ML-DSA-44\n");
        goto end;
    }
    ERR_clear_error();
    ok = 1;
end:
    if (!ok)
        ERR_print_errors_fp(stderr);
    EVP_KEM_free(native_kem);
    EVP_KEM_free(oqs_kem);
    EVP_SIGNATURE_free(native_sig);
    EVP_SIGNATURE_free(oqs_sig);
    if (oqs != NULL && !OSSL_PROVIDER_unload(oqs))
        ok = 0;
    if (base != NULL && !OSSL_PROVIDER_unload(base))
        ok = 0;
    OSSL_LIB_CTX_free(libctx);
    return ok;
#else
    return 1;
#endif
}

static int worker_body(void) {
    int i;
    for (i = 0; i < TEST_ROUNDS; i++)
        if (!registration_roundtrip())
            return 1;
    return 0;
}

#ifdef _WIN32
static DWORD WINAPI worker(void *unused) {
    (void)unused;
    return (DWORD)worker_body();
}
#else
static void *worker(void *unused) {
    (void)unused;
    return (void *)(uintptr_t)worker_body();
}
#endif

int main(int argc, char **argv) {
    int failed = 0, created = 0, i;
    if (argc != 3)
        return 2;
    modulename = argv[1];
    configfile = argv[2];
    if (!registration_roundtrip() || !native_pqc_coexistence())
        return 1;
#ifdef _WIN32
    HANDLE threads[TEST_THREADS];
    for (i = 0; i < TEST_THREADS; i++) {
        threads[i] = CreateThread(NULL, 0, worker, NULL, 0, NULL);
        if (threads[i] == NULL) {
            failed = 1;
            break;
        }
        created++;
    }
    if (created > 0
        && WaitForMultipleObjects((DWORD)created, threads, TRUE, 120000)
               != WAIT_OBJECT_0)
        failed = 1;
    for (i = 0; i < created; i++) {
        DWORD status = 1;
        if (!GetExitCodeThread(threads[i], &status) || status != 0)
            failed = 1;
        CloseHandle(threads[i]);
    }
#else
    pthread_t threads[TEST_THREADS];
    for (i = 0; i < TEST_THREADS; i++) {
        if (pthread_create(&threads[i], NULL, worker, NULL) != 0) {
            failed = 1;
            break;
        }
        created++;
    }
    for (i = 0; i < created; i++) {
        void *status = NULL;
        if (pthread_join(threads[i], &status) != 0 || status != NULL)
            failed = 1;
    }
#endif
    if (failed) {
        fprintf(stderr, "Concurrent provider registration/fetch test failed\n");
        return 1;
    }
    printf("Provider registration: native PQC coexistence, sequential retry, "
           "and %d concurrent hybrid KEM roundtrips passed\n",
           TEST_THREADS * TEST_ROUNDS);
    return 0;
}
