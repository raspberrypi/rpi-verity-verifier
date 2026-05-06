/*
 * End-to-end signature-verify sanity test using OpenSSL on both sides.
 *
 * Generates a P-256 keypair, builds a blob, signs it, and then simulates
 * the verifier's check against that same blob. Confirms the
 * EVP_DigestSign/Verify pair used by the signer + verifier agrees on
 * a canonical blob.
 *
 * The production verifier binary's parser is exercised in integration
 * tests against real signed-blob files; this test covers the signer's
 * crypto agreement and catches any blob-layout-vs-hashed-bytes drift.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/param_build.h>
#include <openssl/sha.h>

#include "rpi_verity_blob.h"

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, msg); \
        failures++; \
    } \
} while (0)

static EVP_PKEY *gen_p256_keypair(void)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!pctx) return NULL;
    if (EVP_PKEY_keygen_init(pctx) <= 0) { EVP_PKEY_CTX_free(pctx); return NULL; }

    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_utf8_string("group", (char *)"P-256", 0),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_PKEY_CTX_set_params(pctx, params) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_generate(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

/* Sign |blob| (sizeof(struct rpi_verity_sig_blob_v1) bytes) using the
 * provided private key; output goes to sig with its length in *sig_len. */
static int sign_blob(EVP_PKEY *pkey, const struct rpi_verity_sig_blob_v1 *blob,
                     uint8_t *sig, size_t *sig_len)
{
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) return -1;
    if (EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL, pkey) <= 0) {
        EVP_MD_CTX_free(mdctx); return -1;
    }
    if (EVP_DigestSignUpdate(mdctx, blob, sizeof(*blob)) <= 0) {
        EVP_MD_CTX_free(mdctx); return -1;
    }
    size_t max = *sig_len;
    if (EVP_DigestSignFinal(mdctx, sig, &max) <= 0) {
        EVP_MD_CTX_free(mdctx); return -1;
    }
    *sig_len = max;
    EVP_MD_CTX_free(mdctx);
    return 0;
}

static int verify_blob(EVP_PKEY *pkey, const struct rpi_verity_sig_blob_v1 *blob,
                       const uint8_t *sig, size_t sig_len)
{
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) return -1;
    if (EVP_DigestVerifyInit(mdctx, NULL, EVP_sha256(), NULL, pkey) <= 0) {
        EVP_MD_CTX_free(mdctx); return -1;
    }
    if (EVP_DigestVerifyUpdate(mdctx, blob, sizeof(*blob)) <= 0) {
        EVP_MD_CTX_free(mdctx); return -1;
    }
    int rc = EVP_DigestVerifyFinal(mdctx, sig, sig_len);
    EVP_MD_CTX_free(mdctx);
    return rc == 1 ? 0 : -1;
}

static void init_fixture_blob(struct rpi_verity_sig_blob_v1 *b)
{
    memset(b, 0, sizeof(*b));
    memcpy(b->magic, RPI_VERITY_BLOB_MAGIC, RPI_VERITY_BLOB_MAGIC_LEN);
    b->version = RPI_VERITY_BLOB_VERSION_1;
    b->alg_id = RPI_VERITY_ALG_ECDSA_P256_SHA256;
    b->hash_algo = RPI_VERITY_HASH_SHA256;
    strcpy(b->slot, "system-a");
    for (int i = 0; i < 16; i++) b->otp_serial[i] = (uint8_t)i;
    b->data_blocks = 1024;
    b->data_block_size = 4096;
    b->hash_block_size = 4096;
    b->hash_type = 1;
    for (int i = 0; i < 32; i++) b->salt[i] = (uint8_t)(0x40 | i);
    b->salt_size = 32;
    b->hash_area_offset = 1024 * 4096;
    for (int i = 0; i < 32; i++) b->roothash[i] = (uint8_t)(0x80 | i);
    b->signed_at = 1700000000;
}

static void test_round_trip(void)
{
    EVP_PKEY *pkey = gen_p256_keypair();
    CHECK(pkey != NULL, "keygen");
    if (!pkey) return;

    struct rpi_verity_sig_blob_v1 b;
    init_fixture_blob(&b);

    uint8_t sig[RPI_VERITY_SIG_MAX_LEN + 1];
    size_t sig_len = sizeof(sig);
    CHECK(sign_blob(pkey, &b, sig, &sig_len) == 0, "sign");
    CHECK(sig_len <= RPI_VERITY_SIG_MAX_LEN, "sig fits in max");

    CHECK(verify_blob(pkey, &b, sig, sig_len) == 0, "verify good sig");

    /* Tamper each field class and confirm verify fails. */
    struct rpi_verity_sig_blob_v1 t = b;
    t.salt[0] ^= 0xff;
    CHECK(verify_blob(pkey, &t, sig, sig_len) != 0, "verify fails on salt flip");

    t = b;
    t.roothash[0] ^= 0xff;
    CHECK(verify_blob(pkey, &t, sig, sig_len) != 0, "verify fails on roothash flip");

    t = b;
    t.data_blocks ^= 1;
    CHECK(verify_blob(pkey, &t, sig, sig_len) != 0, "verify fails on data_blocks flip");

    t = b;
    t.hash_area_offset = 0;
    CHECK(verify_blob(pkey, &t, sig, sig_len) != 0, "verify fails on hash_area_offset flip");

    t = b;
    t.slot[0] = 'X';
    CHECK(verify_blob(pkey, &t, sig, sig_len) != 0, "verify fails on slot flip");

    t = b;
    t.otp_serial[0] ^= 0xff;
    CHECK(verify_blob(pkey, &t, sig, sig_len) != 0, "verify fails on otp_serial flip");

    /* Different key — should fail. */
    EVP_PKEY *pkey2 = gen_p256_keypair();
    CHECK(pkey2 != NULL, "keygen 2");
    if (pkey2) {
        CHECK(verify_blob(pkey2, &b, sig, sig_len) != 0,
              "verify fails under different pubkey");
        EVP_PKEY_free(pkey2);
    }

    EVP_PKEY_free(pkey);
}

int main(void)
{
    test_round_trip();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("OK: sig_verify\n");
    return 0;
}
