/*
 * Unit tests for the static constraints of blob.h.
 *
 * The runtime parser lives inside rpi-verity-verify.c's step5_load_blob
 * and cannot easily be unit-tested in isolation without refactoring. These
 * tests cover the invariants that MUST hold for both parser and signer.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rpi_verity_blob.h"

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, msg); \
        failures++; \
    } \
} while (0)

static void test_sizeof(void)
{
    CHECK(sizeof(struct rpi_verity_sig_blob_v1) == 152,
          "blob struct must be exactly 152 bytes");
    CHECK(RPI_VERITY_BLOB_V1_SIZE == 152,
          "computed size macro must match");
}

static void test_field_offsets(void)
{
    struct rpi_verity_sig_blob_v1 b = {0};
    /* Offsets: compute with pointer arithmetic. A mismatch here means the
     * compiler has added padding somewhere we didn't expect. */
    size_t base = (size_t)&b;
    CHECK((size_t)&b.magic            - base == 0,   "magic @ 0");
    CHECK((size_t)&b.version          - base == 8,   "version @ 8");
    CHECK((size_t)&b.alg_id           - base == 12,  "alg_id @ 12");
    CHECK((size_t)&b.hash_algo        - base == 14,  "hash_algo @ 14");
    CHECK((size_t)&b.slot             - base == 16,  "slot @ 16");
    CHECK((size_t)&b.otp_serial       - base == 32,  "otp_serial @ 32");
    CHECK((size_t)&b.data_blocks      - base == 48,  "data_blocks @ 48");
    CHECK((size_t)&b.data_block_size  - base == 56,  "data_block_size @ 56");
    CHECK((size_t)&b.hash_block_size  - base == 60,  "hash_block_size @ 60");
    CHECK((size_t)&b.hash_type        - base == 64,  "hash_type @ 64");
    CHECK((size_t)&b.salt             - base == 68,  "salt @ 68");
    CHECK((size_t)&b.salt_size        - base == 100, "salt_size @ 100");
    CHECK((size_t)&b.hash_area_offset - base == 104, "hash_area_offset @ 104");
    CHECK((size_t)&b.roothash         - base == 112, "roothash @ 112");
    CHECK((size_t)&b.signed_at        - base == 144, "signed_at @ 144");
}

static void test_bounds_macros(void)
{
    CHECK(RPI_VERITY_FILE_MIN_LEN == 152 + 2 + 1, "min file len");
    CHECK(RPI_VERITY_FILE_MAX_LEN == 152 + 2 + 72, "max file len");
    CHECK(RPI_VERITY_SIG_MAX_LEN == 72, "sig max len P-256 DER");
}

static void test_magic_string(void)
{
    CHECK(sizeof(RPI_VERITY_BLOB_MAGIC) == RPI_VERITY_BLOB_MAGIC_LEN,
          "magic literal size");
    const char *m = RPI_VERITY_BLOB_MAGIC;
    CHECK(m[0] == 'R' && m[1] == 'P' && m[2] == 'I' && m[3] == 'V' &&
          m[4] == 'R' && m[5] == 'T' && m[6] == 'Y' && m[7] == '\0',
          "magic bytes");
}

int main(void)
{
    test_sizeof();
    test_field_offsets();
    test_bounds_macros();
    test_magic_string();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("OK: blob_parser\n");
    return 0;
}
