/*
 * Identity helper round-trip tests. Crucial: signer and verifier must
 * produce byte-identical otp_serials from the same pubkey bytes.
 */

#include <stdio.h>
#include <string.h>

#include <openssl/sha.h>

#include "rpi_verity_identity.h"

static int failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, msg); \
        failures++; \
    } \
} while (0)

static void test_null_inputs(void)
{
    uint8_t out[16];
    CHECK(rpi_verity_derive_otp_serial(NULL, 32, out) == -1, "null pubkey");

    uint8_t fake[32] = {0};
    CHECK(rpi_verity_derive_otp_serial(fake, 0, out) == -1, "zero length");
    CHECK(rpi_verity_derive_otp_serial(fake, 32, NULL) == -1, "null out");
}

static void test_known_vector(void)
{
    /* Check against a directly-computed SHA-256 of a fixture. */
    const char *fixture = "raspberrypi";
    uint8_t expected[SHA256_DIGEST_LENGTH];
    SHA256((const uint8_t *)fixture, strlen(fixture), expected);

    uint8_t got[RPI_VERITY_IDENTITY_LEN];
    CHECK(rpi_verity_derive_otp_serial((const uint8_t *)fixture,
                                       strlen(fixture), got) == 0,
          "derive ok");
    CHECK(memcmp(got, expected, RPI_VERITY_IDENTITY_LEN) == 0,
          "first 16 bytes of SHA-256 match");
}

static void test_different_inputs_differ(void)
{
    uint8_t a[16], b[16];
    const uint8_t k1[] = "aaaaaaaaaaaaaaaa";
    const uint8_t k2[] = "bbbbbbbbbbbbbbbb";
    rpi_verity_derive_otp_serial(k1, 16, a);
    rpi_verity_derive_otp_serial(k2, 16, b);
    CHECK(memcmp(a, b, 16) != 0, "different inputs produce different serials");
}

int main(void)
{
    test_null_inputs();
    test_known_vector();
    test_different_inputs_differ();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("OK: identity\n");
    return 0;
}
