/*
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#include "rpi_verity_identity.h"

#include <openssl/sha.h>

int rpi_verity_derive_otp_serial(const uint8_t *pubkey_der,
                                 size_t pubkey_der_len,
                                 uint8_t out[RPI_VERITY_IDENTITY_LEN])
{
    uint8_t digest[SHA256_DIGEST_LENGTH];

    if (pubkey_der == NULL || pubkey_der_len == 0 || out == NULL) {
        return -1;
    }

    if (SHA256(pubkey_der, pubkey_der_len, digest) == NULL) {
        return -1;
    }

    for (size_t i = 0; i < RPI_VERITY_IDENTITY_LEN; i++) {
        out[i] = digest[i];
    }
    return 0;
}
