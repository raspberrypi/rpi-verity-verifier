/*
 * rpi-verity-verifier: canonical OTP-serial derivation.
 *
 * Linked into both the signer (rpi-fastbootd) and the verifier. Any change
 * to this function invalidates all existing signed blobs and must bump
 * the blob version.
 *
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#ifndef RPI_VERITY_IDENTITY_H
#define RPI_VERITY_IDENTITY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RPI_VERITY_IDENTITY_LEN 16  /* first 16 bytes of SHA-256 */

/*
 * Derive a 16-byte device identity from the raw DER pubkey returned by
 * rpi_fw_crypto_get_pubkey. Algorithm: SHA-256 of the exact bytes, first
 * 16 bytes of the digest.
 *
 *   pubkey_der     : DER bytes as emitted by firmware; format is passthrough
 *                    from rpi_fw_crypto_get_pubkey — we hash what firmware
 *                    gave us, whatever its exact wrapping, since both
 *                    signer and verifier fetch it the same way.
 *   pubkey_der_len : length of pubkey_der in bytes.
 *   out            : 16-byte output buffer.
 *
 * Returns 0 on success, -1 on error (NULL inputs or length 0).
 */
int rpi_verity_derive_otp_serial(const uint8_t *pubkey_der,
                                 size_t pubkey_der_len,
                                 uint8_t out[RPI_VERITY_IDENTITY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* RPI_VERITY_IDENTITY_H */
