/*
 * rpi-verity-verifier: canonical signed-blob format.
 *
 * This header is the single source of truth for the on-disk signed blob
 * produced by rpi-fastbootd at provisioning time and consumed by the
 * verifier in initramfs at boot time. ANY layout change here MUST bump
 * the version field and both signer and verifier MUST be updated
 * together; unknown versions are rejected.
 *
 * On-disk encoding: `struct rpi_verity_sig_blob_v1` (little-endian, packed)
 *                || uint16_t sig_len (little-endian)
 *                || uint8_t  sig[sig_len]      (ECDSA DER)
 *
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#ifndef RPI_VERITY_BLOB_H
#define RPI_VERITY_BLOB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* static_assert: native C++ keyword (C++11+); in C11 it's spelled
 * RPI_VERITY_STATIC_ASSERT, with a macro alias in <assert.h>. For C++ callers we
 * use the keyword; C callers use the C11 form. */
#ifndef __cplusplus
#  define RPI_VERITY_STATIC_ASSERT(e, msg) _Static_assert(e, msg)
#else
#  define RPI_VERITY_STATIC_ASSERT(e, msg) static_assert(e, msg)
#endif

#define RPI_VERITY_BLOB_MAGIC "RPIVRTY"   /* 7 bytes + NUL terminator = 8 */
#define RPI_VERITY_BLOB_MAGIC_LEN 8

#define RPI_VERITY_BLOB_VERSION_1 1u

/* alg_id values */
#define RPI_VERITY_ALG_ECDSA_P256_SHA256 1u

/* hash_algo values */
#define RPI_VERITY_HASH_SHA256 1u

/* Max legal ECDSA-P256 DER signature length. The verifier rejects anything
 * larger and the signer refuses to persist anything larger. */
#define RPI_VERITY_SIG_MAX_LEN 72u

/* Bounds on fields. */
#define RPI_VERITY_SLOT_MAX_LEN 16u     /* includes NUL terminator */
#define RPI_VERITY_OTP_SERIAL_LEN 16u
#define RPI_VERITY_SALT_LEN 32u
#define RPI_VERITY_ROOTHASH_LEN 32u

struct __attribute__((packed)) rpi_verity_sig_blob_v1 {
    uint8_t  magic[RPI_VERITY_BLOB_MAGIC_LEN];  /* "RPIVRTY\0" */
    uint32_t version;                           /* RPI_VERITY_BLOB_VERSION_1 */
    uint16_t alg_id;                            /* RPI_VERITY_ALG_* */
    uint16_t hash_algo;                         /* RPI_VERITY_HASH_* */
    char     slot[RPI_VERITY_SLOT_MAX_LEN];     /* NUL-terminated, attacker-writable-looking name validated against active slot */
    uint8_t  otp_serial[RPI_VERITY_OTP_SERIAL_LEN]; /* derived via rpi_verity_derive_otp_serial */
    uint64_t data_blocks;                       /* veritysetup --data-blocks */
    uint32_t data_block_size;                   /* usually 4096 */
    uint32_t hash_block_size;                   /* usually 4096 */
    uint32_t hash_type;                         /* 1 = normal; verifier rejects other values */
    uint8_t  salt[RPI_VERITY_SALT_LEN];
    uint32_t salt_size;                         /* == RPI_VERITY_SALT_LEN */
    uint64_t hash_area_offset;                  /* BYTES (not blocks); 0 for separate-device mode */
    uint8_t  roothash[RPI_VERITY_ROOTHASH_LEN]; /* SHA-256 hash-tree root */
    uint64_t signed_at;                         /* unix time; forensic-only, not enforced */
};

/* Compile-time assertion that the packed struct has no padding. */
#define RPI_VERITY_BLOB_V1_SIZE \
    (RPI_VERITY_BLOB_MAGIC_LEN + 4 + 2 + 2 + \
     RPI_VERITY_SLOT_MAX_LEN + RPI_VERITY_OTP_SERIAL_LEN + \
     8 + 4 + 4 + 4 + \
     RPI_VERITY_SALT_LEN + 4 + 8 + \
     RPI_VERITY_ROOTHASH_LEN + 8)
/* Expected: 8 + 4 + 2 + 2 + 16 + 16 + 8 + 4 + 4 + 4 + 32 + 4 + 8 + 32 + 8 = 152 */

RPI_VERITY_STATIC_ASSERT(sizeof(struct rpi_verity_sig_blob_v1) == RPI_VERITY_BLOB_V1_SIZE,
               "packed struct has unexpected padding");
RPI_VERITY_STATIC_ASSERT(sizeof(struct rpi_verity_sig_blob_v1) == 152,
               "sizeof(rpi_verity_sig_blob_v1) must be exactly 152 bytes");

/* Total file size is the blob + uint16_t sig_len + sig bytes. */
#define RPI_VERITY_FILE_MIN_LEN \
    (sizeof(struct rpi_verity_sig_blob_v1) + 2 + 1)
#define RPI_VERITY_FILE_MAX_LEN \
    (sizeof(struct rpi_verity_sig_blob_v1) + 2 + RPI_VERITY_SIG_MAX_LEN)

#ifdef __cplusplus
}
#endif

#endif /* RPI_VERITY_BLOB_H */
