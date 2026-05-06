/*
 * librpi-verity-sign — produce a signed dm-verity blob consumable by
 * rpi-verity-verifier at boot.
 *
 * Intended callers:
 *   - rpi-fastbootd's oem veritysetup / oem verityappend handlers
 *     (provisioning time, unlocked device).
 *   - An OTA client writing to the inactive A/B slot of a booted
 *     production device (LOCKED key slot; sign still works).
 *
 * Thread safety: the apply entry point is NOT thread-safe within a
 * single partition. Callers must serialise concurrent invocations on
 * the same data_device (rpi-fastbootd uses its PartitionLockManager for
 * this; OTA clients typically have only one in-flight update).
 *
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#ifndef RPI_VERITY_SIGN_H
#define RPI_VERITY_SIGN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Return codes. 0 == success; any non-zero means *error_msg_out has been
 * populated with a heap-allocated message describing the failure.
 */
#define RPI_VERITY_SIGN_OK              0
#define RPI_VERITY_SIGN_ERR_ARGS        1   /* bad arguments (slot, device, etc.) */
#define RPI_VERITY_SIGN_ERR_PERSISTENT  2   /* /persistent perms or stat failure */
#define RPI_VERITY_SIGN_ERR_CRYPTSETUP  3   /* libcryptsetup format failed */
#define RPI_VERITY_SIGN_ERR_OTP_UNSET   4   /* OTP ECDSA key not provisioned */
#define RPI_VERITY_SIGN_ERR_MAILBOX     5   /* firmware sign call exhausted retries */
#define RPI_VERITY_SIGN_ERR_SIG_LEN     6   /* returned sig too large (firmware bug) */
#define RPI_VERITY_SIGN_ERR_IO          7   /* blob write / rename failure */
#define RPI_VERITY_SIGN_ERR_SELF_CHECK  8   /* post-write verify of our own signature failed */
#define RPI_VERITY_SIGN_ERR_INTERNAL   99   /* shouldn't happen; signals a library bug */

/*
 * Validate a slot name against ^system-[a-z0-9]{1,14}$. Returns 1 on match,
 * 0 otherwise. Exposed so callers can fail fast on unsafe input.
 */
int rpi_verity_sign_is_valid_slot(const char *slot);

/*
 * Free an error message returned via a previous rpi_verity_sign_* call.
 * Safe to pass NULL.
 */
void rpi_verity_sign_free_error(char *error_msg);

/*
 * One-shot: build the dm-verity hash tree over `data_device`, sign the
 * full parameter set using the Pi firmware OTP ECDSA key, and atomically
 * write the resulting blob to `<persistent_dir>/<slot>.verity.rhsig`.
 *
 * Parameters:
 *   slot              : Logical slot name; must pass the allowlist check.
 *                       Copied into the signed blob.
 *   data_device       : Absolute path to the data partition (e.g.
 *                       "/dev/mmcblk0p2"). Must be writeable; libcryptsetup
 *                       will write the hash tree either here (appended
 *                       mode) or to hash_device (separate-hash mode).
 *   hash_device       : If equal to data_device, appended mode is used
 *                       and data_size_bytes is authoritative. If
 *                       different, separate-hash mode is used and
 *                       data_size_bytes is ignored; the hash_device is
 *                       sized to hold the hash tree for the entire
 *                       data_device.
 *   data_size_bytes   : Byte count of the data region (appended mode
 *                       only). Must be a multiple of the data block size
 *                       (4096) in practice.
 *   persistent_dir    : Directory to write the blob into. Typically
 *                       "/persistent". Must exist and be 0755 root:root.
 *   fw_key_id         : OTP key slot to sign with; 1 is the Pi
 *                       device-private key.
 *   out_root_hash     : Optional; if non-NULL, receives the 32-byte raw
 *                       root hash on success. Convenient for the caller
 *                       to log without re-reading the blob.
 *   error_msg_out     : On error, set to a heap-allocated message the
 *                       caller must free via rpi_verity_sign_free_error.
 *                       Pass NULL to discard.
 *
 * On failure, the hash tree may or may not have been written to the
 * partition(s) — the device is in an inconsistent state and MUST be
 * reprovisioned from scratch. The library does not attempt partition
 * rollback (see the rpi-verity-verifier plan's §S3).
 */
int rpi_verity_sign_apply(
    const char *slot,
    const char *data_device,
    const char *hash_device,
    uint64_t    data_size_bytes,
    const char *persistent_dir,
    uint32_t    fw_key_id,
    uint8_t     out_root_hash[32],
    char      **error_msg_out);

/*
 * Lower-level: given an already-computed set of verity parameters, just
 * construct the canonical blob, sign it, and persist. For OTA clients
 * that used an alternative tool (e.g. the veritysetup(8) CLI) to build
 * the hash tree and now want to produce the signed blob.
 *
 * All byte buffers are caller-owned and must remain valid for the
 * duration of the call.
 *
 * hash_area_offset is in BYTES, not blocks. Pass 0 for separate-hash-
 * device mode.
 */
int rpi_verity_sign_from_params(
    const char    *slot,
    const uint8_t *root_hash,            /* 32 bytes */
    const uint8_t *salt,                 /* 32 bytes */
    uint64_t       data_blocks,
    uint32_t       data_block_size,
    uint32_t       hash_block_size,
    uint32_t       hash_type,            /* 1 for normal */
    uint64_t       hash_area_offset,     /* BYTES */
    const char    *persistent_dir,
    uint32_t       fw_key_id,
    char         **error_msg_out);

/*
 * Unlink a previously-persisted blob for `slot`. Idempotent on ENOENT.
 * Called by the fastbootd handler before re-running setup, so a failed
 * re-sign cannot leave a stale blob behind.
 */
int rpi_verity_sign_unlink_existing(
    const char    *slot,
    const char    *persistent_dir,
    char         **error_msg_out);

#ifdef __cplusplus
}
#endif

#endif /* RPI_VERITY_SIGN_H */
