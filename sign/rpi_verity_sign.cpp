/*
 * C API wrapper over the C++ internal implementation.
 *
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#include "rpi_verity_sign.h"
#include "sign_internal.h"

#include <cstdlib>
#include <cstring>
#include <string>

using rpi::verity::internal::SignContext;
using rpi::verity::internal::VerityResult;

namespace {

char* Dup(const std::string& s) {
    char* out = static_cast<char*>(std::malloc(s.size() + 1));
    if (!out) return nullptr;
    std::memcpy(out, s.data(), s.size());
    out[s.size()] = '\0';
    return out;
}

void SetError(char** slot, const std::string& msg) {
    if (!slot) return;
    *slot = Dup(msg);
}

int ClassifyError(const std::string& msg) {
    // Map the prefix of the internal error message to a stable C error
    // code. The message itself remains the canonical diagnostic — code
    // is for callers that want to branch.
    if (msg.rfind("OTP_NOT_PROVISIONED", 0) == 0)     return RPI_VERITY_SIGN_ERR_OTP_UNSET;
    if (msg.rfind("MAILBOX_EXHAUSTED", 0) == 0)       return RPI_VERITY_SIGN_ERR_MAILBOX;
    if (msg.rfind("SIG_TOO_LONG", 0) == 0)            return RPI_VERITY_SIGN_ERR_SIG_LEN;
    if (msg.rfind("PERSISTENT_", 0) == 0)             return RPI_VERITY_SIGN_ERR_PERSISTENT;
    if (msg.rfind("crypt_", 0) == 0)                  return RPI_VERITY_SIGN_ERR_CRYPTSETUP;
    if (msg.rfind("TMP_", 0) == 0 || msg.rfind("RENAME", 0) == 0)
                                                      return RPI_VERITY_SIGN_ERR_IO;
    if (msg.rfind("SIGNER_SELF_CHECK_FAILED", 0) == 0) return RPI_VERITY_SIGN_ERR_SELF_CHECK;
    if (msg.rfind("PRE_UNLINK", 0) == 0)              return RPI_VERITY_SIGN_ERR_IO;
    return RPI_VERITY_SIGN_ERR_INTERNAL;
}

}  // namespace

extern "C" {

int rpi_verity_sign_is_valid_slot(const char* slot) {
    if (!slot) return 0;
    return rpi::verity::internal::IsValidSlotName(slot) ? 1 : 0;
}

void rpi_verity_sign_free_error(char* error_msg) {
    std::free(error_msg);
}

int rpi_verity_sign_apply(
    const char* slot,
    const char* data_device,
    const char* hash_device,
    uint64_t    data_size_bytes,
    const char* persistent_dir,
    uint32_t    fw_key_id,
    uint8_t     out_root_hash[32],
    char**      error_msg_out) {

    if (!slot || !data_device || !hash_device || !persistent_dir) {
        SetError(error_msg_out, "null argument to rpi_verity_sign_apply");
        return RPI_VERITY_SIGN_ERR_ARGS;
    }
    if (!rpi::verity::internal::IsValidSlotName(slot)) {
        SetError(error_msg_out, std::string("invalid slot name: ") + slot);
        return RPI_VERITY_SIGN_ERR_ARGS;
    }

    SignContext ctx{};
    ctx.slot = slot;
    ctx.fw_key_id = fw_key_id;
    ctx.persistent_dir = persistent_dir;

    std::string err;
    if (!rpi::verity::internal::DeriveSignContext(&ctx, &err)) {
        SetError(error_msg_out, err);
        return ClassifyError(err);
    }

    if (!rpi::verity::internal::UnlinkExistingBlob(ctx, &err)) {
        SetError(error_msg_out, err);
        return ClassifyError(err);
    }

    VerityResult vr{};
    if (!rpi::verity::internal::SetupVerity(data_device, hash_device,
                                            data_size_bytes, &vr, &err)) {
        SetError(error_msg_out, err);
        return ClassifyError(err);
    }

    if (!rpi::verity::internal::SignAndPersistBlob(ctx, vr, &err)) {
        SetError(error_msg_out, err);
        return ClassifyError(err);
    }

    if (out_root_hash) {
        std::memcpy(out_root_hash, vr.root_hash.data(), 32);
    }
    return RPI_VERITY_SIGN_OK;
}

int rpi_verity_sign_from_params(
    const char*    slot,
    const uint8_t* root_hash,
    const uint8_t* salt,
    uint64_t       data_blocks,
    uint32_t       data_block_size,
    uint32_t       hash_block_size,
    uint32_t       hash_type,
    uint64_t       hash_area_offset,
    const char*    persistent_dir,
    uint32_t       fw_key_id,
    char**         error_msg_out) {

    if (!slot || !root_hash || !salt || !persistent_dir) {
        SetError(error_msg_out, "null argument to rpi_verity_sign_from_params");
        return RPI_VERITY_SIGN_ERR_ARGS;
    }
    if (!rpi::verity::internal::IsValidSlotName(slot)) {
        SetError(error_msg_out, std::string("invalid slot name: ") + slot);
        return RPI_VERITY_SIGN_ERR_ARGS;
    }
    auto pow2_in_range = [](uint32_t v) {
        return v >= 512u && v <= 65536u && (v & (v - 1u)) == 0u;
    };
    if (!pow2_in_range(data_block_size)) {
        SetError(error_msg_out,
                 std::string("invalid data_block_size: ") +
                 std::to_string(data_block_size) +
                 " (must be a power of two in [512, 65536])");
        return RPI_VERITY_SIGN_ERR_ARGS;
    }
    if (!pow2_in_range(hash_block_size)) {
        SetError(error_msg_out,
                 std::string("invalid hash_block_size: ") +
                 std::to_string(hash_block_size) +
                 " (must be a power of two in [512, 65536])");
        return RPI_VERITY_SIGN_ERR_ARGS;
    }
    if (hash_type != 1u) {
        SetError(error_msg_out,
                 std::string("invalid hash_type: ") +
                 std::to_string(hash_type) + " (must be 1)");
        return RPI_VERITY_SIGN_ERR_ARGS;
    }
    if (data_blocks == 0u) {
        SetError(error_msg_out, "invalid data_blocks: 0");
        return RPI_VERITY_SIGN_ERR_ARGS;
    }
    if (hash_area_offset != 0u && (hash_area_offset % data_block_size) != 0u) {
        SetError(error_msg_out,
                 "hash_area_offset must be a multiple of data_block_size");
        return RPI_VERITY_SIGN_ERR_ARGS;
    }

    SignContext ctx{};
    ctx.slot = slot;
    ctx.fw_key_id = fw_key_id;
    ctx.persistent_dir = persistent_dir;

    std::string err;
    if (!rpi::verity::internal::DeriveSignContext(&ctx, &err)) {
        SetError(error_msg_out, err);
        return ClassifyError(err);
    }

    if (!rpi::verity::internal::UnlinkExistingBlob(ctx, &err)) {
        SetError(error_msg_out, err);
        return ClassifyError(err);
    }

    VerityResult vr{};
    std::memcpy(vr.root_hash.data(), root_hash, 32);
    std::memcpy(vr.salt.data(), salt, 32);
    vr.data_blocks      = data_blocks;
    vr.data_block_size  = data_block_size;
    vr.hash_block_size  = hash_block_size;
    vr.hash_type        = hash_type;
    vr.hash_area_offset = hash_area_offset;

    if (!rpi::verity::internal::SignAndPersistBlob(ctx, vr, &err)) {
        SetError(error_msg_out, err);
        return ClassifyError(err);
    }
    return RPI_VERITY_SIGN_OK;
}

int rpi_verity_sign_unlink_existing(
    const char* slot,
    const char* persistent_dir,
    char**      error_msg_out) {

    if (!slot || !persistent_dir) {
        SetError(error_msg_out, "null argument to rpi_verity_sign_unlink_existing");
        return RPI_VERITY_SIGN_ERR_ARGS;
    }
    if (!rpi::verity::internal::IsValidSlotName(slot)) {
        SetError(error_msg_out, std::string("invalid slot name: ") + slot);
        return RPI_VERITY_SIGN_ERR_ARGS;
    }

    SignContext ctx{};
    ctx.slot = slot;
    ctx.persistent_dir = persistent_dir;

    std::string err;
    if (!rpi::verity::internal::UnlinkExistingBlob(ctx, &err)) {
        SetError(error_msg_out, err);
        return ClassifyError(err);
    }
    return RPI_VERITY_SIGN_OK;
}

}  // extern "C"
