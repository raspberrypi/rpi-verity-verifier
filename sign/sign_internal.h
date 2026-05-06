/*
 * Internal C++ implementation — NOT a stable ABI surface.
 *
 * The public C API in rpi_verity_sign.h is the stable contract. Keep
 * internal symbols inside an anonymous namespace or marked static; only
 * the C wrapper in rpi_verity_sign.cpp is allowed to call these.
 *
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#ifndef RPI_VERITY_SIGN_INTERNAL_H
#define RPI_VERITY_SIGN_INTERNAL_H

#include <array>
#include <cstdint>
#include <string>

namespace rpi::verity::internal {

struct VerityResult {
    std::array<uint8_t, 32> root_hash{};
    std::array<uint8_t, 32> salt{};
    uint64_t                data_blocks = 0;
    uint32_t                data_block_size = 0;
    uint32_t                hash_block_size = 0;
    uint32_t                hash_type = 0;
    uint64_t                hash_area_offset = 0;
};

struct SignContext {
    std::string slot;
    std::array<uint8_t, 16> otp_serial{};
    uint32_t fw_key_id = 1;
    std::string persistent_dir = "/persistent";
};

// Build the hash tree on the given device(s) via libcryptsetup, populate
// `out` with the full parameter set. If data_device == hash_device, uses
// appended mode and `data_size_bytes` authoritative; otherwise uses
// separate-hash mode with the hash tree written to hash_device.
bool SetupVerity(const std::string& data_device,
                 const std::string& hash_device,
                 uint64_t data_size_bytes,
                 VerityResult* out,
                 std::string* error_msg);

// Derive ctx.otp_serial by fetching the firmware pubkey.
bool DeriveSignContext(SignContext* ctx, std::string* error_msg);

// Validate a slot name against the allowlist.
bool IsValidSlotName(const std::string& slot);

// Unlink <persistent_dir>/<slot>.verity.rhsig if present. ENOENT ok.
bool UnlinkExistingBlob(const SignContext& ctx, std::string* error_msg);

// Sign + persist a complete VerityResult for the given ctx.
bool SignAndPersistBlob(const SignContext& ctx,
                        const VerityResult& result,
                        std::string* error_msg);

}  // namespace rpi::verity::internal

#endif
