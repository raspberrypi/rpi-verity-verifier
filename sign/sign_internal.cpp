/*
 * Internal C++ core for librpi-verity-sign. The public C API lives in
 * rpi_verity_sign.cpp; this file implements the heavy lifting.
 *
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#include "sign_internal.h"

#include <fcntl.h>
#include <libcryptsetup.h>
#include <linux/limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <ctime>

#include <array>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <rpifwcrypto.h>

#include <rpi_verity_blob.h>
#include <rpi_verity_identity.h>

namespace rpi::verity::internal {

namespace {

constexpr int kMailboxAttempts = 3;
constexpr int kMailboxBackoffMs[] = {50, 100, 200};
constexpr uint32_t kBlockSize = 4096;

// Lightweight unique_fd replacement so we don't pull libbase in.
class Fd {
  public:
    Fd() : fd_(-1) {}
    explicit Fd(int fd) : fd_(fd) {}
    ~Fd() { if (fd_ >= 0) ::close(fd_); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            if (fd_ >= 0) ::close(fd_);
            fd_ = other.fd_;
            other.fd_ = -1;
        }
        return *this;
    }
    int get() const { return fd_; }
    int release() { int t = fd_; fd_ = -1; return t; }
    void reset() { if (fd_ >= 0) ::close(fd_); fd_ = -1; }
    explicit operator bool() const { return fd_ >= 0; }

  private:
    int fd_;
};

bool AllowedSlotChar(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
}

void PathFor(const SignContext& ctx, char* out, size_t out_len) {
    snprintf(out, out_len, "%s/%s.verity.rhsig",
             ctx.persistent_dir.c_str(), ctx.slot.c_str());
}

void BuildBlob(const SignContext& ctx, const VerityResult& r,
               rpi_verity_sig_blob_v1* blob) {
    std::memset(blob, 0, sizeof(*blob));
    std::memcpy(blob->magic, RPI_VERITY_BLOB_MAGIC, RPI_VERITY_BLOB_MAGIC_LEN);
    blob->version   = RPI_VERITY_BLOB_VERSION_1;
    blob->alg_id    = RPI_VERITY_ALG_ECDSA_P256_SHA256;
    blob->hash_algo = RPI_VERITY_HASH_SHA256;

    std::strncpy(blob->slot, ctx.slot.c_str(), RPI_VERITY_SLOT_MAX_LEN - 1);
    blob->slot[RPI_VERITY_SLOT_MAX_LEN - 1] = '\0';

    std::memcpy(blob->otp_serial, ctx.otp_serial.data(),
                RPI_VERITY_OTP_SERIAL_LEN);

    blob->data_blocks      = r.data_blocks;
    blob->data_block_size  = r.data_block_size;
    blob->hash_block_size  = r.hash_block_size;
    blob->hash_type        = r.hash_type;
    std::memcpy(blob->salt, r.salt.data(), RPI_VERITY_SALT_LEN);
    blob->salt_size        = RPI_VERITY_SALT_LEN;
    blob->hash_area_offset = r.hash_area_offset;
    std::memcpy(blob->roothash, r.root_hash.data(), RPI_VERITY_ROOTHASH_LEN);

    time_t now = std::time(nullptr);
    blob->signed_at = (now == (time_t)-1) ? 0 : (uint64_t)now;
}

bool Sha256(const void* buf, size_t len, std::array<uint8_t, 32>* out) {
    unsigned int md_len = 0;
    if (EVP_Digest(buf, len, out->data(), &md_len, EVP_sha256(), nullptr) != 1) {
        return false;
    }
    return md_len == 32;
}

void SleepMs(int ms) {
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1'000'000L};
    nanosleep(&ts, nullptr);
}

bool SignDigest(const SignContext& ctx,
                const std::array<uint8_t, 32>& digest,
                uint8_t sig[RPI_FW_CRYPTO_ECDSA_RESP_MAX_SIZE],
                size_t* sig_len,
                std::string* error_msg) {
    for (int attempt = 0; attempt < kMailboxAttempts; attempt++) {
        size_t len = RPI_FW_CRYPTO_ECDSA_RESP_MAX_SIZE;
        int rc = rpi_fw_crypto_ecdsa_sign(
            /*flags=*/0, ctx.fw_key_id,
            digest.data(), digest.size(),
            sig, RPI_FW_CRYPTO_ECDSA_RESP_MAX_SIZE, &len);

        if (rc == 0) {
            if (len == 0 || len > RPI_VERITY_SIG_MAX_LEN) {
                *error_msg = "SIG_TOO_LONG: firmware returned " +
                             std::to_string(len) + " bytes (max " +
                             std::to_string(RPI_VERITY_SIG_MAX_LEN) + ")";
                return false;
            }
            *sig_len = len;
            return true;
        }

        RPI_FW_CRYPTO_STATUS err = rpi_fw_crypto_get_last_error();
        if (err == RPI_FW_CRYPTO_KEY_NOT_SET) {
            *error_msg = "OTP_NOT_PROVISIONED: firmware reports key_id=" +
                         std::to_string(ctx.fw_key_id) +
                         " is blank — run the provisioning flow first";
            return false;
        }
        if (attempt + 1 < kMailboxAttempts) {
            SleepMs(kMailboxBackoffMs[attempt]);
        }
    }
    *error_msg = "MAILBOX_EXHAUSTED: rpi_fw_crypto_ecdsa_sign failed " +
                 std::to_string(kMailboxAttempts) + " times";
    return false;
}

bool CheckPersistentDir(const std::string& dir, std::string* error_msg) {
    struct stat st;
    if (stat(dir.c_str(), &st) != 0) {
        if (errno == ENOENT) {
            if (mkdir(dir.c_str(), 0755) != 0) {
                *error_msg = "PERSISTENT_MKDIR: " + dir + ": " +
                             std::string(std::strerror(errno));
                return false;
            }
            if (chown(dir.c_str(), 0, 0) != 0) {
                *error_msg = "PERSISTENT_CHOWN: " + dir + ": " +
                             std::string(std::strerror(errno));
                return false;
            }
            return true;
        }
        *error_msg = "PERSISTENT_STAT: " + dir + ": " +
                     std::string(std::strerror(errno));
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        *error_msg = "PERSISTENT_NOT_DIR: " + dir;
        return false;
    }
    if (st.st_uid != 0 || st.st_gid != 0) {
        *error_msg = "PERSISTENT_WRONG_PERMS: " + dir +
                     " must be owned by root:root (got uid=" +
                     std::to_string(st.st_uid) + " gid=" +
                     std::to_string(st.st_gid) + ")";
        return false;
    }
    if ((st.st_mode & 0777) != 0755) {
        *error_msg = "PERSISTENT_WRONG_PERMS: " + dir +
                     " must be mode 0755 (got " +
                     std::to_string(st.st_mode & 0777) + ")";
        return false;
    }
    return true;
}

bool SelfCheck(const std::string& path,
               const rpi_verity_sig_blob_v1& expected_blob,
               const uint8_t* expected_sig, size_t expected_sig_len,
               const uint8_t* pubkey_der, size_t pubkey_der_len,
               std::string* error_msg) {
    Fd fd(open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (!fd) {
        *error_msg = "SIGNER_SELF_CHECK_FAILED: reopen: " +
                     std::string(std::strerror(errno));
        return false;
    }
    const size_t expected_total = sizeof(expected_blob) + 2 + expected_sig_len;
    uint8_t buf[sizeof(expected_blob) + 2 + RPI_VERITY_SIG_MAX_LEN];
    if (expected_total > sizeof(buf)) {
        *error_msg = "SIGNER_SELF_CHECK_FAILED: blob too large";
        return false;
    }

    size_t got = 0;
    while (got < expected_total) {
        ssize_t r = read(fd.get(), buf + got, expected_total - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            *error_msg = "SIGNER_SELF_CHECK_FAILED: read: " +
                         std::string(std::strerror(errno));
            return false;
        }
        if (r == 0) {
            *error_msg = "SIGNER_SELF_CHECK_FAILED: truncated read";
            return false;
        }
        got += (size_t)r;
    }
    uint8_t scratch = 0;
    if (read(fd.get(), &scratch, 1) != 0) {
        *error_msg = "SIGNER_SELF_CHECK_FAILED: trailing bytes";
        return false;
    }

    if (std::memcmp(buf, &expected_blob, sizeof(expected_blob)) != 0) {
        *error_msg = "SIGNER_SELF_CHECK_FAILED: blob bytes on disk differ";
        return false;
    }
    if (std::memcmp(buf + sizeof(expected_blob) + 2, expected_sig,
                    expected_sig_len) != 0) {
        *error_msg = "SIGNER_SELF_CHECK_FAILED: signature bytes on disk differ";
        return false;
    }

    const uint8_t* p = pubkey_der;
    EVP_PKEY* pkey = d2i_PUBKEY(nullptr, &p, (long)pubkey_der_len);
    if (pkey == nullptr && pubkey_der_len == 65 && pubkey_der[0] == 0x04) {
        OSSL_PARAM params[3];
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                     (char*)"P-256", 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                      (void*)pubkey_der,
                                                      pubkey_der_len);
        params[2] = OSSL_PARAM_construct_end();
        EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        if (pctx) {
            if (EVP_PKEY_fromdata_init(pctx) == 1) {
                EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
            }
            EVP_PKEY_CTX_free(pctx);
        }
    }
    if (!pkey) {
        *error_msg = "SIGNER_SELF_CHECK_FAILED: pubkey parse";
        return false;
    }

    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        EVP_PKEY_free(pkey);
        *error_msg = "SIGNER_SELF_CHECK_FAILED: md_ctx alloc";
        return false;
    }
    int ok = 0;
    if (EVP_DigestVerifyInit(mdctx, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
        EVP_DigestVerifyUpdate(mdctx, &expected_blob, sizeof(expected_blob)) == 1 &&
        EVP_DigestVerifyFinal(mdctx, expected_sig, expected_sig_len) == 1) {
        ok = 1;
    }
    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);
    if (!ok) {
        *error_msg = "SIGNER_SELF_CHECK_FAILED: signature does not verify against pubkey";
        return false;
    }
    return true;
}

bool FillSalt(std::array<uint8_t, 32>& salt, std::string* error_msg) {
    if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
        *error_msg = "RAND_bytes failed (RNG not ready?)";
        return false;
    }
    return true;
}

bool ExtractRootHash(struct crypt_device* cd,
                     std::array<uint8_t, 32>& out,
                     std::string* error_msg) {
    size_t key_size = crypt_get_volume_key_size(cd);
    if (key_size != out.size()) {
        *error_msg = "Unexpected verity root hash size " + std::to_string(key_size);
        return false;
    }
    int r = crypt_volume_key_get(cd, CRYPT_ANY_SLOT,
                                 reinterpret_cast<char*>(out.data()),
                                 &key_size, nullptr, 0);
    if (r < 0) {
        *error_msg = "crypt_volume_key_get failed: " +
                     std::string(std::strerror(-r));
        return false;
    }
    return true;
}

}  // namespace

// ------------------------------------------------------------------------

bool IsValidSlotName(const std::string& slot) {
    const std::string prefix = "system-";
    if (slot.size() <= prefix.size()) return false;
    if (slot.size() >= RPI_VERITY_SLOT_MAX_LEN) return false;
    if (slot.compare(0, prefix.size(), prefix) != 0) return false;
    for (size_t i = prefix.size(); i < slot.size(); i++) {
        if (!AllowedSlotChar(slot[i]) || slot[i] == '-') {
            return false;
        }
    }
    return true;
}

bool DeriveSignContext(SignContext* ctx, std::string* error_msg) {
    uint8_t pub[RPI_FW_CRYPTO_PUBLIC_KEY_MAX_SIZE];
    size_t pub_len = 0;
    int rc = rpi_fw_crypto_get_pubkey(0, ctx->fw_key_id, pub, sizeof(pub),
                                      &pub_len);
    if (rc != 0 || pub_len == 0) {
        RPI_FW_CRYPTO_STATUS err = rpi_fw_crypto_get_last_error();
        if (err == RPI_FW_CRYPTO_KEY_NOT_SET) {
            *error_msg = "OTP_NOT_PROVISIONED: no public key for key_id=" +
                         std::to_string(ctx->fw_key_id);
        } else {
            *error_msg = "PUBKEY_FETCH: rpi_fw_crypto_get_pubkey rc=" +
                         std::to_string(rc);
        }
        return false;
    }
    if (rpi_verity_derive_otp_serial(pub, pub_len,
                                     ctx->otp_serial.data()) != 0) {
        *error_msg = "IDENTITY_DERIVE failed";
        return false;
    }
    return true;
}

bool UnlinkExistingBlob(const SignContext& ctx, std::string* error_msg) {
    char path[PATH_MAX];
    PathFor(ctx, path, sizeof(path));
    if (unlink(path) != 0 && errno != ENOENT) {
        *error_msg = "PRE_UNLINK: " + std::string(path) + ": " +
                     std::string(std::strerror(errno));
        return false;
    }
    return true;
}

bool SetupVerity(const std::string& data_device,
                 const std::string& hash_device,
                 uint64_t data_size_bytes,
                 VerityResult* out,
                 std::string* error_msg) {
    *out = VerityResult{};

    const bool appended = (data_device == hash_device);
    if (appended) {
        if (data_size_bytes == 0) {
            *error_msg = "INVALID_DATA_SIZE: data_size_bytes is 0";
            return false;
        }
        if (data_size_bytes > UINT64_MAX - kBlockSize + 1) {
            *error_msg = "INVALID_DATA_SIZE: data_size_bytes too large "
                         "(would overflow block-count rounding)";
            return false;
        }
    }

    if (!FillSalt(out->salt, error_msg)) return false;

    uint64_t data_blocks = 0;
    uint64_t hash_area_offset = 0;
    if (appended) {
        data_blocks = (data_size_bytes + kBlockSize - 1) / kBlockSize;
        hash_area_offset = data_blocks * kBlockSize;
    }

    struct crypt_device* cd = nullptr;
    struct crypt_params_verity params = {};
    params.hash_name = "sha256";
    params.data_device = data_device.c_str();
    params.hash_device = hash_device.c_str();
    params.fec_device = nullptr;
    params.salt = reinterpret_cast<const char*>(out->salt.data());
    params.salt_size = static_cast<uint32_t>(out->salt.size());
    params.hash_type = 1;
    params.data_block_size = kBlockSize;
    params.hash_block_size = kBlockSize;
    params.data_size = appended ? data_blocks : 0;
    params.hash_area_offset = hash_area_offset;
    params.fec_area_offset = 0;
    params.fec_roots = 0;
    params.flags = CRYPT_VERITY_CREATE_HASH;

    int r = crypt_init(&cd, hash_device.c_str());
    if (r < 0) {
        *error_msg = "crypt_init: " + std::string(std::strerror(-r));
        return false;
    }
    r = crypt_format(cd, CRYPT_VERITY, nullptr, nullptr, nullptr, nullptr, 0, &params);
    if (r < 0) {
        *error_msg = "crypt_format verity: " + std::string(std::strerror(-r));
        crypt_free(cd);
        return false;
    }
    if (!ExtractRootHash(cd, out->root_hash, error_msg)) {
        crypt_free(cd);
        return false;
    }

    out->data_blocks      = data_blocks;
    out->data_block_size  = kBlockSize;
    out->hash_block_size  = kBlockSize;
    out->hash_type        = 1;
    out->hash_area_offset = hash_area_offset;

    if (appended) {
        assert(out->hash_area_offset == out->data_blocks * out->data_block_size);
    }
    assert(out->hash_area_offset % out->data_block_size == 0);

    crypt_free(cd);
    return true;
}

bool SignAndPersistBlob(const SignContext& ctx,
                        const VerityResult& result,
                        std::string* error_msg) {
    if (!CheckPersistentDir(ctx.persistent_dir, error_msg)) return false;

    rpi_verity_sig_blob_v1 blob{};
    BuildBlob(ctx, result, &blob);

    std::array<uint8_t, 32> digest{};
    if (!Sha256(&blob, sizeof(blob), &digest)) {
        *error_msg = "HASH_FAILED";
        return false;
    }
    uint8_t sig[RPI_FW_CRYPTO_ECDSA_RESP_MAX_SIZE];
    size_t sig_len = 0;
    if (!SignDigest(ctx, digest, sig, &sig_len, error_msg)) {
        return false;
    }

    char path[PATH_MAX];
    PathFor(ctx, path, sizeof(path));
    std::string tmp = std::string(path) + ".tmp";
    (void)unlink(tmp.c_str());

    Fd tmp_fd(open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444));
    if (!tmp_fd) {
        *error_msg = "TMP_OPEN: " + tmp + ": " +
                     std::string(std::strerror(errno));
        return false;
    }
    if (fchmod(tmp_fd.get(), 0444) != 0) {
        *error_msg = "TMP_CHMOD: " + std::string(std::strerror(errno));
        return false;
    }

    auto write_all = [&](const void* buf, size_t n, const char* tag) -> bool {
        const uint8_t* p = reinterpret_cast<const uint8_t*>(buf);
        while (n > 0) {
            ssize_t w = write(tmp_fd.get(), p, n);
            if (w < 0) {
                if (errno == EINTR) continue;
                *error_msg = std::string("TMP_WRITE ") + tag + ": " +
                             std::string(std::strerror(errno));
                return false;
            }
            p += w;
            n -= (size_t)w;
        }
        return true;
    };

    if (!write_all(&blob, sizeof(blob), "blob")) return false;
    uint16_t sig_len_wire = (uint16_t)sig_len;
    if (!write_all(&sig_len_wire, sizeof(sig_len_wire), "sig_len")) return false;
    if (!write_all(sig, sig_len, "sig")) return false;

    if (fdatasync(tmp_fd.get()) != 0) {
        *error_msg = "TMP_FDATASYNC: " + std::string(std::strerror(errno));
        return false;
    }
    tmp_fd.reset();

    if (rename(tmp.c_str(), path) != 0) {
        *error_msg = "RENAME: " + tmp + " -> " + std::string(path) + ": " +
                     std::string(std::strerror(errno));
        (void)unlink(tmp.c_str());
        return false;
    }

    Fd dir_fd(open(ctx.persistent_dir.c_str(),
                   O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dir_fd) (void)fsync(dir_fd.get());

    uint8_t pub[RPI_FW_CRYPTO_PUBLIC_KEY_MAX_SIZE];
    size_t pub_len = 0;
    if (rpi_fw_crypto_get_pubkey(0, ctx.fw_key_id, pub, sizeof(pub),
                                 &pub_len) != 0 || pub_len == 0) {
        *error_msg = "SIGNER_SELF_CHECK_FAILED: pubkey refetch";
        return false;
    }
    if (!SelfCheck(path, blob, sig, sig_len, pub, pub_len, error_msg)) {
        return false;
    }
    return true;
}

}  // namespace rpi::verity::internal
