/*
 * rpi-verity-verify: boot-time verifier for signed dm-verity root hashes.
 *
 * Runs in initramfs. On success, exec()s `veritysetup open` with parameters
 * extracted from a signed blob at /mnt/persistent/<slot>.verity.rhsig. On
 * any failure, calls rpi_verity_reboot_or_die and never returns.
 *
 * Flow (matches "Verifier flow" in the design doc):
 *   1. Init libcrypto with no-config-file.       [H1]
 *   2. Confirm secure-boot enforcement.           [M4]
 *   3. Confirm firmware READ_LOCKED flag.         [C3]
 *   4. Ensure /mnt/persistent is mounted RO.      [H3]
 *   5. Open blob with O_NOFOLLOW, parse header.   [H2, H3]
 *   6. Fetch pubkey via rpi_fw_crypto_get_pubkey.
 *   7. Identity binding (slot + otp_serial).
 *   8. ECDSA signature verify.
 *   9. exec veritysetup open — this does not return.
 *
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#include <rpifwcrypto.h>

#include "rpi_verity_blob.h"
#include "rpi_verity_identity.h"
#include "reboot_or_die.h"

#define NVMEM_CUST0 "/sys/bus/nvmem/devices/nvmem_cust0/nvmem"
#define NVMEM_CUST0_LEN 32
#define FW_KEY_ID 1
#define DEFAULT_BLOB_DIR "/mnt/persistent"
#define DEVICE_TREE_SERIAL "/proc/device-tree/serial-number"

struct args {
    const char *slot;
    const char *data_dev;
    const char *hash_dev;
    const char *blob_dir;
    const char *mapper_name;
};

static void log_info(const char *msg)
{
    char line[256];
    int n = snprintf(line, sizeof(line), "rpi-verity: %s\n", msg);
    if (n <= 0) return;
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t wr = write(fd, line, (size_t)n);
        (void)wr;
        close(fd);
    }
    ssize_t wr = write(2, line, (size_t)n);
    (void)wr;
}

static void die(const char *reason)
{
    rpi_verity_reboot_or_die(reason);
#ifdef RPI_VERITY_PERMISSIVE
    /* In permissive mode rpi_verity_reboot_or_die returns; we still must
     * not proceed past a hard failure with attacker-influenced data, so
     * exit the process cleanly. The shell wrapper sees non-zero exit and
     * skips setting ROOT. */
    exit(2);
#endif
}

/* ------------------------------------------------------------------------- */
/* Step 1: init libcrypto with no config file / env [H1] */

static void step1_init_crypto(void)
{
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG,
                            NULL) != 1) {
        die("INIT_CRYPTO");
    }
}

/* ------------------------------------------------------------------------- */
/* Step 2: confirm secure-boot enforcement via nvmem_cust0 [M4] */

static void step2_check_secure_boot(void)
{
    int fd = open(NVMEM_CUST0, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        die("SECURE_BOOT_NOT_ENFORCED");
    }
    uint8_t buf[NVMEM_CUST0_LEN] = {0};
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n != (ssize_t)sizeof(buf)) {
        die("SECURE_BOOT_NOT_ENFORCED");
    }
    int any = 0;
    for (size_t i = 0; i < sizeof(buf); i++) {
        if (buf[i] != 0) { any = 1; break; }
    }
    if (!any) {
        die("SECURE_BOOT_NOT_ENFORCED");
    }
}

/* ------------------------------------------------------------------------- */
/* Step 3: confirm firmware READ_LOCKED flag [C3] */

static void step3_check_locked(void)
{
    uint32_t status = 0;
    int rc = rpi_fw_crypto_get_key_status(FW_KEY_ID, &status);
    if (rc != 0) {
        die("KEY_STATUS_FETCH");
    }
    /* READ_LOCKED is the successor to the old single-bit
     * ARM_CRYPTO_KEY_STATUS_LOCKED, which raspi-utils 20260626 split into
     * READ/GEN/SIGN/HMAC/USAGE_LOCKED. It is the bit that closes the raw
     * private-key export path, which is exactly what [C3] requires — sign
     * and hmac deliberately keep working under it.
     *
     * Do not widen this mask. The provisioning lock pass sets READ_LOCKED
     * and nothing else, so requiring any of the other bits would fail this
     * gate on every correctly-provisioned device. */
    if (!(status & ARM_CRYPTO_KEY_STATUS_READ_LOCKED)) {
        die("KEY_NOT_LOCKED");
    }
}

/* ------------------------------------------------------------------------- */
/* Step 4: remount blob_dir read-only [H3] */

static void step4_remount_ro(const struct args *a)
{
    /* Try the remount. If it's already ro this is a no-op; if it's rw and
     * we have CAP_SYS_ADMIN it becomes ro; if it's not a mount point at
     * all the call fails. Don't act on the return code yet — the
     * statvfs check below is what gates whether we proceed. */
    (void)mount("", a->blob_dir, "", MS_REMOUNT | MS_RDONLY | MS_NOSUID |
                MS_NODEV | MS_NOEXEC, "");

    /* Fail-closed: blob_dir MUST be on a read-only filesystem before we
     * read the signed blob from it. statvfs reports ST_RDONLY for the
     * filesystem the path lives on, so a path that isn't a mount point
     * inherits the parent fs's flags — initramfs tmpfs is rw, so an
     * unmounted blob_dir fails here rather than silently reading the
     * blob from a writable backing store. */
    struct statvfs sv;
    if (statvfs(a->blob_dir, &sv) != 0) {
        die("BLOB_DIR_STAT");
    }
    if (!(sv.f_flag & ST_RDONLY)) {
        die("BLOB_DIR_NOT_RO");
    }
}

/* ------------------------------------------------------------------------- */
/* Step 5: open blob, parse header [H2, H3] */

struct parsed_blob {
    struct rpi_verity_sig_blob_v1 blob;
    uint8_t sig[RPI_VERITY_SIG_MAX_LEN];
    uint16_t sig_len;
};

static void step5_load_blob(const struct args *a, struct parsed_blob *out)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s.verity.rhsig",
                     a->blob_dir, a->slot);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        die("BLOB_PATH");
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP) {
            die("BLOB_SYMLINK");
        }
        die("NO_BLOB");
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        die("BLOB_FSTAT");
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        die("BLOB_NOT_REGULAR");
    }
    if ((uintmax_t)st.st_size < RPI_VERITY_FILE_MIN_LEN ||
        (uintmax_t)st.st_size > RPI_VERITY_FILE_MAX_LEN) {
        close(fd);
        die("BLOB_WRONG_SIZE");
    }

    /* Read the whole file into a fixed-size buffer. */
    uint8_t buf[sizeof(struct rpi_verity_sig_blob_v1) + 2 + RPI_VERITY_SIG_MAX_LEN];
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + got, (size_t)st.st_size - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            die("BLOB_READ");
        }
        if (r == 0) {
            close(fd);
            die("BLOB_TRUNCATED");
        }
        got += (size_t)r;
    }
    /* Strict: no trailing bytes. Enforce by trying one more read. */
    uint8_t scratch;
    if (read(fd, &scratch, 1) != 0) {
        close(fd);
        die("TRAILING_BYTES");
    }
    close(fd);

    /* Copy into out->blob (defined layout, both sides agree). */
    memcpy(&out->blob, buf, sizeof(out->blob));

    /* Validate magic. */
    if (memcmp(out->blob.magic, RPI_VERITY_BLOB_MAGIC,
               RPI_VERITY_BLOB_MAGIC_LEN) != 0) {
        die("BAD_MAGIC");
    }
    if (le32toh(out->blob.version) != RPI_VERITY_BLOB_VERSION_1) {
        die("BAD_VERSION");
    }
    if (le16toh(out->blob.alg_id) != RPI_VERITY_ALG_ECDSA_P256_SHA256) {
        die("BAD_ALG");
    }
    if (le16toh(out->blob.hash_algo) != RPI_VERITY_HASH_SHA256) {
        die("BAD_HASH_ALGO");
    }
    if (out->blob.slot[RPI_VERITY_SLOT_MAX_LEN - 1] != '\0') {
        die("SLOT_NOT_NUL_TERMINATED");
    }
    if (le32toh(out->blob.salt_size) != RPI_VERITY_SALT_LEN) {
        die("BAD_SALT_SIZE");
    }
    if (le32toh(out->blob.hash_type) != 1) {
        die("BAD_HASH_TYPE");
    }
    /* Sanity-check geometry before we hand it to veritysetup. The blob is
     * signed so an attacker without the OTP key can't reach here with
     * wild values, but a buggy signer could; defense-in-depth. */
    uint32_t dbs = le32toh(out->blob.data_block_size);
    uint32_t hbs = le32toh(out->blob.hash_block_size);
    if (dbs < 512 || dbs > 65536 || (dbs & (dbs - 1)) != 0) {
        die("BAD_DATA_BLOCK_SIZE");
    }
    if (hbs < 512 || hbs > 65536 || (hbs & (hbs - 1)) != 0) {
        die("BAD_HASH_BLOCK_SIZE");
    }
    if (le64toh(out->blob.data_blocks) == 0) {
        die("BAD_DATA_BLOCKS");
    }

    /* Parse sig_len + sig. */
    uint16_t sig_len_le;
    memcpy(&sig_len_le, buf + sizeof(out->blob), 2);
    out->sig_len = le16toh(sig_len_le);
    if (out->sig_len == 0 || out->sig_len > RPI_VERITY_SIG_MAX_LEN) {
        die("BAD_SIG_LEN");
    }
    if ((size_t)st.st_size != sizeof(out->blob) + 2 + out->sig_len) {
        die("SIZE_MISMATCH");
    }
    memcpy(out->sig, buf + sizeof(out->blob) + 2, out->sig_len);
}

/* ------------------------------------------------------------------------- */
/* Step 6: fetch pubkey */

static size_t step6_fetch_pubkey(uint8_t *out_buf, size_t out_buf_max)
{
    size_t len = 0;
    int rc = rpi_fw_crypto_get_pubkey(0, FW_KEY_ID, out_buf, out_buf_max, &len);
    if (rc != 0) {
        RPI_FW_CRYPTO_STATUS err = rpi_fw_crypto_get_last_error();
        if (err == RPI_FW_CRYPTO_KEY_NOT_SET) {
            die("UNPROVISIONED");
        }
        die("PUBKEY_FETCH");
    }
    if (len == 0 || len > out_buf_max) {
        die("PUBKEY_LEN");
    }
    return len;
}

/* ------------------------------------------------------------------------- */
/* Step 7: identity binding (slot + otp_serial) */

static void step7_check_identity(const struct parsed_blob *pb,
                                 const uint8_t *pubkey, size_t pubkey_len,
                                 const struct args *a)
{
    /* Slot binding: blob.slot matches the requested slot argv. */
    if (strncmp(pb->blob.slot, a->slot, RPI_VERITY_SLOT_MAX_LEN) != 0) {
        die("IDENTITY_MISMATCH");
    }

    /* OTP-serial binding: derive from the pubkey we just fetched. */
    uint8_t serial[RPI_VERITY_IDENTITY_LEN];
    if (rpi_verity_derive_otp_serial(pubkey, pubkey_len, serial) != 0) {
        die("IDENTITY_DERIVE");
    }
    if (memcmp(pb->blob.otp_serial, serial, RPI_VERITY_IDENTITY_LEN) != 0) {
        die("IDENTITY_MISMATCH");
    }
}

/* ------------------------------------------------------------------------- */
/* Step 8: signature verify */

static EVP_PKEY *pubkey_to_evp(const uint8_t *pubkey, size_t pubkey_len)
{
    /* Firmware emits one of:
     *   - SubjectPublicKeyInfo DER (handled by d2i_PUBKEY), or
     *   - a raw X9.62 uncompressed P-256 point (65 bytes, 0x04 prefix).
     * Try the SPKI parse first; on failure, import via EVP_PKEY_fromdata. */
    const uint8_t *p = pubkey;
    EVP_PKEY *pkey = d2i_PUBKEY(NULL, &p, (long)pubkey_len);
    if (pkey != NULL) {
        return pkey;
    }

    if (pubkey_len != 65 || pubkey[0] != 0x04) {
        return NULL;
    }

    OSSL_PARAM params[3];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                 (char *)"P-256", 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  (void *)pubkey, pubkey_len);
    params[2] = OSSL_PARAM_construct_end();

    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (pctx == NULL) {
        return NULL;
    }
    if (EVP_PKEY_fromdata_init(pctx) != 1) {
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }
    if (EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        EVP_PKEY_CTX_free(pctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

static void step8_verify_sig(const struct parsed_blob *pb,
                             const uint8_t *pubkey, size_t pubkey_len)
{
    EVP_PKEY *pkey = pubkey_to_evp(pubkey, pubkey_len);
    if (pkey == NULL) {
        die("PUBKEY_PARSE");
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        EVP_PKEY_free(pkey);
        die("MD_CTX_ALLOC");
    }

    int rc = EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, pkey);
    if (rc != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        die("VERIFY_INIT");
    }

    rc = EVP_DigestVerifyUpdate(ctx, &pb->blob, sizeof(pb->blob));
    if (rc != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        die("VERIFY_UPDATE");
    }

    rc = EVP_DigestVerifyFinal(ctx, pb->sig, pb->sig_len);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    if (rc != 1) {
        die("BAD_SIGNATURE");
    }
}

/* ------------------------------------------------------------------------- */
/* Step 9: exec veritysetup open — does not return on success. */

static void hex_encode(char *out, const uint8_t *in, size_t len)
{
    static const char *hex = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hex[(in[i] >> 4) & 0xf];
        out[i * 2 + 1] = hex[in[i]        & 0xf];
    }
    out[len * 2] = '\0';
}

static void step9_open_verity(const struct parsed_blob *pb, const struct args *a)
{
    char roothash_hex[RPI_VERITY_ROOTHASH_LEN * 2 + 1];
    char salt_hex[RPI_VERITY_SALT_LEN * 2 + 1];
    hex_encode(roothash_hex, pb->blob.roothash, RPI_VERITY_ROOTHASH_LEN);
    hex_encode(salt_hex, pb->blob.salt, RPI_VERITY_SALT_LEN);

    char data_blocks[32], hash_offset[32];
    char data_bs[16], hash_bs[16], hash_type[4];
    snprintf(data_blocks, sizeof(data_blocks), "%llu",
             (unsigned long long)le64toh(pb->blob.data_blocks));
    snprintf(hash_offset, sizeof(hash_offset), "%llu",
             (unsigned long long)le64toh(pb->blob.hash_area_offset));
    snprintf(data_bs, sizeof(data_bs), "%u",
             le32toh(pb->blob.data_block_size));
    snprintf(hash_bs, sizeof(hash_bs), "%u",
             le32toh(pb->blob.hash_block_size));
    snprintf(hash_type, sizeof(hash_type), "%u",
             le32toh(pb->blob.hash_type));

    char salt_arg[sizeof("--salt=") + sizeof(salt_hex)];
    snprintf(salt_arg, sizeof(salt_arg), "--salt=%s", salt_hex);

    /* clang-format off */
    char *argv[] = {
        "veritysetup",
        "--hash-offset", hash_offset,
        "--data-blocks", data_blocks,
        "--data-block-size", data_bs,
        "--hash-block-size", hash_bs,
        "--hash-type", hash_type,
        salt_arg,
        "open",
        (char *)a->data_dev,
        (char *)a->mapper_name,
        (char *)a->hash_dev,
        roothash_hex,
        NULL,
    };
    /* clang-format on */

    log_info("opening dm-verity");
    execv("/sbin/veritysetup", argv);
    execv("/usr/sbin/veritysetup", argv);
    die("VERITYSETUP_FAIL");
}

/* ------------------------------------------------------------------------- */

static void usage(FILE *out)
{
    fprintf(out,
        "Usage: rpi-verity-verify --slot NAME --data-dev PATH --hash-dev PATH "
        "[--blob-dir DIR] [--mapper-name NAME]\n");
}

int main(int argc, char **argv)
{
    struct args a = {
        .slot = NULL,
        .data_dev = NULL,
        .hash_dev = NULL,
        .blob_dir = DEFAULT_BLOB_DIR,
        .mapper_name = NULL,
    };

    static const struct option longopts[] = {
        {"slot",        required_argument, NULL, 's'},
        {"data-dev",    required_argument, NULL, 'd'},
        {"hash-dev",    required_argument, NULL, 'h'},
        {"blob-dir",    required_argument, NULL, 'b'},
        {"mapper-name", required_argument, NULL, 'm'},
        {"help",        no_argument,       NULL, '?'},
        {0, 0, 0, 0}
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "s:d:h:b:m:", longopts, NULL)) != -1) {
        switch (opt) {
        case 's': a.slot = optarg; break;
        case 'd': a.data_dev = optarg; break;
        case 'h': a.hash_dev = optarg; break;
        case 'b': a.blob_dir = optarg; break;
        case 'm': a.mapper_name = optarg; break;
        case '?':
        default:
            usage(stderr);
            return 2;
        }
    }
    if (!a.slot || !a.data_dev || !a.hash_dev) {
        usage(stderr);
        return 2;
    }

    char mapper_buf[sizeof("verity-") + RPI_VERITY_SLOT_MAX_LEN];
    if (!a.mapper_name) {
        snprintf(mapper_buf, sizeof(mapper_buf), "verity-%s", a.slot);
        a.mapper_name = mapper_buf;
    }

#ifdef RPI_VERITY_PERMISSIVE
    /* Make it impossible to mistake this for a strict build at runtime: the
     * banner lands in /dev/kmsg (so journalctl -k surfaces it) and on stderr
     * (so the initramfs console shows it). */
    log_info("============================================================");
    log_info("  PERMISSIVE BUILD — verification soft-fails. NOT FOR PROD.");
    log_info("============================================================");
#endif

    /* 1. libcrypto init [H1] */
    step1_init_crypto();

    /* 2. secure-boot enforcement [M4] */
    step2_check_secure_boot();

    /* 3. firmware READ_LOCKED [C3] */
    step3_check_locked();

    /* 4. /mnt/persistent read-only [H3] */
    step4_remount_ro(&a);

    /* 5. blob open + parse [H2, H3] */
    struct parsed_blob pb;
    step5_load_blob(&a, &pb);

    /* 6. pubkey fetch */
    uint8_t pubkey[RPI_FW_CRYPTO_PUBLIC_KEY_MAX_SIZE];
    size_t pubkey_len = step6_fetch_pubkey(pubkey, sizeof(pubkey));

    /* 7. identity binding */
    step7_check_identity(&pb, pubkey, pubkey_len, &a);

    /* 8. signature verify */
    step8_verify_sig(&pb, pubkey, pubkey_len);

    /* 9. exec veritysetup open (no return on success). */
    step9_open_verity(&pb, &a);

    /* Unreachable. */
    die("UNREACHABLE");
    return 1;
}
