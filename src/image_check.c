/*
 * rpi-verity-image-check: build-host lint for images that ship
 * rpi-verity-verifier.
 *
 * Runs on the builder's host against an assembled image's boot directory
 * and rootfs. Validates that the image's static configuration meets the
 * runtime preconditions the verifier will enforce at boot. Not a security
 * boundary — it is a CI convenience that catches common misconfigurations
 * before an image is shipped.
 *
 * Checks:
 *   1. config.txt contains `lock_device_private_key=1`.
 *   2. Initramfs contains rpi-verity-verify binary and local-premount hook.
 *   3. The verifier binary does NOT contain the permissive-build marker
 *      string. Caller can override with --allow-permissive for dev images.
 *
 * Exits 0 on pass, non-zero with a specific prefix on each failure.
 *
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <linux/limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Marker emitted by reboot_or_die.c when RPI_VERITY_PERMISSIVE is defined.
 * Any production verifier binary must NOT contain this string. */
#define PERMISSIVE_MARKER "PERMISSIVE_MODE continuing despite failure"

static int check_config_txt(const char *path)
{
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        fprintf(stderr, "FAIL: config_txt_open %s: %s\n", path, strerror(errno));
        return 1;
    }

    char line[512];
    int found = 0;
    int section_all = 1;
    while (fgets(line, sizeof(line), fp)) {
        /* Strip leading whitespace. */
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;

        /* Track section: [all] keeps us global; [other] means we no longer
         * count the match as global. A conservative image-check accepts the
         * lock only if it appears under [all] (or no section). */
        if (*p == '[') {
            if (strncmp(p, "[all]", 5) == 0) {
                section_all = 1;
            } else {
                section_all = 0;
            }
            continue;
        }
        if (*p == '#' || *p == '\r' || *p == '\n' || *p == '\0') continue;

        if (!section_all) continue;

        if (strncmp(p, "lock_device_private_key", 23) == 0) {
            /* Must be =1 with nothing weird after. */
            char *eq = strchr(p, '=');
            if (eq == NULL) continue;
            eq++;
            while (*eq == ' ' || *eq == '\t') eq++;
            if (*eq == '1' && (eq[1] == '\0' || eq[1] == '\r' ||
                               eq[1] == '\n' || eq[1] == ' ' ||
                               eq[1] == '\t' || eq[1] == '#')) {
                found = 1;
                break;
            }
        }
    }
    fclose(fp);

    if (!found) {
        fprintf(stderr, "FAIL: lock_device_private_key_missing (expected "
                        "`lock_device_private_key=1` under [all] in %s)\n", path);
        return 1;
    }
    return 0;
}

static int file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int check_initramfs_files(const char *rootfs)
{
    int rc = 0;
    const char *relpaths[] = {
        "/usr/bin/rpi-verity-verify",
        "/usr/share/initramfs-tools/scripts/local-premount/95-rpi-verity",
        "/usr/share/initramfs-tools/hooks/rpi-verity",
        NULL,
    };
    for (size_t i = 0; relpaths[i]; i++) {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s%s", rootfs, relpaths[i]);
        if (!file_exists(path)) {
            fprintf(stderr, "FAIL: verifier_file_missing %s\n", path);
            rc = 1;
        }
    }
    return rc;
}

/* Search the verifier binary for the permissive-build marker string.
 * Returns 0 on absence (pass), 1 on presence (fail), 2 on open failure. */
static int check_not_permissive(const char *rootfs)
{
    char binpath[PATH_MAX];
    snprintf(binpath, sizeof(binpath), "%s/usr/bin/rpi-verity-verify", rootfs);

    FILE *fp = fopen(binpath, "rb");
    if (fp == NULL) {
        fprintf(stderr, "FAIL: verify_bin_open %s: %s\n", binpath,
                strerror(errno));
        return 2;
    }

    const char *marker = PERMISSIVE_MARKER;
    const size_t mlen = strlen(marker);
    int c;
    size_t matched = 0;
    int found = 0;
    while ((c = fgetc(fp)) != EOF) {
        if ((unsigned char)c == (unsigned char)marker[matched]) {
            matched++;
            if (matched == mlen) {
                found = 1;
                break;
            }
        } else {
            /* Backtrack one position; for the marker we use this is fine
             * (no repeated prefix) but the cheap reset is correct here. */
            matched = ((unsigned char)c == (unsigned char)marker[0]) ? 1 : 0;
        }
    }
    fclose(fp);

    if (found) {
        fprintf(stderr,
                "FAIL: permissive_build_detected (%s contains the "
                "permissive-mode marker; pass --allow-permissive only for "
                "intentional dev/CI images)\n", binpath);
        return 1;
    }
    return 0;
}

static void usage(FILE *out)
{
    fprintf(out,
        "Usage: rpi-verity-image-check --rootfs DIR --config-txt PATH\n"
        "                              [--allow-permissive]\n"
        "\n"
        "Validates that an assembled image's static configuration meets the\n"
        "rpi-verity-verifier runtime preconditions. Not a security boundary.\n");
}

int main(int argc, char **argv)
{
    const char *rootfs = NULL;
    const char *config_txt = NULL;
    int allow_permissive = 0;

    static const struct option longopts[] = {
        {"rootfs",            required_argument, NULL, 'r'},
        {"config-txt",        required_argument, NULL, 'c'},
        {"allow-permissive",  no_argument,       NULL, 'p'},
        {"help",              no_argument,       NULL, '?'},
        {0, 0, 0, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "r:c:p", longopts, NULL)) != -1) {
        switch (opt) {
        case 'r': rootfs = optarg; break;
        case 'c': config_txt = optarg; break;
        case 'p': allow_permissive = 1; break;
        case '?':
        default:
            usage(stderr);
            return 2;
        }
    }

    if (rootfs == NULL || config_txt == NULL) {
        usage(stderr);
        return 2;
    }

    int rc = 0;
    if (check_config_txt(config_txt) != 0) rc = 1;
    if (check_initramfs_files(rootfs) != 0) rc = 1;
    if (!allow_permissive && check_not_permissive(rootfs) != 0) rc = 1;

    if (rc == 0) {
        printf("OK: rpi-verity-image-check passed\n");
    }
    return rc;
}
