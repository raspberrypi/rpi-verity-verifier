/*
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#define _GNU_SOURCE
#include "reboot_or_die.h"

#include <fcntl.h>
#include <linux/reboot.h>
#include <stdio.h>
#include <string.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static void sanitise(char *buf, size_t buf_len, const char *reason)
{
    size_t i = 0;
    if (reason == NULL) {
        reason = "UNKNOWN";
    }
    for (; i + 1 < buf_len && reason[i]; i++) {
        unsigned char c = (unsigned char)reason[i];
        if (c < 0x20 || c > 0x7e) {
            buf[i] = '?';
        } else {
            buf[i] = (char)c;
        }
    }
    buf[i] = '\0';
}

static void kmsg(const char *reason)
{
    char line[256];
    char safe[128];

    sanitise(safe, sizeof(safe), reason);
    int n = snprintf(line, sizeof(line), "rpi-verity: %s\n", safe);
    if (n <= 0) {
        return;
    }
    if ((size_t)n > sizeof(line)) {
        n = (int)sizeof(line);
    }

    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t wrote = write(fd, line, (size_t)n);
        (void)wrote;
        close(fd);
    }
    /* Mirror to stderr for console/serial capture. */
    ssize_t wrote = write(2, line, (size_t)n);
    (void)wrote;
}

void rpi_verity_reboot_or_die(const char *reason)
{
    kmsg(reason);

#ifdef RPI_VERITY_PERMISSIVE
    /* Dev builds only: log and let the caller continue. */
    kmsg("PERMISSIVE_MODE continuing despite failure");
    return;
#else
    sync();

    for (;;) {
        (void)reboot(LINUX_REBOOT_CMD_RESTART);

        /* If reboot(2) returned, try the sysrq path. */
        int fd = open("/proc/sysrq-trigger", O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t wrote = write(fd, "b", 1);
            (void)wrote;
            close(fd);
        }

        /* Last resort: exit-group. If pid 1, the kernel panics. If we are
         * a child, exiting without restarting init leaves /init in whatever
         * state it was — but we have already written kmsg, so the failure
         * is at least observable. Sleep briefly to throttle the retry loop. */
        (void)syscall(SYS_exit_group, 1);

        struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
        (void)nanosleep(&ts, NULL);
    }
#endif
}
