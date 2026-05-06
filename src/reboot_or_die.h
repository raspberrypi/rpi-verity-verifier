/*
 * Copyright 2026 Raspberry Pi Ltd. Licensed under the Apache License 2.0.
 */

#ifndef RPI_VERITY_REBOOT_OR_DIE_H
#define RPI_VERITY_REBOOT_OR_DIE_H

/*
 * Log a final kmsg line with the given reason, then reboot. If reboot fails,
 * try sysrq, then sit in a loop attempting both. This function never returns
 * on any code path. If compiled with -DRPI_VERITY_PERMISSIVE=1, logs and
 * returns instead — for dev images only.
 *
 * `reason` should be short, printable-ASCII, no newlines. Becomes the kmsg
 * line suffix after the "rpi-verity: " prefix.
 */
#ifndef RPI_VERITY_PERMISSIVE
__attribute__((noreturn))
#endif
void rpi_verity_reboot_or_die(const char *reason);

#endif
