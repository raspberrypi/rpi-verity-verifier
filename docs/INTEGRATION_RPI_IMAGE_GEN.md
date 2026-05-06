# Integrating rpi-verity-verifier into an rpi-image-gen image

This guide describes what an image author must do to ship a Raspberry Pi
image whose rootfs is protected by a **signed dm-verity root hash**, using
the `rpi-verity-verifier` boot-time check and the `rpi-fastbootd` signer
at provisioning time.

## Audience and scope

This is for engineers writing `rpi-image-gen` layers, device configurations,
or custom image recipes. It assumes familiarity with:

- `rpi-image-gen`'s layer/site model.
- The A/B slot model in `rpi-image-gen/layer/rpi/device/slot-mapper/`.
- initramfs-tools hooks and scripts.
- The existing cryptroot layer at
  `rpi-image-gen/scripts/device/cryptroot/` as a template.

## What "verity protection" buys you, at what cost

What is protected:

- **Contents of the verity-protected data partition (and its hash tree).**
  The kernel's `dm-verity` target hashes every data block against the
  signed root hash as it's read; a mismatch surfaces as an I/O error or
  (with `--restart-on-corruption` configured) a reboot. Any offline
  modification of the data bytes OR the hash tree is caught at read
  time.
- **The signed blob on `/persistent/<slot>.verity.rhsig`.** Checked by
  the userspace verifier in initramfs before `dm-verity` is opened. Bad
  magic, truncation, wrong `slot`, wrong `otp_serial`, signature
  mismatch, version mismatch → hard reboot with a specific kmsg prefix.

What is NOT directly protected, and why it doesn't compromise the above:

- **The GPT is unsigned.** An attacker with write access can move or
  resize partitions. The worst outcome on the verity slot is that
  `veritysetup open` fails (geometry doesn't match the signed
  `data_blocks` / `hash_area_offset`) or `dm-verity` fails on the
  first block that doesn't hash correctly — both safe-failing. The
  verifier reads geometry from the **signed blob**, not from the GPT,
  so a GPT rewrite can't lie about where the verity region lives.
- **`/persistent` is a read-write filesystem by design.** Verity does
  not and cannot protect it — it holds mutable state (the signed blob
  itself, per-slot lock files, anything else the image needs). The
  signed blob within it is integrity-checked via the signature; other
  files on `/persistent` are outside the verifier's scope and MUST be
  treated as attacker-writable by any userspace consumer.

Costs you must accept:

- Every image that opts in MUST be provisioned through `rpi-fastbootd` so
  the OTP key is burned and the first signed blob is written. A stock
  `dd if=image.img of=/dev/mmcblk0` install will NOT work — the device
  will boot and reboot at `NO_BLOB`.
- The rootfs is read-only once dm-verity is open. All state must live on
  a separate writable partition (the cryptroot pattern already solves
  this; see `rpi-image-gen/scripts/device/cryptroot/`).
- Field upgrades happen via a new signed boot image delivered to the
  inactive A/B slot, not via `apt upgrade` on a running sealed rootfs.
  See `docs/INTEGRATION_OTA.md` for the expected OTA shape.

If any of those trade-offs is unacceptable for a given product, do not
add this layer — the existing cryptroot-only flow is still valid and
protects confidentiality.

## Required boot-chain configuration

These MUST be true for a production image; the verifier enforces the
first two at boot and will reboot otherwise.

### 1. Secure boot enforced

The Pi's customer OTP must hold the customer public-key hash (i.e.
`program_pubkey=1` has been applied during factory provisioning).
Firmware uses this hash to authenticate `boot.img` before executing
it; unprogrammed = firmware boots any `boot.img`, signed or not.

**How the verifier checks this at boot**: it reads the raw 32 bytes at
`/sys/bus/nvmem/devices/nvmem_cust0/nvmem`. All-zero means the customer
OTP is unprogrammed; the verifier aborts with
`rpi-verity: SECURE_BOOT_NOT_ENFORCED`.

**Why that path and not firmware's published `signed-otp` bit**:
fastbootd surfaces an almost-equivalent signal as
`getvar signed-otp` (see [variables.cpp:1238](rpi-fastbootd/fastboot/device/variables.cpp#L1238))
which reads bit 3 of `/proc/device-tree/chosen/bootloader/signed` —
the firmware-published summary of the OTP state. That path is cleaner
but firmware-version-dependent: the device-tree node is absent on
older firmware, and fastbootd degrades to `"not available"` without
failing. For an integrity-gate-at-boot check we can't afford that
softness, so the verifier reads the raw OTP directly. Both paths agree
when both are populated.

**Unrelated: fastbootd's `getvar secure`**. Despite the name, it
doesn't report secure-boot status — it shells out to
`rpi-otp-private-key -c`, which checks whether the **device ECDSA
private key** has been programmed (i.e. whether `oem fwcrypto init`
has run). That's a separate OTP region from the customer pubkey hash.
Don't confuse the two:

| Measurement | OTP region | Verifier check | fastbootd `getvar` |
|---|---|---|---|
| `boot.img` signature enforced | customer pubkey hash | `nvmem_cust0 != 0` | `signed-otp` |
| rpifwcrypto sign key provisioned | device private key | (see Precondition 2 — LOCKED check) | `secure` |

`rpi-sb-provisioner` sets up the customer pubkey hash during
provisioning. `rpi-image-gen` does not need to do anything here, but
image authors must not ship images intended for use without secure-boot.

### 2. `lock_device_private_key=1`

This must be in the `config.txt` that ends up **inside the signed
`boot.img`** (per the upstream rpifwcrypto README, raspi-utils
`rpifwcrypto/README.md:44-46`: *"The contents of config.txt (within
boot.img) is authenticated by the firmware if secure-boot is
enabled"*). Firmware parses it before handing control to the kernel
and sets the OTP ECDSA key-slot's LOCKED flag, which closes the
raw-private-key export window.

**Not the EEPROM `boot.conf`.** The bootloader EEPROM has its own
signed configuration (managed by `rpi-eeprom-config`) controlling
`BOOT_ORDER`, `BOOT_UART`, etc. `lock_device_private_key` is not an
EEPROM-level directive and `rpi-eeprom-config` doesn't recognise it;
putting it there has no effect.

**Not the outer `config.txt` on the FAT boot partition either.** When
secure-boot is enforced, firmware ignores the outer `config.txt` and
loads only the authenticated one from inside `boot.img`. Your image
tree almost certainly has both a `/boot/firmware/config.txt` that gets
packed into `boot.img` by `rpi-make-boot-image`, and a cosmetic outer
`config.txt` in the FAT partition; the line must land in the former.

`rpi-sb-provisioner` injects this automatically for the `sb` and `fde`
provisioning modes — specifically into the config.txt at
`${TMP_DIR}/rpi-boot-img-mount/config.txt` before `rpi-make-boot-image`
packages it (see the call to `ensure_lock_device_private_key` in
`rpi-sb-provisioner/service/rpi-sb-common.sh`). For the `naked` and
`idp` modes, `rpi-image-gen` MUST include the line in the config.txt
that will be baked into `boot.img` — typically
`/boot/firmware/config.txt` in the rootfs tree, OR whatever directory
`rpi-make-boot-image` is pointed at — under an `[all]` section:

```
[all]
lock_device_private_key=1
```

The verifier will abort with `rpi-verity: KEY_NOT_LOCKED` if this is
missing from the authenticated config.txt on any boot the image serves
after provisioning.

### 3. Provisioning produces a signed blob for each slot

`rpi-fastbootd`'s `oem veritysetup` or `oem verityappend` command must be
called for each system slot (typically `system-a` and `system-b`)
during the provisioning flow, producing
`/persistent/<slot>.verity.rhsig`. The A/B layer's first-boot flow must
populate both slots — if the image ships with slot-b empty, the verifier
reboots the first time slot-b is marked active.

## rpi-image-gen layer design

### Directory shape

The recommended layer layout mirrors the existing
`layer/rpi/device/slot-mapper/` and `scripts/device/cryptroot/` layers:

```
layer/rpi/device/verity/
├── README.adoc
├── layer.yaml
├── config.txt.fragment           # the lock_device_private_key=1 line
├── initramfs-tools/
│   ├── hooks/rpi-verity            # copies binary + deps into initramfs
│   └── scripts/local-premount/95-rpi-verity
└── apt-packages.txt                # rpi-verity-verifier | rpi-verity-verifier-dev
```

Your layer's `apt-packages.txt` should install one of:

- `rpi-verity-verifier` — production; hard-reboots on any failure.
- `rpi-verity-verifier-dev` — logs and continues; for bring-up only.

They Conflict — a single image ships exactly one. Pick by whether the
image being built is destined for production flashing or a dev bench.

### Image-build-time sanity check

`librpi-verity-verifier-dev` ships a lint tool,
`/usr/bin/rpi-verity-image-check`, that validates an assembled image
against the same preconditions the verifier will enforce at boot. Wire
it into `rpi-image-gen`'s `post-image.sh` or equivalent so
misconfigurations fail the image build rather than every provisioned
device.

```sh
# Example: in an rpi-image-gen post-image hook
rpi-verity-image-check \
    --rootfs "${IGconf_image_outputdir}/rootfs" \
    --config-txt "${IGconf_image_outputdir}/rootfs/boot/firmware/config.txt" \
    || { echo "rpi-verity-image-check FAILED"; exit 1; }
```

For dev images that intentionally ship the permissive-build verifier,
add `--allow-permissive`. Production image builds must NOT pass this
flag.

The tool checks:

1. `config.txt` under `[all]` has `lock_device_private_key=1`.
2. `/usr/bin/rpi-verity-verify` exists in the rootfs.
3. The initramfs-tools hook and `local-premount/95-rpi-verity` script
   are installed.
4. The verifier binary in the rootfs does NOT contain the
   permissive-build marker string (catches accidental shipping of
   `rpi-verity-verifier-dev` into a production image). Pass
   `--allow-permissive` to opt out for intentional dev images.

It is NOT a security boundary — a malicious image builder can bypass
it. It's a CI aid to catch common human errors.

### Kernel config prerequisites

The verifier relies on in-kernel `dm-verity` (it shells out to
`veritysetup open`, which programs the kernel target). Your kernel
config must have:

- `CONFIG_DM_VERITY=y` (or `=m` if you add the module to the
  initramfs — the hook at `initramfs-tools/hooks/rpi-verity` does this
  automatically via `manual_add_modules dm-verity dm-mod`).

You do NOT need `CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG` — we do the
signature check in userspace before calling `veritysetup open`. If
Raspberry Pi enables the kernel-builtin variant in future, migration to
the kernel-level check becomes a no-op blob-format change.

## Integration with the A/B slot model

The verifier derives the active slot by reading
`/dev/disk/by-slot/active/system` at boot (the mechanism
`layer/rpi/device/slot-mapper/` already provides). No changes are
required to `90-rpi-ab-root`; the verifier's
`local-premount/95-rpi-verity` runs AFTER slot selection and consumes
its output.

For the hash and data partitions:

- **Separate hash device (recommended):** add a `system-hash` partition
  per slot in your IDP manifest. `rpi-fastbootd` writes the hash tree
  there; the verifier opens dm-verity with the data and hash devices
  separate. Storage cost ≈ 1% of data partition size.
- **Appended hash on same partition:** the hash tree lives at the end
  of the data partition. `oem verityappend <dev> <data_size>` handles
  this. No separate partition needed, but you must allocate the
  partition slightly larger than the data to accommodate the hash tree.

## Persistent-partition conventions

Every image MUST provide a writeable `persistent` partition that:

1. Has a stable block device path resolvable at initramfs time via
   `/dev/disk/by-slot/active/persistent` OR `/dev/disk/by-label/persistent`.
2. Is formatted with a filesystem supported by the initramfs (ext4
   recommended).
3. Is NOT mounted read-write by the running system except during
   authorised updates (re-signing during OTA).

The verifier mounts it read-only for the signature check; the fastbootd
signer writes to it during provisioning; an OTA client writes to it
when shipping a new slot's blob (see `docs/INTEGRATION_OTA.md`).

## Dev-vs-prod builds

| Aspect | Dev image | Prod image |
|---|---|---|
| Verifier variant | `rpi-verity-verifier-dev` | `rpi-verity-verifier` |
| Failure behaviour | log to kmsg + exit non-zero; initramfs skips setting ROOT and falls through to rescue path | `reboot -f` before root mount |
| `rpi-verity-image-check` | pass `--allow-permissive` | omit `--allow-permissive` (default) |
| Use case | provisioning bring-up, kernel debug, pre-release sanity | shipping |

Dev and prod images are distinct binaries, NOT a runtime flag. There is
no kernel cmdline escape hatch from the production verifier, by design
— see the plan's §5 rationale.

## Rollout sequencing

When introducing the verifier layer to an existing fleet:

1. Ship the updated `rpi-fastbootd` **first**. Devices provisioned on
   the new fastbootd start producing signed blobs in
   `/persistent/<slot>.verity.rhsig`. Verifier is not yet installed in
   the image, so the blobs are unused — no risk.
2. Bake for one release. Confirm the blobs appear on provisioned
   devices in the field.
3. Ship dev images with `rpi-verity-verifier-dev`. Validate on a bench
   that the flow reaches `veritysetup open` successfully.
4. Flip the prod channel to `rpi-verity-verifier`.

Step 3 is the place to catch any kernel config gaps or slot-binding
mistakes. Do NOT skip it.

## Debugging

All verifier log lines are prefixed `rpi-verity:` in `/dev/kmsg` and
serial. Failure prefixes are stable:

| Prefix | Meaning |
|---|---|
| `SECURE_BOOT_NOT_ENFORCED` | customer OTP is unprogrammed |
| `KEY_NOT_LOCKED` | firmware did not lock the OTP slot — config.txt is wrong or not authenticated |
| `NO_BLOB` | `/persistent/<slot>.verity.rhsig` missing |
| `BLOB_SYMLINK` | symlink attack attempt at the blob path |
| `BAD_MAGIC` / `BAD_VERSION` / `BAD_SIG_LEN` / `TRAILING_BYTES` / `SIZE_MISMATCH` | blob corrupt or truncated |
| `BAD_DATA_BLOCK_SIZE` / `BAD_HASH_BLOCK_SIZE` / `BAD_DATA_BLOCKS` | blob carries out-of-range geometry (signer bug; an attacker without the OTP key can't reach this) |
| `BLOB_DIR_NOT_RO` | `/persistent` came up writable and the remount-ro failed (typically a missing-CAP_SYS_ADMIN initramfs misconfiguration) |
| `UNPROVISIONED` | OTP ECDSA key not set |
| `IDENTITY_MISMATCH` | blob signed for a different slot or device |
| `BAD_SIGNATURE` | ECDSA verify failed |
| `VERITYSETUP_FAIL` | dm-verity open failed — kernel hashed data against root hash and found a mismatch |

Capture serial console before bisecting.

## Threat-model caveat

See `debian/README.Debian`. The verifier does NOT protect against an
attacker who has already achieved root on the running verity-sealed
rootfs; the Pi firmware crypto service is not a TEE and root can
extract the OTP private key via paths unaffected by the LOCKED flag.
This is a known limitation inherited from the rpifwcrypto trust model
and is not something this package can fix.

## See also

- `docs/INTEGRATION_OTA.md` — how an OTA client must sign new slot
  contents for a verity-protected device.
- [rpi-fastbootd issue #10](https://github.com/raspberrypi/rpi-fastbootd/issues/10)
  — the motivating problem statement.
- `rpi-image-gen/scripts/device/cryptroot/` — template layer for
  initramfs-tools hooks and image-build integration patterns.
