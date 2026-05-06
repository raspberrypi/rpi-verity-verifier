# OTA integration for rpi-verity-verifier

This document describes how to write or extend an OTA client to deliver
updates to a device protected by `rpi-verity-verifier`. The intent is to
document the contract any OTA client must satisfy so that independently-
built clients interoperate with the verifier.

## Why the OTA client has to be involved

Signed blobs are bound per-device. A `system.verity.rhsig` that's valid
on device X is cryptographically rejected by device Y because the signer
hashed X's OTP-derived `otp_serial` into the signed bytes, and only X's
OTP private key can produce a signature that verifies against X's
firmware-fetched pubkey. So the server cannot ship a pre-signed blob.

The new partition bytes come from the manufacturer's OTA package. The
signature that authorises the device to actually boot those bytes must
be produced **on the device**, at apply time, using the device's own
OTP ECDSA key. This is the same key used at first-provisioning, and per
the rpifwcrypto README (upstream raspi-utils, rpifwcrypto/README.md:34):

> LOCKED — The key cannot be read raw format. LOCKED persists until reboot.

LOCKED only gates the raw private-key export API. The sign operation
continues to work, because firmware performs the sign internally and
only returns the signature. So an OTA client running on a booted,
locked-down production system CAN still call
`rpi_fw_crypto_ecdsa_sign`.

## Contract

An OTA client for a verity-protected Raspberry Pi MUST:

1. **Verify the OTA package itself** using whatever manufacturer-signed
   chain of trust the product uses. This signature check is orthogonal
   to the per-device verity signature; it answers "is this update from
   the manufacturer?", not "is this update authorised for this device?".

2. **Write new partition bytes only to the inactive A/B slot.** The
   active slot stays read-only and is never modified until the
   new slot has booted successfully at least once.

3. **Build a verity hash tree over the new slot's data partition.**
   Either via `libcryptsetup` directly (preferred; the shared
   `librpi-verity-sign` library exposes it) or by shelling out to
   `veritysetup format` with explicit parameters.

4. **Collect the full `VerityResult`** — root hash, salt (freshly
   generated, NOT reused from a prior slot), data_block_size,
   hash_block_size, hash_type, data_blocks, hash_area_offset. The
   signer library returns these as a single struct.

5. **Sign the canonical blob** for the target slot by calling
   `rpi_verity_sign_apply()` from `librpi-verity-sign0`. In a single
   call this:
   - Validates the slot name against the allowlist.
   - Derives the device `otp_serial` from the current OTP pubkey.
   - Deletes any stale blob for this slot.
   - Builds the hash tree on the specified data (and hash) device.
   - Packs the canonical `rpi_verity_sig_blob_v1`, SHA-256s it, signs
     with `rpi_fw_crypto_ecdsa_sign(key_id=fw_key_id)`.
   - Atomically writes to `/persistent/<slot>.verity.rhsig` with
     `fchmod(0444)` and `fsync` of the containing dir.
   - Re-reads the file and verifies the signature against the pubkey
     (self-check) before returning.

   Callers that want to build the hash tree with an alternative tool
   (e.g. the `veritysetup(8)` CLI) can use `rpi_verity_sign_from_params`
   instead, passing the precomputed root hash, salt, and geometry.

6. **Flip the active slot pointer ONLY after the sign step has
   returned success.** If sign failed, leave the old slot active. The
   new slot's bytes remain but are never consumed — safe.

7. **Reboot** into the new slot. A/B rollback rules (controlled by the
   bootloader) handle the case where the new slot fails to boot.

## Apply-time ordering invariant

The single most important property: **write blob before flipping slot
pointer, and NEVER ship OKAY to the OTA server unless both succeeded.**

```
STATE A: old slot active, old blob valid, old data on disk — HEALTHY
  │
  ▼  write new data to inactive slot
STATE B: old active, new data on inactive, no blob for inactive — SAFE
  │       (inactive is never consumed yet)
  │
  ▼  build hash tree on inactive slot's data partition
STATE C: old active, inactive has data + hash tree, no blob — SAFE
  │
  ▼  rpi_verity_sign_apply(slot=<inactive-slot>, ...)
STATE D: old active, inactive fully prepared + blob present — SAFE
  │
  ▼  flip active slot pointer (atomic, bootloader-dependent)
STATE E: new slot active, both blobs exist — HEALTHY
  │
  ▼  reboot
```

Power-cut between any pair of states must leave the device in one of
the HEALTHY or SAFE states. State D→E is the commit point; the
bootloader's active-slot pointer write must itself be atomic

If step 5 fails AFTER step 4 — i.e., the hash tree is written but the
blob cannot be persisted — the device is still SAFE: inactive has a
hash tree but no signed blob, so `VERITYSETUP_FAIL` would reject it if
it were made active. The OTA client MUST surface this as a hard failure
and NOT flip the slot.

## Required on-device APIs

The OTA client binary needs access to:

- `rpi_fw_crypto_ecdsa_sign` — via `librpifwcrypto`. LOCKED state is
  permitted (sign survives LOCKED).
- `rpi_fw_crypto_get_pubkey` — to derive the `otp_serial` for the
  signed blob. Also survives LOCKED.
- `rpi_verity_derive_otp_serial` — from `librpi-verity-verifier-dev`'s
  `librpi_verity_identity.a`. Ensures signer and verifier use the same
  serial derivation.
- `rpi_verity_sign_apply` — from `librpi-verity-sign0`. One-shot: builds
  the hash tree via libcryptsetup, signs via firmware, and persists the
  blob. See `rpi_verity_sign.h`.
- `libcryptsetup` — pulled in transitively by librpi-verity-sign; no
  need to call it directly unless you want the lower-level
  `rpi_verity_sign_from_params` path.
- Write access to `/persistent` and the inactive slot block device.

Runtime dependencies in Debian terms:

```
Depends: librpi-verity-sign0,
         rpifwcrypto,
         ${shlibs:Depends}, ${misc:Depends}
```

`libcryptsetup12` is a transitive dependency of `librpi-verity-sign0`
and does not need to be listed here.

## Rollback behaviour

Because `/persistent` carries **one blob per slot**, rolling back is
trivial: the old slot's blob is still present, so a bootloader-triggered
A/B rollback just flips the active pointer back. No OTA-client action
needed. Do NOT delete the old slot's blob as part of "cleanup after a
successful upgrade" — you'll lose the rollback path. Blob lifetime is
bound to partition contents, not to upgrade epoch.

## What the OTA client MUST NOT do

- **Do not try to ship a pre-signed blob from the server.** It cannot
  be produced server-side because it depends on the device's unique
  OTP key.
- **Do not reuse a salt across slots or across upgrade generations.**
  `rpi_verity_sign_apply` always generates a fresh salt via `RAND_bytes`
  internally; bypassing that (e.g. by calling the lower-level
  `rpi_verity_sign_from_params` with a recycled salt) is dangerous
  because a second-preimage attack on the first image's
  content-plus-salt would apply to the second too.
- **Do not write to `/persistent` from userspace outside the update
  path.** The verifier remounts it read-only in initramfs, but the
  running system may have it mounted read-write for the OTA client —
  every such path is privilege-scoped to the client.
- **Do not depend on the raw OTP private key.** LOCKED will cause
  `rpi_fw_crypto_get_private_key` calls to fail; the OTA client must
  use `rpi_fw_crypto_ecdsa_sign` only.

## Recovery from a botched upgrade

If the apply step fails AFTER writing the new slot's data but BEFORE
signing succeeds, `/persistent/<target-slot>.verity.rhsig` does not
exist. On next boot with the old slot still active, the device boots
normally — the old blob is still valid for the old data.

To recover cleanly, the OTA client should, on its next run:

1. Detect that the inactive slot has data but no blob — the
   partition's GPT entry is populated but
   `/persistent/<inactive-slot>.verity.rhsig` is missing.
2. Optionally retry the sign step — the on-disk hash tree from the
   previous failed run can still be re-used if its root hash can be
   recomputed, OR wipe and restart the apply from step 2.
3. Log the discrepancy for telemetry.

If `/persistent` itself becomes corrupt (e.g., filesystem damage), the
verifier will either fail to mount it (`NO_BLOB` by way of ENOENT) or
reject a truncated blob (`BLOB_WRONG_SIZE`). Recovery requires re-
provisioning through rpi-fastbootd — **not** an OTA. `/persistent`
damage is treated as a factory-repair event.

## Delta / binary-diff OTAs

Delta updates (bsdiff, casync, etc.) work identically: the client
reconstructs the full new partition image in memory or on a scratch
buffer, writes it, then proceeds to step 3 above. There's no difference
in the sign step; the hash is over the reconstructed content regardless
of how it arrived.

## Multi-partition upgrades

If an upgrade modifies both the system partition and, say, a separate
`/boot` partition, the OTA client must:

1. Write all affected slot partitions.
2. Build + sign a blob for the **main system slot** (the one the
   verifier opens dm-verity on).
3. Additional partitions (like boot.img itself) have their OWN signing
   story, typically the manufacturer-key secure-boot signature for
   `boot.img`. Those are separately signed at build time and shipped
   verbatim — the OTA client just writes them.

Only the verity-protected partition needs per-device runtime signing.
Manufacturer-signed content is fleet-signed and identical across all
devices.

## Interaction with the verifier's startup order

At boot, the verifier reads the **active** slot's blob from
`/persistent/<active-slot>.verity.rhsig`. If the bootloader's active
pointer matches a slot that has a valid blob, the device boots. The
blob for the inactive slot is irrelevant to this boot — it'll only
matter if the A/B rollback flips the pointer.

That means an OTA client that flipped the slot pointer but failed to
persist the blob leaves the device in a bricked state on next boot.
Inverting the order — flip blob first, then pointer — is the ordering
invariant. There is no other failure mode with this property.

## Testing checklist for an OTA client implementation

- [ ] Happy path: apply, reboot, confirm verifier passes on new slot.
- [ ] Signing-step failure: mock `rpi_fw_crypto_ecdsa_sign` to return
  `KEY_NOT_SET`; confirm OTA client aborts without flipping the slot.
- [ ] Partial write: crash during step 2 (data write); confirm next
  boot is unaffected.
- [ ] Blob-write crash: crash after `.tmp` exists but before rename;
  confirm the tmp file is cleaned up or ignored on retry.
- [ ] Slot rollback: bootloader rollback after an apply; confirm old
  slot's blob is still present and valid.
- [ ] Blob absent on inactive slot: intentionally delete
  `/persistent/<inactive-slot>.verity.rhsig`, flip pointer, reboot;
  confirm verifier refuses with `NO_BLOB`. This is the
  bricked-device failure mode for an OTA client bug and should be
  caught in tests.
- [ ] OTP sign under LOCKED: run the signing step on a device whose
  key slot has been LOCKED via `rpi_fw_crypto_set_key_status`;
  confirm sign succeeds.

## Consuming the library

The signing library ships as two Debian packages from the
`rpi-verity-verifier` source repo:

- **`librpi-verity-sign0`** (runtime) — `/usr/lib/*/librpi-verity-sign.so.0`,
  linked by any binary that signs blobs. `Depends: rpifwcrypto`.
- **`librpi-verity-sign-dev`** (build-time) — `/usr/include/rpi_verity_sign.h`,
  the unversioned `.so` symlink, and `rpi-verity-sign.pc` for pkg-config.

rpi-fastbootd (the provisioning-time signer) already links this library.
For an OTA client, add it via pkg-config:

```cmake
pkg_check_modules(RPI_VERITY_SIGN REQUIRED rpi-verity-sign)
target_link_libraries(my-ota-client PRIVATE ${RPI_VERITY_SIGN_LIBRARIES})
target_include_directories(my-ota-client PRIVATE ${RPI_VERITY_SIGN_INCLUDE_DIRS})
```

Or with a plain Makefile:

```makefile
CFLAGS  += $(shell pkg-config --cflags rpi-verity-sign)
LDFLAGS += $(shell pkg-config --libs rpi-verity-sign)
```

Debian `control` for a consumer:

```
Build-Depends: librpi-verity-sign-dev
Depends: librpi-verity-sign0
```

The public C API is in [`rpi_verity_sign.h`](../sign/rpi_verity_sign.h).
Four entry points cover every documented use case:

| Function | Purpose |
|---|---|
| `rpi_verity_sign_apply` | One-shot: build hash tree, sign, persist blob — the typical provisioning / OTA path |
| `rpi_verity_sign_from_params` | Sign + persist when the caller built the hash tree with an alternative tool (e.g. `veritysetup(8)` CLI) |
| `rpi_verity_sign_unlink_existing` | Delete a stale blob before retry; idempotent on ENOENT |
| `rpi_verity_sign_is_valid_slot` | Fail-fast slot-name validation shared with the verifier |

Errors come back as `(int rc, char* heap_msg)` pairs — the caller frees
via `rpi_verity_sign_free_error`. Specific failure modes are encoded as
`RPI_VERITY_SIGN_ERR_*` constants so consumers can branch (e.g. retry on
`ERR_MAILBOX`, surface `ERR_OTP_UNSET` differently to the operator).
