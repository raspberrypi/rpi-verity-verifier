# rpi-verity-verifier hardening roadmap

This document captures two known gaps in the verifier's defence
against offline-image tampering, neither of which is closeable in
software alone within the current rpi-verity-verifier package. It
exists to make the gaps explicit, sketch the fixes, and provide a
contract that downstream owners (`rpi-fw-crypto`, `rpi-image-gen`,
OTA clients) can refer to when scoping their own work.

These gaps are **within the stated threat model** (offline tampering
of the storage of an otherwise unmolested device). The post-root
threat is separately, and explicitly, out of scope and is documented
in `debian/README.Debian`.

## Gap 1 — anti-rollback

### What's broken

A signed blob for a given slot is **eternally valid**. The on-disk
format carries a `signed_at` timestamp ([`rpi_verity_blob.h`](../src/rpi_verity_blob.h))
but the verifier explicitly does not consult it ("forensic-only, not
enforced"). There is no monotonic counter, no minimum-version field,
no fuse, and no firmware state that could let the verifier reject a
correctly-signed blob just because it is *older* than the one we last
booted.

This means: an attacker who can write to `/persistent` (the
*one* attacker-writable medium the verifier reads from) can swap the
current `system-A.verity.rhsig` for an older-but-still-validly-signed
blob whose root hash points at an OTA generation that the device has
already moved past. If that older generation contained a kernel or
userspace CVE that's been fixed in the current generation, the
attacker boots back into the vulnerable image with full crypto
provenance.

The opportunities to land that write are realistically:

- A userspace exploit that briefly re-mounts `/persistent` rw and
  drops a stale blob before triggering a reboot.
- A removable-storage scenario where `/persistent` lives on the same
  removable medium an attacker can unbolt.
- A misconfigured rescue / recovery path.
- Any future feature that exposes `/persistent` to a less-privileged
  process.

### Why software can't fix it

Every rollback defence requires a **monotonically-advancing source of
truth that the attacker cannot rewind**. Every option that doesn't
require firmware help fails this:

- *"Last seen counter in `/persistent`"* — attacker can roll it back
  alongside the blob.
- *"Last seen counter in any other eMMC partition"* — same problem;
  the entire eMMC is attacker-writable in the offline-tampering
  threat model.
- *"Hash chain over signed blobs"* — the chain itself is on
  `/persistent`; the attacker just rolls back to an earlier link.
- *"Signed manifest with a generation field"* — improves on per-slot
  blobs (see Gap 2) but the manifest itself is on `/persistent` and
  rolls back the same way.

The only durable defence is a counter that lives somewhere
**not under attacker write control**. On a Pi 4/5 with neither a TPM
nor a TEE, that means OTP fuses or a firmware-managed boot counter
exposed through the same trust boundary as the OTP-bound key.

### What we want from `rpi-fw-crypto`

A new firmware mailbox primitive of roughly this shape:

```c
/* Read the current value of monotonic counter `id`. Counters are
 * backed by OTP fuses; reads are cheap and side-effect-free. */
int rpi_fw_crypto_monotonic_counter_get(uint32_t id, uint64_t *out);

/* Advance counter `id` to at least `target`. Burns one OTP fuse per
 * unit of advance from the previous value; rejected (with a defined
 * error code) if the OTP budget for the counter is exhausted, or if
 * `target <= current`. */
int rpi_fw_crypto_monotonic_counter_advance(uint32_t id, uint64_t target);
```

Implementation requirements:

- The counter must survive `rpi_fw_crypto`'s `LOCKED` flag — the
  signer must be able to advance it during a normal OTA, not only
  during factory provisioning.
- The counter must be readable without privilege escalation (the
  verifier just reads it; the comparison is what gates boot).
- Budget per counter is finite — the sizing decision is a firmware /
  OTP-layout question. A reasonable target is 32 advances over
  device lifetime, matching the order of "major OTAs that need
  forced rollback denial" (security-critical updates only; routine
  OTAs do not need to advance the counter).

The reason the counter is *advanced* and not *incremented* is that
clients can compute the desired target from a generation number
embedded in the blob, so a single missed advance during a botched
OTA can be caught up on the next successful one without burning an
extra fuse.

### How the verifier and signer would use it

Add a new field to the signed blob:

```c
struct rpi_verity_sig_blob_v2 {
    /* ...existing fields... */
    uint64_t generation;   /* monotonic; verifier rejects if < live counter */
};
```

The signer takes `generation` from the OTA manifest (provided by the
manufacturer's update server, signed end-to-end via the OTA chain of
trust). At apply time:

1. Build hash tree, derive `otp_serial`, build blob with
   `generation = manifest.generation`.
2. Sign + persist as today.
3. **Atomically advance the OTP counter to `generation`** via
   `rpi_fw_crypto_monotonic_counter_advance` — but only after the
   blob is durably on disk. The advance is the commit point.

The verifier:

1. Read live counter via `rpi_fw_crypto_monotonic_counter_get`.
2. Reject (`ROLLBACK_DETECTED`) if `blob.generation < live_counter`.
3. Otherwise proceed as today.

The advance is intentionally *optional* per OTA — most updates don't
need to forbid rollback to the immediately prior generation. The
generation only advances when the manufacturer marks an OTA as
security-critical, scoring one fuse per critical advance.

### Migration

- Blob format bumps to version 2; verifier rejects v1 blobs **only
  on devices with a live counter > 0**. Devices that have never had
  the counter advanced accept v1 indefinitely (the counter feature
  is opt-in per fleet, controlled by the firmware that exposes the
  counter primitive).
- The signer library learns `_apply_v2` / `_from_params_v2` entry
  points; v1 is retained for one release cycle for OTA clients that
  haven't migrated.
- `rpi-verity-image-check` learns to warn on a v1-only image build
  if the target firmware exposes the counter primitive — strong
  signal the image isn't using available defences.

### What we lose if we ship without it

The README threat-model statement should be expanded to spell out the
rollback gap explicitly. Right now it implies the verifier defeats
all offline tampering; the truthful statement is *defeats offline
tampering except for replay of any previously-valid blob for the same
slot on the same device*. The OTA documentation should also be updated
to require manufacturers to arrange unprivileged userspace cannot
write to `/persistent` — the larger the attack surface for that write,
the more this gap matters.

## Gap 2 — cross-slot substitution

### What's broken

`/persistent` carries one signed blob per slot — `system-A.verity.rhsig`
and `system-B.verity.rhsig`. Each is signed independently and remains
eternally valid for its slot. The decision of *which slot is active*
is carried by an unsigned symlink at `/dev/disk/by-slot/active/system`
(populated by the slot-mapper layer) and consumed by the local-premount
shell wrapper ([`95-rpi-verity`](../initramfs-tools/scripts/local-premount/95-rpi-verity)).

That symlink target is not in any signature. An attacker who can write
to `/persistent` (or to whatever partition-table / slot-state file the
slot-mapper layer reads) can:

1. Write nothing new.
2. Flip the active-slot pointer to whichever of A / B holds the older
   or more vulnerable image.
3. Reboot.

The blob for the chosen slot is still validly signed, the device's
OTP serial still matches, the signature still verifies — and the
device boots an image the operator did not choose.

This is structurally a *sub-case* of Gap 1 (it's "rollback to a
different slot"), but it stands as a separate gap because:

- It is reachable even if Gap 1 is fixed for *within-slot* rollback,
  because the per-slot generation counters would each advance
  independently.
- The fix shape is different: rather than a counter, what's missing
  is integrity over the active-slot decision itself.

### Fix: a single signed slot manifest

Replace the per-slot blob format with a single signed manifest that
covers both slots and the active-slot decision:

```c
struct rpi_verity_slot_manifest_v1 {
    uint8_t  magic[8];                  /* "RPISLOTM" */
    uint32_t version;                   /* 1 */
    uint64_t generation;                /* anti-rollback (Gap 1) */
    uint8_t  otp_serial[16];

    char     active_slot[16];           /* NUL-terminated; one of slot[].name */

    uint8_t  slot_count;                /* typically 2 */
    uint8_t  reserved[7];
    struct {
        char     name[16];              /* "system-a", "system-b", ... */
        /* Same per-slot verity geometry the v1 blob carried: */
        uint64_t data_blocks;
        uint32_t data_block_size;
        uint32_t hash_block_size;
        uint32_t hash_type;
        uint8_t  salt[32];
        uint32_t salt_size;
        uint64_t hash_area_offset;
        uint8_t  roothash[32];
    } slots[/* slot_count */];

    uint64_t signed_at;
};
/* Followed on-disk by uint16_t sig_len + sig[]. */
```

Persisted as a single file `/persistent/slots.verity.manifest` (the
per-slot `<slot>.verity.rhsig` files go away).

The verifier's flow becomes:

1. Steps 1–6 (init, secure-boot, LOCKED, remount-ro, blob load,
   pubkey fetch) unchanged.
2. Identity binding: same `otp_serial` check as today.
3. Signature verify: same as today, over the whole manifest.
4. *Pick the slot from `manifest.active_slot`* — not from the
   `/dev/disk/by-slot/active` symlink. The symlink may still exist
   for non-security uses (e.g. orchestrating the rest of initramfs)
   but it is no longer load-bearing for the verity decision.
5. Look up the slot by name in `manifest.slots[]`, fail if absent.
6. exec `veritysetup open` with that slot's geometry.

What this fixes:

- The "which slot is active" decision is now in the signature. An
  attacker can no longer pick-and-mix.
- Adding a third slot (recovery, factory) is one more entry in
  `slots[]`, no surface-area expansion.
- The signer side simplifies: one signing operation per OTA covers
  *both* the new slot's roothash and the active-slot flip atomically,
  so the OTA ordering invariant from `INTEGRATION_OTA.md` shrinks
  from "write blob, then flip pointer" to "write manifest" — a single
  fsync.

What this costs:

- Blob format change: invalidates all existing `.verity.rhsig` files;
  every device must be re-provisioned through `rpi-fastbootd` or
  receive a one-time migration OTA that issues a manifest covering
  both slots.
- Signer ABI change: `librpi-verity-sign` grows new entry points
  (`rpi_verity_sign_manifest_apply` etc.) and the per-slot ones get
  deprecated for one release.
- The slot-mapper layer and the local-premount shell wrapper need
  rework — the wrapper no longer reads the symlink for the verity
  decision and no longer parses a slot name to construct the blob
  filename. The wrapper becomes thinner.

### Migration plan

Because this is a hard format change, do it in lockstep with Gap 1:

1. Define `rpi_verity_slot_manifest_v1` with `generation` already
   present (so we don't bump the format twice).
2. `rpi-fastbootd` learns `oem verityprovision` that produces the
   manifest covering both slots in one signing operation. Old
   `oem veritysetup` / `oem verityappend` are kept for one release
   for backward compatibility with images that haven't migrated.
3. OTA clients learn `rpi_verity_sign_manifest_apply`. The OTA
   client's responsibility for slot-pointer flipping disappears —
   the manifest *is* the slot pointer.
4. Verifier learns to consume the manifest. v1 per-slot blobs are
   accepted for one release with a kmsg deprecation warning, then
   removed.
5. `rpi-verity-image-check` rejects images that don't carry the new
   verifier in production builds.

### Interaction with bootloader-driven rollback (`tryboot`)

The Pi bootloader's `tryboot` mechanism also has an opinion about
which slot is active. The right long-term answer is for the bootloader
to consume the same signed manifest the verifier consumes — i.e.
the firmware verifies the manifest's signature against the OTP key
*before handing off to Linux*, and the verifier's check becomes a
defence-in-depth re-verification rather than the sole gate. That's
a `rpi-firmware` ask and is out of scope of this package, but the
blob-format design above is shaped to be consumable from firmware:
fixed offsets, no variable-length fields before `slots[]`, and a
slot count bounded by a single byte.

If firmware never grows that capability, the verifier's manifest
check remains the sole gate and is still a strict improvement over
the per-slot status quo.

## Sequencing

The cheap fixes documented in this doc's siblings (permissive build
gates, signer overflow guards, `step4_remount_ro` fail-closed, removal
of the build-time fingerprint pin) are all already in. What's left
is sequenced by external dependency:

1. **File a feature request to `rpi-fw-crypto` for a monotonic
   counter primitive.** Long-lead. Sets the schedule for everything
   downstream.
2. **Spec the v2 manifest format** (Gap 2 + Gap 1 generation field)
   while waiting on (1). Sign-off needed from `rpi-fastbootd` and
   any OTA-client implementer.
3. **Implement v2 in `rpi-verity-verifier`, `librpi-verity-sign`,
   `rpi-fastbootd`, and the OTA reference client** in lockstep.
   Single migration; do not ship v2 in any one of them without the
   others.
4. **Document the temporary state** in the README threat-model:
   until v2 lands, the rollback and cross-slot gaps are real and
   the OTA contract assumes manufacturers prevent unprivileged
   `/persistent` writes.

## See also

- [`README.md`](../README.md) — package overview and current
  threat-model statement.
- [`docs/INTEGRATION_OTA.md`](INTEGRATION_OTA.md) — the OTA-side
  contract that will need to evolve when v2 lands.
- [`docs/INTEGRATION_RPI_IMAGE_GEN.md`](INTEGRATION_RPI_IMAGE_GEN.md)
  — image-build integration; the v2 migration affects the
  `apt-packages.txt` line and the `image-check` invocation.
- [`debian/README.Debian`](../debian/README.Debian) — formal threat
  model, including the post-root caveat that is *not* what this
  document is about.
