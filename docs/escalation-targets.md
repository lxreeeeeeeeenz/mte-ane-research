# Post-Exploit Escalation Targets — iOS 27.2.1 / T8150

Analysis of kernel structures and interfaces reachable via kread/kwrite + kcall.

## 1. AMFI Trust Cache Loading

AMFI (AppleMobileFileIntegrity) exposes:
- `loadTrustCache` — load a CDHash trust cache via IOUserClient external method
- `_load_trust_cache` / `_unload_trust_cache` — internal implementations
- `isCdhashInTrustCache` — check if a CDHash is trusted

**Attack**: With kcall, invoke `_load_trust_cache` with a crafted trust cache
containing the CDHash of our unsigned binary. This grants full code signing trust
without needing to modify TXM or SPTM.

**Complication**: TXM validates trust cache blobs. The trust cache must be signed
or we need to find the validation bypass. However, with kcall we can potentially:
1. Call the internal function that adds to the in-memory trust cache
2. Bypass the signature check by calling the post-validation path directly

## 2. proc_ro Credential Manipulation

The process's read-only structure (`proc_ro`) contains:
- `pr_task` — back-pointer to the task struct
- `pr_cred` — the kauth_cred credential pointer

**Attack path**:
1. kread: proc → proc_ro (via `off_proc_p_proc_ro`)
2. kread: proc_ro → credential pointer
3. Option A: kwrite the credential pointer to point to kernel_task's credential
4. Option B: Use kcall to invoke `kauth_cred_setuidgid()` or similar

**MTE concern**: proc_ro is in a tagged kernel zone. The lara socket carrier's
`lara_profile_preserve_ptr()` handles tag preservation correctly.

## 3. Sandbox Profile Manipulation

sandbox label / MAC label structure:
- `mac_label` elements define per-process sandbox profiles
- `amfi_copy_seatbelt_profile_names()` retrieves applied profiles

**Attack**: With kwrite, modify the process's sandbox label to reference
a more permissive profile, or null out the sandbox container.

## 4. Task Port Manipulation

Via `off_task_itk_space` (IPC space) and `off_task_task_exc_guard`:
1. kwrite: replace our task's IPC space with kernel_task's
2. This grants access to kernel Mach ports
3. Alternatively: insert a send right to kernel_task into our IPC space

## 5. VM_WIMG_MTE Cache Attribute

The kernel can change a VM object's cache attributes between tagged and untagged:
- `pmap_sptm_update_cache_attr_ops_collect` — SPTM bridge for cache attribute changes
- `pmap_batch_set_cache_attributes_internal` — batch cache attribute setter
- "Changing untagged VM object to VM_WIMG_MTE" — transition message

**Potential attack**: If we can change a page's WIMG to a non-MTE type via kcall,
that page loses MTE enforcement. SPTM validates these changes, but the validation
may only check that the caller is the kernel (which we are, via kcall).

## 6. Tag Storage State Machine

MTE tag storage pages cycle through states:
```
DISABLED → INACTIVE → ACTIVATING → ACTIVE → DEACTIVATING → INACTIVE
                                  ↕ PINNED
                                  ↕ CLAIMED → RECLAIMING
```

The kernel tracks these states in `vm_mteinfo.c`.
The sysctl `kern.mte_tag_storage_inactive_target` controls the target count
of inactive pages. Increasing this via kcall could reduce MTE coverage.

However, actual page type changes go through `sptm_retype`, making this
a pressure mechanism only — it cannot directly disable MTE on specific pages.

## 7. AMFI Launch Constraints

Sysctls/boot-args found:
- `amfi_enforce_launch_constraints` — toggle launch constraint enforcement
- `amfi_allow_3p_launch_constraints` — allow third-party launch constraints
- `amfi_enforce_cc_types` — cryptographic constraint types

If these are runtime-modifiable via kwrite to the backing variable (not
just boot-arg), they could relax code signing enforcement.

## Priority Order

1. **proc_ro credential replacement** — most reliable, well-understood
2. **Trust cache loading** — cleanest for unsigned code execution
3. **Task port manipulation** — classic but requires careful IPC work
4. **Sandbox profile modification** — needed for file system access
5. **VM_WIMG_MTE attribute change** — speculative, needs SPTM validation research
6. **AMFI launch constraints** — speculative, may be boot-arg only

## ANE Kext Entitlements

The ANE kext checks these entitlements on IOUserClient connections:
- `com.apple.ane.iokit-user-access` — basic access
- `com.apple.ane.allow-system-reserved-priorities` — priority escalation
- `com.apple.ane.allow-dataChaining-access` — data chaining API
- `com.apple.ane.memoryUnwiringOptOutAccess.allow` — memory management
- `com.apple.ane.autoPrewiringOptOut.allow` — auto-prewiring opt-out
- `com.apple.ane.wireIntermediateBufferAtLoadTime.allow` — buffer wiring
- `com.apple.ane.singleCopyIntermediateBuffer.allow` — single-copy buffers
- `com.apple.ane.realtime-priority-client` — realtime priority
- `com.apple.private.ane.mappingMutableWeightsBuffer.allow` — mutable weights
- `com.apple.private.ane.bonded.allow` — bonded ANE access
- `com.apple.private.ane.allow-set-client-hints` — client hints API
- `com.apple.private.ane.allow-share-coalition-hints` — coalition hints
- `com.apple.aned.read-only` — read-only daemon access
