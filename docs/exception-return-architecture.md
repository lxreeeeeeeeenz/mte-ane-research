# Exception Return Architecture — iOS 27.2.1 / T8150

## Critical Finding: Single ERET

The entire 75MB kernelcache contains **exactly one ERET instruction**, at kernel+0x3fb8.
No ERETAA or ERETAB instructions exist anywhere.

This means:
1. The XNU kernel **never returns from exceptions directly**
2. All exception returns go through SPTM (GL2)
3. SPTM validates the saved state before performing the actual ERET

## The Single ERET Site

```
kernel+0x3f68: MRS x1, TPIDR_EL1          ; get current thread
kernel+0x3f6c: LDR x1, [x1, #0x1b8]       ; load saved state pointer
kernel+0x3f70: STRB wzr, [x1, #0x6b]       ; clear a flag byte
kernel+0x3f74: LDP x2, x3, [x1, #0x10]     ; restore x2-x3
kernel+0x3f78: LDP x4, x5, [x1, #0x20]     ; restore x4-x5
...                                          ; (restore x6-x19)
kernel+0x3fa4: LDR x28, [x1, #0x1d0]       ; restore x28
kernel+0x3fa8: LDR x29, [x1, #0x1d8]       ; restore x29 (fp)
kernel+0x3fac: LDR x1, [x1, #0x200]        ; restore x1
kernel+0x3fb0: ADD sp, x1, #0              ; set sp
kernel+0x3fb4: LDP x0, x1, [x0, #0x10]     ; restore x0-x1
kernel+0x3fb8: ERET                         ; → SPTM validates → actual return
```

The function loads all general-purpose registers from the saved state struct,
then executes ERET. On GXF hardware, this ERET transitions to GL2 (SPTM),
which performs validation before the actual return to EL0 or EL1.

## Implications for Exploitation

### 1. SPTM Controls TCO on Return
SPTM can clear PSTATE.TCO on every exception return. Even if our kcall sets
TCO during execution, SPTM will clear it when restoring the saved PSTATE.
The CPSR mask in `machine_thread_set_state` is 0xF0000000 (NZCV only),
so we can't even set TCO in the saved state.

### 2. SPTM Validates Saved State
The kernel writes the saved state to memory, but SPTM reads and validates
it before restoring. This prevents:
- Corrupting saved SPSR to change exception level
- Setting privileged PSTATE bits (TCO, PAN, UAO, etc.)
- Modifying the return address to bypass PAC (SPTM handles ERET, not ERETAA)

### 3. Exception Port kcall Still Works
Despite SPTM controlling exception returns, our kcall technique works because:
- `machine_thread_set_state` runs at EL1 (kernel mode)
- It writes directly to the saved state struct in kernel heap
- SPTM trusts the kernel to write valid saved states (by design)
- The JOP disable flag at thread+0x100 bypasses PAC validation
  in `machine_thread_set_state` itself — we don't need ERET control

### 4. No Persistent TCO
Any TCO manipulation is per-function-call only. TCO set during a kcall
is cleared by SPTM on the next exception return. This is why Vector 8
(TCO gadget) is only partial — the effect doesn't persist.

## MTE Tag Storage Management

The kernel manages a state machine for physical page tag storage:

```
States:
  ACTIVE      → tag RAM backs this page, MTE enforced
  INACTIVE    → tag RAM reclaimed, MTE not enforced
  DISABLED    → MTE permanently off for this page
  PINNED      → tag RAM pinned (cannot be reclaimed)
  CLAIMED     → being allocated
  RECLAIMING  → tag RAM being taken away
  DEACTIVATING → transitioning to inactive
  ACTIVATING  → transitioning to active
```

State transitions go through `sptm_retype`. The kernel cannot change
page types without SPTM approval. Even with kwrite to the state machine
metadata, SPTM would not honor the change because it tracks types
independently.

## Sysctls

| Sysctl | Purpose |
|--------|---------|
| kern.mte_tag_storage_inactive_target | Target count of inactive tag storage pages |
| mte_kt_rsv / _low / _tgt / _high | Kernel tag thresholds |
| mte_kt_policy / _init | Tag allocation policy |
| mte_ts_compressor | Tag storage compressor config |
| mte_ts_vmtag | VM tag storage config |
| mte_cluster_kt | Per-cluster kernel tag config |

These sysctls affect the pressure algorithm for tag storage reclaim,
but they cannot disable MTE enforcement because the actual page type
is tracked by SPTM.

## ARM MTE Feature Levels

The T8150 (A19 Pro) exposes:
- FEAT_MTE through FEAT_MTE4
- FEAT_MTE_ASYNC (asynchronous tag check faults)
- FEAT_MTE_STORE_ONLY (store-only checking mode)
- FEAT_MTE_CANONICAL_TAGS (canonical form tags)
- FEAT_MTE_NO_ADDRESS_TAGS (no-address-tag mode)

FEAT_MTE4 is the latest revision of ARM MTE, specific to Apple's implementation.
