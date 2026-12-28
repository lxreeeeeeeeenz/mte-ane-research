# TCO (Tag Check Override) Analysis — iOS 27.2.1 / T8150

## Overview

PSTATE.TCO (bit 25 of CPSR) controls MTE tag checking at the per-thread level.
When TCO=1, all MTE tag checks are suppressed — loads/stores proceed regardless
of tag mismatches. This is the kernel's mechanism for handling tag-unsafe operations.

## Kernel TCO Usage

**291 MSR TCO, #1** (disable checks) and **309 MSR TCO, #0** (enable checks) in
the kernel's `__TEXT_EXEC` section. Zero TCO instructions in the ANE kext.

The kernel uses TCO around:
- Physical aperture / PTOV access (physmap reads/writes)
- `bcopy`/`memcpy` for tag-unsafe buffers
- Zone allocator operations during free/realloc
- Page table manipulation
- Tag storage management (MTE compress/decompress)

The ANE kext (AppleH16ANEInterface) never uses TCO — all its pointer accesses
run with full MTE tag checking. This is why corrupted pointers cause panics
instead of silent corruption.

## Instruction Encodings

```
MSR TCO, #1 : 0xD503419F  (disable tag checks)
MSR TCO, #0 : 0xD503409F  (enable tag checks)
```

TCO is a user-accessible PSTATE field (can be set/cleared from EL0 via MSR).

## Exploitability: Can We Set TCO via Exception Port?

**No.** `machine_thread_set_state` restricts CPSR writes to NZCV flags only.

The CPSR mask is `0xF0000000` (found at multiple locations in the kernel's
thread state handling code). This mask does NOT include bit 25 (TCO = 0x02000000).

The mask `0xF2000000` (which would include TCO) is never used.

This means:
- Exception port kcall can set PC, LR, SP, x0-x28, and NZCV flags
- Exception port kcall CANNOT set TCO
- We cannot disable MTE tag checks for a target thread via thread state

## Alternative Approaches

1. **Gadget chain**: Find a kernel gadget that executes `MSR TCO, #1` before
   loading from a controlled pointer. With JOP disabled (our kcall mechanism),
   we control PC — we could point it to a TCO-setting gadget.

2. **SCTLR_EL1.TCF0/TCF1**: System-wide tag check fault configuration.
   TCF1 (bits 39:38) controls EL1 tag check behavior:
   - 0b00: tag check faults disabled
   - 0b01: synchronous faults (current)
   - 0b10: asynchronous faults (doesn't panic immediately)
   - 0b11: asymmetric (store sync, load async)
   SCTLR_EL1 is controlled by SPTM (GL2) — cannot be modified from EL1.

3. **GCR_EL1 (Tag Inclusion Register)**: Controls which tags are allowed.
   Also SPTM-controlled.

4. **Don't fix tags — avoid the teardown path**: The v3 fix approach.
   On MTE, retain the ANE backend instead of releasing it. The teardown
   code path is what walks the corrupted objects and triggers the panic.

## Key Finding

The 291 TCO-disable sites in the kernel demonstrate that Apple's own code
frequently needs to bypass MTE for legitimate operations. The fact that the
ANE kext uses zero TCO instructions suggests it was written assuming all
its pointers are correctly tagged — it has no tolerance for tag corruption.
This makes the ANE kext uniquely vulnerable to DMA-based corruption on MTE
hardware: the same corruption that's silent on non-MTE devices is fatal here.
