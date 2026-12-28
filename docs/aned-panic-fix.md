# aned MTE Panic Fix: ANE Engine Object Pipe Count Zeroing

## Problem

On A19+ MTE hardware (iPhone 17 Pro, iPhone Air, iPhone 18 Pro), the
Terminus exploit's ANE DMA OOB write corrupts a pointer at offset 0xa0
in the ANE engine descriptor object. When aned's IOKit workloop thread
dereferences this pointer, the MTE tag mismatch triggers a synchronous
tag check fault (ESR 0x96000011) and kernel panic.

### Timeline
```
t=0ms    HWX model load → DMA OOB write corrupts engine_obj+0xa0 tag
t=~1ms   ANE hardware fires completion interrupt
t=~2ms   aned workloop thread begins processing (may crash here)
t=~500ms KASLR slide pinned (kread available)
t=~800ms Proc context established (kwrite available)
t=~900ms Socket carrier setup
```

## Failed Approaches

### v1 — SIGSTOP (kill(aned_pid, SIGSTOP))
- Sandbox blocks kill() from app process
- Even if it succeeded, timing is too late

### v2 — P_WEXIT flag (kwrite to proc->p_flag)
- P_WEXIT only checked when returning to userspace
- aned thread is already in-kernel executing IOKit callback
- Also requires proc walk (allproc), which may fail

### v3 (upstream) — ANE backend teardown (IOServiceClose)
- Just releases our connection; doesn't fix corrupted memory
- aned's existing workloop events are unaffected
- Panics confirmed even after teardown (issue #140)

## Working Fix: Pipe Count Zeroing

### Concept

The crash code path at ANE kext+0x7fc70 is guarded by a pipe count check:
```
kext+0x7fae0: ldr w9, [x25, #0x1fec]      ; pipe count
kext+0x7fae4: cbz w9, kext+0x7fc04         ; if 0 → skip loop
              ... loop body ...
kext+0x7fc04: ... continues to ...
kext+0x7fc70: ldr x13, [x25, #0xa0]        ; corrupted pointer
kext+0x7fc74: ldr x13, [x13, #0x70]        ; *** CRASH ***
```

By zeroing the pipe count (uint32 at object+0x1fec), the cbz skips the
loop and the code reaches a second guard:
```
kext+0x7fc1c: lsr x11, x10, #23
kext+0x7fc20: cbz x11, kext+0x7fcb8        ; skips crash block
```

### Implementation

1. After proc context is established (~0.78) but before socket carrier:
2. Resolve gConn (io_connect_t) → IOUserClient kernel object via port tables
3. Scan the UC object for pointers to ANE engine descriptors
4. Identify candidates by checking for pipe_count > 0 at pointer+0x1fec
   AND valid kernel pointers at pointer+0xa0 and pointer+0xb0
5. Zero the pipe_count field
6. Fallback: scan the UC's IOService provider chain for engine descriptors

### Code Location

- `mte_patch_ane_object()` in `lara/kexploit/mte_experiments.m`
- Called from `libkrw.m` right before `krw_socket_setup()`
- Uses ANE-based kread/kwrite (not socket carrier, which isn't set up yet)

### Timing Window

The fix executes at ~0.78-0.80 progress (after proc context, before carrier).
The DMA corruption happens at ~0.08. There's a ~700ms window where aned
might crash before the fix applies. Empirically, the user confirmed KRW
succeeds normally, suggesting aned's workloop thread is not always immediately
scheduled. The fix is a race, but significantly better than the alternatives.

### Risk Assessment

- Zeroing pipe_count prevents the ANE driver from iterating its pipe
  descriptors in that specific callback. This could cause ANE operations
  to silently fail or produce incomplete results.
- Since we're releasing the ANE backend immediately after, and the socket
  carrier replaces ANE-based kread/kwrite, the pipe descriptors are not
  needed for the exploit's operation.
- aned may restart after the backend release, getting fresh state.

## Verification

Look for these log lines:
```
[mte_fix] IOUserClient kobject=0x...
[mte_fix] candidate engine desc at UC+0x... -> 0x... pipe_count=N
[mte_fix]   pipe_count zeroed: N -> 0 (verify=0)
[mte_fix] patched 1 engine descriptor(s)
[libkrw] MTE_ANE_PATCH rc=0 (pre-carrier ANE object fixup)
```

If the fix doesn't find the engine descriptor (rc=-1), it falls through
to the existing P_WEXIT approach as a secondary defense.

## Related

- [DMA corruption analysis](dma-corruption-analysis.md)
- [Socket carrier MTE safety](socket-carrier-mte-safety.md)
- Upstream issues: Ping-2o/lara-f2 #140, #41, #20
- kaffeindecaf/Apple-MTE-Research: "no published bypass corrupts tagged memory"
