# ANE DMA Corruption Analysis

## Crash Summary

Both panics are identical in structure: ESR `0x96000011` (synchronous MTE tag check fault) at ANE kext+0x7fc74 in `aned` (pid 642/659). The faulting instruction is `ldr x13, [x13, #0x70]` where x13 was loaded from a corrupted pointer at x25+0xa0.

## Crash Function Anatomy

The crash occurs in a **non-PACIBSP continuation block** starting at kext+0x7f7e8, which is part of a larger function with its PACIBSP prologue at kext+0x7f5fc.

### Call chain (from backtrace, bottom-up):

```
kernel thread_start / continuation     (kern+0x35bc)
  → IOWorkLoop::threadMain             (kern+0x211150)
    → IOWorkLoop::runEventSources      (kern+0x20a44c)
      → [several kernel frames]
        → IOCommandGate / callback     (kern+0x84406c → 0x843dc4)
          → ANE callback (kext+0x69920)
            → ANE request processor (kext+0x7f5fc, PACIBSP)
              → CRASH at kext+0x7fc74
```

This is aned's normal **IOKit workloop** processing an ANE hardware event (completion interrupt from the DMA model load).

### Register state at crash:

| Register | Panic 1 | Panic 2 |
|----------|---------|---------|
| x25 (ANE object) | `0xfdfffe2ad96e8018` | `0xf8fffe1d48dbb018` |
| x13 (corrupted ptr) | — | `0xfafffe2ead117900` |
| FAR (fault addr) | `0xf9fffe24074bc250` | `0xfafffe2ead117970` |
| Expected tag | 0xc | 0x1 |
| Actual tag | 0x9 | 0xa |

Both x25 addresses end in `0x018` — consistent with a fixed offset within a zone allocation.

## Object Layout (x25)

x25 is a ~0x2000 byte ANE object (engine descriptor or device info). It's returned from an inner function called at kext+0x7f6fc via stack output parameter.

### Field accesses found in crash function:

| Offset | Type | Purpose |
|--------|------|---------|
| +0xa0 | ptr → sub-object | **CORRUPTED** — points to pipe/ring descriptor A |
| +0xb0 | ptr → sub-object | OK — points to pipe/ring descriptor B |
| +0x198 | u64 | Accumulator / base offset |
| +0x1f60 | ptr | Secondary base pointer |
| +0x1f70 | ptr | Pipe array for engine 1 |
| +0x1fb8 | ptr | Pipe array for engine 2 |
| +0x1fec | u32 | Pipe count |
| +0x1ff0 | ptr | Pipe array base |

## Corruption Pattern

The DMA OOB write from the Terminus exploit overwrites **exactly the pointer at x25+0xa0** (8 bytes). The adjacent pointer at x25+0xb0 (16 bytes later) is NOT corrupted.

The corrupted value varies between runs (tags 0x9, 0xa) because the OOB write places HWX model data bytes at this offset, overwriting the top byte of the pointer and changing its MTE allocation tag.

## Code Flow to Crash

```
kext+0x7fae0: ldr w9, [x25, #0x1fec]      ; pipe count
kext+0x7fae4: cbz w9, kext+0x7fc04         ; if 0 → skip loop
              ... pipe iteration loop ...
kext+0x7fc04: mov x8, #0                   ; (from cbz skip)
kext+0x7fc08: ldr x10, [x25, #0x198]       ; base offset
kext+0x7fc0c: ldr x9, [x25, #0x1f60]       ; secondary base
kext+0x7fc10: add x10, x10, x9
kext+0x7fc14: add x10, x10, x8
kext+0x7fc18: str x10, [x25, #0x1a0]
kext+0x7fc1c: lsr x11, x10, #23            ; high bits check
kext+0x7fc20: cbz x11, kext+0x7fcb8        ; if 0 → SKIP crash block!
              ...
kext+0x7fc68: ldr x12, [x25, #0xb0]        ; load OK ptr
kext+0x7fc6c: ldr x12, [x12, #0x70]        ; deref OK
kext+0x7fc70: ldr x13, [x25, #0xa0]        ; load CORRUPTED ptr
kext+0x7fc74: ldr x13, [x13, #0x70]        ; *** MTE TAG FAULT ***
```

## Why P_WEXIT Failed

The P_WEXIT fix writes `P_WEXIT | P_LTRACED` to aned's proc→p_flag. This fails because:

1. **Timing**: The ANE hardware fires a completion interrupt immediately after the DMA model load. aned's IOKit workloop thread processes this within microseconds. The socket carrier setup (required for kwrite) takes much longer. By the time we have KRW, **aned is already in-kernel executing the crash function**.

2. **P_WEXIT semantics**: P_WEXIT is checked when returning to userspace or delivering signals. It does NOT stop a thread that's already running in kernel mode. aned's workloop thread is in-kernel processing the IOKit callback when it hits the corrupted pointer.

3. **Possible allproc walk failure**: If `proc_find_by_name("aned")` fails (empty allproc, or head-of-list issue from read model), the kwrite never executes.

## Fix Approaches

### Approach A: Fix the corrupted data (BEST)

After KRW is established, before ANY ANE backend release:

1. Find x25 (the ANE engine object) via IOKit registry traversal:
   - From `gConn` (io_connect_t) → IOUserClient kernel object → provider → ANE IOService
   - Walk the ANE IOService's internal fields to find the engine descriptor at x25
   
2. Read the corrupted pointer at `x25 + 0xa0`
3. Read the correct pointer at `x25 + 0xb0` (which works fine)
4. Derive the correct MTE tag for x25+0xa0's target (from the allocation granule tag)
5. kwrite the fixed pointer back to `x25 + 0xa0`

**Challenge**: Finding x25's kernel address. Need IOKit registry code to walk from IOService to internal structures.

### Approach B: Skip the crash code path via kwrite

Instead of fixing the pointer, prevent the code from reaching it:

1. Find x25 (same IOKit walk as above)
2. kwrite32(x25 + 0x1fec, 0) — zero the pipe count → cbz at kext+0x7fae4 skips the entire loop
3. OR: kwrite64(x25 + 0x198, 0) AND kwrite64(x25 + 0x1f60, 0) — zeros the accumulator so x11 = (0 >> 23) = 0, and cbz at kext+0x7fc20 skips the crash block

**Risk**: Zeroing these fields may cause other crashes later. The pipe count bypass is safer.

### Approach C: Modify the HWX model (BEST LONG-TERM)

Change the OOB write offset in the Terminus exploit so it doesn't hit x25+0xa0:

- The HWX parser OOB write targets a specific offset from the parsing buffer
- If we shift the write target by 16 bytes (to avoid +0xa0 and +0xa8), the pointer stays intact
- This eliminates the crash entirely without any post-exploit fixup

**Requires**: Understanding the HWX parser's OOB calculation in the exploit code.

### Approach D: Pre-emptive kernel thread suspension

Instead of proc-level P_WEXIT, directly manipulate aned's kernel threads:

1. Find aned's task → thread list
2. For each thread, kwrite to set `thread->state |= TH_WAIT_REPORT | TH_SUSP` and clear the continuation
3. This stops threads at the scheduler level, even in-kernel

**Risk**: Complex, requires accurate thread state offsets. May deadlock the ANE subsystem.

## Recommended Fix Order

1. **Immediate**: Try Approach B (pipe count zeroing) — simplest kwrite fix
2. **Short-term**: Implement Approach A (fix the pointer tag) — most correct
3. **Long-term**: Implement Approach C (HWX model adjustment) — eliminates root cause

## Critical Timing Note

The crash happens in aned's IOKit workloop thread, triggered by ANE hardware interrupt from the exploit's model load. This fires within **microseconds** of the DMA write. Any fix applied AFTER KRW establishment may be too late if aned's workloop is already in-kernel.

However, the fact that KRW succeeds (the user confirms normal KRW operation) suggests there IS a window — the interrupt processing may be deferred if aned's workloop thread is not immediately scheduled. The fix must execute as the VERY FIRST kwrite operation after the socket carrier is established.
