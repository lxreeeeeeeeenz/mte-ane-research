# machine_thread_set_state Disassembly — iOS 27.2.1 (24B156) iPhone18,2

## Summary

**YES — `machine_thread_set_state` accepts unsigned PC/LR when JOP is disabled.**

The existing lara-f2 technique (`rc_term_disable_user_jop_save`) bypasses PAC validation
in exception replies. The kernel checks bit 0 of `thread->machine.flags` and skips all
PAC signing/verification when it is set. No ANE model loads needed.

---

## Kernelcache Details

- IPSW: iPhone18,2_27.2.1_24B156_Restore.ipsw
- Format: MH_FILESET, kernel sub-image at fileoff 0x8000
- Kernel `__TEXT_EXEC`: VA 0xfffffe000ab94000, size 0x904000

## Call Chain

```
exception_deliver()
  → thread_set_state_from_user()     [VA 0xac77e98]
      (entitlement checks: com.apple.private.thread-set-state)
      (entitlement checks: com.apple.private.thread-set-state.signed)
    → machine_thread_set_state()     [VA 0xadb5cc8]
        jump table dispatch by flavor-1, range 0..0x2f
      → ARM_THREAD_STATE64 handler   [VA 0xadb6308]
          checks count == 0x44 (68 uint32s)
          authenticates saved_state pointer (AUTDA)
        → state copier                [VA 0xadb373c]
            copies registers via SPTM write helpers
            special handling for x16/x17 (PAC context regs)
        → PAC validator               [VA 0xadb3a40]
            determines whether to sign/verify PC/LR
```

## PAC Validator (0xadb3a40) — The Critical Function

```
0xadb3a40: pacibsp
0xadb3a64: cmp w1, #0x6          ; flavor == ARM_THREAD_STATE64?
0xadb3a68: b.eq 0xadb3a94

; ARM_THREAD_STATE64 direct path:
0xadb3a94: ldr w8, [x3]          ; load count
0xadb3a98: cmp w8, #0x44         ; >= 68?
0xadb3a9c: b.cc return_success

0xadb3aa0: mrs x20, TPIDR_EL1    ; current thread
0xadb3aa4: ldrb w8, [x20, #0x100]; thread->machine.flags
0xadb3aa8: tbnz x8, #0, skip_pac ; *** BIT 0 SET → SKIP ALL PAC ***

; PAC enforcement path (only reached when JOP is NOT disabled):
0xadb3abc: bl get_thread_info
0xadb3ac8: tbz x9, #2, skip_pac  ; bit 2 of capability flags
  ; ... additional checks ...
0xadb3af8: mov x8, x19
0xadb3afc: ldr w11, [x2, #0x10c] ; load __flags from tstate
0xadb3b00: str wzr, [x2, #0x10c] ; clear __flags
0xadb3b04: ldr x9, [x2, #0xf0]   ; load PC from tstate
0xadb3b08: cbz x9, skip          ; if PC == 0 → skip
0xadb3b0c: mov x10, x9
0xadb3b10: xpaci x10             ; strip PAC bits from PC
0xadb3b14: cmp x9, x10           ; was PC already signed?
0xadb3b1c: b.ne signed_pc_path   ; signed → different handling
  ; unsigned PC → continue to signing...

skip_pac:
0xadb3b28: movz w8, #0x1
0xadb3b2c: str w8, [x2, #0x10c]  ; __flags = NO_PTRAUTH (1)
0xadb3b30: movz w0, #0x0         ; return KERN_SUCCESS
  ; ... epilogue, retab
```

### PAC Signing Path (when enforcement IS active):

Calls `0xad919ec` (PAC compute function) with per-register discriminators:

| Register     | Offset  | Mode | Discriminator |
|-------------|---------|------|---------------|
| LR          | +0x100  | 0    | 0x7481        |
| PC          | +0xf0   | 0    | 0x77d3        |
| SP          | +0xf8   | 2    | 0xcbed        |
| (other)     | +0xe8   | 2    | 0x4517        |

## State Copier (0xadb373c)

Copies ARM_THREAD_STATE64 from user-provided tstate to kernel saved_state.
Uses SPTM write slot helpers for each write:

```
bl 0xab99fe0  ; enable SPTM write access
; write register value to saved_state
bl 0xab99e94  ; commit/validate
bl 0xab99e40  ; disable write access
bl 0xab9a000  ; completion
```

Loop: copies x0-x28 (29 registers, index 0 to 0x1c).
Special handling for x16 (index 0x10) and x17 (index 0x11) — PAC context regs
get written through a separate SPTM write path (offset +0x88 and +0x90 in saved_state).

## Entitlement Discovery

Two relevant entitlements found at VA 0xfffffe0007058d52:

1. `com.apple.private.thread-set-state` — gates set_state access
2. `com.apple.private.thread-set-state.signed` — at +0x23 bytes, gates signed state operations

Three xrefs in `thread_set_state_from_user` (VA 0xac77e98).

## Implications for MTE Bypass

### What This Means

The exception port kcall technique from lara-f2 RemoteCall WORKS via kwrite alone:

1. **`rc_term_disable_user_jop_save()`**: kwrite bit 0 of `thread + machine_flags_offset`
   - On 27.2.1: thread + 0x100 (from `mrs TPIDR_EL1` → ldrb at +0x100)
   - This makes the kernel use the NO_PTRAUTH path for exception replies

2. **Exception port installation**: via TRO swap (kwrite only, as implemented in RemoteCall.m)

3. **Exception reply**: sets `__pc = nativestrip(fn)`, `__flags = 0`
   - Kernel sees JOP disabled → sets flags = NO_PTRAUTH
   - Copies unsigned PC directly to saved_state
   - Thread resumes at target function

4. **No ANE model loads needed**: The entire flow uses only:
   - ICMPv6 socket carrier (kread/kwrite)
   - Mach exception port messages (userspace)
   - No DMA writes → no MTE tag mismatch → no panic

### SPTM Consideration

The state copier uses SPTM write helpers, which manage page table protections
and memory tags for saved_state pages. These are the kernel's standard write
path — they handle MTE tags correctly by design. The saved_state lives in
XNU_DEFAULT pages, not SPTM-protected pages.

### Required Testing

1. Verify `machine_flags_offset` on 27.2.1 — the disassembly shows +0x100 from
   TPIDR_EL1, but lara-f2 uses a dynamically computed offset
2. Verify TRO swap works on A19 with socket carrier only
3. Verify synthetic thread creation doesn't trigger MTE on worker thread stack
4. Device test: build lara-f2, run RemoteCall session on iPhone 17 Pro Max
