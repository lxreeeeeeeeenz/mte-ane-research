# PAC Signing Gadget Survey — iOS 27.2.1 (24B156) iPhone18,2

## Summary

No exploitable PAC signing gadgets found in the kernel's `__TEXT_EXEC`.
The JOP disable flag (machine.flags bit 0) makes this a non-issue for kcall.

## Scan Results

Searched kernel `__TEXT_EXEC` (VA 0xfffffe000ab94000, size 0x904000):

| Instruction | Count | Registers | Notes |
|------------|-------|-----------|-------|
| PACIA      | 3062  | x17,x16 or x16,x17 | SPTM pmap signing — not general purpose |
| PACDA      | 1     | x17,x16 at 0xad9b80c | Isolated, in a branch sled |
| PACIZA     | 0     | — | No zero-context signing gadgets |
| PACIZB     | 0     | — | — |
| PACIB      | 0     | — | — |
| PACDB      | 0     | — | — |

## Analysis

### PACIA x17/x16 (3062 occurrences)

All in SPTM pmap-related code. Standard pattern for signing pointers in
protected page tables. These operate on x16/x17 scratch registers with
specific discriminators derived from the calling context. Not useful as
a general signing oracle because:

1. Only sign x16/x17 (scratch regs), not arbitrary values
2. Discriminator in the other register is set by the caller's specific path
3. All are in SPTM helper functions with strict preconditions

### PACDA x17, x16 (1 occurrence)

At VA 0xfffffe000ad9b80c, embedded in what appears to be a branch
dispatch sled (surrounded by unconditional branch instructions).
Not useful — same x16/x17 constraint, isolated context.

### Zero-context (PACIZA/PACIZB)

None found. Apple has eliminated all zero-context signing from the kernel,
which would have been the most useful oracle (sign any value with key A, no
discriminator needed).

## Conclusion

The kernel on iOS 27.2.1 has no easily exploitable PAC signing gadgets.
All signing instructions use the x16/x17 pair with caller-controlled
discriminators in the SPTM pmap layer.

**This is irrelevant for our kcall approach**: the JOP disable flag
(confirmed in [thread-set-state-analysis.md](thread-set-state-analysis.md))
bypasses PAC entirely for exception port kcall. PAC gadgets would only be
needed if that bypass were hardened in a future iOS version.
