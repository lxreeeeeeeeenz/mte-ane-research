# PAC Signing Gadget Survey — iOS 27.2.1 (24B156) iPhone18,2

## Summary

397 PAC sign+RET gadgets found in kernel TEXT_EXEC. All operate on x16/x17.
No x0-targeting gadgets. The JOP disable flag makes these unnecessary for kcall,
but they're documented as a fallback if JOP disable is ever hardened.

## Scan Results

Searched all 23,287 PAC-family instructions in kernel `__TEXT_EXEC`
(VA 0xfffffe000ab94000, size 0x904000).

### Sign + RET gadgets (PAC insn within 12 bytes of plain RET)

| Pattern | Count | Key | Usage |
|---------|-------|-----|-------|
| PACIB x16,x17 | 151 | B/insn | Branch target signing |
| PACDB x16,x17 | 36 | B/data | Data pointer signing |
| PACIA x16,x17 | 8 | A/insn | Function pointer signing |
| PACIB x17,x16 | 4 | B/insn | Reversed operands |
| PACDA x16,x17 | 1 | A/data | Data pointer signing |
| PACIZA x16 | 1 | A/insn | Zero-context (simplest) |

### Total instruction counts

| Family | Count |
|--------|-------|
| PACDB | ~14,814 |
| PACIB | ~3,061 |
| PACIA | ~502 |
| PACDA | ~1,937 |
| AUTDA | ~789 |
| XPACI | 163 |
| XPACD | 26 |

## Notable gadgets

**PACIZA x16 → RET** (1 instance): Signs x16 with key A, zero discriminator.
Simplest possible gadget — only need to control x16 via exception state.

**PACIA x16,x17 → RET** at 0xfffffe000add5648 (+7 more):
Could forge key-A instruction pointer signatures. Need x16 (target) and
x17 (discriminator) controlled.

**PACIB x16,x17 → RET** (151 instances): Most abundant. These sign branch
targets with key B, which is what the kernel uses for indirect branches.

## Analysis

All gadgets operate on x16/x17 — the arm64e PAC scratch register pair.
On iOS 27.2.1, Apple has largely eliminated zero-context signing (only 1 PACIZA).
The 151 PACIB gadgets are part of SPTM pmap helpers but could theoretically be
reached if register contents are set up via exception state control.

## Relevance to MTE kcall

**Not needed for current approach**: JOP disable (bit 0 of machine.flags at
thread+0x100) bypasses ALL PAC validation in the exception reply path.
See [thread-set-state-analysis.md](thread-set-state-analysis.md).

These gadgets serve as a **backup plan** if Apple hardens JOP disable in a
future iOS version. In that scenario:
1. Use exception state to load x16 (target addr) and x17 (discriminator)
2. Set PC to a PACIB x16,x17 → RET gadget
3. Read signed value from x16 after the call completes
4. Use the signed pointer in a subsequent kcall
