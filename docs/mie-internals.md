# Apple MIE (Memory Integrity Enforcement) Internals

Compiled from kernelcache RE, CVE analysis, and community research.

## Architecture Overview

MIE = three-layer system on A19/A19 Pro (iPhone 17/17 Pro):
1. **Type-segregated zone allocator** — objects grouped by type in zones
2. **Enhanced MTE (EMTE / FEAT_MTE4)** — hardware tag checking
3. **Tag Confidentiality Enforcement (TCE)** — anti-speculative tag leaks

Always-on for kernel + 70+ userland processes. Third-party apps opt-in via Xcode entitlement.

## EMTE vs Standard MTE

| Feature | Standard MTE | EMTE (FEAT_MTE4) |
|---------|-------------|-------------------|
| Canonical tag checking | No (untagged access skips) | Yes (all accesses checked) |
| Fault reporting | Partial non-address bits | All non-address bits reported |
| Store-only mode | No | Yes (available) |
| Tag confidentiality | No | TCE blocks speculative leaks |

## Tag Assignment

- `kalloc()`: random 4-bit tag (0-15), written to all granules via STG/ST2G
- `kfree()`: writes different tag to tag RAM → dangling pointers mismatch
- 16-byte granule alignment (ARM MTE standard)
- 1/16 (6.25%) collision chance per stale access

## Pointer Format (A19)

```
Bits 63:60  — PAC signature (upper)
Bits 59:56  — MTE tag (4 bits, 0-15)
Bits 55:48  — PAC signature (lower) / TBI
Bits 47:0   — Virtual address
```

For kernel pointers (0xFFFFFE...):
- Tag bits visible in bits 59:56
- PAC in upper bits (stripped by AUTDA/AUTIA)
- MTE tag preserved through PTOV physical aperture

## Read-Only Zones and _zalloc_ro_mut

RO zones (proc_ro, ucred, etc.) are SPTM-protected:
- Pages marked read-only at GL2 (SPTM level)
- Only `_zalloc_ro_mut` can modify them
- _zalloc_ro_mut briefly marks page writable via SPTM, writes, marks RO again
- EMTE tag check passes because the writer uses the authorized tagged pointer

### CVE-2026-28952 (patched in macOS 26.5 / iOS 18.7.9)

Integer overflow in `_zalloc_ro_mut` bounds check:
- Pre-patch: `target + len` wraps without overflow detection
- Wrapped value passes bounds check, writer copies full unwrapped `len`
- Writes spill into neighboring RO-zone slots (e.g. adjacent ucred structs)
- Post-patch: per-CPU bounds from TPIDR_EL1, stack-area check removed

### Post-patch behavior (our iOS 27.2.1)

From kernelcache disassembly at kern+0x103da8:
```
PACIBSP
MRS xN, TPIDR_EL1
LDR xM, [xN, #0x1c0]      ; per-CPU RO zone bounds
AUTDA                        ; verify zone descriptor pointer
STZG x, [target]            ; store + zero tag (clear on new data)
STZG x, [target+16]
BL panic (on failure)
BL kern+0xfffff34dc (commit/flush)
```

Per-CPU sub-zones: each CPU has its own partition of the RO zone.
The TPIDR_EL1+0x1c0 slot holds the per-CPU zone metadata.

## Zone IDs (iOS 27.2.1 / 24B156)

| Zone ID | Value | Purpose |
|---------|-------|---------|
| ZONE_ID_PROC_RO | 0x26 (38) | proc_ro structure modifications |
| Alloc zone A | 0x21 (33) | credential allocation (_zalloc_ro) |
| Alloc zone B | 0x24 (36) | label/struct allocation (_zalloc_ro) |

## SPTM Protection Model

- SPTM runs at GL2 (Guarded eXecution Framework)
- Controls page table modifications
- Controls tag storage access
- 34 dispatch table functions (see sptm-dispatch-table.md)
- _zalloc_ro_mut is the ONLY authorized writer for RO zones
- SPTM is unreachable from EL1 — no SMC/HVC, only GXF transitions

## MIE vs Our Exploit Chain

### What MIE blocks:
- Direct kwrite to RO zones (tag mismatch → sync fault)
- Dangling pointer reuse (freed tag differs)
- Speculative tag leaks (TCE)
- Unauthorized page table modifications (SPTM)

### What MIE does NOT block:
- PTOV physical aperture reads/writes (socket carrier)
  - PTOV preserves tags — legitimate access path
- _zalloc_ro_mut kcall (authorized writer, correct tags)
- Data-only sandbox extension patching (non-RO zone)
- Logical bugs / same-zone type confusion
- Info leaks without corruption

### Our safe path:
1. Socket carrier KRW: PTOV-mapped, MTE-safe, no tag violations
2. _zalloc_ro_mut kcall: authorized writer path, SPTM allows it
3. Sandbox extension patching: extensions are in writable heap, not RO zone

## TCO (Tag Check Override) in Kernel

From tco-analysis.md:
- 291 `MSR TCO, #1` (disable tag checking) in kernel __TEXT_EXEC
- 309 `MSR TCO, #0` (re-enable) — slightly more re-enables than disables
- Used in memcpy, copyin/copyout, and specific critical sections
- TCO-based bypass: would need kcall to a function that runs with TCO=1

## Speculative Tag Leaks (TikTag)

- TikTag v1/v2: speculative execution + cache side channel → tag oracle
- Demonstrated on Pixel 8 (Cortex-X3/A715), 99% hit rate
- NOT demonstrated on Apple silicon — different microarchitecture
- TCE (FEAT_MTE4) designed to prevent this class of attack
- May not apply to A19 at all

## Community Research Sources

- [ironPeak analysis of CVE-2026-28952](https://ironpeak.be/blog/bypassing-apple-mie/)
- [Jamf: MTE as a Microscope](https://www.jamf.com/blog/arm-mte-apple-mie-memory-safety-ios-kernel-vulnerability-research/)
- [Apple MIE announcement](https://security.apple.com/blog/memory-integrity-enforcement)
- [TikTag paper](https://github.com/compsec-snu/tiktag) (IEEE S&P 2025)
- [HiItsMe2117/ios26-kernel-research](https://github.com/HiItsMe2117/ios26-kernel-research) — PAC key derivation
