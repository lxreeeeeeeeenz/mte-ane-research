# Apple MTE Implementation on A19/A19 Pro (T8150)

## Memory Integrity Enforcement (MIE)

Apple's MIE is not plain ARM MTE. It combines three components:

1. **Secure memory allocators** (kalloc_type, xzone malloc, libpas)
2. **Enhanced MTE (EMTE)** in synchronous mode
3. **Tag Confidentiality Enforcement (TCE)** policies

Source: [Apple Security Research Blog](https://security.apple.com/blog/memory-integrity-enforcement/)

## Synchronous EMTE Only

Apple explicitly rejects asynchronous MTE mode. From Apple's blog: MIE uses "strictly synchronous, on by default, and working continuously" checking. Async mode leaves a "race window open for attackers."

This means every tag check failure is an immediate, precise exception -- no deferred reporting, no TFSRE accumulation. The panic at `ESR 0x96000011` confirms synchronous fault delivery.

## Tag Storage

- Tag storage consumes ~1/32 of DRAM (~3% overhead)
- Located at high physical addresses
- Protected by SPTM as page type `XNU_TAG_STORAGE` (type 30 in SPTM frame type table)
- Owned by the SPTM domain, not the XNU domain
- XNU cannot map, retype, or directly access tag storage pages

Source: [kaffeindecaf/Apple-MTE-Research](https://github.com/kaffeindecaf/Apple-MTE-Research), Apple Security Guide

SPTM protection survives kernel compromise by design: "The Secure Page Table Monitor protects the kernel allocator backing store and tag storage."

## Tag Assignment

- Allocator selects random 4-bit tag (0-15) for new allocations
- Tags written to Tag RAM for every 16-byte granule in the allocation
- On free, a *different* tag is written (stale pointer detection)
- Neighboring allocations get different tags (buffer overflow detection)
- Tag selection uses a frequently re-seeded PRNG
- EMTE-aware allocators: `kalloc_type` (generic kernel), `zalloc` (fixed-size zones), `xzone malloc` (userland)

Source: [Jamf MTE Research](https://www.jamf.com/blog/arm-mte-apple-mie-memory-safety-ios-kernel-vulnerability-research/), Apple Security Blog

## Coverage

- Kernel: fully MTE-enforced
- Over 70 userland processes at launch (including system daemons)
- Third-party apps: opt-in via Xcode Enhanced Security
- Kernel accesses on behalf of userspace follow the same tag-checking rules

## Tag Confidentiality Enforcement (TCE)

Specific countermeasures against speculative tag leaks:

1. **Tag checks cannot influence speculative execution** -- Apple custom cores suppress speculative oracles that TikTag/StickyTags exploit on Cortex cores
2. **Tag selection PRNG** -- frequently re-seeded, not predictable
3. **Spectre V1 mitigation** -- type-segregation limits leak reach (attackers "need 25+ V1 sequences for >95% exploitability")

Apple explicitly contrasts their design with Google Pixel's MTE implementation, citing TikTag and StickyTags as attacks their design prevents.

## SPTM Architecture

- Runs at GL2 (Guardian Level 2), above the kernel at EL1
- Sole entity capable of altering page table data
- Supported on A15+ and M2+ (replaces PPL)
- Manages frame types: each physical page has an SPTM-enforced type
- XNU can only map a restricted subset of frame types (XNU_DEFAULT, SK_SHARED_RW/RO)
- XNU_TAG_STORAGE, SPTM_PAGE_TABLE, XNU_CODE are SPTM-protected

Source: [Steffin & Classen, arXiv 2510.09272](https://arxiv.org/pdf/2510.09272), Apple Security Guide

## TXM (Trusted Execution Monitor)

- Runs at GL0 in its own SPTM domain
- Handles code signing and entitlement enforcement
- XNU reaches TXM through SPTM (GENTER dispatch)
- Prevents code injection and unsigned execution

## SCTLR_EL1 and TCF Bits

- TCF (bits 41:40): EL1 tag check fault mode (00=no effect, 01=sync, 10=async, 11=asymmetric)
- TCF0 (bits 39:38): EL0 tag check fault mode
- Apple likely uses SCTLRMASK_EL1 (from GL2/SPTM) to lock TCF bits, preventing EL1 from disabling MTE
- These are system registers (MSR/MRS only), not memory-mapped -- kwrite cannot reach them

## ARM MTE Tag Granule

- 16-byte granules, each with a 4-bit allocation tag
- Address tag in pointer bits 59:56 (top-byte pointer tagging)
- Instructions: IRG (random tag), STG/STZG/ST2G/STZ2G (store tag), LDG (load tag), ADDG/SUBG (arithmetic)
- DC GVA/GZVA: tag entire cache lines

## DMA and MTE

**The fundamental problem**: DMA writes through the ANE's DART (Device Address Resolution Table) bypass the CPU's tag update mechanism entirely. DMA operates at the physical address level and does not go through the CPU's load/store unit. The DART is not MTE-aware -- it translates device virtual addresses to physical addresses without touching tag storage.

When a DMA write lands on a tagged memory region:
1. Data is written correctly to the physical address
2. The corresponding tag in tag storage is NOT updated
3. The existing tag reflects the allocator's original assignment
4. Next CPU access to that address checks pointer tag against stale allocation tag
5. Mismatch -> synchronous tag check fault -> kernel panic

This is not a software bug that can be patched. It's a hardware-level gap between the DMA path and the CPU's MTE enforcement path.

## Kernelcache Stats (iOS 27.2.1, 24B156, iPhone18,2)

- Decompressed size: 78,512,128 bytes
- CPU type: arm64e (PAC-enabled)
- 314 load commands
- Segments of note:
  - `__TEXT_EXEC`: 49.1 MB (kernel code)
  - `__PRELINK_TEXT`: 14.1 MB (kext code)
  - `__DATA_CONST`: 6.5 MB (read-only data, vtables)
  - `__DATA`: 3.1 MB (writable data)
  - `__DATA_SPTM`: 304 KB (SPTM data structures)
- MTE instructions: ~19,991 total (dominated by 18,777 STGP allocator operations)
- Stripped: nsyms = 0 (no symbol table)
