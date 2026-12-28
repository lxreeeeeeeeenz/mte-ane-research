# MTE Bypass Research: Terminus on A19/A19 Pro (T8150)

Research into Memory Tagging Extension bypass vectors for [Terminus](https://github.com/Revealer-team/Terminus)-based kernel exploits on A19 and A19 Pro silicon (iPhone 17 Pro Max / iPhone 18 Pro / iPhone 18 Pro Max), iOS 27.0-27.2.1.

## Problem

Terminus provides kernel R/W via an ANE HWX parser OOB write (plane ID > 3 in PlanarMap property 0x581). The initial ANE DMA write establishes a socket carrier — ICMPv6 getsockopt/setsockopt-based KRW that is fully MTE-safe.

The problem is **kcall** (arbitrary kernel function calls), not KRW. RemoteCall loads additional ANE models to set up exception-port-based kcall. Each additional model load triggers DMA writes that bypass the CPU's MTE tag update mechanism. When `aned` subsequently accesses DMA-modified memory, the hardware detects tag mismatch and triggers a synchronous tag check fault (`ESR 0x96000011`), causing an unrecoverable kernel panic.

## Panic Signature

```
panic(cpu N): Kernel tag check fault
  ESR: 0x96000011 (synchronous MTE tag check fault)
  FAR: 0xf7fffe29e64d1210 (tag mismatch: 0xf7 vs expected 0xf8)
  Panicked task: pid NNN: aned
  Backtrace: com.apple.driver.AppleH16ANEInterface
```

## Kernelcache Analysis (iOS 27.2.1, build 24B156, iPhone18,2)

Decompressed kernelcache: 78,512,128 bytes (arm64e Mach-O).

MTE instruction count:

| Instruction | Count | Purpose |
|------------|-------|---------|
| STGP (all forms) | 18,777 | Store Allocation Tag Pair |
| LDG | 642 | Load Allocation Tag |
| STZG (all forms) | 685 | Store Tag, Zeroing |
| ADDG | 292 | Add with Tag |
| SUBG | 245 | Subtract with Tag |
| ST2G (all forms) | 119 | Store Two Allocation Tags |
| STG (all forms) | 110 | Store Allocation Tag |
| STZ2G (all forms) | 61 | Store Two Tags, Zeroing |
| IRG | 26 | Insert Random Tag |
| GMI | 1 | Tag Mask Insert |

Notable segments: `__DATA_SPTM` present at fileoff `0x1460000` (304KB), confirming SPTM data structures reside in-kernel.

## Feasibility Matrix

| Vector | Feasible? | Blocker |
|--------|-----------|---------|
| PSTATE.TCO patching | Partial | Only suppresses EL0 checks; kernel-mode panics unaffected |
| SCTLR_EL1.TCF clearing | No | System register, needs kcall; SCTLRMASK locks bits from EL1 |
| Page table MTE bits | No | SPTM sole authority over page tables |
| Tag storage write via kwrite | No | SPTM domain ownership, XNU_TAG_STORAGE unmapped |
| Untagged memory targeting | Maybe | Need to identify untagged zones; most useful data is tagged |
| TikTag speculative tag leak | No | Apple TCE blocks; doesn't fix DMA tag update problem anyway |
| Thread state + exception port kcall | Maybe | PAC on saved PC/LR; depends on `machine_thread_set_state` |
| JOP/ROP chains | No | PAC on all indirect branches |
| IOKit vtable overwrite | No | Double PAC + SPTM read-only vtables |
| Fake task port | No | Dead on iOS 14+ (zone isolation, conversion checks, PAC) |
| Data-only exploitation | Yes (R/W) | Gives kwrite-equivalent ops, not arbitrary function calls |

## Recommended Priority

1. **Data-only exploitation** -- Audit which lara-f2 features truly require kcall vs. which decompose into kread/kwrite over the Terminus socket carrier. VFS-only Font Overwrite proves this works for some features.

2. **Untagged memory targeting** -- Identify kernel memory zones without MTE enforcement on iOS 27.2.1. If additional ANE DMA targets can be redirected to untagged memory, RemoteCall's model loads survive.

3. **Thread state kcall via exception ports** -- If `machine_thread_set_state` on iOS 27.2.1 re-signs arbitrary PC values provided through exception replies, this gives full kcall using only the socket carrier (no additional ANE loads). Needs kernelcache disassembly to verify.

4. **PAC bypass search** -- DarkSword used CVE-2026-20700 (writable dyld structures). Check if similar vectors exist on 27.2.1.

## Structure

- [`docs/terminus.md`](docs/terminus.md) -- Terminus exploit details, lara-f2 integration, MTE interaction
- [`docs/mte-internals.md`](docs/mte-internals.md) -- Apple MTE/MIE implementation on A19
- [`docs/bypass-vectors.md`](docs/bypass-vectors.md) -- Each vector with feasibility, risk, sketch, blockers
- [`docs/prior-art.md`](docs/prior-art.md) -- References and prior research
- [`docs/alternative-kcall.md`](docs/alternative-kcall.md) -- Non-ANE kcall primitives

## Constraints

- Terminus socket carrier provides arbitrary kread64/kwrite64 (no kcall)
- Cannot load additional ANE models without MTE panic on A18+ hardware
- Can patch any kernel data memory (not code, not page tables, not tag storage)
- Runs from EL0, sandbox-escaped
- SPTM/TXM enforce page table integrity, code signing, tag storage protection
- PAC (arm64e) signs all indirect branches and many data pointers
