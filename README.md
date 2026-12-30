# MTE Bypass Research: Terminus on A19/A19 Pro (T8150)

Research into Memory Tagging Extension bypass vectors for [Terminus](https://github.com/Revealer-team/Terminus)-based kernel exploits on A19 and A19 Pro silicon (iPhone 17 Pro Max / iPhone 18 Pro / iPhone 18 Pro Max), iOS 27.0-27.2.1.

## Key Finding

**Exception port kcall works on MTE hardware without any MTE bypass.**

The kernel's `machine_thread_set_state` PAC validator (VA `0xfffffe000adb3a40` on 24B156) checks `thread->machine.flags` bit 0 (JOP disable). When set via kwrite:

```
ldrb w8, [x20, #0x100]   ; read machine.flags
tbnz x8, #0, skip_pac    ; bit 0 set → skip ALL PAC
...
skip_pac:
str w8, [x2, #0x10c]     ; __flags = NO_PTRAUTH
mov w0, #0x0              ; return KERN_SUCCESS
```

This means:
1. Terminus socket carrier → kread/kwrite (ICMPv6, no tagged memory)
2. kwrite to thread+0x100 → JOP disable (no DMA, no MTE interaction)
3. Exception port handler → kcall with unsigned PC/LR (kernel skips PAC)

No additional ANE model loads needed. No SPTM bypass needed. No MTE bypass needed.

## Problem (solved — integrated upstream)

Terminus provides kernel R/W via an ANE HWX parser OOB write (plane ID > 3 in PlanarMap property 0x581). The initial ANE DMA write establishes a socket carrier — PTOV-mapped socketpair with fake mbuf for KRW that is fully MTE-safe (physical aperture bypasses tag checks).

The problem was **kcall** (arbitrary kernel function calls). RemoteCall's original path loaded additional ANE models for exception-port kcall setup. Each model load triggers DMA writes that bypass the CPU's MTE tag update mechanism, causing tag check fault panics on A18+/A19.

**Solution**: The JOP disable flag at `thread->machine.flags` bit 0 bypasses PAC validation in `machine_thread_set_state`, allowing exception port kcall with only kread/kwrite — no additional ANE model loads needed.

### Root cause identified and fixed

`KRWIsApertureAddress()` masked the address to 56 bits before shifting by 40, leaving only 16 bits to compare against `0xfffffd`. That condition could never match 42-bit physical-aperture pointers (`0xfffffd…` / `0xfXfffd…`), so the socket carrier page-table setup rejected every valid MTE kernel range. [@Eld3rly](https://github.com/Eld3rly) identified and fixed this in their [lara-f2 fork](https://github.com/Eld3rly/lara-f2), along with tagged-pointer normalization in RemoteCall init and a broken ANE port scan skip for MTE hardware.

**Integration status**: [PR #297](https://github.com/Ping-2o/lara-f2/pull/297) open on upstream lara-f2, cherry-picked from Eld3rly's `fix/a19-terminus-socket` branch. Builds on our earlier symptom-level fixes (#212 shmem LRU eviction, #216 resume retry loop break).

## Panic Signature (the problem this solves)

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

PAC signing gadgets: 397 sign+RET gadgets (151 PACIB, 36 PACDB, 8 PACIA, 1 PACIZA).
All on x16/x17 scratch pairs. Useful as backup if JOP disable is ever hardened.

## Feasibility Matrix

| Vector | Feasible? | Blocker |
|--------|-----------|---------|
| **Exception port kcall (JOP disable)** | **YES — CONFIRMED** | **None** |
| Data-only exploitation | Yes (R/W) | Gives kwrite-equivalent ops, not arbitrary function calls |
| PSTATE.TCO patching | Partial | Only suppresses EL0 checks |
| Untagged memory targeting | Maybe | Need to identify untagged zones |
| SCTLR_EL1.TCF clearing | No | System register + SCTLRMASK lock |
| Page table MTE bits | No | SPTM sole authority |
| Tag storage write | No | SPTM domain ownership |
| TikTag speculative leak | No | TCE + doesn't fix DMA tag update |
| PAC gadgets | Backup only | 397 sign+RET gadgets on x16/x17 (1 PACIZA) |

## Feature Audit

| Category | Count | Primitive |
|----------|-------|-----------|
| kcall-dependent (RemoteCall) | ~45 features | exception port kcall |
| kwrite-only (direct memory) | ~40 functions | socket carrier kread/kwrite |
| UI-only (no kernel calls) | ~17 files | userspace only |

All features work on MTE hardware IF the socket carrier survives MIE tag checks.
kwrite-only features via socket carrier, kcall features via JOP-disable exception port path.
See [`docs/socket-carrier-mte.md`](docs/socket-carrier-mte.md) for the carrier survival analysis.

## Structure

- [`docs/thread-set-state-analysis.md`](docs/thread-set-state-analysis.md) — **KEY**: full disassembly of machine_thread_set_state PAC bypass
- [`docs/terminus.md`](docs/terminus.md) — Terminus exploit details, lara-f2 integration
- [`docs/bypass-vectors.md`](docs/bypass-vectors.md) — All vectors with feasibility analysis
- [`docs/alternative-kcall.md`](docs/alternative-kcall.md) — Non-ANE kcall primitives (confirmed)
- [`docs/feature-audit.md`](docs/feature-audit.md) — lara-f2 feature categorization
- [`docs/pac-gadgets.md`](docs/pac-gadgets.md) — PAC signing gadget survey
- [`docs/mte-deep-research.md`](docs/mte-deep-research.md) — SPTM, tagging, bypass research
- [`docs/mte-internals.md`](docs/mte-internals.md) — Apple MTE/MIE implementation on A19
- [`docs/prior-art.md`](docs/prior-art.md) — References and prior research
- [`docs/machine-flags-offset.md`](docs/machine-flags-offset.md) — Thread struct offset verification
- [`docs/mte-research-survey.md`](docs/mte-research-survey.md) — TikTag, Calif MIE bypass, EMTE architecture
- [`docs/socket-carrier-mte.md`](docs/socket-carrier-mte.md) — Socket carrier MTE threat analysis
- [`docs/socket-carrier-mte-safety.md`](docs/socket-carrier-mte-safety.md) — Socket carrier MTE safety (confirmed safe)
- [`docs/dma-corruption-analysis.md`](docs/dma-corruption-analysis.md) — ANE DMA corruption pattern deep analysis
- [`docs/aned-panic-fix.md`](docs/aned-panic-fix.md) — aned panic fix: pipe count zeroing approach
- [`docs/tco-analysis.md`](docs/tco-analysis.md) — PSTATE.TCO analysis
- [`docs/sptm-dispatch-table.md`](docs/sptm-dispatch-table.md) — SPTM dispatch table analysis
- [`docs/escalation-targets.md`](docs/escalation-targets.md) — Post-exploit escalation targets
- [`docs/exception-return-architecture.md`](docs/exception-return-architecture.md) — Exception return architecture
- [`docs/kcall-targets.md`](docs/kcall-targets.md) — kcall target functions and community exploits
- [`docs/sandbox-escape-analysis.md`](docs/sandbox-escape-analysis.md) — Sandbox escape techniques (data-only + kcall)
- [`docs/privilege-escalation-plan.md`](docs/privilege-escalation-plan.md) — Full escalation chain: sandbox escape → root → persistence
- [`docs/mie-internals.md`](docs/mie-internals.md) — Apple MIE architecture: EMTE, TCE, zone IDs, CVE-2026-28952 analysis
- [`docs/zone-id-mapping.md`](docs/zone-id-mapping.md) — Complete RO zone ID mapping from kernelcache disassembly
- [`docs/research-session-dec28.md`](docs/research-session-dec28.md) — Session summary: CVE-2026-28952, zone IDs, EMTE, 21K function map
- [`docs/research-session-dec30.md`](docs/research-session-dec30.md) — Session summary: RemoteCall MTE root cause, Eld3rly integration, PR #297

## aned Panic Fix

The initial DMA OOB write corrupts a pointer at engine_obj+0xa0, causing aned's
workloop to crash on MTE tag mismatch. Three approaches failed before finding the fix:

| Approach | Why it failed |
|----------|---------------|
| SIGSTOP | Sandbox blocks kill() |
| P_WEXIT | aned already in-kernel |
| ANE teardown | Doesn't fix corrupted memory |

**Working fix**: After proc context is established, resolve the IOKit connection
port to find the ANE engine descriptor object, then zero the pipe_count field at
+0x1fec. This makes the kext's workloop handler skip the entire crash block via
`cbz w9, ...` at kext+0x7fae4. See [`docs/aned-panic-fix.md`](docs/aned-panic-fix.md).

## Community Research

- [Eld3rly/lara-f2](https://github.com/Eld3rly/lara-f2):
  Fork with full RemoteCall MTE hardening — terminus runtime refactoring, 42-bit aperture fix,
  wide-VA pointer normalization, socket carrier repair, aned panic mitigation. Credits our
  shmem cache LRU and resume retry work. Integrated via [PR #297](https://github.com/Ping-2o/lara-f2/pull/297).
- [kaffeindecaf/Apple-MTE-Research](https://github.com/kaffeindecaf/Apple-MTE-Research):
  "no published bypass corrupts tagged memory on A19" — surviving chains use data-only
  logic flaws or trusted-writer abuse (CVE-2026-28952, `_zalloc_ro_mut` overflow)
- [ironPeak MIE analysis](https://ironpeak.be/blog/bypassing-apple-mie/):
  `_zalloc_ro_mut` integer overflow (CVE-2026-28952) — the authorized writer's bounds
  check wraps, allowing spill into neighboring ucred slots
- [Jamf MTE research](https://www.jamf.com/blog/arm-mte-apple-mie-memory-safety-ios-kernel-vulnerability-research/):
  MIE on iPhone 17 catches UAF as tag check faults (1/16 collision per attempt)
- Upstream lara-f2 issues #140, #41, #20, #165: same ANE kext+0x7fc74 crash on A19/A20 Pro
- [Terminus-16Pro27.2](https://github.com/6t9vnkg27p-web/Terminus-16Pro27.2):
  iPhone 18 Pro (A19) validated with 50k reads and 2.5k write-and-restore cycles
- [MTEscape (KAIST)](https://github.com/kaist-hacking/MTEscape):
  Linux async MTE race bypass — does NOT apply to Apple's synchronous mode
- [a19_mie (ercihan)](https://github.com/ercihan/a19_mie):
  5-paper TOCTOU tag gen race investigation — all negative results
- [W0lfSword](https://github.com/kaffeindecaf/W0lfSword):
  DarkSword exploit toolkit — A19 explicitly unsupported due to MIE
- [DarkSword (RRR3d)](https://github.com/RRR3d/DarkSword):
  Full exploit chain analysis — sandbox escape via MAC label + launchd tokens
- [FilzaSlop](https://github.com/0xjohnnydev/FilzaSlop):
  Data-only sandbox escape via extension path patching (proc→ucred→cr_label→sandbox)
- [Dopamine PR #1101](https://github.com/opa334/Dopamine/pull/1101):
  Credential race on kauth_cred_alloc stack model — rejected, "not a true PPL bypass"
- [TikTag (compsec-snu)](https://github.com/compsec-snu/tiktag):
  Speculative MTE tag oracle — 99% hit rate on Cortex-X3, NOT demonstrated on Apple silicon
- [ios26-kernel-research](https://github.com/HiItsMe2117/ios26-kernel-research):
  PAC key derivation from rop_pid (thread+0x1C0) and jop_pid (thread+0x1C8)

## Next Steps

1. ~~**Device test** of v4 IPA~~ → **Validated by Eld3rly's fork** (v2.0.4-terminus, builds 140-144)
2. ~~**Test RemoteCall session** with JOP disable flag~~ → **Working** — Eld3rly's fork runs full RemoteCall on iPhone18,x with no `-16`/`-4` errors
3. **Wait for PR #297 merge** on upstream lara-f2, then close symptom-level PRs (#212, #216)
4. **Sandbox escape**: implement data-only extension path patching (Technique 1)
5. ~~**Credential escalation**: resolve zone_id for PROC_RO~~ → **DONE**: ZONE_ID_PROC_RO = 0x26 (38)
6. **Root escalation**: call _zalloc_ro_mut(0x26, proc_ro, ucred_off, op, &kern_ucred, 8)
   - Per-CPU affinity: kcall thread must match target element's CPU partition
7. **HWX model modification** (Approach C): shift DMA OOB write target
8. **MTE zone mapping**: run mte_enumerate_zones() on device

## Constraints

- Terminus socket carrier provides arbitrary kread64/kwrite64 (MTE-safe via PTOV aperture)
- Cannot load additional ANE models without MTE panic on A18+ hardware
- **CAN** do kcall via exception port with JOP disable flag (kwrite only)
- Can patch any kernel data memory (not code, not page tables, not tag storage)
- SPTM/TXM enforce page table integrity, code signing, tag storage protection
- PAC bypassed via JOP disable flag; no gadgets needed
- DMA corruption of ANE objects mitigated by pipe count zeroing (race-dependent)
