# TODO — MTE Bypass Research

## Immediate (Mac session)

- [x] Disassemble `machine_thread_set_state` from iOS 27.2.1 kernelcache
  - **DONE**: PAC validator at 0xadb3a40 checks machine.flags bit 0
  - When JOP disabled: all PAC signing/verification SKIPPED
  - Exception port kcall confirmed viable via kwrite alone
  - See docs/thread-set-state-analysis.md

- [x] Build lara-f2 on Mac and verify existing features compile
  - Device build (arm64e) succeeds
  - Simulator build blocked by device-only exploit libraries

- [x] Create `mte-research` branch on lara-f2 with test harness
  - Branch pushed with mte_experiments.{h,m}
  - Zone enumeration, untagged scanner, TCO/TCF, kcall test stubs
  - Compiles successfully, needs offset config and device testing

## Device testing (validated externally)

- [x] RemoteCall on MTE hardware validated by Eld3rly's fork (v2.0.1 through v2.2.0)
  - Root cause: `KRWIsApertureAddress()` 56-bit mask broke 42-bit aperture pointers
  - Fix: correct wide-VA pointer masking + tagged target memory access repair
  - Socket carrier setup works after skipping broken ANE port scan on MTE hardware
  - Integration PR: [Ping-2o/lara-f2#297](https://github.com/Ping-2o/lara-f2/pull/297)
- [ ] Run lara-f2 mte-research branch on iPhone 17 Pro Max
  - ~~Verify Terminus socket carrier establishes kread/kwrite~~ (confirmed by Eld3rly)
  - Test RemoteCall session with JOP disable flag
  - Run mte_test_exception_kcall() 
  - Verify machine_flags offset on 27.2.1 (disassembly shows +0x100 from TPIDR_EL1)

## Medium term

- [x] Search kernelcache for PAC signing gadgets (fallback if JOP disable is hardened)
  - 397 sign+RET gadgets found, all on x16/x17 (arm64e convention)
  - 151 PACIB, 36 PACDB, 8 PACIA, 1 PACIZA — backup plan documented
  - See docs/pac-gadgets.md
- [x] Check CVE-2026-20700 — userland only, patched iOS 26.3+, not useful for kernel kcall
- [x] Audit all lara-f2 features: kcall vs kwrite-only (see docs/feature-audit.md)
- [x] Exception port kcall confirmed viable — JOP disable flag bypasses PAC
- [x] Verify machine.flags offset: lara-f2 dynamic resolution matches kernelcache +0x100
  - See docs/machine-flags-offset.md

## Research gaps (partially resolved)

- [ ] Identify which kernel allocator zones are NOT MTE-tagged on iOS 27.2.1
  - Needs device test with mte_enumerate_zones()
- [ ] Determine if kernel stack pages are MTE-tagged
  - Unconfirmed — heap (kalloc) is confirmed tagged
- [ ] Check whether `kmem_alloc` (non-kalloc) buffers are tagged
  - Likely tagged by design, unconfirmed specifically
- [x] Verify physical aperture status on A19
  - SPTM-mediated, effectively unusable from EL1
- [x] Check SCTLRMASK_EL1 state on A19
  - TCF bits highly likely locked by SPTM (GL2 sole authority)

## Completed research docs

- [x] Add docs/terminus.md
- [x] Correct attribution across docs
- [x] Push kernelcache disassembly findings (docs/thread-set-state-analysis.md)
- [x] Update alternative-kcall.md with confirmed thread_set_state analysis
- [x] Add docs/mte-deep-research.md with SPTM/tagging/bypass findings
- [x] Add docs/mte-research-survey.md — TikTag, Calif MIE bypass, EMTE architecture
- [x] Add docs/feature-audit.md — full lara-f2 feature categorization
- [x] Add docs/socket-carrier-mte-safety.md — carrier is MTE-safe via preserve_ptr + PTOV
- [x] Add docs/tco-analysis.md — 291 TCO disable in kernel, 0 in ANE, CPSR mask blocks TCO
- [x] Add docs/sptm-dispatch-table.md — 34 SPTM APIs, GXF dispatch, no SMC/HVC
- [x] Add docs/exception-return-architecture.md — single ERET in entire kernelcache
- [x] Add docs/escalation-targets.md — post-exploit targets: AMFI, proc_ro, sandbox, ports
- [x] Update bypass-vectors.md with vectors 8 (TCO gadget) and 9 (ANE retention)
- [ ] Update bypass-vectors.md with zone scan results (needs device)

## Key architectural findings

- **Single ERET**: Entire 75MB kernelcache has exactly 1 ERET instruction.
  All exception returns go through SPTM (GL2). SPTM controls PSTATE restoration.
- **No SMC/HVC**: SPTM uses Apple GXF, not standard ARM exception-based dispatch.
- **MTE Tag Storage**: Pages have state machine (ACTIVE/INACTIVE/DISABLED/PINNED).
  `sptm_retype` gates all type transitions. Kernel cannot retype without SPTM.
- **FEAT_MTE4**: A19 Pro supports MTE revision 4 with async, store-only,
  canonical tags, and no-address-tags modes.
- **VM_WIMG_MTE**: Cache attribute type for MTE-tagged memory regions.
  `pmap_sptm_update_cache_attr_ops_collect` is the SPTM bridge for changes.
- **DART/SPTM**: Gen3 DART managed entirely by SPTM (18 sptm_gen3dart_* APIs).
  Kernel cannot directly manipulate DART mappings.
- **AMFI trust cache**: `_load_trust_cache` / `_unload_trust_cache` are
  internal functions — potential kcall target for unsigned code trust.
