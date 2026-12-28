# MTE Bypass Vectors

Each vector assessed for feasibility given: arbitrary kread64/kwrite64, no kcall, no additional ANE model loads, SPTM/TXM active, PAC (arm64e), iOS 27.2.1 on A19 Pro.

---

## Vector 1: PSTATE.TCO Patching

**Concept**: Set the Tag Check Override bit (bit 25) in a kernel thread's saved CPSR/PSTATE to suppress MTE tag checks for that thread.

**What we know**:
- XNU stores thread state in `arm_saved_state64` struct. CPSR is at ~offset 264 (after x0-x28, fp, lr, sp, pc).
- Thread saved state lives in kernel heap memory (XNU_DEFAULT typed pages), not SPTM-protected.
- Hardware sets TCO automatically on exception entry. Kernel clears it selectively.

**Feasibility**: PARTIAL

The saved user PSTATE (in `thread->machine.upcb`) only affects tag checks when the thread returns to EL0 (userspace). The aned MTE panics happen at EL1 (kernel mode). Kernel's live PSTATE.TCO during execution is a CPU register, not in memory.

**Implementation sketch**:
```
1. kread: traverse task->thread list to find aned's threads
2. kread: locate thread->machine.upcb (saved state pointer)
3. kread: read cpsr at upcb + 264
4. kwrite: set bit 25 (TCO) in cpsr
5. Thread resumes with TCO=1 in userspace only
```

**Blocker**: Only suppresses EL0 tag checks. Kernel-mode checks (where the panic occurs) are unaffected.

**Risk**: Medium -- wrong offset corrupts thread state.

---

## Vector 2: SCTLR_EL1.TCF Clearing

**Concept**: Clear TCF bits (41:40) in SCTLR_EL1 to set tag check faults to "no effect" mode (0b00), kernel-wide.

**Feasibility**: NO

**Blockers**:
1. SCTLR_EL1 is a system register (MSR/MRS only), not memory-mapped. kwrite cannot reach it.
2. Apple likely sets SCTLRMASK_EL1.TCF=1 during boot from GL2/SPTM, making TCF read-only from EL1.
3. Per-CPU register -- would need to execute on every core.
4. Even with kcall, ARM CPUs with SCTLRMASK_EL1 set ignore EL1 writes to masked bits.

**Risk**: N/A

---

## Vector 3: Page Table MTE Bit Manipulation

**Concept**: Clear per-page MTE attribute bits in PTEs for DMA target pages.

**What we know**:
- ARM PTEs have attributes controlling MTE per-page (VM_FLAGS_MTE).
- SPTM is the **sole entity** capable of altering page table data.
- XNU cannot map page table pages or modify them directly.
- SPTM validates every mapping request; forged parameters would be rejected.

**Feasibility**: NO

**Blocker**: SPTM absolute protection of page tables. Even arbitrary kwrite cannot reach PTE data -- page table pages are typed `SPTM_PAGE_TABLE` and inaccessible to EL1.

**Risk**: N/A

---

## Vector 4: Tag Storage Write via kwrite

**Concept**: Directly write to MTE tag storage memory to fix tags after DMA corrupts them.

**What we know**:
- Tag storage pages typed `XNU_TAG_STORAGE` (type 30), owned by SPTM domain.
- XNU_TAG_STORAGE is NOT in the set of frame types XNU can map.
- No kernel virtual address mapping exists for tag storage.
- Apple: "SPTM protects the kernel allocator backing store and tag storage... even in the presence of a kernel compromise."

**Feasibility**: NO

**Blockers**:
1. SPTM domain ownership -- XNU cannot retype or map XNU_TAG_STORAGE frames.
2. kwrite operates through kernel VA space; tag storage has no VA mapping.
3. Even knowing physical addresses, can't create a mapping (SPTM validates).
4. Architecturally designed to survive kernel compromise.

**Risk**: N/A

---

## Vector 5: Untagged Memory Region Targeting

**Concept**: Redirect ANE DMA writes to kernel memory regions where MTE tags are not checked.

**What we know**:
- MTE is enabled per-page via VM_FLAGS_MTE/KM_TAG, primarily on zalloc/kalloc_type zones.
- Device memory (MMIO) regions are typically untagged.
- Not all kernel memory zones use MTE.
- OffensiveCon 2026: "attacks on untagged memory would still bypass MTE."
- Surviving 2026 chains "avoided producing an invalid tagged access" using "data-only logic flaws and physical-page state below the tagging layer."

**Feasibility**: MAYBE -- most promising direct bypass

**Potential untagged targets**:
- `kmem_alloc` without KM_TAG flag (if any exist on iOS 27)
- IO-mapped device memory buffers
- Kernel stack memory (may not be tagged -- needs verification)
- Large contiguous allocations (DMA buffers typically not tagged)
- `__DATA` segment global variables (may not be tagged)

**Implementation sketch**:
```
1. kread: enumerate kernel vm_map entries
2. Identify untagged regions: device memory, IO buffers, legacy allocations
3. Find kernel objects in untagged memory that RemoteCall modifies
4. Redirect DMA target addresses to these untagged regions
5. OR: allocate DMA target buffers in an untagged region
```

**Blockers**:
- Over 70 userland processes + kernel run with MTE by default.
- Most kalloc zones are MTE-tagged.
- Physical aperture likely removed on SPTM-era devices (A15+).
- Useful kernel structures (task ports, thread state, credentials) are probably in tagged zones.

**Risk**: High -- requires deep zone/page analysis of the kernelcache.

---

## Vector 6: Speculative Tag Leak (TikTag)

**Concept**: Use TikTag-style speculative execution gadgets to leak MTE tags before DMA writes.

**What we know**:
- TikTag achieves 95% tag recovery in <4s on ARM Cortex cores (Pixel 8).
- Apple's TCE claims to block this: "tag values cannot affect speculative execution."
- No published TikTag demonstration on Apple custom cores.
- ARM acknowledged the issue on Cortex-X2/X3/A510/A520/A710/A715/A720 but not Apple cores.

**Feasibility**: NO

**Blockers**:
1. Apple custom cores have different uarch from Cortex -- speculative oracle may not exist.
2. TCE is specifically designed to prevent tag leaks through speculation.
3. **Even if tags could be leaked**: DMA writes don't just need the right data tag -- they need to UPDATE the tag store alongside the data write. DMA bypasses the CPU's tag update path entirely. Knowing the tag doesn't fix the problem; the DMA write still leaves stale tags.

**Risk**: N/A -- both technically blocked and conceptually misaligned.

---

## Summary

| # | Vector | Feasible | Key Blocker |
|---|--------|----------|-------------|
| 1 | PSTATE.TCO patching | Partial (EL0 only) | Doesn't affect kernel-mode checks |
| 2 | SCTLR_EL1.TCF clearing | No | System register + SCTLRMASK lock |
| 3 | Page table MTE bits | No | SPTM absolute protection |
| 4 | Tag storage write | No | SPTM domain ownership |
| 5 | Untagged memory targeting | Maybe | Need to find useful untagged zones |
| 6 | TikTag speculative leak | No | TCE + doesn't fix DMA tag update |

## Recommended Path

Skip direct MTE bypass. The most viable paths are:

1. **Data-only exploitation** (avoid kcall entirely, decompose into kread/kwrite)
2. **Untagged memory targeting** (redirect DMA to zones without MTE)
3. **Alternative kcall** without additional ANE model loads (see [alternative-kcall.md](alternative-kcall.md))
