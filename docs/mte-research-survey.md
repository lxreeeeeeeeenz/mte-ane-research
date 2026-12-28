# MTE/MIE Bypass Research Survey

Collected December 2026. Covers publicly available research on ARM MTE bypass
and Apple MIE/EMTE from May 2025 onwards.

## 1. TikTag — Speculative MTE Tag Leak (2024-2026)

**Source:** Seoul National University (Kim et al.), IEEE S&P 2025
**Technique:** Speculative execution side-channel leaks MTE tags. Two gadget types
(TikTag-v1 and TikTag-v2) use branch prediction + cache timing to determine whether
a pointer's tag matches the allocation's tag, without triggering a synchronous fault.
**Success rate:** >95% tag recovery in <4 seconds.
**Targets:** Linux kernel, Chrome browser.
**Apple relevance:** Apple's EMTE includes "Tag Confidentiality Enforcement" specifically
to block this class of attack. TCE ensures tag values cannot influence speculative
execution timing. Whether TCE fully defeats TikTag on A19 is unconfirmed by independent
testing.

## 2. Calif / "Pardon MIE" — First Public MIE Bypass (May 2026)

**Source:** Calif research team, blog.calif.io; covered by ironPeak, Tom's Hardware, Schneier
**Target:** macOS 26.4.1 on M5 (MIE-enabled hardware)
**CVE:** CVE-2026-28952 — integer overflow in `_zalloc_ro_mut`
**Technique:** NOT a tag leak or tag confusion. Exploits the authorized writer path:
`_zalloc_ro_mut` is the single kernel function allowed to write MIE's read-only zones.
An unchecked `target + len` integer overflow bypasses the bounds check, spilling a copy
into neighboring `ucred` slots. Sets `cr_uid = 0` → root.
**Key insight:** EMTE tags are correct throughout the exploit. The bug is in argument
validation of the trusted writer, not in pointer corruption. MIE's tag checks never fire.
**Fix:** macOS 26.5 reorders the overflow check, adds per-CPU bounds.
**Implication:** On MIE hardware, exploitation shifts from "corrupt the pointer" to
"abuse the authorized writer." Similar flaws may exist in sibling RO-zone writers.

## 3. Apple MIE/EMTE Architecture (September 2025)

**Source:** Apple Security Research blog
**Key design points:**
- EMTE = synchronous mode only (no async). Mismatch → immediate fault + process kill.
- Covers "key attack surfaces including the kernel" — selective, not universal.
- Applied to "smaller individual allocations within a type bucket."
- Page-level isolation handled by secure allocators (kalloc_type, xzone malloc, libpas).
- SPTM protects allocator backing store AND tag storage pages.
- Tag Confidentiality Enforcement (TCE):
  - Tag values cannot influence speculative execution timing
  - Allocator PRNGs reseeded frequently
  - Spectre V1 mitigation: type segregation limits leaks, attacker needs ~25 V1 sequences for 95% rate
- Kernel accesses on behalf of apps face same tag checks as userspace.

**Gaps:** Apple does not state whether ALL kalloc zones are tagged. The blog describes
EMTE as selective per type bucket. Some allocations (IOMalloc, kmem_alloc large buffers,
kext __DATA) may remain untagged.

## 4. SPTM Status on A18/A19

**Source:** Apple Platform Security Guide, Steffin & Classen (arXiv 2510.09272)
- SPTM replaces PPL on A15+ / M2+
- Sole authority for memory retyping and page table management
- Introduces trust domains separating kernel functions
- Physical aperture: no public confirmation of removal on A19, but SPTM's design
  makes direct physical mapping less relevant (all accesses go through tagged VA)

## 5. SCTLR_EL1.TCF and SCTLRMASK_EL1

**Source:** ARM architecture reference (FEAT_SRMASK)
- SCTLRMASK_EL1 can lock TCF bits (38:37 or 41:40 depending on encoding) as read-only
- If set by firmware/SPTM at boot, kernel cannot change sync→async or disable tag checks
- **Apple status: UNKNOWN.** No public source confirms whether Apple implements FEAT_SRMASK
  or whether TCF bits are locked. Given MIE's sync-only design, it's likely locked to SYNC.
- Testable on device: attempt MSR to SCTLR_EL1 from kernel context (via kcall) and read back.

## 6. Linux Kernel MTE Hardening (February 2026)

**Source:** LKML patch series
- Proposal to optionally hide MTE from EL0 (userspace), exposing only to kernel
- Status: proposed, merge status unknown

## Implications for lara-f2 on MTE Hardware

1. **Socket carrier (ICMPv6 kwrite):** Terminus exploits heap objects via OOB write.
   On MIE hardware, the ANE HWX parser allocation needs a matching tag. If the HWX
   buffer is in a tagged zone, the initial corruption step is at risk. HOWEVER: the
   Calif exploit shows authorized-writer bugs bypass MIE entirely — if Terminus targets
   an untagged zone or uses an authorized-writer path, it survives.

2. **Exception port kcall:** Confirmed viable via JOP disable flag (thread+0x100 bit 0).
   This path does not touch tagged memory — it operates on thread state pages managed
   by SPTM's own write helpers. MIE is irrelevant for the kcall mechanism itself.

3. **kwrite to machine.flags:** The JOP disable flag write targets `thread->machine.flags`.
   Thread structures are likely in a kalloc_type zone. If tagged, the socket carrier's
   kwrite would need the correct tag. The socket carrier writes through `inp_icmp6filt`
   which is in an unrelated zone — the write goes through the socket layer's authorized
   path, not through direct tagged memory access. Needs device verification.

4. **Recommended next steps:**
   - Device test: run mte_experiments.m zone enumeration to map tagged vs untagged zones
   - Device test: verify socket carrier kwrite still works on A19 (tag-transparent?)
   - Device test: attempt TCO toggle and SCTLR_EL1 read via kcall
   - Monitor Calif's full 55-page report when published — may contain reusable techniques
