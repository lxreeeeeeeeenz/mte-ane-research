# MTE/MIE Deep Research — iOS 27.2.1 / A19 Pro

## 1. MTE Bypass Research (post-May 2025)

### TikTag (Seoul National University / Samsung / Georgia Tech, 2024)

Speculative execution side-channel attack that leaks MTE tags with >95% success in <4 seconds.
Two gadgets: TIKTAG-v1 (branch prediction + prefetcher) and TIKTAG-v2 (store-to-load forwarding).
Tested on Pixel 8 (Cortex-A715). **Not applicable to Apple silicon** — Apple uses Enhanced MTE
(FEAT_MTE4/EMTE) with synchronous checking and has deployed Tag Check Extensions (TCE) in A19
that mitigate speculative tag leakage.

- Paper: https://arxiv.org/abs/2406.08719
- Coverage: https://www.securityweek.com/new-tiktag-attack-targets-arm-cpu-security-feature/

### Calif MIE Exploit (May 2026)

First public macOS kernel memory corruption exploit surviving MIE, on M5 hardware (macOS 26.4.1).
Data-only kernel LPE via race condition in kernel memory allocation. Patched in macOS 26.6.

Key detail: the exploit does NOT break MTE tagging directly. It uses a **race condition** to
access memory between free and re-tag, exploiting the window where the tag hasn't been updated.
This is a timing-based bypass, not a tag-leaking or tag-forging technique.

Calif released an MIE exploitation challenge (Black Hat 2026) to benchmark exploit development.

- Blog: https://blog.calif.io/p/first-public-kernel-memory-corruption
- Challenge: https://blog.calif.io/p/apple-mie-exploitation-challenge
- Coverage: https://cyberinsider.com/researchers-claim-the-first-macos-kernel-exploit-on-apple-m5-chips/

### ironPeak "Pardon MIE?" (May 2026)

Speculative analysis of Apple's MIE patch, based on bindiff of iOS 26.4.1 → 26.5. Claims the
fix is two instructions in `zalloc_ro_mut`. **Disputed on Lobsters** as being based on
LLM-interpreted assembly diffing. The actual bypass chain details remain embargoed.

- Post: https://ironpeak.be/blog/bypassing-apple-mie/
- Critique: https://lobste.rs/s/ymgsrp/pardon_mie

### Jamf MTE-as-Microscope (2026)

Jamf Threat Labs used MTE/MIE to discover a previously unknown kernel use-after-free in the
networking subsystem (iOS 26.4, iPhone 17 Pro). MTE caught the tag mismatch synchronously.
Not a bypass — demonstrates MTE working as intended to detect bugs.

- Blog: https://www.jamf.com/blog/arm-mte-apple-mie-memory-safety-ios-kernel-vulnerability-research/

---

## 2. SCTLR_EL1 and TCF Bits on A19

SCTLR_EL1 bits TCF0 (bits 40:38) and TCF1 (bits 38:37) control tag check fault behavior:
- 00 = no effect (tag checks disabled)
- 01 = synchronous exception
- 10 = asynchronous accumulation
- 11 = asymmetric (sync for reads, async for writes)

Apple uses synchronous mode (01) for both EL0 and EL1 on A19 devices.

**SPTM locking**: No public documentation confirms whether SPTM locks the TCF bits via
SCTLRMASK_EL1 or equivalent mechanism. However:

- SPTM runs at GL2 (Guarded Level 2) and is the sole authority for page table and system
  register modifications
- The 2025 SPTM paper states SPTM is the sole entity capable of altering page table data
  (https://arxiv.org/pdf/2510.09272)
- Given SPTM's design philosophy of preventing XNU from modifying security-critical registers,
  it is **highly likely** that TCF bits are locked. EL1 code cannot change them.

**Implication for PSTATE.TCO bypass**: Even if EL0 code could set PSTATE.TCO=1 to suppress
tag checks in userspace, kernel code at EL1 runs with TCO=0 (synchronous checking enforced).
PSTATE.TCO is **not** a viable kernel MTE bypass on A19.

- ARM SCTLR_EL1 reference: https://arm.jonpalmisc.com/latest_sysreg/AArch64-sctlr_el1

---

## 3. Physical Aperture on A19

No source confirms the physical aperture (PTOV mapping / physmap) has been removed on A19.
The evidence is indirect:

- The 2025 SPTM paper speculates SPTM uses the Physical Aperture Table (PAPT) to map
  physical addresses back into virtual memory, but explicitly notes this is speculation
- SPTM controls all virtual-to-physical mappings; XNU cannot create arbitrary physmap entries
- lara-f2 issue #157 references "PTOV aperture VA" acceptance on A18+, suggesting some form
  of physical aperture still exists but is SPTM-mediated

**Assessment**: The physical aperture likely still exists but is fully SPTM-controlled.
Direct physical memory access via raw VA is not possible from EL1 without SPTM cooperation.
This is effectively equivalent to removal for exploitation purposes.

- SPTM paper: https://arxiv.org/pdf/2510.09272
- lara-f2 related: https://github.com/Ping-2o/lara-f2 (commit history)

---

## 4. Kernel Stack Page Tagging

No authoritative source confirms whether kernel stack pages are MTE-tagged on iOS 27.

**What is known:**
- Kernel heap (kalloc zones) is tagged with synchronous EMTE
- zalloc tagging is controlled by `z_tag` bit in `zone_security_flags_t`, which defaults to 1
  except for RO/DATA zones. Since iOS 26.4, replaced by `zone_submap_has_tagging_enabled`
  runtime check
- Thread saved_state lives in XNU_DEFAULT pages (not SPTM-protected, confirmed by our
  kernelcache disassembly — state copier uses SPTM write helpers)

**Speculation**: Kernel stack pages are likely tagged, as Apple's design philosophy is
"all kernel memory tagged by default." However, stack tagging requires careful handling
of frame pointers and return addresses, and no source confirms this for iOS 27.

- 8kSec Part 1: https://8ksec.io/?p=26295
- Starter pack: https://34306.github.io/ios-exploit-starterpack/en/mie-mte/

---

## 5. kmem_alloc Buffer Tagging

8kSec's kernel deep dive mentions `_kmem_alloc_guard_internal` as the function that tags
large allocations with guard pages. This is a single secondary source.

**What is known:**
- kalloc_type zones: tagged (synchronous EMTE, confirmed by multiple sources)
- kmem_alloc (large kernel allocations): **likely tagged** based on the design principle
  that all kernel memory should be tagged, but unconfirmed for iOS 27 specifically
- kmem_alloc returns memory from kernel_map, which uses the same submap infrastructure
  as kalloc — the tagging flag propagates from the submap configuration

**Key for exploitation**: The Terminus socket carrier corrupts an ICMPv6 socket's
`inp_icmp6filt` pointer. This pointer lives in a kalloc zone allocation, which IS tagged.
The exploit works because it corrupts the pointer value (not the allocation itself),
redirecting reads/writes to arbitrary addresses. The tag on the pointer's allocation is
correct; the target addresses are accessed through the socket syscall path which uses
the kernel's standard load/store instructions with tag checking.

- 8kSec: https://www.8ksec.io/mie-deep-dive-kernel/

---

## 6. PAC Signing Gadget Search Techniques

### Known Approaches

**Brandon Azad (Project Zero, 2019-2020)**:
- Demonstrated forging kernel PAC signatures for A keys using arbitrary kread/kwrite
- Found PACIZA-signed gadgets that can be chained for arbitrary calls
- Black Hat 2020 showed brute-force gadgets with PACIZA instructions after AUTIA sequences
- Key insight: a signing gadget must accept attacker-controlled input in the value register
  AND the modifier/context register

**Predator Spyware (Jamf analysis)**:
- Searched JavaScriptCore framework for a 20-byte PACIA instruction sequence
- Used a precomputed 256-entry signing cache for efficiency
- Targeted userland framework, not kernelcache

**Apple PAC Four Years Later (Zec, Black Hat 2023)**:
- Documents Apple's PAC customizations and "Dark Magic" behavior
- Notes cross-EL forging considerations
- Slides: https://i.blackhat.com/BH-US-23/Presentations/US-23-Zec-Apple-PAC-Four-Years-Later.pdf

### Kernelcache Gadget Search Method

For arm64e kernelcaches, search for:
1. `PACIA Xd, Xn` / `PACDA Xd, Xn` instructions where Xd and Xn are caller-controlled
2. Functions that sign a pointer with a value from a structure field (attacker writes via kwrite)
3. `PACIZA Xd` (zero-modifier) variants — easier to exploit but less common in modern kernels
4. Exception handling paths that sign values from user-controlled thread state

**On iOS 27.2.1**: Our kernelcache disassembly found that `machine_thread_set_state` uses
a PAC compute function at `0xad919ec` with specific discriminators per register (PC: 0x77d3,
LR: 0x7481, SP: 0xcbed). These are potential targets if the JOP-disable bypass doesn't work.

- Azad 2019: https://projectzero.google/2019/02/examining-pointer-authentication-on.html
- Azad 2020: https://i.blackhat.com/USA-20/Wednesday/us-20-Azad-iOS-Kernel-PAC-One-Year-Later.pdf
- Jamf Predator: https://www.jamf.com/blog/predator-spyware-ios-kernel-exploitation-engine/

---

## 7. DarkSword CVE-2026-20700

**CVE-2026-20700** is a memory corruption vulnerability in `dyld` (Apple's dynamic linker).
It was used as the PAC bypass stage in the DarkSword exploit chain, disclosed March 2026 by
Google GTIG, iVerify, and Lookout.

### Role in DarkSword Chain

DarkSword is a 6-CVE, 3-zero-day full-chain iOS exploit attributed to state-sponsored actors.
CVE-2026-20700 runs after an initial WebKit memory corruption step and provides:
- TPRO (Thread Permission Register Override) bypass
- PAC bypass
- Arbitrary code execution in the WebContent process

This enables the final kernel privilege escalation through subsequent CVEs.

### Targeted Versions

- iOS 18.4 through 18.7 (DarkSword's operational range)
- **NOT tested/reported on iOS 26.x or 27.x**

### Patch Status

- Patched in iOS 18.7.5 (backport) and iOS 26.3 (February 2026)
- All six DarkSword CVEs patched by iOS 18.7.7 (April 1, 2026)
- CVSS: 8.6 (High)

### Relevance to iOS 27.2.1 Research

The dyld vulnerability targets the userland dynamic linker, not the kernel. It provides
PAC bypass at EL0, not EL1. For kernel kcall on iOS 27.2.1, this is **not directly useful**
because:
1. The bug is patched in iOS 26.3+ and 27.x
2. It operates in userland, not kernel context
3. The JOP-disable flag in `machine_thread_set_state` already provides kernel-level PAC bypass

However, the technique of using dyld structures for PAC bypass may inspire similar searches
in other userland frameworks on 27.2.1.

- CSA analysis: https://labs.cloudsecurityalliance.org/research/csa-research-note-darksword-ios-fullchain-zeroday-multiactor/
- CVE detail: https://cve.socradar.io/cve/CVE-2026-20700
- The Hacker News: https://thehackernews.com/2026/03/darksword-ios-exploit-kit-uses-6-flaws.html
