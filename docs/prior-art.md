# Prior Art and References

## Apple MTE / MIE

- [Apple: Memory Integrity Enforcement blog](https://security.apple.com/blog/memory-integrity-enforcement/) — official MIE design overview
- [Apple: Operating System Integrity (Security Guide)](https://support.apple.com/guide/security/sec8b776536b/web) — SPTM, TXM, MIE coverage
- [kaffeindecaf/Apple-MTE-Research](https://github.com/kaffeindecaf/Apple-MTE-Research) — kernelcache MTE instruction analysis, 884 sites in 26.6.1 / 711 in 27.0
- [8ksec: MIE Deep Dive Part 1](https://8ksec.io/?p=26295) — Binary Ninja analysis of MIE kernel internals
- [8ksec: MIE Deep Dive Part 2 (Enabling Apps)](https://8ksec.io/mie-deep-dive-enabling-apps/) — userland MIE opt-in
- [Jamf: ARM MTE / Apple MIE as a Microscope](https://www.jamf.com/blog/arm-mte-apple-mie-memory-safety-ios-kernel-vulnerability-research/) — tag assignment, allocator integration, vulnerability research implications
- [Jonahon Aragon: Memory Tagging Explained](https://jonaharagon.substack.com/p/memory-tagging-explained-why-the) — high-level overview
- [arcbjorn: Apple MIE vs GrapheneOS MTE](https://blog.arcbjorn.com/memory-safety-race) — comparison of implementations

## SPTM / TXM

- [Steffin & Classen: Modern iOS Security — SPTM, TXM, and Exclaves (arXiv 2510.09272)](https://arxiv.org/pdf/2510.09272) — first comprehensive public SPTM/TXM analysis
- [8ksec: SPTM/TXM Part 1](https://www.8ksec.io/sptm-txm-part1-basics/) — basics of SPTM architecture
- [sigreturn: SPTM, TXM and PPL](https://sigreturn.com/blog/sptm-txm-memory-tagging/) — memory tagging interaction
- [dff: Tracing Back to the Source (SPTM Round 3)](https://dff.squarespace.com/blog/sptm3)
- [dff: iOS 17 New Acronyms Round 2](https://dff.squarespace.com/blog/ios-17round2) — early SPTM documentation

## ARM MTE Bypass Research

- [TikTag: Breaking ARM MTE with Speculative Execution (IEEE S&P 2025)](https://arxiv.org/html/2406.08719v1) — speculative tag leak, 95% success in <4s on Cortex cores
- [TikTag GitHub](https://github.com/compsec-snu/tiktag) — PoC code for Pixel 8
- [TikTag slides (Black Hat USA 2024)](https://taesoo.kim/pubs/2024/kim:tiktag-slides.pdf)
- [ARM MTE: The End of Memory Corruption? Not Yet (Hardwear.io 2026)](https://hardwear.io/wp-content/uploads/2026/03/ARM_MTE_Hardwear.io_.pdf) — probabilistic bypass model
- [ARM MTE Performance in Practice (arXiv 2601.11786)](https://arxiv.org/pdf/2601.11786) — overhead analysis
- [Optimized Memory Tagging on AmpereOne (arXiv 2511.17773)](https://arxiv.org/pdf/2511.17773) — tag instruction optimization
- [ARM MTE Whitepaper](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Arm_Memory_Tagging_Extension_Whitepaper.pdf) — official ARM design document

## ANE / DMA Exploits

- [0x36/weightBufs](https://github.com/0x36/weightBufs) — original ANE kernel R/W exploit for iOS 15 / macOS 12
- [Terminus exploit](https://github.com/amania-Jailbreak/Terminus) — ANE-based KRW for iOS 27.0-27.2.1
- [lara-f2 Issue #140](https://github.com/Ping-2o/lara-f2/issues/140) — MTE panic in AppleH16ANEInterface after RemoteCall
- [lara-f2 Issue #101](https://github.com/Ping-2o/lara-f2/issues/101) — MTE tag check fault on sleep/wake

## kcall Primitives

- [Bazad: Designing an Advanced Kernel Function Call on iOS (JOP)](https://bazad.github.io/2018/04/ios-advanced-kernel-call-jop/) — foundational JOP kcall technique
- [Bazad: iOS Kernel PAC One Year Later (Black Hat 2020)](https://bazad.github.io/presentations/BlackHat-USA-2020-iOS_Kernel_PAC_One_Year_Later.pdf) — PAC impact on kcall
- [Jamf: Predator Spyware iOS Kernel Exploitation Engine](https://www.jamf.com/blog/predator-spyware-ios-kernel-exploitation-engine/) — PAC cache + Mach exceptions + thread state kcall
- [Shindan: DarkSword RemoteCall Analysis](https://shindan.io/en/blog/darksword-remotecall-analysis-of-the-thread-manipulation-primitive) — thread manipulation primitive
- [8ksec: DarkSword Kernel Escalation (CVE-2025-43510/43520)](https://www.8ksec.io/darksword-kernel-escalation-cve-2025-43510-43520/) — full chain analysis
- [GitHub: DarkSword Analysis](https://github.com/AntonioCiolino/DarkSword-Analysis) — exception port loop, PAC signing
- [Project Zero: Examining PAC on iPhone XS](https://projectzero.google/2019/02/examining-pointer-authentication-on.html)
- [Project Zero: A Survey of Recent iOS Kernel Exploits](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html) — fake task port era
- [InsideBinary: Why Modern iOS Jailbreaks Ignore PAC](https://insidebinary.com/blog/why-modern-ios-jailbreaks-ignore-pointer-authentication) — data-only trend
- [NDSS 2021: Mach Port-Oriented Programming](https://www.ndss-symposium.org/wp-content/uploads/ndss2021_5B-2_23126_paper.pdf)
- [sigreturn: IOKit Attack Surface](https://sigreturn.com/blog/iokit-attack-surface/) — user clients, external methods

## ARM Architecture References

- [SCTLR_EL1 Register Reference](https://fooptrvoid.github.io/arm-mra-2024-12-sysreg/AArch64-sctlr_el1.html) — TCF/TCF0 bit definitions
- [Linux kernel MTE patches](https://yhbt.net/lore/all/20200421142603.3894-11-catalin.marinas@arm.com/) — synchronous/async fault handling
- [Linux MTE prctl() control](https://lists.infradead.org/pipermail/linux-arm-kernel/2020-June/579803.html) — userspace tag check mode control
- [Android NDK: ARM MTE Guide](https://developer.android.com/ndk/guides/arm-mte) — developer-facing MTE docs

## Apple DART / IOMMU

- [aurora-silicon/linux PR #6420](https://github.com/aurora-silicon/linux/pull/6420) — DART MTP bypass narrowing
- [aurora-silicon/linux PR #3117](https://github.com/aurora-silicon/linux/pull/3117) — DART cache coherency reporting
- [KeenLab: iOS Jailbreak Internals (Black Hat 2018)](https://i.blackhat.com/us-18/Wed-August-8/us-18-Chen-KeenLab-iOS-Jailbreak-Internals-wp.pdf) — DART read-only mapping fix
