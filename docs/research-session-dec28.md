# Research Session — December 28, 2026

## Summary of Findings

### 1. CVE-2026-28952: _zalloc_ro_mut Integer Overflow (PATCHED)

The first public MIE bypass used an integer overflow in `_zalloc_ro_mut`
bounds check. On pre-patch kernels (macOS 26.4.1), `target + len` wraps
without overflow detection, allowing writes into neighboring RO-zone slots.

**Post-patch (our iOS 27.2.1)**: Per-CPU bounds from TPIDR_EL1+0x1c0,
overflow-safe arithmetic. Our kcall approach through the authorized function
still works — this only blocks the overflow trick.

Source: [ironPeak analysis](https://ironpeak.be/blog/bypassing-apple-mie/)

### 2. Zone ID Mapping (COMPLETE)

Disassembled all 8 callers of `_zalloc_ro_mut` in the kernelcache:

| Zone ID | Purpose |
|---------|---------|
| 0x25 (37) | ucred RO zone? (multi-zone updater, 1st call) |
| 0x26 (38) | **ZONE_ID_PROC_RO** (confirmed: 3 single callers + multi-zone) |
| 0x27 (39) | task_ro? (multi-zone updater, 3rd call) |

Allocator zones: 0x21 (33), 0x24 (36) used with _zalloc_ro at kern+0x104050.

### 3. Function Boundaries (from LC_FUNCTION_STARTS)

21,843 kernel functions decoded. Key findings:
- _zalloc_ro_mut: kern+0x103da8, exactly 504 bytes
- _zalloc_ro: kern+0x104050, 596 bytes
- Multi-zone updater: kern+0x621e90, 2032 bytes (calls _zalloc_ro_mut 3x)
- 49 functions in credential region (kern+0x61e000-0x624000)
- 38 functions in zalloc_ro region (kern+0x103000-0x106000)

### 4. LINKEDIT Symbol Names (string table intact, symtab empty)

Found function names in LINKEDIT despite stripped kernelcache:
- `_load_trust_cache` — trust cache injection for code signing bypass
- `_load_trust_cache_with_type` — variant with type parameter
- `_kauth_cred_proc_ref` — process credential reference
- `_kauth_cred_issuser` — superuser check
- `_kauth_cred_label_update` — MAC label update on credential
- `_kauth_proc_label_update` — MAC label update on proc
- `_mac_label_set` / `_mac_label_get` — direct MAC label access
- `_zalloc_ro_mut_atomic` — atomic variant of RO zone modify
- `_proc_set_sandbox_info_callbacks` — sandbox callback manipulation
- `_pmap_lookup_in_loaded_trust_caches` — trust cache query

### 5. MIE Architecture (EMTE + TCE)

From Jamf and ironPeak analysis:
- EMTE = FEAT_MTE4: canonical tag checking, enhanced fault reporting, store-only mode
- TCE: Tag Confidentiality Enforcement blocks speculative tag leaks
- Random 4-bit tag per allocation (0-15), different tag on free
- 1/16 (6.25%) collision probability per stale access
- Always-on for kernel + 70+ userland processes on A19

### 6. Per-CPU Sub-Zone Affinity

_zalloc_ro_mut validates target element is in calling CPU's partition.
Post-CVE-2026-28952, per-CPU bounds stored at TPIDR_EL1+0x1c0.

**Mitigation**: `thread_policy_set(THREAD_AFFINITY_POLICY)` has no sandbox
check in this kernelcache — can pin kcall thread to target CPU from sandbox.

### 7. ucred Struct Layout

From ObjC type encoding: `{ucred=^{ucred_rw}^vQ{posix_cred=IIISS[16I]IIIi}^{label}{au_session=...}}`
- ucred_rw pointer (mutable companion)
- void pointer
- uint64
- **posix_cred (INLINE)**: uid, effective_uid, groups[16], etc.
- label pointer (MAC labels / sandbox)
- au_session (audit)

**Key insight**: posix_cred is INLINE in ucred, not a separate pointer.
To get root, replace the entire ucred pointer in proc_ro with kernel_task's ucred.

### 8. Upstream lara-f2 Sandbox Chain (confirmed)

The upstream already has full sandbox chain dumping in krw_bridge.m:
```
ucred + 0x78 → cr_label
cr_label + 0x10 → sandbox
sandbox + 0x10 → ext_set
ext_set + bucket*8 → header chain
header + 0x08 → extension
extension + 0x40 → data address
extension + 0x48 → data length
```

Also has VFS probe: rootvnode → namecache walking.
SMR decoding: `sm_dec()` = `lara_profile_preserve_ptr()` (strip PAC, preserve MTE tag).

### 9. Community Research Summary

| Repo/Source | Key Finding | Relevance |
|-------------|-------------|-----------|
| Calif (blog.calif.io) | First MIE bypass: 2 bugs, data-only LPE | CVE-2026-28952 confirmed |
| ironPeak | _zalloc_ro_mut overflow analysis | Zone ID, per-CPU model |
| Jamf | EMTE/MIE architecture | FEAT_MTE4, TCE details |
| TikTag (compsec-snu) | Speculative tag oracle, 99% on Cortex-X3 | NOT tested on Apple silicon |
| ios26-kernel-research | PAC key derivation from rop_pid/jop_pid | B-key from thread+0x1C0 |
| Terminus-16Pro27.2 | A19 validated, 50k reads | Socket carrier works |
| bad_query (forcequitOS) | Userland sandbox escape via containermanagerd | No kernel exploit needed |

### 10. Thread CPU Binding (for kcall affinity)

- `kern.sched_thread_bind_cpu` sysctl exists in kernelcache
- `thread_policy_set` has no sandbox check for THREAD_AFFINITY_POLICY
- `affinity_tag` string found in task struct type encoding
- Can pin kcall thread to match target proc_ro's CPU partition

## Updated Exploit Chain

```
Phase 0: Terminus ANE exploit → socket carrier KRW
Phase 1: v4 fix (pipe count zeroing + ANE release) → prevent aned panic
Phase 2: JOP disable flag → enable RemoteCall kcall
Phase 3a: Data-only sandbox escape (extension path patching)
Phase 3b: OR bad_query userland sandbox escape (no kernel exploit)
Phase 4: Pin thread affinity → ensure correct CPU partition
Phase 5: _zalloc_ro_mut kcall (zone 0x26) → swap ucred to kernel_task's
Phase 6: Root achieved (uid 0)
Phase 7: persistence via launchd RemoteCall + sandbox_extension_issue_mach
Phase 8: (Optional) trust cache injection via _load_trust_cache kcall
```

## Remaining Unknowns

1. v4 IPA device test result (pipe count zeroing + ANE release)
2. RemoteCall stability on MTE hardware after fix
3. Exact _zalloc_ro_mut calling convention (op parameter values)
4. Per-CPU partition assignment for our proc_ro element
5. _load_trust_cache function address (need ADRP cross-reference search)
6. Whether bad_query works on 27.2.1 release (confirmed on 27.0b4-b5 only)
