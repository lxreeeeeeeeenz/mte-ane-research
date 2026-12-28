# SPTM Dispatch Table — iOS 27.2.1 / T8150

## Architecture

SPTM (Secure Page Table Monitor) runs at GL2 (Guarded Level 2). The kernel at EL1
calls SPTM via Apple's GXF (Guarded eXecution Framework). No SMC or HVC instructions
are used — the dispatch mechanism uses Apple-proprietary guarded level transitions.

**Zero SMC and zero HVC instructions** exist in the kernel's `__TEXT_EXEC`.

## SPTM API Surface (34 exported functions)

### CPU Trace (13 functions)
Debug/profiling infrastructure:
- `sptm_cputrace_get_carveout_addr` / `_size`
- `sptm_cputrace_is_mode_supported`
- `sptm_cputrace_set_base` / `_start` / `_stop`
- `sptm_cputrace_va_init` / `_deinit` / `_set_base` / `_start` / `_stop`
- `sptm_cputrace_va_frame_lock` / `_unlock`

### Gen3 DART (18 functions)
DMA Address Relocation Table — controls DMA address translation:
- **`sptm_gen3dart_init`**: Initialize a DART instance
- **`sptm_gen3dart_map` / `_map_table`**: Map pages for DMA access
- **`sptm_gen3dart_unmap` / `_unmap_table`**: Remove DMA mappings
- **`sptm_gen3dart_enable_translation` / `_disable_translation`**: Toggle DART
- **`sptm_gen3dart_query_tlb`**: Query DART TLB state
- **`sptm_gen3dart_test_translation`**: Test a translation
- `sptm_gen3dart_powerup` / `_powerdown`
- `sptm_gen3dart_clamp_tlimits`
- `sptm_gen3dart_set_smmu_window` / `_read_smmu_stt_index`
- `sptm_gen3dart_clear_err` / `_exception` / `_all_interrupts` / `_perf_interrupts`

### Core SPTM (3 functions)
- **`sptm_retype`**: Change the type of a physical page (data↔page-table↔tag-storage)
- **`sptm_update_cache_attr_ops_collect`**: Update cache attributes
- Internally referenced: `sptm_init`, `sptm_stability_hacks`

## TXM (Trusted Execution Monitor)

Only 3 TXM-related symbols found:
- `txm_bootstrap` / `txm_complete` / `txm_code_signing_lck_grp`

TXM handles code signing validation — fewer entry points than SPTM.

## MTE-Related Kernel Infrastructure

Kernel strings referencing MTE tag storage:
- `mte_tag_storage_count` / `mte_tag_storage_discarded`
- `mte_tag_storage_inactive_target`
- `mte_fill` — fill tags for a memory range
- `mte_compress.c` — tag storage compression
- `tag_storage_total` / `_free` / `_empty` / `_unmanaged`
- `tag_storage_tags_user` / `_mixed` / `_kernel`
- `tag_storage_active_0..3` / `_active_kernel`
- `tag_storage_untaggable_0..2` / `_activating`
- `tag_storage_compressed`

## Security-Relevant Findings

### No SMC/HVC dispatch
SPTM is unreachable from EL1 via standard ARM exception mechanisms.
Apple's GXF uses a proprietary instruction (not in public ARM ISA)
to transition between guarded levels. This makes SPTM calls unforgeable
from a corrupted kernel — you can't fake a GENTER instruction with ROP/JOP.

### DART as attack surface
The `sptm_gen3dart_*` functions are the SPTM interface for DMA protection.
If an attacker can call `sptm_gen3dart_disable_translation`, they could
bypass DART's DMA isolation. However, these calls go through SPTM which
validates the caller is an authorized kernel context.

### sptm_retype is the page type gate
All page type transitions (including tag storage pages) go through
`sptm_retype`. This prevents the kernel from repurposing tag storage
as normal memory or vice versa. A compromised kernel cannot change
page types without SPTM approval.

### Tag storage is SPTM-managed
MTE tag RAM is stored in dedicated "tag storage" pages managed by SPTM.
The kernel can read/write tags via STG/STZG instructions (which go through
normal page table access), but the tag storage pages themselves cannot be
remapped or retyped without SPTM's `sptm_retype`.

## Implications for MTE Bypass

1. **Cannot disable MTE globally**: SCTLR_EL1.TCF is SPTM-controlled
2. **Cannot retype tag storage**: `sptm_retype` validates transitions
3. **Cannot forge SPTM calls**: GXF prevents EL1 from calling SPTM arbitrarily
4. **CAN use TCO locally**: PSTATE.TCO is per-thread and user-accessible
5. **CAN use kcall for tag operations**: STG/STZG at EL1 work normally
6. **CAN avoid DMA corruption fallout**: Retain ANE backend (v3 fix)
