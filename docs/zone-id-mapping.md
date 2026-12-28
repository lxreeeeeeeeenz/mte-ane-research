# Zone ID Mapping — iOS 27.2.1 (24B156) T8150

Determined by disassembling all callers of _zalloc_ro_mut and _zalloc_ro in
the kernelcache. The kernel has no symbol table (stripped); zone IDs were
extracted from MOV w0, #imm instructions immediately before BL calls.

## Read-Only Zone IDs

| Zone ID | Hex | Likely Name | Evidence |
|---------|-----|-------------|----------|
| 33 | 0x21 | ZONE_ID_UCRED? | _zalloc_ro caller at kern+0x61f2bc (alloc) |
| 36 | 0x24 | ZONE_ID_UCRED_LABEL? | _zalloc_ro caller at kern+0x620f8c (alloc) |
| 37 | 0x25 | ZONE_ID_UCRED_RO? | Multi-update func kern+0x621e90, 1st call |
| 38 | 0x26 | **ZONE_ID_PROC_RO** | 3 single callers + multi-update func, 2nd call |
| 39 | 0x27 | ZONE_ID_TASK_RO? | Multi-update func kern+0x621e90, 3rd call |

## Functions

### _zalloc_ro_mut (kern+0x103da8, VA 0xfffffe000ac97da8)
- Modifies existing RO zone elements
- 8 callers total in kernel TEXT_EXEC
- 3 main callers in credential region (kern+0x61e000-0x622000)
- 5 tail-call trampolines (BL is first insn)
- Has per-CPU bounds check (CVE-2026-28952 fix): TPIDR_EL1+0x1c0
- Uses AUTDA on zone descriptor pointer
- Uses STZG (D960xxxx) for tag-preserving stores
- Calls panic (0xfffffe000adadf00) on bounds violation
- Calls helper (0xfffffe000ac934dc) for commit/flush

### _zalloc_ro (kern+0x104050, VA 0xfffffe000ac98050)
- Allocates new RO zone elements
- Uses zone table at 0xfffffe000b7aa540
- Called with zone_id 0x21 and 0x24

### Multi-zone update (kern+0x621e90)
- 1856 bytes, calls _zalloc_ro_mut 3 times
- Modifies zones 0x25, 0x26, 0x27 in sequence
- Likely proc_set_cred or kauth_cred_proc_update
- Atomically updates ucred + proc_ro + task_ro

### Credential callers
| Function VA | kern offset | Calls to _zalloc_ro_mut | Zone ID |
|-------------|-------------|------------------------|---------|
| 0xfffffe000b1b2ed4 | +0x61eed4 | 1 | 0x26 |
| 0xfffffe000b1b4bd0 | +0x620bd0 | 1 | 0x26 |
| 0xfffffe000b1b5b3c | +0x621b3c | 1 | 0x26 |
| 0xfffffe000b1b5e90 | +0x621e90 | 3 | 0x25, 0x26, 0x27 |

## Zone Metadata

All _zalloc_ro_mut callers pass x3 → 0xfffffe0007eb22b8 (__DATA_CONST).
This is zone metadata / operation descriptor containing PAC-signed pointers.

Data at that address (pre-slide):
```
+0x00: 0x8010b4ac041ae670  (PAC-signed ptr)
+0x08: 0x80104146041ae618  (PAC-signed ptr)
+0x10: 0x80104146041ae48c  (PAC-signed ptr)
+0x18: 0x8040ae56041ae2f8  (PAC-signed ptr)
+0x20: 0x0000000000000000
+0x28: 0x0000000000000000
+0x30: 0x0000000000000020  (size? 0x20 = 32)
+0x38: 0x00200000000a2aaf  (flags?)
```

## Per-CPU Sub-Zone Model

From CVE-2026-28952 analysis and kernelcache disassembly:

1. Each CPU has its own partition of the RO zone
2. Bounds stored at TPIDR_EL1 + 0x1c0 (per-CPU data)
3. _zalloc_ro_mut validates target element is within CPU's partition
4. Post-CVE-2026-28952 fix: overflow-safe bounds check

**Implication for kcall**: The kcall thread's CPU must own the target proc_ro element.
Since our process was allocated on a specific CPU, the kcall must execute on that
same CPU. RemoteCall uses exception ports which may not guarantee CPU affinity.

Possible mitigations:
- Pin thread to specific CPU via thread_policy_set before kcall
- Or: enumerate all CPU sub-zone bounds and find which one contains our proc_ro
- Or: use the multi-zone updater (kern+0x621e90) which may handle affinity internally

## Relationship to Exploit Chain

For root escalation:
1. kread our proc → proc_ro address (from gCtx.proc_ro)
2. kread kernel_task proc → kernel proc_ro → kernel ucred
3. kcall _zalloc_ro_mut(0x26, our_proc_ro, ucred_offset, op, &kernel_ucred, 8)
4. The function authenticates the zone descriptor, checks CPU bounds, writes
5. If CPU mismatch: need to retry or pin affinity

For the data-only sandbox escape (no zone_id needed):
- Sandbox extensions are in writable heap, NOT in RO zones
- kwrite directly to extension path strings
