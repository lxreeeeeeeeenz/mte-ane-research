# kcall Target Functions — iOS 27.2.1 (24B156) T8150

Kernel functions reachable via RemoteCall kcall for post-exploit escalation.
Kernelcache is fully stripped (no symbol table). Addresses found by pattern matching.

## Kernel Layout

| Region | VA | Fileoff | Size |
|--------|----|---------|----|
| Global __TEXT_EXEC | 0xfffffe00084b0000 | 0x014ac000 | 0x02ff0000 |
| Kernel __TEXT_EXEC | 0xfffffe000ab94000 | 0x03b90000 | 0x00904000 |
| __DATA_CONST | 0xfffffe0007de4000 | 0x00de0000 | 0x00680000 |
| __DATA | 0xfffffe000b714000 | 0x04710000 | 0x0030c000 |
| __LINKEDIT | 0xfffffe000ba20000 | 0x04a1c000 | 0x000c4000 |

## 1. _zalloc_ro_mut (candidate)

**VA**: 0xfffffe000ac97da8 (kern+0x103da8)
**Size**: ~500 bytes
**Pattern**: PACIBSP + MRS TPIDR_EL1 + LDR [tpidr, #0x1c0] + AUTDA + 2x STZG

**Signature**: `void _zalloc_ro_mut(zone_id_t zid, void *elem, vm_offset_t offset, zro_mut_t op, const void *new_value, size_t len)`

**Purpose**: The ONLY way to modify proc_ro (read-only zone) memory on iOS 27+.
Needed to change ucred pointer in proc_ro for privilege escalation.

**Observations**:
- TPIDR_EL1+0x1c0: per-CPU zone state (preemption count or similar)
- TPIDR_EL1+0x1b8: per-CPU flags (checked with TBNZ bit 2)
- AUTDA at +0x80: authenticates a zone metadata pointer
- Two STZG stores: writes data with correct MTE tags
- Calls 0xfffffe000adadf00 (likely `panic`) and 0xfffffe000ac934dc (helper)
- Has B.CS (carry set = unsigned overflow) checks → the overflow bounds check from CVE-2026-28952 fix

**Calling convention for kcall**:
```
x0 = zone_id (small integer, e.g. ZONE_ID_PROC_RO)
x1 = element pointer (proc_ro address)
x2 = offset within element (e.g. offset of p_ucred)
x3 = operation (ZRO_ATOMIC for pointer replacement)
x4 = pointer to new value
x5 = size of write (8 for a pointer)
```

**Zone IDs found by disassembling callers**:
- ZONE_ID_PROC_RO = 0x26 (38) — all 3 main callers use this
- Callers at kern+0x61eed4, 0x620bd0, 0x621b3c
- Allocator _zalloc_ro at kern+0x104050 uses zone_id 0x21(33) and 0x24(36)
- Zone table base referenced by _zalloc_ro: 0xfffffe000b7aa540

**CVE-2026-28952 fix present**: Post-patch per-CPU bounds check via TPIDR_EL1+0x1c0.
Per-CPU sub-zones partition the RO zone. The kcall target element MUST be in
the calling CPU's sub-zone partition, or the bounds check panics.

**Risk**: Medium — zone_id known, but per-CPU affinity must be correct.

## 2. PAC Validator (CONFIRMED)

**VA**: 0xfffffe000adb3a40 (kern+0x21f3a40 from fileset base)
**Purpose**: machine_thread_set_state PAC bypass
**Pattern**: `TBNZ x8, #0` → skip all PAC validation when JOP disabled
**Already used** by lara-f2 RemoteCall mechanism.

## 3. Alternative Escalation: proc_ro ucred via kwrite

On iOS 27.2.1, proc_ro is in a read-only zone protected by _zalloc_ro_mut.
Direct kwrite to proc_ro pages will trigger an MTE tag check fault.

**However**: if the proc_ro zone uses a specific MTE tag, and we can read the
correct tag from the proc_ro allocation header, we can use the socket carrier's
tag-preserving write to modify it.

This requires:
1. kread the proc_ro pointer (preserving MTE tag bits)
2. kwrite64 to proc_ro + ucred_offset with the CORRECT tag bits
3. The socket carrier's kwrite goes through PTOV (physical aperture)
   which may bypass the zone's read-only protection at the SPTM level

**Status**: UNVERIFIED — SPTM may enforce RO at the page table level,
making physical writes fail too.

## 4. Useful Kernel Data Addresses

Found via string table cross-reference (stripped, no VA mapping available):

| Symbol | Purpose |
|--------|---------|
| _zalloc_ro_mut | Modify proc_ro (credential swap) |
| _kauth_cred_proc_ref | Get current proc's credential with refcount |
| _kauth_cred_get | Get credential pointer |
| _kauth_cred_ref / _unref | Credential reference counting |
| _kauth_cred_setsvuidgid | Set saved UID/GID (needs zone_id) |
| _proc_ucred_unsafe | Unsynchronized ucred access |
| _kauth_cred_issuser | Check if credential has root |
| _kauth_cred_label_update | Update MAC labels (sandbox) |

## 5. Practical Escalation Strategy

### Option A: _zalloc_ro_mut kcall (most reliable)
1. Find our proc via allproc walk (existing code)
2. kread: proc → proc_ro pointer
3. kread: kernel_task proc → kernel proc_ro → kernel ucred
4. kcall: _zalloc_ro_mut(ZONE_ID_PROC_RO, our_proc_ro, ucred_offset, ZRO_ATOMIC, &kernel_ucred, 8)
5. Now our process has kernel credentials → uid 0

**ZONE_ID_PROC_RO = 0x26 (38)** — confirmed from kernelcache disassembly.
**_zalloc_ro_mut VA**: 0xfffffe000ac97da8 (pre-slide).
**Per-CPU affinity**: kcall thread must run on same CPU that owns the target element.

### Option B: Credential borrow (data-only)
1. Find a privileged daemon's proc (e.g. launchd, pid 1)
2. kread: its proc_ro → ucred pointer
3. Use kcall to increment ucred refcount
4. kcall: _zalloc_ro_mut to replace our ucred with daemon's ucred

### Option C: MAC label manipulation (sandbox escape only)
1. kread: proc → ucred → cr_label
2. kwrite: modify sandbox label to reference a permissive profile
3. No kcall needed if cr_label is in a writable zone

### Option D: Trust cache injection (unsigned code execution)
1. kcall: _load_trust_cache with crafted trust cache blob
2. Trust cache must pass TXM validation — may need to bypass signature check
3. Alternatively: kcall the post-validation path that adds CDHash to in-memory list

## 6. W0lfSword Techniques (from kaffeindecaf)

Applicable patterns from the W0lfSword exploit toolkit:
- `kread_smrptr`: strip SMR generation bits from ucred pointers
- `kread_ptr`: strip PAC from kernel pointers before dereferencing
- `proc -> ucred -> cr_label -> sandbox` chain for sandbox extension patching
- `vnode_redirect_folder` v_data swap for SSV bypass
- `is_kaddr_valid()` before writes to avoid panic

## Community Research Summary

| Repo | Technique | MTE Status | Useful For |
|------|-----------|------------|-----------|
| kaffeindecaf/Apple-MTE-Research | Tag enumeration | "No bypass exists" | Background |
| kaist-hacking/MTEscape | Async MTE race | Linux only, not Apple sync | Theory |
| ercihan/a19_mie | TOCTOU tag gen race | 5 papers, all negative | Dead end |
| Terminus-16Pro27.2 | ANE carrier planes | A19 validated, 50k reads | Carrier reference |
| Szymon120000/0x1Break | IOSurface race | No KRW achieved | Alternative path |
| compsec-snu/tiktag | Speculative tag oracle | Cortex-X3 only | Apple silicon TBD |
| HiItsMe2117/ios26-kernel | PAC key derivation | N/A | B-key from rop_pid |
| kaffeindecaf/W0lfSword | DarkSword (CVE-2025-43520) | A19 unsupported | API patterns |

## 8. DarkSword Sandbox Escape Techniques (CVE-2025-43520)

From RRR3d/DarkSword analysis:

### MAC Label Zeroing
1. Walk proc → ucred → cr_label → sandbox extension set
2. Zero the path data → extension becomes unconstrained
3. Only requires kwrite, no kcall needed

### launchd Token Issuance (requires kcall)
1. RemoteCall into launchd (pid 1)
2. Call sandbox_extension_issue_file for target paths:
   - /private/var/Keychains/, /private/var/keybags/
   - /private/var/mobile/Library/SMS/
   - /private/var/mobile/Media/DCIM/
   - /private/var/mobile/Library/Safari/
   - /private/var/mobile/Library/Health/
3. Consume tokens in exploit process

### MIG Filter Bypass (iOS 18.4+)
1. Hold sandbox evaluation lock in kernel memory
2. Scan thread stacks for sandbox evaluation function
3. Overwrite return value to allow
4. Release lock

## 9. Credential Race (Dopamine PR #1101 technique)

**NOT a true PPL/SPTM bypass** (rejected by maintainer).

Race the kernel stack model in kauth_cred_alloc():
1. Worker thread loops setuid(getuid())
2. Kernel rebuilds cred model on kernel stack at kstackptr - 0x2f8
3. Race: overwrite model+0x18 (uid/ruid) with 0 before zalloc_ro_mut commits
4. If race wins, fresh cred allocated with uid 0

**iOS 27.2.1 applicability**: UNKNOWN
- Offsets are for iOS 17.7 (21H16), all different on 27.2.1
- Stack layout may differ significantly
- SPTM may add additional protections on the commit path
- Requires reliable kstackptr resolution per-thread

## 10. Upstream lara-f2 Status (Issue #165)

The exact same ESR 0x96000011 MTE tag fault in aned/AppleH16ANEInterface.
- Confirmed on iPhone 17 Pro Max (iOS 27 Beta 4) and iPhone18,2 (iOS 27.2.1)
- v1.1.1: "RemoteCall fails without panic" (ANE backend released, but RC unavailable)
- v1.1.3: MTE/wide-VA selftest made read-only, auto-resume disabled
- **No maintainer-confirmed fix as of 2026-12-28**
- Our v4 fix (pipe count zeroing + ANE release) is the first attempt at root cause mitigation
