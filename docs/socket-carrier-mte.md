# Socket Carrier vs MTE: Threat Analysis

The Terminus socket carrier uses a corrupted ICMPv6 socket `inp_icmp6filt` pointer
for arbitrary kread/kwrite. This document analyzes where MTE/MIE can break the chain.

## How the carrier works

```
1. ANE HWX parser OOB write → corrupts inpcb.inp_icmp6filt pointer on adjacent socket
2. control_socket setsockopt(ICMP6_FILTER) → sets the corrupted pointer to target address
3. rw_socket getsockopt(ICMP6_FILTER) → kernel reads bytes from [inp_icmp6filt] → kread
4. rw_socket setsockopt(ICMP6_FILTER) → kernel writes bytes to [inp_icmp6filt] → kwrite
```

## MTE attack surfaces

### Stage 1: Initial OOB corruption

The ANE HWX parser allocates a buffer. The OOB write spills past its bounds into an
adjacent inpcb allocation. MTE tags these independently:

- ANE buffer: tag T1 (assigned by allocator)
- Adjacent inpcb: tag T2 (different tag)

**If both are in tagged zones**: the OOB write from ANE buffer (using pointer with tag T1)
into inpcb memory (tagged T2) → **tag mismatch → synchronous fault → exploit fails**.

**If ANE buffer is in IOMalloc/untagged zone**: the OOB write uses an untagged pointer,
which may bypass tag checks depending on EMTE's handling of tag 0 (implementation-defined).

**If heap spray creates adjacency in a non-tagged zone**: works as before.

### Stage 2: Ongoing kread/kwrite

Once the carrier is established, every kread/kwrite goes through:
```c
// kernel side (simplified from icmp6_ctloutput):
struct icmp6_filter *filt = inp->inp6_icmp6filt;  // loads corrupted pointer
copyin(user_buf, filt, size);   // kwrite: writes to arbitrary address
copyout(filt, user_buf, size);  // kread: reads from arbitrary address
```

The corrupted pointer stored in `inp6_icmp6filt` is a raw 64-bit value we control.
When the kernel dereferences it:
- The upper 4 bits (59:56) are the memory tag in the pointer
- The target memory has its own allocation tag

**Important nuance**: the carrier has TWO sockets:
- `control_socket`: its `inp6_icmp6filt` is corrupted to point at `rw_socket`'s filter field
- `rw_socket`: its filter field is overwritten to hold the arbitrary target address

The `set_target_kaddr()` function writes the 8-byte target address into the filter via
`control_socket` setsockopt. This means **we control all 64 bits including the tag bits
(59:56) of the target pointer**. We can embed ANY tag in the address we write.

**If target address is tagged AND we know its tag**: embed the correct tag in bits 59:56
of the address we write → tag matches → kread/kwrite succeeds.

**If target address is tagged AND tag is unknown**: 1/16 chance per guess. EMTE synchronous
mode → kernel panic on mismatch. Not survivable for brute force (need 16 attempts on average).

**If target address is untagged**: tag 0 or any tag works (implementation-defined).

### Stage 3: JOP disable kwrite

The specific kwrite to `thread + 0x100` (machine.flags) targets thread structures.
Thread structures are allocated by `thread_create` → `thread_alloc` → zalloc from
`thread_zone` (a kalloc_type zone).

**If thread_zone is tagged**: the kwrite to machine.flags faults on tag mismatch.
**If thread_zone is untagged**: works fine.

## Key unknowns (need device testing)

1. **Are inpcb structures MTE-tagged?** (zone: `inpcb` via `zinit`)
2. **Are ANE HWX parser buffers MTE-tagged?** (likely IOMalloc or custom IOKit allocator)
3. **Are thread structures MTE-tagged?** (zone: `threads` via `zinit`)
4. **Does EMTE tag-check on tag=0 pointers?** (may allow untagged access to tagged memory)
5. **Does the kernel strip/ignore tags when loading pointers from heap?** (some loads may XPACI)
6. **Can we leak allocation tags?** If the initial exploit gives us kread before the carrier
   is established (e.g., through a separate info leak), we could read the tagged pointer
   from the allocation and extract the tag bits to embed in our carrier address.

## Potential MTE survival paths

### Path A: Untagged zones
If the ANE, inpcb, and thread zones are all untagged (or use a "canonical" tag 0), the
entire chain works unchanged. This is possible — Apple's blog says EMTE is "selective"
and covers "smaller individual allocations within a type bucket." Large IOKit allocations
and legacy zones may remain untagged.

### Path B: Tag oracle
If we can determine allocation tags via a side channel (TikTag-style speculative leak),
we can embed the correct tag in our corrupted pointer. Apple's TCE is designed to prevent
this, but effectiveness on A19 is unconfirmed.

### Path C: Authorized-writer exploitation (Calif approach)
Instead of corrupting pointers directly, exploit a trusted kernel function that writes
through its own (correctly-tagged) pointer. The `_zalloc_ro_mut` vulnerability
(CVE-2026-28952) is this pattern. Finding a similar authorized-writer bug in the socket
or thread subsystem would bypass MTE entirely.

### Path D: Tag brute force
MTE tags are 4 bits → 16 possible values. If the fault is recoverable (e.g., the
kernel doesn't panic on a single tag mismatch), try all 16 tags. EMTE's synchronous
mode + Apple's crash handling likely makes this impractical (process killed on first miss).

## Kernelcache zone analysis

Searched iOS 27.2.1 kernelcache for zone-level MTE configuration:

**Zone creation flags (ZC_)**: OBJ_CACHE, NOCACHING, PERCPU, NOGC, DESTRUCTIBLE,
READONLY, VM, DATA. **No MTE-specific zone flag exists.** This means MTE tagging is
NOT per-zone — it's controlled at a lower level.

**MTE kernel subsystem (mte.c)**:
- `mte_tag_storage_count` / `mte_tag_storage_discarded` — tag storage resource management
- `VM_mte_fill` / `M_mte_fill` — page-level MTE fill operations
- `compressor_pager_for_mte` — tags preserved across page compression/decompression

**Key zone names**:
- `inpcb` — networking socket control block (zone-allocated via zinit)
- `threads` / `threads_ro` — thread structures, with a read-only variant
- `kalloc.type.var` — variable-size type-segregated allocations

**Interpretation**: MTE tagging appears to be **page-level, not zone-level**. The SPTM
manages tag storage for all kernel pages, with the allocator assigning per-allocation
tags at malloc time. This strongly suggests ALL zone allocations are tagged, including
inpcb and thread structures.

The absence of a "disable MTE" zone flag means there's no opt-out path for specific zones.
If this interpretation is correct, the socket carrier's arbitrary kwrite will fault on
every access to tagged memory — the corrupted `inp_icmp6filt` pointer has an unknown
tag in its upper bits.

## Conclusion

The socket carrier's MTE survival depends on:
1. Whether ALL kernel heap pages are MTE-tagged (likely yes, based on kernel analysis)
2. Whether the setsockopt/getsockopt path strips or preserves pointer tags (needs disassembly)
3. Whether the initial ANE OOB write targets a tagged or untagged allocation

**Most likely outcome**: The Terminus socket carrier **breaks on MTE hardware**. The
kwrite uses a corrupted pointer whose tag doesn't match the target allocation's tag.
This means:
- The initial exploit (ANE OOB → socket corruption) may survive if ANE uses IOMalloc
- But ongoing kread/kwrite through the carrier will fail on tagged zones
- The JOP disable kwrite to thread+0x100 will fail if thread zones are tagged

**Alternative needed**: Either find an untagged memory region for the carrier to operate
through, or use the Calif-style authorized-writer approach to avoid MTE entirely.

**Device test priority**: run `mte_enumerate_zones()` on iPhone 17 Pro Max to confirm
zone tagging status. If all zones are tagged, the socket carrier needs redesign.
