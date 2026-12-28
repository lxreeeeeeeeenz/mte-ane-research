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

**If target address is tagged**: the pointer's tag bits must match. We set the pointer
via the OOB write, so the tag in the pointer is whatever we wrote (likely 0x0 or garbage).
The target's allocation tag is unknown to us → **likely tag mismatch**.

**If target address is untagged**: tag check is not performed (or tag 0 matches), works fine.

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

## Conclusion

The socket carrier's MTE survival depends entirely on zone tagging policy, which we
cannot determine without device testing. The most likely scenario:

- **IOKit/ANE allocations**: probably untagged (IOKit has its own allocator path)
- **inpcb structures**: might be tagged (networking zone, security-relevant)
- **Thread structures**: might be tagged (critical kernel objects)

If inpcb and threads are tagged, the socket carrier's kwrite to machine.flags will fail.
In that case, an alternative corruption path targeting untagged objects would be needed.

**Device test priority**: run `mte_enumerate_zones()` on iPhone 17 Pro Max to map
which zones are tagged. This determines if the entire Terminus exploit chain is viable
on MTE hardware, or if a new primitive is needed.
