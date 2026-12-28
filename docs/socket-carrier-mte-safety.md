# Socket Carrier MTE Safety Analysis

## Mechanism

The Terminus socket carrier uses a **fake mbuf** in PTOV-mapped user memory:

1. `socketpair(AF_UNIX, SOCK_STREAM)` creates a connected pair
2. User page is `mmap()`'d, `mlock()`'d, and translated to kernel VA via PTOV physical aperture
3. A `krw_sock_msg_t` structure at `pageAlias + 0x100` acts as a fake mbuf
4. `msg->data` is set to the target kernel address for each operation
5. `recv(fd, buf, len, MSG_PEEK)` → kernel reads from `msg->data` → kread
6. `send(fd, buf, len)` → kernel writes to `msg->data` → kwrite

## MTE Tag Handling

### Two distinct access paths:

**1. Accessing the fake mbuf structure (SAFE)**
- Located in PTOV physical aperture (`0xfffffdf0...` range on iPhone18,2)
- Physical aperture page table entries use MAIR attributes that bypass MTE tag checking
- The kernel reads `msg->next`, `msg->data`, `msg->length` etc. without MTE faults

**2. Accessing the target address via msg->data (MTE-SENSITIVE)**
- Kernel `bcopy(msg->data, user_buf, amount)` uses standard LDR/STR
- LDR/STR at EL1 checks MTE tags: pointer tag (bits 59:56) must match allocation tag
- If tag mismatch → `ESR 0x96000011` (synchronous MTE tag check fault) → kernel panic

### Why the carrier is safe:

```
kread64(T, &out)
  → T = lara_profile_preserve_ptr(T)   // preserves bits 59:56 from raw pointer
  → socket_read_buf(T, &out, 8)
    → msg->data = T                     // tagged address
    → recv() → kernel bcopy(T, ...) 	 // tag matches → no fault
```

`lara_profile_preserve_ptr()` (offsets_profile.m:1288) extracts the canonical address
and preserves the 4-bit MTE tag from bits 59:56 of the raw kernel pointer. Since the
tag was read from the same allocation, it matches the allocation's tag in tag RAM.

### Edge case: `lara_profile_wide_logical()`

When `gWidePtrTagMode == 2` (no-tag kernel), tags are stripped to canonical form.
When `gWidePtrTagMode == 1` (tagged kernel, i.e., A19 MTE), the real tag nibble is preserved.
Auto-detection via `lara_profile_note_raw_ptr()` observes raw pointers and sets the mode.

## Risk Factors

1. **Freed + reallocated memory**: If a target object is freed and its zone slot
   reallocated with a different tag, the stale pointer's tag won't match.
   This would cause a kernel tag fault panic on the next kread/kwrite.

2. **Fabricated addresses**: Writing to a manually-computed address (e.g., 
   `proc + offset`) is safe only if `proc` was obtained via a kread that
   preserved its tag. Arithmetic on the address (adding offsets within the
   same allocation page) preserves the tag.

3. **Cross-allocation access**: Reading beyond an allocation boundary into an
   adjacent allocation with a different tag would fault.

## Conclusion

**The socket carrier is MTE-safe for normal kread/kwrite operations** because
`lara_profile_preserve_ptr()` always preserves the correct MTE tag from kernel
pointers. The PTOV physical aperture bypasses MTE for the fake mbuf structure itself.

**The aned panic is NOT a carrier bug.** It's caused by the initial ANE HWX DMA
write corrupting pointers in ANE kernel objects with incorrect MTE tags. When aned's
IOKit workloop later dereferences those corrupted pointers, the tag mismatch panics.
The carrier is uninvolved — the crash happens in aned's own kernel execution context.
