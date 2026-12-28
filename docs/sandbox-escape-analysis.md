# Sandbox Escape Analysis — iOS 27.2.1 / T8150

Data-only sandbox escape techniques using kread/kwrite only (no kcall required).

## Offset Chain (proc → sandbox extensions)

Based on FilzaSlop, DarkSword, and W0lfSword implementations.
Offsets may differ on iOS 27.2.1 — verify at runtime.

```
proc                     (from allproc walk)
  +off_proc_p_proc_ro   → proc_ro (read-only zone, MTE-tagged)
    +off_proc_ro_p_ucred → ucred (SMR-encoded pointer)
      +0x78              → cr_label (MAC label)
        +0x10            → sandbox (l_perpolicy[1])
          +0x10          → ext_set (16-bucket hash table)
            [0..15]      → ext header linked list
              +0x00      → next header
              +0x08      → extension pointer
              +0x10      → class pointer
                ext:
                  +0x40  → data address (path string)
                  +0x48  → data length
```

## Reading ucred (SMR handling)

ucred pointers in proc_ro are SMR-encoded (Safe Memory Reclamation).
Two decoding approaches:

1. **kread_smrptr**: strip generation bits (W0lfSword API)
2. **Scan + validate**: read proc_ro+0x10 to +0x40, try both raw and
   PAC-stripped variants, check that cr_label and sandbox are valid kaddrs

PAC stripping: use XPACI instruction equivalent, then restore kernel high bits
if upper 32 bits > 0xFFFF (heuristic from FilzaSlop).

## Technique 1: Extension Path Patching (data-only)

From FilzaSlop (CrazyMind90 technique, adapted):

1. Walk ext_set buckets → header chains → extension objects
2. For each extension:
   - Read 32 bytes at data_addr (the path string)
   - Overwrite with "/\0" → extension becomes unconstrained (matches all paths)
   - Set descriptor flags to enable read-write access
3. Fill empty ext_set slots with valid header pointers
4. Verify: open /var/mobile/.sbx_test for writing

**MTE consideration**: ext_set and extensions may be in tagged zones.
Socket carrier preserves MTE tags on target address (lara_profile_preserve_ptr).
Need to verify that extension data is in a writable (non-RO) zone.

## Technique 2: Daemon Credential Borrow (requires kcall for proc_ro)

From DarkSword and W0lfSword:

1. Find launchd (pid 1) proc via allproc walk
2. kread: launchd proc → proc_ro → ucred (with SMR decode)
3. kcall: _zalloc_ro_mut to replace our ucred in proc_ro with launchd's
4. getuid() now returns 0

**Problem**: requires _zalloc_ro_mut kcall which requires zone_id.
Fallback: credential race (Dopamine PR #1101 technique, unproven on 27.2.1).

## Technique 3: launchd Token Issuance (requires kcall)

From DarkSword analysis:

1. RemoteCall into launchd (pid 1)
2. Call sandbox_extension_issue_file for target paths
3. Consume tokens in exploit process

Target paths:
- /private/var/Keychains/
- /private/var/keybags/
- /private/var/mobile/Library/SMS/
- /private/var/mobile/Media/DCIM/
- /private/var/mobile/Library/Safari/
- /private/var/mobile/Library/Health/
- /private/var/mobile/Library/Preferences/

## Technique 4: Class String Rewrite (data-only)

From FilzaSlop set_rw_class():

1. For each extension header, rewrite the class string to
   "com.apple.app-sandbox.read-write" in the data block
2. Point the header's class pointer at the new string
3. This changes read-only extensions to read-write

## Priority Order for lara-f2

1. **Extension path patching** (Technique 1) — data-only, no kcall needed
2. **Class string rewrite** (Technique 4) — data-only, complementary to T1
3. **Credential borrow** (Technique 2) — needs kcall but most complete
4. **launchd tokens** (Technique 3) — needs kcall + RemoteCall into launchd

## MTE Safety Checklist

Before sandbox escape:
- [ ] Confirm pipe count zeroed on engine descriptor
- [ ] Confirm ANE backend released (gKrwMteCarrierOnly=1)
- [ ] Socket carrier active and self-tested
- [ ] All kread/kwrite going through socket carrier (not ANE models)
- [ ] Verify extension data zones are writable (not RO)
- [ ] Use tag-preserving kwrite (lara_profile_preserve_ptr)

## References

- [FilzaSlop/sandbox_escape.m](https://github.com/0xjohnnydev/FilzaSlop/blob/main/sandbox_escape.m) — CrazyMind90 technique
- [RRR3d/DarkSword](https://github.com/RRR3d/DarkSword) — full exploit chain analysis
- [kaffeindecaf/W0lfSword](https://github.com/kaffeindecaf/W0lfSword) — kread_smrptr, sandbox API
- [Dopamine PR #1101](https://github.com/opa334/Dopamine/pull/1101) — credential race (rejected)
- [lara-f2 Issue #165](https://github.com/Ping-2o/lara-f2/issues/165) — MTE ANE panic tracking
