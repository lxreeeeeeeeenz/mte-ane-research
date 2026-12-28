# Terminus: Exploit Foundation

## Overview

[Terminus](https://github.com/Revealer-team/Terminus) by 0xjohnny and contributors (ecc521, forcequitOS, htrowii, weezerOSINT, Zword, Alfie CG, opa334, wh1te4ever, Siguza). GPL-3.0 licensed.

Provides kernel read/write on iOS 27.0 through 27.2.1 (fixed in 27.3). lara-f2 uses Terminus as its KRW backend on iPhone18,2 (A19 Pro / T8150).

## Vulnerability

ANE HWX parser out-of-bounds write. The ANE firmware's PlanarMap handler (property ID `0x581`) accepts a `plane_id` field in model descriptors. Valid range is 0-3 (four planes). Values > 3 write past the end of an internal plane-info array in kernel memory.

The HWX model file is loaded through CoreML → `aned` → `AppleH16ANEInterface.kext`. The DMA engine copies model data into kernel-mapped buffers; the parser trusts the plane ID without bounds checking.

## Exploit Flow

### Phase 1: ANE Init + Primitive Setup

1. Load a crafted HWX model with OOB plane ID via ANE
2. ANE DMA writes controlled data past the plane-info array boundary
3. Target: corrupt an ICMPv6 socket's `inp_icmp6filt` pointer (PCB field)
4. After corruption, `getsockopt(ICMP6_FILTER)` reads from an attacker-controlled kernel address
5. `setsockopt(ICMP6_FILTER)` writes to that address

This is a one-shot DMA primitive — only one model load is needed to establish the socket carrier.

### Phase 2: Socket Carrier (Stable KRW)

After ANE init, all kernel R/W goes through the corrupted socket pair:

- **kread**: `set_target_kaddr()` via `setsockopt` on control socket, then `getsockopt(ICMP6_FILTER)` on rw socket
- **kwrite**: read 32-byte filter, patch target qword, `setsockopt(ICMP6_FILTER)` back

No more ANE model loads after this point. The socket carrier is pure syscall-based.

### Phase 3: Post-Exploit

Once socket KRW is live:
- KASLR recovery via kernel Mach-O header search from text pointer
- Process credential patching (ucred, sandbox)
- VFS operations, decryption, etc. — all data-only through kread/kwrite

## lara-f2 Integration

### Core Files

| File | Role |
|------|------|
| `lara/kexploit/krw_bridge.m` | Main integration: socket carrier KRW API, MTE detection, A18+ path |
| `lara/kexploit/libkrw.m` | ANE transport, F2 templates, carrier/read/write init |
| `lara/kexploit/TaskRop/RemoteCall.m` | Exception-reply kcall session (broken on MTE hardware) |
| `lara/kexploit/offsets_profile.m` | Sealed profile parsing, structural invariant validation |
| `lara/kexploit/terminus_templates/*.hwx` | Verbatim Terminus HWX templates, verified by SHA-256 |
| `lara/kexploit/NOTICE_Terminus.txt` | Attribution and license notice |

### Key APIs (krw_bridge.h)

```c
int ds_hw_mte_enabled(void);     // sysctl hw.optional.arm.FEAT_MTE2
int ds_mte_carrier_only(void);   // MTE active → no additional ANE loads
int ds_mte_degraded_mode(void);  // kcall/RemoteCall unavailable
bool ds_supports_kcall(void);    // false on MTE hardware

uint64_t ds_kread64(uint64_t address);
void ds_kwrite64(uint64_t address, uint64_t value);
// + ds_kread32, ds_kwrite32, ds_kread8, ds_kwrite16
// + ds_kread64_checked (double-read consistency)
// + ds_kwrite64_exact (no readback, for mutex/TRO contexts)
```

### A18+ Device Path

`krw_bridge.m` has a separate `pe_a18()` exploit path for A18 and later (including A19 Pro):
- Uses wired memory mapping instead of standard IOSurface path
- Different KASLR search strategy
- `is_a18_devices` flag gates path selection

### Error Codes

| Code | Meaning |
|------|---------|
| -14 | MTE hardware detected, socket carrier required, ANE fallback refused |
| -13 | No KASLR leak trigger available |
| -15 | Profile/template invariant validation failed |

## MTE Interaction

### Why MTE Breaks RemoteCall

RemoteCall (`TaskRop/RemoteCall.m`) needs to load additional ANE models after the initial exploit to:
1. Set up trojan threads via exception port hijack
2. Execute arbitrary kernel functions through modified thread state

Each additional ANE model load triggers DMA writes that corrupt MTE tags in kernel memory. When `aned` later accesses that memory through normal loads/stores, the hardware detects the tag mismatch and panics.

### Why the Socket Carrier is MTE-Safe

The socket carrier works entirely through syscalls (`getsockopt`/`setsockopt`). These are CPU-mediated operations:
- The CPU reads/writes kernel memory normally
- MTE tag checks pass because the CPU updates tags alongside data
- No DMA bypass of the tagging mechanism

The fundamental issue: ANE DMA writes data **without** updating the MTE tag in tag storage. The socket carrier writes data **with** proper tag maintenance because it goes through the CPU's normal load/store path.

### MTE-Aware Degradation

lara-f2 detects MTE at init time:

```
ds_hw_mte_enabled() → sysctlbyname("hw.optional.arm.FEAT_MTE2")
```

When MTE is active:
- `ds_mte_carrier_only()` returns 1 — only socket-based KRW available
- `ds_mte_degraded_mode()` returns 1 — kcall/RemoteCall disabled
- `ds_supports_kcall()` returns false
- Error -14 if anything attempts additional ANE model loads
- Log: `"starting libkrw port (data-only KRW; kcall/RemoteCall disabled)"`

The MTE problem is specifically about **kcall** (arbitrary kernel function calls), not about **KRW** (kernel read/write). The socket carrier provides stable KRW on MTE hardware. The research question is how to get kcall back without loading more ANE models.

## Supported Devices

- A18, A18 Pro, A19, A19 Pro (all MTE-capable)
- iOS 27.0 through 27.2.1
- Fixed in iOS 27.3 (ANE HWX parser bounds check added)
- lara-f2 uses signed profiles to gate device/build support (`lara_profile_ready()`)

## Key Takeaway

Terminus gives us reliable KRW through the socket carrier on MTE hardware. What we don't have is kcall — the ability to call arbitrary kernel functions. Many post-exploit features decompose into pure kread/kwrite operations and work fine. The features that require kcall (RemoteCall, process injection, some entitlement operations) are blocked until an MTE-compatible kcall primitive is found.
