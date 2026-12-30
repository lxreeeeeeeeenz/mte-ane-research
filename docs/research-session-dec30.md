# Research Session — Dec 30, 2026

## RemoteCall MTE root cause confirmed and integrated

### Root cause

`KRWIsApertureAddress()` in `krw_bridge.m` masked the kernel virtual address to 56 bits before shifting right by 40, leaving only 16 bits to compare against `0xfffffd`. On MTE hardware with 42-bit physical-aperture pointers (`0xfffffd…` / `0xfXfffd…`), this comparison never matched. Every valid MTE kernel range was rejected during socket carrier page-table setup, producing:

```
[terminus] KRW error -4: app page-table entry read failed: bulk read received an invalid kernel range
[libkrw] KRW_ERROR TERMINUS_INIT_FAIL code=-16
```

### Eld3rly's fix (3 commits)

1. **`d57f9bc` fix(terminus)**: Correct 42-bit aperture and wide-VA pointer handling in `krw_bridge.m`, `libkrw.m`, `offsets_profile.m`, `utils.m`
2. **`888716b` fix(remotecall)**: Repair wide-VA init and tagged target memory access in `RemoteCall.m`, `vm.m`, `CHRemote.m`
3. **`3ec7908` fix(mte)**: Repair wide-VA socket carrier setup, skip broken ANE port scan in `terminus_core_socket.m`

These sit on top of a 5-commit terminus runtime refactoring (v2.0.1 through v2.0.4) that restructures the runtime into `terminus_core_*` modules with signed-profile support and a hybrid 39-bit/42-bit smart port.

### Integration

Opened [PR #297](https://github.com/Ping-2o/lara-f2/pull/297) on upstream lara-f2, cherry-picking all 8 commits from Eld3rly's `fix/a19-terminus-socket` branch with original authorship preserved.

This builds on our earlier symptom-level PRs:
- **#212**: LRU eviction for RemoteCall shmem page cache (prevented memory exhaustion but didn't fix init)
- **#216**: Break infinite resume retry loop on MTE hardware (stopped the hang but didn't fix the root cause)

### Eld3rly's fork status

The fork ([Eld3rly/lara-f2](https://github.com/Eld3rly/lara-f2)) is 58 commits ahead of upstream with:
- Full terminus runtime refactoring
- RemoteCall MTE hardening (the fix above)
- Wide-VA/MTE fixes for M1 iPads, iPhone18,3 (24B156)
- Cylinder Live port, Task Manager, TweakLoader
- iOS 26+ `mis.db` unblacklist
- Beta hybrid Terminus plan for 24A5355q/24A5370h

Eld3rly credited us (`lxreeeeeeeeenz`) in their README for bounded MTE resume retry and RemoteCall shmem cache work.

### What this means for the research

The RemoteCall path on MTE hardware is now working. The remaining research gaps:
- JOP disable flag kcall test on actual MTE device (theoretical path confirmed, device validation pending)
- MTE zone enumeration (`mte_enumerate_zones()`) still needs device run
- Sandbox escape and privilege escalation remain the next milestones
