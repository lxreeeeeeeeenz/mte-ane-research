# machine.flags offset verification

## Kernelcache (iOS 27.2.1, 24B156, iPhone18,2)

PAC validator at VA 0xadb3a40:
```
ldrb w8, [x20, #0x100]   ; TPIDR_EL1 + 0x100 = thread->machine.flags
tbnz x8, #0, skip_pac    ; bit 0 = JOP disable
```

Hardcoded offset: **+0x100** from thread base (TPIDR_EL1).

## lara-f2 (RemoteCall.m)

`rc_thread_machine_flags_off()` resolves dynamically:
1. `gProfileExtra.rc_thread_machine_flags` — explicit profile value
2. `gProfileExtra.thread_jop_flags` — alternative profile field
3. `off_thread_machine_contextdata - 8` — derived from contextdata offset
4. Fallback: **0x100**

The write path (`rc_term_disable_user_jop_save`):
```c
ds_kwrite64_exact(thread + RC_TERM_THREAD_MACHINE_FLAGS, q | 1ULL)
```

Sets bit 0 of the 8-byte value at thread + resolved offset.

## Conclusion

Kernelcache and lara-f2 agree: **+0x100 is the correct offset** for thread->machine.flags
on iOS 27.2.1 / iPhone18,2. The JOP disable flag is bit 0. lara-f2's dynamic resolution
supports future offset changes but falls back to the same value the kernel uses.

No discrepancy. The existing kwrite path in lara-f2 will correctly disable JOP on MTE hardware.
