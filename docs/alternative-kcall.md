# Alternative kcall Primitives (kread/kwrite only, no ANE model loads)

## Constraints

- **Have**: arbitrary kread64/kwrite64 via Terminus socket carrier (ICMPv6 getsockopt/setsockopt)
- **Don't have**: kcall, code injection, additional ANE model loads (triggers MTE panic on A18+)
- **Target**: iOS 27.2.1 / A19 Pro (iPhone18,2) / T8150 / SPTM+TXM / PAC (arm64e)

---

## 1. Thread State + Mach Exception Port (Predator/DarkSword Pattern)

**Technique**: Hijack a kernel thread by overwriting its exception port, triggering an exception, receiving thread state via Mach message, modifying PC/x0-x7, replying to resume at target function.

Used by Predator spyware (Jamf) and DarkSword (Shindan).

**Flow**:
```
1. kread: find target thread's ith_self exception port
2. kwrite: replace with controlled Mach port
3. trigger exception on target thread
4. mach_msg_receive: get exception message with thread state
5. modify: PC = target_func, x0-x7 = args, LR = trap_addr
6. mach_msg_send: reply with modified state
7. thread resumes at target_func(x0, x1, ...)
8. return hits trap_addr -> another exception -> read x0 for return value
```

**PAC problem**: Saved PC/LR are PAC-signed. Setting unsigned values causes rejection or panic.

**Critical question**: Does `machine_thread_set_state` on iOS 27.2.1 re-sign the PC/LR you provide in the exception reply? If yes, PAC is bypassed through the kernel's own signing path. DarkSword and Predator both used this on their target versions.

**Next step**: Disassemble `machine_thread_set_state` from the 27.2.1 kernelcache.

**SPTM**: Does NOT protect thread state structures (they live in normal kernel heap, XNU_DEFAULT pages). Thread state CAN be read/written via kread/kwrite.

**Feasibility**: MEDIUM -- depends entirely on the `thread_set_state` re-signing question.

---

## 2. JOP/ROP Chains

**Technique**: Chain kernel code gadgets via kwrite to execute arbitrary functions.

**Status**: Fully blocked by PAC on arm64e. Every indirect branch is `BLRAA`/`BRAA`/`RETAA`. Gadget addresses need valid PAC signatures with correct discriminators. SPTM prevents code modification as fallback.

**Feasibility**: NO without PAC signing oracle.

---

## 3. IOKit User Client Vtable Overwrite

**Technique**: Overwrite a user client's vtable pointer to redirect external method dispatch.

**Status**: Double PAC problem -- vtable pointer is data-PAC-signed (DA key), each entry is code-PAC-signed (IA key with index discriminator). Vtable pages in `__DATA_CONST` are SPTM read-only.

**Feasibility**: NO without PAC bypass.

---

## 4. Fake Task Port

**Technique**: Create fake kernel task port for R/W, then build kcall from fake task fields.

**Status**: Dead since iOS 14. `task_conversion_eval()` checks prevent fake ports. Zone isolation prevents object confusion. PAC on `ip_kobject`.

**Feasibility**: NO.

---

## 5. Sysctl Handler Override

**Technique**: Overwrite `oid_handler` in a sysctl OID structure to redirect sysctl calls.

**Status**: `oid_handler` is PAC-signed on arm64e.

**Feasibility**: NO without PAC signing oracle.

---

## 6. Data-Only / PAC-less Approaches

**Concept**: Modify kernel data structures directly instead of calling functions. No code pointers touched.

**What works** (already proven in lara-f2):
- Credential patching: `ucred.cr_posix.cr_uid = 0`
- Sandbox escape: profile pointer manipulation
- Code signing: `cs_flags` patching
- VM protections: `vm_map_entry` permission bits
- VFS operations: vnode/mount manipulation

**What doesn't**: Anything requiring actual code execution (TLB flush, hardware register writes, IOKit method calls, process creation/injection).

**Feasibility**: HIGH for data-patching, VERY LOW for kcall equivalent.

**Key insight**: Audit which lara-f2 features truly require kcall. VFS-only Font Overwrite proves data-only paths work for some features.

---

## 7. PAC Bypass Vectors to Investigate

If ANY of these yield a PAC signing oracle, approach #1 (thread state + exception port) becomes the kcall:

| Vector | Status | Notes |
|--------|--------|-------|
| CVE-2025-31201 (RPAC) | Patched iOS 18.4.1 | Check if A19/27.2.1 variant exists |
| CVE-2026-20700 (DarkSword dyld) | Unknown on 27.2.1 | Writable dyld stack structures |
| `pacia`/`pacda` gadgets in kernel | Needs kernelcache search | Any function that signs caller-controlled input |
| APRR/PPL vs SPTM gaps | Unknown | SPTM transition may have left gaps |
| Kernel pointer oracle | Needs investigation | Read PAC-signed pointer, infer signing context |

---

## Feasibility Summary

| Approach | Feasibility | PAC Required? | SPTM Blocked? |
|----------|-------------|---------------|---------------|
| Thread state + exception port | MEDIUM | Yes (unless kernel re-signs) | No |
| JOP/ROP chains | NO | Yes (every gadget) | Partial |
| IOKit vtable overwrite | NO | Yes (double PAC) | Yes |
| Fake task port | NO | Yes | Yes |
| Sysctl handler | NO | Yes | No |
| Data-only patching | HIGH | No | No |

## Recommended Priority

1. **Disassemble `machine_thread_set_state`** from iOS 27.2.1 kernelcache -- if it re-signs PC, that's the kcall
2. **Search for PAC bypass** on iOS 27.x (DarkSword CVE-2026-20700, RPAC variants)
3. **Maximize data-only operations** -- decompose RemoteCall targets into kread/kwrite equivalents
4. **Enumerate PAC signing gadgets** in kernelcache -- any `pacia`/`pacda` on caller-controlled registers
