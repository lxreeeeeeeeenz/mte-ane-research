# lara-f2 Feature Audit: kcall vs kwrite-only

Audit of every post-exploit feature in lara-f2 v1.1.0a (Terminus backend, iPhone18,2).
Goal: determine which features survive on MTE hardware with kwrite-only vs which need kcall.

## Summary

| Category | Count | Primitive |
|----------|-------|-----------|
| kcall-dependent (RemoteCall) | ~45 features | exception port kcall |
| kwrite-only (direct memory) | ~40 functions | socket carrier kread/kwrite |
| UI-only (no kernel calls) | ~17 files | userspace only |

**Bottom line**: the vast majority of user-visible features (SpringBoard tweaks, status bar mods,
location sim, screen time, persistence, fluidity animations, cylinder effects) route through
RemoteCall. The kwrite-only layer handles lower-level VFS/sandbox/APFS primitives. Both layers
are needed for a full lara experience on MTE hardware.

---

## kcall-dependent features (RemoteCall / RemoteArbCall)

All of these go through the exception-port kcall path in `TaskRop/RemoteCall.m`.
On MTE hardware, they require the JOP-disable flag at thread+0x100 (confirmed viable —
see `thread-set-state-analysis.md`).

### pe/rc.m — Core remote call features (236 rc references)
Every function here uses RemoteArbCall or remote_msg:
- `status_bar_time_format` — custom time format in status bar
- `hide_icon_labels` — hide app icon labels on home screen
- `enable_jit` — enable JIT compilation for apps
- `set_dock_icon_count` / `five_icon_dock` — dock customization
- `enable_upside_down` — force upside-down orientation
- `enable_floating_dock` — iPad-style floating dock
- `enable_grid_app_switcher` — grid layout for app switcher
- `enable_debug_overlay` — system debug overlay
- `enable_freaky_dog_overlay` / `move_` / `disable_` — custom overlay
- `get_performance_hud` / `set_performance_hud` — performance HUD toggle
- `wake_up_daemon` — daemon wake utility
- `euenabler_overwrite_eligibility` / `euenabler_override_country_code` — EU sideloading
- `patch_homescreen_grid` — custom home screen grid size
- `youtube_tweak` — YouTube modifications

### cyanide_home/ — Home screen tweaks (kcall)
- `CHAxonLite.m` (2 rc) — notification widget on lock screen
- `CHCarPlaySiri.m` (4 rc) — CarPlay Siri integration
- `CHDoubleTapLock.m` (1 rc) — double-tap to lock
- `CHDragCoefficient.m` (1 rc) — icon drag physics
- `CHGravityLite.m` (3 rc) — gravity effect on icons
- `CHLayoutExtras.m` (5 rc) — extended layout options
- `CHLockScreenDuration.m` (1 rc) — lock screen timeout
- `CHRemote.m` (19 rc) — remote control / coordination hub for home tweaks
- `CHSBCustomizer.m` (3 rc) — SpringBoard visual customization

### cyanide_status/ — Status bar and system tweaks (kcall)
- `CYRemoteCompat.m` (43 rc) — compatibility layer wrapping RemoteCall for all status tweaks
- `CYStatusAPI.m` (4 rc) — status bar modification API
- `fastlockx_lite.m` (1 rc) — fast lock screen
- `killallapps.m` (1 rc) — kill all running apps
- `livewp.m` (2 rc) — live wallpaper support
- `location_services.m` (2 rc) — location services toggle
- `location_sim.m` (6 rc) — GPS location spoofing
- `locked_previews.m` (1 rc) — notification previews when locked
- `nicebarlite.m` (1 rc) — status bar beautification
- `nsbar.m` (1 rc) — navigation/status bar tweaks
- `powercuff.m` (2 rc) — power management / thermal throttle control
- `sb_walk.m` (3 rc) — SpringBoard view hierarchy walker
- `stagestrip.m` (6 rc) — Stage Manager strip customization
- `statbar.m` (1 rc) — status bar items
- `themer.m` (3 rc) — theme engine

### Other kcall-dependent modules
- `screentime.m` (17 rc) — Screen Time bypass/modification
- `persistence.m` (23 rc, 2 kread) — exploit persistence across reboots
- `CLSpringBoardBridge.m` (3 rc) — Cylinder ↔ SpringBoard bridge
- `FluidityAnimationController.swift` (31 rc) — fluid gesture animations
- `rctest.m` (9 rc, 68 kread) — diagnostic/test tool for RemoteCall + kernel state inspection

---

## kwrite-only features (socket carrier kread/kwrite)

These operate through the ICMPv6 socket carrier (`ds_kread64`/`ds_kwrite64`) without
needing kcall. They are the foundation layer that kcall features build on.

### pe/sbx.m — Sandbox escape (112 kwrite references)
- `sbx_ucredbyproc()` — get ucred for a process
- `sbx_escape()` — escape app sandbox
- `sbx_elevate()` — elevate sandbox privileges
- `sbx_gettoken()` — get sandbox token for pid
- `sbx_freestr()` — free sandbox string
- Various internal helpers for credential and label manipulation

### pe/vfs.m — Virtual filesystem operations (32 kwrite references)
- `vfs_init()` — initialize VFS subsystem
- `vfs_listdir()` — list directory contents via kernel
- `vfs_overwritefile()` — overwrite file contents
- `vfs_overwritebytes()` — overwrite specific bytes in file
- `vfs_zerofile()` — zero out a file
- `vfs_zeropage()` — zero a page in a file
- `getrootvnode()` — get kernel root vnode
- `vfs_isready()` — check if VFS layer is initialized

### pe/vnode.m — Vnode manipulation (19 kwrite references)
- `vnodebychdir()` / `vnodebyfd()` / `vnodebyopen()` — vnode resolution
- `vn_folderredirect()` / `vn_folderunredirect()` — folder redirection
- `vn_fileredirect()` / `vn_fileunredirect()` — file redirection
- `vn_childvnode()` — traverse child vnodes
- `vn_fsnode()` — get filesystem node

### pe/apfs.m — APFS metadata modification (6 kwrite references)
- `getvnodefor()` — resolve path to vnode
- `apfs_setuid()` / `apfs_setgid()` — change file ownership
- `apfs_setmode()` — change file permissions
- `apfs_own()` — combined ownership change
- `apfs_mod()` — combined mode change

---

## UI-only files (no kernel calls)

These files contain only userspace logic (UI, configuration, helpers):

### cyanide_home/
- `CHAppSwitcherGrid.m` — app switcher grid layout (UI logic)
- `CHBacklightFade.m` — backlight fade animation
- `CHDisableAppLibrary.m` — disable app library (UI toggle)
- `CHFloatingDock.m` — floating dock (UI component)
- `CHIconFlyIn.m` — icon fly-in animation
- `CHJournal.m` — journal feature
- `CHNewAppDots.m` — new app indicator dots
- `CHSBMaterials.m` — SpringBoard material effects
- `CHSwitcherAutoClose.m` — auto-close app switcher
- `CHViewWalk.m` — view hierarchy walker (debug)
- `CHWakeAnimation.m` — wake animation

### cyanide_status/
- `font_patcher.m` — font patching (file-based)
- `map_app.m` — map application tweaks
- `SBLArchiveExtractor.m` — archive extraction helper
- `silent_automations.m` — silent automation triggers
- `snowboardlite.m` — theme engine (UI layer)
- `tendies.m` — miscellaneous

---

## MTE Impact Analysis

### What works with kwrite-only (no kcall needed):
1. **Sandbox escape** (sbx.m) — direct kwrite to credential/label structures
2. **Filesystem operations** (vfs.m, vnode.m) — vnode manipulation via kwrite
3. **APFS metadata** (apfs.m) — ownership/permission changes
4. **All UI-only tweaks** — no kernel interaction

### What requires kcall (needs JOP-disable path on MTE):
1. **All SpringBoard tweaks** — CHRemote, all CH* modules
2. **All status bar modifications** — CYRemoteCompat, all CY* modules
3. **Location spoofing** — location_sim.m
4. **Screen Time bypass** — screentime.m
5. **Persistence** — persistence.m
6. **Animation controllers** — FluidityAnimationController, Cylinder bridge
7. **EU enabler** — euenabler functions
8. **Performance HUD** — get/set_performance_hud
9. **JIT enablement** — enable_jit

### Migration path for MTE:
The kwrite primitives (socket carrier) should work unchanged on MTE since ICMPv6 socket
corruption targets heap objects, not tagged stack/code pages. The kcall path needs:
1. kwrite to set JOP-disable flag at thread+0x100 (bit 0 of machine.flags)
2. Exception port registration (userspace mach API, no kernel help needed)
3. Exception reply with unsigned PC/LR (kernel skips PAC when JOP disabled)

No ANE model loads required. No SPTM bypass needed for the kcall path itself.
The only SPTM interaction is the kernel's own use of SPTM write helpers to copy
thread state to the saved_state page — which it does regardless of MTE.
