# AGENTS.md — AI Coding Agent Instructions (`iPhone11,2` / `D321AP` iOS `26.0.1` `23A355` Port)

This file defines the exact architecture, prebuilt artifacts, hard invariants, virtual addresses, and step-by-step debugging mission for AI coding agents working in this repository.

---

## 1. Primary Objective for Agents

Everything required to boot **iOS `26.0.1` (`23A355`, Darwin `25.0.0`, `RELEASE_ARM64_T8020`)** on physical **iPhone XS (`iPhone11,2` / `D321AP`, Apple A12 `T8020`)** in Dual-Boot mode (`/dev/disk0s2`) is **already working and prebuilt** (60 fps OLED, A12 `G11P` Metal + Liquid Glass, `spi1` Multitouch, `BCM4377` Wi-Fi, `BCM4377B2` Bluetooth, `ICE18` Baseband PCIe, Lightning USB `480 Mbps` + charging), **EXCEPT one remaining blocker**:

- **Target Blocker (`--dualboot-sep`):** Booting Apple-signed `18.7.12` (`22H390`) Normal OS SEP firmware (`sep-firmware.d321.RELEASE.im4p`, tag `'sepi'`) from physical A12 `SEPROM` via userland `/usr/libexec/seputil` (Selector `6` on `AppleSEPUserClient`) at `T ≈ 7.3s` currently triggers a kernel panic at **`@SEPROMPanicBuffer.cpp:71`** (`AppleSEPBooter::bootSEP`), preventing `"sep-booted" = kOSBooleanTrue` and therefore blocking official Apple Activation (`mobileactivationd`).

---

## 2. What Is Already Prebuilt in `build/` (Do NOT Rebuild Unnecessarily)

Do **not** waste time re-running `match_symbols.py`, re-building TrustCaches from multi-GB DMGs, or re-extracting coprocessor firmwares unless explicitly modifying them. The repository already includes:

- `build/symmap_18_to_26.json` (`194,159` cross-Darwin `24.6.0 -> 25.0.0` symbol mappings) & `build/symmap_p11_26_to_m5_26.json`
- `build/meta_m5_26.json`, `build/meta_p11_26.json`, `build/meta_xs_18.json` (C++ `OSMetaClass` & PAC vtable dumps)
- `build/kernelcache.d321ap_26.im4p` (LZFSE-compressed relocated Darwin `25.0.0` kernelcache)
- `build/DeviceTree.d321ap_26_{ramdisk,dualboot,dualboot_console,dualboot_sep,touchdiag}.{raw,im4p}`
- `build/trustcache_26_full_dualboot.{raw,im4p}` (`ver=2`, `4,110` CDHashes preserving `cat=2` Launch Constraints for `/sbin/launchd` & `/usr/lib/dyld`) + `build/trustcache_diag.{raw,im4p}`
- `build/ramdisk_mtfw_dualboot.{raw,im4p}` (`XS26MTFW` header + `D321_Multitouch.im4p` XML dictionary)
- `build/coproc_26_d321ap/*.im4p` (all 12 `D321AP` + Darwin 25 coprocessor & SEP `.im4p` payloads)
- `build/stage2/wifi_bt_d321ap_26.xs26ar` (`DriverKit` `arm64e` DSC + 42 `BCM4377` Wi-Fi + 16 BT firmwares) & `build/d321ap_board_support.tar.gz`
- `build/xs26_diag` (`arm64e` root USB/OLED diagnostic daemon listening on `usbmuxd:2222`)

To modify kernel patches or trampolines:
1. Ensure raw donor kernels exist once via `PYTHONPATH=scripts python3 scripts/fetch_donors.py` (`kernels/mini5_26_0_1.raw`, `kernels/ip11pro_26_0_1.raw`, `kernels/xs_18_7_12.raw`).
2. Edit `scripts/relink_kexts.py` and `scripts/verify_offline.py`.
3. Run `PYTHONPATH=scripts python3 scripts/relink_kexts.py && PYTHONPATH=scripts python3 scripts/verify_offline.py`.

---

## 3. Hard Invariants & Safety Rules (NEVER Violate)

1. **Zero-Shift Kernel Layout (`DATA_EXT = 0`):**
   - Base kernel: `kernels/mini5_26_0_1.raw` (`iPad11,2` `26.0.1` / `23A355`).
   - Top-level `VA - file_offset` is strictly **`0xfffffff007004000`** across the base kernel. Never shift `__LINKEDIT` or top-level segments.
   - All relocated kext segments must preserve 12-bit 4 KB page phase: `(new_va & 0xfff) == (old_va & 0xfff)`.
   - `kmod_info_t` uses `#pragma pack(4)` on ARM64 XNU (`kmod_info.address` is at `+0x9c`, `size` at `+0xa4`).
2. **Mandatory Bare-Metal QEMU `arm64e` EL1 Verification Before Hardware Boot:**
   - Every edit to `scripts/relink_kexts.py` or `scripts/build_dtree.py` **must** pass `PYTHONPATH=scripts python3 scripts/verify_offline.py` (`ALL_OFFLINE_CHECKS_PASSED`) before running `pack_and_send.sh`.
   - `verify_offline.py` boots a bare-metal `qemu-system-aarch64 -M virt -cpu max` guest with `TTBR0`/`TTBR1` MMU and hardware ARMv8.3 PAC keys enabled, signs all `442,093` chained fixups, executes `BLRAA` `kmod_start` and all 43 C++ constructors, and unit-tests every trampoline in `0xfffffff00a543000`. Add a QEMU EL1 unit test for every new kernel hook you write.
3. **Primary OS (`/dev/disk0s1`) & NVRAM Protection:**
   - Never write to `/dev/disk0s1` (mount strictly `-o rdonly` with `MNT_RDONLY` verification when reading baseband files).
   - Never execute `saveenv` in Stage-2 `iBEC` (kernel boot-args are injected in-memory via `/chosen/xnu-boot-args` by `apply_xnu_boot_args` at `0xfffffff00a543000`).
   - Never stage `rsepfirmware` in Stage-2 `iBEC` during `--dualboot-sep` (exits `SEPROM` into `RestoreSEP`, making Normal OS `sepi` boot impossible).
4. **IORegistryEntry Retain Semantics in `arm64e` Trampolines:**
   - `IORegistryEntry` `vtable + 0x118` (PACIA diversifier `#0x37a5`, `0xfffffff0085f767c`) is **`IORegistryEntry::getProperty(const char *) const` (`+0` retain count)** — **NEVER** call `OSObject::release()` on its return value!
   - Object vtable pointer `[obj]` authentication uses `PACDA` with diversifier `#0xcda1`.
   - `OSData::getLength()` = `vtable + 0xa0` (`#0xbb9b`); `OSData::getBytesNoCopy()` = `vtable + 0xd8` (`#0xd240`); `IOMemoryMap::getVirtualAddress()` = `vtable + 0x78` (`#0x34f6`); `OSObject::release()` = `vtable + 0x28` (`#0x3a87`).
5. **Post-`IODeviceTreeAlloc` `SecureDT` Lifetime:**
   - At `T ≈ 0.2s`, `IODeviceTreeAlloc` (`0xfffffff0085ec528..0xfffffff0085ec56c`) zeroes `SecureDT` globals (`0xfffffff007ad68d0..0x8e8 = 0`) and frees the flattened DT buffer. Any hook running in userland context (such as `seputil` at `T ≈ 7.3s`) **must** query live IOKit `IODeviceTree` objects (e.g. `[AppleSEPFirmware + 0xa8]`), **never** `SecureDTLookupEntry`.

---

## 4. Exact Memory Map & Playbook to Fix `--dualboot-sep` (`SEPROM`)

### Relevant Virtual Addresses (`VA = file_offset + 0xfffffff007004000`)
- **Trampoline Cave (`__TEXT_EXEC`):** `0xfffffff00a543000` (`foff 0x0353F000`, `0x1000` bytes allocated; currently `548` instructions = `0x890` B code + `0x100` B literal pool = `0x990` B used, `0x670` B free).
- **Runtime SEP State (`__DATA`):** `sep_state_va = 0xfffffff00aa2d000` (`uint32_t`: `0` until `AppleSEPManager::_sepBooted` `0xfffffff0095fe68c` runs, `1` thereafter).
- **`IOLog`:** `0xfffffff0085e960c` (Darwin ARM64 variadic ABI: pass variadic arguments on stack `[sp, #0]`, NOT in `x1`!).
- **`ml_static_ptovirt`:** `0xfffffff0080a352c` (`/chosen/memory-map` `"RAMDisk"` pages are permanently reserved in `mdev[0]` by `IOFindBSDRoot` `0xfffffff0086d596c` even without `rd=md0`).
- **`AppleSEPFirmware` (`com.apple.driver.AppleSEPManager`):**
  - `AppleSEPFirmware::firmwareWithMemory` / wrapper: `0xfffffff0095eb030` (`[this + 0xb8] = w3` = `_is_os_sep`: `1` for Normal OS `seputil` Selector `6`, `0` for Restore)
  - `AppleSEPFirmware::initWithMemory`: `0xfffffff0095eaf88` (`foff 0x025E6F88`)
    - `0xfffffff0095eafbc`: resolves `IODeviceTree:/chosen/memory-map` -> stores `IORegistryEntry *` at `[this + 0xa8]`
    - `0xfffffff0095eafcc`: `bl _setupSepFirmwareMemoryRegion` (`0xfffffff0095eb654`) -> stores `IOMemoryDescriptor *` at `[this + 0x88]` and `IOMemoryMap *` at `[this + 0x90]`
    - `0xfffffff0095eafd0..dc`: `ldr x8, [x21]; str x8, [this, #0xa0]` (`_sep_firmware_length`)
    - `0xfffffff0095eafe0..f0`: if `[x21, #0x08] != 0`, calls `_setupSepFirmwareManifest` (`0xfffffff0095eb718`), allocating manifest buffer descriptors into **`[this + 0xc0]`** (`IM4M` size `[x21 + 0x08]`) and optional **`[this + 0xc8]`** (`0x77c` B if `[x21 + 0x10] == 0x77c`)
    - `0xfffffff0095eaffc`: `bl _copyInData` (`0xfffffff0095eb7b4`, currently hooked by `sep_copyin_hook` @ `0xfffffff00a543660`)
  - `AppleSEPFirmware::_copyInData`: `0xfffffff0095eb7b4` (`foff 0x025E77B4`)
    - Copies firmware payload into `[this + 0x90]->getVirtualAddress()`
    - At `0xfffffff0095eb864` (`ldp x0, x8, [x20, #0xc0]`), **separately** copies the `IM4M` manifest from the input userland `IOMemoryDescriptor *` (`x19`) into `[this + 0xc0]` / `[this + 0xc8]`!
  - `AppleSEPFirmware::_mapMemoryDART`: `0xfffffff0095ec084`
  - `AppleSEPManager::_notifyOSActiveGated`: `0xfffffff009600948` (prints `"%s: SEP/OS is alive\n"` on success)

### Priority Investigation Steps for Agents
1. **Inspect & Fix Split `IM4P` / `IM4M` Copying in `AppleSEPFirmware::_copyInData` (`0xfffffff0095eb7b4..0xfffffff0095ebf00`):**
   - Disassemble the full body of `AppleSEPFirmware::_copyInData` (`0xfffffff0095eb7b4`, `~0x750` bytes) and `AppleSEPUserClient` Selector `6` (`0xfffffff0095ec8bc..0xfffffff0095eca00`) to see the exact layout of the metadata struct `x21` (`[x21 + 0x00]`, `[x21 + 0x08]`, `[x21 + 0x10]`, ...) and how `seputil` splits `sep-firmware.img4` into payload (`[this + 0x90]`) vs `IM4M` manifest (`[this + 0xc0]`).
   - Because `Preboot26` holds a static `sep-firmware.img4` signed with `SNON = 00..00`, `_copyInData` copies that stale zero-`SNON` `IM4M` into `[this + 0xc0]`, while `sep_copyin_hook` currently overwrote `[this + 0x90]` with the entire `IMG4` wrapper from `XS26SEPI`!
   - Parse the ASN.1 `IMG4` inside `XS26SEPI` (`build/sep-firmware_live.img4`, signed per-boot with live `SNON` from `fetch_im4m.py --live`) to extract the exact `IM4P` / payload slice for `[this + 0x90]` AND the live-`SNON` `IM4M` slice for `[this + 0xc0]` (updating `[x21 + 0x08]` / manifest allocation size before `_setupSepFirmwareManifest` at `0xfffffff0095eaff0`).
2. **Check Physical Contiguity of `SEPFW` in `SEPROM` (`Tz0` / `dart-sep`):**
   - Disassemble `AppleSEPFirmware::_mapMemoryDART` (`0xfffffff0095ec084`) and `AppleSEPBooter::bootSEP` to check whether `SEPROM` receives a DART IOVA (`slave addr = 0x9540000` is Shmbuf) or a raw physical address / contiguous DART mapping for `SEPFW`.
   - If `SEPROM` requires physically contiguous memory for `SEPFW`, carve an `8 MiB` region early at boot (or in `/chosen/memory-map` `"SEPFW"`) before physical pages fragment, instead of late `cpm_allocate`.
3. **Decode the `SEPROMPanicBuffer.cpp:71` Hex Payload:**
   - Check whether the 128-byte hex dump printed in `"SEP ROM boot panic. 0x..."` is encrypted with SEP GID or structured status words, and compare against `AppleSEPBooter::_bootAction` status transitions (`SEP status: 1 -> SEP accepted Tz0 -> SEP status: 2 -> SEP booting`).

---

## 5. Adapting NAND Partition Sizes (64 GB / 256 GB / 512 GB)

If the target iPhone XS does not use the default 256 GB split (`disk0s1 = 168,778,792,960 B` = `0x274c000000`, `disk0s2 = 87,220,137,984 B`), update:
1. `scripts/relink_kexts.py` — `skip_ios16_apfs_container` (indices `67..69`, 48-bit immediate `41205760 * 4096` = `disk0s1` byte size).
2. `scripts/build_dtree.py` — `xnu-root-matching` `Size` (`87220137984` = `disk0s2` byte size).
3. `scripts/install_dualboot_usb.py` — `DISK0S1_BYTES` and `DISK0S2_BYTES`.
