# iPhone XS (`iPhone11,2` / `D321AP`) — iOS `26.0.1` (`23A355`) Port

[English](README.md) | [Русский](README.ru.md)

Port of **iOS `26.0.1` (`23A355`, Darwin `25.0.0`, `RELEASE_ARM64_T8020`)** to **iPhone XS** (`iPhone11,2`, board `D321AP`, Apple A12 Bionic `T8020`, `CPID 0x8020`, `BDID 0x0e`) running as a non-destructive APFS Dual-Boot on `/dev/disk0s2` alongside an untouched primary iOS installation on `/dev/disk0s1`.

---

## 1. Hardware Status on Physical `D321AP`

| Subsystem | Status | Implementation |
|---|---|---|
| **XNU `25.0.0` (`23A355`) + 13 `D321AP` Kexts** | **Working** | Zero-shift `MH_FILESET` relinker (`scripts/relink_kexts.py`): injects 6 native `23A355` kexts (`iPhone12,3`) + 7 `18.7.12` kexts (`iPhone11,2`, mapped via `194,159`-entry symbol map) into 20 pruned iPad kext cavities (`DATA_EXT = 0`, 4 KB page-phase preserved, `442,093` PAC/64-bit chained fixups + `#pragma pack(4)` `kmod_info.address` `+0x9c` updated). |
| **Display (`5.8"` OLED `2436×1125` `@3x`, `60 fps`)** | **Working** | `AppleMobileDispH11P` (`disp0,t8020`) + `AppleSummitLCD` (`lcd,summit`) + `AppleAcornDisplayPMU` (`i2c3/display-pmu @ 0x2a`). Verbose `vcputc` console mutes `gc_enabled = 0` only on `kPEReleaseScreen` (`w2 == 5`) when `CAWindowServer` acquires `IOMobileFramebuffer` and re-enables `gc_enabled = 1` on panic. |
| **GPU (`Apple A12 G11P` / `AGXMetalA12`, `60 fps`, Liquid Glass & Blur)** | **Working** | `AGXFirmwareKextG11PRTBuddy` + `armfw_g11p.im4p` (`26.0.1`) + hybrid `Cryptex1,SystemOS` (`scripts/update_gpu_cryptex_usb.py`): `iPad11,2` `23A355` `arm64e` `dyld_shared_cache` (`AGXMetalA12.bundle`) + precompiled `applegpu_g11p` (`0x01000013 / 0x72`) `QuartzCore.framework/default.metallib` + `@3x` `.car` overlays from `iPhone12,3`. Prunes 35 thin A13 `G12P` (`0x01000013 / 0xd2`) binary shader archives for `AIR64` `MTLCompilerService` fallback. |
| **Multitouch (`spi1/multi-touch`, `hid-transport,k1`)** | **Working** | **(1)** `nop`s 12 1-bit `and w8, w8, #0x1` register truncations in `AppleAcornDisplayPMU::configureFromDT` (`0x027D8E28..0x027D9454`), restoring Acorn Reg `0x22` (`seq_trg = 0x04`) and Reg `0x05` (`enable = 0x09 -> 0x0F`, Touch TX boost rail bit 3 `0x08`); **(2)** `aht_get_mt_personality` (`0x02045DE0`) publishes retail `"C1R1FC0,3\0"` (`FW 0x0953`) when Stage-2 `iBEC` strips `hid-merge-personality`; **(3)** `aid_try_preload_mtfw` (`0x0213C724`) + `0x01FC2350` `nop` preloads `D321_Multitouch.im4p` (`XS26MTFW` from `RAMDisk`) via `OSUnserializeXML`. |
| **Wi-Fi (`BCM4377`, `wlan-pcie,bcm4377`)** | **Working** | Scan, WPA2/WPA3 association, DHCP, internet. Installs `DriverKit` `dyld_shared_cache_arm64e` on RootFS + 42 `IOFileValidation`-matched `C-4377__s-B2` (`16.20.382`, `aladdink.trx`) files + `{aladdink,geniek}-PlatformConfig.plist` (`build/stage2/wifi_bt_d321ap_26.xs26ar`). |
| **Bluetooth (`BCM4377B2`, `bluetooth,n88`)** | **Working** | PCIe `AppleBluetoothModule` + 16 `BCM4377B2` (`21.1.238`) firmware files. |
| **Baseband (`Intel XMM7560` / `ICE18`, `baseband,d101`, `BbChipID 0x5E`)** | **Initialized** | PCIe `AppleBasebandD101` / `AppleBasebandPCIICEControl` / `AppleBasebandPCIICEPDP` + read-only harvesting (`scripts/sync_system26_usb.py`) of `ICE18*.bbfw`, personalized `psi_ram.bin`, and `bbticket.der` from `/dev/disk0s1` into `Preboot26` and `System26`. |
| **USB (`480 Mbps` Lightning) & VBUS Charging** | **Working** | `usbmuxd` enumeration (`lockdownd` `:62078`, `restored_external`, and `/usr/sbin/xs26_diag` on `usbmuxd:2222`) + VBUS charging without SEP/AIDBus handshake (`Port-Lightning::getVBUSDetect`, `IOAccessoryManager::isBootedFromRamDisk`, `IOAccessoryDock9Pin`, `AccessoryUSBConnectShim::publishResourcesGated`). |
| **NVMe, Dual-Boot APFS, Audio, Haptics, Chargers, PMU** | **Working** | `AppleANS2CGNVMeController`, 7-volume APFS `Container26` on `/dev/disk0s2`, `AppleAPFSContainerScheme::probe` isolation of `/dev/disk0s1`, unsealed `System` live mount (`handle_live_fs_mount`), `FSIOC_KERNEL_ROOTAUTH` skip, `ver=2` Static TrustCache (`4,110` CDHashes, `caps=0x7` Launch Constraints), `AppleSPMIPMU`, `AppleARMRTC`, `AppleCS42L75Audio`, `AppleCS35L27Amp`, `AppleHapticsSupportCallan`, `AppleC26Charger`, `AppleSMCWirelessCharger`, `AppleAD5860`, `AppleIDV`. |
| **SEP (`18.7.12` Normal OS `sepi`) & Apple Activation** | **Broken (Panic)** | `--dualboot` (no-SEP) boots cleanly into `Setup.app` GUI, but Apple Activation fails without hardware SEP attestation (`mobileactivationd`). `--dualboot-sep` panics at `@SEPROMPanicBuffer.cpp:71` during `seputil` `bootSEP` (details below). |

---

## 2. Donor Firmware Matrix

- **Kernel, A12 SoC/GPU Coprocessors, `Cryptex1,SystemOS` (`AGXMetalA12` DSC + `G11P` `QuartzCore.metallib`), Restore Ramdisk:**
  iPad mini 5 (`iPad11,2` / `J211AP`) — `iPad_Spring_2019_26.0.1_23A355_Restore.ipsw`
  `https://updates.cdn-apple.com/2025FallFCS/fullrestores/093-44453/A327B452-6012-47D2-B0B4-B0C75682667D/iPad_Spring_2019_26.0.1_23A355_Restore.ipsw`
- **Userland (`RootFS` + `Cryptex1,AppOS`), `@3x` `.car` Assets, 6 Native `23A355` Kexts:**
  iPhone 11 Pro (`iPhone12,3` / `D421AP`) — `iPhone12,3,iPhone12,5_26.0.1_23A355_Restore.ipsw`
  `https://updates.cdn-apple.com/2025FallFCS/fullrestores/093-44804/921E3C8D-1CE1-4C74-899F-2829E5C29E9D/iPhone12,3,iPhone12,5_26.0.1_23A355_Restore.ipsw`
- **`D321AP` DeviceTree, `BuildManifest`, Board Coprocessors (`AOP`, `Multitouch`, `Callan`, `Haptics`, `WirelessPower`, `SEP`), 7 `18.7.12` Kexts:**
  iPhone XS (`iPhone11,2` / `D321AP`) — `iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`
  `https://updates.cdn-apple.com/2026WinterFCS/6cd704b1-a653-4be2-a909-507c6058dcbb/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`

---

## 3. Current Blocker: `--dualboot-sep` (`SEPROM` Panic `@SEPROMPanicBuffer.cpp:71`)

### Why SEP Is Required
In `--dualboot` (`sepfw-load-at-boot = 0`), iOS `26.0.1` boots reliably to `Setup.app` with 60 fps Metal, Touch, Wi-Fi, and USB, but `mobileactivationd` cannot generate hardware FairPlay/AKS activation info without a running Normal OS SEP (`sepi`).

Stage-2 `iBEC` cannot run `rsepfirmware`: doing so exits `SEPROM` into `RestoreSEP` (`rsep`), which lacks Normal OS `sks`/`xars`/`scrd` endpoints and prevents userland `/usr/libexec/seputil` from loading `sepi`. Therefore `iBEC` boots XNU without `rsepfirmware`, leaving physical A12 SEP in `SEPROM` until `launchd` invokes `seputil` (Selector `6` on `AppleSEPUserClient`) at `T ≈ 7.3s`.

### Already Solved on the `--dualboot-sep` Path
1. **Pre-`seputil` `launchd` deadlocks:** Runtime `"sep-booted"` state (`is_sep_ready` / `mark_sep_booted` @ `0xfffffff0095fe68c`) keeps `AppleSEPKeyStore::shouldUseSEP` and `AppleSEPCredentialManager::isSEPAvailable/shouldUseSEP` at `0` and caps `xars` (`50 ms`) / `scrd` (`67 ms`) waits until `seputil` finishes, switching to `45 s` / `68.7 s` afterward.
2. **Missing `/chosen/memory-map` `"SEPFW"` & `cpm_allocate` hang:** `sep_alloc_sepfw_mem` (`0x025E7678`) allocates an `8 MiB` `16 KiB`-aligned scatter-gather `IOBufferMemoryDescriptor` (`options = 0x03`), mapped via `IOMemoryDescriptor::map(0)` (`sep_map_sepfw_mem`, `0x025E7684`).
3. **Per-boot live `SNON` (`SepNonce`) signing:** `scripts/fetch_im4m.py --live` reads live `NONC` + 20-byte `SNON` from Stage-2 `iBEC` (`irecovery -q`), signs `18.7.12` `sep-firmware_live.img4` via Apple TSS, appends `XS26SEPI` after `XS26MTFW` in `RAMDisk`, and `sep_copyin_hook` (`0x025E6FFC` -> `0xfffffff00a543660`) reads `"RAMDisk"` from `[this + 0xa8]->getProperty("RAMDisk")`.

### Remaining Root Causes to Fix
1. **Separate `IM4M` manifest buffer in `AppleSEPFirmware::initWithMemory` (`0xfffffff0095eaf88`):**
   - `0xfffffff0095eafec..0xfffffff0095eaff0` calls `0xfffffff0095eb718` (`_setupSepFirmwareManifest`), allocating separate manifest buffer descriptors at `[this + 0xc0]` / `[this + 0xc8]` using metadata `x21` parsed by userland `seputil` from `Preboot26`'s static `sep-firmware.img4` (`SNON = 00..00`).
   - Inside `_copyInData` (`0xfffffff0095eb7b4`), `0xfffffff0095eb864` (`ldp x0, x8, [x20, #0xc0]`) copies the old zero-`SNON` `IM4M` into `[this + 0xc0]`/`[this + 0xc8]`, whereas `sep_copyin_hook` currently overwrites only `[this + 0x90]` (`_sep_firmware_map`).
   - **Fix direction:** Hook `AppleSEPFirmware::initWithMemory` at entry (`0xfffffff0095eaf88`) or parse the ASN.1 `IMG4` in `XS26SEPI` into `IM4P` + live-`SNON` `IM4M` and update **both** `[this + 0x90]` (payload) and `[this + 0xc0]`/`[this + 0xc8]` (manifest + lengths in `x21`).
2. **Physical contiguity of `SEPFW` for `SEPROM` `Tz0` / `dart-sep`:**
   - Verify whether physical A12 `SEPROM` (`SEP accepted Tz0 -> SEP status: 2 -> SEP booting`) requires a physically contiguous `SEPFW` range rather than a multi-segment scatter-gather `IOBufferMemoryDescriptor` (can be reserved early in `/chosen/memory-map` `"SEPFW"` before RAM fragmentation without running `rsepfirmware`).
3. **`SNON` / `BPR` state across tethered Stage-2 `iBEC` -> `bootx`:**
   - Confirm `SEPROM` does not rotate or invalidate `SNON` between `irecovery -q` in Stage-2 `iBEC` and `AppleSEPBooter::bootSEP`.

---

## 4. Repository Layout

- `build/` — Prebuilt artifacts ready to sign and boot:
  - `kernelcache.d321ap_26.im4p` — Patched Darwin `25.0.0` kernelcache (13 `D321AP` kexts + 68 static patches + 21 `arm64e` trampolines)
  - `DeviceTree.d321ap_26_{ramdisk,dualboot,dualboot_console,dualboot_sep,touchdiag}.{raw,im4p}` — Hybrid `D321AP` DeviceTrees
  - `trustcache_26_full_dualboot.{raw,im4p}` (`ver=2`, `4,110` CDHashes w/ Launch Constraints) & `trustcache_diag.{raw,im4p}` (`ver=1`, `359` CDHashes)
  - `ramdisk_mtfw_dualboot.{raw,im4p}` — `XS26MTFW` in-kernel `D321_Multitouch` bundle
  - `coproc_26_d321ap/*.im4p` — All 12 `D321AP` + Darwin 25 coprocessor & SEP `.im4p` firmwares
  - `stage2/wifi_bt_d321ap_26.xs26ar` (`DriverKit` `arm64e` DSC + `BCM4377` Wi-Fi/BT) & `d321ap_board_support.tar.gz` (`D321AP` audio/haptics profiles)
  - `xs26_diag` (`arm64e` `usbmuxd:2222` daemon), `symmap_18_to_26.json` (`194,159` symbols), `symmap_p11_26_to_m5_26.json`, `meta_*.json`
- `patches/` — Standalone patch specifications:
  - [`patches/PATCHES.md`](patches/PATCHES.md) — Complete table of all 68 static patches, 27 callsite hooks, 21 `arm64e` trampolines, 13 relocated kexts, DeviceTree & userland edits
  - [`patches/kernel_static_patches.json`](patches/kernel_static_patches.json) — Machine-readable JSON of all kernel patches & hooks
  - [`patches/kernel_trampolines.s`](patches/kernel_trampolines.s) — Disassembled `arm64e` source of all 548 trampoline instructions (`0xfffffff00a543000`)
  - [`patches/ported_kexts_d321ap.json`](patches/ported_kexts_d321ap.json), [`patches/devicetree_d321ap_26.json`](patches/devicetree_d321ap_26.json), [`patches/system26_userland_patches.json`](patches/system26_userland_patches.json)
- `devicetrees/` & `manifests/` — Donor raw/IM4P DeviceTrees and `BuildManifest.plist` files
- `scripts/` — Relinker, DeviceTree builder, TSS client, USB Dual-Boot installer, and bare-metal QEMU `arm64e` EL1 verifier
- [`AGENTS.md`](AGENTS.md) — Structured instructions, memory map, invariants, and SEP debugging playbook for AI coding agents

---

## 5. Usage

### Dependencies (macOS + Xcode Command Line Tools)
```bash
brew install blacktop/tap/ipsw libirecovery libimobiledevice qemu
```

### Boot Using Prebuilt `build/` Artifacts (from Stage-2 `iBEC`, `IBFL=0x3c`)
```bash
# 1. Fetch personal IM4M ticket for your iPhone XS
PYTHONPATH=scripts python3 scripts/fetch_im4m.py --out build/manifest_live.im4m

# 2. Wrap prebuilt IM4Ps into personal IMG4s and boot
./scripts/pack_and_send.sh --dualboot       # Working no-SEP NAND Dual-Boot (60fps GUI + Touch + Wi-Fi + USB)
./scripts/pack_and_send.sh --dualboot-sep   # Experimental NAND Dual-Boot with live-SNON 18.7.12 SEP
```

### Modify Kernel Patches & Verify Offline in QEMU `arm64e` EL1
```bash
PYTHONPATH=scripts python3 scripts/fetch_donors.py
PYTHONPATH=scripts python3 scripts/relink_kexts.py
PYTHONPATH=scripts python3 scripts/verify_offline.py
```

> **NAND Partition Size Note:** `skip_ios16_apfs_container` (`scripts/relink_kexts.py`), `DISK0S1_BYTES` / `DISK0S2_BYTES` (`scripts/install_dualboot_usb.py`), and `xnu-root-matching` `Size` (`scripts/build_dtree.py`) default to a **256 GB** split (`disk0s1 = 168,778,792,960 B`, `disk0s2 = 87,220,137,984 B`). Adjust those byte sizes to match your GPT layout on 64 GB or 512 GB units before rebuilding.
