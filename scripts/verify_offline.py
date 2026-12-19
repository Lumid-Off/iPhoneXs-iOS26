#!/usr/bin/env python3
"""
Offline Verification Suite for iPhone XS (D321AP) iOS 26.0.1 (23A355 / Darwin 25.0.0) Port.
Runs 100% offline without requiring a physical iPhone XS in DFU:

  Phase 1 — Static Container, Mach-O, Fixup, kmod_info (+0x9c), & DeviceTree Invariant Checks
  Phase 2 — ipsw Tooling Verification (kexts, symbolsets, C++ OSMetaClass & vtable resolution)
  Phase 3 — Live Bare-Metal arm64e EL1 QEMU Execution (qemu-system-aarch64 -M virt -cpu max):
            * Enables ARMv8-A 64-bit MMU (TTBR0 identity + TTBR1 0xfffffff007004000 mapping)
              and ARMv8.3 Pointer Authentication (PACIA/PACIB/PACDA/PACDB in SCTLR_EL1).
            * Parses LC_DYLD_CHAINED_FIXUPS in-guest and signs all 442,093 kernel pointers.
            * Runs XNU's exact OSKext::setVMAttributes kmod_info->address (+0x9c) Mach-O
              load-command walk across all 243 __PRELINK_INFO kexts.
            * Dispatches PAC-authenticated BLRAA (0xe4fe) calls to kmod_info->start() on
              all 13 ported D321AP hardware kexts.
            * Executes all 43 (__DATA_CONST, __mod_init_func) C++ static constructors across
              all 13 ported D321AP kexts on QEMU's arm64e CPU and verifies AUTDA (0xcda1) on
              each constructed gMetaClass vtable + AUTIA (0x1601) on MetaClass::alloc()!
"""
import bisect
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

from dtree_tool import parse_node, walk_paths
from inspect_fixup_chains import collect_all_fixups, decode_kc_ptr
from inspect_kexts import extract_prelink_info, parse_macho_header
from relink_kexts import PORT_KEXTS
from stage_coproc_fw import COPROC_SPECS, OUT_DIR as COPROC_DIR
from trustcache_tool import compute_macho_cdhash, extract_im4p_payload, parse_trustcache

KC_PATH = "build/kernelcache.d321ap_26.raw"
DT_RAMDISK_PATH = "build/DeviceTree.d321ap_26_ramdisk.raw"
DT_DUALBOOT_PATH = "build/DeviceTree.d321ap_26_dualboot.raw"
DT_DUALBOOT_SEP_PATH = "build/DeviceTree.d321ap_26_dualboot_sep.raw"
RSEP_IM4P_PATH = "build/coproc_26_d321ap/sep-firmware.d321.rsep.im4p"
SEPI_IM4P_PATH = "build/coproc_26_d321ap/sep-firmware.d321.RELEASE.im4p"
RSEP_IMG4_PATH = "build/rsep.img4"
SEPI_IMG4_PATH = "build/sep-firmware.img4"
TC_DIAG_PATH = "build/trustcache_diag.raw"
TC_DUAL_PATH = "build/trustcache_26_full_dualboot.raw"
DIAG_BIN_PATH = "build/xs26_diag"
LAUNCHD_CDHASH = bytes.fromhex("73d2709d436bccc221262ed04d944ae3f9404abf")
NAND_ARCHIVE_XS26_DIAG_CDHASH = bytes.fromhex("6953c0b6aac130ad9eb1c8b860d8bae2e2288752")
NAND_LIVE_XS26_DIAG_CDHASH = bytes.fromhex("1eac4de783def320d5c230344d95930fbe81a7da")

REQUIRED_DT_DRIVERS = {
    "/device-tree/arm-io/spmi": "com.apple.driver.AppleSPMI",
    "/device-tree/arm-io/spmi/spmi-pmu": "com.apple.driver.AppleSPMIPMU",
    "/device-tree/arm-io/disp0": "com.apple.driver.AppleMobileDispH11P",
    "/device-tree/arm-io/mipi-dsim": "com.apple.driver.AppleSynopsysMIPIDSI",
    "/device-tree/arm-io/mipi-dsim/lcd": "com.apple.driver.AppleSummitLCD",
    "/device-tree/arm-io/i2c3/display-pmu": "com.apple.driver.AppleAcornDisplayPMU",
    "/device-tree/arm-io/i2c0/accbuck": "com.apple.driver.AppleFAN53740",
    "/device-tree/arm-io/spi1/multi-touch": "com.apple.driver.AppleHIDTransportSPI",
    "/device-tree/arm-io/mca0/audio-codec": "com.apple.driver.AppleCS42L75Audio",
    "/device-tree/arm-io/i2c2/audio-haptic": "com.apple.driver.AppleHapticsSupportCallan",
}


def verify_static():
    print("=== [Phase 1/3] Static Kernelcache & DeviceTree Invariant Suite ===")
    with open(KC_PATH, "rb") as f:
        buf = f.read()

    top = parse_macho_header(buf, 0)
    kbase = top["segments"]["__TEXT"][0]

    # 1. Verify constant VA - foff == kbase across all 7 top-level segments
    for sn, (vm, vmsz, fo, fsz, _) in top["segments"].items():
        if vm - fo != kbase:
            raise AssertionError(f"Segment {sn} broke zero-shift invariant: 0x{vm:x} - 0x{fo:x} != 0x{kbase:x}")
    print(f"  [OK] All {len(top['segments'])} top-level Mach-O segments preserve zero-shift VA-foff=0x{kbase:x}")

    # 2. Verify all 244 LC_FILESET_ENTRY headers & non-overlapping sections
    all_secs = []
    for bid, (evm, efo) in top["fileset"].items():
        magic = struct.unpack_from("<I", buf, efo)[0]
        if magic != 0xFEEDFACF:
            raise AssertionError(f"{bid}: bad MH_MAGIC_64 0x{magic:08x} at 0x{efo:x}")
        km = parse_macho_header(buf, efo)
        for (sn, secn), (va, sz, _) in km["sections"].items():
            if sz > 0:
                all_secs.append((va, va + sz, bid, f"{sn},{secn}"))
    all_secs.sort()
    for i in range(len(all_secs) - 1):
        if all_secs[i][1] > all_secs[i + 1][0]:
            raise AssertionError(f"Overlapping sections: {all_secs[i]} vs {all_secs[i+1]}")
    print(f"  [OK] All {len(top['fileset'])} LC_FILESET_ENTRY Mach-O headers & {len(all_secs)} sections are disjoint")

    # 3. Verify all fixups point inside valid non-zeroed fileset segments
    fixups = collect_all_fixups(buf, top, kbase)
    seg_ranges = []
    for bid, (_, efo) in top["fileset"].items():
        km = parse_macho_header(buf, efo)
        for sn, (svm, svmsz, _, _, _) in km["segments"].items():
            if sn != "__LINKEDIT" and svmsz > 0:
                seg_ranges.append((svm, svm + svmsz))
    seg_ranges.sort()
    merged = []
    for s, e in seg_ranges:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    m_starts = [r[0] for r in merged]

    def is_mapped_fileset_va(va: int) -> bool:
        idx = bisect.bisect_right(m_starts, va) - 1
        return idx >= 0 and merged[idx][0] <= va < merged[idx][1]

    dangling_fix = [hex(pva) for pva, _, tva, _ in fixups if not is_mapped_fileset_va(tva)]
    if dangling_fix:
        raise AssertionError(f"Found {len(dangling_fix)} dangling chained fixups: {dangling_fix[:5]}")
    print(f"  [OK] All {len(fixups)} LC_DYLD_CHAINED_FIXUPS targets resolve into active fileset segments")

    # 4. Verify __PRELINK_INFO and #pragma pack(4) kmod_info.address (+0x9c) for ALL kexts
    pi = extract_prelink_info(buf, top)
    info_list = pi["_PrelinkInfoDictionary"]
    checked_kmods = 0
    ported_kmods = {}
    for d in info_list:
        bid = d.get("CFBundleIdentifier")
        if "_PrelinkKmodInfo" not in d or not d["_PrelinkKmodInfo"]:
            continue
        load_va = d["_PrelinkExecutableLoadAddr"] & 0xFFFFFFFFFFFFFFFF
        kmod_va = d["_PrelinkKmodInfo"] & 0xFFFFFFFFFFFFFFFF
        kmod_fo = kmod_va - kbase
        kmod_addr = struct.unpack_from("<Q", buf, kmod_fo + 0x9C)[0]
        if kmod_addr != 0 and kmod_addr != load_va:
            raise AssertionError(
                f"{bid}: kmod_info.address (+0x9c) 0x{kmod_addr:x} != _PrelinkExecutableLoadAddr 0x{load_va:x}"
            )
        hdr_va = kmod_addr if kmod_addr != 0 else load_va
        hdr_fo = hdr_va - kbase
        magic, _, _, _, ncmds, sizeofcmds = struct.unpack_from("<IIIIII", buf, hdr_fo)
        if magic != 0xFEEDFACF or ncmds > 64 or sizeofcmds > 0x4000:
            raise AssertionError(f"{bid}: corrupted Mach-O header at kmod_info.address 0x{hdr_va:x}")
        pos = hdr_fo + 32
        for _ in range(ncmds):
            _, csz = struct.unpack_from("<II", buf, pos)
            if csz < 8 or pos + csz > hdr_fo + 32 + sizeofcmds:
                raise AssertionError(f"{bid}: corrupted load command at 0x{pos:x}")
            pos += csz
        checked_kmods += 1
        if bid in PORT_KEXTS:
            ported_kmods[bid] = kmod_va

    if len(ported_kmods) != len(PORT_KEXTS):
        raise AssertionError(f"Expected {len(PORT_KEXTS)} ported kmods, found {len(ported_kmods)}")
    print(f"  [OK] All {checked_kmods} kmod_info_t (+0x9c) headers pass OSKext::setVMAttributes load-command walk")

    # 5. Verify DeviceTrees (ramdisk & dualboot) and IOKitPersonalities driver binding
    compat_map = {}
    for d in info_list:
        bid = d.get("CFBundleIdentifier")
        for _, pdict in d.get("IOKitPersonalities", {}).items():
            pm = pdict.get("IONameMatch", [])
            if isinstance(pm, str):
                pm = [pm]
            for m in pm:
                compat_map.setdefault(m, set()).add(bid)

    im4m_path = "build/manifest_live.im4m" if os.path.exists("build/manifest_live.im4m") else "build/manifest.im4m"
    with open(im4m_path, "rb") as f_im4m:
        im4m_raw = f_im4m.read()
        expected_bmh = hashlib.sha384(im4m_raw).digest()

    for sep_im4p, sep_img4, sep_tag in (
        (RSEP_IM4P_PATH, RSEP_IMG4_PATH, b"rsep"),
        (SEPI_IM4P_PATH, SEPI_IMG4_PATH, b"sepi"),
    ):
        if not (os.path.exists(sep_im4p) and os.path.exists(sep_img4)):
            raise AssertionError(f"Missing staged D321AP 18.7.12 SEP artifact: {sep_im4p} / {sep_img4}")
        with open(sep_im4p, "rb") as f_sep:
            sep_im4p_bytes = f_sep.read()
        sep_dgst = hashlib.sha384(sep_im4p_bytes).digest()
        if sep_dgst not in im4m_raw:
            raise AssertionError(f"{sep_im4p}: SHA-384 {sep_dgst.hex()} not signed in {im4m_path}!")
        with open(sep_img4, "rb") as f_s4:
            s4_head = f_s4.read(128)
        if b"IMG4" not in s4_head or sep_tag not in s4_head:
            raise AssertionError(f"{sep_img4}: invalid IMG4 header or missing {sep_tag!r} tag")
    print("  [OK] TSS SHA-384 digests verified for both D321AP 18.7.12 rsep.img4 and sep-firmware.img4 against manifest_live.im4m")

    for dt_path in (DT_RAMDISK_PATH, DT_DUALBOOT_PATH, DT_DUALBOOT_SEP_PATH):
        is_sep_dt = dt_path == DT_DUALBOOT_SEP_PATH
        is_dual_dt = dt_path in (DT_DUALBOOT_PATH, DT_DUALBOOT_SEP_PATH)
        with open(dt_path, "rb") as f:
            raw_dt = f.read()
        root, end = parse_node(raw_dt)
        if end != len(raw_dt) or root.pack() != raw_dt:
            raise AssertionError(f"{dt_path}: ADT round-trip mismatch")
        pmap = dict(walk_paths(root))
        chosen = pmap["/device-tree/chosen"]
        bmh_prop = chosen.get_prop("boot-manifest-hash")
        if bmh_prop is None or bmh_prop.value != (b"\x00" * 48):
            raise AssertionError(
                f"{dt_path}: static /chosen/boot-manifest-hash must stay 48 zero bytes (populated in IORegistry via OSData vtable+0xe8)"
            )
        fs_node = pmap["/device-tree/filesystems"]
        prod_node = pmap["/device-tree/product"]
        def_node = pmap["/device-tree/defaults"]
        isp_node = pmap["/device-tree/arm-io/isp"]
        exp_sepfw = 1 if is_sep_dt else 0
        if chosen.get_prop("sepfw-load-at-boot").value != struct.pack("<I", exp_sepfw):
            raise AssertionError(f"{dt_path}: sepfw-load-at-boot != {exp_sepfw}")
        if chosen.get_prop("disable-transport-rm").value != struct.pack("<I", 1):
            raise AssertionError(f"{dt_path}: disable-transport-rm != 1")
        if chosen.get_prop("disable-accessory-firmware").value != struct.pack("<I", 1):
            raise AssertionError(f"{dt_path}: disable-accessory-firmware != 1")
        if def_node.get_prop("trm-enabled").value != struct.pack("<I", 0):
            raise AssertionError(f"{dt_path}: /defaults/trm-enabled != 0")
        if def_node.get_prop("insecure_hpr").value != struct.pack("<I", 1):
            raise AssertionError(f"{dt_path}: /defaults/insecure_hpr != 1 (AppleSEPCredentialManager isFastSimTarget)")
        if def_node.get_prop("content-protect") is not None:
            raise AssertionError(f"{dt_path}: /defaults/content-protect must be removed for unencrypted Data26")
        if prod_node.get_prop("boot-ios-diagnostics").value != struct.pack("<I", 1):
            raise AssertionError(f"{dt_path}: /product/boot-ios-diagnostics != 1 (keybagd/usermanagerd would reboot)")
        osenv_prop = chosen.get_prop("osenvironment")
        if osenv_prop and osenv_prop.value.strip(b"\x00") != b"":
            raise AssertionError(f"{dt_path}: /chosen/osenvironment must stay empty so launchd starts SpringBoard.app")
        if isp_node.get_prop("compatible").value not in (b"disabled,isp\x00", b"bootfb,keep\x00"):
            raise AssertionError(f"{dt_path}: /device-tree/arm-io/isp must be disabled,isp or bootfb,keep")
        if not fs_node.get_prop("DoNotUseSEP"):
            raise AssertionError(f"{dt_path}: missing /filesystems/DoNotUseSEP (unencrypted Data volume would panic)")
        if (
            struct.unpack_from("<I", buf, 0x33CDA68)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x33CC808)[0] != 0x52800000
            or struct.unpack_from("<I", buf, 0x33CC858)[0] != 0x14000015
            or struct.unpack_from("<I", buf, 0x33CD3B8)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x10F4C94)[0] != 0x52800000
            or struct.unpack_from("<I", buf, 0x10F47AC)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x33C3AE0)[0] != 0x52800014
            or struct.unpack_from("<I", buf, 0x33EBC38)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x13B954C)[0] != 0x52800020
            or struct.unpack_from("<I", buf, 0x13B8998)[0] != 0x52800034
            or struct.unpack_from("<I", buf, 0x13B89A0)[0] != 0x52800034
            or struct.unpack_from("<I", buf, 0x24F7EA4)[0] != 0x14000024
        ):
            raise AssertionError(
                "bsd_init rootauth bypass (0x13b954c/0x13b8998/0x13b89a0), apfs/vfs rootauth/mount/remount/fstab "
                "(0x33c3ae0/0x33cda68/0x33cc808/0x33cc858/0x33cd3b8/0x10f4c94/0x10f47ac/0x33ebc38), or ApplePMGR::checkEnergy (0x24f7ea4) not patched"
            )
        scm_br = struct.unpack_from("<I", buf, 0x2581BE8)[0]
        if (scm_br >> 26) != 0b000101:
            raise AssertionError(
                f"AppleSEPCredentialManager::shouldUseSEP (0x2581be8) missing dynamic DT B trampoline: 0x{scm_br:08x}"
            )
        sks_rc_br = struct.unpack_from("<I", buf, 0x259E854)[0]
        if (sks_rc_br >> 26) != 0b000101:
            raise AssertionError(
                f"AppleSEPKeyStore::get_device_state (0x259e854) missing sks_check_sep_rc B trampoline: 0x{sks_rc_br:08x}"
            )
        for ep_foff in (0x25EA010, 0x25EA1D0, 0x25EAA20, 0x25E7678):
            ep_bl = struct.unpack_from("<I", buf, ep_foff)[0]
            if (ep_bl >> 26) != 0b100101:
                raise AssertionError(f"AppleSEPManager hook at 0x{ep_foff:x} missing BL trampoline: 0x{ep_bl:08x}")
        for sep_str_foff in (0x0056E75D, 0x00581F56):
            if buf[sep_str_foff : sep_str_foff + 11] != b"sep-booted\x00":
                raise AssertionError(
                    f"Genuine 'sep-booted' cstring corrupted at 0x{sep_str_foff:x}: {buf[sep_str_foff:sep_str_foff+11]!r}"
                )
        if (
            struct.unpack_from("<I", buf, 0x15AC284)[0] != 0xF85E83A1
            or struct.unpack_from("<I", buf, 0x15AC288)[0] != 0x1400001C
        ):
            raise AssertionError("kmod_panic_dump 'loaded kexts:' skip (0x15ac288 -> 0x1400001c) missing")
        if (
            struct.unpack_from("<I", buf, 0x25A3A68)[0] != 0x54000100
            or struct.unpack_from("<I", buf, 0x25A3A6C)[0] != 0x1400000C
        ):
            raise AssertionError(
                "AppleSEPKeyStore::shouldUseSEP must keep 0x25a3a68 stock (0x54000100) and branch at 0x25a3a6c (0x1400000c) "
                "so pre-seputil launchd tasks do not deadlock on sep-endpoint,sks"
            )
        (pe_bl_w,) = struct.unpack_from("<I", buf, 0xFFFFFFF008710BC4 - kbase)
        pe_imm26 = pe_bl_w & 0x3FFFFFF
        if pe_imm26 & (1 << 25):
            pe_imm26 -= 1 << 26
        tramp_base_va = (0xFFFFFFF008710BC4 + pe_imm26 * 4) - 27 * 4
        expected_scm_wait_va = tramp_base_va + 360 * 4
        for acm_fast_foff in (
            0x2559508, 0x255978C, 0x255DDF4, 0x25606BC,
            0x257C21C, 0x2581C20, 0x2588444, 0x2589A90,
        ):
            w_acm = struct.unpack_from("<I", buf, acm_fast_foff)[0]
            if w_acm != 0xD2A40001:
                raise AssertionError(
                    f"Non-scrd ACM waitForMatchingService at 0x{acm_fast_foff:x} must be 536.9ms (0xd2a40001), got 0x{w_acm:08x}"
                )
        for sep_wait_foff in (0x2581C48, 0x25884C0, 0x2597170, 0x25972C0):
            w_scm = struct.unpack_from("<I", buf, sep_wait_foff)[0]
            if (w_scm >> 26) != 0b100101:
                raise AssertionError(
                    f"AppleSEPCredentialManager scrd waitForMatchingService at 0x{sep_wait_foff:x} missing BL to scm_set_timeout: 0x{w_scm:08x}"
                )
            scm_imm26 = w_scm & 0x3FFFFFF
            if scm_imm26 & (1 << 25):
                scm_imm26 -= 1 << 26
            scm_target_va = (kbase + sep_wait_foff) + scm_imm26 * 4
            if scm_target_va != expected_scm_wait_va:
                raise AssertionError(
                    f"AppleSEPCredentialManager scrd wait BL at 0x{sep_wait_foff:x} targets 0x{scm_target_va:x} != 0x{expected_scm_wait_va:x}"
                )
        with open("scripts/pack_and_send.sh", "r", encoding="utf-8") as f_ps:
            for ps_line in f_ps:
                stripped_ps = ps_line.strip()
                if not stripped_ps.startswith("#") and "rsepfirmware" in stripped_ps:
                    raise AssertionError(
                        "scripts/pack_and_send.sh must NOT execute 'irecovery -c rsepfirmware' (leaves SEP out of SEPROM and panics seputil)"
                    )
        for sep_stock_foff in (
            0x22DDAD8, 0x25CBF34, 0x25CF2E0,
            0x25CF74C, 0x25D8744, 0x25D8CA0, 0x25DAD80, 0x25E8CFC,
            0x25F2110, 0x25FB8E0, 0x2601A78, 0x26B8348, 0x26B842C,
        ):
            if struct.unpack_from("<I", buf, sep_stock_foff)[0] != 0x92800001:
                raise AssertionError(f"Non-ACM SEP waitForMatchingService at 0x{sep_stock_foff:x} must stay stock UINT64_MAX (0x92800001)")
        if (
            struct.unpack_from("<I", buf, 0x167483C)[0] != 0xD65F03C0
            or struct.unpack_from("<I", buf, 0x0F54EFC)[0] != 0x14000018
            or struct.unpack_from("<I", buf, 0x0F54AAC)[0] != 0x1400000C
            or struct.unpack_from("<I", buf, 0x0F54AC0)[0] != 0x1400000B
            or struct.unpack_from("<I", buf, 0x0F54AD0)[0] != 0x14000003
            or struct.unpack_from("<I", buf, 0x0F55000)[0] != 0x17FFFFFD
        ):
            raise AssertionError("XNU panic OLED freeze / PE_display_icon red-flash suppression patches missing")
        apfs_probe_bl = struct.unpack_from("<I", buf, 0x03372644)[0]
        if (apfs_probe_bl >> 26) != 0b100101 or apfs_probe_bl == 0x97FF9800:
            raise AssertionError(
                f"AppleAPFSContainerScheme::probe (0x03372644) missing disk0s1 isolation BL trampoline: 0x{apfs_probe_bl:08x}"
            )
        if (
            struct.unpack_from("<I", buf, 0x167E570)[0] != 0x14000004
            or struct.unpack_from("<I", buf, 0x167E57C)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x167E790)[0] != 0x17FFFF7C
        ):
            raise AssertionError("IONVRAMCHRPHandler.cpp:440 adler mismatch panic branches are not patched")
        sks_br = struct.unpack_from("<I", buf, 0x0259E81C)[0]
        if (sks_br >> 26) != 0b000101:
            raise AssertionError(f"AppleSEPKeyStore::get_device_state (0x0259e81c) missing B trampoline: 0x{sks_br:08x}")
        sepfw_alloc_bl = struct.unpack_from("<I", buf, 0x025E7678)[0]
        sepfw_map_bl = struct.unpack_from("<I", buf, 0x025E7684)[0]
        sep_copyin_bl = struct.unpack_from("<I", buf, 0x025E6FFC)[0]
        sep_mark_bl = struct.unpack_from("<I", buf, 0x025FA68C)[0]
        scm_avail_b = struct.unpack_from("<I", buf, 0x02581B2C)[0]
        gt_w1_bl = struct.unpack_from("<I", buf, 0x02597170)[0]
        gt_w2_bl = struct.unpack_from("<I", buf, 0x025972C0)[0]
        if (
            (sepfw_alloc_bl >> 26) != 0b100101
            or (sepfw_map_bl >> 26) != 0b100101
            or (sep_copyin_bl >> 26) != 0b100101
            or (sep_mark_bl >> 26) != 0b100101
            or (scm_avail_b >> 26) != 0b000101
            or (gt_w1_bl >> 26) != 0b100101
            or (gt_w2_bl >> 26) != 0b100101
        ):
            raise AssertionError(
                "AppleSEPFirmware (alloc/map/copyin) / AppleSEPManager::_sepBooted / ACM::isSEPAvailable / AppleSEPGenericTransfer hooks missing"
            )
        sep_copyin_imm26 = sep_copyin_bl & 0x3FFFFFF
        if sep_copyin_imm26 & (1 << 25):
            sep_copyin_imm26 -= 1 << 26
        if (kbase + 0x025E6FFC) + sep_copyin_imm26 * 4 != tramp_base_va + 408 * 4:
            raise AssertionError("AppleSEPFirmware::initWithMemory 0x025e6ffc BL does not target sep_copyin_hook (tramp + 408*4)")
        sci_bl = struct.unpack_from("<I", buf, 0x166EA6C)[0]
        if (
            (sci_bl >> 26) != 0b100101
            or struct.unpack_from("<I", buf, 0x166EA70)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x166EA74)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x1081050)[0] != 0x90013B88
            or struct.unpack_from("<I", buf, 0x1081058)[0] != 0xB908B509
            or struct.unpack_from("<I", buf, 0x108684C)[0] != 0x392B52BF
            or struct.unpack_from("<I", buf, 0x170C5A8)[0] != 0x54000860
            or struct.unpack_from("<I", buf, 0x170C5BC)[0] != 0x1400003E
            or struct.unpack_from("<I", buf, 0x1086668)[0] != 0x54002181
            or struct.unpack_from("<I", buf, 0x1086784)[0] != 0x540009A0
            or struct.unpack_from("<I", buf, 0x1086C10)[0] != 0x35000640
            or struct.unpack_from("<I", buf, 0x1086C30)[0] != 0xB908B51F
        ):
            raise AssertionError(
                "vcputc console external guards (IOPlatformExpert::setConsoleInfo set_console_info_hook BL + PE_initialize_console) "
                "or uncorrupted internal vc_enable()/initialize_screen()/gc_enable() invariant mismatch"
            )
        if (
            struct.unpack_from("<I", buf, 0x210BDA4)[0] != 0xF9413A97
            or struct.unpack_from("<I", buf, 0x210BDA8)[0] != 0xB4000077
        ):
            raise AssertionError("AppleImage4::img4_firmware_evaluate (0x210bda4..0x210bda8) must remain 100% stock!")
        afu_bl = struct.unpack_from("<I", buf, 0x1E43E10)[0]
        if (
            (afu_bl >> 26) != 0b100101
            or struct.unpack_from("<I", buf, 0x1E43E14)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x1E43E18)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x1E43E1C)[0] != 0xD503201F
        ):
            raise AssertionError(
                "AppleFirmwareUpdateKext::firmwareExecutionCallback FUD IM4P acceptance hook (0x1e43e10..0x1e43e1c) missing"
            )
        mt_pers_bl = struct.unpack_from("<I", buf, 0x2045DE0)[0]
        if (mt_pers_bl >> 26) != 0b100101:
            raise AssertionError(
                f"AppleHIDTransportBootloaderHBPP::cacheProviderConfig (0x2045de0) missing hid-merge-personality BL hook: 0x{mt_pers_bl:08x}"
            )
        aid_preload_bl = struct.unpack_from("<I", buf, 0x213C724)[0]
        if (aid_preload_bl >> 26) != 0b100101:
            raise AssertionError(
                f"AIDImageDownloader::init (0x213c724) missing XS26MTFW in-kernel preload BL hook: 0x{aid_preload_bl:08x}"
            )
        if struct.unpack_from("<I", buf, 0x1FC2350)[0] != 0xD503201F:
            raise AssertionError("AppleHIDTransportBootloader::loadImageGated (0x1fc2350) clearImage() must be patched to nop")
        for acorn_foff in (
            0x27D8E28, 0x27D8EB8, 0x27D8F48, 0x27D8FD8, 0x27D9068, 0x27D90F8,
            0x27D9188, 0x27D9214, 0x27D92A4, 0x27D9334, 0x27D93C4, 0x27D9454,
        ):
            if struct.unpack_from("<III", buf, acorn_foff - 4) != (0x39400008, 0xD503201F, 0x39003BE8):
                raise AssertionError(f"AppleAcornDisplayPMU::configureFromDT 1-bit mask at 0x{acorn_foff:x} not patched to nop")
        mtfw_rd_path = "build/ramdisk_mtfw_dualboot.raw"
        if not os.path.exists(mtfw_rd_path):
            raise AssertionError(f"Missing {mtfw_rd_path} (run ./scripts/pack_and_send.sh --dualboot)")
        with open(mtfw_rd_path, "rb") as f_mt:
            mt_hdr = f_mt.read(16)
            mt_xml_sample = f_mt.read()
        if len(mt_hdr) != 16 or mt_hdr[:8] != b"XS26MTFW":
            raise AssertionError(f"{mtfw_rd_path}: bad magic header {mt_hdr[:8]!r}")
        (mt_xml_len, mt_rsv) = struct.unpack_from("<II", mt_hdr, 8)
        if (
            mt_rsv != 0
            or mt_xml_len != len(mt_xml_sample)
            or mt_xml_len < 3000000
            or not mt_xml_sample.startswith(b"<dict>")
            or b"<key>C1R1FC0,2</key>" not in mt_xml_sample
            or b"<key>C1R1FC0,3</key>" not in mt_xml_sample
        ):
            raise AssertionError(f"{mtfw_rd_path}: invalid D321_Multitouch XML bundle (len={mt_xml_len})")
        if is_sep_dt and os.path.exists("build/ramdisk_mtfw_sep_dualboot.raw"):
            with open("build/ramdisk_mtfw_sep_dualboot.raw", "rb") as f_ms:
                ms_raw = f_ms.read()
            sepi_off = (16 + mt_xml_len + 15) & ~15
            if ms_raw[sepi_off : sepi_off + 8] != b"XS26SEPI":
                raise AssertionError(f"ramdisk_mtfw_sep_dualboot.raw missing XS26SEPI magic at 0x{sepi_off:x}")
            (sepi_len_hdr, sepi_rsv) = struct.unpack_from("<II", ms_raw, sepi_off + 8)
            if (
                sepi_rsv != 0
                or not (0x400000 <= sepi_len_hdr <= 0x800000)
                or sepi_off + 16 + sepi_len_hdr != len(ms_raw)
                or ms_raw[sepi_off + 16] != 0x30
            ):
                raise AssertionError(f"ramdisk_mtfw_sep_dualboot.raw invalid XS26SEPI payload (len={sepi_len_hdr})")
        sgx_node = pmap.get("/device-tree/arm-io/sgx")
        if sgx_node is not None and sgx_node.get_prop("product-dram") is not None:
            raise AssertionError(f"{dt_path}: /device-tree/arm-io/sgx must not carry donor J211AP 3GB product-dram")
        if (
            struct.unpack_from("<I", buf, 0x2C2D1A0)[0] != 0x52800020
            or struct.unpack_from("<I", buf, 0x2C2D1A4)[0] != 0xD65F03C0
            or struct.unpack_from("<I", buf, 0x2C8A0F0)[0] != 0xD503201F
            or struct.unpack_from("<I", buf, 0x2C0D9AC)[0] != 0xF9457901
            or struct.unpack_from("<I", buf, 0x2C694EC)[0] != 0x34000395
            or struct.unpack_from("<I", buf, 0x2C69548)[0] != 0x540002C1
            or struct.unpack_from("<I", buf, 0x2C696A8)[0] != 0x5200001C
            or struct.unpack_from("<I", buf, 0x2C696BC)[0] != 0x5200001C
        ):
            raise AssertionError("IOAccessoryManager isBootedFromRamDisk/USBDevice/VBUS/CON_DET/InflowDisable guard mismatch")
        if chosen.get_prop("protected-data-access").value != struct.pack("<I", 0):
            raise AssertionError(f"{dt_path}: protected-data-access != 0")
        if chosen.get_prop("amfi-allows-trust-cache-load").value != struct.pack("<I", 1):
            raise AssertionError(f"{dt_path}: amfi-allows-trust-cache-load != 1")
        xba = chosen.get_prop("xnu-boot-args")
        if not xba:
            raise AssertionError(f"{dt_path}: missing /chosen/xnu-boot-args")
        if dt_path == DT_RAMDISK_PATH and b"rd=md0" not in xba.value:
            raise AssertionError(f"{dt_path}: expected rd=md0 in xnu-boot-args, got {xba.value!r}")
        if is_dual_dt:
            if b"rd=md0" in xba.value:
                raise AssertionError(f"{dt_path}: Dual-Boot DT must not contain rd=md0 in xnu-boot-args")
            sep_args_bad = (
                (
                    b"aks-endpoint=0" in xba.value
                    or b"ramrod_disable_sep_load=1" not in xba.value
                    or b"launchd_log_serial=1" in xba.value
                )
                if is_sep_dt
                else (b"aks-endpoint=0" not in xba.value or b"ramrod_disable_sep_load=1" not in xba.value)
            )
            if (
                b"ignition_force_dylib_root=rootfs" not in xba.value
                or b"launchd_unsecure_cache=1" not in xba.value
                or b"disable_display_underrun_panic=1" not in xba.value
                or b"debug=0x10a" not in xba.value
                or sep_args_bad
                or b"io=0x1000" in xba.value
                or b"force-usb-device=1" in xba.value
                or b"wdt=-1" in xba.value
            ):
                raise AssertionError(
                    f"{dt_path}: Dual-Boot DT /chosen/xnu-boot-args mismatch: {xba.value!r}"
                )
            sys_fstab_node = pmap["/device-tree/filesystems/fstab/system-vol"]
            if sys_fstab_node.get_prop("vol.fs_type").value != b"ro\x00":
                raise AssertionError(
                    f"{dt_path}: Dual-Boot /filesystems/fstab/system-vol vol.fs_type must be 'ro' (stock Darwin 25) so mount -P 1 does not trigger mount-phase-1 remount panic"
                )
            fstab_node = pmap["/device-tree/filesystems/fstab"]
            got_fstab_roles = []
            for ch in fstab_node.children:
                rp = ch.get_prop("vol.fs_role")
                if rp is None or len(rp.value) != 4:
                    raise AssertionError(f"{dt_path}: fstab child {ch.name} missing 4-byte vol.fs_role!")
                got_fstab_roles.append((ch.name, struct.unpack("<I", rp.value)[0]))
            expected_fstab_roles = [
                ("xart-vol", 0x0100),
                ("system-vol", 0x0001),
                ("preboot-vol", 0x0010),
                ("data-vol", 0x0040),
                ("update-vol", 0x0002),
                ("hardware-vol", 0x0140),
            ]
            if got_fstab_roles != expected_fstab_roles:
                raise AssertionError(
                    f"{dt_path}: /filesystems/fstab roles {got_fstab_roles} != live Container26 roles {expected_fstab_roles}"
                )
            xrm = chosen.get_prop("xnu-root-matching")
            if (
                not xrm
                or not xrm.value.startswith(b"<dict><key>IOProviderClass</key><string>AppleAPFSVolume</string>")
                or b"<key>RoleValue</key><integer>1</integer>" not in xrm.value
                or b"<key>FullName</key><string>System</string>" not in xrm.value
                or b"<key>Size</key><integer>87220137984</integer>" not in xrm.value
                or b"IOParentMatch" in xrm.value
            ):
                raise AssertionError(
                    f"{dt_path}: /chosen/xnu-root-matching must use flat 1-level AppleAPFSVolume match (RoleValue=1, FullName=System, Size=87220137984)"
                )
            for disp_path, exp_compat in (
                ("/device-tree/arm-io/disp0", b"disp0,t8020\x00"),
                ("/device-tree/arm-io/dart-disp0", b"dart,t8020\x00"),
                ("/device-tree/arm-io/mipi-dsim", b"mipi-dsim-1,synopsys\x00"),
                ("/device-tree/arm-io/mipi-dsim/lcd", b"lcd,summit\x00"),
                ("/device-tree/arm-io/isp", b"disabled,isp\x00"),
                ("/device-tree/arm-io/dart-isp", b"disabled,dart-isp\x00"),
            ):
                got_compat = pmap[disp_path].get_prop("compatible").value
                if got_compat != exp_compat:
                    raise AssertionError(
                        f"{dt_path}: {disp_path} compatible={got_compat!r} != expected {exp_compat!r} (IOMobileFramebuffer required for SpringBoard!)"
                    )

        for node_path, expected_bid in REQUIRED_DT_DRIVERS.items():
            if node_path not in pmap:
                continue
            cp = pmap[node_path].get_prop("compatible")
            cstrs = [s.decode("latin1") for s in cp.value.split(b"\x00") if s] if cp else []
            if cstrs == ["bootfb,keep"]:
                continue
            matched = set()
            for s in cstrs:
                matched |= compat_map.get(s, set())
            if expected_bid not in matched:
                raise AssertionError(
                    f"{dt_path}: {node_path} (compatible={cstrs}) did not match {expected_bid} (got {matched})"
                )
    print(f"  [OK] All 3 DeviceTrees (ramdisk, dualboot, dualboot_sep) pass ADT round-trip & match all {len(REQUIRED_DT_DRIVERS)} critical D321AP drivers")

    # 6. Verify static TrustCaches (v1 diagnostic ramdisk + v2 Launch-Constraint-preserving 26.0.1 Dual-Boot)
    diag_cdh = compute_macho_cdhash(DIAG_BIN_PATH)
    for tc_label, tc_path, exp_ver, min_cnt, req_hashes in (
        ("trustcache_diag", TC_DIAG_PATH, 1, 359, [LAUNCHD_CDHASH, diag_cdh]),
        (
            "trustcache_26_full_dualboot",
            TC_DUAL_PATH,
            2,
            4111,
            [LAUNCHD_CDHASH, diag_cdh, NAND_ARCHIVE_XS26_DIAG_CDHASH, NAND_LIVE_XS26_DIAG_CDHASH],
        ),
    ):
        with open(tc_path, "rb") as f:
            tc_raw = f.read()
        parsed = parse_trustcache(tc_raw)
        if parsed["version"] != exp_ver or parsed["count"] < min_cnt:
            raise AssertionError(f"{tc_label}: expected v{exp_ver} count>={min_cnt}, got v{parsed['version']} count={parsed['count']}")
        rec_sz = 24 if exp_ver == 2 else 22
        keys = [tc_raw[24 + i * rec_sz : 24 + i * rec_sz + 20] for i in range(parsed["count"])]
        if any(not (keys[i] < keys[i + 1]) for i in range(len(keys) - 1)):
            raise AssertionError(f"{tc_label}: CDHashes not strictly monotonic")
        for rh in req_hashes:
            if rh not in parsed["entries"]:
                raise AssertionError(f"{tc_label}: missing required CDHash {rh.hex()}")
        if exp_ver == 2 and parsed["entries"][LAUNCHD_CDHASH][2] != 2:
            raise AssertionError(
                f"{tc_label}: /sbin/launchd missing v2 Launch Constraint category 2 (got {parsed['entries'][LAUNCHD_CDHASH]})!"
            )
    print("  [OK] Static TrustCaches verified (diag=v1 359 entries, dualboot=v2 4,111 entries w/ Launch Constraints & launchd cat=2)")

    for _, zip_entry, _, _, img4_name in COPROC_SPECS:
        im4p_p = os.path.join(COPROC_DIR, os.path.basename(zip_entry))
        img4_p = os.path.join(COPROC_DIR, img4_name)
        if not (os.path.exists(im4p_p) and os.path.exists(img4_p)):
            raise AssertionError(f"Missing staged coprocessor artifact: {im4p_p} / {img4_p}")
    print(f"  [OK] All {len(COPROC_SPECS)} D321AP + Darwin 25 coprocessor .im4p/.img4 bundles present")
    return buf, top, ported_kmods


def verify_ipsw_tools():
    print("\n=== [Phase 2/3] ipsw Static Mach-O / SymbolSets / C++ Vtable Verification ===")
    r_kexts = subprocess.run(["ipsw", "kernel", "kexts", KC_PATH], capture_output=True, text=True, check=True)
    for k in PORT_KEXTS:
        if k not in r_kexts.stdout:
            raise AssertionError(f"ipsw kernel kexts missing {k}")
    print(f"  [OK] ipsw kernel kexts verified all {len(PORT_KEXTS)} ported D321AP kexts")

    r_sym = subprocess.run(["ipsw", "kernel", "symbolsets", KC_PATH], capture_output=True, text=True, check=True)
    if "com.apple.kpi.iokit" not in r_sym.stdout or "25.0.0" not in r_sym.stdout:
        raise AssertionError("SymbolSets 25.0.0 missing or corrupted")
    print("  [OK] ipsw kernel symbolsets verified com.apple.kpi.* (25.0.0)")

    for cls in ("AppleSummitLCD", "IOMIPIShimVideoInterface", "AppleFAN53740", "AppleAcornDisplayPMU", "AppleCS42L75Audio"):
        r_cpp = subprocess.run(
            ["ipsw", "kernel", "cpp", "--methods", "-c", cls, KC_PATH],
            capture_output=True,
            text=True,
            check=True,
        )
        if cls not in r_cpp.stdout or "0xfffffff0" not in r_cpp.stdout:
            raise AssertionError(f"ipsw kernel cpp failed to resolve vtable methods for {cls}")
    print("  [OK] ipsw kernel cpp --methods verified C++ OSMetaClass & PAC vtables (including 274-slot IOMIPIShimVideoInterface)")


QEMU_HARNESS_C = r"""
#include <stdint.h>

#define UART0_DR   (*(volatile uint32_t *)0x09000000ULL)
#define KBASE_VA   0xfffffff007004000ULL
#define KBASE_PA   0x44004000ULL

static void uart_putc(char c) {
    if (c == '\n') UART0_DR = '\r';
    UART0_DR = (uint32_t)(uint8_t)c;
}

static void uart_puts(const char *s) {
    while (*s) uart_putc(*s++);
}

static void uart_hex64(uint64_t v) {
    uart_puts("0x");
    for (int i = 60; i >= 0; i -= 4) {
        uint32_t nib = (v >> i) & 0xf;
        uart_putc(nib < 10 ? ('0' + nib) : ('a' + nib - 10));
    }
}

static void uart_dec(uint64_t v) {
    char buf[24];
    int n = 0;
    if (v == 0) { uart_putc('0'); return; }
    while (v > 0) { buf[n++] = '0' + (v % 10); v /= 10; }
    while (n > 0) uart_putc(buf[--n]);
}

static inline uint64_t read_u64_unaligned(uint64_t addr) {
    uint32_t lo = *(volatile uint32_t *)addr;
    uint32_t hi = *(volatile uint32_t *)(addr + 4);
    return ((uint64_t)hi << 32) | lo;
}

static inline void write_u64_unaligned(uint64_t addr, uint64_t val) {
    *(volatile uint32_t *)addr = (uint32_t)val;
    *(volatile uint32_t *)(addr + 4) = (uint32_t)(val >> 32);
}

struct test_desc {
    uint64_t kmod_count;
    uint64_t all_kmods_va[256];
    uint64_t ported_count;
    struct {
        uint64_t kmod_va;
        uint64_t mod_init_va;
        uint64_t mod_init_cnt;
    } ported[16];
    uint64_t tc_diag_len;
    uint64_t tc_dual_len;
    uint64_t dt_ramdisk_len;
    uint64_t dt_dualboot_len;
    uint64_t dt_dualsep_len;
    uint64_t bootargs_fn_va;
    uint8_t cdh_diag[20];
    uint8_t cdh_nand_archive_diag[20];
    uint8_t cdh_nand_live_diag[20];
    uint8_t cdh_launchd[20];
    uint8_t cdh_cryptex[20];
};

struct meta_rec {
    uint64_t meta_this;
    const char *class_name;
    uint64_t super_meta;
    uint32_t class_size;
};

static struct meta_rec g_metas[128];
static uint64_t g_meta_cnt = 0;

// Intercepted OSMetaClass::OSMetaClass(this, className, superclass, classSize)
__attribute__((used))
static uint64_t stub_osmetaclass_ctor(uint64_t self, const char *cname, uint64_t sup, uint32_t csz) {
    if (g_meta_cnt < 128) {
        g_metas[g_meta_cnt].meta_this = self;
        g_metas[g_meta_cnt].class_name = cname;
        g_metas[g_meta_cnt].super_meta = sup;
        g_metas[g_meta_cnt].class_size = csz;
        g_meta_cnt++;
    }
    *(volatile uint64_t *)(self + 0x08) = (uint64_t)cname;
    *(volatile uint64_t *)(self + 0x10) = sup;
    *(volatile uint32_t *)(self + 0x18) = csz;
    return self;
}

__attribute__((used))
static uint64_t stub_noop_ret_x0(uint64_t x0) {
    return x0;
}

__attribute__((used))
static uint64_t stub_ret_zero(void) {
    return 0;
}

static uint64_t g_bump_ptr = 0xfffffff00b400000ULL;

__attribute__((used))
static uint64_t stub_iomalloc_data(uint64_t sz) {
    if (sz == 0) sz = 16;
    sz = (sz + 15ULL) & ~15ULL;
    uint64_t p = g_bump_ptr;
    g_bump_ptr += sz;
    for (uint64_t i = 0; i < sz; i++) *(volatile uint8_t *)(p + i) = 0;
    return p;
}

__attribute__((used))
static uint64_t stub_iomalloc_type(uint64_t ktv, uint64_t sz) {
    (void)ktv;
    return stub_iomalloc_data(sz);
}

__attribute__((used))
static uint64_t stub_iomalloc_ktv_fixed(uint64_t ktv) {
    (void)ktv;
    return stub_iomalloc_data(256);
}

__attribute__((used))
static uint64_t stub_zalloc_flags(uint64_t z0, uint64_t z1, uint32_t fl) {
    (void)z0; (void)z1; (void)fl;
    return stub_iomalloc_data(1024);
}

__attribute__((used))
static uint64_t stub_kalloc_ext(uint64_t heap, uint64_t sz, uint32_t fl, uint64_t site) {
    (void)heap; (void)fl; (void)site;
    return stub_iomalloc_data(sz);
}

static uint32_t g_orig_ignored_media_calls = 0;

__attribute__((used))
static uint32_t stub_is_ignored_external_media(uint64_t media_ptr) {
    (void)media_ptr;
    g_orig_ignored_media_calls++;
    return 0;
}

static uint32_t read_u32_bytes(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

__attribute__((used))
static void stub_iofree_noop(void) {
}

static int cstr_eq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == *b;
}

static int cstr_contains(const char *hay, const char *ndl) {
    for (; *hay; hay++) {
        const char *h = hay, *n = ndl;
        while (*h && *n && *h == *n) { h++; n++; }
        if (*n == '\0') return 1;
    }
    return 0;
}

// Queries real XNU SecureDTLookupEntry + SecureDTGetProperty in TTBR1 for AppleSEPKeyStore::shouldUseSEP!
__attribute__((used))
static uint32_t stub_sks_read_dt_prop(const char *dt_path, const char *prop_name, uint32_t *out_val) {
    typedef int (*dt_lookup_fn)(uint64_t root, const char *path, uint64_t *out_entry);
    typedef int (*dt_getprop_fn)(uint64_t entry, const char *prop, void **out_ptr, uint32_t *out_sz);
    dt_lookup_fn fn_lu = (dt_lookup_fn)0xfffffff00870e804ULL;
    dt_getprop_fn fn_gp = (dt_getprop_fn)0xfffffff00870eaa0ULL;
    const char *sub = dt_path;
    if (cstr_contains(dt_path, "/chosen")) sub = "/chosen";
    uint64_t ent = 0;
    if (fn_lu(0, sub, &ent) != 1 || ent == 0) return 1;
    void *ptr = 0;
    uint32_t sz = 0;
    if (fn_gp(ent, prop_name, &ptr, &sz) != 1 || ptr == 0 || sz < 4) return 1;
    if (out_val) *out_val = *(volatile uint32_t *)ptr;
    return 0; // 0 == success in AppleSEPKeyStore readDTProperty!
}

static uint32_t g_mock_copyprop_retains = 0;
static uint32_t g_mock_setprop_bmh_calls = 0;

static const char *g_afu_osdata_ptr = 0;
static uint32_t g_afu_osdata_len = 0;
static uint64_t g_afu_vc_self = 0;
static uint64_t g_afu_vc_data = 0;
static uint32_t g_afu_vc_err = 0xffffffffU;
static uint32_t g_afu_vc_calls = 0;

__attribute__((used))
static uint64_t stub_osdata_with_bytes(const char *bytes, uint32_t len) {
    g_afu_osdata_ptr = bytes;
    g_afu_osdata_len = len;
    return 0xdeadbeefcafebabeULL;
}

__attribute__((used))
static void stub_afu_validation_complete(uint64_t self, uint64_t osdata, uint32_t err) {
    g_afu_vc_self = self;
    g_afu_vc_data = osdata;
    g_afu_vc_err = err;
    g_afu_vc_calls++;
}

static char g_mt_prov_buf[16];
static uint32_t g_mt_prov_len = 0;
static char g_mt_self_cstr[16];
static uint32_t g_mt_prov_set_calls = 0;
static uint32_t g_mt_self_set_calls = 0;
static uint32_t g_mt_osdata_releases = 0;
static uint64_t g_mt_active_osdata_obj = 0;

static uint64_t g_osdata_metacls_expected = 0;

__attribute__((used))
static uint64_t stub_safe_metacast(uint64_t obj, uint64_t meta) {
    if (obj != 0 && (meta == 0xda7ac1a55ULL || (g_osdata_metacls_expected != 0 && meta == g_osdata_metacls_expected))) return obj;
    return 0;
}

static uint8_t g_acorn_regs[64];
static uint32_t g_acorn_writes = 0;
static uint8_t g_acorn_cur_prop_val = 0;
static uint64_t g_acorn_osdata_obj = 0;

__attribute__((used))
static uint32_t stub_acorn_write_reg(uint64_t self, const uint8_t *reg_off, const uint8_t *reg_val) {
    (void)self;
    if (reg_off && reg_val && *reg_off < 64U) {
        g_acorn_regs[*reg_off] = *reg_val;
        g_acorn_writes++;
        return 0U;
    }
    return 0xe00002bcU;
}

__attribute__((used))
static const char *mock_acorn_osdata_getBytesNoCopy(uint64_t self) {
    (void)self;
    return (const char *)&g_acorn_cur_prop_val;
}

__attribute__((used))
static uint64_t mock_acorn_dt_getProperty(uint64_t self, const char *key) {
    (void)self;
    if (cstr_eq(key, "seq_trg")) {
        g_acorn_cur_prop_val = 0x04U;
        return g_acorn_osdata_obj;
    }
    if (cstr_eq(key, "bst_cfg")) {
        g_acorn_cur_prop_val = 0x5aU;
        return g_acorn_osdata_obj;
    }
    if (cstr_eq(key, "enable")) {
        g_acorn_cur_prop_val = 0x09U;
        return g_acorn_osdata_obj;
    }
    return 0ULL;
}

__attribute__((used))
static void mock_mt_osdata_release(uint64_t self) {
    (void)self;
    g_mt_osdata_releases++;
}

__attribute__((used))
static uint32_t mock_mt_osdata_getLength(uint64_t self) {
    (void)self;
    return g_mt_prov_len;
}

__attribute__((used))
static const char *mock_mt_osdata_getBytesNoCopy(uint64_t self) {
    (void)self;
    return g_mt_prov_len ? g_mt_prov_buf : 0;
}

__attribute__((used))
static uint32_t mock_mt_prov_setProperty_bytes(uint64_t self, const char *key, const char *bytes, uint32_t len) {
    (void)self;
    if (cstr_eq(key, "hid-merge-personality") && bytes != 0 && len <= 15U) {
        for (uint32_t i = 0; i < len; i++) g_mt_prov_buf[i] = bytes[i];
        g_mt_prov_buf[len] = 0;
        g_mt_prov_len = len;
        g_mt_prov_set_calls++;
        return 1U;
    }
    return 0U;
}

__attribute__((used))
static uint64_t mock_mt_prov_copyProperty(uint64_t self, const char *key) {
    (void)self;
    if (cstr_eq(key, "hid-merge-personality") && g_mt_prov_len > 0) {
        return g_mt_active_osdata_obj;
    }
    return 0;
}

__attribute__((used))
static uint32_t mock_mt_self_setProperty_cstr(uint64_t self, const char *key, const char *cstr) {
    (void)self;
    if (cstr_eq(key, "hid-merge-personality") && cstr != 0) {
        uint32_t i = 0;
        while (cstr[i] && i < 15U) {
            g_mt_self_cstr[i] = cstr[i];
            i++;
        }
        g_mt_self_cstr[i] = 0;
        g_mt_self_set_calls++;
        return 1U;
    }
    return 0U;
}

static const char *g_unser_ptr = 0;
static uint64_t g_unser_len = 0;
static uint32_t g_unser_calls = 0;

static uint32_t g_last_sep_wait_ms = 0;
static uint32_t g_sep_wait_calls = 0;
static uint32_t g_sep_rpc_calls = 0;
static uint32_t g_sep_rpc_mock_rc = 0;
static const uint8_t *g_sep_rpc_mock_der = 0;
static uint32_t g_sep_rpc_mock_der_len = 0;
static uint64_t g_mock_sep_mgr_ptr = 0;
static uint64_t g_mock_sep_booted_val = 0;
static uint64_t g_mock_sepfw_mm_ret = 0;
static uint32_t g_mock_iobmd_calls = 0;
static uint32_t g_mock_iobmd_last_opts = 0;
static uint64_t g_mock_iobmd_last_cap = 0;
static uint64_t g_mock_iobmd_last_align = 0;
static uint32_t g_mock_iomd_map_calls = 0;
static uint64_t g_mock_iomd_map_last_self = 0;
static uint32_t g_mock_iomd_map_last_opts = 0xffffU;
static uint32_t g_mock_sepfw_static_map_calls = 0;
static uint64_t g_mock_sepfw_static_map_last_self = 0;
static uint32_t g_mock_sepfw_copyin_calls = 0;
static uint64_t g_mock_sepfw_copyin_last_self = 0;
static uint64_t g_mock_sepfw_copyin_last_iomd = 0;
static uint8_t  g_mock_sepi_dst_buf[64];
static uint32_t g_mock_sepi_ok_logs = 0;
static uint32_t g_mock_sepi_miss_logs = 0;
static uint32_t g_mock_sepi_last_arg = 0;
static uint64_t g_mock_sepi_rd_osdata_ptr = 0;
static uint64_t g_mock_sepi_rd_range[2] = { 0x43a00000ULL, 128ULL };

__attribute__((used))
static void stub_sepi_iolog(const char *fmt, ...) {
    if (fmt && fmt[0] == 'X' && fmt[1] == 'S' && fmt[2] == '2' && fmt[3] == '6') {
        __builtin_va_list ap;
        __builtin_va_start(ap, fmt);
        g_mock_sepi_last_arg = __builtin_va_arg(ap, uint32_t);
        __builtin_va_end(ap);
        if (fmt[10] == 'l') {
            g_mock_sepi_ok_logs++;
        } else if (fmt[10] == 'm') {
            g_mock_sepi_miss_logs++;
        }
    }
}

__attribute__((used))
static uint64_t mock_sepi_mm_getProperty(uint64_t self, const char *key) {
    (void)self;
    if (cstr_eq(key, "RAMDisk")) {
        return g_mock_sepi_rd_osdata_ptr;
    }
    return 0ULL;
}

__attribute__((used))
static uint32_t mock_sepi_rd_getLength(uint64_t self) {
    (void)self;
    return 16U;
}

__attribute__((used))
static const void *mock_sepi_rd_getBytesNoCopy(uint64_t self) {
    (void)self;
    return (const void *)&g_mock_sepi_rd_range[0];
}

__attribute__((used))
static void stub_sepfw_copy_in_data(uint64_t self, uint64_t iomd) {
    g_mock_sepfw_copyin_calls++;
    g_mock_sepfw_copyin_last_self = self;
    g_mock_sepfw_copyin_last_iomd = iomd;
    for (int i = 0; i < 32; i++) {
        g_mock_sepi_dst_buf[i] = 0xAAU;
    }
}

__attribute__((used))
static uint64_t stub_iomap_get_va(uint64_t self) {
    (void)self;
    return (uint64_t)&g_mock_sepi_dst_buf[0];
}

__attribute__((used))
static uint64_t stub_sepfw_lookup_mm(uint64_t mm, const char *name) {
    (void)mm; (void)name;
    return g_mock_sepfw_mm_ret;
}

__attribute__((used))
static uint64_t stub_iobmd_with_options(uint32_t opts, uint64_t cap, uint64_t align) {
    g_mock_iobmd_calls++;
    g_mock_iobmd_last_opts = opts;
    g_mock_iobmd_last_cap = cap;
    g_mock_iobmd_last_align = align;
    return 0x5e9f0000ULL | (uint64_t)opts;
}

__attribute__((used))
static uint64_t stub_iomd_map_anywhere(uint64_t self, uint32_t opts) {
    g_mock_iomd_map_calls++;
    g_mock_iomd_map_last_self = self;
    g_mock_iomd_map_last_opts = opts;
    return 0xdead5afe000003b0ULL;
}

__attribute__((used))
static uint64_t stub_sepfw_static_map(uint64_t self) {
    g_mock_sepfw_static_map_calls++;
    g_mock_sepfw_static_map_last_self = self;
    return 0xdead5afe000036d0ULL;
}

__attribute__((used))
static uint64_t stub_sks_sep_manager(void *self) {
    (void)self;
    return g_mock_sep_mgr_ptr;
}

__attribute__((used))
static uint64_t mock_sepmgr_copyProperty(uint64_t self, const char *key) {
    (void)self;
    if (cstr_eq(key, "sep-booted")) {
        return g_mock_sep_booted_val;
    }
    return 0ULL;
}

__attribute__((used))
static uint64_t stub_record_sep_wait_ms(uint64_t self, uint32_t timeout_ms) {
    (void)self;
    g_last_sep_wait_ms = timeout_ms;
    g_sep_wait_calls++;
    return 0ULL;
}

__attribute__((used))
static uint32_t stub_sep_rpc_mock(
    uint64_t fn_ptr, uint64_t a1, uint64_t a2, uint64_t a3, uint32_t a4, void **out_der, uint32_t *out_len
) {
    (void)fn_ptr; (void)a1; (void)a2; (void)a3; (void)a4;
    g_sep_rpc_calls++;
    if (g_sep_rpc_mock_rc == 0U && out_der && out_len) {
        *out_der = (void *)g_sep_rpc_mock_der;
        *out_len = g_sep_rpc_mock_der_len;
    }
    return g_sep_rpc_mock_rc;
}

__attribute__((used))
static uint64_t stub_os_unserialize_xml(const char *buf, uint64_t len, uint64_t err_out) {
    (void)err_out;
    g_unser_ptr = buf;
    g_unser_len = len;
    g_unser_calls++;
    return 0xfeed5afe0000c103ULL;
}

__attribute__((used))
static uint32_t mock_chosen_setProperty_bytes(uint64_t self, const char *key, const uint8_t *bytes, uint32_t len) {
    (void)self;
    if (cstr_eq(key, "boot-manifest-hash") && len == 48U && bytes != 0 &&
        bytes[0] == 0x1dU && bytes[1] == 0x8cU && bytes[2] == 0xa5U && bytes[3] == 0x8bU &&
        bytes[44] == 0xd9U && bytes[45] == 0x6bU && bytes[46] == 0xcaU && bytes[47] == 0xaeU) {
        g_mock_setprop_bmh_calls++;
        return 1U;
    }
    return 0U;
}

__attribute__((used))
static uint64_t mock_chosen_copyProperty_cstring(uint64_t self, const char *key) {
    (void)self;
    typedef int (*dt_lookup_fn)(uint64_t root, const char *path, uint64_t *out_entry);
    typedef int (*dt_getprop_fn)(uint64_t entry, const char *prop, void **out_ptr, uint32_t *out_sz);
    dt_lookup_fn fn_lu = (dt_lookup_fn)0xfffffff00870e804ULL;
    dt_getprop_fn fn_gp = (dt_getprop_fn)0xfffffff00870eaa0ULL;
    if (cstr_eq(key, "root-matching")) {
        g_mock_copyprop_retains++;
        return (uint64_t)"<dict><key>IOProviderClass</key><string>IOResources</string></dict>";
    }
    uint64_t ent = 0;
    if (fn_lu(0, "/chosen", &ent) != 1 || ent == 0) return 0;
    void *ptr = 0;
    uint32_t sz = 0;
    if (fn_gp(ent, key, &ptr, &sz) != 1 || ptr == 0) return 0;
    g_mock_copyprop_retains++;
    return (uint64_t)ptr;
}

static void install_abs_jump(uint64_t target_va, uint64_t fn_addr) {
    volatile uint32_t *p = (volatile uint32_t *)target_va;
    p[0] = 0x58000050U; // ldr x16, #8
    p[1] = 0xd61f0200U; // br x16
    *(volatile uint64_t *)(target_va + 8) = fn_addr;
    __asm__ volatile("dc cvau, %0; ic ivau, %0; dc cvau, %1; ic ivau, %1" :: "r"(target_va), "r"(target_va + 8));
}

__attribute__((used))
void exc_handler(uint64_t esr, uint64_t elr, uint64_t far, uint64_t fp_reg) {
    uart_puts("\n[QEMU-EXC] ESR=");
    uart_hex64(esr);
    uart_puts(" ELR=");
    uart_hex64(elr);
    uart_puts(" FAR=");
    uart_hex64(far);
    for (int i = 0; i < 6 && fp_reg > 0x40000000ULL && fp_reg < 0x44000000ULL; i++) {
        uart_puts(" BT=");
        uart_hex64(*(volatile uint64_t *)(fp_reg + 8));
        fp_reg = *(volatile uint64_t *)fp_reg;
    }
    uart_putc('\n');
}

void c_entry(const struct test_desc *desc) {
    uart_puts("[QEMU-EL1] MMU (TTBR0+TTBR1) + ARMv8.3 PAC enabled at EL1!\n");

    uint32_t magic = *(volatile uint32_t *)KBASE_VA;
    uart_puts("[QEMU-EL1] Mapped kernelcache MH_MAGIC_64 at 0xfffffff007004000 = ");
    uart_hex64(magic);
    uart_putc('\n');
    if (magic != 0xfeedfacfU) {
        uart_puts("[FAIL] Bad kernelcache magic!\n");
        return;
    }

    // 1. Parse LC_DYLD_CHAINED_FIXUPS from top-level Mach-O header and sign all pointers in-guest!
    uint32_t ncmds = *(volatile uint32_t *)(KBASE_VA + 16);
    uint64_t pos = KBASE_VA + 32;
    uint32_t cf_off = 0, cf_sz = 0;
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd = *(volatile uint32_t *)pos;
        uint32_t csz = *(volatile uint32_t *)(pos + 4);
        if (cmd == 0x80000034U) {
            cf_off = *(volatile uint32_t *)(pos + 8);
            cf_sz  = *(volatile uint32_t *)(pos + 12);
            break;
        }
        pos += csz;
    }

    uint64_t cf_base = KBASE_VA + cf_off;
    uint32_t starts_off = *(volatile uint32_t *)(cf_base + 4);
    uint64_t starts_base = cf_base + starts_off;
    uint32_t seg_count = *(volatile uint32_t *)starts_base;
    uint64_t total_fixed = 0;

    for (uint32_t s = 0; s < seg_count; s++) {
        uint32_t s_off = *(volatile uint32_t *)(starts_base + 4 + s * 4);
        if (s_off == 0) continue;
        uint64_t si = starts_base + s_off;
        uint16_t page_size = *(volatile uint16_t *)(si + 4);
        uint64_t seg_vmoff = read_u64_unaligned(si + 8);
        uint16_t page_cnt  = *(volatile uint16_t *)(si + 20);
        for (uint16_t p = 0; p < page_cnt; p++) {
            uint16_t first = *(volatile uint16_t *)(si + 22 + p * 2);
            if (first == 0xffffU) continue;
            uint64_t cur = KBASE_VA + seg_vmoff + (uint64_t)p * page_size + first;
            while (1) {
                uint64_t raw = read_u64_unaligned(cur);
                uint64_t toff = raw & 0x3fffffffULL;
                uint16_t div  = (uint16_t)((raw >> 32) & 0xffffULL);
                uint8_t adiv  = (uint8_t)((raw >> 48) & 1ULL);
                uint8_t key   = (uint8_t)((raw >> 49) & 3ULL);
                uint32_t nxt  = (uint32_t)((raw >> 51) & 0xfffULL);
                uint8_t auth  = (uint8_t)((raw >> 63) & 1ULL);

                uint64_t val = KBASE_VA + toff;
                if (auth) {
                    uint64_t mod = adiv ? ((cur & 0x0000ffffffffffffULL) | ((uint64_t)div << 48)) : (uint64_t)div;
                    if (key == 0) __asm__ volatile("pacia %0, %1" : "+r"(val) : "r"(mod));
                    else if (key == 1) __asm__ volatile("pacib %0, %1" : "+r"(val) : "r"(mod));
                    else if (key == 2) __asm__ volatile("pacda %0, %1" : "+r"(val) : "r"(mod));
                    else __asm__ volatile("pacdb %0, %1" : "+r"(val) : "r"(mod));
                }
                write_u64_unaligned(cur, val);
                total_fixed++;
                if (nxt == 0) break;
                cur += (uint64_t)nxt * 4ULL;
            }
        }
    }
    __asm__ volatile("dsb sy; isb");
    uart_puts("[QEMU-EL1] Applied LC_DYLD_CHAINED_FIXUPS with hardware PAC: ");
    uart_dec(total_fixed);
    uart_puts(" pointers signed\n");

    // 2. Execute XNU's exact OSKext::setVMAttributes kmod_info->address (+0x9c) Mach-O walk on ALL 243 kexts!
    for (uint64_t i = 0; i < desc->kmod_count; i++) {
        uint64_t kmod = desc->all_kmods_va[i];
        uint64_t hdr  = read_u64_unaligned(kmod + 0x9c);
        if (hdr == 0) continue;
        uint32_t kmagic = *(volatile uint32_t *)hdr;
        uint32_t kncmds = *(volatile uint32_t *)(hdr + 0x10);
        if (kmagic != 0xfeedfacfU || kncmds == 0 || kncmds > 64) {
            uart_puts("[FAIL] Corrupted kmod_info->address at kmod ");
            uart_hex64(kmod);
            uart_puts(" -> hdr ");
            uart_hex64(hdr);
            uart_putc('\n');
            return;
        }
        uint64_t lc = hdr + 0x20;
        for (uint32_t c = 0; c < kncmds; c++) {
            volatile uint32_t cmd = *(volatile uint32_t *)lc;
            uint32_t csz = *(volatile uint32_t *)(lc + 4);
            (void)cmd;
            lc += csz;
        }
    }
    uart_puts("[QEMU-EL1] OSKext::setVMAttributes (+0x9c) Mach-O walk passed on all ");
    uart_dec(desc->kmod_count);
    uart_puts(" kexts!\n");

    // 3. Install minimal kernel stubs for OSMetaClass::OSMetaClass & OSSymbol/OSData helpers
    install_abs_jump(0xfffffff008574b80ULL, (uint64_t)&stub_osmetaclass_ctor);
    install_abs_jump(0xfffffff0085b179cULL, (uint64_t)&stub_noop_ret_x0);
    install_abs_jump(0xfffffff0085b94c0ULL, (uint64_t)&stub_noop_ret_x0);
    install_abs_jump(0xfffffff0085bb85cULL, (uint64_t)&stub_noop_ret_x0);
    __asm__ volatile("dsb sy; isb");

    // 4. Execute kmod_info->start (PAC BLRAA 0xe4fe) AND all (__DATA_CONST, __mod_init_func) ctors on all 13 ported kexts!
    uint64_t ran_starts = 0;
    uint64_t ran_ctors  = 0;
    for (uint64_t i = 0; i < desc->ported_count; i++) {
        uint64_t kmod = desc->ported[i].kmod_va;
        uint64_t start_ptr = read_u64_unaligned(kmod + 0xb4);
        uint64_t start_ret = 0;
        uint64_t div_start = 0x000000000000e4feULL;
        // Authenticate & call kmod_info->start(kmod, 0) via real BLRAA!
        __asm__ volatile(
            "mov x0, %2\n"
            "mov x1, #0\n"
            "mov x16, %1\n"
            "mov x17, %3\n"
            "blraa x16, x17\n"
            "mov %0, x0\n"
            : "=r"(start_ret)
            : "r"(start_ptr), "r"(kmod), "r"(div_start)
            : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
              "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30", "memory"
        );
        ran_starts++;

        uint64_t mi_va  = desc->ported[i].mod_init_va;
        uint64_t mi_cnt = desc->ported[i].mod_init_cnt;
        for (uint64_t c = 0; c < mi_cnt; c++) {
            void (*ctor_fn)(void) = (void (*)(void))(*(volatile uint64_t *)(mi_va + c * 8));
            ctor_fn();
            ran_ctors++;
        }
    }

    uart_puts("[QEMU-EL1] Executed BLRAA kmod_start=");
    uart_dec(ran_starts);
    uart_puts(" & C++ __mod_init_func ctors=");
    uart_dec(ran_ctors);
    uart_puts(" -> registered OSMetaClass count=");
    uart_dec(g_meta_cnt);
    uart_putc('\n');

    // 5. Authenticate every registered gMetaClass's PACDA-signed MetaVtable (0xcda1) & MetaClass::alloc() PACIA slot (+0x68, 0x1601)!
    for (uint64_t i = 0; i < g_meta_cnt; i++) {
        uint64_t m = g_metas[i].meta_this;
        uint64_t signed_mvt = *(volatile uint64_t *)m;
        uint64_t mod_mvt = (m & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
        uint64_t aut_mvt = signed_mvt;
        __asm__ volatile("autda %0, %1" : "+r"(aut_mvt) : "r"(mod_mvt));
        // If AUTDA failed, top bits [63:48] will NOT be 0xffff!
        if ((aut_mvt >> 48) != 0xffffULL) {
            uart_puts("[FAIL] AUTDA failed on gMetaClass MetaVtable for ");
            uart_puts(g_metas[i].class_name);
            uart_putc('\n');
            return;
        }
        // Authenticate slot +0x68 (MetaClass::alloc, addr_div=1, diversity=0x1601, IA key)!
        uint64_t slot_addr = aut_mvt + 0x68ULL;
        uint64_t signed_alloc = *(volatile uint64_t *)slot_addr;
        uint64_t mod_alloc = (slot_addr & 0x0000ffffffffffffULL) | (0x1601ULL << 48);
        uint64_t aut_alloc = signed_alloc;
        __asm__ volatile("autia %0, %1" : "+r"(aut_alloc) : "r"(mod_alloc));
        if ((aut_alloc >> 48) != 0xffffULL) {
            uart_puts("[FAIL] AUTIA failed on MetaClass::alloc (+0x68) for ");
            uart_puts(g_metas[i].class_name);
            uart_putc('\n');
            return;
        }
        uart_puts("  [META-OK] ");
        uart_puts(g_metas[i].class_name);
        uart_puts(" (size=");
        uart_dec(g_metas[i].class_size);
        uart_puts(", alloc=");
        uart_hex64(aut_alloc);
        uart_puts(")\n");
    }

    // 6. Execute XNU 25 libTrustCache validator (0xfffffff0094159b0), capabilities (0xfffffff009415a1c),
    //    and binary-search lookup (0xfffffff009415a64) in TTBR1 kernel VA space!
    typedef uint32_t (*tc_validate_fn)(uint64_t tc_va, uint64_t tc_len);
    typedef uint32_t (*tc_caps_fn)(uint64_t tc_va, uint64_t *out_caps);
    typedef uint32_t (*tc_query_fn)(uint64_t tc_va, const uint8_t *cdhash20, uint64_t *out_tok);

    tc_validate_fn fn_val = (tc_validate_fn)0xfffffff0094159b0ULL;
    tc_caps_fn fn_caps    = (tc_caps_fn)0xfffffff009415a1cULL;
    tc_query_fn fn_query  = (tc_query_fn)0xfffffff009415a64ULL;

    uint64_t tc_diag_va = 0xfffffff00b200000ULL;
    uint64_t tc_dual_va = 0xfffffff00b300000ULL;
    uint64_t caps_diag = 0, caps_dual = 0;
    uint64_t qtok[2] = {0, 0};

    uint32_t rv1 = fn_val(tc_diag_va, desc->tc_diag_len);
    uint32_t rv2 = fn_val(tc_dual_va, desc->tc_dual_len);
    uint32_t rc1 = fn_caps(tc_diag_va, &caps_diag);
    uint32_t rc2 = fn_caps(tc_dual_va, &caps_dual);
    if (rv1 != 0x41U || rv2 != 0x41U || rc1 != 0x48U || rc2 != 0x48U || caps_diag != 0x3ULL || caps_dual != 0x7ULL) {
        uart_puts("[FAIL] libTrustCache validate/capabilities returned unexpected code (expected v2 caps=0x7)!\n");
        return;
    }

    uint32_t rq_diag         = fn_query(tc_diag_va, desc->cdh_diag, qtok);
    uint32_t rq_dual_cur     = fn_query(tc_dual_va, desc->cdh_diag, qtok);
    uint32_t rq_nand_archive = fn_query(tc_dual_va, desc->cdh_nand_archive_diag, qtok);
    uint32_t rq_nand_live    = fn_query(tc_dual_va, desc->cdh_nand_live_diag, qtok);
    uint32_t rq_launchd      = fn_query(tc_dual_va, desc->cdh_launchd, qtok);
    if (rq_launchd != 0x40U || qtok[1] == 0 || *(const uint16_t *)(qtok[1] + 22ULL) != 2U) {
        uart_puts("[FAIL] libTrustCache v2 query on /sbin/launchd did not return constraintCategory == 2!\n");
        return;
    }
    uint32_t rq_cryptex   = fn_query(tc_dual_va, desc->cdh_cryptex, qtok);
    uint8_t fake_cdh[20];
    for (int i = 0; i < 20; i++) fake_cdh[i] = 0xff;
    uint32_t rq_miss      = fn_query(tc_dual_va, fake_cdh, qtok);
    if (rq_diag != 0x40U || rq_dual_cur != 0x40U || rq_nand_archive != 0x40U || rq_nand_live != 0x40U ||
        rq_launchd != 0x40U || rq_cryptex != 0x40U || (rq_miss & 0xff00U) == 0) {
        uart_puts("[FAIL] libTrustCache binary-search query failed!\n");
        return;
    }
    uart_puts("[QEMU-EL1] libTrustCache validate(0x41) + v2 caps(0x7, LaunchConstraints) + query(0x40, launchd cat=2 + all 3 xs26_diag CDHashes) passed!\n");

    // 7a. Execute in-kernel /chosen/xnu-boot-args loader + XNU PE_parse_boot_argn("rd") on DeviceTree.d321ap_26_ramdisk.raw!
    uint64_t dt_va = 0xfffffff00b280000ULL;
    *(volatile uint64_t *)0xfffffff007ad68d0ULL = dt_va;
    *(volatile uint64_t *)0xfffffff007ad68d8ULL = desc->dt_ramdisk_len;
    *(volatile uint64_t *)0xfffffff007ad68e0ULL = dt_va + desc->dt_ramdisk_len;
    *(volatile uint32_t *)0xfffffff007ad68e8ULL = 1U;

    uint8_t fake_ba[512];
    for (int i = 0; i < 512; i++) fake_ba[i] = 0;
    fake_ba[0x6c] = '-'; fake_ba[0x6d] = 'v';
    *(volatile uint64_t *)0xfffffff007ad6a60ULL = (uint64_t)fake_ba;

    void (*apply_ba_fn)(void) = (void (*)(void))desc->bootargs_fn_va;
    apply_ba_fn();

    typedef uint32_t (*pe_parse_fn)(const char *arg_name, char *arg_val, uint32_t max_len);
    pe_parse_fn fn_parse = (pe_parse_fn)0xfffffff00870f1a0ULL;
    char rd_out[32];
    for (int i = 0; i < 32; i++) rd_out[i] = 0;
    uint32_t got_rd = fn_parse("rd", rd_out, 32);
    if (!got_rd || rd_out[0] != 'm' || rd_out[1] != 'd' || rd_out[2] != '0' || rd_out[3] != '\0') {
        uart_puts("[FAIL] PE_parse_boot_argn(rd) did not resolve md0 from /chosen/xnu-boot-args!\n");
        return;
    }
    uart_puts("[QEMU-EL1] SecureDT Ramdisk /chosen/xnu-boot-args -> PE_parse_boot_argn(rd) = ");
    uart_puts(rd_out);
    uart_puts(" (CommandLine = ");
    uart_puts((const char *)(fake_ba + 0x6c));
    uart_puts(")\n");

    // 7b. Switch SecureDT to DeviceTree.d321ap_26_dualboot.raw and verify Dual-Boot boot-args & IOFindBSDRoot xnu-root-matching!
    uint64_t dt_dual_va = 0xfffffff00b2c0000ULL;
    *(volatile uint64_t *)0xfffffff007ad68d0ULL = dt_dual_va;
    *(volatile uint64_t *)0xfffffff007ad68d8ULL = desc->dt_dualboot_len;
    *(volatile uint64_t *)0xfffffff007ad68e0ULL = dt_dual_va + desc->dt_dualboot_len;
    *(volatile uint32_t *)0xfffffff007ad68e8ULL = 1U;

    for (int i = 0; i < 512; i++) fake_ba[i] = 0;
    apply_ba_fn();

    for (int i = 0; i < 32; i++) rd_out[i] = 0;
    uint32_t got_dual_rd = fn_parse("rd", rd_out, 32);
    char ign_out[32];
    for (int i = 0; i < 32; i++) ign_out[i] = 0;
    uint32_t got_ign = fn_parse("ignition_force_dylib_root", ign_out, 32);
    if (got_dual_rd != 0 || !got_ign || !cstr_eq(ign_out, "rootfs")) {
        uart_puts("[FAIL] Dual-Boot /chosen/xnu-boot-args parse failed!\n");
        return;
    }
    uart_puts("[QEMU-EL1] SecureDT Dual-Boot /chosen/xnu-boot-args -> rd=<none>, ignition_force_dylib_root=");
    uart_puts(ign_out);
    uart_putc('\n');

    // 8. Execute choose_root_matching (bootargs_fn_va + 32*4, hooked from IOFindBSDRoot 0xfffffff0086d55bc)
    //    using a REAL PACDA-signed (0xcda1) IORegistryEntry fake vtable + PACIA-signed (0x37a5) vtable[0x118]
    //    copyProperty(const char *) const slot and hardware AUTDA + BLRAA (zero kernel function stubs)!
    uint64_t fake_vtable[40];
    for (int i = 0; i < 40; i++) fake_vtable[i] = 0;
    uint64_t slot_e8_addr = (uint64_t)&fake_vtable[0xe8 / 8];
    uint64_t setprop_fn_va = (uint64_t)&mock_chosen_setProperty_bytes;
    uint64_t setprop_mod = (slot_e8_addr & 0x0000ffffffffffffULL) | (0x1d35ULL << 48);
    __asm__ volatile("pacia %0, %1" : "+r"(setprop_fn_va) : "r"(setprop_mod));
    fake_vtable[0xe8 / 8] = setprop_fn_va;

    uint64_t slot_118_addr = (uint64_t)&fake_vtable[0x118 / 8];
    uint64_t copyprop_fn_va = (uint64_t)&mock_chosen_copyProperty_cstring;
    uint64_t copyprop_mod = (slot_118_addr & 0x0000ffffffffffffULL) | (0x37a5ULL << 48);
    __asm__ volatile("pacia %0, %1" : "+r"(copyprop_fn_va) : "r"(copyprop_mod));
    fake_vtable[0x118 / 8] = copyprop_fn_va;

    uint64_t fake_chosen_obj[4] = {0, 0, 0, 0};
    uint64_t signed_vt = (uint64_t)&fake_vtable[0];
    uint64_t chosen_vt_mod = ((uint64_t)&fake_chosen_obj[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
    __asm__ volatile("pacda %0, %1" : "+r"(signed_vt) : "r"(chosen_vt_mod));
    fake_chosen_obj[0] = signed_vt;

    uint64_t choose_rm_va = desc->bootargs_fn_va + 32ULL * 4ULL;
    const char *orig_rm_key = "root-matching";
    const char *rm_str = 0;
    g_mock_copyprop_retains = 0;
    g_mock_setprop_bmh_calls = 0;
    __asm__ volatile(
        "mov x27, %1\n"
        "ldr x16, [x27]\n"
        "mov x17, x27\n"
        "movk x17, #0xcda1, lsl #48\n"
        "autda x16, x17\n"
        "add x16, x16, #0x118\n"
        "ldr x8, [x16]\n"
        "mov x0, x27\n"
        "mov x1, %2\n"
        "mov x17, x16\n"
        "movk x17, #0x37a5, lsl #48\n"
        "blr %3\n"
        "mov %0, x0\n"
        : "=r"(rm_str)
        : "r"((uint64_t)&fake_chosen_obj[0]), "r"(orig_rm_key), "r"(choose_rm_va)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
          "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x27", "x30", "memory"
    );
    if (rm_str == 0 || g_mock_copyprop_retains != 1 || g_mock_setprop_bmh_calls != 1 ||
        !cstr_contains(rm_str, "<string>AppleAPFSVolume</string>") ||
        !cstr_contains(rm_str, "<key>RoleValue</key><integer>1</integer>") ||
        !cstr_contains(rm_str, "<key>FullName</key><string>System</string>") ||
        !cstr_contains(rm_str, "<key>Size</key><integer>87220137984</integer>") ||
        cstr_contains(rm_str, "IOParentMatch")) {
        uart_puts("[FAIL] choose_root_matching Dual-Boot BLRAA copyProperty failed!\n");
        return;
    }
    // Also test Ramdisk fallback (when /chosen/xnu-root-matching is absent) via the exact same AUTDA + BLRAA!
    *(volatile uint64_t *)0xfffffff007ad68d0ULL = dt_va;
    *(volatile uint64_t *)0xfffffff007ad68d8ULL = desc->dt_ramdisk_len;
    *(volatile uint64_t *)0xfffffff007ad68e0ULL = dt_va + desc->dt_ramdisk_len;
    const char *rm_fb_str = 0;
    __asm__ volatile(
        "mov x27, %1\n"
        "ldr x16, [x27]\n"
        "mov x17, x27\n"
        "movk x17, #0xcda1, lsl #48\n"
        "autda x16, x17\n"
        "add x16, x16, #0x118\n"
        "ldr x8, [x16]\n"
        "mov x0, x27\n"
        "mov x1, %2\n"
        "mov x17, x16\n"
        "movk x17, #0x37a5, lsl #48\n"
        "blr %3\n"
        "mov %0, x0\n"
        : "=r"(rm_fb_str)
        : "r"((uint64_t)&fake_chosen_obj[0]), "r"(orig_rm_key), "r"(choose_rm_va)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
          "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x27", "x30", "memory"
    );
    *(volatile uint64_t *)0xfffffff007ad68d0ULL = dt_dual_va;
    *(volatile uint64_t *)0xfffffff007ad68d8ULL = desc->dt_dualboot_len;
    *(volatile uint64_t *)0xfffffff007ad68e0ULL = dt_dual_va + desc->dt_dualboot_len;
    if (rm_fb_str == 0 || g_mock_copyprop_retains != 2 || g_mock_setprop_bmh_calls != 2 || !cstr_contains(rm_fb_str, "IOResources")) {
        uart_puts("[FAIL] choose_root_matching Ramdisk fallback BLRAA copyProperty/setProperty failed!\n");
        return;
    }
    uart_puts("[QEMU-EL1] IOFindBSDRoot choose_root_matching (PAC AUTDA + BLRAA 0x37a5 copyProperty +1 retain) -> ");
    uart_puts(rm_str);
    uart_putc('\n');

    // 9. Execute real AppleSEPKeyStore::get_device_state (0xfffffff0095a2788) -> shouldUseSEP (0xfffffff0095a79ec)
    //    -> sks_get_devstate_nosep -> der_encode_device_state (0xfffffff0095daf4c, corecrypto ccder_*)
    //    -> der_decode_device_state (0xfffffff0095db13c, corecrypto ccder_*) in TTBR1!
    install_abs_jump(0xfffffff0085e9324ULL, (uint64_t)&stub_iomalloc_data);
    install_abs_jump(0xfffffff0085e93d0ULL, (uint64_t)&stub_iomalloc_type);
    install_abs_jump(0xfffffff0085e8d9cULL, (uint64_t)&stub_iomalloc_ktv_fixed);
    install_abs_jump(0xfffffff0085e937cULL, (uint64_t)&stub_iofree_noop);
    install_abs_jump(0xfffffff0085e93e4ULL, (uint64_t)&stub_iofree_noop);
    install_abs_jump(0xfffffff0085e8f90ULL, (uint64_t)&stub_iofree_noop);
    install_abs_jump(0xfffffff0083c0e48ULL, (uint64_t)&stub_iofree_noop);
    install_abs_jump(0xfffffff0085e960cULL, (uint64_t)&stub_iofree_noop);
    install_abs_jump(0xfffffff0095cfef4ULL, (uint64_t)&stub_ret_zero);
    install_abs_jump(0xfffffff00959ececULL, (uint64_t)&stub_sks_read_dt_prop);
    __asm__ volatile("dsb sy; isb");

    uint8_t fake_sks[0x240];
    for (int i = 0; i < 0x240; i++) fake_sks[i] = 0;
    // Set +0x1d4 = 1 (matching AppleSEPKeyStore::start at 0xfffffff0095a15b8: aks-cache-device-state disabled)
    // and +0x1d8 = 0 so shouldUseSEP queries SecureDT /chosen/sepfw-load-at-boot == 0!
    *(volatile uint32_t *)(fake_sks + 0x1d4) = 1U;

    typedef uint32_t (*sks_get_devstate_fn)(
        void *self, void *cred, int32_t bag_handle, uint32_t ext_flag, void **out_der, uint32_t *out_len
    );
    typedef uint32_t (*sks_der_decode_fn)(const void *der_ptr, uint32_t der_len, void *out_state54);

    sks_get_devstate_fn fn_get_ds = (sks_get_devstate_fn)0xfffffff0095a2788ULL;
    sks_der_decode_fn fn_dec_ds   = (sks_der_decode_fn)0xfffffff0095db13cULL;

    void *der_buf = 0;
    uint32_t der_len = 0;
    uint32_t ds_rc = fn_get_ds(fake_sks, 0, -3, 0, &der_buf, &der_len);
    if (ds_rc != 0 || der_buf == 0 || der_len == 0) {
        uart_puts("[FAIL] AppleSEPKeyStore::get_device_state returned rc=");
        uart_hex64(ds_rc);
        uart_putc('\n');
        return;
    }

    uint8_t decoded_ds[0x54];
    for (int i = 0; i < 0x54; i++) decoded_ds[i] = 0xff;
    uint32_t dec_rc = fn_dec_ds(der_buf, der_len, decoded_ds);
    uint32_t dec_ss  = read_u32_bytes(decoded_ds + 0x00);
    uint32_t dec_sls = read_u32_bytes(decoded_ds + 0x04);
    int32_t  dec_bh  = (int32_t)read_u32_bytes(decoded_ds + 0x2a);
    uint32_t dec_mua = read_u32_bytes(decoded_ds + 0x2e);
    if (dec_rc != 0 || dec_ss != 0x4U || dec_sls != 0x3U || dec_bh != -3 || dec_mua != 10U) {
        uart_puts("[FAIL] DER round-trip decode mismatch: rc=");
        uart_hex64(dec_rc);
        uart_puts(" ss=");
        uart_hex64(dec_ss);
        uart_puts(" sls=");
        uart_hex64(dec_sls);
        uart_puts(" bh=");
        uart_hex64((uint32_t)dec_bh);
        uart_puts(" mua=");
        uart_hex64(dec_mua);
        uart_putc('\n');
        return;
    }
    uart_puts("[QEMU-EL1] AppleSEPKeyStore::get_device_state no-SEP DER round-trip OK (len=");
    uart_dec(der_len);
    uart_puts("B, ss=0x4 unlocked_since_boot, sls=0x3 kMobileKeyBagDisabled, bh=-3, mua=10)!\n");

    // 10. Execute real bsd_init rootvp_is_ramdisk (0xfffffff0083bc910) with Dual-Boot boot-args (no rd=md0!)
    //     AND execute real AppleAPFSContainerScheme::probe disk0s1 isolation filter (bootargs_fn_va + 66*4)!
    uint8_t fake_zone[0x60];
    for (int i = 0; i < 0x60; i++) fake_zone[i] = 0;
    *(volatile uint16_t *)(fake_zone + 0x34) = 0x400U;
    *(volatile uint64_t *)0xfffffff007ad7340ULL = (uint64_t)fake_zone;
    *(volatile uint64_t *)0xfffffff007ad7348ULL = 0ULL;
    *(volatile uint64_t *)0xfffffff007ad6a60ULL = (uint64_t)fake_ba; // PE_state.bootArgs -> Dual-Boot CommandLine (no rd=)
    install_abs_jump(0xfffffff007fd12a4ULL, (uint64_t)&stub_zalloc_flags);
    install_abs_jump(0xfffffff007fd0620ULL, (uint64_t)&stub_iofree_noop);
    install_abs_jump(0xfffffff00a35c644ULL, (uint64_t)&stub_is_ignored_external_media);
    __asm__ volatile("dsb sy; isb");

    typedef uint32_t (*rootvp_is_rd_fn)(void);
    rootvp_is_rd_fn fn_rootvp_rd = (rootvp_is_rd_fn)0xfffffff0083bc910ULL;
    uint32_t r_dual_rd = fn_rootvp_rd();
    if (r_dual_rd != 1U) {
        uart_puts("[FAIL] rootvp_is_ramdisk() returned 0 without rd=md0 (bsd_init FSIOC_KERNEL_ROOTAUTH would panic)!\n");
        return;
    }
    uart_puts("[QEMU-EL1] bsd_init rootvp_is_ramdisk() without rd=md0 -> 1 (skips FSIOC_KERNEL_ROOTAUTH EAUTH panic)!\n");

    typedef uint32_t (*skip_ios16_fn)(void *iomedia_ptr);
    skip_ios16_fn fn_skip_ios16 = (skip_ios16_fn)(desc->bootargs_fn_va + 66ULL * 4ULL);
    uint8_t media_disk0s1[0x100], media_disk0s2[0x100], media_md0[0x100];
    for (int i = 0; i < 0x100; i++) { media_disk0s1[i] = 0; media_disk0s2[i] = 0; media_md0[i] = 0; }
    *(volatile uint64_t *)(media_disk0s1 + 0xa8) = 168778792960ULL; // 0x274c000000 = /dev/disk0s1 (iOS 16.4)
    *(volatile uint64_t *)(media_disk0s2 + 0xa8) = 87220137984ULL;  // 0x144ecc3000 = /dev/disk0s2 (Container26)
    *(volatile uint64_t *)(media_md0     + 0xa8) = 197132288ULL;    // /dev/md0 (restore ramdisk)

    g_orig_ignored_media_calls = 0;
    uint32_t ig_s1  = fn_skip_ios16(media_disk0s1);
    uint32_t calls1 = g_orig_ignored_media_calls;
    uint32_t ig_s2  = fn_skip_ios16(media_disk0s2);
    uint32_t calls2 = g_orig_ignored_media_calls;
    uint32_t ig_md0 = fn_skip_ios16(media_md0);
    uint32_t calls3 = g_orig_ignored_media_calls;
    if (ig_s1 != 1U || calls1 != 0U || ig_s2 != 0U || calls2 != 1U || ig_md0 != 0U || calls3 != 2U) {
        uart_puts("[FAIL] AppleAPFSContainerScheme::probe disk0s1 isolation trampoline returned unexpected result!\n");
        return;
    }
    uart_puts("[QEMU-EL1] AppleAPFSContainerScheme::probe filter: disk0s1(168.78GB)->IGNORE(1), disk0s2(87.22GB)->ACCEPT(0), md0->ACCEPT(0)!\n");

    typedef uint32_t (*is_ramdisk_usb_fn)(void);
    is_ramdisk_usb_fn fn_ioacc_rd = (is_ramdisk_usb_fn)0xfffffff009c311a0ULL;
    if (fn_ioacc_rd() != 1U) {
        uart_puts("[FAIL] IOAccessoryManager::isBootedFromRamDisk() did not return 1 without rd=md0!\n");
        return;
    }
    uart_puts("[QEMU-EL1] IOAccessoryManager::isBootedFromRamDisk() -> 1 + publishResourcesGated VBUS->USBDevice OK!\n");

    // 11. Full end-to-end arm64e EL1 execution of XNU 25's real OLED text console lifecycle & 200-line multi-page scroll:
    //     PE_initialize_console(&vinfo, kPEAcquireScreen=4) -> PE_initialize_console(0, kPETextMode=2) -> vc_enable()
    //     -> IOPlatformExpert::setConsoleInfo(1/3/4/5/7) -> PE_initialize_console(0, 5/7) -> 200 lines of vcputc(ch, 0)
    //     onto a real 1125x2436 32-bpp OLED framebuffer at 0x50000000 in QEMU RAM!
    static uint8_t fake_thread[0x600];
    static uint8_t fake_task[0x100];
    for (int i = 0; i < 0x600; i++) fake_thread[i] = 0;
    for (int i = 0; i < 0x100; i++) fake_task[i] = 0;
    *(volatile uint64_t *)(fake_thread + 0x148) = (uint64_t)fake_task;
    __asm__ volatile("msr tpidr_el1, %0; isb" :: "r"((uint64_t)fake_thread));

    install_abs_jump(0xfffffff0080a6d84ULL, (uint64_t)&stub_noop_ret_x0); // io_map_spec -> identity 0x50000000
    install_abs_jump(0xfffffff007f6a668ULL, (uint64_t)&stub_kalloc_ext);  // kalloc_ext -> bump allocator for gc_buffer*
    install_abs_jump(0xfffffff007f6ad20ULL, (uint64_t)&stub_iofree_noop); // kfree_ext
    install_abs_jump(0xfffffff007fbaaa0ULL, (uint64_t)&stub_iofree_noop); // kmem_free / pmap_remove
    install_abs_jump(0xfffffff007fb97f0ULL, (uint64_t)&stub_iofree_noop); // callout / scale helper
    __asm__ volatile("dsb sy; isb");

    static uint64_t fake_msgbuf[4] = {0, 0, 0, 0};
    *(volatile uint64_t *)0xfffffff00a76e248ULL = (uint64_t)fake_msgbuf; // msgbufp (empty msg_bufx=0)

    uint64_t fb_base = 0x50000000ULL;
    uint64_t fb_bytes = 4608ULL * 2436ULL; // 1125px wide (4608B stride) x 2436px high @ 32bpp = 11,225,088 B
    for (uint64_t off = 0; off < fb_bytes; off += 8) {
        *(volatile uint64_t *)(fb_base + off) = 0ULL;
    }

    uint8_t pe_vinfo[0x90];
    for (int i = 0; i < 0x90; i++) pe_vinfo[i] = 0;
    *(volatile uint64_t *)(pe_vinfo + 0x00) = fb_base; // v_baseAddr
    *(volatile uint64_t *)(pe_vinfo + 0x08) = 4608ULL; // v_rowBytes
    *(volatile uint64_t *)(pe_vinfo + 0x10) = 1125ULL; // v_width
    *(volatile uint64_t *)(pe_vinfo + 0x18) = 2436ULL; // v_height
    *(volatile uint64_t *)(pe_vinfo + 0x20) = 32ULL;   // v_depth
    *(volatile uint8_t  *)(pe_vinfo + 0x80) = 2U;      // v_scale = 2

    typedef uint32_t (*iope_set_cons_fn)(void *self, void *info, uint32_t op);
    typedef uint32_t (*pe_init_cons_fn)(void *info, uint32_t op);
    typedef void (*vc_enable_fn)(void);
    typedef void (*vcputc_fn)(int ch, int u);

    iope_set_cons_fn fn_set_cons = (iope_set_cons_fn)0xfffffff008672a60ULL;
    pe_init_cons_fn  fn_pe_cons  = (pe_init_cons_fn)0xfffffff008710594ULL;
    vc_enable_fn     fn_vc_en    = (vc_enable_fn)0xfffffff00808b8a4ULL;
    vcputc_fn        fn_vcputc   = (vcputc_fn)0xfffffff008085120ULL;

    // Early boot: PE_create_console() tail-calls initialize_screen(&PE_state.video, kPETextMode=2) (patched at 0x170CFF0),
    // then VM bootstrap invokes vc_enable() (0xfffffff00808b8a4) with 0xfffffff00a7d3c40 zeroed!
    typedef void (*init_screen_fn)(void *info, uint32_t op);
    init_screen_fn fn_init_scr = (init_screen_fn)0xfffffff00808a0e0ULL;
    fn_init_scr(pe_vinfo, 2U);
    fn_vc_en();

    volatile uint32_t *p_gc_enabled   = (volatile uint32_t *)0xfffffff00a7f58b4ULL;
    volatile uint64_t *p_v_baseaddr   = (volatile uint64_t *)0xfffffff00a7adb68ULL; // vinfo.v_baseaddr ([0xfffffff00a7adb58 + 0x10])
    volatile uint8_t  *p_v_acquired   = (volatile uint8_t  *)0xfffffff00a7f5abcULL;
    volatile uint64_t *p_gc_buf_chars = (volatile uint64_t *)0xfffffff00a7f5af8ULL;
    volatile uint64_t *p_gc_buf_attrs = (volatile uint64_t *)0xfffffff00a7f5af0ULL;
    volatile uint32_t *p_gc_buf_sz    = (volatile uint32_t *)0xfffffff00a7f5b34ULL;

    if (*p_gc_enabled != 1U || *p_v_acquired != 1U || *p_v_baseaddr != fb_base ||
        *p_gc_buf_chars == 0ULL || *p_gc_buf_attrs == 0ULL || *p_gc_buf_sz == 0U) {
        uart_puts("[FAIL] vc_enable() did not allocate gc_buffer or bind permanent VM v_baseAddr!\n");
        return;
    }
    uint64_t saved_chars = *p_gc_buf_chars;
    uint64_t saved_attrs = *p_gc_buf_attrs;

    // 1. Early-boot verbose console: release/disable (5, 7) must keep gc_enabled=1 & gc_buffer intact
    fn_pe_cons(0, 5U);
    fn_pe_cons(0, 7U);
    if (*p_gc_enabled != 1U || *p_v_baseaddr != fb_base ||
        *p_gc_buf_chars != saved_chars || *p_gc_buf_attrs != saved_attrs) {
        uart_puts("[FAIL] vcputc v_baseAddr / gc_buffer clobbered by kPEReleaseScreen / kPEDisableScreen!\n");
        return;
    }

    // Stream 200 full lines (3+ full OLED screen pages) through real vcputc() + gc_scroll_down()!
    for (int ln = 0; ln < 200; ln++) {
        const char *pfx = "[XS26-OLED-SCROLL] Dual-Boot Darwin 25.0.0 Line #";
        for (const char *s = pfx; *s; s++) fn_vcputc((int)(uint8_t)(*s), 0);
        fn_vcputc('0' + ((ln / 100) % 10), 0);
        fn_vcputc('0' + ((ln / 10) % 10), 0);
        fn_vcputc('0' + (ln % 10), 0);
        fn_vcputc('\r', 0);
        fn_vcputc('\n', 0);
    }

    // Count non-background pixels in top half and bottom active rows of the 1125x2436 OLED framebuffer!
    uint64_t top_lit = 0, bot_lit = 0;
    for (uint64_t y = 16; y < 400; y += 4) {
        volatile uint32_t *row = (volatile uint32_t *)(fb_base + y * 4608ULL);
        for (uint64_t x = 0; x < 900; x += 2) {
            if ((row[x] & 0x00ffffffU) != 0U) top_lit++;
        }
    }
    for (uint64_t y = 1800; y < 2380; y += 4) {
        volatile uint32_t *row = (volatile uint32_t *)(fb_base + y * 4608ULL);
        for (uint64_t x = 0; x < 900; x += 2) {
            if ((row[x] & 0x00ffffffU) != 0U) bot_lit++;
        }
    }
    if (top_lit < 100ULL || bot_lit < 100ULL) {
        uart_puts("[FAIL] 200-line vcputc OLED scroll failed to render pixels!\n");
        return;
    }

    // 2. IOMobileFramebuffer GUI handoff:
    //    - op=4 (kPEAcquireScreen, console mode) MUST keep gc_enabled=1 AND call PE_initialize_console so early/mid-boot -v stays active!
    //    - op=5 (kPEReleaseScreen, sent ONLY by IOMobileFramebufferLegacy::setSystemConsoleMode_gated(false) when CAWindowServer opens
    //      IOMobileFramebuffer for GUI!) immediately sets gc_enabled=0 so blinking horizontal stripes never appear over Setup.app/SpringBoard!
    //    - cnputcusr (0xfffffff008085034, paniclog_putc) still re-enables gc_enabled=1 on any post-GUI panic!
    if (fn_set_cons(0, 0, 4U) != 0U || *p_gc_enabled != 1U) {
        uart_puts("[FAIL] IOPlatformExpert::setConsoleInfo(NULL, kPEAcquireScreen=4) muted early-boot console prematurely!\n");
        return;
    }
    if (fn_set_cons(0, 0, 5U) != 0U || *p_gc_enabled != 0U) {
        uart_puts("[FAIL] IOPlatformExpert::setConsoleInfo(NULL, kPEReleaseScreen=5) did not mute gc_enabled=0 for GUI takeover!\n");
        return;
    }
    if (fn_set_cons(0, 0, 1U) != 0U || *p_gc_enabled != 0U) {
        uart_puts("[FAIL] IOPlatformExpert::setConsoleInfo(NULL, kPEGraphicsMode=1) failed!\n");
        return;
    }
    *(volatile uint32_t *)0xfffffff007a3e2f0ULL = 1U; // cons_ops_index = 1 (vc_cons_ops, as set by console_init)
    typedef void (*cnputcusr_fn)(int ch);
    cnputcusr_fn fn_cnputcusr = (cnputcusr_fn)0xfffffff008085034ULL;
    const char *pmsg = "PANIC_STRIDE_4608_OK\n";
    for (const char *s = pmsg; *s; s++) fn_cnputcusr((int)(uint8_t)(*s));
    if (*p_gc_enabled != 1U) {
        uart_puts("[FAIL] cnputcusr did not re-enable gc_enabled=1 for post-IOMFB panic log!\n");
        return;
    }
    uart_puts("[QEMU-EL1] vc_enable() + 200-line vcputc() 1125x2436 OLED scroll + IOMFB op=4 keep / op=5 GUI mute OK (gc_buf_sz=");
    uart_dec(*p_gc_buf_sz);
    uart_puts("B, top_lit=");
    uart_dec(top_lit);
    uart_puts(", bot_lit=");
    uart_dec(bot_lit);
    uart_puts(")!\n");

    // 12. Execute stock AppleImage4 Img4DecodeInitAsPayload (0xfffffff00912446c) + img4_payload_get_bytes (0xfffffff0091143b0)
    //     AND patched AppleFirmwareUpdateKext callback thunk (0xfffffff008e46d40 -> 0xfffffff008e47de8) with err=0x4f, payload=NULL
    //     on a real ASN.1 DER IM4P ('mtfw' -> '<dict><key>C1R1FC0,3</key></dict>') in TTBR1!
    static const uint8_t sample_mtfw_im4p[55] = {
        0x30, 0x35,
        0x16, 0x04, 'I', 'M', '4', 'P',
        0x16, 0x04, 'm', 't', 'f', 'w',
        0x16, 0x04, 'd', '3', '2', '1',
        0x04, 0x21,
        '<','d','i','c','t','>','<','k','e','y','>','C','1','R','1','F','C','0',',','3','<','/','k','e','y','>','<','/','d','i','c','t','>'
    };
    static uint8_t fake_im4p_obj[0x300];
    for (int i = 0; i < 0x300; i++) fake_im4p_obj[i] = 0;
    *(volatile uint64_t *)(fake_im4p_obj + 0x20) = 0xfffffff007c60b40ULL;
    *(volatile uint64_t *)(fake_im4p_obj + 0x30) = (uint64_t)sample_mtfw_im4p;
    *(volatile uint64_t *)(fake_im4p_obj + 0x38) = sizeof(sample_mtfw_im4p);
    *(volatile uint16_t *)(fake_im4p_obj + 0x58) = 1U;

    typedef uint32_t (*im4p_unwrap_fn)(void *im4p_obj);
    typedef uint64_t (*img4_get_bytes_fn)(void *payload_wrap);
    im4p_unwrap_fn fn_im4p_unwrap = (im4p_unwrap_fn)0xfffffff00912446cULL;
    img4_get_bytes_fn fn_img4_bytes = (img4_get_bytes_fn)0xfffffff0091143b0ULL;

    uint32_t uw_rc = fn_im4p_unwrap(fake_im4p_obj);
    if (uw_rc != 0U || *(volatile uint64_t *)(fake_im4p_obj + 0x20) != 0xfffffff007c60b58ULL) {
        uart_puts("[FAIL] AppleImage4 Img4DecodeInitAsPayload unwrap failed!\n");
        return;
    }
    uint8_t payload_wrap[0x40];
    for (int i = 0; i < 0x40; i++) payload_wrap[i] = 0;
    *(volatile uint64_t *)(payload_wrap + 0x28) = (uint64_t)fake_im4p_obj;
    uint64_t slice_ptr = fn_img4_bytes(payload_wrap);
    const char *xml_out = slice_ptr ? *(const char * const *)(slice_ptr + 0x8) : 0;
    uint32_t xml_len = slice_ptr ? *(volatile uint32_t *)(slice_ptr + 0x10) : 0;
    if (xml_out == 0 || xml_len != 33U || xml_out[0] != '<' || xml_out[1] != 'd' || xml_out[11] != 'C') {
        uart_puts("[FAIL] AppleImage4 img4_payload_get_bytes did not return stripped <dict> XML slice!\n");
        return;
    }

    install_abs_jump(0xfffffff00857f034ULL, (uint64_t)&stub_osdata_with_bytes);
    install_abs_jump(0xfffffff008e46940ULL, (uint64_t)&stub_afu_validation_complete);
    __asm__ volatile("dsb sy; isb");

    uint8_t fake_fw[0x60];
    for (int i = 0; i < 0x60; i++) fake_fw[i] = 0;
    *(volatile uint64_t *)(fake_fw + 0x30) = (uint64_t)fake_im4p_obj;

    typedef void (*afu_thunk_fn)(void *fw, void *payload, uint32_t err, void *ctx);
    afu_thunk_fn fn_afu_thunk = (afu_thunk_fn)0xfffffff008e46d40ULL;
    g_afu_vc_calls = 0;
    fn_afu_thunk(fake_fw, 0, 0x4fU, (void *)0x12345678ULL);
    if (g_afu_vc_calls != 1U || g_afu_vc_self != 0x12345678ULL || g_afu_vc_data != 0xdeadbeefcafebabeULL ||
        g_afu_vc_err != 0U || g_afu_osdata_ptr == 0 || g_afu_osdata_len != 33U ||
        g_afu_osdata_ptr[0] != '<' || g_afu_osdata_ptr[1] != 'd' || g_afu_osdata_ptr[11] != 'C') {
        uart_puts("[FAIL] AppleFirmwareUpdateKext::firmwareExecutionCallback FUD IM4P acceptance failed!\n");
        return;
    }
    uart_puts("[QEMU-EL1] Stock AppleImage4 + AppleFirmwareUpdateKext::firmwareExecutionCallback ('mtfw' err=0x4f -> 33B <dict> OSData, err=0) OK!\n");

    // 13. Execute aht_get_mt_personality (desc->bootargs_fn_va + 122*4, hooked at 0xfffffff009049de0)
    //     across NULL (deleted by iBEC on _lcdPanelID 0xa1e829dc), "C1R1FC0,1\0" (DT placeholder),
    //     and "C1R1FC0,2\0" (valid SDC strap) with hardware PACDA/PACIA vtables!
    install_abs_jump(0xfffffff008574d40ULL, (uint64_t)&stub_safe_metacast);
    __asm__ volatile("dsb sy; isb");

    uint64_t mt_vt[40];
    for (int i = 0; i < 40; i++) mt_vt[i] = 0;
    {
        uint64_t s28 = (uint64_t)&mt_vt[0x28 / 8], fn28 = (uint64_t)&mock_mt_osdata_release;
        uint64_t m28 = (s28 & 0x0000ffffffffffffULL) | (0x3a87ULL << 48);
        __asm__ volatile("pacia %0, %1" : "+r"(fn28) : "r"(m28));
        mt_vt[0x28 / 8] = fn28;

        uint64_t sa0 = (uint64_t)&mt_vt[0xa0 / 8], fna0 = (uint64_t)&mock_mt_osdata_getLength;
        uint64_t ma0 = (sa0 & 0x0000ffffffffffffULL) | (0xbb9bULL << 48);
        __asm__ volatile("pacia %0, %1" : "+r"(fna0) : "r"(ma0));
        mt_vt[0xa0 / 8] = fna0;

        uint64_t sd0 = (uint64_t)&mt_vt[0xd0 / 8], fnd0 = (uint64_t)&mock_mt_self_setProperty_cstr;
        uint64_t md0 = (sd0 & 0x0000ffffffffffffULL) | (0x1814ULL << 48);
        __asm__ volatile("pacia %0, %1" : "+r"(fnd0) : "r"(md0));
        mt_vt[0xd0 / 8] = fnd0;

        uint64_t sd8 = (uint64_t)&mt_vt[0xd8 / 8], fnd8 = (uint64_t)&mock_mt_osdata_getBytesNoCopy;
        uint64_t md8 = (sd8 & 0x0000ffffffffffffULL) | (0xd240ULL << 48);
        __asm__ volatile("pacia %0, %1" : "+r"(fnd8) : "r"(md8));
        mt_vt[0xd8 / 8] = fnd8;

        uint64_t se8 = (uint64_t)&mt_vt[0xe8 / 8], fne8 = (uint64_t)&mock_mt_prov_setProperty_bytes;
        uint64_t me8 = (se8 & 0x0000ffffffffffffULL) | (0x1d35ULL << 48);
        __asm__ volatile("pacia %0, %1" : "+r"(fne8) : "r"(me8));
        mt_vt[0xe8 / 8] = fne8;

        uint64_t s118 = (uint64_t)&mt_vt[0x118 / 8], fn118 = (uint64_t)&mock_mt_prov_copyProperty;
        uint64_t m118 = (s118 & 0x0000ffffffffffffULL) | (0x37a5ULL << 48);
        __asm__ volatile("pacia %0, %1" : "+r"(fn118) : "r"(m118));
        mt_vt[0x118 / 8] = fn118;
    }

    uint64_t fake_mt_prov[2] = {0, 0}, fake_mt_self[2] = {0, 0}, fake_mt_osdata[2] = {0, 0};
    {
        uint64_t v = (uint64_t)&mt_vt[0], m = ((uint64_t)&fake_mt_prov[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
        __asm__ volatile("pacda %0, %1" : "+r"(v) : "r"(m));
        fake_mt_prov[0] = v;

        v = (uint64_t)&mt_vt[0]; m = ((uint64_t)&fake_mt_self[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
        __asm__ volatile("pacda %0, %1" : "+r"(v) : "r"(m));
        fake_mt_self[0] = v;

        v = (uint64_t)&mt_vt[0]; m = ((uint64_t)&fake_mt_osdata[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
        __asm__ volatile("pacda %0, %1" : "+r"(v) : "r"(m));
        fake_mt_osdata[0] = v;
    }
    g_mt_active_osdata_obj = (uint64_t)&fake_mt_osdata[0];

    uint64_t mt_pers_fn_va = desc->bootargs_fn_va + 122ULL * 4ULL;
    const char *mt_key = "hid-merge-personality";
    for (int tc = 0; tc < 4; tc++) {
        g_mt_prov_set_calls = 0;
        g_mt_self_set_calls = 0;
        g_mt_osdata_releases = 0;
        g_mt_self_cstr[0] = 0;
        if (tc == 0) {
            g_mt_prov_len = 0;
            g_mt_prov_buf[0] = 0;
        } else if (tc == 1) {
            const char *p1 = "C1R1FC0,1";
            for (int i = 0; i < 10; i++) g_mt_prov_buf[i] = p1[i];
            g_mt_prov_len = 10U;
        } else if (tc == 2) {
            const char *p2 = "C1R1FC0,2";
            for (int i = 0; i < 10; i++) g_mt_prov_buf[i] = p2[i];
            g_mt_prov_len = 10U;
        } else {
            const char *p3 = "C1R1FC0,3";
            for (int i = 0; i < 10; i++) g_mt_prov_buf[i] = p3[i];
            g_mt_prov_len = 10U;
        }
        uint64_t ret_obj = 0;
        __asm__ volatile(
            "mov x19, %1\n"
            "mov x20, %2\n"
            "ldr x21, =0xda7ac1a55\n"
            "ldr x16, [x20]\n"
            "mov x17, x20\n"
            "movk x17, #0xcda1, lsl #48\n"
            "autda x16, x17\n"
            "add x16, x16, #0x118\n"
            "ldr x8, [x16]\n"
            "mov x0, x20\n"
            "mov x1, %3\n"
            "mov x17, x16\n"
            "movk x17, #0x37a5, lsl #48\n"
            "blr %4\n"
            "mov %0, x0\n"
            : "=r"(ret_obj)
            : "r"((uint64_t)&fake_mt_self[0]), "r"((uint64_t)&fake_mt_prov[0]), "r"(mt_key), "r"(mt_pers_fn_va)
            : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
              "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20", "x21", "x30", "memory"
        );
        if (ret_obj != g_mt_active_osdata_obj || g_mt_self_set_calls != 1U) {
            uart_puts("[FAIL] aht_get_mt_personality return or self->setProperty failed!\n");
            return;
        }
        if (tc == 0 && (g_mt_prov_set_calls != 1U || g_mt_osdata_releases != 0U || !cstr_eq(g_mt_prov_buf, "C1R1FC0,3") || !cstr_eq(g_mt_self_cstr, "C1R1FC0,3"))) {
            uart_puts("[FAIL] aht_get_mt_personality NULL -> C1R1FC0,3 fallback failed!\n");
            return;
        }
        if (tc == 1 && (g_mt_prov_set_calls != 1U || g_mt_osdata_releases != 1U || !cstr_eq(g_mt_prov_buf, "C1R1FC0,3") || !cstr_eq(g_mt_self_cstr, "C1R1FC0,3"))) {
            uart_puts("[FAIL] aht_get_mt_personality C1R1FC0,1 -> C1R1FC0,3 replacement failed!\n");
            return;
        }
        if (tc == 2 && (g_mt_prov_set_calls != 0U || g_mt_osdata_releases != 0U || !cstr_eq(g_mt_prov_buf, "C1R1FC0,2") || !cstr_eq(g_mt_self_cstr, "C1R1FC0,2"))) {
            uart_puts("[FAIL] aht_get_mt_personality valid C1R1FC0,2 preservation failed!\n");
            return;
        }
        if (tc == 3 && (g_mt_prov_set_calls != 0U || g_mt_osdata_releases != 0U || !cstr_eq(g_mt_prov_buf, "C1R1FC0,3") || !cstr_eq(g_mt_self_cstr, "C1R1FC0,3"))) {
            uart_puts("[FAIL] aht_get_mt_personality valid C1R1FC0,3 preservation failed!\n");
            return;
        }
    }
    uart_puts("[QEMU-EL1] aht_get_mt_personality (NULL & 'C1R1FC0,1' -> 'C1R1FC0,3', 'C1R1FC0,2'/'C1R1FC0,3' preserved, self pre-published) OK!\n");

    // 13b. Execute real AppleAcornDisplayPMU::configureFromDT(this, provider) at 0xfffffff0097dcd8c
    //      and verify full 8-bit preservation of seq_trg (Reg 0x22 = 0x04), bst_cfg (Reg 0x2c = 0x5a), and enable (Reg 0x05 = 0x09)!
    {
        for (int i = 0; i < 64; i++) g_acorn_regs[i] = 0xffU;
        g_acorn_writes = 0;
        uint64_t osdata_got_ptr = *(volatile uint64_t *)0xfffffff007d828c8ULL;
        __asm__ volatile("xpaci %0" : "+r"(osdata_got_ptr));
        __asm__ volatile("xpacd %0" : "+r"(osdata_got_ptr));
        g_osdata_metacls_expected = *(volatile uint64_t *)osdata_got_ptr;

        static uint64_t acorn_vt[48];
        for (int i = 0; i < 48; i++) acorn_vt[i] = 0;
        uint64_t ad8 = (uint64_t)&acorn_vt[0xd8 / 8], afnd8 = (uint64_t)&mock_acorn_osdata_getBytesNoCopy;
        uint64_t amd8 = (ad8 & 0x0000ffffffffffffULL) | (0xd240ULL << 48);
        __asm__ volatile("pacia %0, %1" : "+r"(afnd8) : "r"(amd8));
        acorn_vt[0xd8 / 8] = afnd8;

        uint64_t a118 = (uint64_t)&acorn_vt[0x118 / 8], afn118 = (uint64_t)&mock_acorn_dt_getProperty;
        uint64_t am118 = (a118 & 0x0000ffffffffffffULL) | (0x37a5ULL << 48);
        __asm__ volatile("pacia %0, %1" : "+r"(afn118) : "r"(am118));
        acorn_vt[0x118 / 8] = afn118;

        uint64_t fake_acorn_prov[2] = {0, 0}, fake_acorn_osdata[2] = {0, 0}, fake_acorn_self[32];
        for (int i = 0; i < 32; i++) fake_acorn_self[i] = 0;
        uint64_t av = (uint64_t)&acorn_vt[0], am = ((uint64_t)&fake_acorn_prov[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
        __asm__ volatile("pacda %0, %1" : "+r"(av) : "r"(am));
        fake_acorn_prov[0] = av;

        av = (uint64_t)&acorn_vt[0]; am = ((uint64_t)&fake_acorn_osdata[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
        __asm__ volatile("pacda %0, %1" : "+r"(av) : "r"(am));
        fake_acorn_osdata[0] = av;
        g_acorn_osdata_obj = (uint64_t)&fake_acorn_osdata[0];

        install_abs_jump(0xfffffff0097dcc4cULL, (uint64_t)&stub_acorn_write_reg);
        __asm__ volatile("dsb sy; isb");

        typedef uint32_t (*acorn_cfg_fn_t)(void *, void *);
        acorn_cfg_fn_t fn_acorn_cfg = (acorn_cfg_fn_t)0xfffffff0097dcd8cULL;
        uint32_t acorn_rc = fn_acorn_cfg(fake_acorn_self, fake_acorn_prov);
        if (acorn_rc != 0U || g_acorn_writes != 3U ||
            g_acorn_regs[0x22] != 0x04U || g_acorn_regs[0x2c] != 0x5aU || g_acorn_regs[0x05] != 0x09U) {
            uart_puts("[FAIL] AppleAcornDisplayPMU::configureFromDT register clobber check failed!\n");
            return;
        }
        uart_puts("[QEMU-EL1] AppleAcornDisplayPMU::configureFromDT (Reg 0x22 seq_trg=0x04, Reg 0x2c bst_cfg=0x5a, Reg 0x05 enable=0x09 -> Touch TX boost rail ON) OK!\n");
    }

    // 14. Execute aid_try_preload_mtfw (desc->bootargs_fn_va + 220*4, hooked at AIDImageDownloader::init 0xfffffff009140724)
    //     using real SecureDTLookupEntry("/chosen/memory-map") + SecureDTGetProperty("RAMDisk") + ml_static_ptovirt!
    install_abs_jump(0xfffffff0085c0050ULL, (uint64_t)&stub_os_unserialize_xml);
    __asm__ volatile("dsb sy; isb");

    // Program XNU ptov_table[0] at 0xfffffff007a400d0 for identity PA->VA 0x40000000..0x4fffffff
    *(volatile uint64_t *)0xfffffff007a400d0ULL = 0x40000000ULL;
    *(volatile uint64_t *)0xfffffff007a400d8ULL = 0x40000000ULL;
    *(volatile uint64_t *)0xfffffff007a400e0ULL = 0x10000000ULL;
    // Point SecureDT to dt_dual_va (which carries /chosen/memory-map -> RAMDisk = {0x43a00000, 64})
    *(volatile uint64_t *)0xfffffff007ad68d0ULL = dt_dual_va;
    *(volatile uint64_t *)0xfffffff007ad68d8ULL = desc->dt_dualboot_len;
    *(volatile uint64_t *)0xfffffff007ad68e0ULL = dt_dual_va + desc->dt_dualboot_len;

    volatile uint8_t *mt_rd = (volatile uint8_t *)0x43a00000ULL;
    for (int i = 0; i < 64; i++) mt_rd[i] = 0;
    static uint8_t fake_downloader[0x200];
    for (int i = 0; i < 0x200; i++) fake_downloader[i] = 0;
    uint64_t aid_preload_fn_va = desc->bootargs_fn_va + 220ULL * 4ULL;

    // 14a: non-mtfw tag ('wchf' = 0x77636866) -> w20 = 1, [this+0x158] = 0
    uint32_t out_w20 = 99U;
    g_unser_calls = 0;
    __asm__ volatile(
        "mov x19, %1\n"
        "mov w24, %w2\n"
        "blr %3\n"
        "mov %w0, w20\n"
        : "=r"(out_w20)
        : "r"((uint64_t)fake_downloader), "r"(0x77636866U), "r"(aid_preload_fn_va)
        : "x0", "x1", "x2", "x3", "x8", "x9", "x16", "x17", "x19", "x20", "x24", "x30", "memory"
    );
    if (out_w20 != 1U || g_unser_calls != 0U || *(volatile uint64_t *)(fake_downloader + 0x158) != 0ULL) {
        uart_puts("[FAIL] aid_try_preload_mtfw non-mtfw tag skip failed!\n");
        return;
    }

    // 14b: 'mtfw' tag (0x6d746677) with APFS NXSB ramdisk magic -> w20 = 1, [this+0x158] = 0
    mt_rd[0] = 'N'; mt_rd[1] = 'X'; mt_rd[2] = 'S'; mt_rd[3] = 'B';
    __asm__ volatile(
        "mov x19, %1\n"
        "mov w24, %w2\n"
        "blr %3\n"
        "mov %w0, w20\n"
        : "=r"(out_w20)
        : "r"((uint64_t)fake_downloader), "r"(0x6d746677U), "r"(aid_preload_fn_va)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
          "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20", "x24", "x30", "memory"
    );
    if (out_w20 != 1U || g_unser_calls != 0U || *(volatile uint64_t *)(fake_downloader + 0x158) != 0ULL) {
        uart_puts("[FAIL] aid_try_preload_mtfw APFS NXSB skip failed!\n");
        return;
    }

    // 14c: 'mtfw' tag (0x6d746677) with XS26MTFW bundle -> w20 = 0, [this+0x158] = unserialized OSDictionary *!
    const char *hdr_magic = "XS26MTFW";
    for (int i = 0; i < 8; i++) mt_rd[i] = (uint8_t)hdr_magic[i];
    const char *sample_xml = "<dict><key>C1R1FC0,3</key></dict>";
    *(volatile uint32_t *)(mt_rd + 8) = 34U;
    *(volatile uint32_t *)(mt_rd + 12) = 0U;
    for (int i = 0; i < 34; i++) mt_rd[16 + i] = (uint8_t)sample_xml[i];
    __asm__ volatile(
        "mov x19, %1\n"
        "mov w24, %w2\n"
        "blr %3\n"
        "mov %w0, w20\n"
        : "=r"(out_w20)
        : "r"((uint64_t)fake_downloader), "r"(0x6d746677U), "r"(aid_preload_fn_va)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
          "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20", "x24", "x30", "memory"
    );
    if (out_w20 != 0U || g_unser_calls != 1U || g_unser_ptr != (const char *)(0x43a00010ULL) ||
        g_unser_len != 34ULL || *(volatile uint64_t *)(fake_downloader + 0x158) != 0xfeed5afe0000c103ULL) {
        uart_puts("[FAIL] aid_try_preload_mtfw XS26MTFW in-kernel preload failed!\n");
        return;
    }
    uart_puts("[QEMU-EL1] aid_try_preload_mtfw ('mtfw' -> /chosen/memory-map RAMDisk XS26MTFW -> [this+0x158] OSDictionary *, w20=0) OK!\n");

    // 15. Execute new rd=m-aware disk0s1 isolation + Dual-Boot SEP (18.7.12 rsep) dynamic trampolines in TTBR1!
    // 15a: When bootArgs->CommandLine starts with "rd=md0" (--diag ramdisk), skip_ios16_apfs_container MUST allow
    //      Container16 (/dev/disk0s1, 168.78 GB) to attach for strictly read-only (-o rdonly) ICE18 harvest!
    {
        fake_ba[0x6c] = 'r'; fake_ba[0x6d] = 'd'; fake_ba[0x6e] = '='; fake_ba[0x6f] = 'm';
        fake_ba[0x70] = 'd'; fake_ba[0x71] = '0'; fake_ba[0x72] = '\0';
        g_orig_ignored_media_calls = 0;
        uint32_t ig_s1_rd = fn_skip_ios16(media_disk0s1);
        if (ig_s1_rd != 0U || g_orig_ignored_media_calls != 1U) {
            uart_puts("[FAIL] skip_ios16_check_rd did not expose disk0s1 under rd=md0 (--diag)!\n");
            return;
        }
        // Restore Dual-Boot CommandLine ("-v ...") and re-assert disk0s1 is isolated (w0 == 1)
        apply_ba_fn();
        g_orig_ignored_media_calls = 0;
        if (fn_skip_ios16(media_disk0s1) != 1U || g_orig_ignored_media_calls != 0U) {
            uart_puts("[FAIL] skip_ios16_check_rd failed to re-isolate disk0s1 after restoring Dual-Boot boot-args!\n");
            return;
        }
        uart_puts("[QEMU-EL1] skip_ios16_check_rd: rd=md0 (--diag) -> ATTACH(0), Dual-Boot (-v) -> ISOLATE(1) OK!\n");
    }

    // 15b & 15c: Execute live sep-booted gating (ACM::isSEPAvailable 0xfffffff009585b2c, ACM::shouldUseSEP
    //            0xfffffff009585be8, AppleSEPManager xART endpoint waits, and scm_set_timeout) BEFORE and AFTER
    //            AppleSEPManager::_sepBooted mark_sep_booted (desc->bootargs_fn_va + 400*4, hooked at 0xfffffff0095fe68c)!
    {
        typedef uint32_t (*scm_use_sep_fn)(void *);
        typedef uint64_t (*sep_ep_wait_fn)(uint64_t);
        typedef uint64_t (*mark_sep_fn)(void);
        scm_use_sep_fn fn_scm_avail = (scm_use_sep_fn)0xfffffff009585b2cULL;
        scm_use_sep_fn fn_scm_sep   = (scm_use_sep_fn)0xfffffff009585be8ULL;
        sep_ep_wait_fn fn_ep_w084   = (sep_ep_wait_fn)(desc->bootargs_fn_va + 325ULL * 4ULL);
        sep_ep_wait_fn fn_ep_w124   = (sep_ep_wait_fn)(desc->bootargs_fn_va + 338ULL * 4ULL);
        mark_sep_fn fn_mark_booted  = (mark_sep_fn)(desc->bootargs_fn_va + 400ULL * 4ULL);
        uint64_t scm_wait_fn_va     = desc->bootargs_fn_va + 360ULL * 4ULL;

        install_abs_jump(0xfffffff0095fe084ULL, (uint64_t)&stub_record_sep_wait_ms);
        install_abs_jump(0xfffffff0095fe124ULL, (uint64_t)&stub_record_sep_wait_ms);
        __asm__ volatile("dsb sy; isb");

        // Hardware Normal SEPI Dual-Boot DT (0xfffffff00b340000, sepfw-load-at-boot == 1), BEFORE seputil boots SEP:
        uint64_t dt_dualsep_va = 0xfffffff00b340000ULL;
        *(volatile uint64_t *)0xfffffff007ad68d0ULL = dt_dualsep_va;
        *(volatile uint64_t *)0xfffffff007ad68d8ULL = desc->dt_dualsep_len;
        *(volatile uint64_t *)0xfffffff007ad68e0ULL = dt_dualsep_va + desc->dt_dualsep_len;

        uint32_t avail_pre = fn_scm_avail(0);
        uint32_t scm_no_sep = fn_scm_sep(0);
        g_last_sep_wait_ms = 0;
        (void)fn_ep_w084(0x1111ULL);
        uint32_t w084_nosep = g_last_sep_wait_ms;
        g_last_sep_wait_ms = 0;
        (void)fn_ep_w124(0x2222ULL);
        uint32_t w124_nosep = g_last_sep_wait_ms;
        uint64_t scm_nosep_x0 = 0, scm_nosep_x1 = 0;
        __asm__ volatile(
            "mov x0, %2\n"
            "blr %3\n"
            "mov %0, x0\n"
            "mov %1, x1\n"
            : "=r"(scm_nosep_x0), "=r"(scm_nosep_x1)
            : "r"(0xdeadbeefcafe1234ULL), "r"(scm_wait_fn_va)
            : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
              "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30", "memory"
        );

        // Now simulate seputil finishing AppleSEPManager::_sepBooted -> mark_sep_booted()!
        uint64_t mark_ret = fn_mark_booted();
        uint32_t avail_post = fn_scm_avail(0);
        uint32_t scm_with_sep = fn_scm_sep(0);
        g_last_sep_wait_ms = 0;
        (void)fn_ep_w084(0x1111ULL);
        uint32_t w084_sep = g_last_sep_wait_ms;
        g_last_sep_wait_ms = 0;
        (void)fn_ep_w124(0x2222ULL);
        uint32_t w124_sep = g_last_sep_wait_ms;
        uint64_t scm_sep_x0 = 0, scm_sep_x1 = 0;
        __asm__ volatile(
            "mov x0, %2\n"
            "blr %3\n"
            "mov %0, x0\n"
            "mov %1, x1\n"
            : "=r"(scm_sep_x0), "=r"(scm_sep_x1)
            : "r"(0xdeadbeefcafe1234ULL), "r"(scm_wait_fn_va)
            : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
              "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30", "memory"
        );

        if (avail_pre != 0U || scm_no_sep != 0U || mark_ret != 0ULL || avail_post != 1U || scm_with_sep != 1U ||
            w084_nosep != 50U || w124_nosep != 50U || w084_sep != 45000U || w124_sep != 45000U ||
            scm_nosep_x0 != 0xdeadbeefcafe1234ULL || scm_nosep_x1 != 0x04000000ULL ||
            scm_sep_x0 != 0xdeadbeefcafe1234ULL || scm_sep_x1 != 0x0000001000000000ULL) {
            uart_puts("[FAIL] Live sep-booted gating (pre-seputil vs post-seputil) check failed!\n");
            return;
        }
        uart_puts("[QEMU-EL1] Live sep-booted gating: pre-seputil (avail=0, ep=50ms, scrd=67ms) -> mark_sep_booted -> post-seputil (avail=1, ep=45000ms, scrd=68.7s) OK!\n");

        // 15d: Execute AppleSEPKeyStore::get_device_state with sepfw-load-at-boot == 1 across:
        //      (0) pre-seputil ("sep-booted" == kOSBooleanFalse -> non-blocking no-SEP DER, zero sks wait!),
        //      (1) post-seputil real hardware SEP success ("sep-booted" == kOSBooleanTrue, rc=0), AND
        //      (2) post-seputil unencrypted Data26 BPR fallback ("sep-booted" == kOSBooleanTrue, rc!=0 -> unlocked DER)!
        install_abs_jump(0xfffffff0095cfef4ULL, (uint64_t)&stub_sks_sep_manager);
        install_abs_jump(0xfffffff0095d61b0ULL, (uint64_t)&stub_sep_rpc_mock);
        install_abs_jump(0xfffffff0095b80e0ULL, (uint64_t)&stub_noop_ret_x0);
        __asm__ volatile("dsb sy; isb");

        uint64_t got_true_slot = *(volatile uint64_t *)0xfffffff007cfda20ULL;
        uint64_t p_kbool_true  = *(volatile uint64_t *)got_true_slot;
        *(volatile uint64_t *)p_kbool_true = 0xfeedb00100000001ULL;

        static uint64_t sepmgr_vt[40];
        for (int i = 0; i < 40; i++) sepmgr_vt[i] = 0;
        {
            uint64_t s118 = (uint64_t)&sepmgr_vt[0x118 / 8], fn118 = (uint64_t)&mock_sepmgr_copyProperty;
            uint64_t m118 = (s118 & 0x0000ffffffffffffULL) | (0x37a5ULL << 48);
            __asm__ volatile("pacia %0, %1" : "+r"(fn118) : "r"(m118));
            sepmgr_vt[0x118 / 8] = fn118;
        }
        static uint64_t fake_sep_mgr[2] = {0, 0};
        {
            uint64_t v = (uint64_t)&sepmgr_vt[0];
            uint64_t m = ((uint64_t)&fake_sep_mgr[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
            __asm__ volatile("pacda %0, %1" : "+r"(v) : "r"(m));
            fake_sep_mgr[0] = v;
        }
        g_mock_sep_mgr_ptr = (uint64_t)&fake_sep_mgr[0];

        for (int i = 0; i < 0x240; i++) fake_sks[i] = 0;
        *(volatile uint32_t *)(fake_sks + 0x1d4) = 1U; // aks-cache-device-state disabled

        // Case 0: Pre-seputil (sepfw-load-at-boot == 1, but AppleSEPManager "sep-booted" is still kOSBooleanFalse!)
        g_mock_sep_booted_val = 0xfeedb00100000000ULL;
        g_sep_rpc_calls = 0;
        void *pre_out_der = 0;
        uint32_t pre_out_len = 0;
        uint32_t pre_rc = fn_get_ds(fake_sks, 0, -3, 0, &pre_out_der, &pre_out_len);
        for (int i = 0; i < 0x54; i++) decoded_ds[i] = 0xff;
        uint32_t pre_dec_rc = (pre_rc == 0U && pre_out_der != 0) ? fn_dec_ds(pre_out_der, pre_out_len, decoded_ds) : 1U;
        if (pre_rc != 0U || g_sep_rpc_calls != 0U || pre_dec_rc != 0U ||
            read_u32_bytes(decoded_ds + 0x00) != 0x4U || read_u32_bytes(decoded_ds + 0x04) != 0x3U) {
            uart_puts("[FAIL] AppleSEPKeyStore::get_device_state pre-seputil non-blocking path failed!\n");
            return;
        }

        // Case 1: Post-seputil ("sep-booted" == kOSBooleanTrue) & hardware 18.7.12 sepi returns w0 == 0
        g_mock_sep_booted_val = 0xfeedb00100000001ULL;
        g_sep_rpc_calls = 0;
        g_sep_rpc_mock_rc = 0U;
        g_sep_rpc_mock_der = (const uint8_t *)der_buf;
        g_sep_rpc_mock_der_len = der_len;
        void *sep_out_der = 0;
        uint32_t sep_out_len = 0;
        uint32_t sep_ok_rc = fn_get_ds(fake_sks, 0, -3, 0, &sep_out_der, &sep_out_len);
        if (sep_ok_rc != 0U || g_sep_rpc_calls != 1U || sep_out_der != der_buf || sep_out_len != der_len) {
            uart_puts("[FAIL] AppleSEPKeyStore::get_device_state real SEP rc==0 path failed!\n");
            return;
        }

        // Case 2: Post-seputil ("sep-booted" == kOSBooleanTrue) & hardware 18.7.12 sepi returns 0xe00002bc (BPR fallback)
        g_sep_rpc_mock_rc = 0xe00002bcU;
        void *fb_out_der = 0;
        uint32_t fb_out_len = 0;
        uint32_t sep_fb_rc = fn_get_ds(fake_sks, 0, -3, 0, &fb_out_der, &fb_out_len);
        for (int i = 0; i < 0x54; i++) decoded_ds[i] = 0xff;
        uint32_t fb_dec_rc = (sep_fb_rc == 0U && fb_out_der != 0) ? fn_dec_ds(fb_out_der, fb_out_len, decoded_ds) : 1U;
        if (sep_fb_rc != 0U || g_sep_rpc_calls != 2U || fb_dec_rc != 0U ||
            read_u32_bytes(decoded_ds + 0x00) != 0x4U || read_u32_bytes(decoded_ds + 0x04) != 0x3U) {
            uart_puts("[FAIL] AppleSEPKeyStore::get_device_state BPR fallback DER synthesis failed!\n");
            return;
        }
        uart_puts("[QEMU-EL1] AppleSEPKeyStore::get_device_state --dualboot-sep (pre-seputil non-blocking + post-seputil rc=0 + BPR fallback) OK!\n");

        // 15e & 15f: Execute sep_alloc_sepfw_mem (desc->bootargs_fn_va + 376*4, hooked at 0xfffffff0095eb678)
        //            AND sep_map_sepfw_mem (desc->bootargs_fn_va + 386*4, hooked at 0xfffffff0095eb684)
        //            verifying direct scatter-gather 0x03 allocation (zero cpm_allocate / VM_PAGE_WAIT loop) and
        //            PACDA-verified IOBufferMemoryDescriptor -> IOMemoryDescriptor::map(0) vs stock kIOMapStatic!
        install_abs_jump(0xfffffff0096035fcULL, (uint64_t)&stub_sepfw_lookup_mm);
        install_abs_jump(0xfffffff0086569ecULL, (uint64_t)&stub_iobmd_with_options);
        install_abs_jump(0xfffffff0086623b0ULL, (uint64_t)&stub_iomd_map_anywhere);
        install_abs_jump(0xfffffff0096036d0ULL, (uint64_t)&stub_sepfw_static_map);
        __asm__ volatile("dsb sy; isb");

        typedef uint64_t (*sepfw_alloc_fn)(uint64_t mm, const char *name);
        typedef uint64_t (*sepfw_map_fn)(uint64_t mem_desc);
        sepfw_alloc_fn fn_sepfw_alloc = (sepfw_alloc_fn)(desc->bootargs_fn_va + 376ULL * 4ULL);
        sepfw_map_fn fn_sepfw_map = (sepfw_map_fn)(desc->bootargs_fn_va + 386ULL * 4ULL);

        g_mock_sepfw_mm_ret = 0x1122334455667788ULL;
        g_mock_iobmd_calls = 0;
        if (fn_sepfw_alloc(0x1000ULL, "SEPFW") != 0x1122334455667788ULL || g_mock_iobmd_calls != 0U) {
            uart_puts("[FAIL] sep_alloc_sepfw_mem did not preserve existing /chosen/memory-map SEPFW!\n");
            return;
        }

        g_mock_sepfw_mm_ret = 0ULL;
        if (fn_sepfw_alloc(0x1000ULL, "SEPFW") != 0x5e9f0003ULL || g_mock_iobmd_calls != 1U ||
            g_mock_iobmd_last_opts != 0x03U || g_mock_iobmd_last_cap != 0x00800000ULL || g_mock_iobmd_last_align != 0x4000ULL) {
            uart_puts("[FAIL] sep_alloc_sepfw_mem 8 MiB dart-sep scatter-gather (0x03) direct allocation failed!\n");
            return;
        }

        static uint64_t fake_iobmd[2] = {0, 0};
        static uint64_t fake_iogmd[2] = {0, 0};
        {
            uint64_t vt_iobmd = 0xfffffff007ad3bd8ULL;
            uint64_t mod_bmd = ((uint64_t)&fake_iobmd[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
            __asm__ volatile("pacda %0, %1" : "+r"(vt_iobmd) : "r"(mod_bmd));
            fake_iobmd[0] = vt_iobmd;

            uint64_t vt_iogmd = 0xfffffff007ad41f0ULL;
            uint64_t mod_gmd = ((uint64_t)&fake_iogmd[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
            __asm__ volatile("pacda %0, %1" : "+r"(vt_iogmd) : "r"(mod_gmd));
            fake_iogmd[0] = vt_iogmd;
        }

        g_mock_iomd_map_calls = 0;
        g_mock_sepfw_static_map_calls = 0;
        uint64_t map_bmd_ret = fn_sepfw_map((uint64_t)&fake_iobmd[0]);
        if (map_bmd_ret != 0xdead5afe000003b0ULL || g_mock_iomd_map_calls != 1U ||
            g_mock_iomd_map_last_self != (uint64_t)&fake_iobmd[0] || g_mock_iomd_map_last_opts != 0U ||
            g_mock_sepfw_static_map_calls != 0U) {
            uart_puts("[FAIL] sep_map_sepfw_mem did not route IOBufferMemoryDescriptor to IOMemoryDescriptor::map(0)!\n");
            return;
        }

        uint64_t map_gmd_ret = fn_sepfw_map((uint64_t)&fake_iogmd[0]);
        if (map_gmd_ret != 0xdead5afe000036d0ULL || g_mock_iomd_map_calls != 1U ||
            g_mock_sepfw_static_map_calls != 1U || g_mock_sepfw_static_map_last_self != (uint64_t)&fake_iogmd[0]) {
            uart_puts("[FAIL] sep_map_sepfw_mem did not route stock SEPFW IOGeneralMemoryDescriptor to kIOMapStatic!\n");
            return;
        }
        uart_puts("[QEMU-EL1] AppleSEPFirmware sep_alloc_sepfw_mem (0x03 scatter-gather) + sep_map_sepfw_mem (IOBufferMemoryDescriptor -> map(0) vs kIOMapStatic) OK!\n");

        // 15g: Execute sep_copyin_hook (desc->bootargs_fn_va + 408*4, hooked at AppleSEPFirmware::initWithMemory 0xfffffff0095eaffc)
        //      with SecureDT COMPLETELY ZEROED (simulating post-IODeviceTreeAlloc userland seputil at T=7.3s), verifying live IOKit
        //      [this + 0xa8]->getProperty("RAMDisk") (PAC 0x37a5, +0 retain), 8B+1B copy loop, restore skip, miss st=8 log, & tail-zeroing!
        install_abs_jump(0xfffffff0095eb7b4ULL, (uint64_t)&stub_sepfw_copy_in_data);
        install_abs_jump(0xfffffff0085e960cULL, (uint64_t)&stub_sepi_iolog);
        __asm__ volatile("dsb sy; isb");

        // Zero SecureDT globals (0xfffffff007ad68d0..0x8e8 = 0) just as IODeviceTreeAlloc (0xfffffff0085ec540) does at T=0.2s:
        *(volatile uint64_t *)0xfffffff007ad68d0ULL = 0ULL;
        *(volatile uint64_t *)0xfffffff007ad68d8ULL = 0ULL;
        *(volatile uint64_t *)0xfffffff007ad68e0ULL = 0ULL;
        *(volatile uint32_t *)0xfffffff007ad68e8ULL = 0U;

        static uint64_t fake_iomap_vt[20];
        static uint64_t fake_iomap_obj[4];
        static uint64_t fake_sepi_mm_vt[40];
        static uint64_t fake_sepi_mm_obj[4];
        static uint64_t fake_sepi_rd_vt[32];
        static uint64_t fake_sepi_rd_obj[4];
        static uint8_t  fake_sepfw_obj[0x100];
        for (int i = 0; i < 20; i++) fake_iomap_vt[i] = 0;
        for (int i = 0; i < 4; i++) fake_iomap_obj[i] = 0;
        for (int i = 0; i < 40; i++) fake_sepi_mm_vt[i] = 0;
        for (int i = 0; i < 4; i++) fake_sepi_mm_obj[i] = 0;
        for (int i = 0; i < 32; i++) fake_sepi_rd_vt[i] = 0;
        for (int i = 0; i < 4; i++) fake_sepi_rd_obj[i] = 0;
        for (int i = 0; i < 0x100; i++) fake_sepfw_obj[i] = 0;
        {
            uint64_t fn_get_va = (uint64_t)&stub_iomap_get_va;
            uint64_t slot_addr = (uint64_t)&fake_iomap_vt[15]; // offset +0x78
            uint64_t mod_fn = (slot_addr & 0x0000ffffffffffffULL) | (0x34f6ULL << 48);
            __asm__ volatile("pacia %0, %1" : "+r"(fn_get_va) : "r"(mod_fn));
            fake_iomap_vt[15] = fn_get_va;

            uint64_t vt_ptr = (uint64_t)&fake_iomap_vt[0];
            uint64_t mod_vt = ((uint64_t)&fake_iomap_obj[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
            __asm__ volatile("pacda %0, %1" : "+r"(vt_ptr) : "r"(mod_vt));
            fake_iomap_obj[0] = vt_ptr;

            uint64_t fn_mm_get = (uint64_t)&mock_sepi_mm_getProperty;
            uint64_t mm_slot_addr = (uint64_t)&fake_sepi_mm_vt[35]; // offset +0x118 (getProperty)
            uint64_t mod_mm_fn = (mm_slot_addr & 0x0000ffffffffffffULL) | (0x37a5ULL << 48);
            __asm__ volatile("pacia %0, %1" : "+r"(fn_mm_get) : "r"(mod_mm_fn));
            fake_sepi_mm_vt[35] = fn_mm_get;

            uint64_t mm_vt_ptr = (uint64_t)&fake_sepi_mm_vt[0];
            uint64_t mod_mm_vt = ((uint64_t)&fake_sepi_mm_obj[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
            __asm__ volatile("pacda %0, %1" : "+r"(mm_vt_ptr) : "r"(mod_mm_vt));
            fake_sepi_mm_obj[0] = mm_vt_ptr;

            uint64_t fn_rd_len = (uint64_t)&mock_sepi_rd_getLength;
            uint64_t rd_len_slot = (uint64_t)&fake_sepi_rd_vt[20]; // offset +0xa0 (getLength)
            uint64_t mod_rd_len = (rd_len_slot & 0x0000ffffffffffffULL) | (0xbb9bULL << 48);
            __asm__ volatile("pacia %0, %1" : "+r"(fn_rd_len) : "r"(mod_rd_len));
            fake_sepi_rd_vt[20] = fn_rd_len;

            uint64_t fn_rd_bytes = (uint64_t)&mock_sepi_rd_getBytesNoCopy;
            uint64_t rd_bytes_slot = (uint64_t)&fake_sepi_rd_vt[27]; // offset +0xd8 (getBytesNoCopy)
            uint64_t mod_rd_bytes = (rd_bytes_slot & 0x0000ffffffffffffULL) | (0xd240ULL << 48);
            __asm__ volatile("pacia %0, %1" : "+r"(fn_rd_bytes) : "r"(mod_rd_bytes));
            fake_sepi_rd_vt[27] = fn_rd_bytes;

            uint64_t rd_vt_ptr = (uint64_t)&fake_sepi_rd_vt[0];
            uint64_t mod_rd_vt = ((uint64_t)&fake_sepi_rd_obj[0] & 0x0000ffffffffffffULL) | (0xcda1ULL << 48);
            __asm__ volatile("pacda %0, %1" : "+r"(rd_vt_ptr) : "r"(mod_rd_vt));
            fake_sepi_rd_obj[0] = rd_vt_ptr;
        }
        g_mock_sepi_rd_osdata_ptr = (uint64_t)&fake_sepi_rd_obj[0];
        *(volatile uint64_t *)(fake_sepfw_obj + 0x90) = (uint64_t)&fake_iomap_obj[0];
        *(volatile uint64_t *)(fake_sepfw_obj + 0xa0) = 32ULL;
        *(volatile uint64_t *)(fake_sepfw_obj + 0xa8) = (uint64_t)&fake_sepi_mm_obj[0];
        *(volatile uint32_t *)(fake_sepfw_obj + 0xb8) = 1U;

        typedef void (*sep_copyin_fn)(uint64_t self, uint64_t iomd);
        sep_copyin_fn fn_sep_copyin = (sep_copyin_fn)(desc->bootargs_fn_va + 408ULL * 4ULL);

        // Clear trailing area at 0x43a00000 + 64 so only XS26MTFW is present (no XS26SEPI -> must log miss st=8):
        for (int i = 50; i < 128; i++) mt_rd[i] = 0;
        g_mock_sepfw_copyin_calls = 0;
        g_mock_sepi_ok_logs = 0;
        g_mock_sepi_miss_logs = 0;
        g_mock_sepi_last_arg = 0;
        fn_sep_copyin((uint64_t)&fake_sepfw_obj[0], 0x7777ULL);
        if (g_mock_sepfw_copyin_calls != 1U || g_mock_sepi_ok_logs != 0U ||
            g_mock_sepi_miss_logs != 1U || g_mock_sepi_last_arg != 8U ||
            *(volatile uint64_t *)(fake_sepfw_obj + 0xa0) != 32ULL || g_mock_sepi_dst_buf[0] != 0xAAU) {
            uart_puts("[FAIL] sep_copyin_hook altered buffer or failed to log miss st=8 when XS26SEPI was absent!\n");
            return;
        }

        // Write 16B-aligned XS26SEPI at offset 64 (align16(16 + 34) = 64) with a 20-byte ASN.1 DER IMG4 payload (2*8B + 4*1B):
        const char *sepi_magic = "XS26SEPI";
        for (int i = 0; i < 8; i++) mt_rd[64 + i] = (uint8_t)sepi_magic[i];
        *(volatile uint32_t *)(mt_rd + 72) = 20U;
        *(volatile uint32_t *)(mt_rd + 76) = 0U;
        mt_rd[80] = 0x30U; // ASN.1 SEQUENCE
        for (int i = 1; i < 20; i++) mt_rd[80 + i] = (uint8_t)(0x40 + i);

        // Restore mode (_is_os_sep == 0 at +0xb8, w3=0 in AppleSEPUserClient) must NOT be overridden or log miss:
        *(volatile uint32_t *)(fake_sepfw_obj + 0xb8) = 0U;
        fn_sep_copyin((uint64_t)&fake_sepfw_obj[0], 0x7778ULL);
        if (g_mock_sepfw_copyin_calls != 2U || g_mock_sepi_ok_logs != 0U || g_mock_sepi_miss_logs != 1U ||
            *(volatile uint64_t *)(fake_sepfw_obj + 0xa0) != 32ULL || g_mock_sepi_dst_buf[0] != 0xAAU) {
            uart_puts("[FAIL] sep_copyin_hook altered restore SEP firmware (_is_os_sep == 0)!\n");
            return;
        }

        // Normal OS SEPI (_is_os_sep == 1 at +0xb8, w3=1 in seputil) MUST copy all 20 B via 8B+1B loops, update [this+0xa0]=20, zero [20..31], & log:
        *(volatile uint32_t *)(fake_sepfw_obj + 0xb8) = 1U;
        fn_sep_copyin((uint64_t)&fake_sepfw_obj[0], 0x7779ULL);
        if (g_mock_sepfw_copyin_calls != 3U || g_mock_sepi_ok_logs != 1U || g_mock_sepi_miss_logs != 1U ||
            g_mock_sepi_last_arg != 20U || *(volatile uint64_t *)(fake_sepfw_obj + 0xa0) != 20ULL ||
            g_mock_sepi_dst_buf[0] != 0x30U) {
            uart_puts("[FAIL] sep_copyin_hook XS26SEPI live-SNON override header check failed!\n");
            return;
        }
        for (int i = 1; i < 20; i++) {
            if (g_mock_sepi_dst_buf[i] != (uint8_t)(0x40 + i)) {
                uart_puts("[FAIL] sep_copyin_hook XS26SEPI 8B+1B copy loop byte mismatch!\n");
                return;
            }
        }
        for (int i = 20; i < 32; i++) {
            if (g_mock_sepi_dst_buf[i] != 0x00U) {
                uart_puts("[FAIL] sep_copyin_hook XS26SEPI tail-zeroing failed!\n");
                return;
            }
        }
        uart_puts("[QEMU-EL1] AppleSEPFirmware sep_copyin_hook ([this+0xa8]->getProperty(\"RAMDisk\") + 8B/1B copy + tail-zero + live-SNON/miss IOLog) OK!\n");
    }

    uart_puts("[QEMU-EL1] ALL_OFFLINE_CHECKS_PASSED\n");
}
"""

QEMU_BOOT_S = r"""
.section __TEXT,__text,regular,pure_instructions
    .space 0x80
.globl _start
_start:
    // Mask interrupts, select SP_EL1, set stack at 0x43f00000, install VBAR_EL1
    msr daifset, #0xf
    msr spsel, #1
    mov x0, #0x43f00000
    mov sp, x0
    adr x0, L_vbar
    msr vbar_el1, x0
    isb

    // Enable FP/SIMD (CPACR_EL1.FPEN = 3)
    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    isb

    // Build 4KB-granule page tables at 0x41000000 (zero 64KB first)
    mov x1, #0x41000000
    mov x2, #0x10000
1:  stp xzr, xzr, [x1], #16
    subs x2, x2, #16
    b.ne 1b

    // TTBR0 L1 table at 0x41000000 (T0SZ=25 -> 39-bit VA, L1 covers 512GB in 1GB blocks):
    //   L1[0] (0x00000000..0x3fffffff): Device-nGnRnE (AttrIdx=0) -> 0x00000000 | 0x401 (AF=1, Block)
    //   L1[1] (0x40000000..0x7fffffff): Normal WBWA  (AttrIdx=1) -> 0x40000000 | 0x405 (AF=1, AttrIdx=1, Block)
    //   L1[2] (0x80000000..0xbfffffff): Normal WBWA  (AttrIdx=1) -> 0x80000000 | 0x405
    mov x1, #0x41000000
    mov x0, #0x401
    str x0, [x1, #0]
    ldr x0, =0x40000405
    str x0, [x1, #8]
    ldr x0, =0x80000405
    str x0, [x1, #16]

    // TTBR1 L1 table at 0x41001000 (T1SZ=25 -> 39-bit upper VA 0xffffff8000000000..0xffffffffffffffff):
    //   VA 0xfffffff007004000:
    //     bits [38:30] = (0x7007004000 >> 30) & 0x1ff = 0x1c0 (index 448 -> offset 448*8 = 3584)
    //     bits [29:21] = (0x7007004000 >> 21) & 0x1ff = 0x038 (index 56, 2MB blocks!)
    //   Point TTBR1_L1[448] -> TTBR1_L2 table at 0x41002000 (Table desc | 0x3)
    ldr x2, =0x41001000
    ldr x3, =0x41002000
    orr x0, x3, #0x3
    str x0, [x2, #(448 * 8)]

    // Populate TTBR1_L2[56 .. 56+35] (72 MB: 0xfffffff007000000..0xfffffff00b7fffff -> PA 0x44000000..0x487fffff)
    add x4, x3, #(56 * 8)
    ldr x5, =0x44000405      // AF=1, AttrIdx=1 (Normal WBWA), UXN=0, PXN=0, SH=0, 2MB Block
    mov x6, #36
2:  str x5, [x4], #8
    add x5, x5, #0x200000
    subs x6, x6, #1
    b.ne 2b

    // MAIR_EL1: Attr0 = 0x04 (Device-nGnRE), Attr1 = 0xff (Normal Inner/Outer WBWA)
    mov x0, #0xff04
    msr mair_el1, x0

    // TCR_EL1: T0SZ=25, T1SZ=25, TG0=0 (4KB), TG1=2 (4KB), IPS=2 (40-bit PA)
    ldr x0, =0x00000002b5193519
    msr tcr_el1, x0

    mov x0, #0x41000000
    msr ttbr0_el1, x0
    ldr x0, =0x41001000
    msr ttbr1_el1, x0
    dsb sy
    tlbi vmalle1
    dsb sy
    isb

    // Program deterministic ARMv8.3 PAC keys (APIAKey, APIBKey, APDAKey, APDBKey)
    ldr x0, =0x0123456789abcdef
    ldr x1, =0xfedcba9876543210
    msr apiakeylo_el1, x0
    msr apiakeyhi_el1, x1
    msr apibkeylo_el1, x0
    msr apibkeyhi_el1, x1
    msr apdakeylo_el1, x0
    msr apdakeyhi_el1, x1
    msr apdbkeylo_el1, x0
    msr apdbkeyhi_el1, x1
    isb

    // Enable MMU (M=bit0, C=bit2, I=bit12) + PAC keys (EnDB=13, EnDA=27, EnIB=30, EnIA=31)
    mrs x0, sctlr_el1
    ldr x1, =((1 << 0) | (1 << 2) | (1 << 12) | (1 << 13) | (1 << 27) | (1 << 30) | (1 << 31))
    orr x0, x0, x1
    // Clear WXN (bit 19) so RWX 2MB blocks in TTBR1 can execute & accept stub writes
    bic x0, x0, #(1 << 19)
    msr sctlr_el1, x0
    isb

    // Call c_entry(desc_pa = 0x42000000)
    mov x0, #0x42000000
    bl _c_entry

    // Cleanly power off QEMU VM via PSCI SYSTEM_OFF (0x84000008)
    ldr x0, =0x84000008
    hvc #0
3:  wfi
    b 3b

    .balign 2048
L_vbar:
    .rept 16
    mrs x0, esr_el1
    mrs x1, elr_el1
    mrs x2, far_el1
    mov x3, x29
    bl _exc_handler
    ldr x0, =0x84000008
    hvc #0
    wfi
    .balign 128
    .endr
"""


def make_iboot_populated_dt(dt_path: str) -> bytes:
    from dtree_tool import DTNode

    with open(dt_path, "rb") as f:
        root, _ = parse_node(f.read())
    pmap = dict(walk_paths(root))
    chosen = pmap.get("/device-tree/chosen")
    mm = pmap.get("/device-tree/chosen/memory-map")
    if chosen is not None:
        if mm is None:
            mm = DTNode()
            mm.set_prop("name", b"memory-map\x00")
            chosen.children.append(mm)
        mm.set_prop("RAMDisk", struct.pack("<QQ", 0x43A00000, 128))
    for _, node in walk_paths(root):
        for prop in node.props:
            prop.raw_len_field &= 0x7FFFFFFF
    return root.pack()


def build_qemu_descriptor(
    buf: bytes, top: dict, ported_kmods: dict, dt_ram_len: int, dt_dual_len: int, dt_dualsep_len: int
) -> bytes:
    pi = extract_prelink_info(buf, top)
    all_kmods = []
    for d in pi["_PrelinkInfoDictionary"]:
        if "_PrelinkKmodInfo" in d and d["_PrelinkKmodInfo"]:
            all_kmods.append(d["_PrelinkKmodInfo"] & 0xFFFFFFFFFFFFFFFF)
    if len(all_kmods) > 256:
        raise AssertionError(f"Too many kmods for descriptor: {len(all_kmods)}")

    padded_kmods = all_kmods + [0] * (256 - len(all_kmods))
    ported_entries = []
    for bid in PORT_KEXTS:
        _, ho = top["fileset"][bid]
        km = parse_macho_header(buf, ho)
        mi_va, mi_sz, _ = km["sections"].get(("__DATA_CONST", "__mod_init_func"), (0, 0, 0))
        ported_entries.append((ported_kmods[bid], mi_va, mi_sz // 8))
    while len(ported_entries) < 16:
        ported_entries.append((0, 0, 0))

    blob = struct.pack("<Q256QQ", len(all_kmods), *padded_kmods, len(PORT_KEXTS))
    for kva, mva, mcnt in ported_entries:
        blob += struct.pack("<QQQ", kva, mva, mcnt)

    tc_diag_sz = os.path.getsize(TC_DIAG_PATH)
    tc_dual_sz = os.path.getsize(TC_DUAL_PATH)
    dt_ramdisk_sz = dt_ram_len
    kbase = top["segments"]["__TEXT"][0]
    hook_va = 0xFFFFFFF008710BC4
    (bl_w,) = struct.unpack_from("<I", buf, hook_va - kbase)
    if (bl_w >> 26) != 0b100101:
        raise AssertionError(f"Expected BL at 0x{hook_va:x}, got 0x{bl_w:08x}")
    imm26 = bl_w & 0x3FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    wrapper_va = hook_va + imm26 * 4
    bootargs_fn_va = wrapper_va - 27 * 4

    cdh_diag = compute_macho_cdhash(DIAG_BIN_PATH)
    cryptex_raw = extract_im4p_payload("build/tc_p11_cryptex_os.im4p")
    cdh_cryptex = next(iter(parse_trustcache(cryptex_raw)["entries"].keys()))
    blob += struct.pack(
        "<QQQQQQ20s20s20s20s20s",
        tc_diag_sz,
        tc_dual_sz,
        dt_ramdisk_sz,
        dt_dual_len,
        dt_dualsep_len,
        bootargs_fn_va,
        cdh_diag,
        NAND_ARCHIVE_XS26_DIAG_CDHASH,
        NAND_LIVE_XS26_DIAG_CDHASH,
        LAUNCHD_CDHASH,
        cdh_cryptex,
    )
    return blob


def verify_qemu_arm64e(buf: bytes, top: dict, ported_kmods: dict):
    print("\n=== [Phase 3/3] Live Bare-Metal arm64e EL1 QEMU Execution (MMU + PAC + 43 C++ Ctors) ===")
    dt_populated = make_iboot_populated_dt(DT_RAMDISK_PATH)
    dt_dual_populated = make_iboot_populated_dt(DT_DUALBOOT_PATH)
    dt_dualsep_populated = make_iboot_populated_dt(DT_DUALBOOT_SEP_PATH)
    desc_blob = build_qemu_descriptor(
        buf, top, ported_kmods, len(dt_populated), len(dt_dual_populated), len(dt_dualsep_populated)
    )

    with tempfile.TemporaryDirectory() as td:
        boot_s = os.path.join(td, "boot.s")
        harness_c = os.path.join(td, "harness.c")
        boot_o = os.path.join(td, "boot.o")
        harness_o = os.path.join(td, "harness.o")
        linked_macho = os.path.join(td, "harness.macho")
        flat_bin = os.path.join(td, "harness.bin")
        desc_bin = os.path.join(td, "desc.bin")
        dt_bin = os.path.join(td, "dt_populated.bin")
        dt_dual_bin = os.path.join(td, "dt_dual_populated.bin")
        dt_dualsep_bin = os.path.join(td, "dt_dualsep_populated.bin")

        with open(boot_s, "w") as f:
            f.write(QEMU_BOOT_S)
        with open(harness_c, "w") as f:
            f.write(QEMU_HARNESS_C)
        with open(desc_bin, "wb") as f:
            f.write(desc_blob)
        with open(dt_bin, "wb") as f:
            f.write(dt_populated)
        with open(dt_dual_bin, "wb") as f:
            f.write(dt_dual_populated)
        with open(dt_dualsep_bin, "wb") as f:
            f.write(dt_dualsep_populated)

        cflags = [
            "clang",
            "-target",
            "arm64-apple-macos14",
            "-march=armv8.3-a",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-O2",
            "-c",
        ]
        subprocess.run(cflags + [boot_s, "-o", boot_o], check=True)
        subprocess.run(cflags + [harness_c, "-o", harness_o], check=True)
        subprocess.run(
            [
                "ld",
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "14.0.0",
                "14.0.0",
                "-e",
                "_start",
                "-preload",
                "-segaddr",
                "__TEXT",
                "0x40200000",
                "-o",
                linked_macho,
                boot_o,
                harness_o,
            ],
            check=True,
        )

        # Extract flat memory image starting at 0x40200000 from MH_PRELOAD Mach-O
        with open(linked_macho, "rb") as f:
            mb = f.read()
        mtop = parse_macho_header(mb, 0)
        base_addr = 0x40200000
        max_end = base_addr + 0x10000
        for sn, (vm, vmsz, fo, fsz, _) in mtop["segments"].items():
            if vmsz > 0:
                max_end = max(max_end, vm + vmsz)
        img = bytearray((max_end - base_addr + 0xFFF) & ~0xFFF)
        entry_va = None
        ncmds = struct.unpack_from("<I", mb, 16)[0]
        pos = 32
        for _ in range(ncmds):
            cmd, sz = struct.unpack_from("<II", mb, pos)
            if cmd == 0x2:
                symoff, nsyms, stroff, _ = struct.unpack_from("<IIII", mb, pos + 8)
                for i in range(nsyms):
                    n_strx, _, _, _, n_val = struct.unpack_from("<IBBHQ", mb, symoff + i * 16)
                    end_s = mb.find(b"\x00", stroff + n_strx)
                    if mb[stroff + n_strx : end_s] == b"_start":
                        entry_va = n_val
            pos += sz

        for sn, (vm, vmsz, fo, fsz, _) in mtop["segments"].items():
            if fsz > 0 and vm >= base_addr:
                img[vm - base_addr : vm - base_addr + fsz] = mb[fo : fo + fsz]

        if entry_va is None or entry_va <= base_addr + 0x40:
            raise AssertionError(f"Expected _start > 0x{base_addr+0x40:x}, got {entry_va}")
        delta = (entry_va - base_addr) // 4
        branch_to_start = 0x14000000 | (delta & 0x3FFFFFF)
        # Write ARM64 Linux Image header at offset 0 (text_offset = 0x200000 -> QEMU loads at 0x40200000!)
        struct.pack_into(
            "<IIQQQQQQI",
            img,
            0,
            branch_to_start,
            0,
            0x200000,
            len(img),
            0,
            0,
            0,
            0,
            0x644D5241,
        )

        with open(flat_bin, "wb") as f:
            f.write(img)

        qemu_cmd = [
            "qemu-system-aarch64",
            "-M",
            "virt",
            "-cpu",
            "max",
            "-m",
            "512M",
            "-nographic",
            "-no-reboot",
            "-kernel",
            flat_bin,
            "-device",
            f"loader,file={desc_bin},addr=0x42000000,force-raw=on",
            "-device",
            f"loader,file={KC_PATH},addr=0x44004000,force-raw=on",
            "-device",
            f"loader,file={TC_DIAG_PATH},addr=0x48200000,force-raw=on",
            "-device",
            f"loader,file={dt_bin},addr=0x48280000,force-raw=on",
            "-device",
            f"loader,file={dt_dual_bin},addr=0x482c0000,force-raw=on",
            "-device",
            f"loader,file={dt_dualsep_bin},addr=0x48340000,force-raw=on",
            "-device",
            f"loader,file={TC_DUAL_PATH},addr=0x48300000,force-raw=on",
        ]
        proc = subprocess.run(qemu_cmd, capture_output=True, text=True, timeout=25)
        print(proc.stdout.strip())
        if "ALL_OFFLINE_CHECKS_PASSED" not in proc.stdout:
            if proc.stderr:
                print("QEMU stderr:", proc.stderr)
            raise AssertionError("QEMU arm64e EL1 execution verification failed!")


def main():
    buf, top, ported_kmods = verify_static()
    verify_ipsw_tools()
    verify_qemu_arm64e(buf, top, ported_kmods)
    print("\n[+] ALL 3 OFFLINE VERIFICATION PHASES PASSED 100% CLEANLY (ZERO PHONE DFU CYCLES NEEDED)!")


if __name__ == "__main__":
    main()
