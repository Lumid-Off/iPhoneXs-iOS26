#!/usr/bin/env python3
"""
Synthesizes an iOS 26.0.1 (XNU 25 / Build 23A355) Flattened DeviceTree for
iPhone XS (iPhone11,2 / D321AP) by merging:
  - D321AP hardware topology from iOS 18.7.12 (xs_18_7_12_d321ap.raw)
  - XNU 25 schema additions from iPad mini 5 26.0.1 (mini5_26_0_1_j211ap.raw)
  - Configurable no-SEP / no-content-protect & Dual-Boot APFS volume bindings.
"""
import argparse
import copy
import hashlib
import os
import struct
import subprocess
import sys

from dtree_tool import DTNode, parse_node, walk_paths


def max_phandle(root: DTNode) -> int:
    mx = 0
    for _, node in walk_paths(root):
        p = node.get_prop("AAPL,phandle")
        if p and len(p.value) == 4:
            val = struct.unpack("<I", p.value)[0]
            if val > mx:
                mx = val
    return mx


def renumber_phandles(node: DTNode, next_id: int) -> int:
    if node.get_prop("AAPL,phandle") is not None:
        node.set_prop("AAPL,phandle", struct.pack("<I", next_id))
        next_id += 1
    for c in node.children:
        next_id = renumber_phandles(c, next_id)
    return next_id


def find_child(parent: DTNode, name: str):
    for c in parent.children:
        if c.name == name:
            return c
    return None


def build_hybrid_dtree(
    xs_raw_path: str,
    donor26_raw_path: str,
    no_sep: bool = True,
    sep_unencrypted_data: bool = False,
    keep_bootfb: bool = False,
    boot_args: str = None,
    partition_id: int = None,
    rw_root: bool = False,
    sys_vol_name: str = None,
    data_vol_name: str = None,
    sys_fs_spec: str = None,
    data_fs_spec: str = None,
) -> bytes:
    with open(xs_raw_path, "rb") as f:
        xs_root, _ = parse_node(f.read())
    with open(donor26_raw_path, "rb") as f:
        d26_root, _ = parse_node(f.read())

    next_ph = max_phandle(xs_root) + 1

    # 1. Inject new XNU 25 properties into /device-tree/chosen
    xs_chosen = find_child(xs_root, "chosen")
    d26_chosen = find_child(d26_root, "chosen")
    for prop_name in ("darwinos-userspace-reboot", "image4-cert-type"):
        p = d26_chosen.get_prop(prop_name) if d26_chosen else None
        if p and not xs_chosen.get_prop(prop_name):
            xs_chosen.set_prop(prop_name, p.value, p.flags)

    # Allow static/external TrustCache loading in AMFI & enable verbose/debug DT flag
    # Note: keep static DT /chosen/boot-manifest-hash untouched (zeroes, populated by iBoot / set_chosen_bmh OSData at IOFindBSDRoot)
    xs_chosen.set_prop("amfi-allows-trust-cache-load", struct.pack("<I", 1))
    xs_chosen.set_prop("debug-enabled", struct.pack("<I", 1))
    if boot_args:
        xs_chosen.set_prop("xnu-boot-args", boot_args.encode("utf-8") + b"\x00")
    if partition_id is not None:
        # Match AppleAPFSVolume directly (1-level IOPropertyMatch, avoiding IOParentMatch traversal
        # across !registered AppleAPFSContainerScheme in XNU waitForMatchingService):
        #   - RoleValue = 1 (APFS_VOL_ROLE_SYSTEM / -R s)
        #   - FullName  = "System"
        #   - Size      = 87220137984 (exact 21,293,979 * 4096 B container size of GPT Partition 2 / disk0s2,
        #                 vs 168778792960 B on GPT Partition 1 / disk0s1 iOS 16.4)
        rm_xml = (
            "<dict>"
            "<key>IOProviderClass</key><string>AppleAPFSVolume</string>"
            "<key>IOPropertyMatch</key><dict>"
            "<key>RoleValue</key><integer>1</integer>"
            "<key>FullName</key><string>System</string>"
            "<key>Size</key><integer>87220137984</integer>"
            "</dict></dict>"
        )
        xs_chosen.set_prop("xnu-root-matching", rm_xml.encode("utf-8") + b"\x00")

    # 2. Inject new XNU 25 /filesystems/fstab-ephemeral-devrecov-data subtree
    xs_fs = find_child(xs_root, "filesystems")
    d26_fs = find_child(d26_root, "filesystems")
    if xs_fs and d26_fs:
        devrecov_fs = find_child(d26_fs, "fstab-ephemeral-devrecov-data")
        if devrecov_fs and not find_child(xs_fs, "fstab-ephemeral-devrecov-data"):
            cloned = copy.deepcopy(devrecov_fs)
            next_ph = renumber_phandles(cloned, next_ph)
            xs_fs.children.append(cloned)

    # 3. Inject new XNU 25 /osenvironments additions
    xs_osenv = find_child(xs_root, "osenvironments")
    d26_osenv = find_child(d26_root, "osenvironments")
    if xs_osenv and d26_osenv:
        devrecov_env = find_child(d26_osenv, "device-recovery-environment")
        if devrecov_env and not find_child(xs_osenv, "device-recovery-environment"):
            cloned = copy.deepcopy(devrecov_env)
            next_ph = renumber_phandles(cloned, next_ph)
            xs_osenv.children.append(cloned)

        xs_trusted = find_child(xs_osenv, "trusted-darwinos-environment")
        d26_trusted = find_child(d26_osenv, "trusted-darwinos-environment")
        if xs_trusted and d26_trusted:
            rem_node = find_child(d26_trusted, "set-userspace-reboot-rem")
            if rem_node and not find_child(xs_trusted, "set-userspace-reboot-rem"):
                cloned = copy.deepcopy(rem_node)
                next_ph = renumber_phandles(cloned, next_ph)
                xs_trusted.children.append(cloned)

    # 3b. Sync new Darwin 25 / A12 SoC properties on shared hardware nodes
    xs_map = dict(walk_paths(xs_root))
    d26_map = dict(walk_paths(d26_root))
    for sync_path in (
        "/device-tree/arm-io/apcie",
        "/device-tree/arm-io/spmi",
        "/device-tree/arm-io/pmgr/clpc",
        "/device-tree/arm-io/aop/iop-aop-nub",
        "/device-tree/arm-io/usb-complex/usb-ehci0/usb-ehci0-port1",
        "/device-tree/arm-io/usb-complex/usb-ohci0/usb-ohci0-port1",
    ):
        nx = xs_map.get(sync_path)
        nd = d26_map.get(sync_path)
        if nx and nd:
            for p in nd.props:
                if nx.get_prop(p.name) is None and "function-" not in p.name:
                    nx.set_prop(p.name, p.value, p.flags)

    # Darwin 25 unified AppleSPMI matches IONameMatch='aapl,spmi' + gen=0 instead of 'spmi,gen0'.
    # Without updating compatible on /device-tree/arm-io/spmi, AppleSPMI and AppleSPMIPMU (main PMU + RTC) never attach!
    spmi_node = xs_map.get("/device-tree/arm-io/spmi")
    if spmi_node is not None:
        spmi_node.set_prop("compatible", b"aapl,spmi\x00")

    # 4. Apply no-SEP or hardware-SEP + unencrypted-Data26 (BPR-friendly) mode
    if no_sep or sep_unencrypted_data:
        xs_chosen.set_prop("sepfw-load-at-boot", struct.pack("<I", 1 if sep_unencrypted_data else 0))
        xs_chosen.set_prop("protected-data-access", struct.pack("<I", 0))
        xs_chosen.set_prop("no-protected-data-access", struct.pack("<I", 1))
        xs_chosen.set_prop("disable-av-content-protection", struct.pack("<I", 1))
        xs_chosen.set_prop("disable-transport-rm", struct.pack("<I", 1))
        xs_chosen.set_prop("disable-accessory-firmware", struct.pack("<I", 1))
        if xs_fs is not None:
            # Darwin 25 apfs_vfsops.c checks /filesystems/DoNotUseSEP (insecure_boot_enabled);
            # without it, mounting an unencrypted APFS_VOL_ROLE_DATA (-R d) volume panics!
            xs_fs.set_prop("DoNotUseSEP", struct.pack("<I", 1))
        xs_defaults = find_child(xs_root, "defaults")
        if xs_defaults:
            xs_defaults.remove_prop("content-protect")
            xs_defaults.set_prop("trm-enabled", struct.pack("<I", 0))
            xs_defaults.set_prop("insecure_hpr", struct.pack("<I", 1))
        xs_product = find_child(xs_root, "product")
        if xs_product:
            # Prevents keybagd --init (0x100012ea4) and usermanagerd (0x10005260c / 0x1000526f0)
            # from running SEP Data-volume class-keybag creation under DFU BPR and calling
            # nvram auto-boot=false + reboot(0), while leaving /chosen/osenvironment empty so
            # launchd starts SpringBoard.app, logd, fairplayd, and mobileactivationd normally.
            xs_product.set_prop("boot-ios-diagnostics", struct.pack("<I", 1))
        pearl_node = xs_map.get("/device-tree/arm-io/pearl-sep")
        if pearl_node is not None:
            pearl_node.set_prop("compatible", b"disabled,pearl-sep\x00")
        isp_node = xs_map.get("/device-tree/arm-io/isp")
        if isp_node is not None:
            # Prevent AppleH10CamIn from loading 18.7.12 adc-petra-d3x ISP.img4 into Darwin 25 camera driver
            isp_node.set_prop("compatible", b"disabled,isp\x00")
        dart_isp_node = xs_map.get("/device-tree/arm-io/dart-isp")
        if dart_isp_node is not None:
            dart_isp_node.set_prop("compatible", b"disabled,dart-isp\x00")

    # 4b. Keep iBoot linear OLED scanout (disp0 + dart-disp0 + mipi-dsim) alive during RAM/console bring-up
    #     and defer Petra ISP matching until 26.0.1 camera LDO functions are populated.
    if keep_bootfb:
        for fb_path in (
            "/device-tree/arm-io/disp0",
            "/device-tree/arm-io/dart-disp0",
            "/device-tree/arm-io/mipi-dsim",
            "/device-tree/arm-io/mipi-dsim/lcd",
            "/device-tree/arm-io/isp",
            "/device-tree/arm-io/dart-isp",
        ):
            fn = xs_map.get(fb_path)
            if fn is not None:
                fn.set_prop("compatible", b"bootfb,keep\x00")

    # 5. Configure fstab volumes (Dual-Boot APFS names / specs & rw RootFS)
    fstab = find_child(xs_fs, "fstab") if xs_fs else None
    if fstab:
        sys_vol = find_child(fstab, "system-vol")
        data_vol = find_child(fstab, "data-vol")
        preboot_vol = find_child(fstab, "preboot-vol")
        update_vol = find_child(fstab, "update-vol")
        hardware_vol = find_child(fstab, "hardware-vol")
        if rw_root and preboot_vol:
            preboot_vol.set_prop("vol.fs_type", b"rw\x00")
        if partition_id is not None:
            # On live /dev/disk0s2 (Container26):
            #   - {cont}s4 (Baseband-Data) has RoleValue = 0x0000 (no role; mounted post-boot by xs26_diag),
            #     so omit baseband-vol from /filesystems/fstab instead of leaving a role-less middle child
            #     that terminates DT_get_fstab_entries before hardware-vol (/private/var/hardware).
            #   - {cont}s7 (Update) was formatted with `newfs_apfs -R u` -> RoleValue = 0x0002.
            fstab.children = [c for c in fstab.children if c.name != "baseband-vol"]
            if update_vol is not None:
                update_vol.set_prop("vol.fs_role", struct.pack("<I", 0x0002))
                update_vol.set_prop("vol.fs_mntorder", struct.pack("<I", 4))
            if hardware_vol is not None:
                hardware_vol.set_prop("vol.fs_mntorder", struct.pack("<I", 5))
        if sys_vol:
            if rw_root:
                sys_vol.set_prop("vol.fs_type", b"rw\x00")
            if sys_vol_name:
                sys_vol.set_prop("vol.fs_name", sys_vol_name.encode("utf-8") + b"\x00")
            if sys_fs_spec:
                sys_vol.remove_prop("vol.fs_role")
                sys_vol.remove_prop("vol.fs_name")
                sys_vol.set_prop("vol.fs_spec", sys_fs_spec.encode("utf-8") + b"\x00")
        if data_vol:
            if data_vol_name:
                data_vol.set_prop("vol.fs_name", data_vol_name.encode("utf-8") + b"\x00")
            if data_fs_spec:
                data_vol.remove_prop("vol.fs_role")
                data_vol.remove_prop("vol.fs_name")
                data_vol.set_prop("vol.fs_spec", data_fs_spec.encode("utf-8") + b"\x00")

    raw = xs_root.pack()
    # Round-trip verification
    check_root, parsed_end = parse_node(raw)
    if parsed_end != len(raw):
        raise RuntimeError(f"Round-trip DT length mismatch: {parsed_end} != {len(raw)}")
    return raw


def main():
    ap = argparse.ArgumentParser(description="Build hybrid D321AP iOS 26.0.1 DeviceTree")
    ap.add_argument("--xs-dt", default="devicetrees/xs_18_7_12_d321ap.raw")
    ap.add_argument("--donor-dt", default="devicetrees/mini5_26_0_1_j211ap.raw")
    ap.add_argument("--out-raw", default="build/DeviceTree.d321ap_26.raw")
    ap.add_argument("--out-im4p", default="build/DeviceTree.d321ap_26.im4p")
    ap.add_argument("--im4p-type", default="rdtr", help="IM4P fourcc tag (rdtr for ramdisk, dtre for normal boot)")
    ap.add_argument("--compress", default="lzfse", help="IM4P compression (lzfse, lzss, none)")
    ap.add_argument("--no-sep", action="store_true", default=True)
    ap.add_argument("--with-sep", dest="no_sep", action="store_false")
    ap.add_argument(
        "--sep-unencrypted-data",
        action="store_true",
        default=False,
        help="Enable hardware SEP (sepfw-load-at-boot=1) while keeping unencrypted Data26 / BPR-safe flags",
    )
    ap.add_argument(
        "--keep-bootfb",
        action="store_true",
        default=False,
        help="Keep iBoot linear disp0/dart-disp0/mipi-dsim OLED framebuffer active for live vcputc console",
    )
    ap.add_argument(
        "--boot-args",
        default=None,
        help="Embed /chosen/xnu-boot-args consumed by PE_init_platform (e.g. 'rd=md0 -v debug=0x10a')",
    )
    ap.add_argument(
        "--partition-id",
        type=int,
        default=None,
        help="Embed /chosen/xnu-root-matching Partition ID override (e.g. 2 for Dual-Boot disk0s2)",
    )
    ap.add_argument("--rw-root", dest="rw_root", action="store_true", default=None)
    ap.add_argument("--no-rw-root", dest="rw_root", action="store_false")
    ap.add_argument("--sys-vol-name", default=None, help="Override APFS System volume name (e.g. System26)")
    ap.add_argument("--data-vol-name", default=None, help="Override APFS Data volume name (e.g. Data26)")
    ap.add_argument("--sys-fs-spec", default=None, help="Explicit block device (e.g. /dev/disk1s8)")
    ap.add_argument("--data-fs-spec", default=None, help="Explicit block device (e.g. /dev/disk1s9)")
    args = ap.parse_args()

    effective_rw_root = (args.partition_id is None) if args.rw_root is None else args.rw_root
    effective_boot_args = args.boot_args
    if effective_boot_args is None and args.keep_bootfb:
        effective_boot_args = "rd=md0 -v debug=0x10a"

    raw = build_hybrid_dtree(
        args.xs_dt,
        args.donor_dt,
        no_sep=(False if args.sep_unencrypted_data else args.no_sep),
        sep_unencrypted_data=args.sep_unencrypted_data,
        keep_bootfb=args.keep_bootfb,
        boot_args=effective_boot_args,
        partition_id=args.partition_id,
        rw_root=effective_rw_root,
        sys_vol_name=args.sys_vol_name,
        data_vol_name=args.data_vol_name,
        sys_fs_spec=args.sys_fs_spec,
        data_fs_spec=args.data_fs_spec,
    )
    os.makedirs(os.path.dirname(os.path.abspath(args.out_raw)), exist_ok=True)
    with open(args.out_raw, "wb") as f:
        f.write(raw)
    print(f"[+] Wrote {args.out_raw} ({len(raw)} bytes, round-trip verified)")

    if args.out_im4p:
        subprocess.run(
            [
                "ipsw",
                "img4",
                "im4p",
                "create",
                "--type",
                args.im4p_type,
                "--compress",
                args.compress,
                "--version",
                "DeviceTree-26.0.1-d321ap",
                "--output",
                args.out_im4p,
                args.out_raw,
            ],
            check=True,
        )
        print(f"[+] Packed IM4P ({args.im4p_type}, compress={args.compress}) -> {args.out_im4p}")


if __name__ == "__main__":
    main()
