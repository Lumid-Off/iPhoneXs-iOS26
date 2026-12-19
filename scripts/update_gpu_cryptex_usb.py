#!/usr/bin/env python3
"""
Builds and deploys the native A12 Bionic (T8020 / G11P) iOS 26.0.1 (23A355)
Cryptex1,SystemOS bundle (build/stage2/cryptex_a12_gpu.xs26ar) onto Container26
System (/dev/disk1s1) over usbmuxd:2222 without reinstalling RootFS or touching
stock iOS (/dev/disk0s1):

  1. Uses iPad11,2 26.0.1 (23A355) Cryptex1,SystemOS (build/dmgs/m5_cryptex_sys.dmg,
     043-93415-010.dmg.aea), which carries the Apple-signed arm64e dyld_shared_cache
     with embedded /System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12 and
     native precompiled applegpu_g11p (cputype=0x01000013, cpusubtype=0x72) shaders
     in QuartzCore.framework/default.metallib.
  2. Overlays the 5 @3x iPhone Asset Catalogs (.car) from build/dmgs/p11_cryptex_sys.dmg
     so WebKit/Safari @3x assets match iPhone XS (2436x1125 @3x).
  3. Over usbmuxd:2222 (--diag ramdisk), replaces /System/Cryptexes/OS on /dev/disk1s1,
     registers com.xs26.diag in /System/Library/xpc/launchd.plist for live Dual-Boot
     USB diagnostics, syncs G11P metallibs + DriverKit BCM4377 Wi-Fi/BT, and clears
     stale shader caches on Data26.
"""
import argparse
import os
import re
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_stage2_archives import attach_dmg, collect_owners_map, detach_dmg, stream_tree_into_writer
from install_dualboot_usb import DISK0S2_BYTES, LZFSEArchiveWriter, XS26Client
from sync_system26_usb import (
    clear_stale_shader_caches_on_data26,
    patch_xpc_launchd_cache_bytes,
    read_remote_file,
    sync_a12_gpu_metallibs_on_system26,
    sync_driverkit_and_bcm4377_wifi_on_system26,
    write_remote_file,
)

M5_CRYPTEX_DMG = "build/dmgs/m5_cryptex_sys.dmg"
P11_CRYPTEX_DMG = "build/dmgs/p11_cryptex_sys.dmg"
OUT_ARCHIVE = "build/stage2/cryptex_a12_gpu.xs26ar"

P11_3X_CARS = (
    "System/Library/Frameworks/WebKit.framework/Assets.car",
    "System/Library/Frameworks/AuthenticationServices.framework/Assets.car",
    "System/Library/Frameworks/SafariServices.framework/Assets.car",
    "System/Library/PrivateFrameworks/PasswordManagerUI.framework/Assets.car",
    "System/Library/PrivateFrameworks/MobileSafari.framework/Assets.car",
)


def verify_m5_a12_gpu_cryptex(mnt_m5: str):
    dsc_path = os.path.join(mnt_m5, "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e")
    if not os.path.exists(dsc_path):
        raise RuntimeError(f"Missing dyld_shared_cache_arm64e in {mnt_m5}")
    out = subprocess.check_output(["ipsw", "dyld", "info", "-l", dsc_path], text=True, errors="replace")
    if "/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12" not in out:
        raise RuntimeError("m5_cryptex_sys.dmg DSC is missing /System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12")

    qc_ml = os.path.join(mnt_m5, "System/Library/Frameworks/QuartzCore.framework/default.metallib")
    with open(qc_ml, "rb") as f:
        hdr = f.read(64)
    magic, nfat = struct.unpack(">II", hdr[:8])
    if magic != 0xCAFEBABE or nfat < 2:
        raise RuntimeError(f"Unexpected QuartzCore default.metallib header: magic=0x{magic:08x}, nfat={nfat}")
    has_g11p = False
    for i in range(nfat):
        ct, cst, _, sz, _ = struct.unpack(">IIIII", hdr[8 + i * 20 : 8 + (i + 1) * 20])
        if ct == 0x01000013 and cst == 0x00000072 and sz > 1_000_000:
            has_g11p = True
    if not has_g11p:
        raise RuntimeError("QuartzCore default.metallib lacks precompiled A12 G11P (0x01000013 / 0x72) GPU slice")
    print("  [OK] Verified AGXMetalA12 in arm64e DSC + native A12 G11P (0x01000013/0x72) QuartzCore.metallib")


def build_a12_gpu_archive(out_archive: str = OUT_ARCHIVE):
    if not os.path.exists(M5_CRYPTEX_DMG):
        raise FileNotFoundError(f"Missing {M5_CRYPTEX_DMG}")
    os.makedirs(os.path.dirname(os.path.abspath(out_archive)), exist_ok=True)
    t0 = time.time()

    print(f"[1/3] Indexing inode ownership/modes on {M5_CRYPTEX_DMG}...")
    m5_meta = collect_owners_map(M5_CRYPTEX_DMG)

    mnt_m5 = attach_dmg(M5_CRYPTEX_DMG, owners_on=False)
    mnt_p11 = attach_dmg(P11_CRYPTEX_DMG, owners_on=False) if os.path.exists(P11_CRYPTEX_DMG) else None
    try:
        print("[2/3] Verifying A12 G11P Metal driver & precompiled shaders...")
        verify_m5_a12_gpu_cryptex(mnt_m5)

        print(f"[3/3] Packing {out_archive} (A12 Cryptex1,SystemOS + @3x Safari/WebKit Asset Catalogs)...")
        wr = LZFSEArchiveWriter(out_archive)
        emitted = set()
        wr.add_dir("System/Cryptexes/OS", uid=0, gid=0, mode=0o755)
        emitted.add("System/Cryptexes/OS")

        skip_cars = set()
        if mnt_p11 is not None:
            for car_rel in P11_3X_CARS:
                if os.path.exists(os.path.join(mnt_p11, car_rel)):
                    skip_cars.add(f"System/Cryptexes/OS/{car_rel}")

        stream_tree_into_writer(
            wr,
            mnt_m5,
            m5_meta,
            src_subdir="",
            dst_prefix="System/Cryptexes/OS",
            skip_exact_rels=skip_cars,
            emitted_paths=emitted,
        )

        if mnt_p11 is not None:
            for car_rel in P11_3X_CARS:
                p11_car = os.path.join(mnt_p11, car_rel)
                if os.path.exists(p11_car):
                    wr.add_file_from_disk(f"System/Cryptexes/OS/{car_rel}", p11_car, uid=0, gid=0, mode=0o644)

        wr.close()
        dt = time.time() - t0
        print(
            f"[+] Built {out_archive} in {dt:.1f}s: {wr.files:,} files, "
            f"{wr.raw_bytes/1e9:.2f} GB raw -> {wr.comp_bytes/1e9:.2f} GB LZFSE"
        )
    finally:
        if mnt_p11 is not None:
            detach_dmg(mnt_p11)
        detach_dmg(mnt_m5)


def deploy_a12_gpu_archive_usb(
    archive_path: str,
    port: int = 2222,
    retries: int = 35,
    do_reboot: bool = False,
):
    if not os.path.exists(archive_path):
        raise FileNotFoundError(f"Missing archive {archive_path}; run with --build-only first")

    local_tc = "build/trustcache_26_full_dualboot.img4"
    local_diag = "build/xs26_diag"

    cli = XS26Client.connect_usbmux(port=port, retries=retries, delay=1.5)
    try:
        cli.ping()
        print("[+] Connected to xs26_diag over usbmuxd:2222")
        disks = cli.parse_disks()
        conts = [
            d
            for d, info in disks.items()
            if d != "/dev/disk0s2" and re.match(r"^/dev/disk\d+$", d) and info["size"] == DISK0S2_BYTES
        ]
        if not conts:
            raise RuntimeError(f"Expected 81.23 GiB Container26 ({DISK0S2_BYTES} B) in {disks}; boot --diag ramdisk first")
        cont_dev = conts[0]
        sys_dev = f"{cont_dev}s1"
        dat_dev = f"{cont_dev}s2"
        print(f"[+] Located Container26 at {cont_dev} (System={sys_dev}, Data={dat_dev})")

        mnt_sys = "/mnt5/s26_gpu"
        cli.mkdir_p(mnt_sys)
        try:
            cli.unmount(mnt_sys, force=True)
        except Exception:
            pass
        cli.exec_cmd(["/System/Library/Filesystems/apfs.fs/mount_apfs", sys_dev, mnt_sys], check=True)
        try:
            sv_raw = read_remote_file(cli, f"{mnt_sys}/System/Library/CoreServices/SystemVersion.plist")
            if b"26.0.1" not in sv_raw and b"23A355" not in sv_raw:
                raise RuntimeError("Safety abort: SystemVersion.plist is not iOS 26.0.1 (23A355)!")

            print("[*] Removing A13 Cryptex1,SystemOS (/System/Cryptexes/OS) to free 4.86 GB on System26...")
            cli.exec_cmd(["/bin/rm", "-rf", f"{mnt_sys}/System/Cryptexes/OS"], check=True)
            cli.sync()

            print(f"[*] Streaming native A12 G11P Cryptex1,SystemOS ({archive_path}) over USB 480 Mbps...")
            t0 = time.time()
            resp = cli.stream_xs26ar_file(archive_path, mnt_sys)
            print(f"[+] Unpacked A12 Cryptex1,SystemOS in {time.time() - t0:.1f}s: {resp.strip()}")

            cli.exec_cmd(["/bin/rm", "-f", f"{mnt_sys}/System/Library/Caches/com.apple.dyld"], check=False)
            cli.exec_cmd(
                [
                    "/bin/ln",
                    "-s",
                    "../../Cryptexes/OS/System/Library/Caches/com.apple.dyld",
                    f"{mnt_sys}/System/Library/Caches/com.apple.dyld",
                ],
                check=True,
            )

            xpc_path = f"{mnt_sys}/System/Library/xpc/launchd.plist"
            raw_xpc = read_remote_file(cli, xpc_path)
            new_xpc, changed = patch_xpc_launchd_cache_bytes(raw_xpc)
            if changed:
                write_remote_file(cli, xpc_path, new_xpc, mode=0o644)
                print(f"[+] Registered com.xs26.diag & pruned dead daemons in {xpc_path} ({len(new_xpc):,} B)")

            sync_a12_gpu_metallibs_on_system26(cli, mnt_sys)
            sync_driverkit_and_bcm4377_wifi_on_system26(cli, mnt_sys)

            if os.path.exists(local_diag):
                with open(local_diag, "rb") as f:
                    write_remote_file(cli, f"{mnt_sys}/usr/sbin/xs26_diag", f.read(), mode=0o755)

            if os.path.exists(local_tc):
                with open(local_tc, "rb") as f:
                    tc_data = f.read()
                write_remote_file(cli, f"{mnt_sys}/usr/standalone/firmware/FUD/StaticTrustCache.img4", tc_data, mode=0o644)

            cli.sync()
        finally:
            cli.unmount(mnt_sys, force=False)

        if dat_dev in disks:
            mnt_dat = "/mnt5/d26_gpu"
            cli.mkdir_p(mnt_dat)
            cli.exec_cmd(["/System/Library/Filesystems/apfs.fs/mount_apfs", dat_dev, mnt_dat], check=True)
            try:
                clear_stale_shader_caches_on_data26(cli, mnt_dat)
                cli.sync()
            finally:
                cli.unmount(mnt_dat, force=False)

        print("[OK] Native A12 G11P GPU Cryptex1,SystemOS installed cleanly on System26!")
        if do_reboot:
            print("[+] Rebooting device...")
            cli.reboot(0)
    finally:
        cli.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", default=OUT_ARCHIVE)
    ap.add_argument("--build-only", action="store_true", help="Only build cryptex_a12_gpu.xs26ar locally")
    ap.add_argument("--deploy-only", action="store_true", help="Deploy existing cryptex_a12_gpu.xs26ar over usbmuxd:2222")
    ap.add_argument("--reboot", action="store_true", help="Reboot device after USB deployment")
    ap.add_argument("--port", type=int, default=2222)
    ap.add_argument("--retries", type=int, default=35)
    args = ap.parse_args()

    if not args.deploy_only and (args.build_only or not os.path.exists(args.archive)):
        build_a12_gpu_archive(args.archive)
    if not args.build_only:
        deploy_a12_gpu_archive_usb(
            args.archive,
            port=args.port,
            retries=args.retries,
            do_reboot=args.reboot,
        )


if __name__ == "__main__":
    main()
