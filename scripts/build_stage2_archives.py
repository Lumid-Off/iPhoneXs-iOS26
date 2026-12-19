#!/usr/bin/env python3
"""
Assembles the 5 LZFSE-compressed Stage-2 volume archives (.xs26ar) for Dual-Boot
iOS 26.0.1 (23A355) on iPhone XS (D321AP / disk0s2):
  1. build/stage2/system26.xs26ar   -> System volume (/)
  2. build/stage2/data26.xs26ar     -> Data volume (/private/var)
  3. build/stage2/preboot26.xs26ar  -> Preboot volume (/private/preboot)
  4. build/stage2/hardware26.xs26ar -> Hardware volume (/private/var/hardware)
  5. build/stage2/baseband26.xs26ar -> Baseband-Data volume (/private/var/wireless/baseband_data)
"""
import argparse
import glob
import hashlib
import os
import plistlib
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time

from install_dualboot_usb import LZFSEArchiveWriter


def attach_dmg(dmg_path: str, owners_on: bool) -> str:
    mnt = tempfile.mkdtemp(prefix="xs26_mnt_")
    subprocess.run(
        [
            "hdiutil",
            "attach",
            "-readonly",
            "-owners",
            "on" if owners_on else "off",
            "-nobrowse",
            "-mountpoint",
            mnt,
            dmg_path,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return mnt


def detach_dmg(mnt: str):
    if os.path.exists(mnt):
        subprocess.run(["hdiutil", "detach", mnt], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            os.rmdir(mnt)
        except OSError:
            pass


def collect_owners_map(dmg_path: str) -> dict:
    """Walks DMG mounted with -owners on to record true on-disk (uid, gid, mode)."""
    mnt = attach_dmg(dmg_path, owners_on=True)
    meta = {}
    try:
        for root, dirs, files in os.walk(mnt):
            rel_root = os.path.relpath(root, mnt)
            if rel_root == ".":
                rel_root = ""
            for name in dirs + files:
                full = os.path.join(root, name)
                rel = f"{rel_root}/{name}" if rel_root else name
                try:
                    st = os.lstat(full)
                    meta[rel] = (st.st_uid, st.st_gid, st.st_mode & 0o7777)
                except OSError:
                    pass
    finally:
        detach_dmg(mnt)
    return meta


def lookup_meta(meta_map: dict, rel: str, st_off) -> tuple:
    if rel in meta_map:
        return meta_map[rel]
    # Inherit uid/gid from nearest ancestor directory in meta_map if parent was mode 0700
    parts = rel.split("/")
    for i in range(len(parts) - 1, 0, -1):
        anc = "/".join(parts[:i])
        if anc in meta_map:
            return (meta_map[anc][0], meta_map[anc][1], st_off.st_mode & 0o7777)
    return (0, 0, st_off.st_mode & 0o7777)


def stream_tree_into_writer(
    writer: LZFSEArchiveWriter,
    mnt_off: str,
    meta_map: dict,
    src_subdir: str = "",
    dst_prefix: str = "",
    skip_rel_prefixes: tuple = (),
    skip_exact_rels: set = None,
    emitted_paths: set = None,
):
    skip_exact = skip_exact_rels or set()
    seen_inodes = {}
    walk_start = os.path.join(mnt_off, src_subdir) if src_subdir else mnt_off

    for root, dirs, files in os.walk(walk_start):
        dirs.sort()
        files.sort()
        rel_from_mnt = os.path.relpath(root, mnt_off)
        if rel_from_mnt == ".":
            rel_from_mnt = ""

        # Filter skipped subdirectories in-place
        kept_dirs = []
        for d in dirs:
            d_rel_mnt = f"{rel_from_mnt}/{d}" if rel_from_mnt else d
            d_sub = os.path.relpath(os.path.join(root, d), walk_start)
            d_dst = f"{dst_prefix}/{d_sub}".strip("/") if dst_prefix else d_sub.strip("/")
            full_d = os.path.join(root, d)

            if d_rel_mnt in skip_exact:
                continue

            if os.path.islink(full_d):
                st = os.lstat(full_d)
                uid, gid, mode = lookup_meta(meta_map, d_rel_mnt, st)
                writer.add_symlink(d_dst, os.readlink(full_d), uid=uid, gid=gid, mode=mode, mtime=int(st.st_mtime))
                if emitted_paths is not None:
                    emitted_paths.add(d_dst)
                continue

            st = os.lstat(full_d)
            uid, gid, mode = lookup_meta(meta_map, d_rel_mnt, st)
            writer.add_dir(d_dst, uid=uid, gid=gid, mode=mode, mtime=int(st.st_mtime))
            if emitted_paths is not None:
                emitted_paths.add(d_dst)

            if any(d_rel_mnt == p or d_rel_mnt.startswith(p + "/") for p in skip_rel_prefixes):
                # Emit the mountpoint directory itself, skip walking inside its children
                if d_rel_mnt in skip_rel_prefixes:
                    continue
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fn in files:
            f_rel_mnt = f"{rel_from_mnt}/{fn}" if rel_from_mnt else fn
            if f_rel_mnt in skip_exact:
                continue
            if any(f_rel_mnt.startswith(p + "/") for p in skip_rel_prefixes):
                continue

            f_sub = os.path.relpath(os.path.join(root, fn), walk_start)
            f_dst = f"{dst_prefix}/{f_sub}".strip("/") if dst_prefix else f_sub.strip("/")
            full_f = os.path.join(root, fn)
            st = os.lstat(full_f)
            uid, gid, mode = lookup_meta(meta_map, f_rel_mnt, st)

            if stat.S_ISLNK(st.st_mode):
                writer.add_symlink(f_dst, os.readlink(full_f), uid=uid, gid=gid, mode=mode, mtime=int(st.st_mtime))
                if emitted_paths is not None:
                    emitted_paths.add(f_dst)
            elif stat.S_ISREG(st.st_mode):
                ino_key = (st.st_dev, st.st_ino)
                if st.st_nlink > 1 and ino_key in seen_inodes:
                    writer.add_hardlink(f_dst, seen_inodes[ino_key])
                else:
                    if st.st_nlink > 1:
                        seen_inodes[ino_key] = f_dst
                    writer.add_file_from_disk(f_dst, full_f, uid=uid, gid=gid, mode=mode, mtime=int(st.st_mtime))
                if emitted_paths is not None:
                    emitted_paths.add(f_dst)


def stream_tar_into_writer(writer: LZFSEArchiveWriter, tar_gz_path: str, filter_fn=None):
    with tarfile.open(tar_gz_path, "r:gz") as tf:
        for m in tf.getmembers():
            rel = m.name.lstrip("./")
            if not rel:
                continue
            if filter_fn and not filter_fn(rel):
                continue
            uid = m.uid
            gid = m.gid
            mode = m.mode & 0o7777
            mt = int(m.mtime)
            if m.isdir():
                writer.add_dir(rel, uid=uid, gid=gid, mode=mode or 0o755, mtime=mt)
            elif m.issym():
                writer.add_symlink(rel, m.linkname, uid=uid, gid=gid, mode=mode or 0o755, mtime=mt)
            elif m.islnk():
                writer.add_hardlink(rel, m.linkname.lstrip("./"))
            elif m.isfile():
                ef = tf.extractfile(m)
                data = ef.read() if ef else b""
                writer.add_file_bytes(rel, data, uid=uid, gid=gid, mode=mode or 0o644, mtime=mt)


def add_fud_firmwares(writer: LZFSEArchiveWriter, base_prefix: str):
    fud_dir = f"{base_prefix}/FUD".strip("/")
    writer.add_dir(base_prefix.strip("/"), uid=0, gid=0, mode=0o755)
    writer.add_dir(fud_dir, uid=0, gid=0, mode=0o755)
    fud_map = {
        "ANE.img4": "build/coproc_26_d321ap/fw_ane.img4",
        "AOP.img4": "build/coproc_26_d321ap/fw_aop.img4",
        "AVE.img4": "build/coproc_26_d321ap/fw_ave.img4",
        "Ap,HapticAssets.img4": "build/coproc_26_d321ap/fw_haptics.img4",
        "AudioCodecFirmware.img4": "build/coproc_26_d321ap/fw_callan.img4",
        "GFX.img4": "build/coproc_26_d321ap/fw_gfx.img4",
        "ISP.img4": "build/coproc_26_d321ap/fw_isp.img4",
        "Multitouch.img4": "build/coproc_26_d321ap/fw_mt.img4",
        "SIO.img4": "build/coproc_26_d321ap/fw_sio.img4",
        "WirelessPower.img4": "build/coproc_26_d321ap/fw_wch.img4",
        "StaticTrustCache.img4": "build/trustcache_26_full_dualboot.img4",
    }
    for dst_name, src_p in sorted(fud_map.items()):
        if os.path.exists(src_p):
            writer.add_file_from_disk(f"{fud_dir}/{dst_name}", src_p, uid=0, gid=0, mode=0o644)
    if os.path.exists("build/sep-firmware.img4"):
        writer.add_file_from_disk(
            f"{base_prefix.strip('/')}/sep-firmware.img4",
            "build/sep-firmware.img4",
            uid=0,
            gid=0,
            mode=0o644,
        )
    for im4p in sorted(glob.glob("build/coproc_26_d321ap/*.im4p")):
        bn = os.path.basename(im4p)
        writer.add_file_from_disk(f"{base_prefix.strip('/')}/{bn}", im4p, uid=0, gid=0, mode=0o644)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default="build/stage2")
    ap.add_argument("--keep-m5-dmg", action="store_true")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    t0 = time.time()

    # 1. Hardware & Baseband calibration archives
    print("[1/5] Packing hardware26.xs26ar & baseband26.xs26ar from D321AP factory backups...")
    hw_wr = LZFSEArchiveWriter(os.path.join(args.out_dir, "hardware26.xs26ar"))
    stream_tar_into_writer(hw_wr, "build/d321ap_hardware_vol.tar.gz")
    hw_wr.close()
    print(f"  [OK] hardware26.xs26ar: {hw_wr.files} files, {hw_wr.comp_bytes/1e6:.2f} MB LZFSE")

    bb_wr = LZFSEArchiveWriter(os.path.join(args.out_dir, "baseband26.xs26ar"))
    stream_tar_into_writer(bb_wr, "build/d321ap_baseband_vol.tar.gz")
    bb_wr.close()
    print(f"  [OK] baseband26.xs26ar: {bb_wr.files} files, {bb_wr.comp_bytes/1e6:.2f} MB LZFSE")

    # 2. Preboot archive
    print("[2/5] Packing preboot26.xs26ar (IM4M SHA-384 active directory, FUD bundle, & Cryptex links)...")
    im4m_bytes = open("build/manifest_live.im4m", "rb").read()
    mhash = hashlib.sha384(im4m_bytes).hexdigest().upper()
    pb_wr = LZFSEArchiveWriter(os.path.join(args.out_dir, "preboot26.xs26ar"))
    pb_wr.add_dir("Cryptexes", uid=0, gid=0, mode=0o755)
    pb_wr.add_symlink("Cryptexes/OS", "/System/Cryptexes/OS")
    pb_wr.add_symlink("Cryptexes/App", "/System/Cryptexes/App")
    pb_wr.add_file_bytes("active", mhash.encode("ascii"), uid=0, gid=0, mode=0o644)
    pb_wr.add_dir(mhash, uid=0, gid=0, mode=0o755)
    pb_wr.add_dir(f"{mhash}/System/Library/Caches", uid=0, gid=0, mode=0o755)
    pb_wr.add_file_bytes(f"{mhash}/System/Library/Caches/apticket.der", im4m_bytes, uid=0, gid=0, mode=0o644)
    add_fud_firmwares(pb_wr, f"{mhash}/usr/standalone/firmware")
    pb_wr.close()
    print(f"  [OK] preboot26.xs26ar: hash={mhash[:16]}..., {pb_wr.files} files, {pb_wr.comp_bytes/1e6:.2f} MB LZFSE")

    # 3. Collect metadata from p11_os_rootfs.dmg and build BOTH data26.xs26ar and system26.xs26ar
    print("[3/5] Scanning true on-disk ownership/modes on p11_os_rootfs.dmg...")
    p11_os_meta = collect_owners_map("build/dmgs/p11_os_rootfs.dmg")
    print(f"  [OK] Indexed {len(p11_os_meta):,} inode metadata records from p11_os_rootfs.dmg")

    mnt_p11_os = attach_dmg("build/dmgs/p11_os_rootfs.dmg", owners_on=False)
    try:
        print("[4/5] Packing data26.xs26ar (/private/var factory skeleton + DarwinDirectory + staged_system_apps)...")
        data_wr = LZFSEArchiveWriter(os.path.join(args.out_dir, "data26.xs26ar"))
        stream_tree_into_writer(data_wr, mnt_p11_os, p11_os_meta, src_subdir="private/var", dst_prefix="")
        for req_dir, req_mode in [
            ("tmp", 0o1777),
            ("run", 0o755),
            ("hardware", 0o755),
            ("MobileSoftwareUpdate", 0o755),
            ("wireless/baseband_data", 0o755),
            ("empty", 0o555),
        ]:
            data_wr.add_dir(req_dir, uid=0, gid=0, mode=req_mode)
        data_wr.close()
        print(
            f"  [OK] data26.xs26ar: {data_wr.files:,} files, {data_wr.dirs:,} dirs, "
            f"{data_wr.raw_bytes/1e6:.1f} MB -> {data_wr.comp_bytes/1e6:.1f} MB LZFSE"
        )

        print("[5/5] Packing unified system26.xs26ar (iPhone12,3 26.0.1 RootFS + Cryptex1 + A12 G11P/H11 + D321AP BSP)...")
        sys_wr = LZFSEArchiveWriter(os.path.join(args.out_dir, "system26.xs26ar"))
        emitted_sys = set()

        # 5a. Base iPhone12,3 26.0.1 OS RootFS (excluding private/var children & System/Cryptexes symlinks)
        stream_tree_into_writer(
            sys_wr,
            mnt_p11_os,
            p11_os_meta,
            src_subdir="",
            dst_prefix="",
            skip_rel_prefixes=("private/var",),
            skip_exact_rels={"System/Cryptexes/OS", "System/Cryptexes/App", "System/Cryptexes/Supplemental"},
            emitted_paths=emitted_sys,
        )

        # Synthesize com.apple.jetsamproperties.D321.plist from 4 GB D421 iPhone 11 Pro plist
        d421_jetsam = os.path.join(mnt_p11_os, "System/Library/LaunchDaemons/com.apple.jetsamproperties.D421.plist")
        if os.path.exists(d421_jetsam):
            sys_wr.add_file_from_disk(
                "System/Library/LaunchDaemons/com.apple.jetsamproperties.D321.plist",
                d421_jetsam,
                uid=0,
                gid=0,
                mode=0o644,
            )
    finally:
        detach_dmg(mnt_p11_os)

    # 5b. Merge native A12 G11P Cryptex1,SystemOS (m5_cryptex_sys.dmg -> AGXMetalA12 in DSC + G11P QuartzCore.metallib)
    #     directly under /System/Cryptexes/OS, overlaying @3x Safari/WebKit Asset Catalogs from p11_cryptex_sys.dmg
    print("  -> Merging native A12 Cryptex1,SystemOS (AGXMetalA12 DSC + G11P shaders + @3x .car) into System/Cryptexes/OS...")
    m5_cx_meta = collect_owners_map("build/dmgs/m5_cryptex_sys.dmg")
    mnt_m5_cx = attach_dmg("build/dmgs/m5_cryptex_sys.dmg", owners_on=False)
    mnt_p11_cx = attach_dmg("build/dmgs/p11_cryptex_sys.dmg", owners_on=False) if os.path.exists("build/dmgs/p11_cryptex_sys.dmg") else None
    p11_cars = (
        "System/Library/Frameworks/WebKit.framework/Assets.car",
        "System/Library/Frameworks/AuthenticationServices.framework/Assets.car",
        "System/Library/Frameworks/SafariServices.framework/Assets.car",
        "System/Library/PrivateFrameworks/PasswordManagerUI.framework/Assets.car",
        "System/Library/PrivateFrameworks/MobileSafari.framework/Assets.car",
    )
    try:
        sys_wr.add_dir("System/Cryptexes/OS", uid=0, gid=0, mode=0o755)
        skip_cars = (
            {f"System/Cryptexes/OS/{c}" for c in p11_cars if os.path.exists(os.path.join(mnt_p11_cx, c))}
            if mnt_p11_cx is not None
            else set()
        )
        stream_tree_into_writer(
            sys_wr,
            mnt_m5_cx,
            m5_cx_meta,
            src_subdir="",
            dst_prefix="System/Cryptexes/OS",
            skip_exact_rels=skip_cars,
        )
        if mnt_p11_cx is not None:
            for c in p11_cars:
                cp = os.path.join(mnt_p11_cx, c)
                if os.path.exists(cp):
                    sys_wr.add_file_from_disk(f"System/Cryptexes/OS/{c}", cp, uid=0, gid=0, mode=0o644)
        sys_wr.add_symlink(
            "System/Library/Caches/com.apple.dyld",
            "../../Cryptexes/OS/System/Library/Caches/com.apple.dyld",
            uid=0,
            gid=0,
            mode=0o755,
        )
        # Populate RootFS /System/DriverKit/System/Library/dyld directly from m5_cryptex_sys.dmg so
        # DriverKit dexts (com.apple.DriverKit-AppleBCMWLAN) find dyld_shared_cache_arm64e under
        # ignition_force_dylib_root=rootfs without crossing Cryptex symlink boundaries.
        dk_dyld_src = os.path.join(mnt_m5_cx, "System/DriverKit/System/Library/dyld")
        if os.path.isdir(dk_dyld_src):
            sys_wr.add_dir("System/DriverKit/System/Library/dyld", uid=0, gid=80, mode=0o755)
            for dk_fn in sorted(os.listdir(dk_dyld_src)):
                dk_fp = os.path.join(dk_dyld_src, dk_fn)
                if os.path.isfile(dk_fp):
                    sys_wr.add_file_from_disk(
                        f"System/DriverKit/System/Library/dyld/{dk_fn}",
                        dk_fp,
                        uid=0,
                        gid=80,
                        mode=0o755,
                    )
    finally:
        if mnt_p11_cx is not None:
            detach_dmg(mnt_p11_cx)
        detach_dmg(mnt_m5_cx)

    # 5c. Merge Cryptex1,AppOS directly under /System/Cryptexes/App
    print("  -> Merging Cryptex1,AppOS into System/Cryptexes/App...")
    app_meta = collect_owners_map("build/dmgs/cryptex_appos.dmg")
    mnt_app = attach_dmg("build/dmgs/cryptex_appos.dmg", owners_on=False)
    try:
        sys_wr.add_dir("System/Cryptexes/App", uid=0, gid=0, mode=0o755)
        stream_tree_into_writer(sys_wr, mnt_app, app_meta, src_subdir="", dst_prefix="System/Cryptexes/App")
    finally:
        detach_dmg(mnt_app)

    # 5d. Overlay A12 (T8020 / G11P / H11 / ICE18) userland bundles from iPad11,2 26.0.1 RootFS
    print("  -> Overlaying A12 Metal GPU (AGXMetalA12.bundle), H11 ANE/Imaging, & ICE18 baseband from m5_os_rootfs.dmg...")
    m5_meta = collect_owners_map("build/dmgs/m5_os_rootfs.dmg")
    mnt_m5 = attach_dmg("build/dmgs/m5_os_rootfs.dmg", owners_on=False)
    a12_copied = 0
    try:
        # Copy any m5-only bundle in System/Library/Extensions (except iPad OpaqueTouch.kext),
        # System/Library/ImagingNetworks (*H11*), System/Library/VideoProcessors, and ICE18.Release.bbfw
        for sub in (
            "System/Library/Extensions",
            "System/Library/ImagingNetworks",
            "System/Library/VideoProcessors",
            "usr/standalone/update",
        ):
            sub_root = os.path.join(mnt_m5, sub)
            if not os.path.exists(sub_root):
                continue
            for root, dirs, files in os.walk(sub_root):
                dirs[:] = [d for d in sorted(dirs) if d != "OpaqueTouch.kext"]
                files.sort()
                rel_r = os.path.relpath(root, mnt_m5)
                for d in dirs:
                    d_rel = f"{rel_r}/{d}"
                    if d_rel not in emitted_sys:
                        full_d = os.path.join(root, d)
                        st = os.lstat(full_d)
                        uid, gid, mode = lookup_meta(m5_meta, d_rel, st)
                        if os.path.islink(full_d):
                            sys_wr.add_symlink(d_rel, os.readlink(full_d), uid=uid, gid=gid, mode=mode)
                        else:
                            sys_wr.add_dir(d_rel, uid=uid, gid=gid, mode=mode)
                        emitted_sys.add(d_rel)
                for fn in files:
                    f_rel = f"{rel_r}/{fn}"
                    if f_rel not in emitted_sys:
                        full_f = os.path.join(root, fn)
                        st = os.lstat(full_f)
                        uid, gid, mode = lookup_meta(m5_meta, f_rel, st)
                        if stat.S_ISLNK(st.st_mode):
                            sys_wr.add_symlink(f_rel, os.readlink(full_f), uid=uid, gid=gid, mode=mode)
                        elif stat.S_ISREG(st.st_mode):
                            sys_wr.add_file_from_disk(f_rel, full_f, uid=uid, gid=gid, mode=mode)
                            a12_copied += 1
                        emitted_sys.add(f_rel)
    finally:
        detach_dmg(mnt_m5)
    print(f"  [OK] Overlaid {a12_copied} A12-specific files (including AGXMetalA12.bundle) from m5_os_rootfs.dmg")

    # 5e. Overlay D321AP Wi-Fi (aladdink), Bluetooth (Aladdin), Audio Tunings, ThermalMonitor, & Baseband masks
    print("  -> Overlaying D321AP Wi-Fi (aladdink), Bluetooth, Audio, Thermal, & FUD coprocessor firmwares...")
    stream_tar_into_writer(sys_wr, "build/d321ap_board_support.tar.gz")
    sys_wr.add_symlink(
        "usr/share/firmware/wifi",
        "/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/Firmware",
        uid=0,
        gid=0,
        mode=0o755,
    )
    add_fud_firmwares(sys_wr, "usr/standalone/firmware")

    # 5f. Install live root USB diagnostic/shell daemon (/usr/sbin/xs26_diag on usbmuxd:2222) into System26!
    sys_wr.add_file_from_disk("usr/sbin/xs26_diag", "build/xs26_diag", uid=0, gid=0, mode=0o755)
    diag_plist = plistlib.dumps(
        {
            "EnablePressuredExit": False,
            "KeepAlive": True,
            "Label": "com.xs26.diag",
            "POSIXSpawnType": "Interactive",
            "ProgramArguments": ["/usr/sbin/xs26_diag"],
            "RunAtLoad": True,
            "StandardErrorPath": "/dev/console",
            "StandardOutPath": "/dev/console",
            "Umask": 0,
        },
        fmt=plistlib.FMT_XML,
    )
    sys_wr.add_file_bytes("System/Library/LaunchDaemons/com.xs26.diag.plist", diag_plist, uid=0, gid=0, mode=0o644)

    sys_wr.close()
    dt = time.time() - t0
    print(
        f"[+] DONE in {dt:.1f}s! system26.xs26ar: {sys_wr.files:,} files, {sys_wr.dirs:,} dirs, {sys_wr.links:,} links | "
        f"{sys_wr.raw_bytes/1e9:.2f} GB raw -> {sys_wr.comp_bytes/1e9:.2f} GB LZFSE"
    )

    if not args.keep_m5_dmg and os.path.exists("build/dmgs/m5_os_rootfs.dmg"):
        os.remove("build/dmgs/m5_os_rootfs.dmg")
        print("  [+] Freed temporary build/dmgs/m5_os_rootfs.dmg after A12 overlay extraction")


if __name__ == "__main__":
    main()
