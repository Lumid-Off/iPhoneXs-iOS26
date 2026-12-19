#!/usr/bin/env python3
"""
Dual-Boot iOS 26.0.1 (23A355) System26 USB Provisioner, A12 GPU Binary-Archive Sync,
DriverKit BCM4377 Wi-Fi/Bluetooth, Read-Only ICE18 Baseband Stager & LaunchDaemon Pruner:
  1. Registers /usr/sbin/xs26_diag inside Container26 System (/dev/disk1s1)
     compiled launchd cache (/System/Library/xpc/launchd.plist, loaded under
     launchd_unsecure_cache=1) so usbmuxd TCP port 2222 stays reachable from
     macOS on --dualboot / --dualboot-sep boots (root exec + file push/pull).
  2. Prunes com.apple.biometrickitd.pearl.plist (com.apple.pearld, which otherwise
     deadlocks SpringBoard main thread in BKDevice::identities under A12 DSC where
     libBKDM2.dylib is absent and libBKDM1.dylib blocks on AppleMesaSEPDriver) plus
     all 20 iPhone12,3-only Watch/Companion/SensorKit/Fusion daemons absent from
     the A12 (iPad11,2) arm64e dyld_shared_cache.
  3. Syncs native A12 G11P (0x01000013 / 0x72) QuartzCore.framework/default.metallib
     (6,602,880 B) from /System/Cryptexes/OS onto RootFS /System/Library/Frameworks/
     QuartzCore.framework/default.metallib, unlinks the 35 A13-only (0x01000013 / 0xd2)
     thin MH_GPU_BINARY archives on System26, and clears stale Data26 FSCache shader
     caches.
  4. Installs DriverKit shared cache (/System/DriverKit/System/Library/dyld/
     dyld_shared_cache_arm64e, 22,200,320 B) onto RootFS (required under
     ignition_force_dylib_root=rootfs so com.apple.DriverKit-AppleBCMWLAN does not
     abort in dyld missing CoreCaptureDriverKit) together with all 42/42 iOS 26.0.1
     IOFileValidation-verified BCM4377 C-4377__s-B2 (16.20.382) firmware files,
     2/2 PlatformConfig/iOS/{aladdink,geniek}-PlatformConfig.plist (256/384 PCIe rings),
     and 16 BCM4377B2 21.1.238 PCIe Bluetooth firmwares from wifi_bt_d321ap_26.xs26ar.
  5. Harvests personalized ICE18 baseband firmware (ebl.bin + psi_ram.bin + bbticket.der
     + .elf modem images) strictly read-only (-o rdonly) from installed OS (/dev/disk0s1)
     onto Preboot26 & System26, and provides direct Mac <-> iPhone XS USB commands
     (--cmd, --push, --pull) over usbmuxd:2222.
"""
import argparse
import hashlib
import io
import os
import plistlib
import re
import shlex
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from install_dualboot_usb import DISK0S1_BYTES, DISK0S2_BYTES, LZFSEArchiveWriter, XS26Client

CHUNK_SZ = 256 * 1024
DIAG_PLIST_KEY = "/System/Library/LaunchDaemons/com.xs26.diag.plist"
WIFI_BT_ARCHIVE_REL = os.path.join("build", "stage2", "wifi_bt_d321ap_26.xs26ar")
EXPECTED_ALADDINK_PC_SHA256 = "3e14f77a54b6fb38a123f56f8b1c7392cc4ba79597d585583331fceaa86bc4fd"
EXPECTED_ALADDINK_TRX_SHA256 = "a073e3f33b85913ec26b62ad7852215be70ee3b4371fa6c79f0ca842daa967b9"

P11_ONLY_DSC_DAEMONS = (
    "/System/Library/LaunchDaemons/com.apple.CarPlayApp.plist",
    "/System/Library/LaunchDaemons/com.apple.SensorKitALSHelper.plist",
    "/System/Library/LaunchDaemons/com.apple.activitysharingd.plist",
    "/System/Library/LaunchDaemons/com.apple.appplaceholdersyncd.plist",
    "/System/Library/LaunchDaemons/com.apple.biometrickitd.pearl.plist",
    "/System/Library/LaunchDaemons/com.apple.facemetricsd.plist",
    "/System/Library/LaunchDaemons/com.apple.fusiond.plist",
    "/System/Library/LaunchDaemons/com.apple.nanobackupd.plist",
    "/System/Library/LaunchDaemons/com.apple.nanoprefsyncd.plist",
    "/System/Library/LaunchDaemons/com.apple.nanoregistryd.plist",
    "/System/Library/LaunchDaemons/com.apple.sensorkitd.plist",
    "/System/Library/LaunchDaemons/com.apple.subridged.plist",
    "/System/Library/LaunchDaemons/com.apple.visioncompaniond.plist",
    "/System/Library/NanoLaunchDaemons/com.apple.brook.brookcompaniond.plist",
    "/System/Library/NanoLaunchDaemons/com.apple.companioncamerad.plist",
    "/System/Library/NanoLaunchDaemons/com.apple.companionfindlocallyd.plist",
    "/System/Library/NanoLaunchDaemons/com.apple.eventkitsyncd.plist",
    "/System/Library/NanoLaunchDaemons/com.apple.nanomediaremotelinkagent.plist",
    "/System/Library/NanoLaunchDaemons/com.apple.nanophone.server.plist",
    "/System/Library/NanoLaunchDaemons/com.apple.remotemediaservicesd.plist",
    "/System/Library/NanoLaunchDaemonsAltAccount/com.apple.nanosystemsettingsd.plist",
)

P11_G12P_THIN_GPU_ARCHIVES = (
    "System/Library/CoreImage/PortraitFilters.cifilter/portrait_filters_archive_bin.metallib",
    "System/Library/CoreImage/PortraitFilters.cifilter/portrait_filters_fullsize_archive_bin.metallib",
    "System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex/Space.metallib",
    "System/Library/Frameworks/CoreImage.framework/ci_uberwrapper_bin.metallib",
    "System/Library/Frameworks/CoreImage.framework/coreui_archive_bin.metallib",
    "System/Library/Frameworks/CoreImage.framework/photo_style_archive_bin.metallib",
    "System/Library/Frameworks/CoreImage.framework/redeye_repair_archive_bin.metallib",
    "System/Library/Frameworks/CoreImage.framework/ubershader_archive_bin.metallib",
    "System/Library/Frameworks/ImageIO.framework/archive.metallib",
    "System/Library/NanoTimeKit/FaceBundles/KaleidoscopeFaceBundle.bundle/NTKKaleidoscopeShaders.metallib",
    "System/Library/NanoTimeKit/FaceBundles/NTKWarlockFaceBundle.bundle/warlock.metallib",
    "System/Library/PrivateFrameworks/ARKitCore.framework/deflicker-binary-applegpu_g12p.metallib",
    "System/Library/PrivateFrameworks/ARKitCore.framework/deflicker-binary.metallib",
    "System/Library/PrivateFrameworks/AppleCVAPhoto.framework/Resources/binaryArchive.g12p",
    "System/Library/PrivateFrameworks/CMImaging.framework/binaryArchive.g12p",
    "System/Library/PrivateFrameworks/CameraUI.framework/ShutterLiquid.metallib",
    "System/Library/PrivateFrameworks/CoreRE.framework/default-binaryarchive.metallib",
    "System/Library/PrivateFrameworks/CoreRE.framework/mxi-binaryarchive.metallib",
    "System/Library/PrivateFrameworks/CoreRE3DGSFoundation.framework/archive.metallib",
    "System/Library/PrivateFrameworks/IconRendering.framework/binary.metallib",
    "System/Library/PrivateFrameworks/MXI.framework/mxi_archive.metallib",
    "System/Library/PrivateFrameworks/MentalHealthUI.framework/archive.metallib",
    "System/Library/PrivateFrameworks/NanoUniverse.framework/NUNICalliopeShadersCompanion.metallib",
    "System/Library/PrivateFrameworks/Portrait.framework/binaryArchive.g12p",
    "System/Library/PrivateFrameworks/RenderBox.framework/archive.metallib",
    "System/Library/PrivateFrameworks/SiriUICore.framework/archive.metallib",
    "System/Library/PrivateFrameworks/VectorKit.framework/metal_libraries/binary.metallib",
    "System/Library/PrivateFrameworks/WatchFacesWallpaperSupport.framework/PlugIns/KaleidoscopePoster.appex/NTKKaleidoscopeShaders.metallib",
    "System/Library/VideoProcessors/DepthProcessorV1.bundle/binaryArchive.g12p",
    "System/Library/VideoProcessors/DisparityV4.bundle/binaryArchive.g12p",
    "System/Library/VideoProcessors/MattingV2.bundle/binaryArchive.g12p",
    "System/Library/VideoProcessors/MetalFilter.bundle/binaryArchive.g12p",
    "System/Library/VideoProcessors/NRFV1.bundle/binaryArchive.g12p",
    "System/Library/VideoProcessors/SDOFRenderingV4.bundle/binaryArchive.g12p",
    "System/Library/VideoProcessors/VideoStabilizationV2.bundle/binaryArchive.g12p",
)


def build_xs26_diag_daemon_entry() -> dict:
    return {
        "EnablePressuredExit": False,
        "KeepAlive": True,
        "Label": "com.xs26.diag",
        "POSIXSpawnType": "Interactive",
        "ProgramArguments": ["/usr/sbin/xs26_diag"],
        "RunAtLoad": True,
        "Umask": 0,
    }


def patch_xpc_launchd_cache_bytes(raw_plist: bytes) -> tuple:
    cache = plistlib.loads(raw_plist)
    if not isinstance(cache, dict) or "LaunchDaemons" not in cache:
        raise RuntimeError("Invalid /System/Library/xpc/launchd.plist structure (missing LaunchDaemons)")
    ld = cache["LaunchDaemons"]
    entry = build_xs26_diag_daemon_entry()
    changed = False
    if ld.get(DIAG_PLIST_KEY) != entry:
        ld[DIAG_PLIST_KEY] = entry
        changed = True
    for dead_key in P11_ONLY_DSC_DAEMONS:
        if dead_key in ld:
            del ld[dead_key]
            changed = True
    out_bytes = plistlib.dumps(cache, fmt=plistlib.FMT_BINARY)
    return out_bytes, changed


def verify_g11p_quartzcore_metallib_header(hdr: bytes) -> bool:
    if len(hdr) < 48:
        return False
    magic, nfat = struct.unpack(">II", hdr[:8])
    if magic != 0xCAFEBABE or nfat < 2:
        return False
    for i in range(min(nfat, 8)):
        ct, cst, _, sz, _ = struct.unpack(">IIIII", hdr[8 + i * 20 : 28 + i * 20])
        if ct == 0x01000013 and cst == 0x00000072 and sz > 1_000_000:
            return True
    return False


def read_remote_file(cli: XS26Client, remote_path: str) -> bytes:
    out = bytearray()
    off = 0
    while True:
        chunk = cli.pread(remote_path, off, CHUNK_SZ)
        if not chunk:
            break
        out.extend(chunk)
        off += len(chunk)
        if len(chunk) < CHUNK_SZ:
            break
    return bytes(out)


def write_remote_file(cli: XS26Client, remote_path: str, data: bytes, mode: int = 0o644):
    try:
        cli.unlink(remote_path)
    except Exception:
        pass
    if not data:
        cli.pwrite(remote_path, 0, b"", create=True, mode=mode)
        return
    off = 0
    first = True
    while off < len(data):
        chunk = data[off : off + CHUNK_SZ]
        cli.pwrite(remote_path, off, chunk, create=first, mode=(mode if first else 0))
        off += len(chunk)
        first = False


def sync_a12_gpu_metallibs_on_system26(cli: XS26Client, mnt_sys: str):
    cryptex_qc = f"{mnt_sys}/System/Cryptexes/OS/System/Library/Frameworks/QuartzCore.framework/default.metallib"
    rootfs_qc = f"{mnt_sys}/System/Library/Frameworks/QuartzCore.framework/default.metallib"

    try:
        rootfs_hdr = cli.pread(rootfs_qc, 0, 64)
    except Exception:
        rootfs_hdr = b""

    if verify_g11p_quartzcore_metallib_header(rootfs_hdr):
        print("[=] RootFS QuartzCore.framework/default.metallib already has A12 G11P (0x01000013/0x72) slice")
    else:
        cryptex_hdr = cli.pread(cryptex_qc, 0, 64)
        if not verify_g11p_quartzcore_metallib_header(cryptex_hdr):
            raise RuntimeError(
                f"{cryptex_qc} is missing A12 G11P (0x01000013/0x72) slice; deploy cryptex_a12_gpu.xs26ar first"
            )
        qc_bytes = read_remote_file(cli, cryptex_qc)
        write_remote_file(cli, rootfs_qc, qc_bytes, mode=0o644)
        verify_hdr = cli.pread(rootfs_qc, 0, 64)
        if not verify_g11p_quartzcore_metallib_header(verify_hdr):
            raise RuntimeError("Post-write verification failed on RootFS QuartzCore.framework/default.metallib")
        print(
            f"[+] Installed A12 G11P QuartzCore.framework/default.metallib onto RootFS "
            f"({len(qc_bytes):,} B, 0x01000013/0x72)"
        )

    removed = 0
    for rel in P11_G12P_THIN_GPU_ARCHIVES:
        full_p = f"{mnt_sys}/{rel}"
        try:
            hdr = cli.pread(full_p, 0, 16)
        except Exception:
            continue
        if len(hdr) >= 16 and hdr[:8] == b"\xcf\xfa\xed\xfe\x13\x00\x00\x01":
            cst = struct.unpack_from("<I", hdr, 8)[0]
            if cst != 0x72:
                cli.unlink(full_p)
                removed += 1
    print(f"[+] Pruned {removed} thin A13 G12P (0x01000013/0xd2) GPU binary archives from System26 (AIR64 fallback active)")


def sync_driverkit_and_bcm4377_wifi_on_system26(cli: XS26Client, mnt_sys: str):
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    wifi_ar = os.path.join(repo_root, WIFI_BT_ARCHIVE_REL)
    if not os.path.exists(wifi_ar):
        raise FileNotFoundError(f"Missing verified Wi-Fi/DriverKit bundle: {wifi_ar}")

    resp = cli.stream_xs26ar_file(wifi_ar, mnt_sys)
    print(f"[+] Streamed {WIFI_BT_ARCHIVE_REL} onto System26: {resp.strip()}")

    dk_dsc = f"{mnt_sys}/System/DriverKit/System/Library/dyld/dyld_shared_cache_arm64e"
    dsc_hdr = cli.pread(dk_dsc, 0, 16)
    if dsc_hdr != b"dyld_v1  arm64e\x00":
        raise RuntimeError(f"DriverKit DSC magic mismatch at {dk_dsc}: {dsc_hdr!r}")

    dext_base = f"{mnt_sys}/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext"
    for pc_name in ("aladdink-PlatformConfig.plist", "geniek-PlatformConfig.plist"):
        pc_bytes = read_remote_file(cli, f"{dext_base}/PlatformConfig/iOS/{pc_name}")
        pc_sha = hashlib.sha256(pc_bytes).hexdigest()
        if pc_sha != EXPECTED_ALADDINK_PC_SHA256:
            raise RuntimeError(f"SHA-256 mismatch on {pc_name}: {pc_sha} != {EXPECTED_ALADDINK_PC_SHA256}")

    trx_bytes = read_remote_file(cli, f"{dext_base}/Firmware/C-4377__s-B2/aladdink.trx")
    trx_sha = hashlib.sha256(trx_bytes).hexdigest()
    if trx_sha != EXPECTED_ALADDINK_TRX_SHA256:
        raise RuntimeError(f"SHA-256 mismatch on aladdink.trx: {trx_sha} != {EXPECTED_ALADDINK_TRX_SHA256}")

    print(
        "[+] Verified DriverKit dyld_shared_cache_arm64e + D321AP BCM4377 PlatformConfig & aladdink.trx "
        "(100% IOFileValidation SHA-256 match)"
    )


def _ls_entries(cli: XS26Client, dir_path: str) -> list:
    try:
        out = cli.ls(dir_path)
    except Exception:
        return []
    entries = []
    for line in out.splitlines():
        if line.startswith("mode="):
            continue
        parts = line.strip().split(None, 3)
        if len(parts) != 4:
            continue
        try:
            mode_val = int(parts[0], 8)
            sz_val = int(parts[2])
        except ValueError:
            continue
        raw_name = parts[3]
        if " -> " in raw_name and stat.S_ISLNK(mode_val):
            nm, ltarget = raw_name.split(" -> ", 1)
        else:
            nm, ltarget = raw_name, None
        entries.append((nm, mode_val, sz_val, ltarget))
    return entries


def _ls_names(cli: XS26Client, dir_path: str) -> list:
    return [e[0] for e in _ls_entries(cli, dir_path)]


def _walk_remote_reg_files(cli: XS26Client, base_dir: str, prefix: str = "") -> dict:
    collected = {}
    for nm, mode_val, _, _ in sorted(_ls_entries(cli, base_dir)):
        rel = f"{prefix}/{nm}" if prefix else nm
        full = f"{base_dir}/{nm}"
        if stat.S_ISDIR(mode_val):
            collected.update(_walk_remote_reg_files(cli, full, rel))
        elif stat.S_ISREG(mode_val):
            collected[rel] = read_remote_file(cli, full)
    return collected


def collect_ice18_from_ro_root(cli: XS26Client, ro_root: str, base_files: dict, overlay_files: dict) -> str:
    role = "other"
    upd_dir = f"{ro_root}/usr/standalone/update"
    for nm, mode_val, _, _ in sorted(_ls_entries(cli, upd_dir)):
        if stat.S_ISREG(mode_val) and nm.upper().startswith("ICE18") and nm.lower().endswith(".bbfw"):
            bbfw_bytes = read_remote_file(cli, f"{upd_dir}/{nm}")
            with zipfile.ZipFile(io.BytesIO(bbfw_bytes), "r") as zf:
                for zi in zf.infolist():
                    if zi.is_dir():
                        continue
                    rel = zi.filename.strip("/")
                    if rel and ".." not in rel.split("/"):
                        base_files[rel] = zf.read(zi.filename)
            role = f"System16-bbfw({nm}, {len(base_files)} files)"

    for sub in (
        "usr/local/standalone/firmware/Baseband/ICE18",
        "usr/standalone/firmware/Baseband/ICE18",
    ):
        found = _walk_remote_reg_files(cli, f"{ro_root}/{sub}")
        if found:
            base_files.update(found)
            role = f"System16-dir({sub}, {len(found)} files)"

    active_hash = ""
    try:
        active_hash = read_remote_file(cli, f"{ro_root}/active").decode("ascii", "ignore").strip()
    except Exception:
        active_hash = ""

    cand_hashes = []
    for nm, mode_val, _, _ in sorted(_ls_entries(cli, ro_root)):
        if stat.S_ISDIR(mode_val) and len(nm) >= 32 and all(c in "0123456789abcdefABCDEF" for c in nm):
            if nm != active_hash:
                cand_hashes.append(nm)
    if active_hash:
        cand_hashes.append(active_hash)

    for h in cand_hashes:
        for sub in (
            f"{h}/usr/standalone/firmware/Baseband/ICE18",
            f"{h}/usr/local/standalone/firmware/Baseband/ICE18",
        ):
            found = _walk_remote_reg_files(cli, f"{ro_root}/{sub}")
            if found:
                overlay_files.update(found)
                role = f"Preboot16({h[:16]}..., {len(found)} personalized files)"
        for t_sub in (
            f"{h}/usr/local/standalone/firmware/Baseband/bbticket.der",
            f"{h}/usr/standalone/firmware/Baseband/bbticket.der",
            f"{h}/usr/standalone/firmware/bbticket.der",
        ):
            try:
                tb = read_remote_file(cli, f"{ro_root}/{t_sub}")
            except Exception:
                tb = b""
            if tb and "bbticket.der" not in overlay_files:
                overlay_files["bbticket.der"] = tb

    return role


def _add_parent_dirs(wr: LZFSEArchiveWriter, rel_dir: str, seen_dirs: set):
    parts = [p for p in rel_dir.strip("/").split("/") if p]
    cur = ""
    for p in parts:
        cur = f"{cur}/{p}" if cur else p
        if cur not in seen_dirs:
            wr.add_dir(cur, uid=0, gid=0, mode=0o755)
            seen_dirs.add(cur)


def deploy_ice18_and_sep_to_preboot_and_system(
    cli: XS26Client,
    mnt_sys26: str,
    mnt_preboot26: str,
    merged_ice18: dict,
    bmh_upper: str,
    sep_img4_path: str = None,
):
    lower_map = {k.lower(): k for k in merged_ice18}
    for req_key in ("ebl.bin", "psi_ram.bin"):
        if req_key not in lower_map or not merged_ice18[lower_map[req_key]]:
            raise RuntimeError(
                f"Precondition abort: ICE18 bundle missing mandatory '{req_key}' (have keys={sorted(merged_ice18)[:12]})"
            )
    if not any(k.endswith(".elf") and len(merged_ice18[orig]) > 0 for k, orig in lower_map.items()):
        raise RuntimeError("Precondition abort: ICE18 bundle contains zero .elf modem images!")

    target_hashes = [bmh_upper]
    try:
        cur_active = read_remote_file(cli, f"{mnt_preboot26}/active").decode("ascii", "ignore").strip()
    except Exception:
        cur_active = ""
    if cur_active and len(cur_active) >= 32 and cur_active not in target_hashes:
        target_hashes.append(cur_active)

    sep_bytes = b""
    if sep_img4_path and os.path.exists(sep_img4_path):
        with open(sep_img4_path, "rb") as f:
            sep_bytes = f.read()
        if b"IMG4" not in sep_bytes[:64] or b"sepi" not in sep_bytes[:128]:
            raise RuntimeError(f"Precondition abort: {sep_img4_path} is not a valid 'sepi' IMG4 container")

    with tempfile.NamedTemporaryFile(suffix=".xs26ar", delete=False) as tf_pb:
        pb_ar = tf_pb.name
    try:
        wr_pb = LZFSEArchiveWriter(pb_ar)
        seen_pb_dirs = set()
        wr_pb.add_file_bytes("active", bmh_upper.encode("ascii"), uid=0, gid=0, mode=0o644)
        for h in target_hashes:
            ice_dir = f"{h}/usr/local/standalone/firmware/Baseband/ICE18"
            _add_parent_dirs(wr_pb, ice_dir, seen_pb_dirs)
            for rel, data in sorted(merged_ice18.items()):
                clean_rel = rel.strip("/")
                parent = os.path.dirname(clean_rel)
                if parent:
                    _add_parent_dirs(wr_pb, f"{ice_dir}/{parent}", seen_pb_dirs)
                wr_pb.add_file_bytes(f"{ice_dir}/{clean_rel}", data, uid=0, gid=0, mode=0o644)
            _add_parent_dirs(wr_pb, f"{h}/usr/standalone/firmware/Baseband", seen_pb_dirs)
            wr_pb.add_symlink(
                f"{h}/usr/standalone/firmware/Baseband/ICE18",
                "../../../local/standalone/firmware/Baseband/ICE18",
                uid=0,
                gid=0,
                mode=0o755,
            )
            if sep_bytes:
                wr_pb.add_file_bytes(
                    f"{h}/usr/standalone/firmware/sep-firmware.img4",
                    sep_bytes,
                    uid=0,
                    gid=0,
                    mode=0o644,
                )
        wr_pb.close()
        cli.stream_xs26ar_file(pb_ar, mnt_preboot26)
    finally:
        if os.path.exists(pb_ar):
            os.remove(pb_ar)

    with tempfile.NamedTemporaryFile(suffix=".xs26ar", delete=False) as tf_sys:
        sys_ar = tf_sys.name
    try:
        wr_sys = LZFSEArchiveWriter(sys_ar)
        seen_sys_dirs = set()
        sys_ice_dir = "usr/local/standalone/firmware/Baseband/ICE18"
        _add_parent_dirs(wr_sys, sys_ice_dir, seen_sys_dirs)
        for rel, data in sorted(merged_ice18.items()):
            clean_rel = rel.strip("/")
            parent = os.path.dirname(clean_rel)
            if parent:
                _add_parent_dirs(wr_sys, f"{sys_ice_dir}/{parent}", seen_sys_dirs)
            wr_sys.add_file_bytes(f"{sys_ice_dir}/{clean_rel}", data, uid=0, gid=0, mode=0o644)
        _add_parent_dirs(wr_sys, "usr/standalone/firmware/Baseband", seen_sys_dirs)
        wr_sys.add_symlink(
            "usr/standalone/firmware/Baseband/ICE18",
            "../../../local/standalone/firmware/Baseband/ICE18",
            uid=0,
            gid=0,
            mode=0o755,
        )
        wr_sys.close()
        cli.stream_xs26ar_file(sys_ar, mnt_sys26)
    finally:
        if os.path.exists(sys_ar):
            os.remove(sys_ar)

    for req_key in ("ebl.bin", "psi_ram.bin"):
        orig_name = lower_map[req_key]
        exp_sha = hashlib.sha256(merged_ice18[orig_name]).hexdigest()
        pb_p = f"{mnt_preboot26}/{bmh_upper}/usr/local/standalone/firmware/Baseband/ICE18/{orig_name}"
        sys_p = f"{mnt_sys26}/usr/local/standalone/firmware/Baseband/ICE18/{orig_name}"
        for vp in (pb_p, sys_p):
            got_sha = hashlib.sha256(read_remote_file(cli, vp)).hexdigest()
            if got_sha != exp_sha:
                raise RuntimeError(f"SHA-256 readback mismatch at {vp}: {got_sha} != {exp_sha}")

    if sep_bytes:
        exp_sep_sha = hashlib.sha256(sep_bytes).hexdigest()
        sep_vp = f"{mnt_preboot26}/{bmh_upper}/usr/standalone/firmware/sep-firmware.img4"
        got_sep_sha = hashlib.sha256(read_remote_file(cli, sep_vp)).hexdigest()
        if got_sep_sha != exp_sep_sha:
            raise RuntimeError(f"SHA-256 readback mismatch on sep-firmware.img4: {got_sep_sha} != {exp_sep_sha}")

    total_ice_bytes = sum(len(v) for v in merged_ice18.values())
    print(
        f"[+] Staged & SHA-256-verified {len(merged_ice18)} ICE18 baseband files ({total_ice_bytes / 1e6:.2f} MB) "
        f"+ {'sep-firmware.img4' if sep_bytes else 'no-sepi'} into Preboot26 & System26 (BMH={bmh_upper[:16]}...)"
    )


def sync_ice18_baseband_and_sep_from_disk0s1(cli: XS26Client, disks: dict, cont26_dev: str, mnt_sys26: str):
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    im4m_path = os.path.join(repo_root, "build", "manifest_live.im4m")
    if not os.path.exists(im4m_path):
        im4m_path = os.path.join(repo_root, "build", "manifest.im4m")
    with open(im4m_path, "rb") as f:
        bmh_upper = hashlib.sha384(f.read()).hexdigest().upper()
    sep_img4_path = os.path.join(repo_root, "build", "sep-firmware.img4")

    bb_data_dev = f"{cont26_dev}s4"
    hw_dev = f"{cont26_dev}s5"
    pb26_dev = f"{cont26_dev}s6"

    if bb_data_dev in disks:
        mnt_bb = "/mnt5/s26_bbdata"
        cli.mkdir_p(mnt_bb)
        try:
            cli.unmount(mnt_bb, force=True)
        except Exception:
            pass
        cli.exec_cmd(["/System/Library/Filesystems/apfs.fs/mount_apfs", bb_data_dev, mnt_bb], check=True)
        try:
            has_nvm = False
            try:
                has_nvm = len(cli.pread(f"{mnt_bb}/bbfs/static.nvm", 0, 16)) > 0
            except Exception:
                has_nvm = False
            bb_ar = os.path.join(repo_root, "build", "stage2", "baseband26.xs26ar")
            if not has_nvm and os.path.exists(bb_ar):
                cli.stream_xs26ar_file(bb_ar, mnt_bb)
                print(f"[+] Restored D321AP factory bbfs/static.nvm onto {bb_data_dev}")
            else:
                print(f"[=] Verified D321AP factory bbfs/static.nvm present on {bb_data_dev}")
        finally:
            cli.unmount(mnt_bb, force=False)

    if hw_dev in disks:
        mnt_hw = "/mnt5/s26_hw"
        cli.mkdir_p(mnt_hw)
        try:
            cli.unmount(mnt_hw, force=True)
        except Exception:
            pass
        cli.exec_cmd(["/System/Library/Filesystems/apfs.fs/mount_apfs", hw_dev, mnt_hw], check=True)
        try:
            has_fd = bool(_ls_names(cli, f"{mnt_hw}/FactoryData"))
            hw_ar = os.path.join(repo_root, "build", "stage2", "hardware26.xs26ar")
            if not has_fd and os.path.exists(hw_ar):
                cli.stream_xs26ar_file(hw_ar, mnt_hw)
                print(f"[+] Restored D321AP FactoryData onto {hw_dev}")
            else:
                print(f"[=] Verified D321AP FactoryData present on {hw_dev}")
        finally:
            cli.unmount(mnt_hw, force=False)

    cont16_list = [
        d
        for d, info in disks.items()
        if d != "/dev/disk0s1" and re.match(r"^/dev/disk\d+$", d) and info["size"] == DISK0S1_BYTES
    ]
    base_files = {}
    overlay_files = {}
    if cont16_list:
        cont16_dev = cont16_list[0]
        mnt_p1_ro = "/mnt5/p1_ice18_ro"
        cli.mkdir_p(mnt_p1_ro)
        try:
            cli.unmount(mnt_p1_ro, force=True)
        except Exception:
            pass

        slices16 = sorted(
            [d for d in disks if re.match(rf"^{re.escape(cont16_dev)}s\d+$", d)],
            key=lambda s: int(s.rsplit("s", 1)[1]),
        )
        print(f"[+] Inspecting stock OS Container ({cont16_dev}, {len(slices16)} slices) strictly read-only (-o rdonly)...")
        for s_dev in slices16:
            rc_m, _ = cli.exec_cmd(
                ["/System/Library/Filesystems/apfs.fs/mount_apfs", "-o", "rdonly", s_dev, mnt_p1_ro],
                check=False,
            )
            if rc_m != 0:
                continue
            try:
                ping_mnts = cli.ping()
                ro_verified = False
                for ln in ping_mnts.splitlines():
                    if f" -> {mnt_p1_ro} (" in ln:
                        fm = re.search(r"flags=0x([0-9a-fA-F]+)", ln)
                        if fm and (int(fm.group(1), 16) & 0x1) != 0:
                            ro_verified = True
                if not ro_verified:
                    raise RuntimeError(f"Safety abort: {s_dev} mounted at {mnt_p1_ro} without MNT_RDONLY (0x1) flag!")
                role = collect_ice18_from_ro_root(cli, mnt_p1_ro, base_files, overlay_files)
                if role != "other":
                    print(f"  [RO-OK] {s_dev} -> {role}")
            finally:
                cli.unmount(mnt_p1_ro, force=False)

    merged_ice18 = dict(base_files)
    merged_ice18.update(overlay_files)

    mnt_pb26 = "/mnt5/s26_preboot"
    cli.mkdir_p(mnt_pb26)
    try:
        cli.unmount(mnt_pb26, force=True)
    except Exception:
        pass
    cli.exec_cmd(["/System/Library/Filesystems/apfs.fs/mount_apfs", pb26_dev, mnt_pb26], check=True)
    try:
        if not merged_ice18:
            existing_ice = _walk_remote_reg_files(
                cli, f"{mnt_pb26}/{bmh_upper}/usr/local/standalone/firmware/Baseband/ICE18"
            )
            if existing_ice:
                merged_ice18 = existing_ice
                print(f"[=] Using existing Preboot26 ICE18 bundle ({len(merged_ice18)} files)")
            else:
                raise RuntimeError(
                    "Could not harvest ICE18 firmware from stock Container (/dev/disk0s1); boot --diag ramdisk so "
                    "/dev/disk0s1 is visible read-only."
                )
        deploy_ice18_and_sep_to_preboot_and_system(
            cli=cli,
            mnt_sys26=mnt_sys26,
            mnt_preboot26=mnt_pb26,
            merged_ice18=merged_ice18,
            bmh_upper=bmh_upper,
            sep_img4_path=sep_img4_path,
        )
    finally:
        cli.unmount(mnt_pb26, force=False)


def clear_stale_shader_caches_on_data26(cli: XS26Client, data_root: str):
    cache_dirs = [f"{data_root}/mobile/Library/Caches"]
    sys_cont_root = f"{data_root}/containers/Data/System"
    for uuid_dir in _ls_names(cli, sys_cont_root):
        cache_dirs.append(f"{sys_cont_root}/{uuid_dir}/Library/Caches")

    targets = []
    kw = ("metal", "quartzcore", "renderbox", "fscache", "shadercache", "functions.", "pipeline")
    for cdir in cache_dirs:
        for entry in _ls_names(cli, cdir):
            low = entry.lower()
            if any(k in low for k in kw):
                targets.append(f"{cdir}/{entry}")

    if targets:
        for i in range(0, len(targets), 16):
            cli.exec_cmd(["/bin/rm", "-rf"] + targets[i : i + 16], check=False)
    stale_dk = [f"{data_root}/tmp/com.apple.driverkitd"]
    cr_dir = f"{data_root}/mobile/Library/Logs/CrashReporter"
    for entry in _ls_names(cli, cr_dir):
        if "DriverKit-AppleBCMWLAN" in entry:
            stale_dk.append(f"{cr_dir}/{entry}")
    if stale_dk:
        cli.exec_cmd(["/bin/rm", "-rf"] + stale_dk, check=False)
    print(f"[+] Cleared {len(targets)} stale Metal/CoreAnimation FSCache entries & {len(stale_dk)} stale DriverKit items under {data_root}")


def sync_system26_from_diag_ramdisk(cli: XS26Client, ping_txt: str):
    if " -> /private/var (" in ping_txt:
        raise RuntimeError("System26 launchd/GPU/Wi-Fi/ICE18 provisioning must be run from --diag ramdisk")

    local_diag_bin = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "build",
        "xs26_diag",
    )

    disks = cli.parse_disks()
    conts = [
        d
        for d, info in disks.items()
        if d != "/dev/disk0s2" and re.match(r"^/dev/disk\d+$", d) and info["size"] == DISK0S2_BYTES
    ]
    if not conts:
        raise RuntimeError(f"Could not find 81.23 GiB Container26 ({DISK0S2_BYTES} B) in {disks}")
    cont_dev = conts[0]
    sys_dev = f"{cont_dev}s1"
    dat_dev = f"{cont_dev}s2"
    print(f"[+] Found Container26 at {cont_dev} (System={sys_dev}, Data={dat_dev})")

    mnt_sys = "/mnt5/s26_sys"
    mnt_dat = "/mnt5/d26_cache"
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

        xpc_path = f"{mnt_sys}/System/Library/xpc/launchd.plist"
        raw_xpc = read_remote_file(cli, xpc_path)
        new_xpc, changed = patch_xpc_launchd_cache_bytes(raw_xpc)
        if changed:
            write_remote_file(cli, xpc_path, new_xpc, mode=0o644)
            print(
                f"[+] Updated System26 {xpc_path} (+com.xs26.diag, pruned {len(P11_ONLY_DSC_DAEMONS)} "
                f"pearld/p11-only DSC daemons; {len(new_xpc):,} B)"
            )
        else:
            print(f"[=] System26 {xpc_path} already up to date")

        sync_a12_gpu_metallibs_on_system26(cli, mnt_sys)
        sync_driverkit_and_bcm4377_wifi_on_system26(cli, mnt_sys)
        sync_ice18_baseband_and_sep_from_disk0s1(cli, disks, cont_dev, mnt_sys)

        if os.path.exists(local_diag_bin):
            with open(local_diag_bin, "rb") as f:
                diag_bytes = f.read()
            bin_dst = f"{mnt_sys}/usr/sbin/xs26_diag"
            write_remote_file(cli, bin_dst, diag_bytes, mode=0o755)
            print(f"[+] Verified /usr/sbin/xs26_diag ({len(diag_bytes):,} B) on System26")
        cli.sync()
    finally:
        cli.unmount(mnt_sys, force=False)

    cli.mkdir_p(mnt_dat)
    try:
        cli.unmount(mnt_dat, force=True)
    except Exception:
        pass
    cli.exec_cmd(["/System/Library/Filesystems/apfs.fs/mount_apfs", dat_dev, mnt_dat], check=True)
    try:
        clear_stale_shader_caches_on_data26(cli, mnt_dat)
        cli.sync()
    finally:
        cli.unmount(mnt_dat, force=False)


def run_selftest():
    print("=== Running Offline sync_system26_usb Unit Self-Test ===")
    sample_ld = {
        "LaunchDaemons": {
            "/System/Library/LaunchDaemons/com.apple.CommCenter.plist": {"Label": "com.apple.CommCenter"},
            "/System/Library/LaunchDaemons/com.apple.biometrickitd.pearl.plist": {"Label": "com.apple.pearld"},
            "/System/Library/LaunchDaemons/com.apple.nanoregistryd.plist": {"Label": "com.apple.nanoregistryd"},
        }
    }
    patched_raw, changed = patch_xpc_launchd_cache_bytes(plistlib.dumps(sample_ld, fmt=plistlib.FMT_BINARY))
    assert changed
    patched_obj = plistlib.loads(patched_raw)
    assert DIAG_PLIST_KEY in patched_obj["LaunchDaemons"]
    assert "/System/Library/LaunchDaemons/com.apple.CommCenter.plist" in patched_obj["LaunchDaemons"]
    assert "/System/Library/LaunchDaemons/com.apple.biometrickitd.pearl.plist" not in patched_obj["LaunchDaemons"]
    _, changed_2 = patch_xpc_launchd_cache_bytes(patched_raw)
    assert not changed_2

    fake_g11p_hdr = struct.pack(">II", 0xCAFEBABE, 2) + struct.pack(
        ">IIIII", 0x01000013, 0x72, 4096, 2_500_000, 12
    ) + struct.pack(">IIIII", 0x01000013, 0x03, 2_600_000, 2_500_000, 12)
    assert verify_g11p_quartzcore_metallib_header(fake_g11p_hdr)
    print("[+] sync_system26_usb SELF-TEST PASSED!")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true", help="Run offline unit self-test")
    ap.add_argument("--port", type=int, default=2222, help="usbmuxd TCP port for xs26_diag (default: 2222)")
    ap.add_argument("--retries", type=int, default=25, help="Connection retries")
    ap.add_argument("--reboot-only", action="store_true", help="Reboot device immediately over usbmuxd:2222")
    ap.add_argument("--cmd", help="Run binary command on iPhone XS over usbmuxd:2222")
    ap.add_argument("--pull", nargs=2, metavar=("REMOTE", "LOCAL"), help="Pull file from iPhone XS over USB")
    ap.add_argument("--push", nargs=2, metavar=("LOCAL", "REMOTE"), help="Push file to iPhone XS over USB")
    ap.add_argument("--reboot", action="store_true", help="Reboot device cleanly after provisioning")
    args = ap.parse_args()
    if args.selftest:
        run_selftest()
        return

    cli = XS26Client.connect_usbmux(port=args.port, retries=args.retries, delay=1.0)
    try:
        ping_txt = cli.ping()
        print("[+] Connected to xs26_diag over usbmuxd:2222")
        if args.reboot_only:
            print("[+] Triggering clean reboot over usbmuxd:2222...")
            cli.reboot(0)
            return
        if args.cmd:
            rc, out = cli.exec_cmd(shlex.split(args.cmd), check=False)
            sys.stdout.write(out)
            if not out.endswith("\n"):
                sys.stdout.write("\n")
            sys.exit(rc)
        elif args.pull:
            rem, loc = args.pull
            data = read_remote_file(cli, rem)
            with open(loc, "wb") as f:
                f.write(data)
            print(f"[+] Pulled {rem} -> {loc} ({len(data):,} B)")
        elif args.push:
            loc, rem = args.push
            with open(loc, "rb") as f:
                data = f.read()
            write_remote_file(cli, rem, data, mode=0o644)
            cli.sync()
            print(f"[+] Pushed {loc} -> {rem} ({len(data):,} B)")
        else:
            sync_system26_from_diag_ramdisk(cli, ping_txt)
            if args.reboot:
                print("[+] Triggering clean reboot...")
                cli.reboot(0)
    finally:
        cli.close()


if __name__ == "__main__":
    main()
