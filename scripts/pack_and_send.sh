#!/bin/bash
set -euo pipefail

cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

MODE_ARG="${1:-}"
USE_DIAG=0
USE_DUALBOOT=0
USE_DUALBOOT_CONSOLE=0
USE_DUALBOOT_SEP=0
if [[ "$MODE_ARG" == "--diag" ]]; then
    USE_DIAG=1
elif [[ "$MODE_ARG" == "--dualboot" ]]; then
    USE_DUALBOOT=1
elif [[ "$MODE_ARG" == "--dualboot-console" ]]; then
    USE_DUALBOOT=1
    USE_DUALBOOT_CONSOLE=1
elif [[ "$MODE_ARG" == "--dualboot-sep" ]]; then
    USE_DUALBOOT=1
    USE_DUALBOOT_SEP=1
fi

echo "[1/3] Checking personal IM4M manifest..."
IM4M_PATH="build/manifest_live.im4m"
if [[ ! -f "$IM4M_PATH" ]]; then
    if [[ ! -f build/manifest.im4m ]]; then
        python3 scripts/fetch_im4m.py
    fi
    IM4M_PATH="build/manifest.im4m"
fi

echo "[2/3] Packing IMG4 containers (rlgo, rdtr, rtsc, coprocessor fw, uncompressed rkrn) using ${IM4M_PATH}..."
if [[ ! -f build/kernelcache.d321ap_26.raw && -f build/kernelcache.d321ap_26.im4p ]]; then
    echo "  -> Extracting prebuilt build/kernelcache.d321ap_26.im4p -> build/kernelcache.d321ap_26.raw..."
    ipsw img4 im4p extract --output build/kernelcache.d321ap_26.raw build/kernelcache.d321ap_26.im4p
fi
python3 - "$IM4M_PATH" <<'PYEOF'
import hashlib, sys
bmh = hashlib.sha384(open(sys.argv[1], "rb").read()).digest()
with open("build/kernelcache.d321ap_26.raw", "r+b") as f:
    f.seek(0x0353F8D0)
    tag = f.read(16)
    if tag.startswith(b"h\x00") or b"\x00" in tag:
        f.seek(0x0353F8E0)
        if f.read(48) != bmh:
            f.seek(0x0353F8E0)
            f.write(bmh)
PYEOF
if [[ ! -f build/kc_uncomp.im4p || build/kernelcache.d321ap_26.raw -nt build/kc_uncomp.im4p ]]; then
    ipsw img4 im4p create --type rkrn --compress none --output build/kc_uncomp.im4p build/kernelcache.d321ap_26.raw
fi
if [[ ! -f build/coproc_26_d321ap/fw_gfx.img4 ]]; then
    PYTHONPATH=scripts python3 scripts/stage_coproc_fw.py
fi
if [[ -f build/trustcache_26_full_dualboot.im4p && ! -f build/trustcache_26_full_dualboot.img4 ]]; then
    ipsw img4 create --im4p build/trustcache_26_full_dualboot.im4p --type rtsc --im4m "$IM4M_PATH" --output build/trustcache_26_full_dualboot.img4
fi
[[ -f build/applelogo_18.im4p ]] && ipsw img4 create --im4p build/applelogo_18.im4p --type rlgo --im4m "$IM4M_PATH" --output build/applelogo.img4
ipsw img4 create --im4p build/DeviceTree.d321ap_26_ramdisk.im4p --type rdtr --im4m "$IM4M_PATH" --output build/devicetree.img4
[[ -f build/DeviceTree.d321ap_26_touchdiag.im4p ]] && ipsw img4 create --im4p build/DeviceTree.d321ap_26_touchdiag.im4p --type rdtr --im4m "$IM4M_PATH" --output build/devicetree_touchdiag.img4
ipsw img4 create --im4p build/DeviceTree.d321ap_26_dualboot.im4p --type rdtr --im4m "$IM4M_PATH" --output build/devicetree_dualboot.img4
[[ -f build/DeviceTree.d321ap_26_dualboot_sep.im4p ]] && ipsw img4 create --im4p build/DeviceTree.d321ap_26_dualboot_sep.im4p --type rdtr --im4m "$IM4M_PATH" --output build/devicetree_dualboot_sep.img4
[[ -f build/coproc_26_d321ap/sep-firmware.d321.rsep.im4p ]] && ipsw img4 create --im4p build/coproc_26_d321ap/sep-firmware.d321.rsep.im4p --type rsep --im4m "$IM4M_PATH" --output build/rsep.img4
[[ -f build/DeviceTree.d321ap_26_dualboot_console.im4p ]] && ipsw img4 create --im4p build/DeviceTree.d321ap_26_dualboot_console.im4p --type rdtr --im4m "$IM4M_PATH" --output build/devicetree_dualboot_console.img4
ipsw img4 create --im4p build/kc_uncomp.im4p --type rkrn --im4m "$IM4M_PATH" --output build/kernelcache.img4

if [[ "$USE_DUALBOOT" -eq 1 ]]; then
    if [[ ! -f build/ramdisk_mtfw_dualboot.im4p || build/coproc_26_d321ap/D321_Multitouch.im4p -nt build/ramdisk_mtfw_dualboot.im4p ]]; then
        python3 - <<'PYEOF'
import os, struct, subprocess, tempfile

with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tf:
    tmp_xml = tf.name
try:
    subprocess.run(
        ["ipsw", "img4", "im4p", "extract", "--output", tmp_xml, "build/coproc_26_d321ap/D321_Multitouch.im4p"],
        check=True,
    )
    with open(tmp_xml, "rb") as f:
        mt_xml = f.read()
finally:
    if os.path.exists(tmp_xml):
        os.remove(tmp_xml)

if not mt_xml.startswith(b"<dict>") or b"<key>C1R1FC0,3</key>" not in mt_xml:
    raise RuntimeError("Invalid D321_Multitouch.im4p XML payload")
if not mt_xml.endswith(b"\x00"):
    mt_xml += b"\x00"

bundle = b"XS26MTFW" + struct.pack("<II", len(mt_xml), 0) + mt_xml
with open("build/ramdisk_mtfw_dualboot.raw", "wb") as f:
    f.write(bundle)
PYEOF
        ipsw img4 im4p create --type rdsk --compress none --output build/ramdisk_mtfw_dualboot.im4p build/ramdisk_mtfw_dualboot.raw
    fi
    ipsw img4 create --im4p build/ramdisk_mtfw_dualboot.im4p --type rdsk --im4m "$IM4M_PATH" --output build/ramdisk_mtfw_dualboot.img4
    RDSK_IMG4="build/ramdisk_mtfw_dualboot.img4"
    if [[ "$USE_DUALBOOT_SEP" -eq 1 ]]; then
        BOOT_ARGS="-v debug=0x10a disable_display_underrun_panic=1 ramrod_disable_sep_load=1 launchd_unsecure_cache=1 ignition_force_dylib_root=rootfs"
        if [[ ! -f build/DeviceTree.d321ap_26_dualboot_sep.im4p || scripts/build_dtree.py -nt build/DeviceTree.d321ap_26_dualboot_sep.im4p || scripts/pack_and_send.sh -nt build/DeviceTree.d321ap_26_dualboot_sep.im4p ]]; then
            PYTHONPATH=scripts python3 scripts/build_dtree.py --sep-unencrypted-data --partition-id 2 --no-rw-root \
                --boot-args "$BOOT_ARGS" \
                --out-raw build/DeviceTree.d321ap_26_dualboot_sep.raw \
                --out-im4p build/DeviceTree.d321ap_26_dualboot_sep.im4p
        fi
        ipsw img4 create --im4p build/DeviceTree.d321ap_26_dualboot_sep.im4p --type rdtr --im4m "$IM4M_PATH" --output build/devicetree_dualboot_sep.img4
        DTRE_IMG4="build/devicetree_dualboot_sep.img4"
        if [[ ! -f build/sep-firmware.img4 ]]; then
            ipsw img4 create --im4p build/coproc_26_d321ap/sep-firmware.d321.RELEASE.im4p --im4m "$IM4M_PATH" --output build/sep-firmware.img4
        fi
        if [[ ! -f build/ramdisk_mtfw_sep_dualboot.img4 || build/ramdisk_mtfw_dualboot.raw -nt build/ramdisk_mtfw_sep_dualboot.img4 ]]; then
            python3 - "build/sep-firmware.img4" <<'PYEOF'
import struct, sys
with open("build/ramdisk_mtfw_dualboot.raw", "rb") as f:
    mt = f.read()
with open(sys.argv[1], "rb") as f:
    sepi = f.read()
if not (0x400000 <= len(sepi) <= 0x800000) or sepi[:1] != b"\x30":
    raise RuntimeError(f"Invalid sep-firmware IMG4 payload ({len(sepi)} B)")
pad = (-len(mt)) & 0xF
bundle = mt + (b"\x00" * pad) + b"XS26SEPI" + struct.pack("<II", len(sepi), 0) + sepi
with open("build/ramdisk_mtfw_sep_dualboot.raw", "wb") as f:
    f.write(bundle)
PYEOF
            ipsw img4 im4p create --type rdsk --compress none --output build/ramdisk_mtfw_sep_dualboot.im4p build/ramdisk_mtfw_sep_dualboot.raw
            ipsw img4 create --im4p build/ramdisk_mtfw_sep_dualboot.im4p --type rdsk --im4m "$IM4M_PATH" --output build/ramdisk_mtfw_sep_dualboot.img4
        fi
        RDSK_IMG4="build/ramdisk_mtfw_sep_dualboot.img4"
    elif [[ "$USE_DUALBOOT_CONSOLE" -eq 1 ]]; then
        DTRE_IMG4="build/devicetree_dualboot_console.img4"
        BOOT_ARGS="-v debug=0x10a disable_display_underrun_panic=1 aks-endpoint=0 ramrod_disable_sep_load=1 launchd_log_serial=1 launchd_unsecure_cache=1 ignition_force_dylib_root=rootfs"
    else
        DTRE_IMG4="build/devicetree_dualboot.img4"
        BOOT_ARGS="-v debug=0x10a disable_display_underrun_panic=1 aks-endpoint=0 ramrod_disable_sep_load=1 launchd_unsecure_cache=1 ignition_force_dylib_root=rootfs"
    fi
    RTSC_IMG4="build/trustcache_26_full_dualboot.img4"
    SEP_TAG=""
    if [[ "$USE_DUALBOOT_SEP" -eq 1 ]]; then
        SEP_TAG=" + 18.7.12 NORMAL SEPI (SEPROM -> SEPUTIL)"
    fi
    echo "    [DUAL-BOOT NAND MODE${SEP_TAG}] Selected ${DTRE_IMG4} + ${RDSK_IMG4} (3.77MB XS26MTFW in-kernel touch bundle) + ${RTSC_IMG4} (4,112 entries)"
elif [[ "$USE_DIAG" -eq 1 ]]; then
    if [[ ! -f build/ramdisk_diag.img4 || ! -f build/trustcache_diag.img4 || scripts/build_diag_ramdisk.py -nt build/ramdisk_diag.img4 ]]; then
        PYTHONPATH=scripts python3 scripts/build_diag_ramdisk.py
    fi
    RDSK_IMG4="build/ramdisk_diag.img4"
    if [[ -f build/devicetree_touchdiag.img4 ]]; then
        DTRE_IMG4="build/devicetree_touchdiag.img4"
    else
        DTRE_IMG4="build/devicetree.img4"
    fi
    RTSC_IMG4="build/trustcache_diag.img4"
    BOOT_ARGS="rd=md0 -v debug=0x10a disable_display_underrun_panic=1 aks-endpoint=0 ramrod_disable_sep_load=1 wdt=-1"
    echo "    [TOUCH-DIAG+INSTALLD MODE] Selected ${DTRE_IMG4} (active disp0+PMU+SPI1) + ${RDSK_IMG4} + ${RTSC_IMG4} (usbmuxd:2222)"
else
    ipsw img4 create --im4p build/ramdisk_26.im4p --type rdsk --im4m "$IM4M_PATH" --output build/ramdisk.img4
    ipsw img4 create --im4p build/trustcache_26.im4p --type rtsc --im4m "$IM4M_PATH" --output build/trustcache.img4
    RDSK_IMG4="build/ramdisk.img4"
    DTRE_IMG4="build/devicetree.img4"
    RTSC_IMG4="build/trustcache.img4"
    BOOT_ARGS="rd=md0 -v debug=0x10a wdt=-1"
fi

IREC_INFO=$(irecovery -q 2>/dev/null || true)
MODE=$(printf "%s\n" "$IREC_INFO" | grep "^MODE:" | cut -d':' -f2 | xargs || true)
IBFL=$(printf "%s\n" "$IREC_INFO" | grep "^IBFL:" | cut -d':' -f2 | xargs || true)
if [[ "$MODE" != "Recovery" || "$IBFL" == "0x3d" ]]; then
    echo "[!] IMG4 files are packed in build/, waiting for device in Stage-2 Recovery (IBFL=0x3c; current MODE='${MODE:-none}', IBFL='${IBFL:-none}')."
    echo "    Re-run ./scripts/pack_and_send.sh ${MODE_ARG:---diag} once Stage-2 Recovery is active."
    exit 0
fi

echo "[3/3] Initializing OLED framebuffer & uploading iOS 26.0.1 boot bundle (${MODE_ARG:-ramdisk})..."
# Note: boot-args are injected in-memory via /chosen/xnu-boot-args in PE_init_platform;
# never run 'saveenv' in Stage-2 iBoot-11001 so NOR NVRAM Adler32 / iOS 16.4 NVRAM remain untouched.

if [[ "$USE_DUALBOOT_SEP" -eq 1 ]]; then
    echo "  -> Fetching per-boot live-SNON TSS ticket & wrapping 18.7.12 Normal SEPI into XS26MTFW+XS26SEPI RAMDisk..."
    python3 scripts/fetch_im4m.py --live --out build/manifest_live_sep.im4m
    ipsw img4 create --im4p build/coproc_26_d321ap/sep-firmware.d321.RELEASE.im4p --im4m build/manifest_live_sep.im4m --output build/sep-firmware_live.img4
    python3 - "build/sep-firmware_live.img4" <<'PYEOF'
import struct, sys
with open("build/ramdisk_mtfw_dualboot.raw", "rb") as f:
    mt = f.read()
with open(sys.argv[1], "rb") as f:
    sepi = f.read()
if not (0x400000 <= len(sepi) <= 0x800000) or sepi[:1] != b"\x30":
    raise RuntimeError(f"Invalid live sep-firmware IMG4 payload ({len(sepi)} B)")
pad = (-len(mt)) & 0xF
bundle = mt + (b"\x00" * pad) + b"XS26SEPI" + struct.pack("<II", len(sepi), 0) + sepi
with open("build/ramdisk_mtfw_sep_dualboot.raw", "wb") as f:
    f.write(bundle)
print(f"[+] Built XS26MTFW+XS26SEPI bundle: total={len(bundle)} B (sepi_off=0x{len(mt)+pad:x}, sepi_len={len(sepi)} B)")
PYEOF
    ipsw img4 im4p create --type rdsk --compress none --output build/ramdisk_mtfw_sep_dualboot.im4p build/ramdisk_mtfw_sep_dualboot.raw
    ipsw img4 create --im4p build/ramdisk_mtfw_sep_dualboot.im4p --type rdsk --im4m "$IM4M_PATH" --output build/ramdisk_mtfw_sep_dualboot.img4
    RDSK_IMG4="build/ramdisk_mtfw_sep_dualboot.img4"
fi

if [[ -f build/applelogo.img4 ]]; then
    irecovery -f build/applelogo.img4
    printf "setpicture 0\nbgcolor 0 0 64\n/exit\n" | irecovery -s >/dev/null 2>&1 || {
        irecovery -c "setpicture 0"
        irecovery -c "bgcolor 0 0 64"
    }
fi

# Always stage a ramdisk image (full ramdisk in --diag/default, or 64 KB ramdisk_stub.img4 in --dualboot)
# so Stage-2 iBoot-11001 executes the proven ramdisk-armed bootx hardware handoff (PMU + ANS2 NVMe).
# Without rd=md0 in Dual-Boot xnu-boot-args, IOFindBSDRoot ignores RAMDisk and mounts /chosen/xnu-root-matching.
irecovery -f "$RDSK_IMG4"
irecovery -c ramdisk

irecovery -f "$DTRE_IMG4"
irecovery -c devicetree

FW_LIST=(
    "$RTSC_IMG4"
    build/coproc_26_d321ap/fw_sio.img4
    build/coproc_26_d321ap/fw_aop.img4
    build/coproc_26_d321ap/fw_gfx.img4
    build/coproc_26_d321ap/fw_mt.img4
    build/coproc_26_d321ap/fw_callan.img4
)

for fw in "${FW_LIST[@]}"; do
    if [[ -f "$fw" ]]; then
        echo "  -> staging firmware: $fw"
        irecovery -f "$fw"
        irecovery -c firmware
    fi
done

if [[ "$USE_DUALBOOT_SEP" -eq 1 ]]; then
    # Do NOT execute 'irecovery -c rsepfirmware' here: Stage-2 iBEC (18.7.12 iBoot-11881.140.96.700.4)
    # automatically configures and locks TZ0 (tz0-size-set / tz0-size = 0x0ac18000 on arm-io/sep/iop-sep-nub)
    # during bootx while leaving the physical A12 SEP in SEPROM (EP_BOOTSTRAP). During early userspace boot,
    # /sbin/launchd -> /usr/libexec/init_data_protection (seputil, AppleSEPUserClient Selector 6) loads the
    # TSS-signed D321AP 18.7.12 Normal SEP (sep-firmware.img4, 'sepi') from Preboot26/System26 into TZ0 and
    # boots full Normal OS SEPOS (sks, scrd, sse, xART) without triggering AppleSEPBooter status check 1 panic.
    echo "  -> leaving A12 SEP in SEPROM (TZ0 locked by iBEC) for userland seputil 18.7.12 Normal sepi boot..."
fi

irecovery -f build/kernelcache.img4
irecovery -c bootx

echo "[+] bootx sent! Watch the iPhone XS screen for Darwin Kernel Version 25.0.0 (-v)."
