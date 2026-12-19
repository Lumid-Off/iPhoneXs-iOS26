#!/usr/bin/env python3
"""
Stages and verifies the complete D321AP + Darwin 25 (26.0.1 / 23A355)
coprocessor + SEP firmware bundle (.im4p + .img4) into build/coproc_26_d321ap/ via HTTP
Range partial extraction (pzip.RemoteZip).

Sources:
  - A12 SoC Darwin 25 coprocessors (iPad11,2 26.0.1 / 23A355):
      GFX (armfw_g11p.im4p), SIO (SmartIOFirmware_ASCv2.im4p),
      ANE (h11_ane_fw_quin.im4p), AVE (AppleAVE2FW_H11.im4p)
  - D321AP board-specific peripherals & SEP (iPhone11,2 18.7.12 / 22H390):
      AOP (aopfw-iphone11aop.RELEASE.im4p), Multitouch (D321_Multitouch.im4p),
      AudioCodec (D321_CallanFirmware.im4p), HapticAssets (D321_HapticAssets.im4p),
      ISP (adc-petra-d3x.im4p), WirelessPower (WirelessPower.iphone11.im4p),
      SEP (sep-firmware.d321.RELEASE.im4p -> sepi fw_sep.img4 + rsep rsep.img4)
"""
import hashlib
import os
import shutil
import subprocess

from pzip import RemoteZip

URL_M5_26 = (
    "https://updates.cdn-apple.com/2025FallFCS/fullrestores/093-44453/"
    "A327B452-6012-47D2-B0B4-B0C75682667D/iPad_Spring_2019_26.0.1_23A355_Restore.ipsw"
)
URL_XS_18 = (
    "https://updates.cdn-apple.com/2026WinterFCS/"
    "6cd704b1-a653-4be2-a909-507c6058dcbb/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw"
)

OUT_DIR = "build/coproc_26_d321ap"

EXPECTED_D321_SEPI_SHA384 = (
    "8225e069dc4b3bf06f7f7f6c305f2a72146f135b3d1b73884cd59bd53209858b"
    "a9245680ab34e7d869f4d5198717d3b4"
)
EXPECTED_D321_RSEP_SHA384 = (
    "7d28c2790ffac76c9dd13bc276b0cf0b42d8c00ce6f0f98445351ccd6bed87ae"
    "ff4d6986f3abfad5b635e4d4d8c305f8"
)

# (source_tag, zip_entry_path, local_cache_hint_or_None, expected_fourcc, short_img4_name)
COPROC_SPECS = [
    ("m5_26", "Firmware/agx/armfw_g11p.im4p", "build/fw_gfx_26.im4p", "gfxf", "fw_gfx.img4"),
    ("m5_26", "Firmware/SmartIOFirmware_ASCv2.im4p", "build/fw_sio_26.im4p", "siof", "fw_sio.img4"),
    ("m5_26", "Firmware/ane/h11_ane_fw_quin.im4p", None, "anef", "fw_ane.img4"),
    ("m5_26", "Firmware/ave/AppleAVE2FW_H11.im4p", None, "avef", "fw_ave.img4"),
    ("xs_18", "Firmware/AOP/aopfw-iphone11aop.RELEASE.im4p", "build/fw_aop_xs.im4p", "aopf", "fw_aop.img4"),
    ("xs_18", "Firmware/D321_Multitouch.im4p", "build/fw_mt_xs.im4p", "mtfw", "fw_mt.img4"),
    ("xs_18", "Firmware/D321_CallanFirmware.im4p", "build/fw_callan_xs.im4p", "acfw", "fw_callan.img4"),
    ("xs_18", "Firmware/D321_HapticAssets.im4p", None, "hpas", "fw_haptics.img4"),
    ("xs_18", "Firmware/isp_bni/adc-petra-d3x.im4p", None, "ispf", "fw_isp.img4"),
    ("xs_18", "Firmware/WirelessPower/WirelessPower.iphone11.im4p", None, "wchf", "fw_wch.img4"),
    ("xs_18", "Firmware/all_flash/sep-firmware.d321.RELEASE.im4p", None, "sepi", "fw_sep.img4"),
]


def verify_im4p_tag(path: str) -> str:
    res = subprocess.run(["ipsw", "img4", "im4p", "info", path], capture_output=True, text=True, check=True)
    for line in res.stdout.splitlines():
        if "Type:" in line:
            return line.split("Type:", 1)[1].strip()
    raise RuntimeError(f"Could not parse IM4P Type from {path}")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    im4m = "build/manifest_live.im4m" if os.path.exists("build/manifest_live.im4m") else "build/manifest.im4m"
    rz_cache = {}

    for src_tag, zip_entry, local_hint, expected_type, img4_name in COPROC_SPECS:
        out_name = os.path.basename(zip_entry)
        dst_path = os.path.join(OUT_DIR, out_name)
        img4_path = os.path.join(OUT_DIR, img4_name)

        if not os.path.exists(dst_path):
            if local_hint and os.path.exists(local_hint):
                shutil.copyfile(local_hint, dst_path)
            else:
                if src_tag not in rz_cache:
                    url = URL_M5_26 if src_tag == "m5_26" else URL_XS_18
                    rz_cache[src_tag] = RemoteZip(url)
                rz_cache[src_tag].extract(zip_entry, dst_path)

        actual_type = verify_im4p_tag(dst_path)
        if actual_type != expected_type:
            raise AssertionError(f"{out_name}: fourcc mismatch {actual_type} != {expected_type}")

        subprocess.run(
            ["ipsw", "img4", "create", "--im4p", dst_path, "--type", expected_type, "--im4m", im4m, "--output", img4_path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        sz = os.path.getsize(dst_path)
        print(f"  [OK] {out_name:36s} -> {img4_name:16s} | fourcc={actual_type} | {sz:9d} B")

    # Build TSS-matching RestoreSEP (rsep) IM4P & IMG4 from sep-firmware.d321.RELEASE.im4p
    sepi_im4p = os.path.join(OUT_DIR, "sep-firmware.d321.RELEASE.im4p")
    sepi_raw = bytearray(open(sepi_im4p, "rb").read())
    sepi_sha = hashlib.sha384(sepi_raw).hexdigest()
    if sepi_sha != EXPECTED_D321_SEPI_SHA384:
        raise AssertionError(f"sepi SHA-384 mismatch: {sepi_sha} != {EXPECTED_D321_SEPI_SHA384}")

    tag_off = sepi_raw.find(b"\x16\x04sepi")
    if tag_off < 0 or tag_off > 32:
        raise AssertionError(f"Could not locate ASN.1 IA5String 'sepi' tag in {sepi_im4p}")
    rsep_raw = bytearray(sepi_raw)
    rsep_raw[tag_off + 2 : tag_off + 6] = b"rsep"
    rsep_sha = hashlib.sha384(rsep_raw).hexdigest()
    if rsep_sha != EXPECTED_D321_RSEP_SHA384:
        raise AssertionError(f"rsep SHA-384 mismatch: {rsep_sha} != {EXPECTED_D321_RSEP_SHA384}")

    rsep_im4p = os.path.join(OUT_DIR, "sep-firmware.d321.rsep.im4p")
    rsep_img4 = os.path.join(OUT_DIR, "rsep.img4")
    with open(rsep_im4p, "wb") as f:
        f.write(rsep_raw)
    if verify_im4p_tag(rsep_im4p) != "rsep":
        raise AssertionError("rsep IM4P fourcc verification failed")
    subprocess.run(
        ["ipsw", "img4", "create", "--im4p", rsep_im4p, "--type", "rsep", "--im4m", im4m, "--output", rsep_img4],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    shutil.copyfile(rsep_img4, "build/rsep.img4")
    shutil.copyfile(os.path.join(OUT_DIR, "fw_sep.img4"), "build/sep-firmware.img4")
    print(f"  [OK] {'sep-firmware.d321.rsep.im4p':36s} -> {'rsep.img4':16s} | fourcc=rsep | {len(rsep_raw):9d} B (TSS DGST verified)")
    print(f"[+] Staged & packed all {len(COPROC_SPECS) + 1} D321AP + Darwin 25 coprocessor/SEP firmwares in {OUT_DIR}/")


if __name__ == "__main__":
    main()
