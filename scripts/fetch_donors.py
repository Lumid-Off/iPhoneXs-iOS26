#!/usr/bin/env python3
"""
Fetches and extracts the required donor Kernelcaches, DeviceTrees, BuildManifest,
AppleLogo, Restore Ramdisk, and Static TrustCache directly via HTTP Range requests
from Apple's official CDN IPSWs (without downloading full 8+ GB IPSW archives).

Donors (exact build match 26.0.1 / 23A355 + D321AP 18.7.12 / 22H390):
  1. iPad mini 5 Cellular (iPad11,2 / J211AP) — iOS 26.0.1 (23A355)
     Base T8020 Darwin 25.0.0 kernelcache, J211AP DeviceTree, restore ramdisk & trustcache
  2. iPhone 11 Pro (iPhone12,3 / D421AP) — iOS 26.0.1 (23A355)
     Native 23A355 D321AP-compatible display/PMU/audio/IDV kext donor
  3. iPhone XS (iPhone11,2 / D321AP) — iOS 18.7.12 (22H390)
     D321AP DeviceTree, BuildManifest, AppleLogo & remaining 7 D321AP hardware kexts
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pzip import RemoteZip

URL_M5_26 = (
    "https://updates.cdn-apple.com/2025FallFCS/fullrestores/093-44453/"
    "A327B452-6012-47D2-B0B4-B0C75682667D/iPad_Spring_2019_26.0.1_23A355_Restore.ipsw"
)
URL_P11_26 = (
    "https://updates.cdn-apple.com/2025FallFCS/fullrestores/093-44804/"
    "921E3C8D-1CE1-4C74-899F-2829E5C29E9D/iPhone12,3,iPhone12,5_26.0.1_23A355_Restore.ipsw"
)
URL_XS_18 = (
    "https://updates.cdn-apple.com/2026WinterFCS/"
    "6cd704b1-a653-4be2-a909-507c6058dcbb/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw"
)


def extract_im4p_to_raw(im4p_path: str, raw_out: str):
    os.makedirs(os.path.dirname(os.path.abspath(raw_out)), exist_ok=True)
    subprocess.run(
        ["ipsw", "img4", "im4p", "extract", "--output", raw_out, im4p_path],
        check=True,
    )


def main():
    for d in ("manifests", "kernels", "devicetrees", "build"):
        os.makedirs(d, exist_ok=True)

    print("[1/3] Connecting via HTTP Range to iPhone XS 18.7.12 (22H390) IPSW...")
    rz_xs = RemoteZip(URL_XS_18)
    if not os.path.exists("manifests/BuildManifest_xs_18_7_12.plist"):
        rz_xs.extract("BuildManifest.plist", "manifests/BuildManifest_xs_18_7_12.plist")
    if not os.path.exists("kernels/xs_18_7_12.raw"):
        rz_xs.extract("kernelcache.release.iphone11", "build/kc_xs_18.im4p")
        extract_im4p_to_raw("build/kc_xs_18.im4p", "kernels/xs_18_7_12.raw")
    if not os.path.exists("devicetrees/xs_18_7_12_d321ap.raw"):
        rz_xs.extract("Firmware/all_flash/DeviceTree.d321ap.im4p", "build/dt_xs_18.im4p")
        extract_im4p_to_raw("build/dt_xs_18.im4p", "devicetrees/xs_18_7_12_d321ap.raw")
    if not os.path.exists("build/applelogo_xs.im4p"):
        logo_entries = [e for e in rz_xs.entries if "applelogo" in e.lower() and e.endswith(".im4p")]
        if logo_entries:
            rz_xs.extract(sorted(logo_entries)[0], "build/applelogo_xs.im4p")

    print("[2/3] Connecting via HTTP Range to iPad mini 5 26.0.1 (23A355) IPSW...")
    rz_m5 = RemoteZip(URL_M5_26)
    if not os.path.exists("kernels/mini5_26_0_1.raw"):
        rz_m5.extract("kernelcache.release.ipad11", "build/kc_m5_26.im4p")
        extract_im4p_to_raw("build/kc_m5_26.im4p", "kernels/mini5_26_0_1.raw")
    if not os.path.exists("devicetrees/mini5_26_0_1_j211ap.raw"):
        rz_m5.extract("Firmware/all_flash/DeviceTree.j211ap.im4p", "build/dt_m5_26.im4p")
        extract_im4p_to_raw("build/dt_m5_26.im4p", "devicetrees/mini5_26_0_1_j211ap.raw")
    if not os.path.exists("build/ramdisk_26.im4p"):
        rz_m5.extract("043-93777-010.dmg", "build/ramdisk_26.im4p")
    if not os.path.exists("build/trustcache_26.im4p"):
        rz_m5.extract("Firmware/043-93777-010.dmg.trustcache", "build/trustcache_26.im4p")

    print("[3/3] Connecting via HTTP Range to iPhone 11 Pro 26.0.1 (23A355) IPSW...")
    rz_p11 = RemoteZip(URL_P11_26)
    if not os.path.exists("kernels/ip11pro_26_0_1.raw"):
        rz_p11.extract("kernelcache.release.iphone12b", "build/kc_p11_26.im4p")
        extract_im4p_to_raw("build/kc_p11_26.im4p", "kernels/ip11pro_26_0_1.raw")

    print("[+] All donor kernels, DeviceTrees, BuildManifest, ramdisk, and trustcache extracted!")


if __name__ == "__main__":
    main()
