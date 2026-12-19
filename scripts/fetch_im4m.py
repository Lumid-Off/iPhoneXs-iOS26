#!/usr/bin/env python3
"""
Fetches a valid personal ApImg4Ticket (IM4M) from Apple's TSS server for the
connected iPhone XS (iPhone11,2 / D321AP) using the signed 18.7.12 BuildManifest.
Supports --live to read per-boot ECID, NONC (ApNonce), and SNON (SepNonce) from
Stage-2 iBEC via irecovery -q so physical A12 SEPROM accepts sep-firmware.img4.
"""
import argparse
import os
import plistlib
import subprocess
import urllib.request
import uuid
from typing import Optional, Tuple


def query_irecovery_live() -> Tuple[Optional[int], Optional[bytes], Optional[bytes]]:
    ecid = None
    ap_nonce = None
    sep_nonce = None
    try:
        out = subprocess.check_output(["irecovery", "-q"], stderr=subprocess.DEVNULL).decode()
        for line in out.splitlines():
            if line.startswith("ECID:"):
                ecid = int(line.split(":", 1)[1].strip(), 0)
            elif line.startswith("NONC:"):
                hx = line.split(":", 1)[1].strip()
                if hx:
                    ap_nonce = bytes.fromhex(hx)
            elif line.startswith("SNON:"):
                hx = line.split(":", 1)[1].strip()
                if hx:
                    sep_nonce = bytes.fromhex(hx)
    except Exception:
        pass
    return ecid, ap_nonce, sep_nonce


def detect_ecid() -> int:
    # Try normal booted mode via ideviceinfo
    try:
        out = subprocess.check_output(["ideviceinfo", "-k", "UniqueChipID"], stderr=subprocess.DEVNULL).decode().strip()
        if out:
            return int(out, 0)
    except Exception:
        pass
    ecid, _, _ = query_irecovery_live()
    if ecid is not None:
        return ecid
    raise RuntimeError("Could not auto-detect ECID over USB (plug in the iPhone XS or pass --ecid 0x...)")


def fetch_im4m(
    ecid: int,
    manifest_path: str,
    out_path: str,
    ap_nonce: Optional[bytes] = None,
    sep_nonce: Optional[bytes] = None,
):
    with open(manifest_path, "rb") as f:
        bm = plistlib.load(f)

    target_id = None
    for ident in bm["BuildIdentities"]:
        info = ident.get("Info", {})
        if info.get("DeviceClass", "").lower() == "d321ap" and info.get("RestoreBehavior") == "Erase":
            target_id = ident
            break
    if not target_id:
        raise RuntimeError("d321ap Erase BuildIdentity not found in BuildManifest")

    ap_nonce_bytes = ap_nonce if ap_nonce is not None else (b"\x00" * 32)
    sep_nonce_bytes = sep_nonce if sep_nonce is not None else (b"\x00" * 20)
    if len(sep_nonce_bytes) != 20:
        raise RuntimeError(f"Expected 20-byte A12 SepNonce, got {len(sep_nonce_bytes)} bytes")

    req_dict = {
        "@ApImg4Ticket": True,
        "@BBTicket": False,
        "@HostPlatformInfo": "mac",
        "@VersionInfo": "libauthinstall-1033.0.2",
        "@UUID": str(uuid.uuid4()).upper(),
        "ApBoardID": int(target_id["ApBoardID"], 0),
        "ApChipID": int(target_id["ApChipID"], 0),
        "ApECID": ecid,
        "ApNonce": ap_nonce_bytes,
        "ApProductionMode": True,
        "ApSecurityDomain": int(target_id["ApSecurityDomain"], 0),
        "ApSecurityMode": True,
        "SepNonce": sep_nonce_bytes,
        "UniqueBuildID": target_id["UniqueBuildID"],
    }

    skip_prefixes = ("Baseband", "SE,", "Yonkers,", "Savage,", "Cryptex1,", "eUICC,", "Rap,", "Baobab,")
    cond_ctx = {
        "ApRawProductionMode": True,
        "ApCurrentProductionMode": True,
        "ApRawSecurityMode": True,
        "ApRequiresImage4": True,
    }
    for comp_name, comp_val in target_id["Manifest"].items():
        if not isinstance(comp_val, dict) or any(comp_name.startswith(p) for p in skip_prefixes):
            continue
        cinfo = comp_val.get("Info", {})
        if not cinfo.get("Personalize", True) or cinfo.get("IsFTAB", False):
            continue
        entry = {}
        for k in ("Digest", "Trusted", "BuildString", "PartialDigest"):
            if k in comp_val:
                entry[k] = comp_val[k]
        for rule in cinfo.get("RestoreRequestRules", []):
            conds = rule.get("Conditions", {})
            if all(cond_ctx.get(ck) == cv for ck, cv in conds.items()):
                entry.update(rule.get("Actions", {}))
        req_dict[comp_name] = entry

    xml_body = plistlib.dumps(req_dict, fmt=plistlib.FMT_XML)
    http_req = urllib.request.Request(
        "http://gs.apple.com/TSS/controller?action=2",
        data=xml_body,
        headers={"Content-Type": "text/xml; charset=utf-8", "User-Agent": "InetURL/1.0"},
    )
    with urllib.request.urlopen(http_req, timeout=30) as resp:
        raw_resp = resp.read().decode("utf-8", "replace")

    if "STATUS=0" not in raw_resp:
        raise RuntimeError(f"TSS rejected request: {raw_resp[:300]}")

    plist_start = raw_resp.find("<?xml")
    tss_plist = plistlib.loads(raw_resp[plist_start:].encode("utf-8"))
    im4m = tss_plist["ApImg4Ticket"]
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(im4m)
    print(
        f"[+] Saved ApImg4Ticket (IM4M) for ECID 0x{ecid:X} "
        f"(NONC={ap_nonce_bytes.hex()[:16]}..., SNON={sep_nonce_bytes.hex()}) -> {out_path} ({len(im4m)} bytes)"
    )


def main():
    ap = argparse.ArgumentParser(description="Fetch personal D321AP 18.7.12 ApImg4Ticket (IM4M) from Apple TSS")
    ap.add_argument("ecid_pos", nargs="?", help="Optional positional ECID (e.g. 0x0011223344556677)")
    ap.add_argument("--ecid", help="Device ECID (hex or decimal)")
    ap.add_argument("--apnonce", help="ApNonce (NONC) hex string")
    ap.add_argument("--sepnonce", help="SepNonce (SNON) 40-char hex string")
    ap.add_argument("--live", action="store_true", help="Read live ECID, NONC, and SNON via irecovery -q")
    ap.add_argument("--manifest", default="manifests/BuildManifest_xs_18_7_12.plist", help="BuildManifest.plist path")
    ap.add_argument("--out", default="build/manifest.im4m", help="Output IM4M path")
    args = ap.parse_args()

    live_ecid, live_nonc, live_snon = (None, None, None)
    if args.live:
        live_ecid, live_nonc, live_snon = query_irecovery_live()
        if live_ecid is None:
            raise RuntimeError("--live requested, but irecovery -q did not report ECID")
        if not live_snon or live_snon == (b"\x00" * len(live_snon)):
            raise RuntimeError(f"--live requested, but irecovery -q reported invalid/zero SNON: {live_snon!r}")

    if args.ecid:
        ecid_val = int(args.ecid, 0)
    elif args.ecid_pos:
        ecid_val = int(args.ecid_pos, 0)
    elif live_ecid is not None:
        ecid_val = live_ecid
    else:
        ecid_val = detect_ecid()

    ap_nonce = bytes.fromhex(args.apnonce) if args.apnonce else live_nonc
    sep_nonce = bytes.fromhex(args.sepnonce) if args.sepnonce else live_snon
    fetch_im4m(ecid_val, args.manifest, args.out, ap_nonce=ap_nonce, sep_nonce=sep_nonce)


if __name__ == "__main__":
    main()
