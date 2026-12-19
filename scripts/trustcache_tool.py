#!/usr/bin/env python3
"""
Static TrustCache v1/v2 Reader, Mach-O CodeDirectory Hash Extractor, and Merger.
Builds sorted Version-1 static hash tables (.raw / .im4p / .img4) for Darwin 25
ramdisk and multi-volume bring-up.
"""
import argparse
import hashlib
import os
import struct
import subprocess
import tempfile

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
LC_CODE_SIGNATURE = 0x1D

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CS_HASHTYPE_SHA256 = 2


def extract_im4p_payload(path: str) -> bytes:
    with open(path, "rb") as f:
        head = f.read(16)
    # Raw TrustCache starts with little-endian uint32 version (1 or 2)
    ver = struct.unpack_from("<I", head, 0)[0] if len(head) >= 4 else 0
    if ver in (1, 2) and b"IM4P" not in head:
        with open(path, "rb") as f:
            return f.read()
    with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as tf:
        tmp_out = tf.name
    try:
        subprocess.run(
            ["ipsw", "img4", "im4p", "extract", "--output", tmp_out, path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(tmp_out, "rb") as f:
            return f.read()
    finally:
        if os.path.exists(tmp_out):
            os.remove(tmp_out)


def parse_trustcache(buf: bytes) -> dict:
    if len(buf) < 24:
        raise ValueError(f"Buffer too small for header: {len(buf)} bytes")
    ver = struct.unpack_from("<I", buf, 0)[0]
    uuid_bytes = buf[4:20]
    cnt = struct.unpack_from("<I", buf, 20)[0]
    if ver == 1:
        rec_sz = 22
    elif ver == 2:
        rec_sz = 24
    else:
        raise ValueError(f"Unsupported TrustCache version: {ver}")

    expected = 24 + cnt * rec_sz
    if len(buf) != expected:
        raise ValueError(f"Length mismatch for v{ver}: got {len(buf)}, expected {expected}")

    entries = {}
    for i in range(cnt):
        off = 24 + i * rec_sz
        cdh = buf[off : off + 20]
        htype = buf[off + 20]
        flags = buf[off + 21]
        cat = struct.unpack_from("<H", buf, off + 22)[0] if ver == 2 else 0
        entries[cdh] = (htype, flags, cat)
    return {"version": ver, "uuid": uuid_bytes, "count": cnt, "entries": entries}


def _cdhash_from_slice(buf: bytes, slice_off: int, slice_len: int) -> bytes:
    magic, _, _, _, ncmds, _ = struct.unpack_from("<IIIIII", buf, slice_off)
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected MH_MAGIC_64 at 0x{slice_off:x}, got 0x{magic:08x}")
    pos = slice_off + 32
    cs_off = cs_sz = 0
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, pos)
        if cmd == LC_CODE_SIGNATURE:
            cs_off, cs_sz = struct.unpack_from("<II", buf, pos + 8)
            break
        pos += csz
    if cs_off == 0 or cs_sz == 0:
        raise ValueError("Mach-O lacks LC_CODE_SIGNATURE")

    sb_base = slice_off + cs_off
    sb_magic, sb_len, sb_cnt = struct.unpack_from(">III", buf, sb_base)
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise ValueError(f"Bad CS_SuperBlob magic 0x{sb_magic:08x}")

    best_cd = None
    for i in range(sb_cnt):
        slot_type, blob_off = struct.unpack_from(">II", buf, sb_base + 12 + i * 8)
        bpos = sb_base + blob_off
        bmagic, blen = struct.unpack_from(">II", buf, bpos)
        if bmagic != CSMAGIC_CODEDIRECTORY:
            continue
        htype = buf[bpos + 36]
        cd_blob = buf[bpos : bpos + blen]
        if htype == CS_HASHTYPE_SHA256:
            best_cd = cd_blob
            if slot_type == 0:
                break
        elif best_cd is None:
            best_cd = cd_blob

    if best_cd is None:
        raise ValueError("No CS_CodeDirectory found in LC_CODE_SIGNATURE")
    return hashlib.sha256(best_cd).digest()[:20]


def compute_macho_cdhash(path: str) -> bytes:
    with open(path, "rb") as f:
        buf = f.read()
    if len(buf) < 32:
        raise ValueError(f"{path}: file too small")
    m_be = struct.unpack_from(">I", buf, 0)[0]
    m_le = struct.unpack_from("<I", buf, 0)[0]
    if m_le == MH_MAGIC_64:
        return _cdhash_from_slice(buf, 0, len(buf))
    if m_be == FAT_MAGIC:
        nfat = struct.unpack_from(">I", buf, 4)[0]
        chosen = None
        for i in range(nfat):
            cputype, cpusubtype, off, sz, _ = struct.unpack_from(">IIIII", buf, 8 + i * 20)
            if cputype == 0x0100000C:  # CPU_TYPE_ARM64
                chosen = (off, sz)
                if (cpusubtype & 0xFF) == 2:  # CPU_SUBTYPE_ARM64E
                    break
        if chosen is None:
            raise ValueError(f"{path}: no ARM64 slice in FAT binary")
        return _cdhash_from_slice(buf, chosen[0], chosen[1])
    raise ValueError(f"{path}: unrecognized Mach-O magic")


def build_v1_trustcache(merged_entries: dict, uuid_bytes: bytes = None) -> bytes:
    sorted_items = sorted(merged_entries.items(), key=lambda kv: kv[0])
    for i in range(len(sorted_items) - 1):
        if not (sorted_items[i][0] < sorted_items[i + 1][0]):
            raise AssertionError("Non-monotonic CDHash ordering detected")

    body = bytearray()
    for cdh, val in sorted_items:
        htype, flags = val[0], val[1]
        if len(cdh) != 20:
            raise AssertionError(f"Invalid CDHash length {len(cdh)}")
        body += cdh + struct.pack("<BB", htype, flags)

    if uuid_bytes is None:
        uuid_bytes = hashlib.sha256(bytes(body)).digest()[:16]
    hdr = struct.pack("<I16sI", 1, uuid_bytes, len(sorted_items))
    out = hdr + bytes(body)
    expected = 24 + len(sorted_items) * 22
    if len(out) != expected:
        raise AssertionError(f"Serialized size mismatch: {len(out)} != {expected}")
    return out


def build_v2_trustcache(merged_entries: dict, uuid_bytes: bytes = None) -> bytes:
    sorted_items = sorted(merged_entries.items(), key=lambda kv: kv[0])
    for i in range(len(sorted_items) - 1):
        if not (sorted_items[i][0] < sorted_items[i + 1][0]):
            raise AssertionError("Non-monotonic CDHash ordering detected")

    body = bytearray()
    for cdh, val in sorted_items:
        htype, flags = val[0], val[1]
        cat = val[2] if len(val) >= 3 else 0
        if len(cdh) != 20:
            raise AssertionError(f"Invalid CDHash length {len(cdh)}")
        body += cdh + struct.pack("<BBH", htype, flags, cat)

    if uuid_bytes is None:
        uuid_bytes = hashlib.sha256(bytes(body)).digest()[:16]
    hdr = struct.pack("<I16sI", 2, uuid_bytes, len(sorted_items))
    out = hdr + bytes(body)
    expected = 24 + len(sorted_items) * 24
    if len(out) != expected:
        raise AssertionError(f"Serialized size mismatch: {len(out)} != {expected}")
    return out


def pack_trustcache_outputs(raw_bytes: bytes, out_raw: str, out_im4p: str = None, out_img4: str = None, im4m: str = None):
    os.makedirs(os.path.dirname(os.path.abspath(out_raw)), exist_ok=True)
    with open(out_raw, "wb") as f:
        f.write(raw_bytes)
    if out_im4p:
        subprocess.run(
            ["ipsw", "img4", "im4p", "create", "--type", "rtsc", "--compress", "none", "--output", out_im4p, out_raw],
            check=True,
        )
    if out_img4:
        if not out_im4p:
            raise ValueError("out_im4p required when building out_img4")
        if not im4m:
            im4m = "build/manifest_live.im4m" if os.path.exists("build/manifest_live.im4m") else "build/manifest.im4m"
        subprocess.run(
            ["ipsw", "img4", "create", "--im4p", out_im4p, "--type", "rtsc", "--im4m", im4m, "--output", out_img4],
            check=True,
        )


def main():
    ap = argparse.ArgumentParser(description="Merge v1/v2 TrustCaches and Mach-O CDHashes into a sorted v1 or v2 TrustCache.")
    ap.add_argument("--tc", action="append", default=[], help="Input TrustCache (.raw or .im4p)")
    ap.add_argument("--macho", action="append", default=[], help="Mach-O binary whose SHA-256 CDHash to insert")
    ap.add_argument("--cdhash", action="append", default=[], help="Explicit 40-hex-char SHA-256 CDHash to insert")
    ap.add_argument("--flags", type=int, default=0, help="Flags byte for newly added --macho/--cdhash entries (default 0)")
    ap.add_argument("--category", type=int, default=0, help="Constraint category uint16 for newly added --macho/--cdhash entries (default 0)")
    ap.add_argument("--version", type=int, choices=(1, 2), default=2, help="Output TrustCache format version (default 2 to preserve Launch Constraints)")
    ap.add_argument("--out-raw", required=True, help="Output raw TrustCache path")
    ap.add_argument("--out-im4p", help="Output uncompressed rtsc IM4P path")
    ap.add_argument("--out-img4", help="Output IMG4 path")
    ap.add_argument("--im4m", help="IM4M manifest path for IMG4 creation")
    args = ap.parse_args()

    merged = {}
    for tc_path in args.tc:
        raw = extract_im4p_payload(tc_path)
        parsed = parse_trustcache(raw)
        print(f"  [+] Loaded {tc_path}: v{parsed['version']}, {parsed['count']} entries")
        for cdh, (htype, fl, cat) in parsed["entries"].items():
            prev_ht, prev_fl, prev_cat = merged.get(cdh, (htype, 0, 0))
            merged[cdh] = (htype or prev_ht, prev_fl | fl, cat if cat != 0 else prev_cat)

    for mpath in args.macho:
        cdh = compute_macho_cdhash(mpath)
        prev_ht, prev_fl, prev_cat = merged.get(cdh, (CS_HASHTYPE_SHA256, 0, 0))
        merged[cdh] = (CS_HASHTYPE_SHA256, prev_fl | args.flags, args.category if args.category != 0 else prev_cat)
        print(f"  [+] Added Mach-O {mpath}: cdhash={cdh.hex()} flags=0x{merged[cdh][1]:02x} cat={merged[cdh][2]}")

    for ch_hex in args.cdhash:
        cdh = bytes.fromhex(ch_hex)
        if len(cdh) != 20:
            raise ValueError(f"Expected 20-byte CDHash hex, got {ch_hex}")
        prev_ht, prev_fl, prev_cat = merged.get(cdh, (CS_HASHTYPE_SHA256, 0, 0))
        merged[cdh] = (CS_HASHTYPE_SHA256, prev_fl | args.flags, args.category if args.category != 0 else prev_cat)
        print(f"  [+] Added explicit CDHash {cdh.hex()} flags=0x{merged[cdh][1]:02x} cat={merged[cdh][2]}")

    out_bytes = build_v2_trustcache(merged) if args.version == 2 else build_v1_trustcache(merged)
    pack_trustcache_outputs(out_bytes, args.out_raw, args.out_im4p, args.out_img4, args.im4m)
    print(f"[OK] Wrote v{args.version} TrustCache ({len(merged)} unique sorted entries, {len(out_bytes)} bytes) -> {args.out_raw}")


if __name__ == "__main__":
    main()
