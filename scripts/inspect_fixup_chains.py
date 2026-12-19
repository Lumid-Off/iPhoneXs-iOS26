#!/usr/bin/env python3
"""
Decodes DYLD_CHAINED_PTR_64_KERNEL_CACHE (pointer_format = 8) fixup chains
and out-of-kext ARM64 BL/B branch targets for the 12 XS-specific kexts
in xs_18_7_12.raw, giving a complete relocation blueprint for XNU 25 porting.
"""
import bisect
import struct
import sys
from collections import Counter

from inspect_kexts import XS_TARGET_KEXTS, parse_macho_header

KEY_NAMES = {0: "IA", 1: "IB", 2: "DA", 3: "DB"}


def decode_kc_ptr(val: int):
    target = val & 0x3FFFFFFF
    cache_level = (val >> 30) & 0x3
    diversity = (val >> 32) & 0xFFFF
    addr_div = (val >> 48) & 0x1
    key = (val >> 49) & 0x3
    nxt = (val >> 51) & 0xFFF
    is_auth = (val >> 63) & 0x1
    return {
        "target": target,
        "cache_level": cache_level,
        "diversity": diversity,
        "addr_div": addr_div,
        "key": KEY_NAMES[key],
        "next": nxt,
        "is_auth": is_auth,
    }


def build_address_owner_map(buf: bytes, top_meta: dict):
    """Maps every (start_va, end_va, bundle_id) across all MH_FILESET entries."""
    ranges = []
    for bid, (hdr_va, hdr_off) in top_meta["fileset"].items():
        kmeta = parse_macho_header(buf, hdr_off)
        for sname, (vmaddr, vmsize, fileoff, filesize, _) in kmeta["segments"].items():
            if sname == "__LINKEDIT" or vmsize == 0:
                continue
            ranges.append((vmaddr, vmaddr + vmsize, bid, sname, fileoff))
    ranges.sort(key=lambda x: x[0])
    starts = [r[0] for r in ranges]
    return ranges, starts


def find_owner(ranges, starts, va: int):
    idx = bisect.bisect_right(starts, va) - 1
    if idx >= 0:
        s, e, bid, sname, foff = ranges[idx]
        if s <= va < e:
            return bid, sname, va - s
    return "<unknown>", "?", 0


def collect_all_fixups(buf: bytes, top_meta: dict, kernel_base_va: int):
    """Walks every DYLD_CHAINED_PTR_64_KERNEL_CACHE chain in the container."""
    dataoff, _ = top_meta["chained"]
    _, starts_offset, _, _, _, _, _ = struct.unpack_from("<IIIIIII", buf, dataoff)
    starts_base = dataoff + starts_offset
    (seg_count,) = struct.unpack_from("<I", buf, starts_base)
    seg_offsets = struct.unpack_from(f"<{seg_count}I", buf, starts_base + 4)

    # Map segment index -> LC_SEGMENT_64 list order
    seg_list = []
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, pos)
        if cmd == 0x19:
            segname, vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<16sQQQQ", buf, pos + 8)
            seg_list.append((segname.split(b"\x00", 1)[0].decode(), vmaddr, fileoff))
        pos += cmdsize

    fixups = []  # (ptr_va, ptr_fileoff, target_va, info_dict)
    for seg_idx, soff in enumerate(seg_offsets):
        if soff == 0:
            continue
        sinfo_off = starts_base + soff
        sz, page_size, pointer_format, seg_offset, _, page_count = struct.unpack_from("<IHHQIH", buf, sinfo_off)
        if pointer_format != 8:
            raise RuntimeError(f"Unexpected pointer_format {pointer_format}")
        page_starts = struct.unpack_from(f"<{page_count}H", buf, sinfo_off + 22)
        _, seg_vmaddr, seg_fileoff = seg_list[seg_idx]

        for page_idx, pstart in enumerate(page_starts):
            if pstart == 0xFFFF:
                continue
            cur_off_in_seg = page_idx * page_size + pstart
            while True:
                foff = seg_fileoff + cur_off_in_seg
                va = kernel_base_va + seg_offset + cur_off_in_seg
                (raw_val,) = struct.unpack_from("<Q", buf, foff)
                info = decode_kc_ptr(raw_val)
                target_va = kernel_base_va + info["target"]
                fixups.append((va, foff, target_va, info))
                if info["next"] == 0:
                    break
                cur_off_in_seg += info["next"] * 4
    fixups.sort(key=lambda x: x[0])
    return fixups


def main():
    xs_path = sys.argv[1]
    with open(xs_path, "rb") as f:
        buf = f.read()

    top_meta = parse_macho_header(buf, 0)
    kernel_base_va = top_meta["segments"]["__TEXT"][0]
    ranges, starts = build_address_owner_map(buf, top_meta)
    all_fixups = collect_all_fixups(buf, top_meta, kernel_base_va)
    fixup_vas = [x[0] for x in all_fixups]

    print(f"Kernel Base VA: 0x{kernel_base_va:x} | Total container chained pointers: {len(all_fixups)}")

    for k in XS_TARGET_KEXTS:
        hdr_va, hdr_off = top_meta["fileset"][k]
        kmeta = parse_macho_header(buf, hdr_off)

        internal_fixups = 0
        external_fixups = []
        ext_branch_targets = set()

        for sname, (vmaddr, vmsize, fileoff, filesize, _) in kmeta["segments"].items():
            if sname == "__LINKEDIT" or vmsize == 0:
                continue
            lo = bisect.bisect_left(fixup_vas, vmaddr)
            hi = bisect.bisect_left(fixup_vas, vmaddr + vmsize)
            for ptr_va, ptr_foff, target_va, info in all_fixups[lo:hi]:
                owner_bid, owner_seg, _ = find_owner(ranges, starts, target_va)
                if owner_bid == k:
                    internal_fixups += 1
                else:
                    external_fixups.append((ptr_va, target_va, owner_bid, owner_seg, info))

            # Scan __TEXT_EXEC for direct BL / B out of this kext
            if sname == "__TEXT_EXEC":
                for off in range(0, filesize, 4):
                    (insn,) = struct.unpack_from("<I", buf, fileoff + off)
                    op6 = insn >> 26
                    if op6 in (0b100101, 0b000101):  # BL or B
                        imm26 = insn & 0x3FFFFFF
                        if imm26 & (1 << 25):
                            imm26 -= 1 << 26
                        pc_va = vmaddr + off
                        dst_va = pc_va + imm26 * 4
                        if not (vmaddr <= dst_va < vmaddr + vmsize):
                            owner_bid, owner_seg, _ = find_owner(ranges, starts, dst_va)
                            ext_branch_targets.add((dst_va, owner_bid, owner_seg))

        unique_ext_ptrs = {(tva, obid, inf["is_auth"], inf["key"], inf["diversity"]) for _, tva, obid, _, inf in external_fixups}
        by_owner = Counter(obid for _, _, obid, _, _ in external_fixups)
        by_branch_owner = Counter(obid for _, obid, _ in ext_branch_targets)

        print(f"\n* {k}")
        print(f"  Internal pointers: {internal_fixups:4d} | External chained ptrs: {len(external_fixups):4d} ({len(unique_ext_ptrs)} unique targets)")
        print(f"  External BL/B unique function calls: {len(ext_branch_targets):3d} -> {dict(by_branch_owner)}")
        print(f"  External ptr target owners:          {dict(by_owner)}")


if __name__ == "__main__":
    main()
