#!/usr/bin/env python3
"""
arm64e MH_FILESET Kernel Kext Relinker & Injector (iOS 26.0.1 / XNU 25 for iPhone XS D321AP).

Ports all 13 iPhone XS (D321AP) hardware kexts into `mini5_26_0_1.raw`:
  - 6 native Darwin 25.0.0 (26.0.1 / 23A355) arm64e kexts from `ip11pro_26_0_1.raw`:
      AppleSummitLCD, AppleFAN53740, AppleAcornDisplayPMU, AppleEmbeddedTouchEEPROM,
      AppleCS35L27Amp, AppleIDV
  - 7 D321AP-specific arm64e kexts from `xs_18_7_12.raw` (100% verified ancestor ABI):
      AppleCS42L75Audio, AppleEmbeddedAudioResourceManager, AppleHapticsSupportCallan,
      AppleC26Charger, AppleIDBusCharger, AppleSMCWirelessCharger, AppleAD5860

Key guarantees:
  1. Zero-shift in-place cavity harvesting from 20 unused iPad-only kexts (DATA_EXT = 0).
  2. 4 KB page-phase preservation `(new_va & 0xFFF) == (old_va & 0xFFF)` on all segments.
  3. Full relocation of `ADRP`, `ADR`, `BL`, `B`, embedded Mach-O headers, `__PRELINK_INFO`,
     `#pragma pack(4)` `kmod_info.address` (`+0x9c`), `LC_FILESET_ENTRY`, and
     container-wide `DYLD_CHAINED_PTR_64_KERNEL_CACHE` (`format = 8`) fixup chains.
  4. Persistent `vcputc` OLED text console (`cons_ops_index = 1`, `gc_enabled = 1`,
     `disableConsoleOutput = 0`).
"""
import bisect
import copy
import hashlib
import json
import os
import plistlib
import struct
import subprocess
from collections import defaultdict

from inspect_fixup_chains import collect_all_fixups
from inspect_kexts import extract_prelink_info, parse_macho_header

# (donor_tag, bundle_id)
PORT_SPECS = [
    ("p11_26", "com.apple.driver.AppleSummitLCD"),
    ("p11_26", "com.apple.driver.AppleFAN53740"),
    ("p11_26", "com.apple.driver.AppleAcornDisplayPMU"),
    ("p11_26", "com.apple.driver.AppleEmbeddedTouchEEPROM"),
    ("p11_26", "com.apple.driver.AppleCS35L27Amp"),
    ("p11_26", "com.apple.driver.AppleIDV"),
    ("xs_18", "com.apple.driver.AppleCS42L75Audio"),
    ("xs_18", "com.apple.driver.AppleEmbeddedAudioResourceManager"),
    ("xs_18", "com.apple.driver.AppleHapticsSupportCallan"),
    ("xs_18", "com.apple.driver.AppleC26Charger"),
    ("xs_18", "com.apple.driver.AppleIDBusCharger"),
    ("xs_18", "com.apple.driver.AppleSMCWirelessCharger"),
    ("xs_18", "com.apple.driver.AppleAD5860"),
]

PORT_KEXTS = [bid for _, bid in PORT_SPECS]
PORT_SOURCE = {bid: src for src, bid in PORT_SPECS}

KEY_TO_INT = {"IA": 0, "IB": 1, "DA": 2, "DB": 3}


def to_s64(u64: int) -> int:
    u64 &= 0xFFFFFFFFFFFFFFFF
    return u64 - (1 << 64) if (u64 & (1 << 63)) else u64


def to_u64(s64: int) -> int:
    return s64 & 0xFFFFFFFFFFFFFFFF


def encode_kc_ptr(
    target_off: int,
    cache_level: int,
    diversity: int,
    addr_div: int,
    key_int: int,
    nxt: int,
    is_auth: int,
) -> int:
    if not (0 <= target_off < (1 << 30)):
        raise ValueError(f"target_off out of 30-bit range: 0x{target_off:x}")
    if not (0 <= nxt < (1 << 12)):
        raise ValueError(f"chain next stride out of 12-bit range: {nxt}")
    return (
        (target_off & 0x3FFFFFFF)
        | ((cache_level & 0x3) << 30)
        | ((diversity & 0xFFFF) << 32)
        | ((addr_div & 0x1) << 48)
        | ((key_int & 0x3) << 49)
        | ((nxt & 0xFFF) << 51)
        | ((is_auth & 0x1) << 63)
    )


def encode_adrp(rd: int, pc_va: int, target_page_va: int) -> int:
    delta_pages = (target_page_va - (pc_va & ~0xFFF)) >> 12
    if not (-(1 << 20) <= delta_pages < (1 << 20)):
        raise ValueError(f"ADRP page delta out of +-4GB range: {delta_pages}")
    imm = delta_pages & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def encode_adr(rd: int, pc_va: int, target_va: int) -> int:
    delta = target_va - pc_va
    if not (-(1 << 20) <= delta < (1 << 20)):
        raise ValueError(f"ADR byte delta out of +-1MB range: {delta}")
    imm = delta & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def encode_branch(op6: int, pc_va: int, dst_va: int) -> int:
    delta = dst_va - pc_va
    if (delta & 3) != 0:
        raise ValueError(f"Unaligned branch delta: 0x{pc_va:x} -> 0x{dst_va:x}")
    imm26 = delta >> 2
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f"BL/B delta out of +-128MB range: 0x{pc_va:x} -> 0x{dst_va:x}")
    return (op6 << 26) | (imm26 & 0x3FFFFFF)


class CavityPool:
    def __init__(self, intervals):
        raw = sorted(intervals)
        self.free = []
        for s, e in raw:
            if s >= e:
                continue
            if self.free and s <= self.free[-1][1]:
                self.free[-1][1] = max(self.free[-1][1], e)
            else:
                self.free.append([s, e])

    def alloc_phase_aligned(self, size: int, phase_12bit: int) -> int:
        phase = phase_12bit & 0xFFF
        best_idx = None
        best_va = None
        best_waste = None
        for idx, (s, e) in enumerate(self.free):
            cand = (s & ~0xFFF) | phase
            if cand < s:
                cand += 0x1000
            if cand + size <= e:
                waste = (e - s) - size
                if best_waste is None or waste < best_waste:
                    best_idx = idx
                    best_va = cand
                    best_waste = waste
        if best_idx is None:
            raise RuntimeError(
                f"CavityPool OOM for size=0x{size:x} phase=0x{phase:x}; "
                f"free={[(hex(a), hex(b-a)) for a, b in self.free]}"
            )
        s, e = self.free.pop(best_idx)
        end_alloc = (best_va + size + 15) & ~15
        if end_alloc < e:
            self.free.insert(best_idx, [end_alloc, e])
        if best_va > s + 16:
            self.free.insert(best_idx, [s, best_va])
        return best_va


def rewrite_embedded_kext_header(
    out_buf: bytearray, kext_hdr_foff: int, seg_new_map: dict, linkedit_tuple: tuple
):
    """Updates LC_SEGMENT_64, section_64, and zeros stale symtab/linkedit commands inside relocated kext Mach-O header."""
    magic = struct.unpack_from("<I", out_buf, kext_hdr_foff)[0]
    if magic != 0xFEEDFACF:
        raise RuntimeError(f"Expected MH_MAGIC_64 at 0x{kext_hdr_foff:x}, got 0x{magic:08x}")
    ncmds = struct.unpack_from("<I", out_buf, kext_hdr_foff + 16)[0]
    pos = kext_hdr_foff + 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", out_buf, pos)
        if cmd == 0x19:  # LC_SEGMENT_64
            raw_sname, old_vm, old_vmsz, old_fo, old_fsz, mp, ip, nsects, sfl = struct.unpack_from(
                "<16sQQQQIIII", out_buf, pos + 8
            )
            sname = raw_sname.split(b"\x00", 1)[0].decode()
            if sname == "__LINKEDIT":
                le_vm, le_vmsz, le_fo, le_fsz = linkedit_tuple
                struct.pack_into("<QQQQ", out_buf, pos + 24, le_vm, le_vmsz, le_fo, le_fsz)
            elif sname in seg_new_map:
                new_vm, new_fo = seg_new_map[sname]
                struct.pack_into("<QQQQ", out_buf, pos + 24, new_vm, old_vmsz, new_fo, old_fsz)
                spos = pos + 72
                for _ in range(nsects):
                    sec_addr, sec_sz, sec_off = struct.unpack_from("<QQI", out_buf, spos + 32)
                    rel = sec_addr - old_vm
                    new_sec_addr = new_vm + rel
                    new_sec_off = 0 if sec_off == 0 else (new_fo + rel)
                    struct.pack_into("<QQI", out_buf, spos + 32, new_sec_addr, sec_sz, new_sec_off)
                    spos += 80
        elif cmd == 0x2:  # LC_SYMTAB
            struct.pack_into("<IIII", out_buf, pos + 8, linkedit_tuple[2], 0, linkedit_tuple[2], 0)
        elif cmd == 0xB:  # LC_DYSYMTAB
            out_buf[pos + 8 : pos + cmdsize] = b"\x00" * (cmdsize - 8)
        elif cmd in (0x26, 0x29, 0x2B, 0x2E):  # LC_FUNCTION_STARTS / LC_DATA_IN_CODE / etc.
            struct.pack_into("<II", out_buf, pos + 8, 0, 0)
        pos += cmdsize


def build_chained_fixups_blob(seg_defs: list, fixups_by_seg: dict) -> bytes:
    seg_count = len(seg_defs)
    starts_table_hdr_sz = 4 + 4 * seg_count
    seg_blobs = []
    seg_info_offsets = []
    cur_off = starts_table_hdr_sz
    pad0 = (8 - (cur_off % 8)) % 8
    cur_off += pad0

    for seg_idx, (sname, seg_vmoff, seg_vmsz) in enumerate(seg_defs):
        f_list = fixups_by_seg.get(seg_idx, [])
        if not f_list or sname == "__LINKEDIT":
            seg_info_offsets.append(0)
            continue
        page_size = 0x4000
        page_count = (seg_vmsz + page_size - 1) // page_size
        page_starts = [0xFFFF] * page_count
        for off_in_seg in f_list:
            pidx = off_in_seg // page_size
            poff = off_in_seg % page_size
            if page_starts[pidx] == 0xFFFF:
                page_starts[pidx] = poff

        raw_sz = 22 + 2 * page_count
        aligned_sz = (raw_sz + 7) & ~7
        sblob = struct.pack(
            "<IHHQIH",
            aligned_sz,
            page_size,
            8,  # DYLD_CHAINED_PTR_64_KERNEL_CACHE
            seg_vmoff,
            0,
            page_count,
        ) + struct.pack(f"<{page_count}H", *page_starts)
        sblob += b"\x00" * (aligned_sz - len(sblob))
        seg_info_offsets.append(cur_off)
        seg_blobs.append(sblob)
        cur_off += aligned_sz

    starts_in_image = (
        struct.pack(f"<I{seg_count}I", seg_count, *seg_info_offsets)
        + (b"\x00" * pad0)
        + b"".join(seg_blobs)
    )
    hdr_sz = 28
    end_off = hdr_sz + len(starts_in_image)
    header = struct.pack(
        "<IIIIIII",
        0,
        hdr_sz,
        end_off,
        end_off,
        0,
        1,
        0,
    )
    return header + starts_in_image


def main():
    with open("kernels/xs_18_7_12.raw", "rb") as f:
        xs = f.read()
    with open("kernels/ip11pro_26_0_1.raw", "rb") as f:
        p11 = f.read()
    with open("kernels/mini5_26_0_1.raw", "rb") as f:
        m5 = f.read()

    with open("build/symmap_18_to_26.json") as f:
        sm18 = json.load(f)
    with open("build/symmap_p11_26_to_m5_26.json") as f:
        smp11 = json.load(f)

    top_xs = parse_macho_header(xs, 0)
    top_p11 = parse_macho_header(p11, 0)
    top_m5 = parse_macho_header(m5, 0)
    kbase_m5 = top_m5["segments"]["__TEXT"][0]

    donors = {
        "xs_18": {
            "buf": xs,
            "top": top_xs,
            "va_map": {int(k, 16): int(v, 16) for k, v in sm18["va_map"].items()},
            "fixups": collect_all_fixups(xs, top_xs, top_xs["segments"]["__TEXT"][0]),
            "info_map": {
                d.get("CFBundleIdentifier"): d
                for d in extract_prelink_info(xs, top_xs)["_PrelinkInfoDictionary"]
            },
        },
        "p11_26": {
            "buf": p11,
            "top": top_p11,
            "va_map": {int(k, 16): int(v, 16) for k, v in smp11["va_map"].items()},
            "fixups": collect_all_fixups(p11, top_p11, top_p11["segments"]["__TEXT"][0]),
            "info_map": {
                d.get("CFBundleIdentifier"): d
                for d in extract_prelink_info(p11, top_p11)["_PrelinkInfoDictionary"]
            },
        },
    }
    for d in donors.values():
        d["fvas"] = [x[0] for x in d["fixups"]]
        d["inj_ranges"] = []

    keep_referenced = {
        "com.apple.EXBrightCalibrationConsumer",
        "com.apple.driver.AppleMesaSEPDriver",
    }
    ipad_only = sorted((set(top_m5["fileset"].keys()) - set(top_xs["fileset"].keys())) - keep_referenced)
    print(f"[+] Pruning {len(ipad_only)} unused iPad-only kexts for zero-shift cavity allocation")

    DATA_EXT = 0
    old_data_vm, old_data_vmsz, old_data_fo, old_data_fsz, _ = top_m5["segments"]["__DATA"]
    old_le_vm, old_le_vmsz, old_le_fo, old_le_fsz, _ = top_m5["segments"]["__LINKEDIT"]

    out_buf = bytearray(m5[:old_le_fo]) + bytearray(DATA_EXT)

    container_foff_minus_va = {
        "__TEXT": top_m5["segments"]["__PRELINK_TEXT"][2] - top_m5["segments"]["__PRELINK_TEXT"][0],
        "__DATA_CONST": top_m5["segments"]["__DATA_CONST"][2] - top_m5["segments"]["__DATA_CONST"][0],
        "__TEXT_EXEC": top_m5["segments"]["__TEXT_EXEC"][2] - top_m5["segments"]["__TEXT_EXEC"][0],
        "__DATA": old_data_fo - old_data_vm,
    }

    cav_intervals = {"__TEXT": [], "__DATA_CONST": [], "__TEXT_EXEC": [], "__DATA": []}
    pruned_va_ranges = []
    for pbid in ipad_only:
        _, pho = top_m5["fileset"][pbid]
        pkm = parse_macho_header(m5, pho)
        for sn in ("__TEXT", "__DATA_CONST", "__TEXT_EXEC", "__DATA"):
            if sn not in pkm["segments"]:
                continue
            svm, svmsz, _, _, _ = pkm["segments"][sn]
            if svmsz == 0:
                continue
            cav_intervals[sn].append((svm, svm + svmsz))
            pruned_va_ranges.append((svm, svm + svmsz))
            c_fo = svm + container_foff_minus_va[sn]
            out_buf[c_fo : c_fo + svmsz] = b"\x00" * svmsz

    for kext_sn, cont_sn in [("__DATA_CONST", "__DATA_CONST"), ("__TEXT_EXEC", "__TEXT_EXEC")]:
        cvm, _, cfo, cfsz, _ = top_m5["segments"][cont_sn]
        stripped_len = len(m5[cfo : cfo + cfsz].rstrip(b"\x00"))
        al_off = (stripped_len + 63) & ~63
        if al_off < cfsz:
            cav_intervals[kext_sn].append((cvm + al_off, cvm + cfsz))

    pools = {sn: CavityPool(iv) for sn, iv in cav_intervals.items()}
    pruned_va_ranges.sort()
    pruned_starts = [r[0] for r in pruned_va_ranges]

    def is_in_pruned(va: int) -> bool:
        i = bisect.bisect_right(pruned_starts, va) - 1
        return i >= 0 and pruned_va_ranges[i][0] <= va < pruned_va_ranges[i][1]

    def get_donor_km(k: str):
        d = donors[PORT_SOURCE[k]]
        _, ho = d["top"]["fileset"][k]
        return d, parse_macho_header(d["buf"], ho)

    kext_order = sorted(
        PORT_KEXTS,
        key=lambda k: get_donor_km(k)[1]["segments"]["__TEXT_EXEC"][1],
        reverse=True,
    )

    placements = {}
    for k in kext_order:
        src_tag = PORT_SOURCE[k]
        d, km = get_donor_km(k)
        dbuf = d["buf"]
        placements[k] = {}
        for sn in ("__TEXT", "__DATA_CONST", "__TEXT_EXEC", "__DATA"):
            if sn not in km["segments"]:
                continue
            ovm, ovmsz, ofo, ofsz, _ = km["segments"][sn]
            if ovmsz == 0:
                continue
            nvm = pools[sn].alloc_phase_aligned(ovmsz, ovm & 0xFFF)
            nfo = nvm + container_foff_minus_va[sn]
            if (nvm & 0xFFF) != (ovm & 0xFFF):
                raise RuntimeError(f"4KB page phase broken for {k} {sn}")
            placements[k][sn] = (ovm, ovmsz, ofo, ofsz, nvm, nfo)
            d["inj_ranges"].append((ovm, ovm + ovmsz, nvm - ovm))
            out_buf[nfo : nfo + ofsz] = dbuf[ofo : ofo + ofsz]
            if ovmsz > ofsz:
                out_buf[nfo + ofsz : nfo + ovmsz] = b"\x00" * (ovmsz - ofsz)
        print(
            f"  [ALLOC:{src_tag:6s}] {k:46s} | __TEXT=0x{placements[k]['__TEXT'][4]:x} "
            f"__TEXT_EXEC=0x{placements[k]['__TEXT_EXEC'][4]:x} __DATA=0x{placements[k]['__DATA'][4]:x}"
        )

    for d in donors.values():
        d["inj_ranges"].sort()
        d["inj_starts"] = [r[0] for r in d["inj_ranges"]]

    def remap_va(src_tag: str, old_va: int) -> int:
        d = donors[src_tag]
        ir = d["inj_ranges"]
        ist = d["inj_starts"]
        i = bisect.bisect_right(ist, old_va) - 1
        if i >= 0 and ir[i][0] <= old_va < ir[i][1]:
            return old_va + ir[i][2]
        if old_va in d["va_map"]:
            return d["va_map"][old_va]
        raise KeyError(f"[{src_tag}] Unmapped external target VA 0x{old_va:x}")

    # 3. Relocate ARM64 instructions (__TEXT_EXEC) for each injected kext
    total_adrp = total_bl = total_adr = 0
    for k in PORT_KEXTS:
        src_tag = PORT_SOURCE[k]
        pl = placements[k]
        page_deltas = {}
        for sn, (ovm, ovmsz, _, _, nvm, _) in pl.items():
            p_lo = ovm & ~0xFFF
            p_hi = (ovm + max(ovmsz, 1) - 1) & ~0xFFF
            dp = (nvm & ~0xFFF) - p_lo
            for pg in range(p_lo, p_hi + 0x1000, 0x1000):
                page_deltas[pg] = dp

        e_ovm, e_ovmsz, _, e_ofsz, e_nvm, e_nfo = pl["__TEXT_EXEC"]
        for off in range(0, e_ofsz, 4):
            (w,) = struct.unpack_from("<I", out_buf, e_nfo + off)
            old_pc = e_ovm + off
            new_pc = e_nvm + off
            op6 = w >> 26

            if op6 in (0b100101, 0b000101):  # BL or B
                imm26 = w & 0x3FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                old_dst = old_pc + imm26 * 4
                if not (e_ovm <= old_dst < e_ovm + e_ovmsz):
                    new_dst = remap_va(src_tag, old_dst)
                    nw = encode_branch(op6, new_pc, new_dst)
                    struct.pack_into("<I", out_buf, e_nfo + off, nw)
                    total_bl += 1
            elif (w & 0x9F000000) == 0x90000000:  # ADRP
                rd = w & 0x1F
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                old_pg = (old_pc & ~0xFFF) + (imm << 12)
                if old_pg in page_deltas:
                    new_pg = old_pg + page_deltas[old_pg]
                else:
                    raise RuntimeError(f"{k}+0x{off:x}: ADRP targets external page 0x{old_pg:x}")
                nw = encode_adrp(rd, new_pc, new_pg)
                struct.pack_into("<I", out_buf, e_nfo + off, nw)
                total_adrp += 1
            elif (w & 0x9F000000) == 0x10000000:  # ADR
                rd = w & 0x1F
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                old_t = old_pc + imm
                new_t = remap_va(src_tag, old_t)
                nw = encode_adr(rd, new_pc, new_t)
                struct.pack_into("<I", out_buf, e_nfo + off, nw)
                total_adr += 1

    print(
        f"[+] Relocated instructions across {len(PORT_KEXTS)} kexts: "
        f"ADRP={total_adrp}, External BL/B={total_bl}, ADR={total_adr}"
    )

    # 4. Collect surviving Mini5 fixups + relocate all injected kext fixups
    fix_m5 = collect_all_fixups(m5, top_m5, kbase_m5)
    master_fixups = {}
    for pva, pfo, tva, inf in fix_m5:
        if is_in_pruned(pva):
            continue
        master_fixups[pva] = (pfo, tva - kbase_m5, inf)

    reloc_ptrs = 0
    for k in PORT_KEXTS:
        src_tag = PORT_SOURCE[k]
        d = donors[src_tag]
        fvas = d["fvas"]
        fix_list = d["fixups"]
        pl = placements[k]
        for sn, (ovm, ovmsz, _, _, nvm, nfo) in pl.items():
            lo = bisect.bisect_left(fvas, ovm)
            hi = bisect.bisect_left(fvas, ovm + ovmsz)
            for old_pva, _, old_tva, inf in fix_list[lo:hi]:
                rel = old_pva - ovm
                new_pva = nvm + rel
                new_pfo = nfo + rel
                new_tva = remap_va(src_tag, old_tva)
                master_fixups[new_pva] = (new_pfo, new_tva - kbase_m5, inf)
                reloc_ptrs += 1

    print(
        f"[+] Relocated {reloc_ptrs} chained PAC/64-bit pointers "
        f"(total container pointers = {len(master_fixups)})"
    )

    # 5. Update __PRELINK_INFO,__info XML dictionary AND #pragma pack(4) kmod_info.address (+0x9c)!
    m5_info = extract_prelink_info(m5, top_m5)
    pruned_set = set(ipad_only)
    new_info_list = [
        d for d in m5_info["_PrelinkInfoDictionary"] if d.get("CFBundleIdentifier") not in pruned_set
    ]

    for k in PORT_KEXTS:
        src_tag = PORT_SOURCE[k]
        kd = copy.deepcopy(donors[src_tag]["info_map"][k])
        old_text_va, _, _, _, new_text_va, new_text_fo = placements[k]["__TEXT"]
        kd["_PrelinkExecutableLoadAddr"] = to_s64(new_text_va)
        kd["_PrelinkExecutableSourceAddr"] = to_s64(new_text_va)
        if "_PrelinkKmodInfo" in kd and kd["_PrelinkKmodInfo"]:
            old_kmod_va = to_u64(kd["_PrelinkKmodInfo"])
            new_kmod_va = remap_va(src_tag, old_kmod_va)
            kd["_PrelinkKmodInfo"] = to_s64(new_kmod_va)

            # CRITICAL: kmod_info_t uses #pragma pack(4), so kmod_info.address sits at +0x9c
            # as a raw unchained 64-bit VA that OSKext::initWithPrelinkedInfoDict & OSKext::setVMAttributes
            # dereference directly as mach_header_64! Update it to new_text_va and assert preconditions!
            new_kmod_fo = new_kmod_va + container_foff_minus_va["__DATA"]
            (orig_kmod_addr,) = struct.unpack_from("<Q", out_buf, new_kmod_fo + 0x9C)
            if orig_kmod_addr not in (0, old_text_va):
                raise RuntimeError(
                    f"{k}: unexpected kmod_info.address at +0x9c: 0x{orig_kmod_addr:x} != 0x{old_text_va:x}"
                )
            struct.pack_into("<Q", out_buf, new_kmod_fo + 0x9C, new_text_va)
            if struct.unpack_from("<I", out_buf, new_text_fo)[0] != 0xFEEDFACF:
                raise RuntimeError(f"{k}: missing MH_MAGIC_64 at relocated __TEXT 0x{new_text_va:x}")
        new_info_list.append(kd)

    m5_info["_PrelinkInfoDictionary"] = new_info_list
    new_xml = plistlib.dumps(m5_info, fmt=plistlib.FMT_XML, sort_keys=False)
    _, _, pi_fo = top_m5["sections"][("__PRELINK_INFO", "__info")]
    pi_seg_sz = top_m5["segments"]["__PRELINK_INFO"][1]
    if len(new_xml) + 1 > pi_seg_sz:
        raise RuntimeError(f"__PRELINK_INFO overflow: {len(new_xml)+1} > {pi_seg_sz}")
    out_buf[pi_fo : pi_fo + pi_seg_sz] = b"\x00" * pi_seg_sz
    out_buf[pi_fo : pi_fo + len(new_xml)] = new_xml
    print(f"[+] Rebuilt __PRELINK_INFO XML & kmod_info.address (+0x9c) ({len(new_info_list)} kexts, {len(new_xml)} B)")

    # 6. Group fixups by top-level LC_SEGMENT_64, write chained 64-bit words, and rebuild __LINKEDIT
    seg_order = []
    ncmds_orig = struct.unpack_from("<I", m5, 16)[0]
    pos = 32
    for _ in range(ncmds_orig):
        cmd, sz = struct.unpack_from("<II", m5, pos)
        if cmd == 0x19:
            sn, svm, svmsz, sfo, sfsz = struct.unpack_from("<16sQQQQ", m5, pos + 8)
            sname = sn.split(b"\x00", 1)[0].decode()
            if sname == "__DATA":
                svmsz += DATA_EXT
                sfsz += DATA_EXT
            elif sname == "__LINKEDIT":
                svm += DATA_EXT
                sfo += DATA_EXT
            seg_order.append((sname, svm, svmsz, sfo, sfsz))
        pos += sz

    fixups_by_seg = defaultdict(list)
    for pva in sorted(master_fixups.keys()):
        pfo, toff, inf = master_fixups[pva]
        placed_seg = None
        for sidx, (sname, svm, svmsz, sfo, _) in enumerate(seg_order):
            if svm <= pva < svm + svmsz:
                placed_seg = (sidx, pva - svm, sfo)
                break
        if placed_seg is None:
            raise RuntimeError(f"Fixup VA 0x{pva:x} outside all container segments!")
        fixups_by_seg[placed_seg[0]].append((placed_seg[1], pfo, toff, inf))

    fixups_offsets_only = {}
    for sidx, items in fixups_by_seg.items():
        items.sort(key=lambda x: x[0])
        fixups_offsets_only[sidx] = [x[0] for x in items]
        by_page = defaultdict(list)
        for off_in_seg, pfo, toff, inf in items:
            by_page[off_in_seg // 0x4000].append((off_in_seg, pfo, toff, inf))
        for _, plist in by_page.items():
            for idx_p, (off_in_seg, pfo, toff, inf) in enumerate(plist):
                if idx_p + 1 < len(plist):
                    delta_bytes = plist[idx_p + 1][0] - off_in_seg
                    assert delta_bytes > 0 and (delta_bytes % 4) == 0
                    nxt = delta_bytes // 4
                else:
                    nxt = 0
                word = encode_kc_ptr(
                    toff,
                    inf["cache_level"],
                    inf["diversity"],
                    inf["addr_div"],
                    KEY_TO_INT[inf["key"]],
                    nxt,
                    inf["is_auth"],
                )
                struct.pack_into("<Q", out_buf, pfo, word)

    seg_defs_for_cf = [(sn, svm - kbase_m5, svmsz) for sn, svm, svmsz, _, _ in seg_order]
    cf_blob = build_chained_fixups_blob(seg_defs_for_cf, fixups_offsets_only)
    new_le_vm = old_le_vm + DATA_EXT
    new_le_fo = old_le_fo + DATA_EXT

    orig_le_bytes = bytearray(m5[old_le_fo : old_le_fo + old_le_fsz])
    cf_offset_in_le = (len(bytes(orig_le_bytes).rstrip(b"\x00")) + 63) & ~63
    total_le_needed = cf_offset_in_le + len(cf_blob)
    new_le_fsz = max(old_le_fsz, (total_le_needed + 0x3FFF) & ~0x3FFF)
    new_le_vmsz = new_le_fsz
    if len(orig_le_bytes) < new_le_fsz:
        orig_le_bytes.extend(b"\x00" * (new_le_fsz - len(orig_le_bytes)))
    orig_le_bytes[cf_offset_in_le : cf_offset_in_le + len(cf_blob)] = cf_blob
    out_buf.extend(orig_le_bytes)
    new_cf_fo = new_le_fo + cf_offset_in_le
    linkedit_tuple = (new_le_vm, new_le_vmsz, new_le_fo, new_le_fsz)

    for sbid, (_, sho) in top_m5["fileset"].items():
        if sbid in pruned_set:
            continue
        s_ncmds = struct.unpack_from("<I", out_buf, sho + 16)[0]
        s_pos = sho + 32
        for _ in range(s_ncmds):
            scmd, ssz = struct.unpack_from("<II", out_buf, s_pos)
            if scmd == 0x19:
                ssn = out_buf[s_pos + 8 : s_pos + 24].split(b"\x00", 1)[0].decode()
                if ssn == "__LINKEDIT":
                    struct.pack_into("<QQQQ", out_buf, s_pos + 24, new_le_vm, new_le_vmsz, new_le_fo, new_le_fsz)
            elif scmd == 0x2:
                symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", out_buf, s_pos + 8)
                if symoff >= old_le_fo:
                    symoff += DATA_EXT
                if stroff >= old_le_fo:
                    stroff += DATA_EXT
                struct.pack_into("<IIII", out_buf, s_pos + 8, symoff, nsyms, stroff, strsize)
            elif scmd in (0x26, 0x29, 0x2B, 0x2E, 0x80000033, 0x80000034):
                doff, dsz = struct.unpack_from("<II", out_buf, s_pos + 8)
                if doff >= old_le_fo:
                    struct.pack_into("<II", out_buf, s_pos + 8, doff + DATA_EXT, dsz)
            s_pos += ssz

    for k in PORT_KEXTS:
        pl = placements[k]
        seg_new_map = {sn: (v[4], v[5]) for sn, v in pl.items()}
        rewrite_embedded_kext_header(out_buf, pl["__TEXT"][5], seg_new_map, linkedit_tuple)

    # 7. Rebuild Top-Level Mach-O Load Commands in __TEXT (0x20 .. 0x8000)
    new_cmds = []
    pos = 32
    for _ in range(ncmds_orig):
        cmd, sz = struct.unpack_from("<II", m5, pos)
        raw_cmd = bytearray(m5[pos : pos + sz])
        if cmd == 0x19:
            sname = raw_cmd[8:24].split(b"\x00", 1)[0].decode()
            if sname == "__DATA":
                struct.pack_into(
                    "<QQQQ", raw_cmd, 24, old_data_vm, old_data_vmsz + DATA_EXT, old_data_fo, old_data_fsz + DATA_EXT
                )
            elif sname == "__LINKEDIT":
                struct.pack_into("<QQQQ", raw_cmd, 24, new_le_vm, new_le_vmsz, new_le_fo, new_le_fsz)
            elif sname == "__PRELINK_INFO":
                nsects = struct.unpack_from("<I", raw_cmd, 64)[0]
                if nsects >= 1:
                    struct.pack_into("<Q", raw_cmd, 72 + 40, len(new_xml))
            new_cmds.append(bytes(raw_cmd))
        elif cmd == 0x80000034:  # LC_DYLD_CHAINED_FIXUPS
            struct.pack_into("<II", raw_cmd, 8, new_cf_fo, len(cf_blob))
            new_cmds.append(bytes(raw_cmd))
        elif cmd == 0x80000035:  # LC_FILESET_ENTRY
            so = struct.unpack_from("<I", raw_cmd, 24)[0]
            eid = bytes(raw_cmd[so:]).split(b"\x00", 1)[0].decode()
            if eid not in pruned_set:
                new_cmds.append(bytes(raw_cmd))
        else:
            new_cmds.append(bytes(raw_cmd))
        pos += sz

    for k in PORT_KEXTS:
        nvm, nfo = placements[k]["__TEXT"][4], placements[k]["__TEXT"][5]
        sbytes = k.encode("utf-8") + b"\x00"
        cmd_len = (32 + len(sbytes) + 7) & ~7
        entry_cmd = (
            struct.pack("<IIQQII", 0x80000035, cmd_len, nvm, nfo, 32, 0)
            + sbytes
            + (b"\x00" * (cmd_len - 32 - len(sbytes)))
        )
        new_cmds.append(entry_cmd)

    cmds_blob = b"".join(new_cmds)
    first_seg_end = top_m5["segments"]["__TEXT"][3]
    if 32 + len(cmds_blob) > first_seg_end:
        raise RuntimeError(f"Top-level Mach-O header overflow: {32+len(cmds_blob)} > {first_seg_end}")

    out_buf[32:first_seg_end] = b"\x00" * (first_seg_end - 32)
    out_buf[32 : 32 + len(cmds_blob)] = cmds_blob
    struct.pack_into("<II", out_buf, 16, len(new_cmds), len(cmds_blob))

    # 8. Keep OLED framebuffer text console (vcputc: cons_ops_index=1, gc_enabled=1, disableConsoleOutput=0)
    #    active across SMP IOKit (IOPlatformExpert::setConsoleInfo, PE_initialize_console), IOFindBSDRoot,
    #    apfs_vfsop_mountroot, /sbin/launchd, and panic dialogs while letting vc_enable() (0xfffffff00808b8a4)
    #    perform its one-time internal initialize_screen(0, 5) + permanent VM v_baseAddr switch + gc_buffer kalloc:
    console_edits = [
        (0x170CFF0, 0x1A891521, 0x52800041, "PE_create_console: force kPETextMode (2)"),
        (0x170C8F4, 0x97E5E3EF, 0xD503201F, "PE_init_iokit: skip vc_progress_initialize() mute"),
        (0x170C5A8, 0x54000560, 0x54000860, "PE_initialize_console(kPEReleaseScreen=5): keep v_baseAddr & gc_buffer mapped"),
        (0x170C5BC, 0x97E5E6C9, 0x1400003E, "PE_initialize_console(kPEDisableScreen=7): keep vcputc active"),
        (0x1086254, 0xB902F11F, 0xD503201F, "initialize_screen: keep cons_ops_index=1 (vcputc)"),
        (0x170C5D4, 0xB902F13F, 0xD503201F, "PE_initialize_console(kPEDisableScreen): keep cons_ops_index=1"),
        (0x1744820, 0xB902F11F, 0xD503201F, "console_init: keep cons_ops_index=1 (never divert to UART)"),
        (0x1080B00, 0xB94E0108, 0x52800008, "cnputc: read disableConsoleOutput as 0"),
        (0x1080CD8, 0xB94E02A8, 0x52800008, "cnputsusr: read disableConsoleOutput as 0"),
        (0x108104C, 0xB94E0108, 0x52800008, "cnputcusr (paniclog_putc): read disableConsoleOutput as 0"),
        (0x1081050, 0x340000A8, 0x90013B88, "cnputcusr: adrp x8, 0xfffffff00a7f5000 (re-enable gc_enabled on panic after IOMFB)"),
        (0x1081054, 0xA9437BFD, 0x52800029, "cnputcusr: mov w9, #1"),
        (0x1081058, 0xA9424FF4, 0xB908B509, "cnputcusr: str w9, [x8, #0x8b4] (gc_enabled = 1)"),
        (0x108105C, 0x910103FF, 0x392B511F, "cnputcusr: strb wzr, [x8, #0xad4] (clear pause)"),
        (0x1081060, 0xD65F0FFF, 0xD503201F, "cnputcusr: nop -> render paniclog at IOMFB stride"),
        (0x15E56A8, 0x37000268, 0xD503201F, "_IOLog: always stream IOKit logs to console"),
        # 9. In AppleSEPKeyStore::shouldUseSEP (0xfffffff0095a79ec), return 1 ONLY after AppleSEPManager::_bootSEP
        #    publishes "sep-booted" = kOSBooleanTrue (0x25A3A68 stays stock b.eq -> mov w19, #1; 0x25A3A6C branches
        #    past the premature /chosen/sepfw-load-at-boot fallback so pre-seputil launchd fsck/mount-phase-1 never
        #    deadlocks in waitForMatchingService("sep-endpoint,sks", UINT64_MAX)), cap the 8 non-scrd ACM service waits
        #    (incl. missing "Pearl"/"Mesa" at 0x255978C) to 536.9 ms, and disable J211AP ApplePMGR::checkEnergy panic:
        (0x25A3A6C, 0xD0FEFE40, 0x1400000C, "AppleSEPKeyStore::shouldUseSEP: return 1 only after sep-booted == kOSBooleanTrue"),
        (0x2559508, 0x92800001, 0xD2A40001, "AppleSEPCredentialManager wait 1 (AppleKeyStore): 536.9ms cap"),
        (0x255978C, 0x92800001, 0xD2A40001, "AppleSEPCredentialManager wait 2 (Pearl/Mesa bio): 536.9ms cap"),
        (0x255DDF4, 0x92800001, 0xD2A40001, "AppleSEPCredentialManager wait 3 (non-scrd service): 536.9ms cap"),
        (0x25606BC, 0x92800001, 0xD2A40001, "AppleSEPCredentialManager wait 4 (AppleKeyStore): 536.9ms cap"),
        (0x257C21C, 0x92800001, 0xD2A40001, "AppleSEPCredentialManager wait 5 (CoreAnalyticsHub): 536.9ms cap"),
        (0x2581C20, 0x92800001, 0xD2A40001, "AppleSEPCredentialManager wait 6 (AppleSEPManager): 536.9ms cap"),
        (0x2588444, 0x92800001, 0xD2A40001, "AppleSEPCredentialManager wait 8 (AppleSEPManager): 536.9ms cap"),
        (0x2589A90, 0x92800001, 0xD2A40001, "AppleSEPCredentialManager wait 10 (AppleCredentialManager): 536.9ms cap"),
        (0x24F7EA4, 0x3700048A, 0x14000024, "ApplePMGR::checkEnergy: bypass J211AP donor power-rail upper-bound panic"),
        # 9b. Skip 225-line 'loaded kexts:' dump in kmod_panic_dump (hook at loc_fffffff0085b0288 = foff 0x15AC288,
        #     the merge target of cbz last_stopped_kmod at 0xfffffff0085b0240, preserving last started/stopped kext + backtrace):
        (0x15AC288, 0xB0FF57A0, 0x1400001C, "kmod_panic_dump: skip 225-line loaded kexts list at loc_fffffff0085b0288"),
        # 10. Lightning USB enumeration & VBUS charging without AIDBus auth handshake:
        (0x27C4D9C, 0xAA0003E8, 0x52800028, "Port-Lightning::getVBUSDetect: fallback VBUS Present=1"),
        (0x2C2D1A0, 0xD503237F, 0x52800020, "IOAccessoryManager::isBootedFromRamDisk: mov w0, #1 (disable TRM without rd=md0)"),
        (0x2C2D1A4, 0xD10143FF, 0xD65F03C0, "IOAccessoryManager::isBootedFromRamDisk: ret"),
        (0x2C8A0F0, 0x370005C0, 0xD503201F, "IOAccessoryDock9Pin::handleAccessoryDetect: skip AIDBus PH InflowDisable under debug"),
        (0x2C0D9AC, 0xF9457D01, 0xF9457901, "IOAccessoryManager::getUSBPower: derive AppleUSBCableDetect from IOAccessoryDetect (CON_DET)"),
        (0x2C694EC, 0x34000380, 0x34000395, "AccessoryUSBConnectShim::publishResourcesGated: gate on VBUS_Present (w21) instead of AIDBus USB2 active"),
        (0x2C69548, 0x540003C1, 0x540002C1, "AccessoryUSBConnectShim::publishResourcesGated: branch to 0xfffffff009c6d5a0 (USBDevice, GOT+0x8b8) instead of 0x590 (USBHost)"),
        # 10b. Unconditionally take 'watchdog disabled by boot-arg' path in IOWatchdog::init (disarms PMGR+SMC+userspace WDT):
        (0x1998640, 0x34000520, 0x14000036, "IOWatchdog::init: unconditionally disable hardware/SMC/userspace WDT"),
        # 10c. Unsealed NAND Dual-Boot root authentication & APFS mount/fstab handling:
        #      - 0x13B954C, 0x13B8998, 0x13B89A0: bsd_init & rootvp_is_ramdisk skip VNOP_IOCTL(FSIOC_KERNEL_ROOTAUTH)
        #        both with and without rd=md0 so unsealed NAND System never hits panic(@bsd_init.c:979)
        #      - 0x33C3AE0: apfs is_root_hash_authentication_required_ios returns 0
        #      - 0x33CDA68: allow unencrypted APFS_VOL_ROLE_DATA (-R d) mount without SEP
        #      - 0x33CC808, 0x33CC858: allow live unsealed APFS_VOL_ROLE_SYSTEM mountroot without iBoot ARV root snapshot
        #      - 0x33EBC38: tolerate any missing optional volume role in DT_get_fstab_entries without failing edt_fstab with ENOENT
        (0x13B954C, 0x97FFFCF1, 0x52800020, "bsd_init: mov w0, #1 to skip FSIOC_KERNEL_ROOTAUTH on unsealed NAND System"),
        (0x13B8998, 0x1A9F17F4, 0x52800034, "rootvp_is_ramdisk (rd present): return 1"),
        (0x13B89A0, 0x52800014, 0x52800034, "rootvp_is_ramdisk (no rd boot-arg): return 1"),
        (0x33C3AE0, 0x52800034, 0x52800014, "apfs is_root_hash_authentication_required_ios: return 0 for unsealed System"),
        (0x33CDA68, 0x370000A8, 0xD503201F, "apfs_vfsops: allow unencrypted APFS_VOL_ROLE_DATA (-R d) mount"),
        (0x33CC808, 0x97FE8995, 0x52800000, "apfs_vfsop_mount: bypass apfs_iokit_mount_eligibility EPERM on System mountroot"),
        (0x33CC858, 0x340002B7, 0x14000015, "apfs_vfsop_mount: route unsealed System mountroot directly to handle_live_fs_mount"),
        (0x33CD3B8, 0x37700060, 0xD503201F, "apfs_mount_upgrade_checks: allow MNT_ROOTFS ro->rw upgrade without EPERM"),
        (0x10F4C94, 0x9418B892, 0x52800000, "mount_common: bypass mac_mount_check_remount Sandbox EPERM on MNT_ROOTFS"),
        (0x10F47AC, 0x37581069, 0xD503201F, "mount_common: bypass mnt_kern_flag 0x800 EPERM on ro->rw MNT_UPDATE"),
        (0x33EBC38, 0x54001BC1, 0xD503201F, "apfs DT_get_fstab_entries: tolerate missing optional volume role without ENOENT"),
        # 10d. Tolerate iBoot-11001 (18.7.12) vs XNU 25 CHRP NVRAM header Adler32 mismatch in IONVRAMCHRPHandler.cpp:440:
        (0x167E570, 0x14000089, 0x14000004, "IONVRAMCHRPHandler.cpp:440: bypass header adler mismatch panic (1)"),
        (0x167E57C, 0x540010C1, 0xD503201F, "IONVRAMCHRPHandler.cpp:440: bypass header adler mismatch panic (2)"),
        (0x167E790, 0x54FFEF80, 0x17FFFF7C, "IONVRAMCHRPHandler.cpp:440: bypass header adler mismatch panic (3)"),
        # 10e. Freeze any kernel/userspace panic cleanly on vcputc white-on-black OLED console (zero red flash, zero auto-reboot):
        (0x167483C, 0xD503237F, 0xD65F03C0, "PE_display_icon: ret so panic dialog/red screen never paints over vcputc text"),
        (0x0F54EFC, 0x35000308, 0x14000018, "handle_debugger_trap: unconditionally halt in wfe spin (0xfffffff007f58f5c) instead of PEHaltRestart"),
        (0x0F54AAC, 0x35000188, 0x1400000C, "handle_debugger_trap nested panic 1: halt in wfe spin instead of reset"),
        (0x0F54AC0, 0x35000168, 0x1400000B, "handle_debugger_trap nested panic 2: halt in wfe spin instead of reset"),
        (0x0F54AD0, 0x941C804A, 0x14000003, "handle_debugger_trap nested panic 3: halt in wfe spin instead of PEHaltRestart"),
        (0x0F55000, 0xD503237F, 0x17FFFFFD, "panic_reset_cpu: branch directly to 0xfffffff007f58ff4 wfe loop"),
        # 10f. Keep preloaded XS26MTFW dictionary [AIDImageDownloader + 0x158] resident across runtime resetDevice/asyncLoadImage:
        (0x1FC2350, 0x9405E633, 0xD503201F, "AppleHIDTransportBootloader::loadImageGated: nop clearImage()"),
        # 10g. Fix iOS 26 Clang bool* 1-bit truncation (`and w8, w8, #0x1` -> `nop`) on all 12 1-byte Acorn PMU I2C registers
        #      in ported ip11pro_26_0_1 AppleAcornDisplayPMU::configureFromDT (0xfffffff0097dcd8c) so D321AP seq_trg (Reg 0x22 = 0x04)
        #      and enable (Reg 0x05 = 0x09 -> 0x0F with LDO 0x06, powering high-voltage Touch TX boost rail bit 3 = 0x08) match xs_18_7_12:
        (0x27D8E28, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 seq_cfg (Reg 0x20)"),
        (0x27D8EB8, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 seq_ena (Reg 0x21)"),
        (0x27D8F48, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 seq_trg (Reg 0x22 = 0x04)"),
        (0x27D8FD8, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 vc_seq (Reg 0x23)"),
        (0x27D9068, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 va_seq (Reg 0x24)"),
        (0x27D90F8, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 vn_seq (Reg 0x25)"),
        (0x27D9188, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 vp_seq (Reg 0x26)"),
        (0x27D9214, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 vh_seq (Reg 0x27)"),
        (0x27D92A4, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 bst_cfg (Reg 0x2c)"),
        (0x27D9334, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 cp23_cfg (Reg 0x2d)"),
        (0x27D93C4, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 cp1_cfg (Reg 0x2e)"),
        (0x27D9454, 0x12000108, 0xD503201F, "AppleAcornDisplayPMU::configureFromDT: preserve full uint8 enable (Reg 0x05 = 0x09)"),
    ]
    for foff, expected_w, new_w, label in console_edits:
        (cur_insn,) = struct.unpack_from("<I", out_buf, foff)
        if cur_insn != expected_w:
            raise RuntimeError(f"Unexpected instruction at 0x{foff:x} ({label}): 0x{cur_insn:08x}")
        struct.pack_into("<I", out_buf, foff, new_w)

    # Keep genuine "sep-booted" cstrings intact in AppleSEPKeyStore (0x0056E75D) and AppleSEPManager (0x00581F56)
    # so AppleSEPManager::_bootSEP publishes real "sep-booted" = kOSBooleanTrue when seputil boots 18.7.12 SEP from SEPROM
    # in --dualboot-sep (in no-SEP --dualboot/--diag, sepfw-load-at-boot == 0 and "sep-booted" stays kOSBooleanFalse).
    for str_foff, label in (
        (0x0056E75D, "AppleSEPKeyStore sep-booted lookup"),
        (0x00581F56, "AppleSEPManager sep-booted property"),
    ):
        if bytes(out_buf[str_foff : str_foff + 11]) != b"sep-booted\x00":
            raise RuntimeError(f"Unexpected cstring at 0x{str_foff:x} ({label})")

    # 11. Emit PE_init_platform /chosen/xnu-boot-args -> Boot_Args->CommandLine loader,
    #     IOFindBSDRoot /chosen/boot-manifest-hash + /chosen/xnu-root-matching -> /chosen/root-matching selector,
    #     AppleSEPKeyStore::get_device_state no-SEP unlocked DER synthesizer, and
    #     AppleAPFSContainerScheme::probe /dev/disk0s1 (iOS 16.4, 168,778,792,960 B) isolation filter in __TEXT_EXEC
    im4m_path = "build/manifest_live.im4m" if os.path.exists("build/manifest_live.im4m") else "build/manifest.im4m"
    with open(im4m_path, "rb") as f_im4m:
        bmh_digest = hashlib.sha384(f_im4m.read()).digest()
    assert len(bmh_digest) == 48

    sep_state_va = pools["__DATA"].alloc_phase_aligned(0x10, 0)
    sep_state_fo = sep_state_va + container_foff_minus_va["__DATA"]
    out_buf[sep_state_fo : sep_state_fo + 0x10] = b"\x00" * 0x10
    assert (sep_state_va & 0xFFF) == 0
    sep_state_uimm12 = (sep_state_va & 0xFFF) // 4

    tramp_va = pools["__TEXT_EXEC"].alloc_phase_aligned(0x1000, 0)
    tramp_fo = tramp_va + container_foff_minus_va["__TEXT_EXEC"]
    data_base_va = tramp_va + 548 * 4
    str_chosen_va = data_base_va
    str_prop_va = str_chosen_va + 8
    str_xnu_rm_va = str_prop_va + 18 - 4
    str_rm_va = str_xnu_rm_va + 18
    str_bmh_key_va = str_rm_va + 14
    bmh_bytes_va = data_base_va + 80
    lit_mtfw_magic_va = data_base_va + 128
    str_c1r1fc0_3_va = data_base_va + 136
    str_chosen_mm_va = data_base_va + 146
    str_ramdisk_va = data_base_va + 165
    str_sepfw_va = data_base_va + 176
    lit_sepi_magic_va = data_base_va + 200
    str_sepi_log_va = data_base_va + 208
    str_sepi_miss_va = data_base_va + 234
    done_idx = 25
    rm_ret_idx = 48
    bmh_fn_idx = 76
    bmh_ret_idx = 94
    sci_fn_idx = 96
    afu_fn_idx = 104
    mt_pers_fn_idx = 122
    mt_rel_fb_idx = 169
    mt_set_fb_idx = 179
    mt_set_self_idx = 197
    mt_ret_idx = 211
    aid_preload_fn_idx = 220
    aid_done_idx = 278
    p1_rd_chk_idx = 284
    sep_dt_fn_idx = 294
    sep_dt_zero_idx = 322
    sep_w084_idx = 325
    sep_w124_idx = 338
    sks_rc_idx = 351
    scm_wait_idx = 360
    sepfw_mem_idx = 376
    sepfw_map_idx = 386
    sep_ready_fn_idx = 396
    mark_sep_booted_idx = 400
    sep_copyin_idx = 408
    tramp_insns = [
        0xA9BD7BFD,  # 0:  stp fp, lr, [sp, #-0x30]!
        0x910003FD,  # 1:  mov fp, sp
        0xA9017FFF,  # 2:  stp xzr, xzr, [sp, #0x10]
        0xF90013FF,  # 3:  str xzr, [sp, #0x20]
        0xD2800000,  # 4:  mov x0, #0
        encode_adr(1, tramp_va + 5 * 4, str_chosen_va),  # 5: adr x1, "/chosen"
        0x910063E2,  # 6:  add x2, sp, #0x18
        encode_branch(0b100101, tramp_va + 7 * 4, 0xFFFFFFF00870E804),  # 7: bl SecureDTLookupEntry
        0xF9400FE0,  # 8:  ldr x0, [sp, #0x18]
        0xB4000000 | (((done_idx - 9) & 0x7FFFF) << 5) | 0,  # 9: cbz x0, L_done
        encode_adr(1, tramp_va + 10 * 4, str_prop_va),  # 10: adr x1, "xnu-boot-args"
        0x910043E2,  # 11: add x2, sp, #0x10
        0x910083E3,  # 12: add x3, sp, #0x20
        encode_branch(0b100101, tramp_va + 13 * 4, 0xFFFFFFF00870EAA0),  # 13: bl SecureDTGetProperty
        0x7100041F,  # 14: cmp w0, #1
        0x54000001 | (((done_idx - 15) & 0x7FFFF) << 5),  # 15: b.ne L_done
        0xF9400BE1,  # 16: ldr x1, [sp, #0x10]
        0xB4000000 | (((done_idx - 17) & 0x7FFFF) << 5) | 1,  # 17: cbz x1, L_done
        encode_adrp(8, tramp_va + 18 * 4, 0xFFFFFFF007AD6000),  # 18: adrp x8, 0xfffffff007ad6000
        0xF9453108,  # 19: ldr x8, [x8, #0xa60] (PE_state.bootArgs)
        0xB4000000 | (((done_idx - 20) & 0x7FFFF) << 5) | 8,  # 20: cbz x8, L_done
        0x9101B100,  # 21: add x0, x8, #0x6c (&bootArgs->CommandLine[0])
        0x52802002,  # 22: mov w2, #0x100
        0x52802003,  # 23: mov w3, #0x100 (dst_obj_size for __strlcpy_chk)
        encode_branch(0b100101, tramp_va + 24 * 4, 0xFFFFFFF00807C4AC),  # 24: bl __strlcpy_chk
        0xA8C37BFD,  # 25: L_done: ldp fp, lr, [sp], #0x30
        0xD65F03C0,  # 26: ret
        # pe_hook_wrapper (offset +0x6c):
        0xA9BF7BFD,  # 27: stp fp, lr, [sp, #-0x10]!
        0x910003FD,  # 28: mov fp, sp
        encode_branch(0b100101, tramp_va + 29 * 4, tramp_va),  # 29: bl apply_xnu_boot_args
        0xA8C17BFD,  # 30: ldp fp, lr, [sp], #0x10
        encode_branch(0b000101, tramp_va + 31 * 4, 0xFFFFFFF00870FF80),  # 31: b PE_init_cpus
        # choose_root_matching (offset +0x80, index 32):
        # Hooked at IOFindBSDRoot 0xfffffff0086d55bc (replacing `blraa x8, x17` for `chosen->copyProperty("root-matching")`),
        # where x0 = chosen, x1 = "root-matching", x8 = PACIA-signed vtable[0x118] copyProperty(const char *) const (+1 retain!),
        # and x17 = (&vtable[0x118]) | (0x37a5 << 48). Also enforces IODeviceTree:/chosen "boot-manifest-hash" = SHA384(manifest_live.im4m)
        # so userland MSUDataAccessor / AppleFirmwareUpdateController resolves /private/preboot/<HASH>/usr/standalone/firmware/FUD/Multitouch.img4!
        0xA9BD5BF5,  # 32: stp x21, x22, [sp, #-0x30]!
        0xA90153F3,  # 33: stp x19, x20, [sp, #0x10]
        0xA9027BFD,  # 34: stp fp, lr, [sp, #0x20]
        0x910083FD,  # 35: add fp, sp, #0x20
        0xAA0003F3,  # 36: mov x19, x0 (chosen)
        0xAA0103F4,  # 37: mov x20, x1 ("root-matching")
        0xAA0803F5,  # 38: mov x21, x8 (PACIA copyProperty(const char *) const)
        0xAA1103F6,  # 39: mov x22, x17 (PAC modifier 0x37a5)
        encode_branch(0b100101, tramp_va + 40 * 4, tramp_va + bmh_fn_idx * 4),  # 40: bl set_chosen_bmh
        0xAA1303E0,  # 41: mov x0, x19 (chosen)
        encode_adr(1, tramp_va + 42 * 4, str_xnu_rm_va),  # 42: adr x1, "xnu-root-matching"
        0xD73F0AB6,  # 43: blraa x21, x22 -> chosen->copyProperty("xnu-root-matching") (+1 retain)
        0xB5000000 | (((rm_ret_idx - 44) & 0x7FFFF) << 5) | 0,  # 44: cbnz x0, L_rm_ret
        0xAA1303E0,  # 45: mov x0, x19 (chosen)
        0xAA1403E1,  # 46: mov x1, x20 ("root-matching")
        0xD73F0AB6,  # 47: blraa x21, x22 -> chosen->copyProperty("root-matching") (+1 retain)
        0xA9427BFD,  # 48: L_rm_ret: ldp fp, lr, [sp, #0x20]
        0xA94153F3,  # 49: ldp x19, x20, [sp, #0x10]
        0xA8C35BF5,  # 50: ldp x21, x22, [sp], #0x30
        0xD65F03C0,  # 51: ret
        # sks_get_devstate_nosep (offset +0xd0, index 52):
        0xAA1803E0,  # 52: mov x0, x24 (AppleSEPKeyStore *this)
        encode_branch(0b100101, tramp_va + 53 * 4, 0xFFFFFFF0095A79EC),  # 53: bl AppleSEPKeyStore::shouldUseSEP
        0x36000060,  # 54: tbz w0, #0, L_sks_nosep (+0xc -> index 57)
        encode_adrp(16, tramp_va + 55 * 4, 0xFFFFFFF0095A2000),  # 55: adrp x16, 0xfffffff0095a2000
        encode_branch(0b000101, tramp_va + 56 * 4, 0xFFFFFFF0095A2820),  # 56: b 0xfffffff0095a2820
        0x52800015,  # 57: L_sks_nosep: mov w21, #0 (kIOReturnSuccess)
        0x52800088,  # 58: mov w8, #0x4 (ss = kAKSLockStateUnlockedSinceBoot, locked=0)
        0xB90003E8,  # 59: str w8, [sp]
        0x52800068,  # 60: mov w8, #0x3 (sls = kMobileKeyBagDisabled)
        0xB90007E8,  # 61: str w8, [sp, #0x4]
        0xB802A3F4,  # 62: stur w20, [sp, #0x2a] (bh = bag_handle)
        0x52800148,  # 63: mov w8, #0xa (mua = 10)
        0xB802E3E8,  # 64: stur w8, [sp, #0x2e]
        encode_branch(0b000101, tramp_va + 65 * 4, 0xFFFFFFF0095A28D8),  # 65: b 0xfffffff0095a28d8 (der_encode_device_state)
        # skip_ios16_apfs_container (offset +0x108, index 66):
        # Hooked at AppleAPFSContainerScheme::probe 0xfffffff00a376644 (`bl is_ignored_external_media(IOMedia *x0)`):
        # If media->fMediaSize ([x0 + 0xa8]) == 41205760 * 4096 (168,778,792,960 B = 0x274c000000 = /dev/disk0s1 iOS 16.4),
        # jump to skip_ios16_check_rd (index 284): returns w0 = 1 (ignore) in --dualboot / --dualboot-sep so Container26
        # is the sole APFS container, while allowing read-only inspection when booted into --diag ramdisk ("rd=md0").
        0xF9405409,  # 66: ldr x9, [x0, #0xa8] (IOMedia::getSize())
        0xD2800000 | (((41205760 * 4096) & 0xFFFF) << 5) | 10,  # 67: movz x10, #0x0
        0xF2A00000 | ((((41205760 * 4096) >> 16) & 0xFFFF) << 5) | 10,  # 68: movk x10, #0x4c00, lsl #16
        0xF2C00000 | ((((41205760 * 4096) >> 32) & 0xFFFF) << 5) | 10,  # 69: movk x10, #0x0027, lsl #32 (x10 = 0x274c000000)
        0xEB0A013F,  # 70: cmp x9, x10
        0x54000061,  # 71: b.ne L_orig_ign (+0xc -> index 74)
        encode_branch(0b000101, tramp_va + 72 * 4, tramp_va + p1_rd_chk_idx * 4),  # 72: b skip_ios16_check_rd
        0xD503201F,  # 73: nop
        encode_branch(0b000101, tramp_va + 74 * 4, 0xFFFFFFF00A35C644),  # 74: L_orig_ign: b is_ignored_external_media
        0xD503201F,  # 75: nop (pad to index 76)
        # set_chosen_bmh (offset +0x130, index 76):
        # Invokes chosen->setProperty("boot-manifest-hash", bmh_digest, 48) via PACDA vtable (0xcda1) + slot 0xe8 (OSData, PACIA 0x1d35)
        0xB4000000 | (((bmh_ret_idx - 76) & 0x7FFFF) << 5) | 0,  # 76: cbz x0, L_bmh_ret
        0xF9400010,  # 77: ldr x16, [x0]
        0xB4000000 | (((bmh_ret_idx - 78) & 0x7FFFF) << 5) | 16,  # 78: cbz x16, L_bmh_ret
        0xAA0003F1,  # 79: mov x17, x0
        0xF2F9B431,  # 80: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 81: autda x16, x17
        0x9103A210,  # 82: add x16, x16, #0xe8 (IORegistryEntry::setProperty(const char *, void *, unsigned int) -> OSData!)
        0xF9400208,  # 83: ldr x8, [x16]
        0xB4000000 | (((bmh_ret_idx - 84) & 0x7FFFF) << 5) | 8,  # 84: cbz x8, L_bmh_ret
        0xA9BF7BFD,  # 85: stp fp, lr, [sp, #-0x10]!
        0x910003FD,  # 86: mov fp, sp
        encode_adr(1, tramp_va + 87 * 4, str_bmh_key_va),  # 87: adr x1, "boot-manifest-hash"
        encode_adr(2, tramp_va + 88 * 4, bmh_bytes_va),  # 88: adr x2, bmh_digest
        0x52800603,  # 89: mov w3, #48
        0xAA1003F1,  # 90: mov x17, x16
        0xF2E3A6B1,  # 91: movk x17, #0x1d35, lsl #48
        0xD73F0911,  # 92: blraa x8, x17
        0xA8C17BFD,  # 93: ldp fp, lr, [sp], #0x10
        0xD65F03C0,  # 94: L_bmh_ret: ret
        0xD503201F,  # 95: nop
        # set_console_info_hook (offset +0x180, index 96):
        # Hooked at IOPlatformExpert::setConsoleInfo 0xfffffff008672a6c..0xfffffff008672a74:
        # Mutes gc_enabled = 0 ONLY when w2 == 5 (kPEReleaseScreen from IOMobileFramebufferLegacy::setSystemConsoleMode_gated(false)
        # when CAWindowServer opens IOMobileFramebuffer for GUI!), keeping early-boot op=4 verbose console 100% active AND still calling PE_initialize_console!
        0x7100145F,  # 96:  cmp w2, #5
        0x54000061,  # 97:  b.ne L_call_pe (+0xc -> index 100)
        encode_adrp(8, tramp_va + 98 * 4, 0xFFFFFFF00A7F5000),  # 98:  adrp x8, 0xfffffff00a7f5000
        0xB908B51F,  # 99:  str wzr, [x8, #0x8b4] (gc_enabled = 0)
        0xAA0103E0,  # 100: L_call_pe: mov x0, x1
        0xAA0203E1,  # 101: mov x1, x2
        encode_branch(0b000101, tramp_va + 102 * 4, 0xFFFFFFF008710574),  # 102: b PE_initialize_console
        0xD503201F,  # 103: nop
        # afu_get_fud_slice (offset +0x1a0, index 104):
        # Hooked ONLY inside AppleFirmwareUpdateKext::firmwareExecutionCallback (0xfffffff008e47e10..0xfffffff008e47e1c),
        # leaving AppleImage4 / apfs / AppleMobileFileIntegrity 100% stock:
        # - If AppleImage4 validation succeeded (w20 == 0 && x1 != NULL), tail-calls stock img4_payload_get_bytes(x1).
        # - Otherwise extracts the unwrapped ASN.1 DER IM4P slice from fw->im4p->decode_ctx (+0x88 = ptr, +0x90 = len,
        #   populated by stock Img4DecodeInitAsPayload at 0xfffffff00910fd98) by returning decode_ctx + 0x80 and clearing w20 = 0.
        0x35000094,  # 104: cbnz w20, L_afu_fb (+0x10 -> index 108)
        0xB4000061,  # 105: cbz x1, L_afu_fb (+0xc -> index 108)
        0xAA0103E0,  # 106: mov x0, x1
        encode_branch(0b000101, tramp_va + 107 * 4, 0xFFFFFFF0091143B0),  # 107: b img4_payload_get_bytes
        0xF9401848,  # 108: L_afu_fb: ldr x8, [x2, #0x30] (fw->im4p)
        0xB4000148,  # 109: cbz x8, L_afu_fail (+0x28 -> index 119)
        0xF9403500,  # 110: ldr x0, [x8, #0x68] (im4p->decode_ctx)
        0xB4000100,  # 111: cbz x0, L_afu_fail (+0x20 -> index 119)
        0xF9404409,  # 112: ldr x9, [x0, #0x88] (stripped payload ptr)
        0xB40000C9,  # 113: cbz x9, L_afu_fail (+0x18 -> index 119)
        0xF9404809,  # 114: ldr x9, [x0, #0x90] (stripped payload len)
        0xB4000089,  # 115: cbz x9, L_afu_fail (+0x10 -> index 119)
        0x91020000,  # 116: add x0, x0, #0x80 ([x0+0x8] = ptr, [x0+0x10] = len)
        0x52800014,  # 117: mov w20, #0 (clear IM4M err)
        0xD65F03C0,  # 118: ret
        0xD2800000,  # 119: L_afu_fail: mov x0, #0
        0xD65F03C0,  # 120: ret
        0xD503201F,  # 121: nop
        # aht_get_mt_personality (offset +0x1e8, index 122):
        # Hooked at AppleHIDTransportBootloaderHBPP::cacheProviderConfig (0xfffffff009049de0, foff 0x02045de0):
        # Preserves any valid "C1R1FC0,2" / "C1R1FC0,3" set by iBEC, and falls back to retail D321AP (BDID 0x0e) "C1R1FC0,3\0"
        # (FW 0x0953, matching 2,696-byte SysCfg/MtCl) when gaster-demoted iBEC took the dev-board GPIO path and deleted hid-merge-personality
        # or left static DT placeholder "C1R1FC0,1\0". Also pre-publishes OSString("hid-merge-personality") on `this` (x19).
        0xD10143FF,  # 122: sub sp, sp, #0x50
        0xA9006BF9,  # 123: stp x25, x26, [sp, #0x00]
        0xA90163F7,  # 124: stp x23, x24, [sp, #0x10]
        0xA9025BF5,  # 125: stp x21, x22, [sp, #0x20]
        0xA90353F3,  # 126: stp x19, x20, [sp, #0x30]
        0xA9047BFD,  # 127: stp fp, lr, [sp, #0x40]
        0x910103FD,  # 128: add fp, sp, #0x40
        0xAA0103F6,  # 129: mov x22, x1 ("hid-merge-personality")
        0xAA0803F7,  # 130: mov x23, x8 (PACIA copyProperty)
        0xAA1103F8,  # 131: mov x24, x17 (PAC modifier 0x37a5)
        0xD73F0AF8,  # 132: blraa x23, x24 -> provider->copyProperty("hid-merge-personality")
        0xAA0003F9,  # 133: mov x25, x0
        0xB4000000 | (((mt_set_fb_idx - 134) & 0x7FFFF) << 5) | 25,  # 134: cbz x25, L_mt_set_fb
        0xAA1503E1,  # 135: mov x1, x21 (OSData::gMetaClass)
        encode_branch(0b100101, tramp_va + 136 * 4, 0xFFFFFFF008574D40),  # 136: bl OSMetaClassBase::safeMetaCast
        0xB4000000 | (((mt_rel_fb_idx - 137) & 0x7FFFF) << 5) | 0,  # 137: cbz x0, L_mt_rel_fb
        0xF9400330,  # 138: ldr x16, [x25]
        0xAA1903F1,  # 139: mov x17, x25
        0xF2F9B431,  # 140: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 141: autda x16, x17
        0x91028210,  # 142: add x16, x16, #0xa0 (OSData::getLength)
        0xF9400208,  # 143: ldr x8, [x16]
        0xAA1903E0,  # 144: mov x0, x25
        0xAA1003F1,  # 145: mov x17, x16
        0xF2F77371,  # 146: movk x17, #0xbb9b, lsl #48
        0xD73F0911,  # 147: blraa x8, x17
        0x7100241F,  # 148: cmp w0, #9
        0x54000003 | (((mt_rel_fb_idx - 149) & 0x7FFFF) << 5),  # 149: b.lo L_mt_rel_fb
        0xF9400330,  # 150: ldr x16, [x25]
        0xAA1903F1,  # 151: mov x17, x25
        0xF2F9B431,  # 152: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 153: autda x16, x17
        0x91036210,  # 154: add x16, x16, #0xd8 (OSData::getBytesNoCopy)
        0xF9400208,  # 155: ldr x8, [x16]
        0xAA1903E0,  # 156: mov x0, x25
        0xAA1003F1,  # 157: mov x17, x16
        0xF2FA4811,  # 158: movk x17, #0xd240, lsl #48
        0xD73F0911,  # 159: blraa x8, x17
        0xB4000000 | (((mt_rel_fb_idx - 160) & 0x7FFFF) << 5) | 0,  # 160: cbz x0, L_mt_rel_fb
        0xAA0003FA,  # 161: mov x26, x0
        0x39402348,  # 162: ldrb w8, [x26, #8]
        0x7100C91F,  # 163: cmp w8, #0x32 ('2')
        0x54000000 | (((mt_set_self_idx - 164) & 0x7FFFF) << 5),  # 164: b.eq L_mt_set_self
        0x7100CD1F,  # 165: cmp w8, #0x33 ('3')
        0x54000000 | (((mt_set_self_idx - 166) & 0x7FFFF) << 5),  # 166: b.eq L_mt_set_self
        0xD503201F,  # 167: nop
        0xD503201F,  # 168: nop
        0xF9400330,  # 169: L_mt_rel_fb: ldr x16, [x25]
        0xAA1903F1,  # 170: mov x17, x25
        0xF2F9B431,  # 171: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 172: autda x16, x17
        0x9100A210,  # 173: add x16, x16, #0x28 (OSObject::release)
        0xF9400208,  # 174: ldr x8, [x16]
        0xAA1903E0,  # 175: mov x0, x25
        0xAA1003F1,  # 176: mov x17, x16
        0xF2E750F1,  # 177: movk x17, #0x3a87, lsl #48
        0xD73F0911,  # 178: blraa x8, x17
        encode_adr(26, tramp_va + 179 * 4, str_c1r1fc0_3_va),  # 179: L_mt_set_fb: adr x26, "C1R1FC0,3"
        0xF9400290,  # 180: ldr x16, [x20]
        0xAA1403F1,  # 181: mov x17, x20
        0xF2F9B431,  # 182: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 183: autda x16, x17
        0x9103A210,  # 184: add x16, x16, #0xe8 (setProperty(const char *, void *, unsigned int))
        0xF9400208,  # 185: ldr x8, [x16]
        0xAA1403E0,  # 186: mov x0, x20 (provider)
        0xAA1603E1,  # 187: mov x1, x22 ("hid-merge-personality")
        0xAA1A03E2,  # 188: mov x2, x26 ("C1R1FC0,3\0")
        0x52800143,  # 189: mov w3, #10
        0xAA1003F1,  # 190: mov x17, x16
        0xF2E3A6B1,  # 191: movk x17, #0x1d35, lsl #48
        0xD73F0911,  # 192: blraa x8, x17
        0xAA1403E0,  # 193: mov x0, x20 (provider)
        0xAA1603E1,  # 194: mov x1, x22 ("hid-merge-personality")
        0xD73F0AF8,  # 195: blraa x23, x24 (provider->copyProperty("hid-merge-personality"))
        0xAA0003F9,  # 196: mov x25, x0
        0xB4000000 | (((mt_ret_idx - 197) & 0x7FFFF) << 5) | 19,  # 197: L_mt_set_self: cbz x19, L_mt_ret
        0xF9400270,  # 198: ldr x16, [x19]
        0xAA1303F1,  # 199: mov x17, x19
        0xF2F9B431,  # 200: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 201: autda x16, x17
        0x91034210,  # 202: add x16, x16, #0xd0 (setProperty(const char *, const char *))
        0xF9400208,  # 203: ldr x8, [x16]
        0xAA1303E0,  # 204: mov x0, x19 (this)
        0xAA1603E1,  # 205: mov x1, x22 ("hid-merge-personality")
        0xAA1A03E2,  # 206: mov x2, x26 ("C1R1FC0,3" / "C1R1FC0,2")
        0xAA1003F1,  # 207: mov x17, x16
        0xF2E30291,  # 208: movk x17, #0x1814, lsl #48
        0xD73F0911,  # 209: blraa x8, x17
        0xD503201F,  # 210: nop
        0xAA1903E0,  # 211: L_mt_ret: mov x0, x25
        0xA9447BFD,  # 212: ldp fp, lr, [sp, #0x40]
        0xA94353F3,  # 213: ldp x19, x20, [sp, #0x30]
        0xA9425BF5,  # 214: ldp x21, x22, [sp, #0x20]
        0xA94163F7,  # 215: ldp x23, x24, [sp, #0x10]
        0xA9406BF9,  # 216: ldp x25, x26, [sp, #0x00]
        0x910143FF,  # 217: add sp, sp, #0x50
        0xD65F03C0,  # 218: ret
        0xD503201F,  # 219: nop
        # aid_try_preload_mtfw (offset +0x370, index 220):
        # Hooked at AIDImageDownloader::init (0xfffffff009140724, foff 0x0213c724):
        # When imageTag (w24) == 'mtfw' (0x6d746677) and /chosen/memory-map "RAMDisk" carries our
        # "XS26MTFW" + uint32_t xml_len header + D321_Multitouch.im4p IOKit XML dictionary, unserializes it in-kernel
        # via OSUnserializeXML (0xfffffff0085c0050), stores [this + 0x158] = dict, and returns w20 = 0 so
        # AppleHIDTransportBootloader::start immediately schedules asyncLoadImage() at T=0 without userland fud!
        0x528CCEE8,  # 220: movz w8, #0x6677
        0x72ADAE88,  # 221: movk w8, #0x6d74, lsl #16
        0x6B08031F,  # 222: cmp w24, w8
        0x54000060,  # 223: b.eq L_aid_mtfw (+0xc -> index 226)
        0x52800034,  # 224: mov w20, #1
        0xD65F03C0,  # 225: ret
        0xD10143FF,  # 226: L_aid_mtfw: sub sp, sp, #0x50
        0xA90263F7,  # 227: stp x23, x24, [sp, #0x20]
        0xA9035BF5,  # 228: stp x21, x22, [sp, #0x30]
        0xA9047BFD,  # 229: stp fp, lr, [sp, #0x40]
        0x910103FD,  # 230: add fp, sp, #0x40
        0xA9007FFF,  # 231: stp xzr, xzr, [sp, #0x00]
        0xF9000BFF,  # 232: str xzr, [sp, #0x10]
        0x52800034,  # 233: mov w20, #1
        0xD2800000,  # 234: mov x0, #0
        encode_adr(1, tramp_va + 235 * 4, str_chosen_mm_va),  # 235: adr x1, "/chosen/memory-map"
        0x910003E2,  # 236: mov x2, sp
        encode_branch(0b100101, tramp_va + 237 * 4, 0xFFFFFFF00870E804),  # 237: bl SecureDTLookupEntry
        0x7100041F,  # 238: cmp w0, #1
        0x54000001 | (((aid_done_idx - 239) & 0x7FFFF) << 5),  # 239: b.ne L_aid_done
        0xF94003E0,  # 240: ldr x0, [sp, #0x00]
        0xB4000000 | (((aid_done_idx - 241) & 0x7FFFF) << 5) | 0,  # 241: cbz x0, L_aid_done
        encode_adr(1, tramp_va + 242 * 4, str_ramdisk_va),  # 242: adr x1, "RAMDisk"
        0x910023E2,  # 243: add x2, sp, #0x08
        0x910043E3,  # 244: add x3, sp, #0x10
        encode_branch(0b100101, tramp_va + 245 * 4, 0xFFFFFFF00870EAA0),  # 245: bl SecureDTGetProperty
        0x7100041F,  # 246: cmp w0, #1
        0x54000001 | (((aid_done_idx - 247) & 0x7FFFF) << 5),  # 247: b.ne L_aid_done
        0xB94013E8,  # 248: ldr w8, [sp, #0x10]
        0x7100411F,  # 249: cmp w8, #16
        0x54000001 | (((aid_done_idx - 250) & 0x7FFFF) << 5),  # 250: b.ne L_aid_done
        0xF94007F5,  # 251: ldr x21, [sp, #0x08]
        0xB4000000 | (((aid_done_idx - 252) & 0x7FFFF) << 5) | 21,  # 252: cbz x21, L_aid_done
        0xF94002A0,  # 253: ldr x0, [x21, #0x00] (pa)
        0xF94006B6,  # 254: ldr x22, [x21, #0x08] (rd_sz)
        0xB4000000 | (((aid_done_idx - 255) & 0x7FFFF) << 5) | 0,  # 255: cbz x0, L_aid_done
        0xF10082DF,  # 256: cmp x22, #32
        0x54000009 | (((aid_done_idx - 257) & 0x7FFFF) << 5),  # 257: b.ls L_aid_done
        encode_branch(0b100101, tramp_va + 258 * 4, 0xFFFFFFF0080A352C),  # 258: bl ml_static_ptovirt
        0xB4000000 | (((aid_done_idx - 259) & 0x7FFFF) << 5) | 0,  # 259: cbz x0, L_aid_done
        0xAA0003F5,  # 260: mov x21, x0 (va)
        0xF94002A8,  # 261: ldr x8, [x21, #0x00]
        encode_adr(9, tramp_va + 262 * 4, lit_mtfw_magic_va),  # 262: adr x9, lit_mtfw_magic
        0xF9400129,  # 263: ldr x9, [x9]
        0xEB09011F,  # 264: cmp x8, x9
        0x54000001 | (((aid_done_idx - 265) & 0x7FFFF) << 5),  # 265: b.ne L_aid_done
        0xB9400AB7,  # 266: ldr w23, [x21, #0x08] (xml_len)
        0x34000000 | (((aid_done_idx - 267) & 0x7FFFF) << 5) | 23,  # 267: cbz w23, L_aid_done
        0x910042E8,  # 268: add x8, x23, #16
        0xEB16011F,  # 269: cmp x8, x22
        0x54000008 | (((aid_done_idx - 270) & 0x7FFFF) << 5),  # 270: b.hi L_aid_done
        0x910042A0,  # 271: add x0, x21, #16 (xml_ptr)
        0x2A1703E1,  # 272: mov w1, w23 (xml_len)
        0xD2800002,  # 273: mov x2, #0 (errorString = NULL)
        encode_branch(0b100101, tramp_va + 274 * 4, 0xFFFFFFF0085C0050),  # 274: bl OSUnserializeXML
        0xB4000000 | (((aid_done_idx - 275) & 0x7FFFF) << 5) | 0,  # 275: cbz x0, L_aid_done
        0xF900AE60,  # 276: str x0, [x19, #0x158] (this->_firmwareObject = dict)
        0x52800014,  # 277: mov w20, #0 (needsUserlandDownload = 0)
        0xA9447BFD,  # 278: L_aid_done: ldp fp, lr, [sp, #0x40]
        0xA9435BF5,  # 279: ldp x21, x22, [sp, #0x30]
        0xA94263F7,  # 280: ldp x23, x24, [sp, #0x20]
        0x910143FF,  # 281: add sp, sp, #0x50
        0xD65F03C0,  # 282: ret
        0xD503201F,  # 283: nop
        # skip_ios16_check_rd (offset +0x470, index 284):
        encode_adrp(11, tramp_va + 284 * 4, 0xFFFFFFF007AD6000),  # 284: adrp x11, 0xfffffff007ad6000
        0xF945316B,  # 285: ldr x11, [x11, #0xa60] (PE_state.bootArgs)
        0xB40000CB,  # 286: cbz x11, L_hide_p1 (+0x18 -> index 292)
        0xB9406D6B,  # 287: ldr w11, [x11, #0x6c] (*(uint32_t *)&bootArgs->CommandLine[0])
        0x528C8E4C,  # 288: movz w12, #0x6472 ("rd")
        0x72ADA7AC,  # 289: movk w12, #0x6d3d, lsl #16 ("=m" -> 0x6d3d6472 = "rd=m")
        0x6B0C017F,  # 290: cmp w11, w12
        0x54000000 | (((74 - 291) & 0x7FFFF) << 5),  # 291: b.eq L_orig_ign (index 74, --diag ramdisk mode)
        0x52800020,  # 292: L_hide_p1: mov w0, #1 (ignore disk0s1 in --dualboot / --dualboot-sep!)
        0xD65F03C0,  # 293: ret
        # is_sep_enabled_dt (offset +0x498, index 294):
        # Returns w0 = 1 iff /chosen/sepfw-load-at-boot >= 4 B and *(uint32_t *)val != 0; else w0 = 0.
        0xA9BD7BFD,  # 294: stp fp, lr, [sp, #-0x30]!
        0x910003FD,  # 295: mov fp, sp
        0xA9017FFF,  # 296: stp xzr, xzr, [sp, #0x10]
        0xF90013FF,  # 297: str xzr, [sp, #0x20]
        0xD2800000,  # 298: mov x0, #0
        encode_adr(1, tramp_va + 299 * 4, str_chosen_va),  # 299: adr x1, "/chosen"
        0x910063E2,  # 300: add x2, sp, #0x18
        encode_branch(0b100101, tramp_va + 301 * 4, 0xFFFFFFF00870E804),  # 301: bl SecureDTLookupEntry
        0x7100041F,  # 302: cmp w0, #1
        0x54000001 | (((sep_dt_zero_idx - 303) & 0x7FFFF) << 5),  # 303: b.ne L_sep_dt_zero
        0xF9400FE0,  # 304: ldr x0, [sp, #0x18]
        0xB4000000 | (((sep_dt_zero_idx - 305) & 0x7FFFF) << 5) | 0,  # 305: cbz x0, L_sep_dt_zero
        encode_adr(1, tramp_va + 306 * 4, str_sepfw_va),  # 306: adr x1, "sepfw-load-at-boot"
        0x910043E2,  # 307: add x2, sp, #0x10
        0x910083E3,  # 308: add x3, sp, #0x20
        encode_branch(0b100101, tramp_va + 309 * 4, 0xFFFFFFF00870EAA0),  # 309: bl SecureDTGetProperty
        0x7100041F,  # 310: cmp w0, #1
        0x54000001 | (((sep_dt_zero_idx - 311) & 0x7FFFF) << 5),  # 311: b.ne L_sep_dt_zero
        0xB94023E8,  # 312: ldr w8, [sp, #0x20]
        0x7100111F,  # 313: cmp w8, #4
        0x54000003 | (((sep_dt_zero_idx - 314) & 0x7FFFF) << 5),  # 314: b.lo L_sep_dt_zero
        0xF9400BE8,  # 315: ldr x8, [sp, #0x10]
        0xB4000000 | (((sep_dt_zero_idx - 316) & 0x7FFFF) << 5) | 8,  # 316: cbz x8, L_sep_dt_zero
        0xB9400108,  # 317: ldr w8, [x8]
        0x7100011F,  # 318: cmp w8, #0
        0x1A9F07E0,  # 319: cset w0, ne
        0xA8C37BFD,  # 320: ldp fp, lr, [sp], #0x30
        0xD65F03C0,  # 321: ret
        0x52800000,  # 322: L_sep_dt_zero: mov w0, #0
        0xA8C37BFD,  # 323: ldp fp, lr, [sp], #0x30
        0xD65F03C0,  # 324: ret
        # sep_wait_ep_084 (offset +0x514, index 325):
        # Dynamic timeout for AppleSEPManager xART endpoint wait (50 ms until seputil sets sep-booted=true so early
        # launchd exclaves-boot/fsck/mount-phase-1 never stalls 45s*N; 45000 ms once sep-booted=true):
        0xA9BE53F3,  # 325: stp x19, x20, [sp, #-0x20]!
        0xA9017BFD,  # 326: stp fp, lr, [sp, #0x10]
        0x910043FD,  # 327: add fp, sp, #0x10
        0xAA0003F3,  # 328: mov x19, x0
        encode_branch(0b100101, tramp_va + 329 * 4, tramp_va + sep_ready_fn_idx * 4),  # 329: bl is_sep_ready
        0x7100001F,  # 330: cmp w0, #0
        0x52800648,  # 331: mov w8, #50
        0x5295F909,  # 332: mov w9, #45000
        0x1A881121,  # 333: csel w1, w9, w8, ne
        0xAA1303E0,  # 334: mov x0, x19
        0xA9417BFD,  # 335: ldp fp, lr, [sp, #0x10]
        0xA8C253F3,  # 336: ldp x19, x20, [sp], #0x20
        encode_branch(0b000101, tramp_va + 337 * 4, 0xFFFFFFF0095FE084),  # 337: b 0xfffffff0095fe084
        # sep_wait_ep_124 (offset +0x548, index 338):
        0xA9BE53F3,  # 338: stp x19, x20, [sp, #-0x20]!
        0xA9017BFD,  # 339: stp fp, lr, [sp, #0x10]
        0x910043FD,  # 340: add fp, sp, #0x10
        0xAA0003F3,  # 341: mov x19, x0
        encode_branch(0b100101, tramp_va + 342 * 4, tramp_va + sep_ready_fn_idx * 4),  # 342: bl is_sep_ready
        0x7100001F,  # 343: cmp w0, #0
        0x52800648,  # 344: mov w8, #50
        0x5295F909,  # 345: mov w9, #45000
        0x1A881121,  # 346: csel w1, w9, w8, ne
        0xAA1303E0,  # 347: mov x0, x19
        0xA9417BFD,  # 348: ldp fp, lr, [sp, #0x10]
        0xA8C253F3,  # 349: ldp x19, x20, [sp], #0x20
        encode_branch(0b000101, tramp_va + 350 * 4, 0xFFFFFFF0095FE124),  # 350: b 0xfffffff0095fe124
        # sks_check_sep_rc (offset +0x57c, index 351):
        # Hooked at AppleSEPKeyStore::get_device_state 0xfffffff0095a2854: if hardware sepi returned w0 == 0,
        # proceed with real SEP device state (0xfffffff0095a2858); if sepi returned non-zero because Data26 is
        # unencrypted (no Data keybag created under BPR + boot-ios-diagnostics=1), fall back to unlocked DER state.
        0x35000040,  # 351: cbnz w0, L_sks_fb_zero (+0x8 -> index 353)
        encode_branch(0b000101, tramp_va + 352 * 4, 0xFFFFFFF0095A2858),  # 352: b 0xfffffff0095a2858
        0xB90053FF,  # 353: L_sks_fb_zero: str wzr, [sp, #0x50]
        0x6F00E400,  # 354: movi.2d v0, #0000000000000000
        0xAD0183E0,  # 355: stp q0, q0, [sp, #0x30]
        0xAD0083E0,  # 356: stp q0, q0, [sp, #0x10]
        0x3D8003E0,  # 357: str q0, [sp]
        encode_branch(0b000101, tramp_va + 358 * 4, tramp_va + 57 * 4),  # 358: b L_sks_nosep (index 57)
        0xD503201F,  # 359: nop
        # scm_set_timeout (offset +0x5a0, index 360):
        # Dynamic timeout (in nanoseconds, x1) for AppleSEPCredentialManager "sep-endpoint,scrd" & AppleSEPGenericTransfer
        # wait sites (0x2581C48, 0x25884C0, 0x2597170, 0x25972C0): preserves x0 (OSDictionary *matching), sets x1 = 67.11 ms
        # before seputil finishes booting SEP (and in no-SEP mode), and x1 = 68.72 s once sep-booted == true.
        0xA9BE53F3,  # 360: stp x19, x20, [sp, #-0x20]!
        0xA9017BFD,  # 361: stp fp, lr, [sp, #0x10]
        0x910043FD,  # 362: add fp, sp, #0x10
        0xAA0003F3,  # 363: mov x19, x0
        encode_branch(0b100101, tramp_va + 364 * 4, tramp_va + sep_ready_fn_idx * 4),  # 364: bl is_sep_ready
        0x7100001F,  # 365: cmp w0, #0
        0xD2A08008,  # 366: movz x8, #0x0400, lsl #16 (67,108,864 ns = 67.11 ms)
        0xD2C00209,  # 367: movz x9, #0x0010, lsl #32 (68,719,476,736 ns = 68.72 s)
        0x9A881121,  # 368: csel x1, x9, x8, ne
        0xAA1303E0,  # 369: mov x0, x19
        0xA9417BFD,  # 370: ldp fp, lr, [sp, #0x10]
        0xA8C253F3,  # 371: ldp x19, x20, [sp], #0x20
        0xD65F03C0,  # 372: ret
        0xD503201F,  # 373: nop
        0xD503201F,  # 374: nop
        0xD503201F,  # 375: nop
        # sep_alloc_sepfw_mem (offset +0x5e0, index 376):
        # Hooked at AppleSEPFirmware::_setupSepFirmwareMemoryRegion 0xfffffff0095eb678 (foff 0x025e7678):
        # Stage-2 iBEC (0x19c080520 / 0x19c081230) deletes /chosen/memory-map "SEPFW" unless 'rsepfirmware' was staged.
        # When booting --dualboot-sep without rsepfirmware (so physical SEP remains in SEPROM for userland seputil),
        # lookupMemoryMapRange(memoryMap, "SEPFW") (0xfffffff0096035fc) returns NULL and panics at AppleSEPFirmware.cpp:209.
        # Allocate an 8 MiB (0x00800000 > 6.31 MB sep-firmware.img4), 16 KiB-aligned scatter-gather IOBufferMemoryDescriptor
        # (options = 0x03 = kIODirectionInOut, WITHOUT 0x10 kIOMemoryPhysicallyContiguous, which loops forever inside
        # cpm_allocate -> VM_PAGE_WAIT() when 512 contiguous 16 KiB pages are fragmented after launchd/fsck; dart-sep maps
        # scatter-gather physical segments page-by-page in AppleSEPFirmware::_mapMemoryDART 0xfffffff0095ec084).
        0xA9BF7BFD,  # 376: stp fp, lr, [sp, #-0x10]!
        0x910003FD,  # 377: mov fp, sp
        encode_branch(0b100101, tramp_va + 378 * 4, 0xFFFFFFF0096035FC),  # 378: bl lookupMemoryMapRange("SEPFW")
        0xB50000A0,  # 379: cbnz x0, L_sepfw_ret (+0x14 -> index 384)
        0x52800060,  # 380: mov w0, #0x3 (kIODirectionInOut scatter-gather for dart-sep; zero cpm_allocate hang)
        0xD2A01001,  # 381: movz x1, #0x0080, lsl #16 (0x00800000 = 8 MiB)
        0xD2880002,  # 382: movz x2, #0x4000 (16 KiB page alignment)
        encode_branch(0b100101, tramp_va + 383 * 4, 0xFFFFFFF0086569EC),  # 383: bl IOBufferMemoryDescriptor::withOptions
        0xA8C17BFD,  # 384: L_sepfw_ret: ldp fp, lr, [sp], #0x10
        0xD65F03C0,  # 385: ret
        # sep_map_sepfw_mem (offset +0x608, index 386):
        # Hooked at AppleSEPFirmware::_setupSepFirmwareMemoryRegion 0xfffffff0095eb684 (foff 0x025e7684):
        # Stock sub_fffffff0096036d0 creates a kIOMapStatic (0x01000000) mapping at ml_static_ptovirt(getPhysicalAddress()),
        # which is valid ONLY for physically-contiguous /chosen/memory-map "SEPFW" ranges (IOGeneralMemoryDescriptor).
        # For our scatter-gather IOBufferMemoryDescriptor (vtable+0x10 == 0xfffffff007ad3bd8 + kaslr_slide), call
        # IOMemoryDescriptor::map(options = 0) (0xfffffff0086623b0) to map its true 8 MiB virtually-contiguous kernel buffer.
        0xF9400010,  # 386: ldr x16, [x0]
        0xDAC147F0,  # 387: xpacd x16
        encode_adrp(17, tramp_va + 388 * 4, 0xFFFFFFF007AD3000),  # 388: adrp x17, 0xfffffff007ad3000 (KASLR-invariant)
        0x912F6231,  # 389: add x17, x17, #0xbd8 (IOBufferMemoryDescriptor vtable+0x10 = 0xfffffff007ad3bd8 + slide)
        0xEB11021F,  # 390: cmp x16, x17
        0x54000061,  # 391: b.ne L_sepfw_map_stock (+0xc -> index 394)
        0x52800001,  # 392: mov w1, #0 (IOOptionBits options = 0 -> kIOMapAnywhere)
        encode_branch(0b000101, tramp_va + 393 * 4, 0xFFFFFFF0086623B0),  # 393: b IOMemoryDescriptor::map(IOOptionBits)
        encode_branch(0b000101, tramp_va + 394 * 4, 0xFFFFFFF0096036D0),  # 394: L_sepfw_map_stock: b sub_fffffff0096036d0
        0xD503201F,  # 395: nop
        # is_sep_ready (offset +0x630, index 396):
        # Returns w0 = 0 until AppleSEPManager::_sepBooted (0xfffffff0095fe688) sets "sep-booted" = kOSBooleanTrue,
        # and w0 = 1 thereafter (KASLR-slide-invariant __DATA flag at sep_state_va).
        encode_adrp(8, tramp_va + 396 * 4, sep_state_va & ~0xFFF),  # 396: adrp x8, sep_state_page
        0xB9400100 | (sep_state_uimm12 << 10),  # 397: ldr w0, [x8, #sep_state_off]
        0xD65F03C0,  # 398: ret
        0xD503201F,  # 399: nop
        # mark_sep_booted (offset +0x640, index 400):
        # Hooked at AppleSEPManager::_sepBooted 0xfffffff0095fe68c (foff 0x025fa68c, replacing `mov x0, #0` right after
        # `this->setProperty("sep-booted", kOSBooleanTrue)`): marks sep_state_va = 1 and restores x0 = 0.
        encode_adrp(8, tramp_va + 400 * 4, sep_state_va & ~0xFFF),  # 400: adrp x8, sep_state_page
        0x52800029,  # 401: mov w9, #1
        0xB9000109 | (sep_state_uimm12 << 10),  # 402: str w9, [x8, #sep_state_off]
        0xD2800000,  # 403: mov x0, #0
        0xD65F03C0,  # 404: ret
        0xD503201F,  # 405: nop
        0xD503201F,  # 406: nop
        0xD503201F,  # 407: nop
        # sep_copyin_hook (offset +0x660, index 408):
        # Hooked at AppleSEPFirmware::initWithMemory 0xfffffff0095eaffc (foff 0x025e6ffc, replacing `bl _copyInData`):
        # Runs stock AppleSEPFirmware::_copyInData (0xfffffff0095eb7b4) first so all IOMemoryDescriptor validations and
        # optional supplemental buffers stay intact; then for Normal OS SEPI ([this + 0xb8] != 0; AppleSEPUserClient passes
        # w3 = 1 for seputil Normal OS and w3 = 0 for Restore), queries live IOKit [this + 0xa8] (_memory_map =
        # IODeviceTree:/chosen/memory-map)->getProperty("RAMDisk") (vtable+0x118, PAC 0x37a5, +0 retain just like stock
        # lookupMemoryMapRange 0xfffffff0096035fc), maps {pa, rd_sz} via ml_static_ptovirt (0xfffffff0080a352c, reserved in
        # mdev[0] by IOFindBSDRoot), locates our per-boot live-SNON TSS-signed "XS26SEPI" IMG4 bundle (at offset 0 or
        # 16B-aligned after "XS26MTFW"), copies it 8B-at-a-time into _sep_firmware_map->getVirtualAddress(), updates
        # [this + 0xa0] = sepi_len, zeroes trailing bytes, and logs live-SNON / miss stage via IOLog (0xfffffff0085e960c).
        0xD10183FF,  # 408: sub sp, sp, #0x60
        0xA90263F7,  # 409: stp x23, x24, [sp, #0x20]
        0xA9035BF5,  # 410: stp x21, x22, [sp, #0x30]
        0xA90453F3,  # 411: stp x19, x20, [sp, #0x40]
        0xA9057BFD,  # 412: stp fp, lr, [sp, #0x50]
        0x910143FD,  # 413: add fp, sp, #0x50
        0xAA0003F3,  # 414: mov x19, x0 (this = AppleSEPFirmware *)
        encode_branch(0b100101, tramp_va + 415 * 4, 0xFFFFFFF0095EB7B4),  # 415: bl AppleSEPFirmware::_copyInData
        0xB940BA68,  # 416: ldr w8, [x19, #0xb8] (_is_os_sep: 1=seputil Normal OS, 0=Restore)
        0x34000FA8,  # 417: cbz w8, L_sepi_done (index 542)
        0x52800034,  # 418: mov w20, #0x1 (st=1: _sep_firmware_map == NULL)
        0xF9404A68,  # 419: ldr x8, [x19, #0x90]
        0xB4000EE8,  # 420: cbz x8, L_sepi_miss (index 539)
        0x52800054,  # 421: mov w20, #0x2 (st=2: _memory_map == NULL)
        0xF9405660,  # 422: ldr x0, [x19, #0xa8] (_memory_map = IODeviceTree:/chosen/memory-map)
        0xB4000E80,  # 423: cbz x0, L_sepi_miss (index 539)
        0x52800074,  # 424: mov w20, #0x3 (st=3: getProperty("RAMDisk") == NULL)
        0xF9400010,  # 425: ldr x16, [x0]
        0xAA0003F1,  # 426: mov x17, x0
        0xF2F9B431,  # 427: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 428: autda x16, x17
        0x91046210,  # 429: add x16, x16, #0x118 (IORegistryEntry::getProperty(const char *) const, +0 retain)
        0xF9400208,  # 430: ldr x8, [x16]
        encode_adr(1, tramp_va + 431 * 4, str_ramdisk_va),  # 431: adr x1, "RAMDisk"
        0xAA1003F1,  # 432: mov x17, x16
        0xF2E6F4B1,  # 433: movk x17, #0x37a5, lsl #48
        0xD73F0911,  # 434: blraa x8, x17
        0xB4000D00,  # 435: cbz x0, L_sepi_miss (index 539)
        0xAA0003F5,  # 436: mov x21, x0 (OSData *rd_prop, unretained)
        0x52800094,  # 437: mov w20, #0x4 (st=4: getLength() != 16)
        0xF94002B0,  # 438: ldr x16, [x21]
        0xAA1503F1,  # 439: mov x17, x21
        0xF2F9B431,  # 440: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 441: autda x16, x17
        0x91028210,  # 442: add x16, x16, #0xa0 (OSData::getLength)
        0xF9400208,  # 443: ldr x8, [x16]
        0xAA1503E0,  # 444: mov x0, x21
        0xAA1003F1,  # 445: mov x17, x16
        0xF2F77371,  # 446: movk x17, #0xbb9b, lsl #48
        0xD73F0911,  # 447: blraa x8, x17
        0x7100401F,  # 448: cmp w0, #0x10
        0x54000B41,  # 449: b.ne L_sepi_miss (index 539)
        0x528000B4,  # 450: mov w20, #0x5 (st=5: getBytesNoCopy() / pa / rd_sz invalid)
        0xF94002B0,  # 451: ldr x16, [x21]
        0xAA1503F1,  # 452: mov x17, x21
        0xF2F9B431,  # 453: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 454: autda x16, x17
        0x91036210,  # 455: add x16, x16, #0xd8 (OSData::getBytesNoCopy)
        0xF9400208,  # 456: ldr x8, [x16]
        0xAA1503E0,  # 457: mov x0, x21
        0xAA1003F1,  # 458: mov x17, x16
        0xF2FA4811,  # 459: movk x17, #0xd240, lsl #48
        0xD73F0911,  # 460: blraa x8, x17
        0xB40009C0,  # 461: cbz x0, L_sepi_miss (index 539)
        0xA9405800,  # 462: ldp x0, x22, [x0] (pa, rd_sz)
        0xB4000980,  # 463: cbz x0, L_sepi_miss (index 539)
        0xF100C2DF,  # 464: cmp x22, #0x30
        0x54000949,  # 465: b.ls L_sepi_miss (index 539)
        0x528000D4,  # 466: mov w20, #0x6 (st=6: ml_static_ptovirt == NULL)
        encode_branch(0b100101, tramp_va + 467 * 4, 0xFFFFFFF0080A352C),  # 467: bl ml_static_ptovirt
        0xB40008E0,  # 468: cbz x0, L_sepi_miss (index 539)
        0xAA0003F5,  # 469: mov x21, x0 (rd_va)
        0x528000F4,  # 470: mov w20, #0x7 (st=7: XS26SEPI header offset > rd_sz)
        0xF94002A8,  # 471: ldr x8, [x21]
        encode_adr(9, tramp_va + 472 * 4, lit_mtfw_magic_va),  # 472: adr x9, lit_mtfw_magic ("XS26MTFW")
        0xF9400129,  # 473: ldr x9, [x9]
        0xEB09011F,  # 474: cmp x8, x9
        0x540000A1,  # 475: b.ne L_sepi_zero_off (index 480)
        0xB9400AAA,  # 476: ldr w10, [x21, #0x8] (mt_len)
        0x91007D4A,  # 477: add x10, x10, #0x1f
        0x927CED4A,  # 478: and x10, x10, #0xfffffffffffffff0
        0x14000002,  # 479: b L_sepi_chk (index 481)
        0xD280000A,  # 480: L_sepi_zero_off: mov x10, #0x0
        0x9100414B,  # 481: L_sepi_chk: add x11, x10, #0x10
        0xEB16017F,  # 482: cmp x11, x22
        0x54000708,  # 483: b.hi L_sepi_miss (index 539)
        0x52800114,  # 484: mov w20, #0x8 (st=8: XS26SEPI magic not present)
        0x8B0A02B7,  # 485: add x23, x21, x10 (sepi_hdr_va)
        0xF94002E8,  # 486: ldr x8, [x23]
        encode_adr(9, tramp_va + 487 * 4, lit_sepi_magic_va),  # 487: adr x9, lit_sepi_magic ("XS26SEPI")
        0xF9400129,  # 488: ldr x9, [x9]
        0xEB09011F,  # 489: cmp x8, x9
        0x54000621,  # 490: b.ne L_sepi_miss (index 539)
        0x52800134,  # 491: mov w20, #0x9 (st=9: sepi_len / DER tag / dst_va invalid)
        0xB9400AF8,  # 492: ldr w24, [x23, #0x8] (sepi_len)
        0x340005D8,  # 493: cbz w24, L_sepi_miss (index 539)
        0xD2A01009,  # 494: movz x9, #0x0080, lsl #16 (0x800000 = 8 MiB)
        0xEB09031F,  # 495: cmp x24, x9
        0x54000568,  # 496: b.hi L_sepi_miss (index 539)
        0x8B180168,  # 497: add x8, x11, x24
        0xEB16011F,  # 498: cmp x8, x22
        0x54000508,  # 499: b.hi L_sepi_miss (index 539)
        0x394042E8,  # 500: ldrb w8, [x23, #0x10] (ASN.1 DER SEQUENCE tag 0x30)
        0x7100C11F,  # 501: cmp w8, #0x30
        0x540004A1,  # 502: b.ne L_sepi_miss (index 539)
        0xF9404A60,  # 503: ldr x0, [x19, #0x90] (_sep_firmware_map)
        0xF9400010,  # 504: ldr x16, [x0]
        0xAA0003F1,  # 505: mov x17, x0
        0xF2F9B431,  # 506: movk x17, #0xcda1, lsl #48
        0xDAC11A30,  # 507: autda x16, x17
        0xF8478E08,  # 508: ldr x8, [x16, #0x78]! (IOMemoryMap::getVirtualAddress)
        0xAA1003F1,  # 509: mov x17, x16
        0xF2E69ED1,  # 510: movk x17, #0x34f6, lsl #48
        0xD73F0911,  # 511: blraa x8, x17
        0xB4000360,  # 512: cbz x0, L_sepi_miss (index 539)
        0x910042E9,  # 513: add x9, x23, #0x10 (src = sepi_hdr_va + 16)
        0xAA0003EA,  # 514: mov x10, x0 (dst = dst_va)
        0xD343FF0B,  # 515: lsr x11, x24, #3 (qwords = sepi_len >> 3)
        0xB40000AB,  # 516: cbz x11, L_sepi_copy_rem (index 521)
        0xF8408528,  # 517: L_sepi_copy8: ldr x8, [x9], #0x8
        0xF8008548,  # 518: str x8, [x10], #0x8
        0xF100056B,  # 519: subs x11, x11, #0x1
        0x54FFFFA1,  # 520: b.ne L_sepi_copy8 (index 517)
        0x92400B0B,  # 521: L_sepi_copy_rem: and x11, x24, #0x7
        0xB40000AB,  # 522: cbz x11, L_sepi_after_copy (index 527)
        0x38401528,  # 523: L_sepi_copy1: ldrb w8, [x9], #0x1
        0x38001548,  # 524: strb w8, [x10], #0x1
        0xF100056B,  # 525: subs x11, x11, #0x1
        0x54FFFFA1,  # 526: b.ne L_sepi_copy1 (index 523)
        0xF940526C,  # 527: L_sepi_after_copy: ldr x12, [x19, #0xa0] (old_len)
        0xF9005278,  # 528: str x24, [x19, #0xa0] (_sep_firmware_length = sepi_len)
        0xEB0C031F,  # 529: cmp x24, x12
        0x540000A2,  # 530: b.hs L_sepi_log (index 535)
        0xCB18018B,  # 531: sub x11, x12, x24
        0x3800155F,  # 532: L_sepi_zero: strb wzr, [x10], #0x1
        0xF100056B,  # 533: subs x11, x11, #0x1
        0x54FFFFC1,  # 534: b.ne L_sepi_zero (index 532)
        0xF90003F8,  # 535: L_sepi_log: str x24, [sp]
        encode_adr(0, tramp_va + 536 * 4, str_sepi_log_va),  # 536: adr x0, "XS26SEPI: live-SNON %u B\n"
        encode_branch(0b100101, tramp_va + 537 * 4, 0xFFFFFFF0085E960C),  # 537: bl IOLog
        0x14000004,  # 538: b L_sepi_done (index 542)
        0xF90003F4,  # 539: L_sepi_miss: str x20, [sp]
        encode_adr(0, tramp_va + 540 * 4, str_sepi_miss_va),  # 540: adr x0, "XS26SEPI: miss st=%u\n"
        encode_branch(0b100101, tramp_va + 541 * 4, 0xFFFFFFF0085E960C),  # 541: bl IOLog
        0xA9457BFD,  # 542: L_sepi_done: ldp fp, lr, [sp, #0x50]
        0xA94453F3,  # 543: ldp x19, x20, [sp, #0x40]
        0xA9435BF5,  # 544: ldp x21, x22, [sp, #0x30]
        0xA94263F7,  # 545: ldp x23, x24, [sp, #0x20]
        0x910183FF,  # 546: add sp, sp, #0x60
        0xD65F03C0,  # 547: ret
    ]
    assert len(tramp_insns) == 548
    str_blob = (
        b"/chosen\x00"
        + b"xnu-boot-args\x00"
        + b"xnu-root-matching\x00"
        + b"root-matching\x00"
        + b"boot-manifest-hash\x00"
        + (b"\x00" * 7)
    )
    assert len(str_blob) == 80
    mtfw_tail_blob = (
        b"XS26MTFW"
        + b"C1R1FC0,3\x00"
        + b"/chosen/memory-map\x00"
        + b"RAMDisk\x00"
        + (b"\x00" * 3)
    )
    assert len(mtfw_tail_blob) == 48
    sepfw_tail_blob = (
        b"sepfw-load-at-boot\x00"
        + (b"\x00" * 5)
        + b"XS26SEPI"
        + b"XS26SEPI: live-SNON %u B\n\x00"
        + b"XS26SEPI: miss st=%u\n\x00"
    )
    assert len(sepfw_tail_blob) == 80
    tramp_blob = (
        struct.pack(f"<{len(tramp_insns)}I", *tramp_insns)
        + str_blob
        + bmh_digest
        + mtfw_tail_blob
        + sepfw_tail_blob
    )
    if len(tramp_blob) > 0x1000:
        raise RuntimeError(f"tramp_blob overflow: {len(tramp_blob)} > 0x1000")
    out_buf[tramp_fo : tramp_fo + len(tramp_blob)] = tramp_blob

    mt_pers_hook_va = 0xFFFFFFF009049DE0
    mt_pers_hook_fo = mt_pers_hook_va - kbase_m5
    (orig_mt_pers_insn,) = struct.unpack_from("<I", out_buf, mt_pers_hook_fo)
    if orig_mt_pers_insn != 0xD73F0911:
        raise RuntimeError(f"Unexpected AHTBootloaderHBPP::cacheProviderConfig hook insn: 0x{orig_mt_pers_insn:08x}")
    struct.pack_into("<I", out_buf, mt_pers_hook_fo, encode_branch(0b100101, mt_pers_hook_va, tramp_va + mt_pers_fn_idx * 4))

    aid_preload_hook_va = 0xFFFFFFF009140724
    aid_preload_hook_fo = aid_preload_hook_va - kbase_m5
    (orig_aid_preload_insn,) = struct.unpack_from("<I", out_buf, aid_preload_hook_fo)
    if orig_aid_preload_insn != 0x52800034:
        raise RuntimeError(f"Unexpected AIDImageDownloader::init hook insn: 0x{orig_aid_preload_insn:08x}")
    struct.pack_into("<I", out_buf, aid_preload_hook_fo, encode_branch(0b100101, aid_preload_hook_va, tramp_va + aid_preload_fn_idx * 4))

    sci_hook_va = 0xFFFFFFF008672A6C
    sci_hook_fo = sci_hook_va - kbase_m5
    sci_orig = struct.unpack_from("<III", out_buf, sci_hook_fo)
    if sci_orig != (0xAA0103E0, 0xAA0203E1, 0x940276C0):
        raise RuntimeError(f"Unexpected IOPlatformExpert::setConsoleInfo insns: {[hex(x) for x in sci_orig]}")
    struct.pack_into(
        "<III",
        out_buf,
        sci_hook_fo,
        encode_branch(0b100101, sci_hook_va, tramp_va + sci_fn_idx * 4),
        0xD503201F,
        0xD503201F,
    )

    afu_hook_va = 0xFFFFFFF008E47E10
    afu_hook_fo = afu_hook_va - kbase_m5
    afu_orig = struct.unpack_from("<IIII", out_buf, afu_hook_fo)
    if afu_orig != (0xB4000221, 0x35000214, 0xAA0103E0, 0x940B3165):
        raise RuntimeError(f"Unexpected AppleFirmwareUpdateKext::firmwareExecutionCallback insns: {[hex(x) for x in afu_orig]}")
    struct.pack_into(
        "<IIII",
        out_buf,
        afu_hook_fo,
        encode_branch(0b100101, afu_hook_va, tramp_va + afu_fn_idx * 4),
        0xD503201F,
        0xD503201F,
        0xD503201F,
    )

    hook_site_va = 0xFFFFFFF008710BC4
    hook_site_fo = hook_site_va - kbase_m5
    (orig_hook_insn,) = struct.unpack_from("<I", out_buf, hook_site_fo)
    if orig_hook_insn != 0x97FFFCEF:
        raise RuntimeError(f"Unexpected PE_init_platform hook insn: 0x{orig_hook_insn:08x}")
    struct.pack_into("<I", out_buf, hook_site_fo, encode_branch(0b100101, hook_site_va, tramp_va + 27 * 4))

    rm_hook_va = 0xFFFFFFF0086D55BC
    rm_hook_fo = rm_hook_va - kbase_m5
    (orig_rm_insn,) = struct.unpack_from("<I", out_buf, rm_hook_fo)
    if orig_rm_insn != 0xD73F0911:
        raise RuntimeError(f"Unexpected IOFindBSDRoot getProperty hook insn: 0x{orig_rm_insn:08x}")
    struct.pack_into("<I", out_buf, rm_hook_fo, encode_branch(0b100101, rm_hook_va, tramp_va + 32 * 4))

    sks_hook_va = 0xFFFFFFF0095A281C
    sks_hook_fo = sks_hook_va - kbase_m5
    (orig_sks_insn,) = struct.unpack_from("<I", out_buf, sks_hook_fo)
    if orig_sks_insn != 0x90000010:
        raise RuntimeError(f"Unexpected AppleSEPKeyStore::get_device_state hook insn: 0x{orig_sks_insn:08x}")
    struct.pack_into("<I", out_buf, sks_hook_fo, encode_branch(0b000101, sks_hook_va, tramp_va + 52 * 4))

    sks_rc_hook_va = 0xFFFFFFF0095A2854
    sks_rc_hook_fo = sks_rc_hook_va - kbase_m5
    (orig_sks_rc_insn,) = struct.unpack_from("<I", out_buf, sks_rc_hook_fo)
    if orig_sks_rc_insn != 0x350004E0:
        raise RuntimeError(f"Unexpected AppleSEPKeyStore::get_device_state rc insn: 0x{orig_sks_rc_insn:08x}")
    struct.pack_into("<I", out_buf, sks_rc_hook_fo, encode_branch(0b000101, sks_rc_hook_va, tramp_va + sks_rc_idx * 4))

    scm_avail_va = 0xFFFFFFF009585B2C
    scm_avail_fo = scm_avail_va - kbase_m5
    (orig_scm_avail_insn,) = struct.unpack_from("<I", out_buf, scm_avail_fo)
    if orig_scm_avail_insn != 0xD503237F:
        raise RuntimeError(f"Unexpected AppleSEPCredentialManager::isSEPAvailable insn: 0x{orig_scm_avail_insn:08x}")
    struct.pack_into("<I", out_buf, scm_avail_fo, encode_branch(0b000101, scm_avail_va, tramp_va + sep_ready_fn_idx * 4))

    scm_use_sep_va = 0xFFFFFFF009585BE8
    scm_use_sep_fo = scm_use_sep_va - kbase_m5
    (orig_scm_insn,) = struct.unpack_from("<I", out_buf, scm_use_sep_fo)
    if orig_scm_insn != 0x52800020:
        raise RuntimeError(f"Unexpected AppleSEPCredentialManager::shouldUseSEP insn: 0x{orig_scm_insn:08x}")
    struct.pack_into("<I", out_buf, scm_use_sep_fo, encode_branch(0b000101, scm_use_sep_va, tramp_va + sep_ready_fn_idx * 4))

    scm_wait_foffs = (
        0x2581C48,
        0x25884C0,
        0x2597170,
        0x25972C0,
    )
    for scm_fo in scm_wait_foffs:
        scm_va = kbase_m5 + scm_fo
        (cur_scm_w,) = struct.unpack_from("<I", out_buf, scm_fo)
        if cur_scm_w != 0x92800001:
            raise RuntimeError(f"Unexpected AppleSEPCredentialManager wait insn at foff 0x{scm_fo:x}: 0x{cur_scm_w:08x}")
        struct.pack_into("<I", out_buf, scm_fo, encode_branch(0b100101, scm_va, tramp_va + scm_wait_idx * 4))

    for ep_va, expected_ep_insn, target_idx in (
        (0xFFFFFFF0095EE010, 0x9400401D, sep_w084_idx),
        (0xFFFFFFF0095EE1D0, 0x94003FAD, sep_w084_idx),
        (0xFFFFFFF0095EEA20, 0x94003DC1, sep_w124_idx),
        (0xFFFFFFF0095EB678, 0x94005FE1, sepfw_mem_idx),
        (0xFFFFFFF0095EB684, 0x94006013, sepfw_map_idx),
        (0xFFFFFFF0095FE68C, 0xD2800000, mark_sep_booted_idx),
        (0xFFFFFFF0095EAFFC, 0x940001EE, sep_copyin_idx),
    ):
        ep_fo = ep_va - kbase_m5
        (cur_ep_insn,) = struct.unpack_from("<I", out_buf, ep_fo)
        if cur_ep_insn != expected_ep_insn:
            raise RuntimeError(f"Unexpected AppleSEPManager ep wait insn at 0x{ep_va:x}: 0x{cur_ep_insn:08x}")
        struct.pack_into("<I", out_buf, ep_fo, encode_branch(0b100101, ep_va, tramp_va + target_idx * 4))

    apfs_probe_hook_va = 0xFFFFFFF00A376644
    apfs_probe_hook_fo = apfs_probe_hook_va - kbase_m5
    (orig_apfs_probe_insn,) = struct.unpack_from("<I", out_buf, apfs_probe_hook_fo)
    if orig_apfs_probe_insn != 0x97FF9800:
        raise RuntimeError(f"Unexpected AppleAPFSContainerScheme::probe hook insn: 0x{orig_apfs_probe_insn:08x}")
    struct.pack_into("<I", out_buf, apfs_probe_hook_fo, encode_branch(0b100101, apfs_probe_hook_va, tramp_va + 66 * 4))

    print(
        f"[+] Applied {len(console_edits)} console/SEP/USB/APFS edits, preserved genuine sep-booted, "
        f"& emitted dynamic SEP/no-SEP + rd-aware disk0s1 isolation trampolines at 0x{tramp_va:x}"
    )

    os.makedirs("build", exist_ok=True)
    out_raw = "build/kernelcache.d321ap_26.raw"
    out_im4p = "build/kernelcache.d321ap_26.im4p"
    with open(out_raw, "wb") as f:
        f.write(out_buf)
    print(f"[+] Wrote relocated kernelcache: {out_raw} ({len(out_buf)/1048576:.2f} MB)")

    subprocess.run(
        [
            "ipsw",
            "img4",
            "im4p",
            "create",
            "--type",
            "krnl",
            "--version",
            "KernelCacheBuilder-26.0.1-d321ap",
            "--compress",
            "lzfse",
            "--output",
            out_im4p,
            out_raw,
        ],
        check=True,
    )
    print(f"[+] Packed LZFSE IM4P: {out_im4p}")


if __name__ == "__main__":
    main()
