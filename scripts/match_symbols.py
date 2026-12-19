#!/usr/bin/env python3
"""
Cross-Kernel ABI, Vtable & Symbol Matcher (Darwin 24 / iOS 18.7.12 -> Darwin 25 / iOS 26.0.1).
Uses:
  - PascalCase OSMetaClass metadata (`Name`, `Bundle`, `Size`, `Ctor`, `MetaPtr`, `SuperMeta`, `MetaVtableAddr`, `VtableAddr`)
  - Full per-slot vtable dumps (`cpp_*.json`)
  - Unique C-string xref function anchors across all 211 shared kexts + `com.apple.kernel`
  - Multi-round isomorphic call-graph (`BL`/`B`) & data/GOT (`ADRP+ADD`, `ADRP+LDR64` + deref) propagation
"""
import bisect
import json
import struct
import sys
from collections import Counter, defaultdict

from inspect_fixup_chains import build_address_owner_map, collect_all_fixups, find_owner
from inspect_kexts import XS_TARGET_KEXTS, parse_macho_header

PACIBSP_U32 = 0xD503237F
BTI_C_U32 = 0xD503245F
RET_U32 = 0xD65F03C0
RETAB_U32 = 0xD65F0FFF


def hx(v) -> int:
    if v is None:
        return 0
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        return int(v, 16) if v.startswith("0x") else int(v)
    return 0


def build_va_to_foff(buf: bytes):
    segs = []
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    pos = 32
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", buf, pos)
        if cmd == 0x19:
            sname, vm, vmsz, fo, fsz = struct.unpack_from("<16sQQQQ", buf, pos + 8)
            if fsz > 0:
                segs.append((vm, vm + fsz, fo))
        pos += sz
    segs.sort()
    starts = [s[0] for s in segs]

    def lookup(va: int):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and segs[i][0] <= va < segs[i][1]:
            return segs[i][2] + (va - segs[i][0])
        return None

    return lookup


def find_func_start(buf: bytes, foff: int) -> int:
    """Walks backward up to 4KB to find PACIBSP / BTI_C or post-RET boundary."""
    limit = max(0, foff - 4096)
    for cur in range(foff & ~3, limit, -4):
        (w,) = struct.unpack_from("<I", buf, cur)
        if w in (PACIBSP_U32, BTI_C_U32):
            return cur
        if cur < (foff & ~3) and w in (RET_U32, RETAB_U32):
            return cur + 4
    return None


def build_unique_string_func_anchors(buf: bytes, top_meta: dict, shared_bundles: set):
    """Finds functions in shared kexts/kernel that reference a bundle-unique C-string."""
    anchors = {}  # (bundle, unique_str) -> func_start_va
    counts = Counter()
    raw_hits = []

    for bid in shared_bundles:
        if bid not in top_meta["fileset"]:
            continue
        _, hdr_off = top_meta["fileset"][bid]
        kmeta = parse_macho_header(buf, hdr_off)
        csec = kmeta["sections"].get(("__TEXT", "__cstring"))
        esec = kmeta["sections"].get(("__TEXT_EXEC", "__text"))
        if not csec or not esec:
            continue
        c_va, c_sz, c_fo = csec
        e_va, e_sz, e_fo = esec
        c_end = c_va + c_sz

        for off in range(0, e_sz - 4, 4):
            (w,) = struct.unpack_from("<I", buf, e_fo + off)
            if (w & 0x9F000000) != 0x90000000:
                continue
            (w2,) = struct.unpack_from("<I", buf, e_fo + off + 4)
            rd = w & 0x1F
            if (w2 & 0xFF800000) != 0x91000000 or ((w2 >> 5) & 0x1F) != rd:
                continue
            pc = e_va + off
            immhi = (w >> 5) & 0x7FFFF
            immlo = (w >> 29) & 0x3
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            off12 = (w2 >> 10) & 0xFFF
            if (w2 >> 22) & 0x1:
                off12 <<= 12
            tva = ((pc & ~0xFFF) + (imm << 12)) + off12
            if c_va <= tva < c_end:
                s_fo = c_fo + (tva - c_va)
                end_fo = buf.find(b"\x00", s_fo, min(len(buf), s_fo + 160))
                if end_fo > s_fo + 5:
                    s_val = buf[s_fo:end_fo]
                    fstart_fo = find_func_start(buf, e_fo + off)
                    if fstart_fo is not None and fstart_fo >= e_fo:
                        fstart_va = e_va + (fstart_fo - e_fo)
                        key = (bid, s_val)
                        counts[key] += 1
                        raw_hits.append((key, fstart_va))

    for key, fva in raw_hits:
        if counts[key] == 1:
            anchors[key] = fva
    return anchors


def extract_func_refs(buf: bytes, foff: int, va: int, max_insns: int = 450):
    skel = []
    refs = []
    for idx in range(max_insns):
        off = foff + idx * 4
        if off + 4 > len(buf):
            break
        (w,) = struct.unpack_from("<I", buf, off)
        if idx > 0 and w in (PACIBSP_U32, BTI_C_U32):
            break
        pc = va + idx * 4
        op6 = w >> 26
        if op6 in (0b100101, 0b000101):  # BL or B
            imm26 = w & 0x3FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            dst = pc + imm26 * 4
            skel.append(op6)
            refs.append((idx, "BR", dst))
            if op6 == 0b000101:
                break
        elif (w & 0x9F000000) == 0x90000000:  # ADRP
            skel.append(0x90)
            if off + 8 <= len(buf):
                (w2,) = struct.unpack_from("<I", buf, off + 4)
                rd = w & 0x1F
                immhi = (w >> 5) & 0x7FFFF
                immlo = (w >> 29) & 0x3
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (pc & ~0xFFF) + (imm << 12)
                if (w2 & 0xFF800000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                    off12 = (w2 >> 10) & 0xFFF
                    if (w2 >> 22) & 0x1:
                        off12 <<= 12
                    refs.append((idx, "ADRP_ADD", page + off12))
                elif (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                    off12 = ((w2 >> 10) & 0xFFF) * 8
                    refs.append((idx, "ADRP_LDR64", page + off12))
        else:
            skel.append(w >> 21)
        if w in (RET_U32, RETAB_U32):
            break
    return skel, refs


def main():
    with open("kernels/xs_18_7_12.raw", "rb") as f:
        xs_buf = f.read()
    with open("kernels/mini5_26_0_1.raw", "rb") as f:
        m5_buf = f.read()

    with open("build/meta_xs_18.json") as f:
        meta18_list = json.load(f)
    with open("build/meta_m5_26.json") as f:
        meta26_list = json.load(f)
    with open("build/cpp_xs_18.json") as f:
        cpp18_list = json.load(f)
    with open("build/cpp_m5_26.json") as f:
        cpp26_list = json.load(f)

    top_xs = parse_macho_header(xs_buf, 0)
    top_m5 = parse_macho_header(m5_buf, 0)
    kbase_xs = top_xs["segments"]["__TEXT"][0]
    kbase_m5 = top_m5["segments"]["__TEXT"][0]

    all_fixups_xs = collect_all_fixups(xs_buf, top_xs, kbase_xs)
    all_fixups_m5 = collect_all_fixups(m5_buf, top_m5, kbase_m5)
    ptr_deref_xs = {va: tva for va, _, tva, _ in all_fixups_xs}
    ptr_deref_m5 = {va: tva for va, _, tva, _ in all_fixups_m5}

    meta18_by_meta = {}
    meta18_by_key = {}
    for m in meta18_list:
        cname = m["Name"]
        bname = m["Bundle"]
        m_va = hx(m.get("MetaPtr"))
        if m_va:
            meta18_by_meta[m_va] = m
        meta18_by_key[(bname, cname)] = m

    meta26_by_key = {(m["Bundle"], m["Name"]): m for m in meta26_list}
    cpp18_by_key = {(c["bundle"], c["class"]): c for c in cpp18_list}
    cpp26_by_key = {(c["bundle"], c["class"]): c for c in cpp26_list}

    # 1. Check ENTIRE Ancestor Chain ABI (sizeof & vtable layout) for all 12 XS Kexts!
    print("=== 1. Full Ancestor Class ABI & Vtable Check (Darwin 24 vs Darwin 25) ===")
    target_set = set(XS_TARGET_KEXTS)
    checked_ancestors = set()
    abi_changes = {}

    for m in meta18_list:
        if m["Bundle"] not in target_set:
            continue
        cur_p_va = hx(m.get("SuperMeta"))
        while cur_p_va:
            p_obj = meta18_by_meta.get(cur_p_va)
            if not p_obj:
                break
            pb, pc = p_obj["Bundle"], p_obj["Name"]
            if pb not in target_set and (pb, pc) not in checked_ancestors:
                checked_ancestors.add((pb, pc))
                p26 = meta26_by_key.get((pb, pc))
                c18 = cpp18_by_key.get((pb, pc))
                c26 = cpp26_by_key.get((pb, pc))
                sz18 = p_obj["Size"]
                sz26 = p26["Size"] if p26 else -1
                nm18 = c18["num_methods"] if c18 else -1
                nm26 = c26["num_methods"] if c26 else -1
                pacs18 = [x["pac"] for x in c18["methods"]] if c18 else []
                pacs26 = [x["pac"] for x in c26["methods"]] if c26 else []
                same = (sz18 == sz26) and (pacs18 == pacs26)
                tag = "OK (100% IDENTICAL)" if same else "ABI CHANGED!"
                print(f"  Ancestor {pc:32s} ({pb:36s}): size 0x{sz18:03x}->0x{sz26:03x} | vslots {nm18:3d}->{nm26:3d} => {tag}")
                if not same:
                    abi_changes[(pb, pc)] = {
                        "sz18": sz18,
                        "sz26": sz26,
                        "nm18": nm18,
                        "nm26": nm26,
                        "pacs18": pacs18,
                        "pacs26": pacs26,
                    }
            cur_p_va = hx(p_obj.get("SuperMeta"))

    # 2. Pass A: Seed OSMetaClass globals, ctors, vtables, vtable methods, AND unique C-string functions
    va_map = {}
    func_pairs = []

    for key, m18 in meta18_by_key.items():
        if key not in meta26_by_key:
            continue
        m26 = meta26_by_key[key]
        for fld in ("MetaPtr", "MetaVtableAddr", "VtableAddr", "Ctor"):
            v1 = hx(m18.get(fld))
            v2 = hx(m26.get(fld))
            if v1 and v2:
                va_map[v1] = v2
                if "Vtable" in fld:
                    va_map[v1 - 0x10] = v2 - 0x10
                    va_map[v1 + 0x10] = v2 + 0x10
                if fld == "Ctor":
                    func_pairs.append((v1, v2))

    method_votes = defaultdict(Counter)
    for key, c18 in cpp18_by_key.items():
        if key not in cpp26_by_key:
            continue
        c26 = cpp26_by_key[key]
        m26_by_cp = defaultdict(list)
        for m in c26["methods"]:
            m26_by_cp[(m["class"], m["pac"])].append(hx(m["target"]))
        for m in c18["methods"]:
            t18 = hx(m["target"])
            cands = m26_by_cp.get((m["class"], m["pac"]), [])
            if t18 and len(set(cands)) == 1 and cands[0]:
                method_votes[t18][cands[0]] += 1

    for t18, cnt in method_votes.items():
        best_t26, n = cnt.most_common(1)[0]
        if n / sum(cnt.values()) >= 0.9:
            va_map[t18] = best_t26
            func_pairs.append((t18, best_t26))

    shared_bundles = set(top_xs["fileset"].keys()) & set(top_m5["fileset"].keys())
    str_anc_18 = build_unique_string_func_anchors(xs_buf, top_xs, shared_bundles)
    str_anc_26 = build_unique_string_func_anchors(m5_buf, top_m5, shared_bundles)
    str_matched = 0
    for k, f18 in str_anc_18.items():
        f26 = str_anc_26.get(k)
        if f26 and f18 not in va_map:
            va_map[f18] = f26
            func_pairs.append((f18, f26))
            str_matched += 1
        elif f26:
            func_pairs.append((f18, f26))

    print(f"\n=== 2. Pass A Seeds ===")
    print(f"  OSMetaClass + Vtable + Unique-String anchors: {len(va_map)} (unique string funcs added: {str_matched})")

    # 3. Pass B: Multi-round Call-Graph & GOT/Data Deref Propagation
    xs_v2f = build_va_to_foff(xs_buf)
    m5_v2f = build_va_to_foff(m5_buf)
    visited = set()
    frontier = list(set(func_pairs))

    for rnd in range(1, 6):
        votes = defaultdict(Counter)
        next_frontier = []
        for f18, f26 in frontier:
            if (f18, f26) in visited:
                continue
            visited.add((f18, f26))
            fo18, fo26 = xs_v2f(f18), m5_v2f(f26)
            if fo18 is None or fo26 is None:
                continue
            sk18, refs18 = extract_func_refs(xs_buf, fo18, f18)
            sk26, refs26 = extract_func_refs(m5_buf, fo26, f26)
            if not sk18 or not sk26:
                continue

            paired_refs = []
            if sk18 == sk26 and len(refs18) == len(refs26):
                for (i1, k1, d1), (i2, k2, d2) in zip(refs18, refs26):
                    if i1 == i2 and k1 == k2:
                        paired_refs.append((k1, d1, d2, 3))
            else:
                for rk in ("BR", "ADRP_LDR64", "ADRP_ADD"):
                    L1 = [d for _, k, d in refs18 if k == rk]
                    L2 = [d for _, k, d in refs26 if k == rk]
                    if len(L1) == len(L2) and len(L1) >= 1 and abs(len(sk18) - len(sk26)) <= 6:
                        anchors_ok = all(va_map.get(a) in (None, b) for a, b in zip(L1, L2))
                        has_anchor = (len(sk18) == len(sk26)) or any(va_map.get(a) == b for a, b in zip(L1, L2))
                        if anchors_ok and has_anchor:
                            for a, b in zip(L1, L2):
                                paired_refs.append((rk, a, b, 1))

            for rk, d1, d2, weight in paired_refs:
                if d1 and d2:
                    votes[(rk, d1)][d2] += weight
                    # If loading through __got / pointer slot, also propagate the dereferenced target!
                    if rk == "ADRP_LDR64" and d1 in ptr_deref_xs and d2 in ptr_deref_m5:
                        t1, t2 = ptr_deref_xs[d1], ptr_deref_m5[d2]
                        votes[("DEREF", t1)][t2] += weight

        added = 0
        for (rk, d18), cnt in votes.items():
            if d18 in va_map:
                continue
            best_d26, top_v = cnt.most_common(1)[0]
            tot_v = sum(cnt.values())
            if (top_v >= 2 and (top_v / tot_v) >= 0.85) or (top_v == 3 and tot_v == 3):
                va_map[d18] = best_d26
                added += 1
                if rk in ("BR", "DEREF"):
                    next_frontier.append((d18, best_d26))
        print(f"  Pass B Round {rnd}: +{added} new symbols/globals (total mapped = {len(va_map)})")
        frontier = next_frontier
        if not frontier:
            break

    # 4. Evaluate Exact Coverage on all 12 XS-Specific Kexts!
    ranges_xs, starts_xs = build_address_owner_map(xs_buf, top_xs)
    fixup_vas_xs = [x[0] for x in all_fixups_xs]

    print("\n=== 3. Exact Symbol & Vtable Coverage Across the 12 XS Kexts ===")
    unresolved_report = {}
    for k in XS_TARGET_KEXTS:
        _, hdr_off = top_xs["fileset"][k]
        kmeta = parse_macho_header(xs_buf, hdr_off)
        ext_ptrs_total = 0
        ext_ptrs_mapped = 0
        unmapped_ptrs = set()

        ext_bl_total = set()
        ext_bl_mapped = set()
        unmapped_bls = set()

        for sname, (vmaddr, vmsize, fileoff, filesize, _) in kmeta["segments"].items():
            if sname == "__LINKEDIT" or vmsize == 0:
                continue
            lo = bisect.bisect_left(fixup_vas_xs, vmaddr)
            hi = bisect.bisect_left(fixup_vas_xs, vmaddr + vmsize)
            for ptr_va, _, target_va, info in all_fixups_xs[lo:hi]:
                obid, oseg, _ = find_owner(ranges_xs, starts_xs, target_va)
                if obid == k:
                    continue
                ext_ptrs_total += 1
                if obid in target_set or target_va in va_map:
                    ext_ptrs_mapped += 1
                else:
                    unmapped_ptrs.add((hex(target_va), obid, oseg, info["is_auth"], info["key"], hex(info["diversity"])))

            if sname == "__TEXT_EXEC":
                for off in range(0, filesize, 4):
                    (insn,) = struct.unpack_from("<I", xs_buf, fileoff + off)
                    if (insn >> 26) in (0b100101, 0b000101):
                        imm26 = insn & 0x3FFFFFF
                        if imm26 & (1 << 25):
                            imm26 -= 1 << 26
                        dst_va = vmaddr + off + imm26 * 4
                        if not (vmaddr <= dst_va < vmaddr + vmsize):
                            obid, oseg, _ = find_owner(ranges_xs, starts_xs, dst_va)
                            ext_bl_total.add(dst_va)
                            if obid in target_set or dst_va in va_map:
                                ext_bl_mapped.add(dst_va)
                            else:
                                unmapped_bls.add((hex(dst_va), obid))

        print(
            f"  * {k:46s} | Ptrs: {ext_ptrs_mapped:4d}/{ext_ptrs_total:4d} "
            f"(unmapped uniq={len(unmapped_ptrs):2d}) | BL/B: {len(ext_bl_mapped):3d}/{len(ext_bl_total):3d} "
            f"(unmapped={len(unmapped_bls):2d})"
        )
        if unmapped_ptrs or unmapped_bls:
            unresolved_report[k] = {
                "unmapped_ptrs": sorted(unmapped_ptrs),
                "unmapped_bls": sorted(unmapped_bls),
            }

    with open("build/symmap_18_to_26.json", "w") as f:
        json.dump(
            {
                "mapped_count": len(va_map),
                "abi_changes": {f"{b}::{c}": v for (b, c), v in abi_changes.items()},
                "va_map": {hex(k): hex(v) for k, v in sorted(va_map.items())},
                "unresolved": unresolved_report,
            },
            f,
            indent=2,
        )
    print("\n[+] Saved build/symmap_18_to_26.json")


if __name__ == "__main__":
    main()
