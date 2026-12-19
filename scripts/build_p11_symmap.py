#!/usr/bin/env python3
"""
Builds build/symmap_p11_26_to_m5_26.json mapping shared Darwin 25.0.0 (26.0.1 / 23A355)
symbols and byte-identical shared kext segments from ip11pro_26_0_1.raw -> mini5_26_0_1.raw.
"""
import bisect
import json
import struct
import sys

from inspect_fixup_chains import collect_all_fixups
from inspect_kexts import parse_macho_header
from match_symbols import (
    build_unique_string_func_anchors,
    build_va_to_foff,
    extract_func_refs,
)

P11_NATIVE_26_KEXTS = [
    "com.apple.driver.AppleSummitLCD",
    "com.apple.driver.AppleFAN53740",
    "com.apple.driver.AppleAcornDisplayPMU",
    "com.apple.driver.AppleEmbeddedTouchEEPROM",
    "com.apple.driver.AppleCS35L27Amp",
    "com.apple.driver.AppleIDV",
]

IDENTICAL_23A355_DEP_BUNDLES = [
    "com.apple.iokit.IOAVFamily",
    "com.apple.driver.AppleARMPlatform",
    "com.apple.driver.AppleEmbeddedAudio",
    "com.apple.iokit.IOAccessoryManager",
    "com.apple.driver.AppleSEPManager",
    "com.apple.driver.IOSlaveProcessor",
    "com.apple.driver.AppleEmbeddedAudioLibs",
]


def main():
    with open("kernels/ip11pro_26_0_1.raw", "rb") as f:
        p11 = f.read()
    with open("kernels/mini5_26_0_1.raw", "rb") as f:
        m5 = f.read()
    with open("build/meta_p11_26.json") as f:
        meta_p11 = json.load(f)
    with open("build/meta_m5_26.json") as f:
        meta_m5 = json.load(f)

    tp = parse_macho_header(p11, 0)
    tm = parse_macho_header(m5, 0)
    fix_p11 = collect_all_fixups(p11, tp, tp["segments"]["__TEXT"][0])
    fix_m5 = collect_all_fixups(m5, tm, tm["segments"]["__TEXT"][0])
    fvas_p11 = [x[0] for x in fix_p11]
    fvas_m5 = [x[0] for x in fix_m5]
    ptr_p11 = {x[0]: x[2] for x in fix_p11}
    ptr_m5 = {x[0]: x[2] for x in fix_m5}

    vmap = {}

    # 1. OSMetaClass + vtable + metavtable slot matching across all shared 23A355 bundles
    m5_by_key = {(x["Bundle"], x["Name"]): x for x in meta_m5}
    for xp in meta_p11:
        xm = m5_by_key.get((xp["Bundle"], xp["Name"]))
        if not xm:
            continue
        for fld in ("Ctor", "MetaPtr", "SuperMeta", "MetaVtableAddr", "VtableAddr"):
            if xp.get(fld) and xm.get(fld):
                vmap[xp[fld]] = xm[fld]
        for vt_fld in ("VtableAddr", "MetaVtableAddr"):
            vp, vm = xp.get(vt_fld), xm.get(vt_fld)
            if not vp or not vm:
                continue
            ip = bisect.bisect_left(fvas_p11, vp)
            im = bisect.bisect_left(fvas_m5, vm)
            off = 0
            while (
                ip < len(fix_p11)
                and fix_p11[ip][0] == vp + off
                and im < len(fix_m5)
                and fix_m5[im][0] == vm + off
            ):
                vmap[vp + off] = vm + off
                vmap[fix_p11[ip][2]] = fix_m5[im][2]
                off += 8
                ip += 1
                im += 1

    # 2. Unique C-string function anchors + call-graph & GOT propagation
    shared_bundles = {"com.apple.kernel"} | set(IDENTICAL_23A355_DEP_BUNDLES)
    ap = build_unique_string_func_anchors(p11, tp, shared_bundles)
    am = build_unique_string_func_anchors(m5, tm, shared_bundles)
    for k, vp in ap.items():
        if k in am:
            vmap.setdefault(vp, am[k])

    # Also match ClassName::metaClass pointers in com.apple.kernel __DATA_CONST
    for bid in ("com.apple.kernel",):
        kmp = parse_macho_header(p11, tp["fileset"][bid][1])
        kmm = parse_macho_header(m5, tm["fileset"][bid][1])
        dcp = kmp["segments"]["__DATA_CONST"]
        dcm = kmm["segments"]["__DATA_CONST"]
        rev_m = {}
        for pva, _, tva, inf in fix_m5:
            if dcm[0] <= pva < dcm[0] + dcm[1] and not inf["is_auth"]:
                rev_m.setdefault(tva, []).append(pva)
        rev_p = {}
        for pva, _, tva, inf in fix_p11:
            if dcp[0] <= pva < dcp[0] + dcp[1] and not inf["is_auth"]:
                rev_p.setdefault(tva, []).append(pva)
        for tva_p, plist in rev_p.items():
            tva_m = vmap.get(tva_p)
            if tva_m and len(plist) == 1 and len(rev_m.get(tva_m, [])) == 1:
                vmap[plist[0]] = rev_m[tva_m][0]

    va2fo_p = build_va_to_foff(p11)
    va2fo_m = build_va_to_foff(m5)
    exec_lo, exec_sz = tp["segments"]["__TEXT_EXEC"][:2]

    for _ in range(6):
        added = 0
        for vp, vm in list(vmap.items()):
            if not (exec_lo <= vp < exec_lo + exec_sz):
                continue
            fop, fom = va2fo_p(vp), va2fo_m(vm)
            if fop is None or fom is None:
                continue
            skp, refp = extract_func_refs(p11, fop, vp)
            skm, refm = extract_func_refs(m5, fom, vm)
            if skp == skm and len(refp) == len(refm):
                for (_, kp_t, tp_va), (_, km_t, tm_va) in zip(refp, refm):
                    if kp_t == km_t and tp_va not in vmap:
                        vmap[tp_va] = tm_va
                        added += 1
                        if kp_t == "ADRP_LDR64" and tp_va in ptr_p11 and tm_va in ptr_m5:
                            vmap.setdefault(ptr_p11[tp_va], ptr_m5[tm_va])
        if not added:
            break

    # 3. Map all referenced offsets inside byte-identical 23A355 dependency kexts
    dep_seg_maps = []
    for sbid in IDENTICAL_23A355_DEP_BUNDLES:
        kp = parse_macho_header(p11, tp["fileset"][sbid][1])
        km = parse_macho_header(m5, tm["fileset"][sbid][1])
        for sn in ("__TEXT", "__DATA_CONST", "__TEXT_EXEC", "__DATA"):
            if sn not in kp["segments"]:
                continue
            if kp["segments"][sn][1] != km["segments"][sn][1]:
                raise RuntimeError(f"23A355 segment size mismatch in {sbid} {sn}")
            dep_seg_maps.append((kp["segments"][sn][0], kp["segments"][sn][0] + kp["segments"][sn][1], km["segments"][sn][0]))

    def resolve_dep(va: int):
        for lo, hi, m_base in dep_seg_maps:
            if lo <= va < hi:
                return m_base + (va - lo)
        return None

    own_ranges = []
    for k in P11_NATIVE_26_KEXTS:
        ks = parse_macho_header(p11, tp["fileset"][k][1])
        for sn, v in ks["segments"].items():
            if sn != "__LINKEDIT" and v[1] > 0:
                own_ranges.append((v[0], v[0] + v[1]))

    def is_own(va: int) -> bool:
        return any(a <= va < b for a, b in own_ranges)

    # Collect only the targets actually referenced by P11_NATIVE_26_KEXTS (keeps JSON compact!)
    needed_map = {}
    for k in P11_NATIVE_26_KEXTS:
        ks = parse_macho_header(p11, tp["fileset"][k][1])
        evm, _, efo, efsz, _ = ks["segments"]["__TEXT_EXEC"]
        for off in range(0, efsz, 4):
            (w,) = struct.unpack_from("<I", p11, efo + off)
            if (w >> 26) in (0b100101, 0b000101):
                imm = w & 0x3FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                dst = evm + off + imm * 4
                if not is_own(dst):
                    mapped = vmap.get(dst) or resolve_dep(dst)
                    if mapped is None:
                        raise RuntimeError(f"Unmapped BL target 0x{dst:x} in {k}")
                    needed_map[dst] = mapped
        for sn, v in ks["segments"].items():
            if sn == "__LINKEDIT" or v[1] == 0:
                continue
            lo = bisect.bisect_left(fvas_p11, v[0])
            hi = bisect.bisect_left(fvas_p11, v[0] + v[1])
            for _, _, tva, _ in fix_p11[lo:hi]:
                if not is_own(tva):
                    mapped = vmap.get(tva) or resolve_dep(tva)
                    if mapped is None:
                        raise RuntimeError(f"Unmapped fixup target 0x{tva:x} in {k}")
                    needed_map[tva] = mapped

    out_path = "build/symmap_p11_26_to_m5_26.json"
    with open(out_path, "w") as f:
        json.dump({"va_map": {hex(k): hex(v) for k, v in sorted(needed_map.items())}}, f, indent=2)
    print(f"[+] Wrote {out_path} ({len(needed_map)} exact 23A355 external targets for {len(P11_NATIVE_26_KEXTS)} native 26.0.1 kexts)")


if __name__ == "__main__":
    main()
