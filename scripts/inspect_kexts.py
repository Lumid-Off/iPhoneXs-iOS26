#!/usr/bin/env python3
"""
Inspects MH_FILESET kernelcaches (XS 18.7.12 vs iPad mini 5 26.0.1):
  1. Extracts __PRELINK_INFO,__info XML dictionary to inspect IOKitPersonalities
     (PMU, Multitouch/HIDTransport, DCP/Display, AGX, Charger, Audio).
  2. Inspects the 12 XS-specific kext Mach-O slices, their segments, and
     LC_DYLD_CHAINED_FIXUPS pointer format & external target counts.
"""
import plistlib
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035

XS_TARGET_KEXTS = [
    "com.apple.driver.AppleAcornDisplayPMU",
    "com.apple.driver.AppleEmbeddedTouchEEPROM",
    "com.apple.driver.AppleT8020PPM",
    "com.apple.driver.AppleCS42L75Audio",
    "com.apple.driver.AppleCS35L27Amp",
    "com.apple.driver.AppleEmbeddedAudioResourceManager",
    "com.apple.driver.AppleHapticsSupportCallan",
    "com.apple.driver.AppleC26Charger",
    "com.apple.driver.AppleIDBusCharger",
    "com.apple.driver.AppleSMCWirelessCharger",
    "com.apple.driver.AppleAD5860",
    "com.apple.driver.AppleIDV",
]


def parse_macho_header(buf: bytes, hdr_off: int = 0):
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IIIIIIII", buf, hdr_off)
    if magic != MH_MAGIC_64:
        raise ValueError(f"Bad Mach-O magic 0x{magic:x} at 0x{hdr_off:x}")
    segments = {}
    sections = {}
    fileset_entries = {}
    chained_off = None
    symtab = None

    pos = hdr_off + 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, pos)
        if cmd == LC_SEGMENT_64:
            segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(
                "<16sQQQQIIII", buf, pos + 8
            )
            sname = segname.split(b"\x00", 1)[0].decode("utf-8", "replace")
            segments[sname] = (vmaddr, vmsize, fileoff, filesize, initprot)
            spos = pos + 72
            for _ in range(nsects):
                sectname, segname2, addr, size, offset, align, reloff, nreloc, flg, r1, r2, r3 = struct.unpack_from(
                    "<16s16sQQIIIIIIII", buf, spos
                )
                sec_n = sectname.split(b"\x00", 1)[0].decode("utf-8", "replace")
                sections[(sname, sec_n)] = (addr, size, offset)
                spos += 80
        elif cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, str_off, _ = struct.unpack_from("<QQII", buf, pos + 8)
            end = buf.find(b"\x00", pos + str_off)
            eid = buf[pos + str_off : end].decode("utf-8", "replace")
            fileset_entries[eid] = (vmaddr, fileoff)
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            dataoff, datasize = struct.unpack_from("<II", buf, pos + 8)
            chained_off = (dataoff, datasize)
        elif cmd == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", buf, pos + 8)
            symtab = (symoff, nsyms, stroff, strsize)
        pos += cmdsize

    return {
        "segments": segments,
        "sections": sections,
        "fileset": fileset_entries,
        "chained": chained_off,
        "symtab": symtab,
    }


def extract_prelink_info(buf: bytes, meta: dict):
    sec = meta["sections"].get(("__PRELINK_INFO", "__info"))
    if not sec:
        return None
    _, size, offset = sec
    raw_xml = buf[offset : offset + size].rstrip(b"\x00")
    return plistlib.loads(raw_xml)


def inspect_chained_fixups(buf: bytes, chained_tuple):
    if not chained_tuple:
        return None
    dataoff, datasize = chained_tuple
    fixups_version, starts_offset, imports_offset, symbols_offset, imports_count, imports_format, symbols_format = (
        struct.unpack_from("<IIIIIII", buf, dataoff)
    )
    starts_base = dataoff + starts_offset
    (seg_count,) = struct.unpack_from("<I", buf, starts_base)
    seg_offsets = struct.unpack_from(f"<{seg_count}I", buf, starts_base + 4)
    ptr_formats = set()
    total_pages_with_fixups = 0
    for soff in seg_offsets:
        if soff == 0:
            continue
        sinfo_off = starts_base + soff
        sz, page_size, pointer_format, seg_offset, max_valid_ptr, page_count = struct.unpack_from(
            "<IHHQIH", buf, sinfo_off
        )
        ptr_formats.add(pointer_format)
        page_starts = struct.unpack_from(f"<{page_count}H", buf, sinfo_off + 22)
        total_pages_with_fixups += sum(1 for ps in page_starts if ps != 0xFFFF)
    return {
        "version": fixups_version,
        "imports_count": imports_count,
        "imports_format": imports_format,
        "ptr_formats": sorted(ptr_formats),
        "active_pages": total_pages_with_fixups,
        "seg_count": seg_count,
    }


def main():
    xs_path, m5_path = sys.argv[1], sys.argv[2]
    with open(xs_path, "rb") as f:
        xs_buf = f.read()
    with open(m5_path, "rb") as f:
        m5_buf = f.read()

    xs_meta = parse_macho_header(xs_buf, 0)
    m5_meta = parse_macho_header(m5_buf, 0)

    print("=== Top-level Chained Fixups (Kernel Fileset Container) ===")
    print("  XS 18.7.12:  ", inspect_chained_fixups(xs_buf, xs_meta["chained"]))
    print("  Mini5 26.0.1:", inspect_chained_fixups(m5_buf, m5_meta["chained"]))
    print("  XS Symtab:   ", xs_meta["symtab"])
    print("  Mini5 Symtab:", m5_meta["symtab"])

    xs_info = extract_prelink_info(xs_buf, xs_meta)
    m5_info = extract_prelink_info(m5_buf, m5_meta)
    xs_items = {d.get("CFBundleIdentifier"): d for d in (xs_info or {}).get("_PrelinkInfoDictionary", [])}
    m5_items = {d.get("CFBundleIdentifier"): d for d in (m5_info or {}).get("_PrelinkInfoDictionary", [])}

    print("\n=== Checking Built-in Mini5 26.0.1 Personalities for XS Hardware ===")
    check_keys = ["pmu", "spmi", "hid-transport", "multitouch", "disp0", "acorn", "bcm4377", "d101"]
    for bid, d in sorted(m5_items.items()):
        pers = d.get("IOKitPersonalities", {})
        txt = repr(pers).lower()
        for ck in check_keys:
            if ck in txt and any(x in bid.lower() for x in ("pmu", "hid", "touch", "disp", "agx", "wlan", "baseband")):
                break
        if any(x in bid for x in ("PMU", "HIDTransport", "Multitouch", "MobileDisp", "AGXFirmware", "Charger")):
            matches = []
            for pname, pdict in pers.items():
                iomatch = pdict.get("IONameMatch") or pdict.get("IOProviderClass")
                matches.append(f"{pname} -> {iomatch}")
            print(f"  [Mini5 26.0.1] {bid}: {'; '.join(matches[:4])}")

    print("\n=== Detailed Inspection of the 12 XS-Specific Kexts in XS 18.7.12 ===")
    for k in XS_TARGET_KEXTS:
        if k not in xs_meta["fileset"]:
            print(f"  {k}: NOT FOUND in fileset")
            continue
        vmaddr, fileoff = xs_meta["fileset"][k]
        kmeta = parse_macho_header(xs_buf, fileoff)
        segs = {s: f"sz=0x{v[1]:x}" for s, v in kmeta["segments"].items() if v[1] > 0}
        cf = inspect_chained_fixups(xs_buf, kmeta["chained"])
        st = kmeta["symtab"]
        pdict = xs_items.get(k, {})
        deps = pdict.get("OSBundleLibraries", {})
        pers = list((pdict.get("IOKitPersonalities") or {}).keys())
        print(f"\n  * {k} @ fileoff=0x{fileoff:x} vmaddr=0x{vmaddr:x}")
        print(f"    Segments:      {segs}")
        print(f"    Local Fixups:  {cf} | Local Symtab: {st}")
        print(f"    Personalities: {pers}")
        print(f"    Dependencies:  {list(deps.keys())}")


if __name__ == "__main__":
    main()
