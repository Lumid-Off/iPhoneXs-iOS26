#!/usr/bin/env python3
"""
Parses arm64e MH_FILESET kernelcaches and compares embedded kext bundle IDs,
LC_DYLD_CHAINED_FIXUPS formats, and XNU versions across donor and target kernels.
"""
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 0xC
LC_FILESET_ENTRY = 0x80000035
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_SYMTAB = 0x2


def parse_fileset_kernel(path: str):
    with open(path, "rb") as f:
        data = f.read()

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise ValueError(f"{path}: not MH_MAGIC_64 (0x{magic:x})")

    entries = {}
    has_chained_fixups = False
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, str_off, _ = struct.unpack_from("<QQII", data, pos + 8)
            end = data.find(b"\x00", pos + str_off)
            entry_id = data[pos + str_off : end].decode("utf-8", errors="replace")
            entries[entry_id] = {"vmaddr": vmaddr, "fileoff": fileoff}
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            has_chained_fixups = True
        pos += cmdsize

    # Extract Darwin / XNU banner string
    idx = data.find(b"Darwin Kernel Version ")
    banner = ""
    if idx >= 0:
        end = data.find(b"\x00", idx)
        banner = data[idx:end].decode("utf-8", errors="replace")

    return {
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "has_chained_fixups": has_chained_fixups,
        "banner": banner,
        "entries": entries,
    }


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: analyze_kernels.py <xs_kernel.raw> <ipad_26_kernel.raw> [ipad8_26_kernel.raw]")
        sys.exit(1)

    xs = parse_fileset_kernel(sys.argv[1])
    p26 = parse_fileset_kernel(sys.argv[2])
    p26_alt = parse_fileset_kernel(sys.argv[3]) if len(sys.argv) > 3 else None

    print("=== XS Reference Kernel ===")
    print("  Banner:", xs["banner"])
    print("  Fileset entries:", len(xs["entries"]), "| Chained fixups:", xs["has_chained_fixups"])

    print("\n=== iPad mini 5 (26.0.1) Kernel ===")
    print("  Banner:", p26["banner"])
    print("  Fileset entries:", len(p26["entries"]), "| Chained fixups:", p26["has_chained_fixups"])

    if p26_alt:
        print("\n=== iPad 8 (26.0.1) Kernel ===")
        print("  Banner:", p26_alt["banner"])
        print("  Fileset entries:", len(p26_alt["entries"]), "| Chained fixups:", p26_alt["has_chained_fixups"])

    xs_set = set(xs["entries"].keys())
    p26_set = set(p26["entries"].keys())
    alt_set = set(p26_alt["entries"].keys()) if p26_alt else set()
    union_26 = p26_set | alt_set

    missing_from_mini5 = sorted(xs_set - p26_set)
    in_ipad8_but_not_mini5 = sorted((xs_set - p26_set) & alt_set)
    truly_missing_in_26 = sorted(xs_set - union_26)

    print(f"\n=== Kexts in XS but missing in iPad mini 5 26.0.1 ({len(missing_from_mini5)}) ===")
    for k in missing_from_mini5:
        tag = " [AVAILABLE IN IPAD 8 26.0.1!]" if k in alt_set else ""
        print(f"  - {k}{tag}")

    print(f"\n=== Summary ===")
    print(f"  Shared kexts (XS ∩ mini5 26.0.1): {len(xs_set & p26_set)}")
    print(f"  Recoverable from iPad 8 26.0.1:   {len(in_ipad8_but_not_mini5)}")
    print(f"  Must port/stub from XS iOS 18:    {len(truly_missing_in_26)}")
