#!/usr/bin/env python3
"""
Apple Flattened DeviceTree (ADT) binary parser, differ, and synthesizer.
Binary format:
  Node := uint32 nProps, uint32 nChildren, Prop[nProps], Node[nChildren]
  Prop := char name[32], uint32 length_and_flags, uint8 data[align4(length & 0x7fffffff)]
"""
import struct
import sys
from dataclasses import dataclass, field
from typing import List, Tuple


@dataclass
class DTProp:
    name: str
    raw_len_field: int
    value: bytes

    @property
    def flags(self) -> int:
        return self.raw_len_field & 0x80000000

    def pack(self) -> bytes:
        name_bytes = self.name.encode("utf-8")[:31]
        name_padded = name_bytes + b"\x00" * (32 - len(name_bytes))
        actual_len = len(self.value)
        len_field = actual_len | self.flags
        pad_len = (4 - (actual_len % 4)) % 4
        return struct.pack("<32sI", name_padded, len_field) + self.value + (b"\x00" * pad_len)


@dataclass
class DTNode:
    props: List[DTProp] = field(default_factory=list)
    children: List["DTNode"] = field(default_factory=list)

    def get_prop(self, name: str):
        for p in self.props:
            if p.name == name:
                return p
        return None

    def set_prop(self, name: str, value: bytes, flags: int = 0):
        for p in self.props:
            if p.name == name:
                p.value = value
                p.raw_len_field = len(value) | (p.flags if flags == 0 else flags)
                return
        self.props.append(DTProp(name=name, raw_len_field=len(value) | flags, value=value))

    def remove_prop(self, name: str) -> bool:
        before = len(self.props)
        self.props = [p for p in self.props if p.name != name]
        return len(self.props) != before

    @property
    def name(self) -> str:
        p = self.get_prop("name")
        if not p:
            return "<unnamed>"
        return p.value.rstrip(b"\x00").decode("utf-8", errors="replace")

    def pack(self) -> bytes:
        out = [struct.pack("<II", len(self.props), len(self.children))]
        for p in self.props:
            out.append(p.pack())
        for c in self.children:
            out.append(c.pack())
        return b"".join(out)


def parse_node(buf: bytes, offset: int = 0) -> Tuple[DTNode, int]:
    n_props, n_children = struct.unpack_from("<II", buf, offset)
    offset += 8
    props = []
    for _ in range(n_props):
        raw_name, len_field = struct.unpack_from("<32sI", buf, offset)
        offset += 36
        pname = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        plen = len_field & 0x7FFFFFFF
        pval = buf[offset : offset + plen]
        pad = (4 - (plen % 4)) % 4
        offset += plen + pad
        props.append(DTProp(name=pname, raw_len_field=len_field, value=pval))
    children = []
    for _ in range(n_children):
        child, offset = parse_node(buf, offset)
        children.append(child)
    return DTNode(props=props, children=children), offset


def walk_paths(node: DTNode, prefix: str = ""):
    cur = f"{prefix}/{node.name}" if prefix else f"/{node.name}"
    yield cur, node
    for c in node.children:
        yield from walk_paths(c, cur)


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "dump":
        with open(sys.argv[2], "rb") as f:
            root, _ = parse_node(f.read())
        for path, node in walk_paths(root):
            compat = node.get_prop("compatible")
            c_str = f"  compatible={compat.value!r}" if compat else ""
            print(f"{path} ({len(node.props)} props){c_str}")
    elif cmd == "diff":
        with open(sys.argv[2], "rb") as f1, open(sys.argv[3], "rb") as f2:
            r1, _ = parse_node(f1.read())
            r2, _ = parse_node(f2.read())
        m1 = dict(walk_paths(r1))
        m2 = dict(walk_paths(r2))
        s1, s2 = set(m1.keys()), set(m2.keys())
        print(f"Nodes in A ({sys.argv[2]}): {len(s1)} | Nodes in B ({sys.argv[3]}): {len(s2)}")
        print("\n--- Nodes ONLY in B (new in iOS 26 donor DT) ---")
        for k in sorted(s2 - s1):
            # Focus on core XNU / chosen / arm-io / apfs / sep / security nodes
            print("  +", k)
        print("\n--- Property diffs on /device-tree/chosen ---")
        c1 = m1.get("/device-tree/chosen")
        c2 = m2.get("/device-tree/chosen")
        if c1 and c2:
            p1 = {p.name: p.value for p in c1.props}
            p2 = {p.name: p.value for p in c2.props}
            for k in sorted(set(p2.keys()) - set(p1.keys())):
                print(f"  + chosen.{k} = {p2[k]!r}")
            for k in sorted(set(p1.keys()) - set(p2.keys())):
                print(f"  - chosen.{k} = {p1[k]!r}")
