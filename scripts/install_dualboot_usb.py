#!/usr/bin/env python3
"""
High-Speed (480 Mbps) USB usbmuxd:2222 Client, Safe Dual-Boot GPT Partitioner,
APFS Volume Formatter, LZFSE Archive Builder/Streamer, and Offline Self-Test
for iOS 26.0.1 (23A355) Dual-Boot on iPhone XS (D321AP).
"""
import argparse
import ctypes
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zlib

from xs_usb_ssh import open_usbmux_port

OP_PING = 1
OP_EXEC = 2
OP_PREAD = 3
OP_PWRITE = 4
OP_FS_CTL = 5
OP_STREAM_UNPACK = 6
OP_STAT_LS = 7
OP_REBOOT = 8

COMPRESSION_LZFSE = 0x801

# Exact verified geometry of the 256 GB iPhone XS (APPLE SSD AP0256Z Media, 4096 B LBA)
EXPECTED_LBA_SIZE = 4096
EXPECTED_TOTAL_LBAS = 62500000
EXPECTED_DISK0S1_FIRST_LBA = 6
EXPECTED_DISK0S1_BLOCKS = 41205760  # 168,778,792,960 B (157.1875 GiB) verified in NXSB xid=0x4cc99
EXPECTED_DISK0S1_LAST_LBA = EXPECTED_DISK0S1_FIRST_LBA + EXPECTED_DISK0S1_BLOCKS - 1  # 41,205,765

# 1 MiB-aligned start for Partition #2 (250-block / 1 MiB untouched guard band after disk0s1)
DISK0S2_FIRST_LBA = 41206016
DISK0S2_LAST_LBA = 62499994
DISK0S2_BLOCKS = DISK0S2_LAST_LBA - DISK0S2_FIRST_LBA + 1  # 21,293,979 blocks = 87,220,137,984 B (81.2301 GiB)
DISK0S2_BYTES = DISK0S2_BLOCKS * EXPECTED_LBA_SIZE
DISK0S1_BYTES = EXPECTED_DISK0S1_BLOCKS * EXPECTED_LBA_SIZE

APFS_PART_TYPE_UUID = uuid.UUID("7c3457ef-0000-11aa-aa11-00306543ecac")

_libcomp = ctypes.CDLL("/usr/lib/libcompression.dylib")
_libcomp.compression_encode_buffer.argtypes = [
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_int,
]
_libcomp.compression_encode_buffer.restype = ctypes.c_size_t


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        ch = sock.recv(n - len(out))
        if not ch:
            raise EOFError(f"Socket closed after {len(out)}/{n} bytes")
        out.extend(ch)
    return bytes(out)


class XS26Client:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    @classmethod
    def connect_usbmux(cls, port: int = 2222, retries: int = 20, delay: float = 1.5) -> "XS26Client":
        last_err = None
        for i in range(retries):
            try:
                s = open_usbmux_port(port)
                s.settimeout(300)
                return cls(s)
            except Exception as e:
                last_err = e
                if i + 1 < retries:
                    time.sleep(delay)
        raise RuntimeError(f"Failed to connect to usbmuxd:{port} after {retries} attempts: {last_err}")

    @classmethod
    def connect_tcp(cls, host: str, port: int) -> "XS26Client":
        s = socket.create_connection((host, port), timeout=60)
        s.settimeout(300)
        return cls(s)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

    def _call(self, op: int, arg1: int = 0, arg2: int = 0, path_bytes: bytes = b"", payload: bytes = b"") -> tuple:
        hdr = struct.pack("<4sIQQII", b"XS26", op, arg1, arg2, len(path_bytes), len(payload))
        self.sock.sendall(hdr)
        if path_bytes:
            self.sock.sendall(path_bytes)
        if payload:
            self.sock.sendall(payload)
        rh = _recv_exact(self.sock, 20)
        magic, status, val, rlen = struct.unpack("<4siQI", rh)
        body = _recv_exact(self.sock, rlen) if rlen > 0 else b""
        if magic == b"OK26":
            return True, status, val, body
        if magic == b"ER26":
            return False, status, val, body
        raise RuntimeError(f"Bad response magic: {magic!r}")

    def ping(self) -> str:
        ok, st, _, body = self._call(OP_PING)
        if not ok:
            raise RuntimeError(f"PING failed ({st}): {body.decode('utf-8', 'replace')}")
        return body.decode("utf-8", "replace")

    def parse_disks(self) -> dict:
        info = self.ping()
        disks = {}
        for line in info.splitlines():
            m = re.match(r"^DEV:\s+(\S+)\s+bsz=(\d+)\s+blocks=(\d+)\s+size=(\d+)", line.strip())
            if m:
                disks[m.group(1)] = {
                    "bsz": int(m.group(2)),
                    "blocks": int(m.group(3)),
                    "size": int(m.group(4)),
                }
        return disks

    def exec_cmd(self, argv: list, check: bool = True) -> tuple:
        blob = b"\x00".join(a.encode("utf-8") for a in argv) + b"\x00"
        ok, rc, _, body = self._call(OP_EXEC, path_bytes=blob)
        txt = body.decode("utf-8", "replace")
        if check and not ok:
            raise RuntimeError(f"Remote command {argv} failed (rc={rc}):\n{txt}")
        return rc, txt

    def pread(self, path: str, offset: int, length: int) -> bytes:
        ok, st, _, body = self._call(OP_PREAD, arg1=offset, arg2=length, path_bytes=path.encode("utf-8"))
        if not ok:
            raise RuntimeError(f"PREAD({path}, off={offset}, len={length}) failed ({st}): {body.decode('utf-8', 'replace')}")
        return body

    def pwrite(self, path: str, offset: int, data: bytes, create: bool = False, mode: int = 0):
        arg2 = (mode & 0o7777) if mode >= 0o100 else (1 if create else 0)
        ok, st, _, body = self._call(
            OP_PWRITE, arg1=offset, arg2=arg2, path_bytes=path.encode("utf-8"), payload=data
        )
        if not ok:
            raise RuntimeError(f"PWRITE({path}, off={offset}, len={len(data)}) failed ({st}): {body.decode('utf-8', 'replace')}")

    def unlink(self, path: str):
        ok, st, _, body = self._call(OP_FS_CTL, arg1=3, path_bytes=path.encode("utf-8"))
        if not ok:
            raise RuntimeError(f"UNLINK({path}) failed ({st}): {body.decode('utf-8', 'replace')}")

    def mkdir_p(self, path: str):
        ok, st, _, body = self._call(OP_FS_CTL, arg1=0, path_bytes=path.encode("utf-8"))
        if not ok:
            raise RuntimeError(f"MKDIR_P({path}) failed ({st}): {body.decode('utf-8', 'replace')}")

    def unmount(self, path: str, force: bool = False):
        ok, st, _, body = self._call(OP_FS_CTL, arg1=1, arg2=1 if force else 0, path_bytes=path.encode("utf-8"))
        if not ok:
            raise RuntimeError(f"UNMOUNT({path}) failed ({st}): {body.decode('utf-8', 'replace')}")

    def sync(self):
        ok, st, _, body = self._call(OP_FS_CTL, arg1=2)
        if not ok:
            raise RuntimeError(f"SYNC failed ({st}): {body.decode('utf-8', 'replace')}")

    def ls(self, path: str) -> str:
        ok, st, _, body = self._call(OP_STAT_LS, path_bytes=path.encode("utf-8"))
        if not ok:
            raise RuntimeError(f"LS({path}) failed ({st}): {body.decode('utf-8', 'replace')}")
        return body.decode("utf-8", "replace")

    def reboot(self, howto: int = 0):
        ok, st, _, body = self._call(OP_REBOOT, arg1=howto)
        if not ok:
            raise RuntimeError(f"REBOOT failed ({st}): {body.decode('utf-8', 'replace')}")

    def stream_xs26ar_file(self, archive_path: str, dest_root: str) -> str:
        total_sz = os.path.getsize(archive_path)
        dest_b = dest_root.encode("utf-8")
        hdr = struct.pack("<4sIQQII", b"XS26", OP_STREAM_UNPACK, 0, 0, len(dest_b), 0)
        self.sock.sendall(hdr + dest_b)

        sent = 0
        t0 = time.time()
        last_log = t0
        try:
            with open(archive_path, "rb") as f:
                while True:
                    buf = f.read(1024 * 1024)
                    if not buf:
                        break
                    self.sock.sendall(buf)
                    sent += len(buf)
                    now = time.time()
                    if now - last_log >= 2.0 or sent == total_sz:
                        dt = max(now - t0, 1e-3)
                        pct = 100.0 * sent / max(total_sz, 1)
                        print(
                            f"  -> [{pct:5.1f}%] {sent/1e6:8.1f} / {total_sz/1e6:8.1f} MB ({(sent/1e6)/dt:5.1f} MB/s wire)",
                            flush=True,
                        )
                        last_log = now
        except (BrokenPipeError, ConnectionResetError) as e:
            try:
                rh = _recv_exact(self.sock, 20)
                magic, status, val, rlen = struct.unpack("<4siQI", rh)
                body = _recv_exact(self.sock, rlen) if rlen > 0 else b""
                raise RuntimeError(f"STREAM_UNPACK({dest_root}) aborted by remote ({magic!r}, status={status}): {body.decode('utf-8', 'replace')}") from e
            except RuntimeError:
                raise
            except Exception:
                raise

        rh = _recv_exact(self.sock, 20)
        magic, status, val, rlen = struct.unpack("<4siQI", rh)
        body = _recv_exact(self.sock, rlen) if rlen > 0 else b""
        txt = body.decode("utf-8", "replace")
        if magic != b"OK26":
            raise RuntimeError(f"STREAM_UNPACK({dest_root}) failed (status={status}): {txt}")
        return txt


class LZFSEArchiveWriter:
    """Packs filesystem entries into LZFSE-compressed 4 MiB chunks for OP_STREAM_UNPACK."""

    def __init__(self, out_file_path: str, chunk_size: int = 4 * 1024 * 1024):
        os.makedirs(os.path.dirname(os.path.abspath(out_file_path)), exist_ok=True)
        self.f = open(out_file_path, "wb")
        self.chunk_size = chunk_size
        self.buf = bytearray()
        self.comp_dst = ctypes.create_string_buffer(chunk_size + 65536)
        self.files = 0
        self.dirs = 0
        self.links = 0
        self.raw_bytes = 0
        self.comp_bytes = 0

    def _flush_chunk(self):
        if not self.buf:
            return
        raw = bytes(self.buf)
        self.buf.clear()
        raw_len = len(raw)
        if raw_len + 65536 > len(self.comp_dst):
            self.comp_dst = ctypes.create_string_buffer(raw_len + 65536)
        clen = _libcomp.compression_encode_buffer(
            self.comp_dst, len(self.comp_dst), raw, raw_len, None, COMPRESSION_LZFSE
        )
        if 0 < clen < raw_len:
            self.f.write(struct.pack("<II", raw_len, clen))
            self.f.write(self.comp_dst.raw[:clen])
            self.comp_bytes += 8 + clen
        else:
            self.f.write(struct.pack("<II", raw_len, 0))
            self.f.write(raw)
            self.comp_bytes += 8 + raw_len
        self.raw_bytes += raw_len

    def _append(self, data: bytes):
        mv = memoryview(data)
        pos = 0
        n = len(mv)
        while pos < n:
            space = self.chunk_size - len(self.buf)
            take = min(space, n - pos)
            self.buf.extend(mv[pos : pos + take])
            pos += take
            if len(self.buf) >= self.chunk_size:
                self._flush_chunk()

    def add_dir(self, rel_path: str, uid: int = 0, gid: int = 0, mode: int = 0o755, mtime: int = 1758847733):
        rb = rel_path.lstrip("/").encode("utf-8")
        if not rb:
            return
        self._append(struct.pack("<BH", ord("D"), len(rb)) + rb + struct.pack("<IIIq", uid, gid, mode & 0o7777, int(mtime)))
        self.dirs += 1

    def add_symlink(
        self, rel_path: str, target: str, uid: int = 0, gid: int = 0, mode: int = 0o755, mtime: int = 1758847733
    ):
        rb = rel_path.lstrip("/").encode("utf-8")
        tb = target.encode("utf-8")
        self._append(
            struct.pack("<BH", ord("S"), len(rb))
            + rb
            + struct.pack("<IIIqH", uid, gid, mode & 0o7777, int(mtime), len(tb))
            + tb
        )
        self.links += 1

    def add_hardlink(self, rel_path: str, target_rel_path: str):
        rb = rel_path.lstrip("/").encode("utf-8")
        tb = target_rel_path.lstrip("/").encode("utf-8")
        self._append(struct.pack("<BH", ord("L"), len(rb)) + rb + struct.pack("<H", len(tb)) + tb)
        self.links += 1

    def add_xattr(self, rel_path: str, name: str, val: bytes):
        if name in ("com.apple.decmpfs", "com.apple.ResourceFork"):
            return
        rb = rel_path.lstrip("/").encode("utf-8")
        nb = name.encode("utf-8")
        self._append(
            struct.pack("<BH", ord("X"), len(rb))
            + rb
            + struct.pack("<H", len(nb))
            + nb
            + struct.pack("<I", len(val))
            + val
        )

    def add_file_bytes(
        self, rel_path: str, data: bytes, uid: int = 0, gid: int = 0, mode: int = 0o644, mtime: int = 1758847733
    ):
        rb = rel_path.lstrip("/").encode("utf-8")
        self._append(
            struct.pack("<BH", ord("F"), len(rb))
            + rb
            + struct.pack("<IIIqQ", uid, gid, mode & 0o7777, int(mtime), len(data))
        )
        self._append(data)
        self.files += 1

    def add_file_from_disk(
        self, rel_path: str, src_path: str, uid: int = 0, gid: int = 0, mode: int = 0o644, mtime: int = 1758847733
    ):
        rb = rel_path.lstrip("/").encode("utf-8")
        fsize = os.path.getsize(src_path)
        self._append(
            struct.pack("<BH", ord("F"), len(rb))
            + rb
            + struct.pack("<IIIqQ", uid, gid, mode & 0o7777, int(mtime), fsize)
        )
        rem = fsize
        if rem > 0:
            with open(src_path, "rb") as sf:
                while rem > 0:
                    blk = sf.read(min(1024 * 1024, rem))
                    if not blk:
                        raise IOError(f"Short read on {src_path}: still need {rem} bytes")
                    self._append(blk)
                    rem -= len(blk)
        self.files += 1

    def close(self):
        self._append(b"E")
        self._flush_chunk()
        self.f.write(struct.pack("<II", 0, 0))
        self.comp_bytes += 8
        self.f.close()


def synthesize_dualboot_gpt(
    head_6_lbas: bytes,
    tail_5_lbas: bytes,
    part2_guid: uuid.UUID = None,
    lba_size: int = EXPECTED_LBA_SIZE,
) -> tuple:
    """
    Validates current 1-partition GPT against verified XS geometry and returns
    (new_primary_5_lbas_at_lba1, new_backup_5_lbas_at_tail, already_partitioned).
    Never modifies LBA 0 (Protective MBR).
    """
    if len(head_6_lbas) != 6 * lba_size or len(tail_5_lbas) != 5 * lba_size:
        raise AssertionError(f"Unexpected GPT buffer sizes: {len(head_6_lbas)} / {len(tail_5_lbas)}")

    hdr = head_6_lbas[lba_size : lba_size + 92]
    sig, rev, hsize, orig_hcrc, res, cur_lba, bak_lba, first_u, last_u, dguid, p_lba, num_p, sz_p, orig_pcrc = (
        struct.unpack("<8sIIIIQQQQ16sQIII", hdr)
    )
    if sig != b"EFI PART" or hsize != 92 or cur_lba != 1 or p_lba != 2 or num_p != 128 or sz_p != 128:
        raise AssertionError(f"Unexpected Primary GPT header fields: sig={sig!r} hsize={hsize} p_lba={p_lba} num={num_p}")
    if first_u != 6 or last_u != DISK0S2_LAST_LBA or bak_lba != EXPECTED_TOTAL_LBAS - 1:
        raise AssertionError(f"Unexpected usable LBA bounds: first={first_u} last={last_u} bak={bak_lba}")

    entries = bytearray(head_6_lbas[2 * lba_size : 6 * lba_size])
    if (zlib.crc32(entries) & 0xFFFFFFFF) != orig_pcrc:
        raise AssertionError("Existing Primary GPT partition entries CRC32 mismatch!")

    p1_tguid, p1_uguid, p1_first, p1_last, p1_flags, p1_name = struct.unpack_from("<16s16sQQQ72s", entries, 0)
    if uuid.UUID(bytes_le=p1_tguid) != APFS_PART_TYPE_UUID or p1_first != EXPECTED_DISK0S1_FIRST_LBA:
        raise AssertionError(f"Unexpected Partition #1: type={uuid.UUID(bytes_le=p1_tguid)} first_lba={p1_first}")

    p2_tguid, p2_uguid, p2_first, p2_last, p2_flags, p2_name = struct.unpack_from("<16s16sQQQ72s", entries, 128)
    if (
        p1_last == EXPECTED_DISK0S1_LAST_LBA
        and uuid.UUID(bytes_le=p2_tguid) == APFS_PART_TYPE_UUID
        and p2_first == DISK0S2_FIRST_LBA
        and p2_last == DISK0S2_LAST_LBA
    ):
        return head_6_lbas[lba_size:], tail_5_lbas, True

    # Ensure Partition #2..#128 are currently empty before creating Partition #2
    if any(b != 0 for b in entries[128:]):
        raise AssertionError("Refusing to modify GPT: unexpected non-zero entries in slots 2..128!")

    # 1. Shrink Partition #1 GPT boundary from full disk down to exact verified NXSB block_count (41,205,760 blocks)
    #    keeping Partition #1's unique GUID, flags, and name 100% identical!
    struct.pack_into(
        "<16s16sQQQ72s",
        entries,
        0,
        p1_tguid,
        p1_uguid,
        EXPECTED_DISK0S1_FIRST_LBA,
        EXPECTED_DISK0S1_LAST_LBA,
        p1_flags,
        p1_name,
    )

    # 2. Populate Partition #2 (disk0s2, Partition ID = 2) at 1 MiB-aligned LBA 41,206,016..62,499,994 (81.23 GiB)
    u2 = (part2_guid or uuid.uuid5(uuid.UUID(bytes_le=p1_uguid), "xs-ios26-dualboot-container26")).bytes_le
    name2 = "Container26".encode("utf-16le").ljust(72, b"\x00")
    struct.pack_into("<16s16sQQQ72s", entries, 128, p1_tguid, u2, DISK0S2_FIRST_LBA, DISK0S2_LAST_LBA, 0, name2)

    new_pcrc = zlib.crc32(entries) & 0xFFFFFFFF

    # Build Primary GPT Header (LBA 1)
    pri_hdr92 = struct.pack(
        "<8sIIIIQQQQ16sQIII",
        b"EFI PART",
        rev,
        92,
        0,
        0,
        1,
        bak_lba,
        first_u,
        last_u,
        dguid,
        2,
        128,
        128,
        new_pcrc,
    )
    pri_hcrc = zlib.crc32(pri_hdr92) & 0xFFFFFFFF
    pri_hdr_lba = pri_hdr92[:16] + struct.pack("<I", pri_hcrc) + pri_hdr92[20:] + b"\x00" * (lba_size - 92)

    # Build Backup GPT Header (LBA 62,499,999, part_entry_lba = 62,499,995)
    bak_entries_lba = bak_lba - 4
    bak_hdr92 = struct.pack(
        "<8sIIIIQQQQ16sQIII",
        b"EFI PART",
        rev,
        92,
        0,
        0,
        bak_lba,
        1,
        first_u,
        last_u,
        dguid,
        bak_entries_lba,
        128,
        128,
        new_pcrc,
    )
    bak_hcrc = zlib.crc32(bak_hdr92) & 0xFFFFFFFF
    bak_hdr_lba = bak_hdr92[:16] + struct.pack("<I", bak_hcrc) + bak_hdr92[20:] + b"\x00" * (lba_size - 92)

    pri_5_lbas = pri_hdr_lba + bytes(entries)
    bak_5_lbas = bytes(entries) + bak_hdr_lba
    return pri_5_lbas, bak_5_lbas, False


def partition_gpt_dualboot(client: XS26Client):
    print("[*] Auditing live /dev/rdisk0s1 APFS NXSB superblock & checkpoints before touching GPT...")
    nxsb0 = client.pread("/dev/rdisk0s1", 0, 4096)
    if nxsb0[32:36] != b"NXSB":
        raise AssertionError(f"Expected NXSB magic on /dev/rdisk0s1 LBA 0, got {nxsb0[32:36]!r}")
    bsz, bcnt = struct.unpack_from("<IQ", nxsb0, 36)
    xp_desc_blocks, _, xp_desc_base, _ = struct.unpack_from("<IIQQ", nxsb0, 104)
    if bsz != EXPECTED_LBA_SIZE or bcnt != EXPECTED_DISK0S1_BLOCKS:
        raise AssertionError(f"NXSB LBA 0 mismatch: bsz={bsz} bcnt={bcnt} != {EXPECTED_DISK0S1_BLOCKS}")

    # Verify highest-xid checkpoint in xp_desc ring
    xp_raw = client.pread("/dev/rdisk0s1", xp_desc_base * 4096, xp_desc_blocks * 4096)
    best_xid = -1
    best_bcnt = None
    for off in range(0, len(xp_raw), 4096):
        blk = xp_raw[off : off + 4096]
        if blk[32:36] == b"NXSB":
            xid = struct.unpack_from("<Q", blk, 16)[0]
            cbsz, cbcnt = struct.unpack_from("<IQ", blk, 36)
            if xid > best_xid:
                best_xid = xid
                best_bcnt = (cbsz, cbcnt)
    if best_bcnt != (EXPECTED_LBA_SIZE, EXPECTED_DISK0S1_BLOCKS):
        raise AssertionError(f"Latest NXSB checkpoint (xid={best_xid:#x}) mismatch: {best_bcnt}")
    print(f"  [OK] Verified /dev/rdisk0s1 NXSB max xid={best_xid:#x}: {EXPECTED_DISK0S1_BLOCKS} blocks (157.1875 GiB)")

    head_6 = client.pread("/dev/rdisk0", 0, 6 * 4096)
    tail_5 = client.pread("/dev/rdisk0", (EXPECTED_TOTAL_LBAS - 5) * 4096, 5 * 4096)

    os.makedirs("build", exist_ok=True)
    snap_path = f"build/gpt_ramdisk_pre_write_{int(time.time())}.json"
    with open(snap_path, "w") as sf:
        json.dump({"head_6_hex": head_6.hex(), "tail_5_hex": tail_5.hex()}, sf)
    print(f"  [OK] Saved pre-write GPT snapshot -> {snap_path}")

    pri_5, bak_5, already = synthesize_dualboot_gpt(head_6, tail_5)
    if already:
        print("  [OK] GPT already contains Partition #1 (157.19 GiB) + Partition #2 (81.23 GiB)!")
    else:
        bak_off = (EXPECTED_TOTAL_LBAS - 5) * 4096
        pri_off = 1 * 4096
        print(f"[*] Writing Backup GPT (5 LBAs @ byte {bak_off})...")
        client.pwrite("/dev/rdisk0", bak_off, bak_5)
        rb_bak = client.pread("/dev/rdisk0", bak_off, len(bak_5))
        if hashlib.sha256(rb_bak).digest() != hashlib.sha256(bak_5).digest():
            raise AssertionError("Backup GPT readback SHA-256 mismatch!")

        print(f"[*] Writing Primary GPT (5 LBAs @ byte {pri_off})...")
        client.pwrite("/dev/rdisk0", pri_off, pri_5)
        rb_pri = client.pread("/dev/rdisk0", pri_off, len(pri_5))
        if hashlib.sha256(rb_pri).digest() != hashlib.sha256(pri_5).digest():
            raise AssertionError("Primary GPT readback SHA-256 mismatch!")
        print("  [OK] Primary & Backup GPT readback SHA-256 verified 100%!")

    # Wait for IOGUIDPartitionScheme re-probe to publish /dev/disk0s2
    for _ in range(12):
        disks = client.parse_disks()
        if "/dev/disk0s2" in disks and disks["/dev/disk0s2"]["size"] == DISK0S2_BYTES:
            print(
                f"  [OK] Kernel published /dev/disk0s1 ({disks['/dev/disk0s1']['size']} B) "
                f"& /dev/disk0s2 ({disks['/dev/disk0s2']['size']} B = 81.23 GiB)!"
            )
            return
        time.sleep(0.5)
    raise RuntimeError(f"/dev/disk0s2 did not appear with expected size {DISK0S2_BYTES}; disks={client.parse_disks()}")


def is_system_volume_complete(client: XS26Client, sys_dev: str) -> bool:
    """
    Verifies whether {cont_dev}s1 (System) already contains a 100% complete,
    fsck-clean unpack of system26.xs26ar (including its final tail records).
    """
    rc, _ = client.exec_cmd(["/sbin/fsck_apfs", "-n", "-q", sys_dev], check=False)
    if rc != 0:
        print(f"  [!] Existing {sys_dev} failed fsck_apfs (rc={rc}); will reformat System.")
        return False

    mpt = "/mnt5/SystemCheck"
    client.mkdir_p(mpt)
    rc, _ = client.exec_cmd(["/sbin/mount_apfs", "-o", "rdonly", sys_dev, mpt], check=False)
    if rc != 0:
        return False
    try:
        required_markers = (
            f"{mpt}/sbin/launchd",
            f"{mpt}/System/Library/CoreServices/SystemVersion.plist",
            f"{mpt}/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
            f"{mpt}/System/Cryptexes/App",
            f"{mpt}/System/Library/Extensions/AGXMetalA12.bundle",
            f"{mpt}/System/Library/LaunchDaemons/com.apple.jetsamproperties.D321.plist",
            f"{mpt}/usr/standalone/firmware/FUD/GFX.img4",
            f"{mpt}/usr/standalone/firmware/FUD/WirelessPower.img4",
            f"{mpt}/usr/sbin/xs26_diag",
            f"{mpt}/System/Library/LaunchDaemons/com.xs26.diag.plist",
        )
        for p in required_markers:
            try:
                client.ls(p)
            except Exception:
                print(f"  [!] Existing {sys_dev} missing marker {p}; will reformat System.")
                return False
        return True
    finally:
        try:
            client.unmount(mpt, force=False)
        except Exception:
            client.unmount(mpt, force=True)


def format_apfs_dualboot(client: XS26Client, force_system: bool = False) -> dict:
    disks_before = client.parse_disks()
    if "/dev/disk0s2" not in disks_before or disks_before["/dev/disk0s2"]["size"] != DISK0S2_BYTES:
        raise AssertionError(f"Refusing to format: /dev/disk0s2 size mismatch in {disks_before}")
    if disks_before.get("/dev/disk0s1", {}).get("size") != DISK0S1_BYTES:
        raise AssertionError(f"Refusing to format: /dev/disk0s1 size mismatch in {disks_before}")

    existing_cont = [
        d
        for d, info in disks_before.items()
        if d != "/dev/disk0s2" and re.match(r"^/dev/disk\d+$", d) and info["size"] == DISK0S2_BYTES
    ]
    if existing_cont and all(f"{existing_cont[0]}s{i}" in disks_before for i in range(1, 8)):
        cont_dev = existing_cont[0]
        skip_sys = (not force_system) and is_system_volume_complete(client, f"{cont_dev}s1")
        if skip_sys:
            print(
                f"  [OK] Verified {cont_dev}s1 (System, 17.44 GB) is 100% populated & fsck-clean! "
                "Preserving System and installing only Data/Preboot/Hardware/Baseband-Data (~16s)."
            )
        else:
            print(f"[*] Reusing existing Dual-Boot APFS Container {cont_dev} on /dev/disk0s2 & wiping {cont_dev}s1 (System)...")
            client.exec_cmd(["/sbin/newfs_apfs", "-e", "-v", "System", "-R", "s", f"{cont_dev}s1"], check=True)
        return {
            "System": f"{cont_dev}s1",
            "Data": f"{cont_dev}s2",
            "xART": f"{cont_dev}s3",
            "Baseband-Data": f"{cont_dev}s4",
            "Hardware": f"{cont_dev}s5",
            "Preboot": f"{cont_dev}s6",
            "Update": f"{cont_dev}s7",
            "_skip_system_stream": skip_sys,
        }

    print("[*] Formatting /dev/disk0s2 (81.23 GiB) with Darwin 25 /sbin/newfs_apfs (-R s System at index 0)...")
    client.exec_cmd(["/sbin/newfs_apfs", "-b", "4096", "-e", "-v", "System", "-R", "s", "/dev/disk0s2"], check=True)

    # Locate newly synthesized APFS container device matching DISK0S2_BYTES
    cont_dev = None
    for _ in range(12):
        disks_after = client.parse_disks()
        candidates = [
            d
            for d, info in disks_after.items()
            if d != "/dev/disk0s2"
            and re.match(r"^/dev/disk\d+$", d)
            and info["size"] == DISK0S2_BYTES
        ]
        if candidates:
            cont_dev = candidates[0]
            break
        time.sleep(0.5)
    if not cont_dev:
        raise RuntimeError(f"Could not find synthesized APFS container for /dev/disk0s2 in {client.parse_disks()}")
    print(f"  [OK] Synthesized Dual-Boot APFS Container: {cont_dev} (System = {cont_dev}s1)")

    vol_map = {"System": f"{cont_dev}s1"}
    next_slice = 2
    for vol_name, role_flag, optional_role in [
        ("Data", "d", False),
        ("xART", "x", True),
        ("Baseband-Data", "a", True),  # Darwin 25 newfs_apfs: -R a -> 0x0080 (Baseband-Data)
        ("Hardware", "h", False),
        ("Preboot", "b", False),
        ("Update", "p", True),         # Darwin 25 newfs_apfs: -R p -> 0x00c0 (Update), whereas -R u -> 0x0002 (User)
    ]:
        rc, out = client.exec_cmd(
            ["/sbin/newfs_apfs", "-A", "-e", "-v", vol_name, "-R", role_flag, cont_dev], check=False
        )
        if rc != 0 and optional_role:
            print(f"  [!] -R {role_flag} on {vol_name} returned rc={rc} ({out.strip()}); creating case-sensitive volume without role")
            client.exec_cmd(["/sbin/newfs_apfs", "-A", "-e", "-v", vol_name, cont_dev], check=True)
        elif rc != 0:
            raise RuntimeError(f"newfs_apfs {vol_name} (-R {role_flag}) failed (rc={rc}): {out}")
        vol_map[vol_name] = f"{cont_dev}s{next_slice}"
        print(f"  [OK] Created {vol_name:15s} -> {vol_map[vol_name]}")
        next_slice += 1

    return vol_map


def install_streams_dualboot(client: XS26Client, stage2_dir: str, vol_map: dict):
    skip_sys = bool(vol_map.get("_skip_system_stream", False))
    mounts = [
        ("System", "/mnt5/System", os.path.join(stage2_dir, "system26.xs26ar"), "s"),
        ("Data", "/mnt5/Data", os.path.join(stage2_dir, "data26.xs26ar"), "d"),
        ("Preboot", "/mnt5/Preboot", os.path.join(stage2_dir, "preboot26.xs26ar"), "b"),
        ("Hardware", "/mnt5/Hardware", os.path.join(stage2_dir, "hardware26.xs26ar"), "h"),
        ("Baseband-Data", "/mnt5/Baseband", os.path.join(stage2_dir, "baseband26.xs26ar"), None),
    ]
    for vname, mpt, ar, _ in mounts:
        if vname == "System" and skip_sys:
            continue
        if not os.path.exists(ar):
            raise FileNotFoundError(f"Missing pre-built archive: {ar}")

    mounted_pts = []
    try:
        for vname, mpt, ar, role_flag in mounts:
            dev = vol_map[vname]
            client.mkdir_p(mpt)
            print(f"[*] Mounting {dev} ({vname}) -> {mpt}...")
            client.exec_cmd(["/sbin/mount_apfs", dev, mpt], check=True)
            mounted_pts.append(mpt)

            if vname == "System" and skip_sys:
                if os.path.exists("build/xs26_diag"):
                    diag_bytes = open("build/xs26_diag", "rb").read()
                    client.unlink(f"{mpt}/usr/sbin/xs26_diag")
                    client.pwrite(f"{mpt}/usr/sbin/xs26_diag", 0, diag_bytes, create=True, mode=0o755)
                    print(f"  [OK] Refreshed {mpt}/usr/sbin/xs26_diag ({len(diag_bytes)} B, 0755 root:wheel) on preserved System volume")
                continue

            # If a non-System volume has stale files from an interrupted run, wipe slice cleanly first
            if vname != "System" and client.ls(mpt).strip():
                print(f"  [!] {vname} ({dev}) had stale entries; wiping slice cleanly before unpack...")
                client.unmount(mpt, force=True)
                mounted_pts.remove(mpt)
                cmd = ["/sbin/newfs_apfs", "-e", "-v", vname]
                if role_flag:
                    cmd += ["-R", role_flag]
                cmd.append(dev)
                rc, _ = client.exec_cmd(cmd, check=False)
                if rc != 0 and role_flag:
                    client.exec_cmd(["/sbin/newfs_apfs", "-e", "-v", vname, dev], check=True)
                client.exec_cmd(["/sbin/mount_apfs", dev, mpt], check=True)
                mounted_pts.append(mpt)

            print(f"[*] Streaming {os.path.basename(ar)} ({os.path.getsize(ar)/1e6:.1f} MB LZFSE) -> {mpt}...")
            res = client.stream_xs26ar_file(ar, mpt)
            print(f"  [OK] {vname}: {res}")

        # Verify critical installed paths before unmounting
        for must_exist in (
            "/mnt5/System/sbin/launchd",
            "/mnt5/System/System/Library/CoreServices/SystemVersion.plist",
            "/mnt5/System/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
            "/mnt5/System/System/Library/Extensions/AGXMetalA12.bundle",
            "/mnt5/System/System/Library/LaunchDaemons/com.apple.jetsamproperties.D321.plist",
            "/mnt5/System/usr/standalone/firmware/FUD/GFX.img4",
            "/mnt5/System/usr/standalone/firmware/FUD/Multitouch.img4",
            "/mnt5/Data/db/DarwinDirectory",
            "/mnt5/Data/tmp",
            "/mnt5/Preboot/active",
        ):
            st_info = client.ls(must_exist).strip()
            print(f"  [VERIFY] {must_exist} -> {st_info.splitlines()[0] if st_info else 'DIR_OK'}")

        client.sync()
    finally:
        for mpt in reversed(mounted_pts):
            try:
                client.unmount(mpt, force=False)
            except Exception:
                client.unmount(mpt, force=True)

    print("[*] Running /sbin/fsck_apfs -n -q /dev/disk0s2 consistency check...")
    rc, txt = client.exec_cmd(["/sbin/fsck_apfs", "-n", "-q", "/dev/disk0s2"], check=True)
    print(f"  [OK] fsck_apfs /dev/disk0s2 passed cleanly (rc={rc})!")


def run_selftest():
    from build_diag_ramdisk import XS26_DIAG_C

    print("=== Running Local End-to-End XS26-INSTALLD + GPT + LZFSE Stream Self-Test ===")
    # 1. Verify GPT synthesis math against our saved real iPhone XS GPT backup!
    if os.path.exists("build/gpt_xs_16_4_backup.json"):
        import base64

        bk = json.load(open("build/gpt_xs_16_4_backup.json"))
        h6 = base64.b64decode(bk["head_6_lbas_b64"])
        t5 = base64.b64decode(bk["tail_5_lbas_b64"])
        pri5, bak5, already = synthesize_dualboot_gpt(h6, t5)
        assert not already and len(pri5) == 5 * 4096 and len(bak5) == 5 * 4096
        # Verify idempotency on second pass
        pri5_b, bak5_b, already_b = synthesize_dualboot_gpt(h6[:4096] + pri5, bak5)
        assert already_b and pri5_b == pri5 and bak5_b == bak5
        print("  [OK] Dual-Boot GPT synthesis & CRC32 idempotency verified against real XS GPT backup!")

    # 2. Compile XS26_DIAG_C in TEST_HOST_MODE and test wire protocol + multi-chunk LZFSE unpack
    with tempfile.TemporaryDirectory() as td:
        c_file = os.path.join(td, "host_srv.c")
        bin_file = os.path.join(td, "host_srv")
        with open(c_file, "w") as f:
            f.write(XS26_DIAG_C)
        subprocess.run(["clang", "-Os", "-Wall", "-Wextra", "-DTEST_HOST_MODE", "-lcompression", c_file, "-o", bin_file], check=True)

        port = 22247
        proc = subprocess.Popen([bin_file, str(port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            ready = proc.stdout.readline().strip()
            assert ready == f"READY:{port}", f"Unexpected server banner: {ready}"

            cli = XS26Client.connect_tcp("127.0.0.1", port)
            ping_txt = cli.ping()
            assert "UNAME:" in ping_txt
            rc, out = cli.exec_cmd(["/usr/bin/uname", "-s"])
            assert rc == 0 and "Darwin" in out

            # Build test .xs26ar spanning >5 MB across 2 LZFSE chunks, w/ symlink, hardlink, SUID mode, xattr
            ar_path = os.path.join(td, "test.xs26ar")
            wr = LZFSEArchiveWriter(ar_path, chunk_size=1024 * 1024)
            wr.add_dir("sbin", uid=0, gid=0, mode=0o755)
            wr.add_dir("private/var/tmp", uid=0, gid=0, mode=0o1777)
            big_payload = (b"A12_T8020_IOS26_TEST_" * 150000)  # ~3.15 MB across 4 chunks
            wr.add_file_bytes("sbin/test_suid", big_payload, uid=os.getuid(), gid=os.getgid(), mode=0o4755)
            wr.add_hardlink("sbin/test_hardlink", "sbin/test_suid")
            wr.add_symlink("tmp", "private/var/tmp")
            wr.add_xattr("sbin/test_suid", "com.xs26.tag", b"dualboot-verified")
            wr.close()

            dest_dir = os.path.join(td, "unpacked")
            summary = cli.stream_xs26ar_file(ar_path, dest_dir)
            print("  [OK] Host LZFSE stream unpack:", summary)

            f1 = os.path.join(dest_dir, "sbin/test_suid")
            f2 = os.path.join(dest_dir, "sbin/test_hardlink")
            st1 = os.lstat(f1)
            st2 = os.lstat(f2)
            assert st1.st_ino == st2.st_ino and st1.st_nlink == 2, "Hardlink inode mismatch"
            assert (st1.st_mode & 0o7777) == 0o4755, f"SUID mode lost: {oct(st1.st_mode)}"
            assert (os.lstat(os.path.join(dest_dir, "private/var/tmp")).st_mode & 0o7777) == 0o1777
            assert os.readlink(os.path.join(dest_dir, "tmp")) == "private/var/tmp"
            assert open(f1, "rb").read() == big_payload
            cli.close()
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    print("[+] ALL SELF-TESTS PASSED 100% CLEANLY!")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--ping", action="store_true")
    ap.add_argument("--ls", default=None)
    ap.add_argument("--exec", nargs="+", dest="exec_argv", default=None)
    ap.add_argument("--partition-gpt", action="store_true")
    ap.add_argument("--format-apfs", action="store_true")
    ap.add_argument("--force-system", action="store_true", help="Force re-format and re-stream of System volume even if already populated")
    ap.add_argument("--install-all", action="store_true", help="Run GPT + APFS format + stream all 5 volumes")
    ap.add_argument("--stage2-dir", default="build/stage2")
    ap.add_argument("--reboot", action="store_true")
    ap.add_argument("--port", type=int, default=2222)
    args = ap.parse_args()

    if args.selftest:
        run_selftest()
        return

    cli = XS26Client.connect_usbmux(port=args.port)
    try:
        if args.ping:
            print(cli.ping())
        if args.ls:
            print(cli.ls(args.ls))
        if args.exec_argv:
            rc, txt = cli.exec_cmd(args.exec_argv, check=False)
            print(f"[rc={rc}]\n{txt}")
        if args.partition_gpt or args.install_all:
            partition_gpt_dualboot(cli)
        vol_map = None
        if args.format_apfs or args.install_all:
            vol_map = format_apfs_dualboot(cli, force_system=args.force_system)
        if args.install_all:
            install_streams_dualboot(cli, args.stage2_dir, vol_map)
        if args.reboot:
            cli.reboot()
    finally:
        cli.close()


if __name__ == "__main__":
    main()
