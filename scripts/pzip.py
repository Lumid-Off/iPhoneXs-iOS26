#!/usr/bin/env python3
"""
Lightweight HTTP Range ZIP64 partial extractor for Apple CDN IPSWs.
Downloads only requested entries without fetching 8+ GB archives.
"""
import os
import struct
import sys
import urllib.request
import zlib


class RemoteZip:
    def __init__(self, url: str):
        self.url = url
        self.size = self._get_size()
        self.entries = self._read_central_directory()

    def _range_get(self, start: int, end: int) -> bytes:
        req = urllib.request.Request(
            self.url,
            headers={
                "User-Agent": "Mozilla/5.0",
                "Range": f"bytes={start}-{end}",
            },
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read()

    def _get_size(self) -> int:
        req = urllib.request.Request(self.url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return int(resp.headers["Content-Length"])

    def _read_central_directory(self) -> dict:
        tail_len = min(65557 + 128, self.size)
        tail = self._range_get(self.size - tail_len, self.size - 1)
        eocd_pos = tail.rfind(b"PK\x05\x06")
        if eocd_pos < 0:
            raise RuntimeError("EOCD signature not found")

        _, _, _, _, total_entries, cd_size, cd_offset, _ = struct.unpack_from("<4sHHHHIIH", tail, eocd_pos)

        # Check for ZIP64 EOCD locator right before EOCD
        loc_pos = tail.rfind(b"PK\x06\x07", 0, eocd_pos)
        if loc_pos >= 0 and (cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or total_entries == 0xFFFF):
            _, _, z64_eocd_offset, _ = struct.unpack_from("<4sIQI", tail, loc_pos)
            z64_buf = self._range_get(z64_eocd_offset, z64_eocd_offset + 56 - 1)
            if z64_buf[:4] != b"PK\x06\x06":
                raise RuntimeError("Invalid ZIP64 EOCD")
            _, _, _, _, _, _, _, total_entries, cd_size, cd_offset = struct.unpack_from("<4sQHHIIQQQQ", z64_buf, 0)

        cd_data = self._range_get(cd_offset, cd_offset + cd_size - 1)
        entries = {}
        pos = 0
        while pos < len(cd_data):
            if cd_data[pos : pos + 4] != b"PK\x01\x02":
                break
            (
                _,
                _,
                _,
                flags,
                method,
                _,
                _,
                crc32,
                comp_size,
                uncomp_size,
                fname_len,
                extra_len,
                comment_len,
                _,
                _,
                _,
                lh_offset,
            ) = struct.unpack_from("<4sHHHHHHIIIHHHHHII", cd_data, pos)
            fname = cd_data[pos + 46 : pos + 46 + fname_len].decode("utf-8", errors="replace")
            extra = cd_data[pos + 46 + fname_len : pos + 46 + fname_len + extra_len]

            # Parse ZIP64 extra field (0x0001)
            epos = 0
            while epos + 4 <= len(extra):
                hdr_id, data_sz = struct.unpack_from("<HH", extra, epos)
                edata = extra[epos + 4 : epos + 4 + data_sz]
                epos += 4 + data_sz
                if hdr_id == 0x0001:
                    qpos = 0
                    if uncomp_size == 0xFFFFFFFF and qpos + 8 <= len(edata):
                        (uncomp_size,) = struct.unpack_from("<Q", edata, qpos)
                        qpos += 8
                    if comp_size == 0xFFFFFFFF and qpos + 8 <= len(edata):
                        (comp_size,) = struct.unpack_from("<Q", edata, qpos)
                        qpos += 8
                    if lh_offset == 0xFFFFFFFF and qpos + 8 <= len(edata):
                        (lh_offset,) = struct.unpack_from("<Q", edata, qpos)
                        qpos += 8

            entries[fname] = {
                "method": method,
                "comp_size": comp_size,
                "uncomp_size": uncomp_size,
                "lh_offset": lh_offset,
                "crc32": crc32,
            }
            pos += 46 + fname_len + extra_len + comment_len
        return entries

    def extract(self, entry_name: str, out_path: str):
        if entry_name not in self.entries:
            raise KeyError(f"{entry_name} not in archive")
        info = self.entries[entry_name]
        lh = self._range_get(info["lh_offset"], info["lh_offset"] + 30 - 1)
        if lh[:4] != b"PK\x03\x04":
            raise RuntimeError("Invalid local file header")
        fname_len, extra_len = struct.unpack_from("<HH", lh, 26)
        data_start = info["lh_offset"] + 30 + fname_len + extra_len
        comp_data = self._range_get(data_start, data_start + info["comp_size"] - 1)

        if info["method"] == 0:
            raw = comp_data
        elif info["method"] == 8:
            raw = zlib.decompress(comp_data, -zlib.MAX_WBITS)
        else:
            raise RuntimeError(f"Unsupported ZIP compression method {info['method']}")

        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "wb") as f:
            f.write(raw)
        return len(raw)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: pzip.py <url> list | <entry> <out_path>")
        sys.exit(1)
    rz = RemoteZip(sys.argv[1])
    if sys.argv[2] == "list":
        for name, meta in sorted(rz.entries.items()):
            print(f"{meta['uncomp_size']:12d}  {name}")
    else:
        sz = rz.extract(sys.argv[2], sys.argv[3])
        print(f"Extracted {sys.argv[2]} -> {sys.argv[3]} ({sz} bytes)")
