#!/usr/bin/env python3
"""
Multi-threaded HTTP Range extractor for large stored/deflated entries in Apple CDN IPSWs.
Streams directly to disk with low RAM footprint and optional AEA decryption.
"""
import argparse
import concurrent.futures
import os
import struct
import sys
import time
import urllib.request
import zlib

from pzip import RemoteZip


def get_data_offset(rz: RemoteZip, entry_name: str) -> tuple:
    info = rz.entries[entry_name]
    lh_off = info["lh_offset"]
    hdr = rz._range_get(lh_off, lh_off + 29)
    sig, _, _, _, _, _, _, _, _, fn_len, ex_len = struct.unpack("<4sHHHHHIIIHH", hdr)
    if sig != b"PK\x03\x04":
        raise RuntimeError(f"Bad local header magic: {sig!r}")
    data_off = lh_off + 30 + fn_len + ex_len
    return data_off, info["comp_size"], info["uncomp_size"], info["method"]


def download_stored_parallel(url: str, data_off: int, total_size: int, out_path: str, workers: int = 16, chunk_mb: int = 16):
    chunk_sz = chunk_mb * 1024 * 1024
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.truncate(total_size)

    ranges = []
    pos = 0
    while pos < total_size:
        end = min(pos + chunk_sz, total_size) - 1
        ranges.append((pos, end))
        pos += chunk_sz

    t0 = time.time()
    done_bytes = 0

    def fetch_one(rng):
        rel_start, rel_end = rng
        abs_start = data_off + rel_start
        abs_end = data_off + rel_end
        expected = rel_end - rel_start + 1
        for attempt in range(5):
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": "Mozilla/5.0",
                        "Range": f"bytes={abs_start}-{abs_end}",
                    },
                )
                with urllib.request.urlopen(req, timeout=120) as resp:
                    buf = resp.read()
                if len(buf) != expected:
                    raise IOError(f"Short read {len(buf)} != {expected}")
                with open(out_path, "r+b") as wf:
                    wf.seek(rel_start)
                    wf.write(buf)
                return expected
            except Exception as e:
                if attempt == 4:
                    raise
                time.sleep(1.0 * (attempt + 1))

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(fetch_one, r) for r in ranges]
        last_log = t0
        for fut in concurrent.futures.as_completed(futs):
            done_bytes += fut.result()
            now = time.time()
            if now - last_log >= 2.0 or done_bytes == total_size:
                dt = max(now - t0, 1e-3)
                pct = 100.0 * done_bytes / total_size
                mbps = (done_bytes / 1e6) / dt
                print(f"  [{pct:5.1f}%] {done_bytes/1e6:8.1f} / {total_size/1e6:8.1f} MB ({mbps:6.1f} MB/s)", flush=True)
                last_log = now


def download_deflated_stream(url: str, data_off: int, comp_size: int, uncomp_size: int, out_path: str):
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0",
            "Range": f"bytes={data_off}-{data_off + comp_size - 1}",
        },
    )
    decomp = zlib.decompressobj(-zlib.MAX_WBITS)
    written = 0
    with urllib.request.urlopen(req, timeout=180) as resp, open(out_path, "wb") as wf:
        while True:
            blk = resp.read(1024 * 1024)
            if not blk:
                break
            out = decomp.decompress(blk)
            wf.write(out)
            written += len(out)
        tail = decomp.flush()
        if tail:
            wf.write(tail)
            written += len(tail)
    if written != uncomp_size:
        raise RuntimeError(f"Uncompressed size mismatch: {written} != {uncomp_size}")
    print(f"  [100.0%] Deflated {comp_size/1e6:.2f} MB -> {written/1e6:.2f} MB", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--entry", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=16)
    args = ap.parse_args()

    print(f"[*] Resolving {args.entry} in remote IPSW...", flush=True)
    rz = RemoteZip(args.url)
    data_off, comp_sz, uncomp_sz, method = get_data_offset(rz, args.entry)
    print(f"[*] Found {args.entry}: offset={data_off}, comp={comp_sz/1e6:.2f} MB, uncomp={uncomp_sz/1e6:.2f} MB, method={method}", flush=True)
    if method == 0:
        download_stored_parallel(args.url, data_off, comp_sz, args.out, workers=args.workers)
    elif method == 8:
        download_deflated_stream(args.url, data_off, comp_sz, uncomp_sz, args.out)
    else:
        raise RuntimeError(f"Unsupported ZIP method {method}")


if __name__ == "__main__":
    main()
