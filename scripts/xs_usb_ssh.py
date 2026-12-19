#!/usr/bin/env python3
"""
High-Speed (480 Mbps) USB usbmuxd SSH Proxy & Command Runner for iPhone XS (00008020-...).
Modes:
  1) ProxyCommand mode: python3 scripts/xs_usb_ssh.py --proxy 22
  2) Command mode:      python3 scripts/xs_usb_ssh.py --cmd "uname -a" [--pw ...]
"""
import argparse
import os
import plistlib
import pty
import select
import socket
import struct
import sys
import time


def _usbmux_pkt(mtype: int, tag: int, payload: dict) -> bytes:
    body = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
    return struct.pack("<IIII", 16 + len(body), 1, mtype, tag) + body


def open_usbmux_port(port: int, chip_prefix: str = "00008020") -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect("/var/run/usbmuxd")
    s.sendall(_usbmux_pkt(8, 1, {"MessageType": "ListDevices", "ClientVersionString": "xs26", "ProgName": "xs26"}))
    ln = struct.unpack("<IIII", s.recv(16))[0]
    devs = plistlib.loads(s.recv(ln - 16))
    s.close()

    matches = [
        d["DeviceID"]
        for d in devs.get("DeviceList", [])
        if d["Properties"].get("ConnectionType") == "USB"
        and chip_prefix in d["Properties"].get("SerialNumber", "")
    ]
    if not matches:
        raise RuntimeError(f"No USB iOS device matching {chip_prefix} on usbmuxd")

    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect("/var/run/usbmuxd")
    c.sendall(
        _usbmux_pkt(
            8,
            2,
            {
                "MessageType": "Connect",
                "ClientVersionString": "xs26",
                "ProgName": "xs26",
                "DeviceID": matches[0],
                "PortNumber": socket.htons(port),
            },
        )
    )
    l2 = struct.unpack("<IIII", c.recv(16))[0]
    res = plistlib.loads(c.recv(l2 - 16))
    if res.get("Number") != 0:
        c.close()
        raise RuntimeError(f"usbmuxd Connect({port}) failed: {res}")
    return c


def proxy_loop(port: int):
    sock = open_usbmux_port(port)
    f_in = sys.stdin.fileno()
    f_out = sys.stdout.fileno()
    while True:
        r, _, _ = select.select([f_in, sock], [], [])
        if f_in in r:
            data = os.read(f_in, 65536)
            if not data:
                break
            sock.sendall(data)
        if sock in r:
            data = sock.recv(65536)
            if not data:
                break
            os.write(f_out, data)
    sock.close()


def run_ssh_cmd(cmd: str, user: str, pw: str, port: int, timeout_s: int = 30) -> tuple:
    self_path = os.path.abspath(__file__)
    proxy_cmd = f"{sys.executable} {self_path} --proxy {port}"
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(
            "ssh",
            [
                "ssh",
                "-o",
                f"ProxyCommand={proxy_cmd}",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "LogLevel=ERROR",
                f"{user}@localhost",
                cmd,
            ],
        )
    out = bytearray()
    sent_pw = False
    t0 = time.time()
    while time.time() - t0 < timeout_s:
        r, _, _ = select.select([fd], [], [], 0.2)
        if fd in r:
            try:
                chunk = os.read(fd, 8192)
            except OSError:
                break
            if not chunk:
                break
            out.extend(chunk)
            low = bytes(out).lower()
            if (not sent_pw) and (b"password" in low) and low.rstrip().endswith(b":"):
                os.write(fd, (pw + "\n").encode("utf-8"))
                sent_pw = True
    os.close(fd)
    _, st = os.waitpid(pid, 0)
    txt = out.decode("utf-8", errors="replace")
    # Strip initial password prompt line if present
    if sent_pw and "\n" in txt:
        idx = txt.lower().find("password")
        if idx != -1:
            nl = txt.find("\n", idx)
            if nl != -1:
                txt = txt[nl + 1 :]
    return os.waitstatus_to_exitcode(st), txt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", type=int, default=None, help="Run stdio ProxyCommand to usbmuxd port")
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--user", default="root")
    ap.add_argument("--pw", default="")
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--cmd", default=None)
    args = ap.parse_args()

    if args.proxy is not None:
        proxy_loop(args.proxy)
        return
    if not args.cmd:
        ap.error("--cmd or --proxy required")
    rc, txt = run_ssh_cmd(args.cmd, args.user, args.pw, args.port, args.timeout)
    sys.stdout.write(txt)
    sys.exit(rc)


if __name__ == "__main__":
    main()
