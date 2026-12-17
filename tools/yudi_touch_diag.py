#!/usr/bin/env python3
"""Read-only touchscreen drift & 4-corner + center + unplugged diagnostic tool for yudi.

Operates purely over USB-C CDC Port 0 (`touch` / `touch reset` in kernel RAM).
Makes ZERO writes to tablet disk / APFS.
"""
from __future__ import annotations

import argparse
import datetime
import glob
import re
import subprocess
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
PORT0 = str(SCRIPT_DIR / "yudi_port0.py")
RE_TOUCH = re.compile(
    r"st=(?P<st>\d+/\d+)\s+err=(?P<err>-?\d+)\s+fr=(?P<fr>\d+)\s+val=(?P<val>\d+)\s+"
    r"hid=(?P<hid>\d+)\s+poll=(?P<poll>\S+)\s+rot=(?P<rot>\d+)\s+span=(?P<sx>\d+)x(?P<sy>\d+)\s+"
    r"scale=(?P<scx>\d+)/(?P<scy>\d+)\s+off=(?P<ox>-?\d+)/(?P<oy>-?\d+)\s+"
    r"raw=(?P<rx>-?\d+),(?P<ry>-?\d+)\s+"
    r"raw_ext=\[(?P<rxmin>-?\d+)\.\.(?P<rxmax>-?\d+),\s*(?P<rymin>-?\d+)\.\.(?P<rymax>-?\d+)\]\s+"
    r"out=(?P<outx>-?\d+),(?P<outy>-?\d+)\s+fw=(?P<fw>\S+)"
)


class Tee:
    def __init__(self, path: Path | None):
        self._f = None
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._f = path.open("w", encoding="utf-8")

    def log(self, msg: str = "") -> None:
        print(msg, flush=True)
        if self._f:
            self._f.write(msg + "\n")
            self._f.flush()

    def close(self) -> None:
        if self._f:
            self._f.close()


def wait_port0(timeout: float = 30.0) -> None:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if glob.glob("/dev/cu.usbmodem*"):
            time.sleep(0.5)
            return
        time.sleep(0.3)
    raise RuntimeError("Timed out waiting for /dev/cu.usbmodem* to enumerate")


def query(cmd: str = "touch", retries: int = 3) -> str:
    last_err = None
    for _ in range(retries):
        try:
            wait_port0(15.0)
            return subprocess.check_output(["python3", PORT0, cmd], text=True, timeout=6).strip()
        except Exception as e:
            last_err = e
            time.sleep(0.6)
    raise RuntimeError(f"Port 0 query({cmd!r}) failed: {last_err}")


def parse_touch(line: str) -> dict:
    m = RE_TOUCH.search(line)
    if not m:
        raise RuntimeError(f"Unparseable touch line: {line!r}")
    d = m.groupdict()
    for k in ("err", "fr", "val", "hid", "rot", "sx", "sy", "scx", "scy", "ox", "oy",
              "rx", "ry", "rxmin", "rxmax", "rymin", "rymax", "outx", "outy"):
        d[k] = int(d[k])
    return d


def mode_idle(tee: Tee, seconds: int, interval: float) -> int:
    tee.log(f"\n=== [A] No-touch idle drift check ({seconds}s, interval={interval}s, zero disk writes) ===")
    start = parse_touch(query("touch"))
    tee.log(f"[start] fr={start['fr']} val={start['val']} hid={start['hid']} raw=({start['rx']},{start['ry']}) out=({start['outx']},{start['outy']})")
    t0 = time.monotonic()
    ghost_events = 0
    while time.monotonic() - t0 < seconds:
        time.sleep(interval)
        cur = parse_touch(query("touch"))
        if cur["val"] != start["val"] or cur["hid"] != start["hid"]:
            ghost_events += 1
            tee.log(f"[GHOST +{time.monotonic()-t0:5.1f}s] val={cur['val']} hid={cur['hid']} raw=({cur['rx']},{cur['ry']}) out=({cur['outx']},{cur['outy']})")
    end = parse_touch(query("touch"))
    tee.log(f"[end]   fr={end['fr']} (+{end['fr']-start['fr']} scans) val={end['val']} (+{end['val']-start['val']}) "
            f"hid={end['hid']} (+{end['hid']-start['hid']})")
    tee.log(f"RESULT: ghost_events={ghost_events}")
    return 0


def mode_corners(tee: Tee) -> int:
    tee.log("\n=== [1] Plugged-in 4-corner + center accuracy (2880x1800 -> 28800x18000) ===")
    targets = [
        ("Top-Left (TL)", 0, 0),
        ("Top-Right (TR)", 28799, 0),
        ("Bottom-Left (BL)", 0, 17999),
        ("Bottom-Right (BR)", 28799, 17999),
        ("Center", 14400, 9000),
    ]
    query("touch reset")
    for name, tx, ty in targets:
        base = parse_touch(query("touch"))
        input(f"\n>>> Tap [{name}] once, lift finger, then press Enter...")
        cur = parse_touch(query("touch"))
        dx_px = (cur["outx"] - tx) / 10.0
        dy_px = (cur["outy"] - ty) / 10.0
        tee.log(
            f"  {name:18s} | val+{cur['val']-base['val']:<3d} | raw=({cur['rx']:5d},{cur['ry']:5d}) | "
            f"out=({cur['outx']:5d},{cur['outy']:5d}) | target=({tx:5d},{ty:5d}) | err=({dx_px:+6.1f}px, {dy_px:+6.1f}px)"
        )
    fin = parse_touch(query("touch"))
    tee.log(f"Summary: raw_ext=[{fin['rxmin']}..{fin['rxmax']}, {fin['rymin']}..{fin['rymax']}] span={fin['sx']}x{fin['sy']} rot={fin['rot']} fw={fin['fw']}")
    return 0


def mode_unplugged(tee: Tee) -> int:
    tee.log("\n=== [2A] Unplugged battery 15s no-touch check (kernel RAM only) ===")
    query("touch reset")
    b1 = parse_touch(query("touch"))
    input("\n>>> Unplug USB-C -> leave untouched 15s -> replug USB-C -> press Enter...")
    a1 = parse_touch(query("touch"))
    tee.log(f"[idle] fr+{a1['fr']-b1['fr']} val+{a1['val']-b1['val']} hid+{a1['hid']-b1['hid']} raw=({a1['rx']},{a1['ry']}) ext=[{a1['rxmin']}..{a1['rxmax']}, {a1['rymin']}..{a1['rymax']}]")

    tee.log("\n=== [2B] Unplugged battery 4-corner range + final center tap ===")
    query("touch reset")
    b2 = parse_touch(query("touch"))
    input("\n>>> Unplug USB-C -> tap 4 corners then tap Center LAST -> replug USB-C -> press Enter...")
    a2 = parse_touch(query("touch"))
    dx_px = (a2["outx"] - 14400) / 10.0
    dy_px = (a2["outy"] - 9000) / 10.0
    tee.log(f"[taps] fr+{a2['fr']-b2['fr']} val+{a2['val']-b2['val']} ext=[{a2['rxmin']}..{a2['rxmax']}, {a2['rymin']}..{a2['rymax']}]")
    tee.log(f"[center] raw=({a2['rx']},{a2['ry']}) out=({a2['outx']},{a2['outy']}) err=({dx_px:+6.1f}px, {dy_px:+6.1f}px)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("idle", "corners", "unplugged", "all"), default="all")
    ap.add_argument("--seconds", type=int, default=15)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    tee = Tee(args.out)
    try:
        tee.log(f"yudi touchscreen diagnostic — {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} (mode={args.mode})")
        if args.mode == "idle":
            return mode_idle(tee, args.seconds, args.interval)
        if args.mode == "corners":
            return mode_corners(tee)
        if args.mode == "unplugged":
            return mode_unplugged(tee)
        mode_corners(tee)
        mode_unplugged(tee)
        return 0
    finally:
        tee.close()


if __name__ == "__main__":
    raise SystemExit(main())
