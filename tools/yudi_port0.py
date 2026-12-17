#!/usr/bin/env python3
"""Send a command to Yudi USB-C CDC Port 0 (kernel console) and print its response."""
import glob, os, select, sys, termios, time

ports = sorted(glob.glob("/dev/cu.usbmodem*"))
if not ports:
    sys.exit("ERROR: No /dev/cu.usbmodem* found")
port = ports[0]
cmd = " ".join(sys.argv[1:]).strip()
if not cmd:
    sys.exit("Usage: yudi_port0.py <command>")

fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
try:
    attrs = termios.tcgetattr(fd)
    attrs[0] = 0
    attrs[1] = 0
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[3] = 0
    attrs[4] = termios.B115200
    attrs[5] = termios.B115200
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    # Drain initial welcome/msgbuf burst briefly
    end_drain = time.monotonic() + 0.35
    while time.monotonic() < end_drain:
        r, _, _ = select.select([fd], [], [], 0.05)
        if not r:
            break
        try:
            os.read(fd, 8192)
        except BlockingIOError:
            break
    os.write(fd, (cmd + "\r\n").encode("ascii"))
    buf = bytearray()
    deadline = time.monotonic() + 1.0
    quiet_until = time.monotonic() + 0.35
    while time.monotonic() < deadline:
        r, _, _ = select.select([fd], [], [], 0.08)
        if r:
            try:
                chunk = os.read(fd, 8192)
                if chunk:
                    buf.extend(chunk)
                    quiet_until = time.monotonic() + 0.15
            except BlockingIOError:
                pass
        elif buf and time.monotonic() >= quiet_until:
            break
    sys.stdout.write(buf.decode("utf-8", errors="replace"))
finally:
    os.close(fd)
