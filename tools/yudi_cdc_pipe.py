#!/usr/bin/env python3
"""Raw 8-bit binary SSH ProxyCommand / console bridge over Yudi Dual CDC-ACM USB-C."""
import fcntl
import glob
import os
import select
import struct
import sys
import termios
import tty

TIOCMBIS = 0x8004746c
TIOCMBIC = 0x8004746d
TIOCM_DTR = 0x0002
TIOCM_RTS = 0x0004


def find_yudi_ports():
    # macOS names USB CDC ACM ports /dev/cu.usbmodem<serial><iface>
    ports = sorted(glob.glob('/dev/cu.usbmodem*'))
    yudi = [p for p in ports if 'YUDI' in p.upper()]
    return yudi if yudi else ports


def set_raw(fd):
    attrs = termios.tcgetattr(fd)
    attrs[0] = 0  # iflag: raw, no ICRNL/IXON/etc
    attrs[1] = 0  # oflag: raw, no OPOST
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL | termios.HUPCL
    attrs[3] = 0  # lflag: raw, no ECHO/ICANON/ISIG
    attrs[6][termios.VMIN] = 1
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)


def set_dtr(fd, on):
    bits = struct.pack('I', TIOCM_DTR | TIOCM_RTS)
    try:
        fcntl.ioctl(fd, TIOCMBIS if on else TIOCMBIC, bits)
    except OSError:
        pass


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else '1'
    if arg == 'list':
        for i, p in enumerate(find_yudi_ports()):
            print(f'{i}: {p}')
        return
    if arg.startswith('/dev/'):
        dev = arg
    else:
        idx = int(arg)
        ports = find_yudi_ports()
        if idx >= len(ports):
            sys.stderr.write(f'yudi_cdc_pipe: port index {idx} not found (ports={ports})\n')
            sys.exit(1)
        dev = ports[idx]

    fd = os.open(dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        set_raw(fd)
        set_dtr(fd, True)
        stdin_fd = sys.stdin.fileno()
        stdout_fd = sys.stdout.fileno()
        os.set_blocking(stdin_fd, False)
        os.set_blocking(stdout_fd, True)

        to_dev = bytearray()
        to_out = bytearray()
        stdin_eof = False

        while True:
            rlist = [fd]
            if not stdin_eof and len(to_dev) < 65536:
                rlist.append(stdin_fd)
            wlist = [fd] if to_dev else []
            rfds, wfds, _ = select.select(rlist, wlist, [], 0.25)

            if stdin_fd in rfds:
                try:
                    data = os.read(stdin_fd, 16384)
                except BlockingIOError:
                    data = None
                if data == b'':
                    stdin_eof = True
                    if not to_dev:
                        break
                elif data:
                    to_dev.extend(data)

            if fd in rfds:
                try:
                    data = os.read(fd, 16384)
                except BlockingIOError:
                    data = None
                except OSError:
                    break
                if data == b'':
                    break
                elif data:
                    os.write(stdout_fd, data)

            if fd in wfds and to_dev:
                try:
                    n = os.write(fd, to_dev)
                    del to_dev[:n]
                except BlockingIOError:
                    pass
                except OSError:
                    break
                if stdin_eof and not to_dev:
                    break
    finally:
        try:
            termios.tcflush(fd, termios.TCIOFLUSH)
        except OSError:
            pass
        set_dtr(fd, False)
        os.close(fd)


if __name__ == '__main__':
    main()
