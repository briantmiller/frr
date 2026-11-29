#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Send one unicast PIM Graft the way pimd sends unicast PIM to a link
# neighbor: raw IP protocol 103, socket bound to the interface.
#
# usage: send_unicast_pim.py IFNAME SRC DST GROUP SOURCE
#

import socket
import struct
import sys


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def main():
    ifname, src, dst, group, source = sys.argv[1:6]
    body = (
        struct.pack("!BB4s", 1, 0, socket.inet_aton(dst))  # upstream neighbor
        + struct.pack("!BBH", 0, 1, 0)  # reserved, 1 group, holdtime 0
        + struct.pack("!BBBB4s", 1, 0, 0, 32, socket.inet_aton(group))
        + struct.pack("!HH", 1, 0)  # 1 join, 0 prunes
        + struct.pack("!BBBB4s", 1, 0, 0, 32, socket.inet_aton(source))
    )
    hdr = struct.pack("!BBH", 0x26, 0, 0)  # PIMv2 Graft
    pkt = hdr + body
    pkt = pkt[:2] + struct.pack("!H", csum(pkt)) + pkt[4:]

    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 103)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
    s.bind((src, 0))
    s.sendto(pkt, (dst, 0))


if __name__ == "__main__":
    main()
