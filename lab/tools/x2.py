#!/usr/bin/env python3
"""Plays both ends of X2 for the lab: UDP for GTP-U, and the start of an SCTP association for
X2AP. The SCTP packets are made by hand, so the kernel needs no SCTP support.

x2.py serve ADDRESS LOG            answers on ADDRESS: UDP on ports 2152 and 161, an SCTP INIT on
                                   any port. Writes everything that arrives to LOG, one line per
                                   packet: PROTOCOL SOURCE SPORT DPORT BYTES
x2.py ask SOURCE ADDRESS PROTOCOL DPORT [SPORT] [BYTES]
                                   sends one request and succeeds if the answer comes in 1 s
"""
import selectors
import socket
import struct
import sys

INIT, INIT_ACK = 1, 2


def crc32c(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = crc >> 1 ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def sctp(sport, dport, vtag, kind, tag, params=b""):
    chunk = struct.pack("!BBHIIHHI", kind, 0, 20 + len(params), tag, 48000, 3, 10, 1) + params
    head = struct.pack("!HHI", sport, dport, vtag)
    # the checksum is the one little-endian field of SCTP
    return head + struct.pack("<I", crc32c(head + bytes(4) + chunk)) + chunk


def parse_sctp(packet):
    p = packet[(packet[0] & 15) * 4:]
    sport, dport, vtag = struct.unpack("!HHI", p[:8])
    return sport, dport, vtag, p[12], struct.unpack("!I", p[16:20])[0]


def raw(address):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, 132)
    s.bind((address, 0))
    return s


def serve(address, log):
    out = open(log, "a", buffering=1)
    sel = selectors.DefaultSelector()
    for port in (2152, 161):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((address, port))
        sel.register(s, selectors.EVENT_READ, port)
    sel.register(raw(address), selectors.EVENT_READ, "sctp")
    print("ready", 0, 0, 0, 0, file=out)
    while True:
        for key, _ in sel.select():
            data, peer = key.fileobj.recvfrom(65535)
            if key.data != "sctp":
                print("udp", peer[0], peer[1], key.data, len(data), file=out)
                key.fileobj.sendto(data, peer)
                continue
            sport, dport, _, kind, tag = parse_sctp(data)
            if kind == INIT:
                print("sctp", peer[0], sport, dport, len(data), file=out)
                cookie = struct.pack("!HH", 7, 8) + b"lab!"
                key.fileobj.sendto(sctp(dport, sport, tag, INIT_ACK, 0x1AB, cookie), (peer[0], 0))


def ask(source, address, protocol, dport, sport=0, size=100):
    dport, sport, size = int(dport), int(sport), int(size)
    if protocol == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind((source, sport))
        s.settimeout(1)
        s.sendto(bytes(size), (address, dport))
        return s.recvfrom(65535) == (bytes(size), (address, dport))
    s = raw(source)
    s.settimeout(1)
    s.sendto(sctp(sport, dport, 0, INIT, 0x2CD), (address, 0))
    while True:
        data, peer = s.recvfrom(65535)
        if peer[0] == address and parse_sctp(data)[:4] == (dport, sport, 0x2CD, INIT_ACK):
            return True


try:
    if sys.argv[1] == "serve":
        serve(*sys.argv[2:])
    sys.exit(0 if ask(*sys.argv[2:]) else 1)
except TimeoutError:
    sys.exit("no answer")
