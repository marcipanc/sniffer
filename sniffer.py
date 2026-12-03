#!/usr/bin/env python3

import argparse
import socket
import sys

from src.encoder import PcapEncoder
from src.packet import IPv4Header, Packet, TCPHeader, UDPHeader
from src.packet_capture import PacketCapture
from src.report import new_stats, report, update

ERROR_EXCEPTION = 1


def parse_args():
    parser = argparse.ArgumentParser(
        prog="sniffer",
        usage="sniffer [OPTIONS] -i IFACE",
        description="Captures and writes network traffic to file in pcap format",
    )

    parser.add_argument(
        "-i",
        dest="ifaces",
        action="append",
        required=True,
        metavar="IFACES",
        help="specify interfaces to listen (to add several ifaces use: -i iface1 -i iface2 ...)",
    )

    parser.add_argument("-w", metavar="FILE", help="write output to the .pcap file")

    parser.add_argument("-c", type=int, metavar="N", help="number of packets to write")

    parser.add_argument(
        "-v",
        action="store_true",
        help="show detailed information and traffic in console",
    )

    parser.add_argument("-x", action="store_true", help="show hex dumps for packets")

    parser.add_argument(
        "--proto",
        type=lambda s: s.lower(),
        choices=["tcp", "udp"],
        help="filter packets by protocols",
    )

    parser.add_argument(
        "--host",
        type=str,
        metavar="IP",
        help="filter packets by source or destination address",
    )

    parser.add_argument(
        "--port",
        type=int,
        metavar="PORT",
        help="filter packets by source or destination port",
    )

    parser.add_argument(
        "--report", action="store_true", help="make the sniffing report"
    )

    return parser.parse_args()


def check_proto(proto, packet):
    if proto is None:
        return True

    if transport := packet.transport:
        if proto == "tcp":
            return isinstance(transport, TCPHeader)
        if proto == "udp":
            return isinstance(transport, UDPHeader)
    return False


def check_host(host, packet):
    if host is None:
        return True
    if packet.ip is None:
        return False
    if isinstance(packet.ip, IPv4Header):
        af = socket.AF_INET
    else:
        af = socket.AF_INET6
    try:
        host_b = socket.inet_pton(af, host)
    except OSError:
        return False
    return packet.ip.src == host_b or packet.ip.dst == host_b


def check_port(port, packet):
    if port is None:
        return True

    if transport := packet.transport:
        if transport.sport == port or transport.dport == port:
            return True

    return False


def fail(message):
    print(f"sniffer: {message}", file=sys.stderr)
    sys.exit(ERROR_EXCEPTION)


def hexdump(data):
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part:<47}  {ascii_part}")
    return "\n".join(lines)


def main():
    args = parse_args()
    stats = new_stats() if args.report else None

    available = {name for _, name in socket.if_nameindex()}
    for iface in args.ifaces:
        if iface not in available:
            fail(
                f"no such interface: {iface!r}. Available: {', '.join(sorted(available))}"
            )

    capture = PacketCapture(args.ifaces)
    try:
        capture.start()
    except PermissionError:
        fail("permission denied, try sudo")
    except OSError as e:
        fail(f"cannot start capture: {e}")

    encoder = PcapEncoder()
    file = None
    N = args.c

    try:
        if args.w:
            file = open(args.w, "wb")
            file.write(encoder.header())

        while N is None or N > 0:
            curr = capture.next_packet(timeout=1)
            if not curr:
                continue
            packet, t, iface = curr
            if not packet or not iface:
                continue

            try:
                packet = Packet(packet, t, iface)
            except ValueError:
                continue

            if not check_proto(args.proto, packet):
                continue

            if not check_host(args.host, packet):
                continue

            if not check_port(args.port, packet):
                continue

            if file:
                file.write(encoder.encode(packet.raw, ts=t))

            if args.v:
                print(packet.summary(True))
            else:
                print(packet.summary())

            if args.x:
                print(hexdump(packet.raw))

            if stats:
                update(stats, packet)

            if N is not None:
                N -= 1

    except KeyboardInterrupt:
        pass
    except OSError as e:
        fail(f"something went wrong: {e}")
    finally:
        capture.stop()
        if file:
            file.close()
        if stats:
            print()
            report(stats)


if __name__ == "__main__":
    main()
