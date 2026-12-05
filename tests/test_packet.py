import datetime
import socket
import struct

import pytest

from src import packet
from src.packet import (
    EthernetHeader,
    IPv4Header,
    IPv6Header,
    Packet,
    TCPHeader,
    UDPHeader,
)

DST_MAC = bytes.fromhex("aabbccddeeff")
SRC_MAC = bytes.fromhex("112233445566")

ETH_IPV4 = 0x0800
ETH_IPV6 = 0x86DD
ETH_ARP = 0x0806

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

TS = 1_700_000_000.123456


def eth_bytes(etype=ETH_IPV4, dst=DST_MAC, src=SRC_MAC):
    return struct.pack("!6s6sH", dst, src, etype)


def ipv4_bytes(proto=PROTO_TCP, src="10.0.0.1", dst="10.0.0.2", ihl=5):
    header = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl,
        0,
        40,
        0x1234,
        0x4000,  # DF flag, fragment offset 0
        64,
        proto,
        0xBEEF,
        socket.inet_pton(socket.AF_INET, src),
        socket.inet_pton(socket.AF_INET, dst),
    )
    return header + b"\x00" * ((ihl - 5) * 4)


def ipv6_bytes(next_header=PROTO_UDP, src="2001:db8::1", dst="2001:db8::2"):
    return struct.pack(
        "!IHBB16s16s",
        (6 << 28) | 0xABCDE,
        20,
        next_header,
        64,
        socket.inet_pton(socket.AF_INET6, src),
        socket.inet_pton(socket.AF_INET6, dst),
    )


def tcp_bytes(sport=1234, dport=80, flags=0x002, doff=5):
    header = struct.pack(
        "!HHIIHHHH",
        sport,
        dport,
        1000,
        2000,
        (doff << 12) | flags,
        8192,
        0xCAFE,
        0,
    )
    return header + b"\x00" * ((doff - 5) * 4)


def udp_bytes(sport=5353, dport=53):
    return struct.pack("!HHHH", sport, dport, 8, 0xFACE)


def time_str(ts=TS):
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")


def test_try_unpack():
    fmt = struct.Struct("!HH")
    assert packet.try_unpack(fmt, b"\x00\x01\x00\x02", 0) == (1, 2)
    assert packet.try_unpack(fmt, b"\xff\x00\x01\x00\x02", 1) == (1, 2)


def test_try_unpack_too_short():
    fmt = struct.Struct("!HH")
    assert packet.try_unpack(fmt, b"\x00\x01\x00", 0) is None
    assert packet.try_unpack(fmt, b"\x00\x01\x00\x02", 1) is None
    assert packet.try_unpack(fmt, b"", 0) is None


def test_ethernet_from_bytes():
    raw = eth_bytes(ETH_IPV4) + b"payload"
    header, offset = EthernetHeader.from_bytes(raw)

    assert header.dst == DST_MAC
    assert header.src == SRC_MAC
    assert header.etype == ETH_IPV4
    assert offset == 14


def test_ethernet_from_bytes_with_offset():
    raw = b"\x00\x00" + eth_bytes(ETH_ARP)
    header, offset = EthernetHeader.from_bytes(raw, 2)

    assert header.etype == ETH_ARP
    assert offset == 2 + 14


def test_ethernet_from_bytes_too_short():
    assert EthernetHeader.from_bytes(eth_bytes()[:13]) is None


def test_ethernet_properties():
    header, _ = EthernetHeader.from_bytes(eth_bytes(ETH_ARP))

    assert header.next_protocol == ETH_ARP
    assert header.protocol_info == "ETH(type=0x0806)"


def test_ethernet_verbose():
    header, _ = EthernetHeader.from_bytes(eth_bytes(ETH_IPV4))

    assert header.verbose() == (
        "Ethernet: src=11:22:33:44:55:66 dst=aa:bb:cc:dd:ee:ff type=0x0800"
    )


def test_ipv4_from_bytes():
    header, offset = IPv4Header.from_bytes(ipv4_bytes())

    assert header.version_ihl == 0x45
    assert header.type_of_service == 0
    assert header.total_len == 40
    assert header.id == 0x1234
    assert header.flags_offset == 0x4000
    assert header.ttl == 64
    assert header.protocol == PROTO_TCP
    assert header.checksum == 0xBEEF
    assert header.src == bytes([10, 0, 0, 1])
    assert header.dst == bytes([10, 0, 0, 2])
    assert offset == 20


def test_ipv4_from_bytes_respects_ihl():
    header, offset = IPv4Header.from_bytes(ipv4_bytes(ihl=7))

    assert header.version_ihl == 0x47
    assert offset == 28


def test_ipv4_from_bytes_with_offset():
    raw = b"\x00" * 14 + ipv4_bytes()
    _, offset = IPv4Header.from_bytes(raw, 14)

    assert offset == 14 + 20


def test_ipv4_from_bytes_too_short():
    assert IPv4Header.from_bytes(ipv4_bytes()[:19]) is None


def test_ipv4_properties():
    header, _ = IPv4Header.from_bytes(ipv4_bytes(proto=PROTO_UDP))

    assert header.next_protocol == PROTO_UDP
    assert header.protocol_info == "IPv4(proto=17)"


def test_ipv4_verbose():
    header, _ = IPv4Header.from_bytes(ipv4_bytes())

    assert header.verbose() == (
        "IPv4: src=10.0.0.1 dst=10.0.0.2 ttl=64 proto=6 len=40 "
        "id=4660 flags=2 offset=0 chksum=0xbeef"
    )


def test_ipv4_verbose_fragment_offset():
    raw = bytearray(ipv4_bytes())
    struct.pack_into("!H", raw, 6, (1 << 13) | 185)  # MF flag, offset 185
    header, _ = IPv4Header.from_bytes(bytes(raw))

    assert "flags=1 offset=185" in header.verbose()


def test_ipv6_from_bytes():
    header, offset = IPv6Header.from_bytes(ipv6_bytes())

    assert header.version_tc_flow == (6 << 28) | 0xABCDE
    assert header.payload_len == 20
    assert header.next_header == PROTO_UDP
    assert header.hop_limit == 64
    assert socket.inet_ntop(socket.AF_INET6, header.src) == "2001:db8::1"
    assert socket.inet_ntop(socket.AF_INET6, header.dst) == "2001:db8::2"
    assert offset == 40


def test_ipv6_from_bytes_too_short():
    assert IPv6Header.from_bytes(ipv6_bytes()[:39]) is None


def test_ipv6_properties():
    header, _ = IPv6Header.from_bytes(ipv6_bytes(next_header=PROTO_TCP))

    assert header.next_protocol == PROTO_TCP
    assert header.protocol_info == "IPv6(nh=6)"


def test_ipv6_verbose():
    header, _ = IPv6Header.from_bytes(ipv6_bytes())

    assert header.verbose() == (
        "IPv6: src=2001:db8::1 dst=2001:db8::2 hlim=64 next_header=17 "
        f"payload_len=20 flow_label={0xABCDE}"
    )


def test_tcp_from_bytes():
    header, offset = TCPHeader.from_bytes(tcp_bytes(flags=0x012))

    assert header.sport == 1234
    assert header.dport == 80
    assert header.seq == 1000
    assert header.ack == 2000
    assert header.doff_resv_flags == (5 << 12) | 0x012
    assert header.window == 8192
    assert header.checksum == 0xCAFE
    assert header.urg_ptr == 0
    assert offset == 20


def test_tcp_from_bytes_respects_data_offset():
    _, offset = TCPHeader.from_bytes(tcp_bytes(doff=8))
    assert offset == 32


def test_tcp_from_bytes_too_short():
    assert TCPHeader.from_bytes(tcp_bytes()[:19]) is None


def test_tcp_protocol_info():
    header, _ = TCPHeader.from_bytes(tcp_bytes())
    assert header.protocol_info == "TCP"


@pytest.mark.parametrize(
    "flags, expected",
    [
        (0x000, ""),
        (0x002, "S"),
        (0x001, "F"),
        (0x004, "R"),
        (0x008, "P"),
        (0x010, "."),
        (0x020, "U"),
        (0x040, "E"),
        (0x080, "W"),
        (0x100, "N"),
        (0x012, "S."),  # SYN-ACK
        (0x018, "P."),  # PSH-ACK
        (0x011, "F."),  # FIN-ACK
        (0x1FF, "SFRP.UEWN"),
    ],
)
def test_tcp_get_flags(flags, expected):
    header, _ = TCPHeader.from_bytes(tcp_bytes(flags=flags))
    assert header.get_flags() == expected


def test_tcp_get_flags_ignores_data_offset_bits():
    header, _ = TCPHeader.from_bytes(tcp_bytes(flags=0, doff=15))
    assert header.get_flags() == ""


def test_tcp_verbose():
    header, _ = TCPHeader.from_bytes(tcp_bytes(flags=0x012))

    assert header.verbose() == (
        "TCP: sport=1234 dport=80 seq=1000 ack=2000 flags=[S.] win=8192 chksum=0xcafe"
    )


def test_udp_from_bytes():
    header, offset = UDPHeader.from_bytes(udp_bytes())

    assert header.sport == 5353
    assert header.dport == 53
    assert header.length == 8
    assert header.checksum == 0xFACE
    assert offset == 8


def test_udp_from_bytes_too_short():
    assert UDPHeader.from_bytes(udp_bytes()[:7]) is None


def test_udp_protocol_info_and_flags():
    header, _ = UDPHeader.from_bytes(udp_bytes())

    assert header.protocol_info == "UDP"
    assert header.get_flags() == ""


def test_udp_verbose():
    header, _ = UDPHeader.from_bytes(udp_bytes())

    assert header.verbose() == "UDP: sport=5353 dport=53 length=8 chksum=0xface"


def test_layer_tables():
    assert packet.L3_CLASSES == {ETH_IPV4: IPv4Header, ETH_IPV6: IPv6Header}
    assert packet.L4_CLASSES == {PROTO_TCP: TCPHeader, PROTO_UDP: UDPHeader}


def test_packet_not_ethernet():
    with pytest.raises(ValueError, match="not an Ethernet frame"):
        Packet(b"\x00" * 13, TS, "eth0")


def test_packet_stores_metadata():
    raw = eth_bytes(ETH_ARP)
    p = Packet(raw, TS, "eth0")

    assert p.raw == raw
    assert p.ts == TS
    assert p.iface == "eth0"


def test_packet_ethernet_only():
    p = Packet(eth_bytes(ETH_ARP) + b"\x00" * 28, TS, "eth0")

    assert isinstance(p.eth, EthernetHeader)
    assert p.ip is None
    assert p.transport is None


def test_packet_ipv4_tcp():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_TCP) + tcp_bytes()
    p = Packet(raw, TS, "eth0")

    assert isinstance(p.eth, EthernetHeader)
    assert isinstance(p.ip, IPv4Header)
    assert isinstance(p.transport, TCPHeader)
    assert p.transport.dport == 80


def test_packet_ipv4_udp():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_UDP) + udp_bytes()
    p = Packet(raw, TS, "eth0")

    assert isinstance(p.ip, IPv4Header)
    assert isinstance(p.transport, UDPHeader)
    assert p.transport.dport == 53


def test_packet_ipv4_with_options_finds_transport():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_TCP, ihl=7) + tcp_bytes(sport=4321)
    p = Packet(raw, TS, "eth0")

    assert isinstance(p.transport, TCPHeader)
    assert p.transport.sport == 4321


def test_packet_ipv6_udp():
    raw = eth_bytes(ETH_IPV6) + ipv6_bytes(PROTO_UDP) + udp_bytes()
    p = Packet(raw, TS, "eth0")

    assert isinstance(p.ip, IPv6Header)
    assert isinstance(p.transport, UDPHeader)


def test_packet_unknown_l4_protocol():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_ICMP) + b"\x08\x00\x00\x00"
    p = Packet(raw, TS, "eth0")

    assert isinstance(p.ip, IPv4Header)
    assert p.transport is None


def test_packet_truncated_ip_header():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes()[:10]
    p = Packet(raw, TS, "eth0")

    assert p.eth.etype == ETH_IPV4
    assert p.ip is None
    assert p.transport is None


def test_packet_truncated_transport_header():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_TCP) + tcp_bytes()[:10]
    p = Packet(raw, TS, "eth0")

    assert isinstance(p.ip, IPv4Header)
    assert p.transport is None


def test_summary_ipv4_tcp():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_TCP) + tcp_bytes(flags=0x002)
    p = Packet(raw, TS, "eth0")

    assert p.summary() == (
        f"{time_str()} eth0 TCP 10.0.0.1:1234 > 10.0.0.2:80 {len(raw)} [S]"
    )


def test_summary_ipv4_udp():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_UDP) + udp_bytes()
    p = Packet(raw, TS, "wlan0")

    assert p.summary() == (
        f"{time_str()} wlan0 UDP 10.0.0.1:5353 > 10.0.0.2:53 {len(raw)} []"
    )


def test_summary_ipv6_udp_brackets_addresses():
    raw = eth_bytes(ETH_IPV6) + ipv6_bytes(PROTO_UDP) + udp_bytes()
    p = Packet(raw, TS, "eth0")

    assert p.summary() == (
        f"{time_str()} eth0 UDP [2001:db8::1]:5353 > [2001:db8::2]:53 {len(raw)} []"
    )


def test_summary_ip_without_transport():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_ICMP) + b"\x08\x00\x00\x00"
    p = Packet(raw, TS, "eth0")

    assert p.summary() == (
        f"{time_str()} eth0 IPv4(proto=1) 10.0.0.1 > 10.0.0.2 {len(raw)}"
    )


def test_summary_ethernet_only():
    raw = eth_bytes(ETH_ARP) + b"\x00" * 28
    p = Packet(raw, TS, "eth0")

    assert p.summary() == (
        f"{time_str()} eth0 ETH(type=0x0806) "
        f"11:22:33:44:55:66 > aa:bb:cc:dd:ee:ff {len(raw)}"
    )


def test_summary_not_verbose_is_single_line():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_TCP) + tcp_bytes()
    p = Packet(raw, TS, "eth0")

    assert "\n" not in p.summary()
    assert "\n" not in p.summary(verbose=False)


def test_summary_verbose_lists_every_layer():
    raw = eth_bytes(ETH_IPV4) + ipv4_bytes(PROTO_TCP) + tcp_bytes(flags=0x002)
    p = Packet(raw, TS, "eth0")

    lines = p.summary(verbose=True).split("\n")

    assert len(lines) == 4
    assert lines[0] == p.summary()
    assert lines[1] == "\t" + p.eth.verbose()
    assert lines[2] == "\t" + p.ip.verbose()
    assert lines[3] == "\t" + p.transport.verbose()


def test_summary_verbose_skips_missing_layers():
    raw = eth_bytes(ETH_ARP) + b"\x00" * 28
    p = Packet(raw, TS, "eth0")

    lines = p.summary(verbose=True).split("\n")

    assert len(lines) == 2
    assert lines[1] == "\t" + p.eth.verbose()
