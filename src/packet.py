import datetime
import socket
import struct
from dataclasses import dataclass
from typing import ClassVar


def try_unpack(compiled_format, raw, offset):
    try:
        return compiled_format.unpack_from(raw, offset)
    except struct.error:
        return None


class PacketHeader:
    compiled_format: ClassVar[struct.Struct]

    @classmethod
    def from_bytes(cls, raw, offset=0):
        unpacked = try_unpack(cls.compiled_format, raw, offset)
        if unpacked is None:
            return None
        return cls(*unpacked), offset + cls.compiled_format.size


@dataclass
class EthernetHeader(PacketHeader):
    dst: bytes
    src: bytes
    etype: int
    compiled_format = struct.Struct("!6s6sH")

    @property
    def next_protocol(self):
        return self.etype

    @property
    def protocol_info(self):
        return f"ETH(type=0x{self.etype:04x})"

    def verbose(self):
        return (
            f"Ethernet: src={self.src.hex(':')} dst={self.dst.hex(':')} "
            f"type=0x{self.etype:04x}"
        )


@dataclass
class IPv4Header(PacketHeader):
    version_ihl: int
    type_of_service: int
    total_len: int
    id: int
    flags_offset: int
    ttl: int
    protocol: int
    checksum: int
    src: bytes
    dst: bytes
    compiled_format = struct.Struct("!BBHHHBBH4s4s")

    @property
    def next_protocol(self):
        return self.protocol

    @property
    def protocol_info(self):
        return f"IPv4(proto={self.protocol})"

    @classmethod
    def from_bytes(cls, raw, offset=0):
        unpacked = try_unpack(cls.compiled_format, raw, offset)
        if unpacked is None:
            return None
        return cls(*unpacked), offset + (unpacked[0] & 0x0F) * 4

    def verbose(self):
        flags, flag_off = self.flags_offset >> 13, self.flags_offset & 0x1FFF
        return (
            f"IPv4: src={socket.inet_ntop(socket.AF_INET, self.src)} "
            + f"dst={socket.inet_ntop(socket.AF_INET, self.dst)} "
            + f"ttl={self.ttl} proto={self.next_protocol} len={self.total_len} "
            + f"id={self.id} flags={flags} offset={flag_off} chksum=0x{self.checksum:04x}"
        )


@dataclass
class IPv6Header(PacketHeader):
    version_tc_flow: int
    payload_len: int
    next_header: int
    hop_limit: int
    src: bytes
    dst: bytes
    compiled_format = struct.Struct("!IHBB16s16s")

    @property
    def next_protocol(self):
        return self.next_header

    @property
    def protocol_info(self):
        return f"IPv6(nh={self.next_header})"

    def verbose(self):
        flow = self.version_tc_flow & 0xFFFFF
        return (
            f"IPv6: src={socket.inet_ntop(socket.AF_INET6, self.src)} "
            + f"dst={socket.inet_ntop(socket.AF_INET6, self.dst)} "
            + f"hlim={self.hop_limit} next_header={self.next_protocol} "
            + f"payload_len={self.payload_len} flow_label={flow}"
        )


@dataclass
class TCPHeader(PacketHeader):
    sport: int
    dport: int
    seq: int
    ack: int
    doff_resv_flags: int
    window: int
    checksum: int
    urg_ptr: int
    compiled_format = struct.Struct("!HHIIHHHH")

    @property
    def protocol_info(self):
        return "TCP"

    @classmethod
    def from_bytes(cls, raw, offset=0):
        unpacked = try_unpack(cls.compiled_format, raw, offset)
        if unpacked is None:
            return None
        return cls(*unpacked), offset + ((unpacked[4] >> 12) & 0xF) * 4

    def verbose(self):
        return (
            f"TCP: "
            f"sport={self.sport} dport={self.dport} "
            f"seq={self.seq} ack={self.ack} "
            f"flags=[{self.get_flags()}] win={self.window} chksum=0x{self.checksum:04x}"
        )

    def get_flags(self):
        f = self.doff_resv_flags & 0x1FF
        result = ""
        if f & 0x002:
            result += "S"
        if f & 0x001:
            result += "F"
        if f & 0x004:
            result += "R"
        if f & 0x008:
            result += "P"
        if f & 0x010:
            result += "."
        if f & 0x020:
            result += "U"
        if f & 0x040:
            result += "E"
        if f & 0x080:
            result += "W"
        if f & 0x100:
            result += "N"
        return result


@dataclass
class UDPHeader(PacketHeader):
    sport: int
    dport: int
    length: int
    checksum: int
    compiled_format = struct.Struct("!HHHH")

    @property
    def protocol_info(self):
        return "UDP"

    def verbose(self):
        return (
            f"UDP: "
            f"sport={self.sport} dport={self.dport} "
            f"length={self.length} chksum=0x{self.checksum:04x}"
        )

    def get_flags(self):
        return ""


L3_CLASSES = {
    0x0800: IPv4Header,
    0x86DD: IPv6Header,
}

L4_CLASSES = {
    6: TCPHeader,
    17: UDPHeader,
}


class Packet:
    def __init__(self, raw: bytes, ts: float, iface: str):
        self.raw = raw
        self.ts = ts
        self.iface = iface

        parsed = EthernetHeader.from_bytes(raw, 0)
        if parsed is None:
            raise ValueError("not an Ethernet frame")

        self.eth, offset = parsed
        self.ip = self.transport = None

        l3_cls = L3_CLASSES.get(self.eth.etype)
        if l3_cls is not None:
            parsed = l3_cls.from_bytes(raw, offset)
            if parsed is not None:
                self.ip, offset = parsed
                l4_cls = L4_CLASSES.get(self.ip.next_protocol)
                if l4_cls is not None:
                    parsed = l4_cls.from_bytes(raw, offset)
                    if parsed is not None:
                        self.transport, offset = parsed

    def summary(self, verbose=False):
        last_proto = self.transport or self.ip or self.eth
        address_layer = self.ip or self.eth

        if isinstance(address_layer, EthernetHeader):
            s = address_layer.src.hex(":")
            d = address_layer.dst.hex(":")
        else:
            af = (
                socket.AF_INET
                if isinstance(address_layer, IPv4Header)
                else socket.AF_INET6
            )
            s = socket.inet_ntop(af, address_layer.src)
            d = socket.inet_ntop(af, address_layer.dst)

        if self.transport is not None:
            if isinstance(address_layer, IPv6Header):
                src = f"[{s}]:{self.transport.sport}"
                dst = f"[{d}]:{self.transport.dport}"
            else:
                src = f"{s}:{self.transport.sport}"
                dst = f"{d}:{self.transport.dport}"
        else:
            src, dst = s, d

        time_str = datetime.datetime.fromtimestamp(self.ts).strftime("%H:%M:%S.%f")
        info = f"[{self.transport.get_flags()}]" if self.transport else ""
        result = (
            f"{time_str} {self.iface} {last_proto.protocol_info} "
            f"{src} > {dst} {len(self.raw)}".rstrip()
        )

        lines = [f"{result} {info}".rstrip()]
        if verbose:
            for layer in (self.eth, self.ip, self.transport):
                if layer is not None:
                    lines.append("\t" + layer.verbose())
        return "\n".join(lines)
