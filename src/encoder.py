import struct

from src.constants import DEFAULT_SNAPLEN


class PcapEncoder:
    """Encode common Ethernet packets into .pcap format.

    Creates header for .pcap file and encodes each packet.
    """

    def encode(
        self, packet: bytes, snaplen: int = DEFAULT_SNAPLEN, ts: float = 0
    ) -> bytes:
        """Encode single packet into .pcap format bytes stream"""
        return self._packet_record(packet, snaplen, ts) + packet[:snaplen]

    def header(self) -> bytes:
        """Create header for .pcap file."""
        return struct.pack(
            "<IHHIIII",
            0xA1B2C3D4,  # Magic number
            0x0002,  # Major version (will not change)
            0x0004,  # Minor version (will not change)
            0,  # Reserved
            0,  # Reserved
            DEFAULT_SNAPLEN,  # Snaplen
            1,  # Linktype and additional info
        )

    def _packet_record(self, packet: bytes, snaplen: int, ts: float) -> bytes:
        """Create record for single packet."""
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)

        if ts_usec >= 1_000_000:
            ts_sec += 1
            ts_usec -= 1_000_000

        original_len = len(packet)
        captured_len = min(original_len, snaplen)

        return struct.pack(
            "<IIII",
            ts_sec,  # Timestamp, seconds
            ts_usec,  # Timestamp, milliseconds
            captured_len,  # Length of captured packet part
            original_len,  # Length of original packet
        )
