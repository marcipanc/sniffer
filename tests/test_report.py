import socket
import struct

from src import report
from src.packet import Packet

MAC_A = bytes.fromhex("112233445566")
MAC_B = bytes.fromhex("aabbccddeeff")


def eth(etype):
    return struct.pack("!6s6sH", MAC_B, MAC_A, etype)


def ipv4(proto, src=(10, 0, 0, 1), dst=(10, 0, 0, 2)):
    return struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, proto, 0, bytes(src), bytes(dst)
    )


def make_tcp():
    tcp = struct.pack("!HHIIHHHH", 1234, 80, 0, 0, 5 << 12, 0, 0, 0)
    return Packet(eth(0x0800) + ipv4(6) + tcp, 0.0, "eth0")


def make_arp():
    return Packet(eth(0x0806) + b"\x00" * 28, 0.0, "eth0")


def make_ipv6():
    src = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    dst = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, 0, 59, 64, src, dst)
    return Packet(eth(0x86DD) + ip6, 0.0, "eth0")


def test_new_stats(monkeypatch):
    monkeypatch.setattr(report.time, "time", lambda: 42.0)
    stats = report.new_stats()

    assert stats["start"] == 42.0
    assert stats["packets"] == 0
    assert stats["bytes"] == 0
    for key in ("proto", "host_pkts", "host_bytes", "pair_pkts", "pair_bytes"):
        assert len(stats[key]) == 0


def test_endpoints():
    assert report.endpoints(make_tcp()) == ("10.0.0.1", "10.0.0.2")
    assert report.endpoints(make_ipv6()) == ("2001:db8::1", "2001:db8::2")
    assert report.endpoints(make_arp()) == ("11:22:33:44:55:66", "aa:bb:cc:dd:ee:ff")


def test_update():
    stats = report.new_stats()
    tcp = make_tcp()

    report.update(stats, tcp)
    report.update(stats, tcp)
    report.update(stats, make_arp())

    assert stats["packets"] == 3
    assert stats["bytes"] == 2 * len(tcp.raw) + 42
    assert stats["proto"] == {"TCP": 2, "ETH(type=0x0806)": 1}
    assert stats["host_pkts"]["10.0.0.1"] == 2
    assert stats["host_bytes"]["10.0.0.2"] == 2 * len(tcp.raw)
    assert stats["pair_pkts"][("10.0.0.1", "10.0.0.2")] == 2
    assert stats["pair_bytes"][("11:22:33:44:55:66", "aa:bb:cc:dd:ee:ff")] == 42


def test_report(monkeypatch, capsys):
    stats = report.new_stats()
    stats["start"] = 100.0
    report.update(stats, make_tcp())
    monkeypatch.setattr(report.time, "time", lambda: 102.0)

    report.report(stats)
    out = capsys.readouterr().out

    assert "duration : 2.000s" in out
    assert "packets  : 1" in out
    assert "rate     : 0.5 pkt/s" in out
    assert "TCP" in out
    assert "top 10 hosts:" in out
    assert "10.0.0.1 > 10.0.0.2       1 pkt         54 B" in out


def test_report_zero_duration_and_clock_skew(monkeypatch, capsys):
    stats = report.new_stats()
    stats["start"] = 100.0

    for now in (100.0, 90.0):
        monkeypatch.setattr(report.time, "time", lambda now=now: now)
        report.report(stats)
        out = capsys.readouterr().out

        assert "duration : 0.000s" in out
        assert "rate" not in out


def test_report_top_limits_rows(monkeypatch, capsys):
    stats = report.new_stats()
    for last in (2, 3, 4):
        report.update(
            stats, Packet(eth(0x0800) + ipv4(1, dst=(10, 0, 0, last)), 0.0, "eth0")
        )
    monkeypatch.setattr(report.time, "time", lambda: stats["start"] + 1)

    report.report(stats, top=1)
    out = capsys.readouterr().out

    assert "top 1 hosts:" in out
    assert "top 1 pairs:" in out
    assert out.count(" > ") == 1
