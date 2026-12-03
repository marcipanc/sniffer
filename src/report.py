import socket
import time
from collections import Counter

from src.packet import IPv4Header


def new_stats() -> dict:
    return {
        "start": time.time(),
        "packets": 0,
        "bytes": 0,
        "proto": Counter(),
        "host_pkts": Counter(),
        "host_bytes": Counter(),
        "pair_pkts": Counter(),
        "pair_bytes": Counter(),
    }


def update(stats: dict, pkt) -> None:
    n = len(pkt.raw)
    stats["packets"] += 1
    stats["bytes"] += n

    last = pkt.transport or pkt.ip or pkt.eth
    stats["proto"][last.protocol_info] += 1

    s, d = endpoints(pkt)
    for h in (s, d):
        stats["host_pkts"][h] += 1
        stats["host_bytes"][h] += n

    stats["pair_pkts"][(s, d)] += 1
    stats["pair_bytes"][(s, d)] += n


def endpoints(pkt) -> tuple[str, str]:
    if pkt.ip is not None:
        af = socket.AF_INET if isinstance(pkt.ip, IPv4Header) else socket.AF_INET6
        return (
            socket.inet_ntop(af, pkt.ip.src),
            socket.inet_ntop(af, pkt.ip.dst),
        )
    return pkt.eth.src.hex(":"), pkt.eth.dst.hex(":")


def report(stats: dict, top: int = 10) -> None:
    dur = max(time.time() - stats["start"], 0.0)

    print(f"duration : {dur:.3f}s")
    print(f"packets  : {stats['packets']}")
    print(f"bytes    : {stats['bytes']}")
    if dur > 0:
        print(
            f"rate     : {stats['packets'] / dur:.1f} pkt/s, "
            f"{stats['bytes'] / dur:.1f} B/s",
        )

    print("\nby proto:")
    for proto, cnt in stats["proto"].most_common():
        print(f"  {proto:<20} {cnt}")

    print(f"\ntop {top} hosts:")
    for h, b in stats["host_bytes"].most_common(top):
        print(f"  {h:<45} {stats['host_pkts'][h]:>6} pkt {b:>10} B")

    print(f"\ntop {top} pairs:")
    for (s, d), b in stats["pair_bytes"].most_common(top):
        print(f"  {s} > {d}  {stats['pair_pkts'][(s, d)]:>6} pkt {b:>10} B")
