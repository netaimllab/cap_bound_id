"""Lossless classic-PCAP streaming, with integer nanosecond boundary decisions."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
from pathlib import Path
import struct

from researchkit.io import canonical, file_hash

MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}


@dataclass(frozen=True)
class Packet:
    ordinal: int
    time_ns: int
    caplen: int
    wirelen: int
    record_header: bytes
    raw: bytes


class Reader:
    def __init__(self, path, max_bytes=1_000_000_000):
        self.path = Path(path)
        if self.path.stat().st_size > max_bytes:
            raise ValueError("PCAP exceeds input size cap")
        with self.path.open("rb") as fp:
            self.header = fp.read(24)
        if len(self.header) != 24 or self.header[:4] not in MAGIC:
            raise ValueError("Only complete classic PCAP headers are supported (not pcapng)")
        self.endian, self.scale = MAGIC[self.header[:4]]
        major, minor, _, _, self.snaplen, self.linktype = struct.unpack(
            self.endian + "HHIIII", self.header[4:]
        )
        if (major, minor) != (2, 4) or not 0 < self.snaplen <= 16 * 1024 * 1024:
            raise ValueError("Unsupported PCAP version/snapshot length")

    def __iter__(self):
        previous, ordinal = -1, 0
        with self.path.open("rb") as fp:
            if fp.read(24) != self.header:
                raise ValueError("PCAP header changed")
            while header := fp.read(16):
                if len(header) != 16:
                    raise ValueError("Truncated packet header")
                seconds, fraction, caplen, wirelen = struct.unpack(self.endian + "IIII", header)
                if (
                    fraction * self.scale >= 1_000_000_000
                    or caplen > self.snaplen
                    or caplen > wirelen
                ):
                    raise ValueError("Invalid timestamp/packet lengths")
                raw = fp.read(caplen)
                if len(raw) != caplen:
                    raise ValueError("Truncated packet payload")
                timestamp = seconds * 1_000_000_000 + fraction * self.scale
                if timestamp < previous:
                    raise ValueError("Nonmonotonic timestamps: do not sort or rewrite the evidence")
                yield Packet(ordinal, timestamp, caplen, wirelen, header, raw)
                ordinal += 1
                previous = timestamp


def connection_key(src, sport, dst, dport, protocol, version):
    endpoints = sorted(
        [(str(ipaddress.ip_address(src)), int(sport)), (str(ipaddress.ip_address(dst)), int(dport))]
    )
    return canonical([version, protocol, endpoints])


def parse_packet(packet, linktype=1):
    """Strict ordinary Ethernet TCP/UDP subset; retain unsupported bytes in raw ledger."""
    import dpkt

    raw = packet.raw
    if linktype != 1 or len(raw) < 14:
        return {"reason": "unsupported_link_or_short_ethernet"}
    ethertype = int.from_bytes(raw[12:14], "big")
    try:
        if ethertype == 0x0800:
            ip = dpkt.ip.IP(raw[14:])
            if ip.v != 4 or ip.hl < 5 or ip.len < ip.hl * 4 or len(raw) < 14 + ip.len:
                return {"reason": "truncated_or_invalid_ipv4"}
            if ip.mf or ip.offset:
                return {"reason": "ipv4_fragment"}
            protocol, version = ip.p, 4
            ipraw = raw[14 : 14 + ip.len]
        elif ethertype == 0x86DD:
            ip = dpkt.ip6.IP6(raw[14:])
            if ip.v != 6 or ip.plen == 0 or len(raw) < 54 + ip.plen:
                return {"reason": "truncated_or_jumbo_ipv6"}
            protocol, version = ip.nxt, 6
            ipraw = raw[14 : 54 + ip.plen]
        else:
            return {"reason": f"unsupported_ethertype_{ethertype:04x}"}
        if protocol not in (6, 17) or not isinstance(ip.data, (dpkt.tcp.TCP, dpkt.udp.UDP)):
            return {"reason": "unsupported_transport_or_ipv6_extension"}
        src, dst = str(ipaddress.ip_address(ip.src)), str(ipaddress.ip_address(ip.dst))
        sport, dport = ip.data.sport, ip.data.dport
        return {
            "reason": None,
            "key": connection_key(src, sport, dst, dport, protocol, version),
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "ip_hash": hashlib.sha256(ipraw).digest(),
            "protocol": protocol,
            "version": version,
        }
    except (dpkt.UnpackError, ValueError, AttributeError, struct.error):
        return {"reason": "malformed_packet"}


def split(path, directory, seconds, phase, max_shards=1000, *, max_input_bytes=1_000_000_000):
    if seconds <= 0 or phase not in (0, 0.5):
        raise ValueError("Expected positive seconds and phase 0 or 0.5")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    reader = Reader(path, max_bytes=max_input_bytes)
    step = int(seconds * 1_000_000_000)
    first = step if phase == 0 else step // 2
    original_hash = hashlib.sha256()
    shard_hash = hashlib.sha256()
    shards, current, out, t0, count = [], None, None, None, 0
    try:
        for packet in reader:
            if t0 is None:
                t0 = packet.time_ns
            delta = packet.time_ns - t0
            index = 0 if delta < first else 1 + (delta - first) // step
            if index != current:
                if out:
                    out.close()
                if len(shards) >= max_shards:
                    raise ValueError("Nonempty shard cap exceeded; change protocol before outcomes")
                target = directory / f"shard-{len(shards):04d}.pcap"
                out = target.open("xb")
                out.write(reader.header)
                shards.append(
                    {
                        "file": target.name,
                        "bin": index,
                        "start_ordinal": packet.ordinal,
                        "stop_ordinal": packet.ordinal,
                        "start_time_ns": packet.time_ns,
                    }
                )
                current = index
            record = packet.record_header + packet.raw
            out.write(record)
            original_hash.update(record)
            shards[-1]["stop_ordinal"] = packet.ordinal + 1
            count += 1
    finally:
        if out:
            out.close()
    # Independent readback catches write/order/header errors, not merely matching calls.
    for shard in shards:
        target = directory / shard["file"]
        check = Reader(target, max_bytes=max_input_bytes)
        if check.header != reader.header:
            raise ValueError("Shard global header differs")
        for packet in check:
            shard_hash.update(packet.record_header + packet.raw)
        shard["sha256"] = file_hash(target)
    if original_hash.digest() != shard_hash.digest():
        raise ValueError("Lossless split verification failed")
    return {
        "seconds": seconds,
        "phase": phase,
        "packets": count,
        "shards": shards,
        "raw_record_sha256": original_hash.hexdigest(),
        "reassembled_sha256": shard_hash.hexdigest(),
    }
