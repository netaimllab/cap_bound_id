"""Explicitly synthetic protocol fixtures; never included in the research dataset."""

from __future__ import annotations

from decimal import Decimal
import ipaddress
from pathlib import Path
import struct

from researchkit.io import write_json
from .labels import FIELDS


def create_fixture(root, connections=60):
    import dpkt

    root = Path(root)
    manifest = []
    for ci, split_name in enumerate(["train", "calibration", "test"]):
        folder = root / "data" / "generated" / f"synthetic-{split_name}"
        folder.mkdir(parents=True, exist_ok=True)
        pcap, labels = folder / "capture.pcap", folder / "conn.log.labeled"
        if pcap.exists() or labels.exists():
            raise ValueError("Fixture exists; preserve it or choose a fresh project copy")
        packets, rows = [], []
        t0 = (1_700_000_000 + ci * 3600) * 1_000_000
        for i in range(connections):
            label = i % 2
            src, dst = f"10.{ci}.0.{i + 1}", f"10.{ci}.1.1"
            sport, dport = 20000 + i, 443
            start = t0 + i * 100_000
            for j, seconds in enumerate([0, 1, 2, 5, 10, 11]):
                forward = j % 2 == 0
                a, b = (src, dst) if forward else (dst, src)
                tcp = dpkt.tcp.TCP(
                    sport=sport if forward else dport,
                    dport=dport if forward else sport,
                    seq=j * 100,
                    flags=dpkt.tcp.TH_SYN if j == 0 else dpkt.tcp.TH_ACK,
                    data=b"x" * (40 + label * 500 + ci + (i % 3)),
                )
                ip = dpkt.ip.IP(
                    src=ipaddress.ip_address(a).packed,
                    dst=ipaddress.ip_address(b).packed,
                    p=6,
                    ttl=64,
                    id=i * 10 + j,
                    data=tcp,
                )
                ip.len = len(ip)
                eth = dpkt.ethernet.Ethernet(
                    src=b"\x02\x00\x00\x00\x00\x01",
                    dst=b"\x02\x00\x00\x00\x00\x02",
                    type=0x0800,
                    data=ip,
                )
                packets.append((start + seconds * 1_000_000, bytes(eth)))
            row = [
                str(Decimal(start) / 1_000_000),
                f"fixture-{ci}-{i}",
                src,
                str(sport),
                dst,
                str(dport),
                "tcp",
                "-",
                "11.000000",
                "-",
                "-",
                "S1",
                "-",
                "-",
                "0",
                "ShADad",
                "3",
                "0",
                "3",
                "0",
                "-",
                "Malicious" if label else "Benign",
                "synthetic",
            ]
            rows.append("\t".join(row[:20] + ["   ".join(row[20:])]))
        with pcap.open("xb") as fp:
            fp.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
            for us, raw in sorted(packets, key=lambda x: x[0]):
                fp.write(struct.pack("<IIII", us // 1_000_000, us % 1_000_000, len(raw), len(raw)))
                fp.write(raw)
        labels.write_text(
            "#fields\t"
            + "\t".join(FIELDS[:20] + ["   ".join(FIELDS[20:])])
            + "\n"
            + "\n".join(rows)
            + "\n"
        )
        manifest.append(
            {
                "capture": folder.name,
                "split": split_name,
                "pcap": str(pcap.relative_to(root)),
                "labels": str(labels.relative_to(root)),
            }
        )
    write_json(root / "data" / "manifests" / "fixture.json", manifest)
    return manifest
