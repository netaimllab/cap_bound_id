"""Real native-export regression for link trailers and duplicate packet signatures."""

import hashlib
import ipaddress
import struct

import dpkt
import pandas as pd
import pytest

from captureids.align import align_capture
from captureids.extract import extract_arm, ip_datagram_hash, stream_to_parquet
from captureids.labels import FIELDS
from captureids.ledger import build
from captureids.pcap import split


@pytest.mark.parametrize("version,protocol", [(4, 6), (4, 17), (6, 6), (6, 17)])
@pytest.mark.integration
def test_native_padding_duplicates_and_continuity(tmp_path, version, protocol):
    src, dst = ("192.0.2.1", "192.0.2.2") if version == 4 else ("2001:db8::1", "2001:db8::2")
    pcap, labels = tmp_path / "padded.pcap", tmp_path / "labels"
    with pcap.open("wb") as fp:
        fp.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
        for i, seconds in enumerate([1, 2, 7, 12]):
            a, b = (src, dst) if i % 2 == 0 else (dst, src)
            sport, dport = (20000, 443) if i % 2 == 0 else (443, 20000)
            transport = (
                dpkt.tcp.TCP(sport=sport, dport=dport, seq=i, flags=dpkt.tcp.TH_ACK)
                if protocol == 6
                else dpkt.udp.UDP(sport=sport, dport=dport, ulen=8)
            )
            endpoints = dict(src=ipaddress.ip_address(a).packed, dst=ipaddress.ip_address(b).packed)
            if version == 4:
                ip = dpkt.ip.IP(**endpoints, p=protocol, data=transport)
                ip.len = len(ip)
            else:
                ip = dpkt.ip6.IP6(**endpoints, nxt=protocol, plen=len(transport), data=transport)
            ip_bytes = bytes(ip)
            trailer = bytes([0xA5 + i]) * (6 + 6 * (i % 2))
            assert ip_datagram_hash(ip_bytes + trailer) == hashlib.sha256(ip_bytes).digest()
            ethertype = 0x0800 if version == 4 else 0x86DD
            raw = (
                b"\x02\x00\x00\x00\x00\x01" * 2 + struct.pack("!H", ethertype) + ip_bytes + trailer
            )
            # Exact duplicates exercise occurrence queues, not a one-packet hash map.
            for _ in range(2):
                fp.write(struct.pack("<IIII", seconds, 0, len(raw), len(raw)))
                fp.write(raw)
    row = [
        "1.0",
        "padding",
        src,
        "20000",
        dst,
        "443",
        "tcp" if protocol == 6 else "udp",
        "-",
        "11.0",
        "-",
        "-",
        "S1",
        "-",
        "-",
        "0",
        "-",
        "4",
        "0",
        "4",
        "0",
        "-",
        "Benign",
        "test",
    ]
    labels.write_text("#fields\t" + "\t".join(FIELDS) + "\n" + "\t".join(row) + "\n")
    ledger = tmp_path / "ledger.sqlite"
    assert build(pcap, labels, ledger)["packets"]["supported_label_0"] == 8
    shard_dir = tmp_path / "shards"
    shards = split(pcap, shard_dir, 5, 0)["shards"]
    paths = [shard_dir / s["file"] for s in shards]
    ranges = [(s["start_ordinal"], s["stop_ordinal"]) for s in shards]
    arms = {name: tmp_path / name for name in ["W", "C_test", "I_test"]}
    for name, sources, independent in [
        ("W", [pcap], False),
        ("C_test", paths, False),
        ("I_test", paths, True),
    ]:
        result = extract_arm(
            ledger,
            sources,
            arms[name],
            independent=independent,
            ranges=ranges if independent else None,
        )
        assert result["membership_assigned"] == 8
        assert result["invalid_native_ids"] == []
        assert all(
            j["unassigned_observations"] == j["supported_packets_unconsumed"] == 0
            for j in result["jobs"]
        )
    result = align_capture(ledger, arms, tmp_path / "aligned")
    assert result["controls"]["C_test"]["pass"]
    assert result["known_aligned_groups"] == 1
    stream_to_parquet(str(pcap), tmp_path / "plain.parquet")
    plain = pd.read_parquet(tmp_path / "plain.parquet")
    observed = pd.read_parquet(arms["W"] / "flows.parquet")
    cols = [c for c in plain if c not in ("id", "native_id")]
    pd.testing.assert_frame_equal(plain[cols], observed[cols])


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x45",
        b"\x45\x00\x00\x64" + b"\x00" * 16,
        b"\x41\x00\x00\x14" + b"\x00" * 26,
        b"\x60" + b"\x00" * 39,
        b"\x60\x00\x00\x00\x00\x10" + b"\x00" * 34,
    ],
)
def test_truncated_invalid_and_jumbo_headers_are_not_shortened(raw):
    assert ip_datagram_hash(raw) == hashlib.sha256(raw).digest()


def test_ipv4_options_preserved_and_trailer_excluded():
    raw = b"\x46\x00\x00\x20" + bytes(range(28))
    assert ip_datagram_hash(raw + b"trailer") == hashlib.sha256(raw).digest()
