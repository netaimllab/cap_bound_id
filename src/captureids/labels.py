"""Release-aware Zeek parser and conservative connection-derived packet labels."""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from decimal import Decimal, InvalidOperation
from functools import lru_cache
import ipaddress
import sqlite3

from .pcap import connection_key

FIELDS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
    "local_orig",
    "local_resp",
    "missed_bytes",
    "history",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    "tunnel_parents",
    "label",
    "detailed-label",
]


def ns(value):
    scaled = Decimal(value) * 1_000_000_000
    if not scaled.is_finite() or scaled != scaled.to_integral_value():
        raise ValueError("Timestamp is not an exact integer number of nanoseconds")
    return int(scaled)


def fields(line):
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) == 21:
        tail = parts[-1].rsplit(None, 2)
        if len(tail) != 3:
            raise ValueError("Invalid mixed-delimiter IoT-23 row")
        parts = parts[:-1] + tail
    if len(parts) != 23:
        raise ValueError(f"Expected 23 verified Zeek fields, got {len(parts)}")
    return parts


def build_labels(path, db):
    db.execute(
        "CREATE TABLE labels (lid INTEGER PRIMARY KEY, uid TEXT, key TEXT, start INTEGER, end INTEGER, "
        "label INTEGER, singleton INTEGER, expected_src TEXT, expected_sport INTEGER, "
        "orig_packets INTEGER, resp_packets INTEGER)"
    )
    db.execute(
        "CREATE TABLE unresolved_labels (uid TEXT, key TEXT, start INTEGER, orig_packets INTEGER, "
        "resp_packets INTEGER, source_label TEXT, reason TEXT)"
    )
    counts, verified = Counter(), False
    with open(path) as fp:
        for line in fp:
            if line.startswith("#fields\t"):
                header = fields(line[len("#fields\t") :])
                # The official capture 34 release uses ``det_label`` for the
                # final descriptive field. Its binary label remains column 21.
                # Accept only this observed alias and preserve strict ordering
                # of all semantic fields; never infer labels from that detail.
                if header[:-1] != FIELDS[:-1] or header[-1] not in ("detailed-label", "det_label"):
                    raise ValueError("Zeek header differs from the supported release schema")
                counts[f"verified_header_{header[-1]}"] += 1
                verified = True
                continue
            if line.startswith("#") or not line.strip():
                continue
            if not verified:
                raise ValueError("Missing verified Zeek #fields header")
            r = fields(line)
            counts["rows"] += 1
            counts[r[21]] += 1
            if r[6] not in ("tcp", "udp"):
                counts["unsupported_protocol"] += 1
                continue
            try:
                start = ns(r[0])
                orig, resp = int(r[16]), int(r[18])
                singleton = r[8] == "-"
                counts["missing_duration_rows"] += singleton
                if min(orig, resp) < 0:
                    raise ValueError("Negative connection count")
                version = ipaddress.ip_address(r[2]).version
                if version != ipaddress.ip_address(r[4]).version:
                    raise ValueError("Mixed IP versions")
                key = connection_key(r[2], r[3], r[4], r[5], 6 if r[6] == "tcp" else 17, version)
                if singleton and orig + resp != 1:
                    counts["unknown_missing_duration"] += 1
                    db.execute(
                        "INSERT INTO unresolved_labels VALUES(?,?,?,?,?,?,?)",
                        (r[1], key, start, orig, resp, r[21], "missing_duration_not_singleton"),
                    )
                    continue
                duration = 0 if singleton else ns(r[8])
                if duration < 0 or min(orig, resp) < 0:
                    raise ValueError("Negative connection duration/count")
                version = ipaddress.ip_address(r[2]).version
                if version != ipaddress.ip_address(r[4]).version:
                    raise ValueError("Mixed IP versions")
                key = connection_key(r[2], r[3], r[4], r[5], 6 if r[6] == "tcp" else 17, version)
                expected_src, expected_sport = (r[2], int(r[3])) if orig == 1 else (r[4], int(r[5]))
                # The official honeypot release uses lowercase 'benign', while
                # malware-scenario logs use title case. Normalize the label field,
                # never infer the class from the capture name or detailed label.
                label = {"benign": 0, "malicious": 1}.get(r[21].strip().casefold(), -1)
                counts[f"normalized_label_{label}"] += 1
                counts["missing_duration_singleton_rows"] += singleton and orig + resp == 1
                db.execute(
                    "INSERT INTO labels(uid,key,start,end,label,singleton,expected_src,expected_sport,orig_packets,resp_packets) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        r[1],
                        key,
                        start,
                        start + duration,
                        label,
                        int(singleton),
                        str(ipaddress.ip_address(expected_src)),
                        expected_sport,
                        orig,
                        resp,
                    ),
                )
            except (InvalidOperation, IndexError) as exc:
                raise ValueError("Malformed numeric Zeek row") from exc
    if not verified:
        raise ValueError("No Zeek header")
    db.execute("CREATE INDEX labels_key_start ON labels(key,start)")
    db.execute("CREATE INDEX unresolved_key ON unresolved_labels(key)")
    db.commit()
    return dict(counts)


class LabelIndex:
    def __init__(self, db: sqlite3.Connection):
        self.db = db

    @lru_cache(maxsize=64)
    def unresolved(self, key):
        return (
            self.db.execute(
                "SELECT 1 FROM unresolved_labels WHERE key=? LIMIT 1", (key,)
            ).fetchone()
            is not None
        )

    @lru_cache(maxsize=64)
    def intervals(self, key):
        rows = self.db.execute(
            "SELECT lid,start,end,label,singleton,expected_src,expected_sport FROM labels "
            "WHERE key=? ORDER BY start,lid",
            (key,),
        ).fetchall()
        starts, prefix, maximum = [], [], -1
        for r in rows:
            starts.append(r[1])
            maximum = max(maximum, r[2])
            prefix.append(maximum)
        return rows, starts, prefix

    def match(self, key, time_ns, src, sport, tolerance_ns):
        # No defensible interval exists for these records. Quarantine the tuple
        # rather than silently letting an overlapping known record override it.
        if self.unresolved(key):
            return -1, [], [], "unresolved_duration_tuple"
        rows, starts, prefix = self.intervals(key)
        i = bisect_right(starts, time_ns + tolerance_ns) - 1
        matches = []
        while i >= 0 and prefix[i] >= time_ns - tolerance_ns:
            row = rows[i]
            if row[2] >= time_ns - tolerance_ns:
                # Missing-duration singleton packets must agree with observed direction.
                if not row[4] or (row[5] == src and row[6] == sport):
                    matches.append(row)
            i -= 1
        classes = {r[3] for r in matches}
        label = next(iter(classes)) if len(classes) == 1 else -1
        singleton_ids = [r[0] for r in matches if r[4]]
        reason = (
            "unmatched_interval"
            if not matches
            else "conflicting_or_unknown_records"
            if label < 0
            else ("agreeing_overlap" if len(matches) > 1 else "accepted")
        )
        return label, singleton_ids, [r[0] for r in matches], reason
