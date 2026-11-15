from __future__ import annotations

from collections import Counter
import sqlite3

from .labels import LabelIndex, build_labels
from .pcap import Reader, parse_packet


def connect(path):
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=DELETE")
    return db


def shard_counts(path, variants):
    """Count nonempty bins with exact integer arithmetic before creating files."""
    db = connect(path)
    try:
        first, last, packets = db.execute(
            "SELECT MIN(time_ns),MAX(time_ns),COUNT(*) FROM packets"
        ).fetchone()
        counts = {}
        for name, seconds, phase in variants:
            if seconds <= 0 or phase not in (0, 0.5):
                raise ValueError("Invalid shard interval/phase")
            step = int(seconds * 1_000_000_000)
            offset = 0 if phase == 0 else step // 2
            counts[name] = (
                db.execute(
                    "SELECT COUNT(DISTINCT (time_ns - ? + ?) / ?) FROM packets",
                    (first, offset, step),
                ).fetchone()[0]
                if packets
                else 0
            )
        return {
            "raw_packets": packets,
            "first_time_ns": first,
            "last_time_ns": last,
            "nonempty_shards": counts,
        }
    finally:
        db.close()


def build(pcap, labels, destination, tolerance_ns=1000, *, max_input_bytes=1_000_000_000):
    if destination.exists():
        raise ValueError("Refusing to replace existing packet ledger")
    db = connect(destination)
    try:
        summary = {"zeek": build_labels(labels, db)}
        db.execute(
            "CREATE TABLE packets (ordinal INTEGER PRIMARY KEY, time_ns INTEGER, wirelen INTEGER, "
            "caplen INTEGER, key TEXT, ip_hash BLOB, reason TEXT, label INTEGER, label_zero INTEGER)"
        )
        db.execute("CREATE TABLE singleton_hits (lid INTEGER, ordinal INTEGER, tolerance INTEGER)")
        db.execute("CREATE TABLE packet_matches (ordinal INTEGER, tolerance INTEGER, lid INTEGER)")
        db.execute(
            "CREATE TABLE label_diagnostics (ordinal INTEGER, tolerance INTEGER, reason TEXT)"
        )
        index = LabelIndex(db)
        counts, bytes_by_label = Counter(), Counter()
        reader = Reader(pcap, max_bytes=max_input_bytes)
        for p in reader:
            parsed = parse_packet(p, reader.linktype)
            label = zero = -1
            if not parsed["reason"]:
                for tolerance in sorted(set([0, tolerance_ns])):
                    value, singletons, matched_ids, reason = index.match(
                        parsed["key"], p.time_ns, parsed["src"], parsed["sport"], tolerance
                    )
                    if tolerance == 0:
                        zero = value
                    if tolerance == tolerance_ns:
                        label = value
                    db.executemany(
                        "INSERT INTO singleton_hits VALUES(?,?,?)",
                        [(lid, p.ordinal, tolerance) for lid in singletons],
                    )
                    db.executemany(
                        "INSERT INTO packet_matches VALUES(?,?,?)",
                        [(p.ordinal, tolerance, lid) for lid in matched_ids],
                    )
                    db.execute(
                        "INSERT INTO label_diagnostics VALUES(?,?,?)",
                        (p.ordinal, tolerance, reason),
                    )
                counts["supported_packets"] += 1
            else:
                counts[parsed["reason"]] += 1
            db.execute(
                "INSERT INTO packets VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    p.ordinal,
                    p.time_ns,
                    p.wirelen,
                    p.caplen,
                    parsed.get("key"),
                    parsed.get("ip_hash"),
                    parsed["reason"],
                    label,
                    zero,
                ),
            )
            counts["raw_packets"] += 1
            if p.ordinal % 50000 == 0:
                db.commit()
        # A point connection with one reported packet cannot label several observed
        # packets. Conservatively invalidate all ambiguous matches, even same-class ones.
        for tolerance, column in [(tolerance_ns, "label"), (0, "label_zero")]:
            db.execute(
                "UPDATE label_diagnostics SET reason='singleton_multiplicity_conflict' WHERE tolerance=? "
                "AND ordinal IN (SELECT ordinal FROM singleton_hits WHERE tolerance=? AND lid IN "
                "(SELECT lid FROM singleton_hits WHERE tolerance=? GROUP BY lid HAVING COUNT(*)!=1))",
                (tolerance, tolerance, tolerance),
            )
            db.execute(
                f"UPDATE packets SET {column}=-1 WHERE ordinal IN "
                "(SELECT ordinal FROM singleton_hits WHERE tolerance=? AND lid IN "
                "(SELECT lid FROM singleton_hits WHERE tolerance=? GROUP BY lid HAVING COUNT(*)!=1))",
                (tolerance, tolerance),
            )
        db.execute("CREATE INDEX packet_signature ON packets(time_ns,ip_hash,wirelen)")
        db.execute("CREATE INDEX singleton_lid ON singleton_hits(lid,tolerance)")
        db.execute("CREATE INDEX matches_ordinal ON packet_matches(ordinal,tolerance)")
        db.execute("CREATE INDEX matches_lid ON packet_matches(lid,tolerance)")
        db.commit()
        for lab, n, size in db.execute(
            "SELECT label,COUNT(*),SUM(wirelen) FROM packets WHERE key IS NOT NULL GROUP BY label"
        ):
            counts[f"supported_label_{lab}"] = n
            bytes_by_label[str(lab)] = size
        summary.update(
            {
                "packets": dict(counts),
                "wire_bytes_by_supported_label": dict(bytes_by_label),
                "zero_tolerance_labels": {
                    str(k): n
                    for k, n in db.execute(
                        "SELECT label_zero,COUNT(*) FROM packets WHERE key IS NOT NULL GROUP BY label_zero"
                    )
                },
                "interval_match_reasons": {
                    f"{t}/{reason}": n
                    for t, reason, n in db.execute(
                        "SELECT tolerance,reason,COUNT(*) FROM label_diagnostics GROUP BY tolerance,reason"
                    )
                },
                "singleton_multiplicity_conflicts": {
                    str(t): n
                    for t, n in db.execute(
                        "SELECT tolerance,COUNT(*) FROM (SELECT tolerance,lid FROM singleton_hits "
                        "GROUP BY tolerance,lid HAVING COUNT(*)!=1) GROUP BY tolerance"
                    )
                },
                "tolerance_ns": tolerance_ns,
                "linktype": reader.linktype,
                "labels_are_connection_inherited": True,
            }
        )
        summary["connection_packet_count_audit"] = {}
        for tolerance in sorted(set([0, tolerance_ns])):
            stats = db.execute(
                "SELECT COUNT(*),SUM(CASE WHEN COALESCE(m.n,0)!=l.orig_packets+l.resp_packets "
                "THEN 1 ELSE 0 END) FROM labels l LEFT JOIN "
                "(SELECT lid,COUNT(*) AS n FROM packet_matches WHERE tolerance=? GROUP BY lid) m "
                "ON l.lid=m.lid",
                (tolerance,),
            ).fetchone()
            summary["connection_packet_count_audit"][str(tolerance)] = {
                "indexed_source_rows": stats[0],
                "rows_with_matched_count_different_from_source": stats[1] or 0,
                "caution": "All compatible interval matches counted; overlaps/unsupported packets can explain disagreement.",
            }
        return summary
    finally:
        db.close()
