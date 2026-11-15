from __future__ import annotations

from collections import Counter

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from researchkit.io import digest, read_json, write_json
from .ledger import connect


class DisjointSet:
    def __init__(self, size):
        self.parent = list(range(size))

    def find(self, x):
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        a, b = self.find(a), self.find(b)
        if a != b:
            self.parent[max(a, b)] = min(a, b)


def flow_packets(membership):
    ordinals = np.flatnonzero(membership >= 0)
    order = ordinals[np.argsort(membership[ordinals], kind="stable")]
    if not len(order):
        return
    breaks = np.flatnonzero(np.diff(membership[order])) + 1
    # Do not materialize a Python list of millions of tiny ndarray views.
    start = 0
    for stop in breaks:
        positions = order[start:stop]
        yield int(membership[positions[0]]), positions
        start = stop
    positions = order[start:]
    yield int(membership[positions[0]]), positions


def align_memberships(memberships, n_whole, invalid=None, *, build_mappings=True):
    """Union ALL frozen arms once, then enforce identical whole packet sets."""
    invalid = invalid or {}
    w = memberships["W"]
    if any(len(m) != len(w) for m in memberships.values()):
        raise ValueError("All arms must index the same original packet ledger")
    if np.any(w >= n_whole) or np.any(w < -1):
        raise ValueError("Invalid whole-file native flow ID")
    dsu = DisjointSet(n_whole)
    bad_nodes = set(invalid.get("W", []))
    extra_counts = {}
    for arm, membership in memberships.items():
        extra_counts[arm] = int(np.sum((membership >= 0) & (w < 0)))
        for fid, ordinals in flow_packets(membership):
            touched = np.unique(w[ordinals])
            known = touched[touched >= 0]
            if len(known):
                for other in known[1:]:
                    dsu.union(int(known[0]), int(other))
                if np.any(touched < 0) or fid in invalid.get(arm, []):
                    bad_nodes.update(map(int, known))
        bad_nodes.update(map(int, np.unique(w[(w >= 0) & (membership < 0)])))
    node_group = np.array([dsu.find(i) for i in range(n_whole)], dtype=np.int64)
    bad_groups = {int(node_group[i]) for i in bad_nodes}
    packet_group = np.full(len(w), -1, dtype=np.int64)
    packet_group[w >= 0] = node_group[w[w >= 0]]
    mappings = {}
    if not build_mappings:
        return node_group, packet_group, bad_groups, mappings, extra_counts
    for arm, membership in memberships.items():
        mapping = {}
        for fid, ordinals in flow_packets(membership):
            groups = set(packet_group[ordinals]) - {-1}
            if len(groups) > 1:
                raise AssertionError("Union failed to create a many-to-many component")
            mapping[fid] = int(next(iter(groups))) if groups else -1
        mappings[arm] = mapping
    return node_group, packet_group, bad_groups, mappings, extra_counts


def flow_group_mapping(membership, packet_group, n_native):
    """Dense native IDs permit one compact mapping for the arm being written."""
    if (
        len(membership) != len(packet_group)
        or np.any(membership < -1)
        or np.any(membership >= n_native)
    ):
        raise ValueError("Invalid native packet membership")
    present = membership >= 0
    ids, groups = membership[present], packet_group[present]
    mapping = np.full(n_native, -1, dtype=np.int64)
    np.maximum.at(mapping, ids, groups)
    known = groups >= 0
    if np.any(mapping[ids[known]] != groups[known]):
        raise AssertionError("Union failed to create a many-to-many component")
    return mapping


def native_positions(path, count):
    ids = pq.read_table(path / "flows.parquet", columns=["native_id"]).column(0).to_numpy()
    if len(ids) != count or not np.array_equal(np.sort(ids), np.arange(count)):
        raise ValueError("Native flow IDs must be a dense, unique permutation")
    positions = np.empty(count, dtype=np.int64)
    positions[ids] = np.arange(count)
    return positions


def control_compare(whole_path, continuous_path):
    w = np.load(whole_path / "membership.npy", allow_pickle=False, mmap_mode="r")
    c = np.load(continuous_path / "membership.npy", allow_pickle=False, mmap_mode="r")
    wf, cf = (
        pq.ParquetFile(whole_path / "flows.parquet"),
        pq.ParquetFile(continuous_path / "flows.parquet"),
    )
    nw, nc = wf.metadata.num_rows, cf.metadata.num_rows
    wpositions, cpositions = native_positions(whole_path, nw), native_positions(continuous_path, nc)
    errors, used = Counter(), np.zeros(nw, dtype=bool)
    paired_w, paired_c, count = np.empty(nc, dtype=np.int64), np.empty(nc, dtype=np.int64), 0
    winvalid = set(read_json(whole_path / "extraction.json")["invalid_native_ids"])
    cinvalid = set(read_json(continuous_path / "extraction.json")["invalid_native_ids"])
    wcounts = np.bincount(w[w >= 0], minlength=nw)
    if len(w) != len(c) or not np.array_equal(w >= 0, c >= 0):
        errors["assigned_packet_sets_differ"] += 1
    else:
        for cid, ordinals in flow_packets(c):
            ids = np.unique(w[ordinals])
            if len(ids) != 1 or ids[0] < 0:
                errors["native_membership_differs"] += 1
                continue
            wid = int(ids[0])
            if wid in winvalid or cid in cinvalid:
                continue
            if used[wid] or wcounts[wid] != len(ordinals):
                errors["native_membership_differs"] += 1
                continue
            used[wid] = True
            paired_w[count], paired_c[count] = wid, cid
            count += 1
        if count != nw - len(winvalid) or count != nc - len(cinvalid):
            errors["not_all_native_flows_matched"] += 1
        left, right = wpositions[paired_w[:count]], cpositions[paired_c[:count]]
        for column in wf.schema_arrow.names:
            if column in ("id", "native_id"):
                continue
            # Match by native ID, never by exporter row order. Load only this
            # feature: two full frames plus their paired copies do not fit well
            # alongside the packet ledger without allocating dense edge matrices.
            a = wf.read(columns=[column]).to_pandas()[column].to_numpy()[left]
            b = cf.read(columns=[column]).to_pandas()[column].to_numpy()[right]
            if np.issubdtype(a.dtype, np.floating):
                equal = np.isclose(a, b, rtol=1e-6, atol=1e-9, equal_nan=True)
            else:
                equal = (a == b) | (pd.isna(a) & pd.isna(b))
            if not np.all(equal):
                errors[f"feature:{column}"] += int(np.sum(~equal))
    return {
        "pass": not errors,
        "matched_flows": count,
        "error_counts": dict(sorted(errors.items())),
        "float_rtol": 1e-6,
        "float_atol": 1e-9,
        "scope": "fully attributed ordinary TCP/UDP native flows",
        "unverifiable_native_flows_W": len(winvalid),
        "unverifiable_native_flows_C": len(cinvalid),
        "all_native_flows_covered": not winvalid and not cinvalid,
    }


GROUP_SCHEMA = pa.schema(
    [
        ("group_id", pa.int64()),
        ("eligible_alignment", pa.bool_()),
        ("label", pa.int64()),
        ("label_zero", pa.int64()),
        ("packets", pa.int64()),
        ("wire_bytes", pa.int64()),
        ("duration_ns", pa.int64()),
        ("tuple_cluster", pa.string()),
        ("whole_native_flows", pa.int64()),
    ]
)


def write_groups(ledger_path, packet_group, node_group, bad, path, batch_size=50000):
    """Aggregate the unchanged group definitions without Python lists per packet."""
    size = len(node_group)
    counts, wire = np.zeros(size, dtype=np.int64), np.zeros(size, dtype=np.int64)
    first, last = np.full(size, np.iinfo(np.int64).max), np.full(size, np.iinfo(np.int64).min)
    low, high = np.full(size, 2, dtype=np.int64), np.full(size, -2, dtype=np.int64)
    low_zero, high_zero = low.copy(), high.copy()
    keys, multiple_keys = [None] * size, {}
    native_counts = np.bincount(node_group, minlength=size)
    raw, supported = 0, 0
    db = connect(ledger_path)
    try:
        cursor = db.execute(
            "SELECT ordinal,time_ns,wirelen,key,label,label_zero FROM packets ORDER BY ordinal"
        )
        while rows := cursor.fetchmany(batch_size):
            ordinals = np.fromiter((r[0] for r in rows), dtype=np.int64, count=len(rows))
            if not np.array_equal(ordinals, np.arange(raw, raw + len(rows))):
                raise ValueError("Ledger ordinals must be contiguous")
            group = packet_group[ordinals]
            present = group >= 0
            selected = group[present]
            np.add.at(counts, selected, 1)
            for column, minimum, maximum in [
                (1, first, last),
                (4, low, high),
                (5, low_zero, high_zero),
            ]:
                values = np.fromiter((r[column] for r in rows), dtype=np.int64, count=len(rows))[
                    present
                ]
                np.minimum.at(minimum, selected, values)
                np.maximum.at(maximum, selected, values)
            np.add.at(
                wire,
                selected,
                np.fromiter((r[2] for r in rows), dtype=np.int64, count=len(rows))[present],
            )
            for gid, row in zip(group, rows, strict=True):
                key = row[3]
                supported += key is not None
                if gid < 0 or key is None:
                    continue
                if keys[gid] is None:
                    keys[gid] = key
                elif keys[gid] != key:
                    multiple_keys.setdefault(int(gid), {keys[gid]}).add(key)
            raw += len(rows)
    finally:
        db.close()
    if raw != len(packet_group):
        raise ValueError("Ledger and membership lengths differ")
    with pq.ParquetWriter(path, GROUP_SCHEMA) as writer:
        batch = []
        for gid in np.unique(node_group):
            populated = counts[gid] > 0
            key = (
                digest(sorted(multiple_keys[int(gid)]))
                if int(gid) in multiple_keys
                else keys[gid]
                if keys[gid] is not None
                else digest([])
            )
            batch.append(
                {
                    "group_id": int(gid),
                    "eligible_alignment": bool(populated and gid not in bad),
                    "label": int(low[gid]) if populated and low[gid] == high[gid] else -1,
                    "label_zero": int(low_zero[gid])
                    if populated and low_zero[gid] == high_zero[gid]
                    else -1,
                    "packets": int(counts[gid]),
                    "wire_bytes": int(wire[gid]),
                    "duration_ns": int(last[gid]) - int(first[gid]) if populated else 0,
                    "tuple_cluster": key,
                    "whole_native_flows": int(native_counts[gid]),
                }
            )
            if len(batch) >= batch_size:
                writer.write_table(pa.Table.from_pylist(batch, schema=GROUP_SCHEMA))
                batch = []
        if batch:
            writer.write_table(pa.Table.from_pylist(batch, schema=GROUP_SCHEMA))
    return raw, supported


def align_capture(ledger_path, arms, destination):
    destination.mkdir(parents=True, exist_ok=False)
    memberships = {
        name: np.load(path / "membership.npy", allow_pickle=False, mmap_mode="r")
        for name, path in arms.items()
    }
    native_counts = {
        name: pq.ParquetFile(path / "flows.parquet").metadata.num_rows
        for name, path in arms.items()
    }
    invalid = {
        name: set(read_json(path / "extraction.json")["invalid_native_ids"])
        for name, path in arms.items()
    }
    node_group, packet_group, bad, _, extras = align_memberships(
        memberships, native_counts["W"], invalid, build_mappings=False
    )
    raw, supported = write_groups(
        ledger_path, packet_group, node_group, bad, destination / "groups.parquet"
    )
    for name, arm_path in arms.items():
        mapping = flow_group_mapping(memberships[name], packet_group, native_counts[name])
        source = pq.ParquetFile(arm_path / "flows.parquet")
        schema = source.schema_arrow.append(pa.field("group_id", pa.int64()))
        with pq.ParquetWriter(destination / f"{name}.parquet", schema) as writer:
            for batch in source.iter_batches(batch_size=50000):
                ids = batch.column(batch.schema.get_field_index("native_id")).to_numpy()
                if np.any(ids < 0) or np.any(ids >= len(mapping)):
                    raise ValueError("Invalid native flow ID")
                table = pa.Table.from_batches([batch]).append_column(
                    "group_id", pa.array(mapping[ids])
                )
                writer.write_table(table)
    # Drop packet-level working data before the pairwise continuity checks.
    del mapping, memberships, node_group, packet_group
    controls = {
        name: control_compare(arms["W"], path)
        for name, path in arms.items()
        if name.startswith("C_")
    }
    groups = pq.read_table(destination / "groups.parquet").to_pandas()
    known = groups.eligible_alignment & groups.label.isin([0, 1])
    summary = {
        "groups": len(groups),
        "aligned_groups": int(groups.eligible_alignment.sum()),
        "known_aligned_groups": int(known.sum()),
        "unknown_or_conflicting_groups": int((groups.label < 0).sum()),
        "extra_packets_outside_W": extras,
        "controls": controls,
        "known_packet_fraction_of_W": float(
            groups.loc[known, "packets"].sum() / max(1, groups.packets.sum())
        ),
        "known_group_fraction": float(known.mean()) if len(groups) else 0,
        "native_flows": native_counts,
        "whole_flows_per_group_max": int(groups.whole_native_flows.max()) if len(groups) else 0,
        "max_group_duration_seconds": float(groups.duration_ns.max() / 1e9) if len(groups) else 0,
    }
    summary["label_coverage"] = {
        str(label): {
            "groups": len(g),
            "aligned_groups": int(g.eligible_alignment.sum()),
            "packets": int(g.packets.sum()),
            "wire_bytes": int(g.wire_bytes.sum()),
        }
        for label, g in groups.groupby("label")
    }
    summary["zero_tolerance_coverage"] = {
        str(label): len(g) for label, g in groups.groupby("label_zero")
    }
    summary["groups_changing_label_at_zero_tolerance"] = int(
        (groups.label != groups.label_zero).sum()
    )
    summary["raw_packet_denominator"] = raw
    summary["supported_packet_denominator"] = supported
    summary["known_aligned_packet_fraction_of_supported"] = float(
        groups.loc[known, "packets"].sum() / max(1, supported)
    )
    summary["known_aligned_packet_fraction_of_raw"] = float(
        groups.loc[known, "packets"].sum() / max(1, raw)
    )
    write_json(destination / "alignment.json", summary)
    return summary
