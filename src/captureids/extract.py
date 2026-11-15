from __future__ import annotations

from collections import defaultdict, deque
import hashlib
from pathlib import Path
import struct
import time

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from nfstream import NFPlugin, NFStreamer

from researchkit.io import save_array, write_json
from .ledger import connect

OBSERVATION = struct.Struct("<qQ32sI")
PARAMETERS = dict(
    n_meters=1,
    n_dissections=0,
    statistical_analysis=True,
    idle_timeout=120,
    active_timeout=1800,
    accounting_mode=0,
    decode_tunnels=False,
    snapshot_length=65535,
    bpf_filter=None,
    promiscuous_mode=False,
    socket_buffer_size=0,
    splt_analysis=0,
    max_nflows=0,
    performance_report=0,
    system_visibility_mode=0,
    system_visibility_poll_ms=100,
)


def ip_datagram_hash(raw):
    """Hash the declared IP datagram, excluding any trailing link-layer bytes.

    NFPacket.ip_packet is raw content starting at the IP header, not necessarily
    ending at the IP length. The ledger hashes exactly the declared IP datagram.
    Invalid/truncated packets retain their full bytes and cannot acquire support
    merely by truncation here; the independent ledger parser controls eligibility.
    """
    if raw and raw[0] >> 4 == 4 and len(raw) >= 20:
        header_length = (raw[0] & 15) * 4
        total = int.from_bytes(raw[2:4], "big")
        if 20 <= header_length <= total <= len(raw):
            raw = raw[:total]
    elif raw and raw[0] >> 4 == 6 and len(raw) >= 40:
        payload = int.from_bytes(raw[4:6], "big")
        if payload > 0 and 40 + payload <= len(raw):
            raw = raw[: 40 + payload]
    return hashlib.sha256(raw).digest()


class Observe(NFPlugin):
    def on_init(self, packet, flow):
        if not hasattr(self, "fp"):
            # Each worker gets its own file. Single-meter configuration is mandatory.
            self.fp = open(self.output, "wb")
            self.counter = 0
        flow.udps.observation_flow_id = self.counter
        self.counter += 1
        self.record(packet, flow)

    def on_update(self, packet, flow):
        self.record(packet, flow)

    def record(self, packet, flow):
        self.fp.write(
            OBSERVATION.pack(
                flow.udps.observation_flow_id,
                int(packet.time),
                ip_datagram_hash(packet.ip_packet),
                int(packet.raw_size),
            )
        )

    def on_expire(self, flow):
        self.fp.flush()  # cleanup is not guaranteed to run in all native worker exits.

    def cleanup(self):
        if hasattr(self, "fp"):
            self.fp.close()


def stream_to_parquet(sources, out, observation_path=None):
    params = dict(PARAMETERS)
    if observation_path:
        params["udps"] = Observe(output=str(observation_path))
    start, rows, writer, count = time.perf_counter(), [], None, 0
    try:
        for flow in NFStreamer(source=sources, **params):
            row = dict(zip(flow.keys(), flow.values(), strict=True))
            row["native_id"] = int(row.pop("udps.observation_flow_id", row["id"]))
            rows.append(row)
            count += 1
            if len(rows) >= 50000:
                table = pa.Table.from_pylist(rows)
                writer = writer or pq.ParquetWriter(out, table.schema, compression="zstd")
                writer.write_table(table)
                rows = []
        if rows:
            table = pa.Table.from_pylist(rows)
            writer = writer or pq.ParquetWriter(out, table.schema, compression="zstd")
            writer.write_table(table)
        elif writer is None:
            pq.write_table(pa.table({"native_id": pa.array([], type=pa.int64())}), out)
    finally:
        if writer:
            writer.close()
    return {
        "native_flows": count,
        "seconds": time.perf_counter() - start,
        "instrumented": observation_path is not None,
    }


def extract_arm(ledger_path, sources, destination, *, ranges=None, independent=False):
    """Sources ordered by original ordinal. Negative membership is never silently clipped."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=False)
    db = connect(ledger_path)
    try:
        n = db.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
        membership = np.full(n, -1, dtype=np.int64)
        jobs = [[s] for s in sources] if independent else [sources]
        if ranges is None:
            ranges = [(0, n)]
        if independent and len(ranges) != len(jobs):
            raise ValueError("Independent sources must have exact original ordinal ranges")
        reports, global_offset, invalid = [], 0, set()
        merged_writer = None
        try:
            for job_index, job in enumerate(jobs):
                lower, upper = ranges[job_index] if independent else (0, n)
                queues = defaultdict(deque)
                for ordinal, timestamp, iphash, wirelen in db.execute(
                    "SELECT ordinal,time_ns,ip_hash,wirelen FROM packets WHERE ordinal>=? AND ordinal<? "
                    "AND key IS NOT NULL ORDER BY ordinal",
                    (lower, upper),
                ):
                    queues[(timestamp // 1_000_000, iphash, wirelen)].append(ordinal)
                obs = destination / f"observations-{job_index:04d}.bin"
                native = destination / f"native-{job_index:04d}.parquet"
                source_arg = str(job[0]) if len(job) == 1 else [str(p) for p in job]
                report = stream_to_parquet(source_arg, native, obs)
                frame = pq.read_table(native).to_pandas()
                local_ids = frame["native_id"].tolist()
                if sorted(local_ids) != list(range(len(local_ids))):
                    raise ValueError("Unexpected native provenance ID sequence")
                observed_counts, matched_counts = defaultdict(int), defaultdict(int)
                unassigned = 0
                if obs.exists():
                    with obs.open("rb") as fp:
                        while block := fp.read(OBSERVATION.size):
                            if len(block) != OBSERVATION.size:
                                raise ValueError("Truncated packet observation sidecar")
                            fid, ms, iphash, wirelen = OBSERVATION.unpack(block)
                            if fid not in range(len(local_ids)):
                                raise ValueError("Observation references absent native flow")
                            observed_counts[fid] += 1
                            queue = queues.get((ms, iphash, wirelen))
                            if not queue:
                                unassigned += 1
                                invalid.add(global_offset + fid)
                                continue
                            ordinal = queue.popleft()
                            if membership[ordinal] != -1:
                                raise ValueError("Duplicate assignment of original packet")
                            membership[ordinal] = global_offset + fid
                            matched_counts[fid] += 1
                for row in frame.itertuples():
                    if observed_counts[row.native_id] != row.bidirectional_packets:
                        raise ValueError(
                            "Plugin callback counts differ from exported packet counts"
                        )
                    if matched_counts[row.native_id] != row.bidirectional_packets:
                        invalid.add(global_offset + row.native_id)
                frame["native_id"] += global_offset
                if len(frame):
                    table = pa.Table.from_pandas(frame, preserve_index=False)
                    merged_writer = merged_writer or pq.ParquetWriter(
                        destination / "flows.parquet", table.schema, compression="zstd"
                    )
                    merged_writer.write_table(table)
                global_offset += len(frame)
                reports.append(
                    {
                        **report,
                        "unassigned_observations": unassigned,
                        "supported_packets_unconsumed": sum(len(q) for q in queues.values()),
                    }
                )
        finally:
            if merged_writer:
                merged_writer.close()
            else:
                pq.write_table(
                    pa.table({"native_id": pa.array([], type=pa.int64())}),
                    destination / "flows.parquet",
                )
        save_array(destination / "membership.npy", membership)
        report = {
            "jobs": reports,
            "native_flows": global_offset,
            "invalid_native_ids": sorted(invalid),
            "parameters": PARAMETERS,
            "membership_assigned": int(np.sum(membership >= 0)),
            "timing_scope": "instrumented export; excludes matching and ledger; not online alert latency",
        }
        write_json(destination / "extraction.json", report)
        return report
    finally:
        db.close()
