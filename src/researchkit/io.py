from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
from urllib.request import Request, urlopen

import numpy as np
import yaml


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def file_hash(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def deduplicate_files(paths, index, base):
    """Share exact bytes of immutable generated artifacts inside one run.

    All logical paths and hashes remain intact. Inputs and files still being
    written must never be passed here. Unsupported hard links are a safe no-op.
    """
    base = Path(base).resolve()
    linked, unavailable = [], []
    for value in sorted(paths):
        path = Path(value)
        if path.suffix not in {".pcap", ".npy", ".parquet", ".bin"}:
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError("Only regular generated artifacts may be shared")
        path = path.resolve()
        relative = str(path.relative_to(base))
        key = (path.stat().st_size, file_hash(path))
        source = index.setdefault(key, path)
        if path.samefile(source):
            continue
        temporary = path.with_name(path.name + ".link-partial")
        if temporary.exists():
            raise ValueError("Interrupted artifact-sharing operation; preserve the failed run")
        try:
            os.link(source, temporary)
            os.replace(temporary, path)
            linked.append(
                {
                    "file": relative,
                    "same_bytes_as": str(source.relative_to(base)),
                    "sha256": key[1],
                    "bytes": key[0],
                }
            )
        except OSError as error:
            unavailable.append({"file": relative, "error": type(error).__name__})
        finally:
            temporary.unlink(missing_ok=True)
    return {
        "shared_files": linked,
        "bytes_avoided": sum(r["bytes"] for r in linked),
        "unavailable": unavailable,
        "scope": "exact-byte storage sharing of immutable generated artifacts",
    }


def atomic_bytes(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", suffix=".partial", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def write_json(path, value):
    atomic_bytes(
        path, (json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    )


def read_json(path):
    return json.loads(Path(path).read_text())


def write_jsonl(path, rows):
    # Used for bounded observations/families. Large packet data uses binary/SQLite.
    atomic_bytes(path, "".join(canonical(row) + "\n" for row in rows).encode())


def read_jsonl(path):
    with Path(path).open() as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def relative_path(root, value):
    path = (Path(root) / value).resolve()
    if not path.is_relative_to(Path(root).resolve()):
        raise ValueError(f"Path must stay inside the copied codebase: {value}")
    return path


def config(path):
    path = Path(path).resolve()
    raw = yaml.safe_load(path.read_text())
    if not isinstance(raw, dict) or raw.get("protocol_version") != 2:
        raise ValueError("Expected a protocol_version: 2 configuration")
    root = (path.parent / raw.get("root", "../..")).resolve()
    if not (root / "pyproject.toml").is_file():
        raise ValueError("Configuration root is not the portable project directory")
    validate_config(raw)
    return raw, root


def validate_config(cfg):
    """Fail early on protocol changes that would otherwise produce misleading runs."""
    if not isinstance(cfg.get("scope"), str) or not isinstance(cfg.get("seed"), int):
        raise ValueError("Configuration needs scope and integer seed")
    if not isinstance(cfg.get("bootstrap_repetitions"), int) or cfg["bootstrap_repetitions"] < 2:
        raise ValueError("Need at least two bootstrap repetitions")
    main = cfg["scope"].startswith("main_protocol")
    if "manifest" in cfg:
        for key in ["boundary_seconds", "phases", "rf_seeds"]:
            if not cfg.get(key) or len(cfg[key]) != len(set(cfg[key])):
                raise ValueError(f"Missing or duplicate network {key}")
        if any(not isinstance(v, int) or v <= 0 for v in cfg["boundary_seconds"]) or any(
            v not in [0, 0.5] for v in cfg["phases"]
        ):
            raise ValueError("Invalid boundary interval/phase")
        if cfg["label_tolerance_ns"] != 1000 or cfg["fpr_target"] != 0.01:
            raise ValueError(
                "Frozen protocol uses 1000 ns label tolerance and 1% empirical calibration target"
            )
        for key in ["max_shards", "max_input_bytes", "max_train_flows", "rf_trees"]:
            if not isinstance(cfg[key], int) or cfg[key] <= 0:
                raise ValueError(f"Invalid positive network limit: {key}")
        if main and (
            cfg["boundary_seconds"] != [300, 1800, 3600]
            or cfg["phases"] != [0, 0.5]
            or cfg["rf_seeds"] != [17, 29, 43]
            or cfg["rf_trees"] != 200
        ):
            raise ValueError("Main network requires the full frozen interval/phase/model matrix")
    else:
        raise ValueError("Unknown study configuration")
    if main and cfg["bootstrap_repetitions"] != 2000:
        raise ValueError("Main protocol requires 2000 bootstrap draws")


def stable_seed(*parts):
    return int(digest([p.item() if isinstance(p, np.generic) else p for p in parts])[:16], 16)


def save_array(path, array):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".partial", delete=False) as fp:
        temporary = Path(fp.name)
        np.save(fp, array, allow_pickle=False)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def download(url, path, *, expected_hash=None, max_bytes=1_000_000_000):
    path = Path(path)
    if not url.startswith("https://"):
        raise ValueError("Acquisition requires HTTPS")
    if path.exists():
        actual = file_hash(path)
        if expected_hash and actual != expected_hash:
            raise ValueError(f"Existing download hash mismatch: {path.name}")
        if path.stat().st_size > max_bytes:
            raise ValueError("Existing download exceeds configured size limit")
        return {"url": url, "sha256": actual, "bytes": path.stat().st_size}
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".partial")
    h = hashlib.sha256()
    size = 0
    try:
        with urlopen(
            Request(url, headers={"User-Agent": "capture-boundary-audit/1.0"}), timeout=60
        ) as src:
            advertised = src.headers.get("Content-Length")
            if advertised and int(advertised) > max_bytes:
                raise ValueError("Download exceeds configured size limit")
            with temporary.open("wb") as dst:
                while block := src.read(1024 * 1024):
                    size += len(block)
                    if size > max_bytes:
                        raise ValueError("Download exceeds configured size limit")
                    dst.write(block)
                    h.update(block)
            if advertised and size != int(advertised):
                raise ValueError("Incomplete download")
        if expected_hash and h.hexdigest() != expected_hash:
            raise ValueError("Downloaded hash mismatch")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return {"url": url, "sha256": h.hexdigest(), "bytes": size}
