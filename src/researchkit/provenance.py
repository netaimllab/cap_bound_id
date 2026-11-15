from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import importlib.metadata
from pathlib import Path
import platform
import re
import resource
import shutil
import sys
import time

from .io import digest, file_hash, read_json, relative_path, write_json


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def source_hash(root):
    files = (
        sorted(Path(root).glob("src/**/*.py"))
        + sorted(Path(root).glob("scripts/**/*.py"))
        + [Path(root) / "pyproject.toml"]
    )
    if (Path(root) / "uv.lock").exists():
        files.append(Path(root) / "uv.lock")
    return digest({str(p.relative_to(root)): file_hash(p) for p in files})


def environment(root):
    packages = {}
    for name in ["numpy", "pandas", "scikit-learn", "nfstream", "pyarrow"]:
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    return {
        "python": platform.python_version(),
        "os": platform.system(),
        "machine": platform.machine(),
        "packages": packages,
        "disk_free_bytes": shutil.disk_usage(root).free,
    }


def peak_rss_bytes():
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(raw if sys.platform == "darwin" else raw * 1024)


class Run:
    def __init__(self, root, cfg, run_id, *, create=False):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", run_id):
            raise ValueError("Invalid run ID")
        self.root, self.cfg = Path(root), cfg
        self.dependencies = {}
        self.path = relative_path(root, cfg["output"]) / run_id
        self.manifest_path = self.path / "manifest.json"
        signature = {"config_sha256": digest(cfg), "source_sha256": source_hash(root)}
        if not self.manifest_path.exists():
            if not create:
                raise ValueError("Run does not exist; run prepare/acquire first")
            self.path.mkdir(parents=True, exist_ok=False)
            write_json(self.path / "config.json", cfg)
            write_json(
                self.manifest_path,
                {
                    **signature,
                    "created_utc": utc_now(),
                    "run_id": run_id,
                    "environment": environment(root),
                    "scope": cfg["scope"],
                    "status": "scientific_run",
                },
            )
        actual = read_json(self.manifest_path)
        if any(actual[k] != v for k, v in signature.items()):
            raise ValueError(
                "Run config/source/lock changed. Preserve the old run and choose a new run ID."
            )
        current = environment(root)
        if any(
            actual["environment"][k] != current[k] for k in ["python", "os", "machine", "packages"]
        ):
            raise ValueError(
                "Run platform/package environment changed; use a new run ID on the new host"
            )

    def require(self, stage, _checked=None, _active=None):
        checked = {} if _checked is None else _checked
        active = set() if _active is None else _active
        if stage in active:
            raise ValueError("Cyclic stage dependencies")
        if stage in checked:
            return checked[stage]
        active.add(stage)
        marker = self.path / "stages" / f"{stage}.json"
        if not marker.exists():
            raise ValueError(f"Required stage is incomplete: {stage}")
        row = read_json(marker)
        for dependency, expected in row.get("dependencies", {}).items():
            dep_marker = self.path / "stages" / f"{dependency}.json"
            if not dep_marker.is_file() or file_hash(dep_marker) != expected:
                raise ValueError(f"Changed/missing dependency marker: {dependency}")
            self.require(dependency, checked, active)
        for relative, expected in row["outputs"].items():
            p = self.path / relative
            if not p.is_file() or file_hash(p) != expected:
                raise ValueError(f"Changed/missing stage artifact: {relative}")
        self.dependencies[stage] = file_hash(marker)
        checked[stage] = row
        active.remove(stage)
        return row

    @contextmanager
    def stage(self, name, outputs):
        marker = self.path / "stages" / f"{name}.json"
        if marker.exists():
            raise ValueError(f"Stage already complete: {name}; refusing to overwrite evidence")
        failure = marker.with_suffix(".failed.json")
        if failure.exists():
            raise ValueError(f"Stage previously failed: {name}; preserve it and start a new run")
        lock = self.path / ".active-stage.json"
        try:
            with lock.open("x") as fp:
                fp.write(f"{name}\n{utc_now()}\n")
        except FileExistsError as exc:
            raise ValueError(
                "Another stage is running or was killed. Preserve this run; do not delete its lock."
            ) from exc
        start = time.perf_counter()
        try:
            yield
            hashes = {str(Path(p).relative_to(self.path)): file_hash(p) for p in outputs}
            write_json(
                marker,
                {
                    "completed_utc": utc_now(),
                    "seconds": time.perf_counter() - start,
                    "peak_process_rss_bytes": peak_rss_bytes(),
                    "outputs": hashes,
                    "dependencies": dict(self.dependencies),
                },
            )
        except BaseException as error:
            write_json(
                failure,
                {"failed_utc": utc_now(), "error": type(error).__name__, "message": str(error)},
            )
            raise
        finally:
            lock.unlink()

    def freeze(self, inputs):
        if any(
            (self.path / "stages" / f"{s}.json").exists()
            for s in ["encode-test", "attack-test", "evaluate"]
        ):
            raise ValueError("Cannot claim a pre-outcome freeze after test stages")
        path = self.path / "frozen.json"
        with self.stage("freeze", [path]):
            write_json(
                path,
                {
                    "utc": utc_now(),
                    "source_sha256": source_hash(self.root),
                    "config_sha256": digest(self.cfg),
                    "test_results_seen": False,
                    "exposure_scope": "This run's stage order only; prior human exposure is not mechanically verifiable",
                    "inputs": {str(p.relative_to(self.path)): file_hash(p) for p in inputs},
                },
            )

    def check_frozen(self):
        self.require("freeze")
        for relative, expected in read_json(self.path / "frozen.json")["inputs"].items():
            if file_hash(self.path / relative) != expected:
                raise ValueError(f"Frozen input changed: {relative}")

    def verify(self):
        failures = [p.name for p in (self.path / "stages").glob("*.failed.json")]
        if failures or (self.path / ".active-stage.json").exists():
            raise ValueError(f"Run is failed, interrupted or active: {failures}")
        names = [
            p.stem
            for p in sorted((self.path / "stages").glob("*.json"))
            if not p.name.endswith(".failed.json")
        ]
        checked = {}
        for name in names:
            self.require(name, checked)
        if "freeze" in names:
            self.check_frozen()
        return {
            "verified_stages": names,
            "failed_stages": [p.name for p in (self.path / "stages").glob("*.failed.json")],
        }
