"""The configured byte cap must be honoured beyond the acquisition stage."""

import pytest

from captureids import cli
from captureids.fixtures import create_fixture
from captureids.ledger import build
from captureids.pcap import Reader, split
from researchkit.provenance import Run


@pytest.mark.parametrize("stage", ["audit", "split"])
def test_configured_cap_is_enforced_by_processing_stage(tmp_path, monkeypatch, stage):
    (tmp_path / "src").mkdir()
    (tmp_path / "pyproject.toml").write_text("# isolated fixture")
    row = create_fixture(tmp_path, connections=8)[0]
    pcap = tmp_path / row["pcap"]
    row["pcap_bytes"] = pcap.stat().st_size
    cfg = {
        "scope": "test",
        "output": "runs",
        "boundary_seconds": [300],
        "phases": [0],
        "max_shards": 100,
        "max_input_bytes": pcap.stat().st_size - 1,
        "label_tolerance_ns": 1000,
    }
    run = Run(tmp_path, cfg, stage, create=True)
    monkeypatch.setattr(cli, "capture_inputs", lambda _: [row])
    if stage == "split":
        ledger = run.path / row["capture"] / "ledger.sqlite"
        ledger.parent.mkdir()
        with run.stage("audit", [ledger]):
            build(pcap, tmp_path / row["labels"], ledger)
    with pytest.raises(ValueError, match="PCAP exceeds input size cap"):
        (cli.audit if stage == "audit" else cli.split_stage)(run)
    assert (run.path / "stages" / f"{stage}.failed.json").exists()


def test_large_header_accepts_explicit_limit_but_keeps_default_guard(tmp_path):
    row = create_fixture(tmp_path, connections=8)[0]
    source = tmp_path / row["pcap"]
    sparse = tmp_path / "header-only-sparse.pcap"
    with sparse.open("wb") as fp:
        fp.write(source.read_bytes()[:24])
        fp.truncate(1_000_000_001)
    # Header-only construction tests the byte guard without parsing the sparse
    # payload or allocating a gigabyte. This is not a valid traffic fixture.
    with pytest.raises(ValueError, match="size cap"):
        Reader(sparse)
    assert Reader(sparse, max_bytes=3_000_000_000).header == Reader(source).header


def test_explicit_cap_preserves_ledger_and_lossless_split(tmp_path):
    row = create_fixture(tmp_path, connections=8)[0]
    pcap, labels = (tmp_path / row[k] for k in ["pcap", "labels"])
    original = build(pcap, labels, tmp_path / "default.sqlite")
    explicit = build(pcap, labels, tmp_path / "configured.sqlite", max_input_bytes=3_000_000_000)
    assert original == explicit
    a = split(pcap, tmp_path / "default", 5, 0)
    b = split(pcap, tmp_path / "configured", 5, 0, max_input_bytes=3_000_000_000)
    assert a == b
    for row in b["shards"]:
        assert (tmp_path / "default" / row["file"]).read_bytes() == (
            tmp_path / "configured" / row["file"]
        ).read_bytes()
