"""Scientific-equivalence regressions for bounded-memory network alignment."""

import sqlite3

import numpy as np
import pandas as pd
import pytest

from captureids.align import align_memberships, control_compare, flow_group_mapping, write_groups
from researchkit.io import digest, write_json


def test_dense_mapping_matches_component_definition_with_unmapped_flows():
    memberships = {"W": np.array([0, 0, 1, 1, 2, -1]), "I": np.array([0, 1, 1, 2, 3, 4])}
    nodes, packets, bad, expected, extras = align_memberships(memberships, 4)
    lean = align_memberships(memberships, 4, build_mappings=False)
    assert np.array_equal(lean[0], nodes) and np.array_equal(lean[1], packets)
    assert lean[2] == bad and lean[3] == {} and lean[4] == extras
    for name, membership in memberships.items():
        actual = flow_group_mapping(membership, packets, 6)
        assert actual.tolist() == [expected[name].get(fid, -1) for fid in range(6)]
    with pytest.raises(AssertionError, match="many-to-many"):
        flow_group_mapping(np.array([0, 0]), np.array([0, 1]), 1)
    with pytest.raises(ValueError, match="Invalid native"):
        flow_group_mapping(np.array([2]), np.array([0]), 2)


@pytest.mark.parametrize("batch_size", [1, 3, 50000])
def test_streamed_groups_preserve_unknowns_empty_groups_keys_and_integer_time(tmp_path, batch_size):
    ledger = tmp_path / "ledger.sqlite"
    db = sqlite3.connect(ledger)
    db.execute(
        "CREATE TABLE packets (ordinal INTEGER PRIMARY KEY, time_ns INTEGER, wirelen INTEGER, "
        "key TEXT, label INTEGER, label_zero INTEGER)"
    )
    keys = ["a", "b", None, "c", "c", "d", "e", None]
    labels, zero = [1, 1, 1, 0, -1, 1, -1, 0], [1, -1, 1, 0, 0, 1, -1, 0]
    times = [0, 2, 5, 7, 11, 13, 17, 19]
    db.executemany(
        "INSERT INTO packets VALUES(?,?,?,?,?,?)",
        [
            (i, 1_600_000_000_000_000_003 + t, 10 + i, keys[i], labels[i], zero[i])
            for i, t in enumerate(times)
        ],
    )
    db.commit()
    db.close()
    output = tmp_path / "groups.parquet"
    assert write_groups(
        ledger,
        np.array([0, 0, 0, 2, 2, 3, -1, 4]),
        np.array([0, 0, 2, 3, 4, 5]),
        {3},
        output,
        batch_size,
    ) == (8, 6)
    actual = pd.read_parquet(output)
    expected = pd.DataFrame(
        [
            [0, True, 1, -1, 3, 33, 5, digest(["a", "b"]), 2],
            [2, True, -1, 0, 2, 27, 4, "c", 1],
            [3, False, 1, 1, 1, 15, 0, "d", 1],
            [4, True, 0, 0, 1, 17, 0, digest([]), 1],
            [5, False, -1, -1, 0, 0, 0, digest([]), 1],
        ],
        columns=actual.columns,
    )
    pd.testing.assert_frame_equal(actual, expected)


def test_columnwise_control_matches_native_ids_not_parquet_order(tmp_path):
    whole, continuous = tmp_path / "W", tmp_path / "C"
    for path, membership in [(whole, [0, 0, 1, 2]), (continuous, [2, 2, 0, 1])]:
        path.mkdir()
        np.save(path / "membership.npy", np.array(membership, dtype=np.int64))
        write_json(path / "extraction.json", {"invalid_native_ids": []})
    pd.DataFrame(
        {
            "native_id": [2, 0, 1],
            "id": [99, 98, 97],
            "measure": [np.nan, 0.25, 1.2],
            "kind": [None, "TCP", "UDP"],
        }
    ).to_parquet(whole / "flows.parquet")
    cf = pd.DataFrame(
        {
            "native_id": [0, 1, 2],
            "id": [7, 8, 9],
            "measure": [1.2, np.nan, 0.25],
            "kind": ["UDP", None, "TCP"],
        }
    )
    cf.to_parquet(continuous / "flows.parquet")
    result = control_compare(whole, continuous)
    assert result["pass"] and result["matched_flows"] == 3
    cf.loc[0, "kind"], cf.loc[2, "measure"] = "CHANGED", 0.35
    cf.to_parquet(continuous / "flows.parquet")
    result = control_compare(whole, continuous)
    assert not result["pass"] and result["error_counts"] == {
        "feature:kind": 1,
        "feature:measure": 1,
    }


def test_unmapped_native_flow_is_still_a_continuity_failure(tmp_path):
    for name in ["W", "C"]:
        path = tmp_path / name
        path.mkdir()
        np.save(path / "membership.npy", np.array([0, 0], dtype=np.int64))
        pd.DataFrame({"native_id": [0, 1], "id": [0, 1], "packets": [2, 1]}).to_parquet(
            path / "flows.parquet"
        )
        write_json(path / "extraction.json", {"invalid_native_ids": []})
    assert control_compare(tmp_path / "W", tmp_path / "C")["error_counts"] == {
        "not_all_native_flows_matched": 1
    }
