"""Download the specified source bytes and derive the two exact complete prefixes."""

from pathlib import Path
import argparse, json, lzma, sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from researchkit.io import download, file_hash


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--study", choices=["original", "targeted", "all"], default="all")
    args = p.parse_args()
    for c in json.loads((ROOT / "manifests/captures.json").read_text()):
        if args.study != "all" and c["study"] != args.study:
            continue
        folder = ROOT / "data/raw" / c["id"]
        folder.mkdir(parents=True, exist_ok=True)
        for kind in ["pcap", "labels"]:
            spec = c[kind + "_download"]
            name = (
                ("source.pcap.xz" if spec["url"].endswith(".xz") else "source.pcap")
                if kind == "pcap"
                else "conn.log.labeled"
            )
            download(
                spec["url"], folder / name, expected_hash=spec["sha256"], max_bytes=spec["bytes"]
            )
        target = folder / "capture.pcap"
        if not target.exists():
            spec = c["pcap_download"]
            source = folder / ("source.pcap.xz" if spec["url"].endswith(".xz") else "source.pcap")
            temp = folder / "capture.partial"
            op = lzma.open if source.suffix == ".xz" else open
            with op(source, "rb") as src, temp.open("xb") as dst:
                remaining = c["analysis_bytes"]
                while remaining:
                    block = src.read(min(1048576, remaining))
                    if not block:
                        raise ValueError("Source ended before declared byte boundary")
                    dst.write(block)
                    remaining -= len(block)
                if "prefix" not in c and src.read(1):
                    raise ValueError("Unexpected bytes after complete input")
            if file_hash(temp) != c["analysis_sha256"]:
                raise ValueError("Derived input hash mismatch")
            temp.replace(target)
        if (
            target.stat().st_size != c["analysis_bytes"]
            or file_hash(target) != c["analysis_sha256"]
        ):
            raise ValueError("Analysis input differs from manifest")
        print("Verified", c["id"], flush=True)


if __name__ == "__main__":
    main()
