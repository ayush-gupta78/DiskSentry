#!/usr/bin/env python3
"""Reproducible metadata-only CLI benchmark; fixtures stay in --fixture."""
import argparse
import json
import os
import pathlib
import subprocess
import tempfile
import time


def measure(binary, args, work):
    stamp = pathlib.Path(work) / "timing.txt"
    command = ["/usr/bin/time", "-f", "%e,%M", "-o", str(stamp), str(binary), *map(str, args)]
    start = time.perf_counter()
    result = subprocess.run(command, capture_output=True, check=True)
    wall = time.perf_counter() - start
    elapsed, rss = stamp.read_text().strip().split(",")
    return json.loads(result.stdout), {"wall_seconds": round(wall, 4), "cli_seconds": float(elapsed), "max_rss_kib": int(rss)}


def prepare(base):
    for count in (100, 10_000, 100_000):
        root = base / str(count)
        if root.exists():
            continue
        root.mkdir(parents=True)
        for directory in range((count + 99) // 100):
            group = root / f"group-{directory:04d}"
            group.mkdir()
            for index in range(directory * 100, min((directory + 1) * 100, count)):
                (group / f"f-{index:06d}").touch()
        print("prepared", count, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=pathlib.Path, required=True)
    parser.add_argument("--prepare", action="store_true")
    parser.add_argument("--output", type=pathlib.Path)
    parser.add_argument("--binary", type=pathlib.Path, default=pathlib.Path("target/release/detective"))
    args = parser.parse_args()
    base = args.fixture.resolve()
    if args.prepare:
        prepare(base)
        return
    if args.output is None:
        parser.error("--output required when measuring")
    binary = args.binary.resolve()
    results = {}
    # Isolate DB writes between baseline and final runs, without changing fixtures.
    with tempfile.TemporaryDirectory(prefix="disksentry-bench-db-", dir=os.environ.get("TMPDIR")) as work:
        for count in (100, 10_000, 100_000):
            root = base / str(count)
            db = pathlib.Path(work) / f"{count}.db"
            scan, scan_time = measure(binary, ["scan", root, "--json", "--top", "1"], work)
            first, snap_time = measure(binary, ["snapshot", root, "--json", "--db", db], work)
            time.sleep(0.01)
            second, _ = measure(binary, ["snapshot", root, "--json", "--db", db], work)
            growth, growth_time = measure(binary, ["growth", root, "--json", "--top", "1", "--db", db], work)
            results[str(count)] = {
                "scan": scan_time,
                "snapshot": snap_time,
                "growth": growth_time,
                "files": scan["file_count"],
                "snapshot_files": first["snapshot"]["file_count"],
                "growth_from": growth["from_id"],
                "growth_to": growth["to_id"],
                "database_bytes": db.stat().st_size,
            }
            assert scan["file_count"] == count == first["snapshot"]["file_count"] == second["snapshot"]["file_count"]
            print(count, results[str(count)], flush=True)
    args.output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
