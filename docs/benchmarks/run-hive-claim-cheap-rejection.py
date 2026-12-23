#!/usr/bin/env python3
"""Stage two exact dependency trees from prior commit and current source and benchmark them."""
import argparse
import pathlib
import re
import subprocess
import tempfile

BASE = "64b89bbc55546d732b5402f2ac6b5cc0ad5ecc04"
ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = ROOT / "src/core"


def stage(dest, before):
    seen = set()
    def emit(name):
        if name in seen:
            return
        if "/" in name or not name.endswith(".zig"):
            raise ValueError("Unexpected local module import")
        seen.add(name)
        if before:
            data = subprocess.check_output(["git", "show", f"{BASE}:src/core/{name}"], cwd=ROOT)
        else:
            data = (SRC / name).read_bytes()
        (dest / name).write_bytes(data)
        for child in re.findall(rb'@import\("([^"]+\.zig)"\)', data):
            emit(child.decode())
    dest.mkdir()
    emit("hive_work_log_local.zig")
    emit("hive_work_protocol.zig")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--zig", required=True)
    parser.add_argument("--prepare-only", type=pathlib.Path, help="Stage benchmark source without executing timing")
    args = parser.parse_args()
    def prepare(path):
        stage(path / "before", True)
        stage(path / "after", False)
        (path / "bench.zig").write_bytes(pathlib.Path(__file__).with_name("hive-claim-cheap-rejection.zig").read_bytes())
    if args.prepare_only is not None:
        args.prepare_only.mkdir()
        prepare(args.prepare_only)
        return
    with tempfile.TemporaryDirectory(prefix="myelin-claim-reject-") as tmp:
        path = pathlib.Path(tmp)
        prepare(path)
        subprocess.run([args.zig, "test", str(path / "bench.zig"), "-O", "ReleaseSafe"], check=True)


if __name__ == "__main__":
    main()
