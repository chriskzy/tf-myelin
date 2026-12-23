#!/usr/bin/env python3
"""Bounded real-code digest index checks and intentionally broken variants."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
ZIG = os.environ.get("ZIG", "zig")
TEST = "hive_work_protocol_test.zig"
SOURCE = "hive_work_protocol.zig"
assert subprocess.check_output([ZIG, "version"], text=True).strip() == "0.17.0"
subprocess.run([ZIG, "test", str(ROOT / "src/core" / TEST)], check=True)

mutations = [
    ("prefix-instead-of-full-digest",
     "if (std.mem.eql(u8, &self.records[index].key, &key))",
     "if (std.mem.eql(u8, self.records[index].key[0..1], key[0..1]) or true)"),
    ("no-index-rebuild-on-restore",
     "book.appendRecord(item);",
     "book.records[book.len] = item; book.len += 1;"),
    ("bucket-collision-does-not-probe",
     "slot = if (slot + 1 == slot_count) 0 else slot + 1;",
     "slot = if (slot + 1 == slot_count) 0 else slot;"),
]
with tempfile.TemporaryDirectory(prefix="myelin-index-mutations-") as tmp:
    core = Path(tmp) / "core"
    shutil.copytree(ROOT / "src/core", core)
    source = core / SOURCE
    original = source.read_text()
    for name, old, new in mutations:
        assert original.count(old) == 1, name
        source.write_text(original.replace(old, new))
        result = subprocess.run(
            [ZIG, "test", str(core / TEST), "--test-filter", "derived digest index"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        # Reject a genuine executed regression or trap, not a compilation failure.
        assert result.returncode != 0, f"{name} survived"
        assert "1/1 " in result.stdout and "derived digest index" in result.stdout, result.stdout
        print(f"{name}: real runtime check rejected mutant", flush=True)
    source.write_text(original)
    subprocess.run([ZIG, "test", str(core / TEST), "--test-filter", "derived digest index"], check=True)
